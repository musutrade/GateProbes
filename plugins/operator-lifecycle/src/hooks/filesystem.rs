use anyhow::{ensure, Context, Result};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use super::preserve::{self, LockRelease, Removal};

pub(super) const MARKER: &str = "# harness-gate managed hook v1";

#[derive(Debug, PartialEq, Eq)]
pub(super) enum State {
    Absent,
    Current,
    NotExecutable,
    Modified,
    Foreign,
    Unsafe,
}

pub(super) fn inspect(path: &Path, expected: &[u8]) -> Result<State> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(State::Absent),
        Err(error) => return Err(error.into()),
    };
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Ok(State::Unsafe);
    }
    let bytes = read_verified_prefix(path, &meta)?;
    if bytes != expected {
        return Ok(if String::from_utf8_lossy(&bytes).contains(MARKER) {
            State::Modified
        } else {
            State::Foreign
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return Ok(State::NotExecutable);
        }
    }
    Ok(State::Current)
}

fn read_verified_prefix(path: &Path, meta: &fs::Metadata) -> Result<Vec<u8>> {
    let file = crate::open_readonly_nofollow(path)?;
    let file_meta = file.metadata()?;
    ensure!(
        file_meta.is_file() && same_identity(meta, &file_meta),
        "hook changed during inspection"
    );
    let mut bytes = Vec::new();
    file.take(16384).read_to_end(&mut bytes)?;
    Ok(bytes)
}

pub(super) fn publish(path: &Path, content: &[u8]) -> Result<fs::Metadata> {
    let mut file = tempfile::NamedTempFile::new_in(path.parent().context("hook parent")?)?;
    file.write_all(content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.as_file()
            .set_permissions(fs::Permissions::from_mode(0o755))?;
    }
    file.as_file().sync_all()?;
    let identity = file.as_file().metadata()?;
    file.persist_noclobber(path)
        .map_err(|error| error.error)
        .context("publish hook without overwriting existing files")?;
    Ok(identity)
}

pub(super) fn remove_owned(
    path: &Path,
    content: &[u8],
    identity: &fs::Metadata,
) -> Result<Removal> {
    let state = inspect(path, content)?;
    if state == State::Absent {
        return Ok(Removal::AlreadyAbsent);
    }
    ensure!(
        matches!(state, State::Current | State::NotExecutable),
        "hook changed; refusing to remove {path:?}"
    );
    let meta = fs::symlink_metadata(path).with_context(|| format!("inspect hook {path:?}"))?;
    ensure!(
        same_identity(identity, &meta),
        "hook object changed; refusing deletion of {path:?}"
    );
    preserve::retire(path, content, identity)
}

pub(super) struct Lock {
    path: PathBuf,
    identity: fs::Metadata,
    // Holding the creation-time handle keeps the inode alive, so an isolated
    // object can be verified against it without inode reuse.
    #[cfg(unix)]
    file: fs::File,
    finished: bool,
}

impl Lock {
    pub(super) fn acquire(directory: &Path) -> Result<Self> {
        let path = directory.join(".harness-gate-hooks.lock");
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .context(
                "hooks lifecycle busy or stale lock exists; inspect before removing lock manually",
            )?;
        let identity = file
            .metadata()
            .with_context(|| format!("inspect lifecycle lock {path:?}"))?;
        Ok(Self {
            path,
            identity,
            #[cfg(unix)]
            file,
            finished: false,
        })
    }

    /// Explicit release after every hook action and preservation report. The
    /// caller must inspect the returned outcome and never report plain success
    /// for `LeftForeign` or `LostOwnership`.
    pub(super) fn finish(mut self) -> Result<LockRelease> {
        self.finished = true;
        #[cfg(unix)]
        {
            preserve::release_lock(&self.path, &self.identity, &self.file)
        }
        #[cfg(not(unix))]
        {
            preserve::release_lock(&self.path, &self.identity)
        }
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        // Fallback for unwinding paths that never reached `finish`. It only
        // preserves; it never deletes and never re-moves a finished lock.
        if self.finished {
            return;
        }
        #[cfg(unix)]
        let outcome = preserve::release_lock(&self.path, &self.identity, &self.file);
        #[cfg(not(unix))]
        let outcome = preserve::release_lock(&self.path, &self.identity);
        // Best effort only: Drop runs while unwinding and must not panic. Every
        // non-trivial result names its exact retained path on stderr.
        let message = match outcome {
            Ok(LockRelease::AlreadyAbsent) => None,
            Ok(LockRelease::Released { backup: None }) => None,
            Ok(LockRelease::Released {
                backup: Some(backup),
            }) => Some(format!(
                "warning: lifecycle lock was preserved at {backup:?} during unwinding; nothing was deleted"
            )),
            Ok(LockRelease::LeftForeign { path }) => Some(format!(
                "warning: lifecycle lock at {path:?} is not the held object; it was left in place"
            )),
            Ok(LockRelease::LostOwnership {
                backup,
                reason,
                restored,
            }) => Some(format!(
                "warning: lifecycle lock ownership was lost ({reason}); exact object kept at {backup:?} (restored={restored})"
            )),
            Err(error) => Some(format!(
                "warning: lifecycle lock preservation failed: {error:#}; no object was deleted"
            )),
        };
        if let Some(message) = message {
            use std::io::Write as _;
            let _ = writeln!(std::io::stderr(), "{message}");
        }
    }
}

pub(super) fn same_identity(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    crate::same_file_identity(left, right)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_clobber_and_owned_removal_preserve_conflicts() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("hook");
        publish(&path, b"managed").unwrap();
        let identity = fs::symlink_metadata(&path).unwrap();
        assert!(publish(&path, b"replacement").is_err());
        assert_eq!(fs::read(&path).unwrap(), b"managed");
        fs::write(&path, b"external edit").unwrap();
        assert!(remove_owned(&path, b"managed", &identity).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"external edit");
        fs::remove_file(&path).unwrap();
        let removal = remove_owned(&path, b"managed", &identity).unwrap();
        assert_eq!(removal, Removal::AlreadyAbsent);
        publish(&path, b"managed").unwrap();
        let identity = fs::symlink_metadata(&path).unwrap();
        let removal = remove_owned(&path, b"managed", &identity).unwrap();
        let Removal::Removed {
            backup: Some(backup),
        } = removal
        else {
            panic!("expected retained backup, got {removal:?}");
        };
        assert!(!path.exists());
        assert_eq!(fs::read(backup.join("object")).unwrap(), b"managed");
    }

    #[test]
    fn lifecycle_lock_is_exclusive_and_never_steals_existing_lock() {
        let root = tempfile::tempdir().unwrap();
        let first = Lock::acquire(root.path()).unwrap();
        assert!(Lock::acquire(root.path()).is_err());
        drop(first);
        assert!(Lock::acquire(root.path()).is_ok());
        fs::write(root.path().join(".harness-gate-hooks.lock"), "foreign").unwrap();
        assert!(Lock::acquire(root.path()).is_err());
        assert_eq!(
            fs::read(root.path().join(".harness-gate-hooks.lock")).unwrap(),
            b"foreign"
        );
    }

    #[test]
    fn drop_fallback_preserves_a_replaced_lock() {
        let root = tempfile::tempdir().unwrap();
        let lock = Lock::acquire(root.path()).unwrap();
        let path = lock.path.clone();
        preserve::test_arm_swap(b"foreign lock content");
        drop(lock);
        preserve::test_disarm_swap();
        assert_eq!(fs::read(&path).unwrap(), b"foreign lock content");
        let objects = fs::read_dir(root.path())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(preserve::BACKUP_PREFIX)
            })
            .map(|entry| entry.path().join("object"))
            .collect::<Vec<_>>();
        assert_eq!(objects.len(), 1);
        assert_eq!(fs::read(&objects[0]).unwrap(), b"foreign lock content");
    }

    #[test]
    fn finish_cleans_lock_staging_and_is_not_repeated_by_drop() {
        let root = tempfile::tempdir().unwrap();
        let lock = Lock::acquire(root.path()).unwrap();
        let path = lock.path.clone();
        let release = lock.finish().unwrap();
        assert_eq!(release, LockRelease::Released { backup: None });
        assert!(!path.exists());
        let backups = fs::read_dir(root.path())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(preserve::BACKUP_PREFIX)
            })
            .count();
        assert_eq!(
            backups, 0,
            "clean lock release must not accumulate backup directories"
        );
    }

    #[cfg(unix)]
    #[test]
    fn inspect_reports_fifo_and_symlink_as_unsafe_without_blocking() {
        let root = tempfile::tempdir().unwrap();
        let fifo = root.path().join("pre-commit");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());
        assert_eq!(inspect(&fifo, b"managed").unwrap(), State::Unsafe);

        let target = root.path().join("target");
        fs::write(&target, b"managed").unwrap();
        let link = root.path().join("pre-push");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(inspect(&link, b"managed").unwrap(), State::Unsafe);
    }
}
