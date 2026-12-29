//! Explicit operator lifecycle; no quality evaluation or publication controller.
mod canary;
mod hooks;
use anyhow::{ensure, Context, Result};
use clap::{Parser, Subcommand};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Output, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

const MAX_CAPTURE_BYTES: usize = 8 * 1024 * 1024;
const CAPTURE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Parser)]
#[command(version)]
struct Cli {
    #[arg(long, default_value = ".")]
    project_root: PathBuf,
    #[command(subcommand)]
    command: Action,
}
#[derive(Subcommand)]
enum Action {
    /// Manage exact thin hooks; configuration inspection is read-only.
    Hooks {
        #[arg(long)]
        core: PathBuf,
        #[arg(long)]
        core_sha256: String,
        #[command(subcommand)]
        action: hooks::HookAction,
    },
    /// Record an external migration choice; never changes Core execution.
    Canary {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        slice: String,
    },
    /// Record external rollback; never modifies Core or installed toolchains.
    Rollback {
        #[arg(long)]
        state: PathBuf,
    },
}
fn main() {
    match run(Cli::parse()) {
        Ok(true) => {}
        Ok(false) => std::process::exit(1),
        Err(error) => {
            eprintln!("operator operation failed: {error:#}");
            std::process::exit(1);
        }
    }
}
fn run(cli: Cli) -> Result<bool> {
    match cli.command {
        Action::Hooks {
            core,
            core_sha256,
            action,
        } => {
            let core = validate_core(&core, &core_sha256)?;
            hooks::run(&cli.project_root, &core, action)
        }
        Action::Canary { state, slice } => {
            println!(
                "{}",
                serde_json::to_string_pretty(&canary::set_canary(&state, &slice)?)?
            );
            Ok(true)
        }
        Action::Rollback { state } => {
            println!(
                "{}",
                serde_json::to_string_pretty(&canary::rollback(&state)?)?
            );
            Ok(true)
        }
    }
}

fn validate_core(core: &Path, core_sha256: &str) -> Result<PathBuf> {
    ensure!(
        core.is_absolute(),
        "Core must be an absolute executable path"
    );
    let meta = fs::symlink_metadata(core)
        .with_context(|| format!("inspect Core path {}", core.display()))?;
    ensure!(
        meta.is_file() && !meta.file_type().is_symlink(),
        "Core must be a regular file, not a symlink"
    );
    let canonical = fs::canonicalize(core)
        .with_context(|| format!("canonicalize Core path {}", core.display()))?;
    ensure!(
        canonical == core,
        "Core path must be canonical without symlink components"
    );
    let digest = hash_regular_file(&canonical, &meta)?;
    ensure!(
        digest == core_sha256,
        "Core digest does not match operator pin"
    );
    Ok(canonical)
}

fn hash_regular_file(path: &Path, expected_meta: &fs::Metadata) -> Result<String> {
    let mut file = open_readonly_nofollow(path)
        .with_context(|| format!("open Core binary {}", path.display()))?;
    let file_meta = file.metadata()?;
    ensure!(
        file_meta.is_file() && same_file_identity(expected_meta, &file_meta),
        "Core binary changed during verification"
    );
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let read = file.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

pub(crate) fn open_readonly_nofollow(path: &Path) -> std::io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(unix_nofollow_nonblock_flags());
    }
    options.open(path)
}

#[cfg(unix)]
fn unix_nofollow_nonblock_flags() -> i32 {
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    {
        0o100000 | 0o4000 // O_NOFOLLOW | O_NONBLOCK
    }
    #[cfg(all(target_os = "linux", any(target_arch = "mips", target_arch = "mips64")))]
    {
        0x20000 | 0x0080 // O_NOFOLLOW | O_NONBLOCK
    }
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "sparc", target_arch = "sparc64")
    ))]
    {
        0x20000 | 0x4000 // O_NOFOLLOW | O_NONBLOCK
    }
    #[cfg(all(
        target_os = "linux",
        not(any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64"
        ))
    ))]
    {
        0o400000 | 0o4000 // O_NOFOLLOW | O_NONBLOCK
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100 | 0x0004 // O_NOFOLLOW | O_NONBLOCK
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        0
    }
}

pub(crate) fn same_file_identity(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        left.dev() == right.dev() && left.ino() == right.ino()
    }
    #[cfg(not(unix))]
    {
        matches!((left.created(), right.created(), left.modified(), right.modified()),
            (Ok(a), Ok(b), Ok(c), Ok(d)) if a == b && c == d && left.len() == right.len())
    }
}

fn capture(program: &Path, args: &[&str], root: &Path) -> Result<Output> {
    capture_with_limits(program, args, root, MAX_CAPTURE_BYTES, CAPTURE_TIMEOUT)
}

fn capture_with_limits(
    program: &Path,
    args: &[&str],
    root: &Path,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Output> {
    let mut child = Command::new(program)
        .args(args)
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("start read-only inspection")?;
    let stdout_pipe = child.stdout.take().context("capture child stdout")?;
    let stderr_pipe = child.stderr.take().context("capture child stderr")?;
    let overflow = Arc::new(AtomicBool::new(false));
    let out_flag = Arc::clone(&overflow);
    let err_flag = Arc::clone(&overflow);
    let stdout_handle = std::thread::spawn(move || read_bounded(stdout_pipe, max_bytes, out_flag));
    let stderr_handle = std::thread::spawn(move || read_bounded(stderr_pipe, max_bytes, err_flag));
    let status = wait_child(&mut child, &overflow, timeout)?;
    let stdout = join_reader(stdout_handle)?;
    let stderr = join_reader(stderr_handle)?;
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

fn read_bounded(
    mut reader: impl Read,
    max_bytes: usize,
    overflow: Arc<AtomicBool>,
) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let read = match reader.read(&mut chunk) {
            Ok(0) => return Ok(bytes),
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        };
        if bytes.len().saturating_add(read) > max_bytes {
            overflow.store(true, Ordering::Release);
            anyhow::bail!("inspection output too large");
        }
        bytes.extend_from_slice(&chunk[..read]);
    }
}

fn terminate_child(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn wait_child(child: &mut Child, overflow: &AtomicBool, timeout: Duration) -> Result<ExitStatus> {
    let started = Instant::now();
    loop {
        if overflow.load(Ordering::Acquire) {
            terminate_child(child);
            anyhow::bail!("inspection output too large");
        }
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if started.elapsed() > timeout {
            terminate_child(child);
            anyhow::bail!("read-only inspection timed out");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn join_reader(handle: std::thread::JoinHandle<Result<Vec<u8>>>) -> Result<Vec<u8>> {
    handle
        .join()
        .map_err(|_| anyhow::anyhow!("inspection reader thread panicked"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_fake_core(path: &Path) -> String {
        let bytes = b"#!/bin/sh\nexit 0\n";
        fs::write(path, bytes).unwrap();
        format!("{:x}", Sha256::digest(bytes))
    }

    #[test]
    fn validate_core_accepts_canonical_regular_file() {
        let root = tempfile::tempdir().unwrap();
        let canonical_root = fs::canonicalize(root.path()).unwrap();
        let core = canonical_root.join("core-bin");
        let pin = write_fake_core(&core);
        let validated = validate_core(&core, &pin).unwrap();
        assert_eq!(validated, core);
    }

    #[cfg(unix)]
    #[test]
    fn validate_core_rejects_direct_and_ancestor_symlinks() {
        let root = tempfile::tempdir().unwrap();
        let canonical_root = fs::canonicalize(root.path()).unwrap();
        let real_dir = canonical_root.join("real");
        fs::create_dir(&real_dir).unwrap();
        let real_core = real_dir.join("core-bin");
        let pin = write_fake_core(&real_core);

        let direct_link = canonical_root.join("core-link");
        std::os::unix::fs::symlink(&real_core, &direct_link).unwrap();
        let err = validate_core(&direct_link, &pin).unwrap_err();
        assert!(format!("{err:#}").contains("symlink"), "{err:#}");

        let dir_link = canonical_root.join("dir-link");
        std::os::unix::fs::symlink(&real_dir, &dir_link).unwrap();
        let via_link = dir_link.join("core-bin");
        let err = validate_core(&via_link, &pin).unwrap_err();
        assert!(format!("{err:#}").contains("canonical"), "{err:#}");

        let non_canonical = real_dir.join("..").join("real").join("core-bin");
        let err = validate_core(&non_canonical, &pin).unwrap_err();
        assert!(format!("{err:#}").contains("canonical"), "{err:#}");
    }

    #[cfg(unix)]
    #[test]
    fn capture_enforces_streaming_cap_on_runaway_child() {
        let root = tempfile::tempdir().unwrap();
        let started = Instant::now();
        let err = capture_with_limits(
            Path::new("/bin/sh"),
            &["-c", "while true; do printf '%01024d' 0; done"],
            root.path(),
            64 * 1024,
            Duration::from_secs(10),
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("inspection output too large"),
            "{err:#}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "bounded capture should abort runaway output before timeout"
        );
    }

    #[cfg(unix)]
    #[test]
    fn capture_enforces_streaming_cap_on_stderr_and_allows_within_cap() {
        let root = tempfile::tempdir().unwrap();
        let err = capture_with_limits(
            Path::new("/bin/sh"),
            &["-c", "while true; do printf '%01024d' 0 >&2; done"],
            root.path(),
            32 * 1024,
            Duration::from_secs(10),
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("inspection output too large"),
            "{err:#}"
        );

        let output = capture_with_limits(
            Path::new("/bin/sh"),
            &["-c", "printf 'hello'; printf 'warn' >&2"],
            root.path(),
            1024,
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, b"hello");
        assert_eq!(output.stderr, b"warn");

        let exact = capture_with_limits(
            Path::new("/bin/sh"),
            &["-c", "printf '12345'"],
            root.path(),
            5,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(exact.stdout, b"12345");

        let over_by_one = capture_with_limits(
            Path::new("/bin/sh"),
            &["-c", "printf '123456'"],
            root.path(),
            5,
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert!(format!("{over_by_one:#}").contains("inspection output too large"));
    }

    #[cfg(unix)]
    #[test]
    fn capture_enforces_8_mib_cap_without_waiting_for_timeout() {
        let root = tempfile::tempdir().unwrap();
        let started = Instant::now();
        let err = capture(
            Path::new("/bin/sh"),
            &["-c", "dd if=/dev/zero bs=65536 count=200 2>/dev/null"],
            root.path(),
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("inspection output too large"),
            "{err:#}"
        );
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[cfg(unix)]
    #[test]
    fn open_readonly_nofollow_rejects_symlink_and_does_not_block_on_fifo() {
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("target");
        fs::write(&target, b"secret").unwrap();
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(open_readonly_nofollow(&link).is_err());

        let fifo = root.path().join("pipe");
        let status = Command::new("mkfifo").arg(&fifo).status().unwrap();
        assert!(status.success());
        let file = open_readonly_nofollow(&fifo).unwrap();
        assert!(!file.metadata().unwrap().is_file());
    }
}
