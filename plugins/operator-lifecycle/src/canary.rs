use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{fs, io::Read, path::Path};

const COMPAT_SCHEMA_VERSION: u32 = 1;
const MAX_CANARY_STATE_BYTES: u64 = 1024 * 1024;
const MAX_SLICE_LEN: usize = 128;
const MAX_HISTORY_ENTRIES: usize = 1000;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CanaryState {
    pub schema_version: u32,
    pub enabled: bool,
    pub slice: String,
    pub updated_at: String,
    #[serde(default)]
    pub history: Vec<CanaryEvent>,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct CanaryEvent {
    pub action: String,
    pub slice: String,
    pub at: String,
}

fn validate_slice(slice: &str) -> Result<()> {
    ensure!(
        !slice.trim().is_empty(),
        "canary slice must not be empty or whitespace-only"
    );
    ensure!(
        slice.len() <= MAX_SLICE_LEN,
        "canary slice exceeds maximum length of {MAX_SLICE_LEN} bytes"
    );
    ensure!(
        !slice.chars().any(char::is_control),
        "canary slice must not contain control characters"
    );
    Ok(())
}

fn push_history(history: &mut Vec<CanaryEvent>, event: CanaryEvent) {
    history.push(event);
    if history.len() > MAX_HISTORY_ENTRIES {
        let excess = history.len() - MAX_HISTORY_ENTRIES;
        history.drain(..excess);
    }
}

pub(crate) fn set_canary(path: &Path, slice: &str) -> Result<CanaryState> {
    validate_slice(slice)?;
    let mut state = read_canary(path)?.unwrap_or(CanaryState {
        schema_version: COMPAT_SCHEMA_VERSION,
        enabled: false,
        slice: String::new(),
        updated_at: String::new(),
        history: Vec::new(),
    });
    state.enabled = true;
    state.slice = slice.into();
    state.updated_at = chrono::Utc::now().to_rfc3339();
    push_history(
        &mut state.history,
        CanaryEvent {
            action: "enable".into(),
            slice: slice.into(),
            at: state.updated_at.clone(),
        },
    );
    write_canary(path, &state)?;
    Ok(state)
}

pub(crate) fn rollback(path: &Path) -> Result<CanaryState> {
    let mut state =
        read_canary(path)?.ok_or_else(|| anyhow::anyhow!("canary state does not exist"))?;
    state.enabled = false;
    state.updated_at = chrono::Utc::now().to_rfc3339();
    push_history(
        &mut state.history,
        CanaryEvent {
            action: "rollback".into(),
            slice: state.slice.clone(),
            at: state.updated_at.clone(),
        },
    );
    write_canary(path, &state)?;
    Ok(state)
}

fn read_canary(path: &Path) -> Result<Option<CanaryState>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("inspect canary state {}", path.display()))
        }
    };
    let bytes = read_bounded_state(path, &meta)?;
    let state: CanaryState = serde_json::from_slice(&bytes).context("parse canary state")?;
    ensure!(
        state.schema_version == COMPAT_SCHEMA_VERSION,
        "unsupported canary state schema_version {} (expected {COMPAT_SCHEMA_VERSION})",
        state.schema_version
    );
    Ok(Some(state))
}

fn read_bounded_state(path: &Path, meta: &fs::Metadata) -> Result<Vec<u8>> {
    ensure!(
        meta.is_file() && !meta.file_type().is_symlink(),
        "state must be a regular file"
    );
    ensure!(
        meta.len() <= MAX_CANARY_STATE_BYTES,
        "canary state exceeds maximum size of {MAX_CANARY_STATE_BYTES} bytes"
    );
    let file = crate::open_readonly_nofollow(path)
        .with_context(|| format!("read canary state {}", path.display()))?;
    let file_meta = file.metadata()?;
    ensure!(
        file_meta.is_file() && crate::same_file_identity(meta, &file_meta),
        "canary state changed during read"
    );
    ensure!(
        file_meta.len() <= MAX_CANARY_STATE_BYTES,
        "canary state exceeds maximum size of {MAX_CANARY_STATE_BYTES} bytes"
    );
    let mut bytes = Vec::new();
    file.take(MAX_CANARY_STATE_BYTES + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read canary state {}", path.display()))?;
    ensure!(
        bytes.len() as u64 <= MAX_CANARY_STATE_BYTES,
        "canary state exceeds maximum size of {MAX_CANARY_STATE_BYTES} bytes"
    );
    Ok(bytes)
}

fn write_canary(path: &Path, state: &CanaryState) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if let Ok(meta) = fs::symlink_metadata(path) {
        ensure!(
            meta.is_file() && !meta.file_type().is_symlink(),
            "state must be a regular file"
        );
    }
    let mut output = tempfile::NamedTempFile::new_in(parent)?;
    serde_json::to_writer_pretty(output.as_file_mut(), state)?;
    output.as_file_mut().sync_all()?;
    output
        .persist(path)
        .map_err(|e| e.error)
        .context("publish operator state")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_raw_state(path: &Path, schema_version: u32) {
        let raw = serde_json::json!({
            "schema_version": schema_version,
            "enabled": true,
            "slice": "team-a",
            "updated_at": "2026-01-01T00:00:00Z",
            "history": []
        });
        fs::write(path, serde_json::to_vec(&raw).unwrap()).unwrap();
    }

    #[test]
    fn read_canary_rejects_incompatible_schema_version() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("canary.json");
        write_raw_state(&state, 2);
        let err = set_canary(&state, "team-b").unwrap_err();
        assert!(format!("{err:#}").contains("schema_version"), "{err:#}");

        write_raw_state(&state, 0);
        let err = rollback(&state).unwrap_err();
        assert!(format!("{err:#}").contains("schema_version"), "{err:#}");
    }

    #[cfg(unix)]
    #[test]
    fn read_canary_rejects_symlinks_on_set_and_rollback() {
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("target.json");
        write_raw_state(&target, COMPAT_SCHEMA_VERSION);
        let link = root.path().join("alias.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let err = set_canary(&link, "team-b").unwrap_err();
        assert!(format!("{err:#}").contains("regular file"), "{err:#}");

        let err = rollback(&link).unwrap_err();
        assert!(format!("{err:#}").contains("regular file"), "{err:#}");
    }

    #[test]
    fn read_canary_rejects_oversize_files() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("oversize.json");
        let payload = vec![b' '; (MAX_CANARY_STATE_BYTES as usize) + 1];
        fs::write(&state, payload).unwrap();

        let err = set_canary(&state, "team-a").unwrap_err();
        assert!(format!("{err:#}").contains("maximum size"), "{err:#}");

        let err = rollback(&state).unwrap_err();
        assert!(format!("{err:#}").contains("maximum size"), "{err:#}");
    }

    #[test]
    fn set_canary_validates_slice_input() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("canary.json");

        assert!(set_canary(&state, "").is_err());
        assert!(set_canary(&state, "   ").is_err());
        assert!(set_canary(&state, "team-a\nnewline").is_err());
        assert!(set_canary(&state, "team-a\0nul").is_err());
        assert!(set_canary(&state, "team-a\x1b[31m").is_err());
        assert!(set_canary(&state, &"a".repeat(MAX_SLICE_LEN + 1)).is_err());
        assert!(!state.exists());

        let exact = "a".repeat(MAX_SLICE_LEN);
        let saved = set_canary(&state, &exact).unwrap();
        assert_eq!(saved.slice, exact);
    }

    #[test]
    fn history_is_bounded_to_latest_entries() {
        let root = tempfile::tempdir().unwrap();
        let state_path = root.path().join("canary.json");
        let mut initial = CanaryState {
            schema_version: COMPAT_SCHEMA_VERSION,
            enabled: true,
            slice: "seed".into(),
            updated_at: "2026-01-01T00:00:00Z".into(),
            history: (0..MAX_HISTORY_ENTRIES)
                .map(|index| CanaryEvent {
                    action: "enable".into(),
                    slice: format!("s-{index}"),
                    at: "2026-01-01T00:00:00Z".into(),
                })
                .collect(),
        };
        write_canary(&state_path, &initial).unwrap();

        let updated = set_canary(&state_path, "latest-1").unwrap();
        assert_eq!(updated.history.len(), MAX_HISTORY_ENTRIES);
        assert_eq!(updated.history.first().unwrap().slice, "s-1");
        assert_eq!(updated.history.last().unwrap().slice, "latest-1");

        let rolled = rollback(&state_path).unwrap();
        assert_eq!(rolled.history.len(), MAX_HISTORY_ENTRIES);
        assert_eq!(rolled.history.first().unwrap().slice, "s-2");
        assert_eq!(rolled.history.last().unwrap().action, "rollback");

        // Ensure oversized pre-existing history is trimmed too.
        initial.history.push(CanaryEvent {
            action: "enable".into(),
            slice: "extra".into(),
            at: "2026-01-01T00:00:00Z".into(),
        });
        write_canary(&state_path, &initial).unwrap();
        let trimmed = set_canary(&state_path, "latest-2").unwrap();
        assert_eq!(trimmed.history.len(), MAX_HISTORY_ENTRIES);
        assert_eq!(trimmed.history.last().unwrap().slice, "latest-2");
    }
}
