use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Non-temporary host-derived variables that may be retained for `cargo metadata` / `cargo hax`.
/// Every variable in this list is ALSO bound verbatim into `ExtractCacheKeyInput.retained_cargo_env`
/// via `canonical_retained_cargo_env` so no observable host configuration change can ever hit a
/// stale extraction cache entry. `HOME`, `XDG_DATA_HOME`, `XDG_CACHE_HOME`, `CARGO_HOME`, and
/// `TMPDIR` are NEVER inherited from the host — they always point to isolated per-run temp dirs.
const RETAINED_CARGO_ENV_KEYS: &[&str] = &["PATH", "RUSTUP_HOME", "RUSTUP_TOOLCHAIN"];

/// Maximum bytes buffered per subprocess output stream (stdout or stderr).
/// Bytes beyond this cap are drained and discarded so a runaway child cannot OOM the verifier
/// or block indefinitely on a full OS pipe buffer.
pub const MAX_STREAM_CAPTURE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct CommandOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
}

impl CommandOutput {
    pub fn combined(&self) -> String {
        match (self.stdout.trim(), self.stderr.trim()) {
            ("", "") => String::new(),
            (out, "") => out.to_string(),
            ("", err) => err.to_string(),
            (out, err) => format!("{out}\n{err}"),
        }
    }
}

pub fn run_with_timeout(
    program: &Path,
    args: &[String],
    cwd: Option<&Path>,
    env: &BTreeMap<String, String>,
    timeout_secs: u64,
) -> Result<CommandOutput> {
    run_command_impl(
        program,
        args,
        cwd,
        env,
        false,
        Duration::from_secs(timeout_secs),
    )
}

/// Execute a subprocess after `env_clear()`, injecting ONLY the explicit `env` map.
/// Prevents arbitrary host environment variables (such as user flags, `BONUS`, `HOME`,
/// `XDG_*`, or uncontrolled `RUSTFLAGS`/`CARGO_*` overrides) from leaking into deterministic
/// metadata/extraction steps.
pub fn run_with_clean_env_timeout(
    program: &Path,
    args: &[String],
    cwd: Option<&Path>,
    env: &BTreeMap<String, String>,
    timeout_secs: u64,
) -> Result<CommandOutput> {
    run_command_impl(
        program,
        args,
        cwd,
        env,
        true,
        Duration::from_secs(timeout_secs),
    )
}

/// Return the canonical map of all non-temporary host-derived variables retained for isolated
/// `cargo metadata` / `cargo hax` subprocesses. Used BOTH to build the subprocess env AND as an
/// explicit field of `ExtractCacheKeyInput` so every observable retained value is key-bound.
pub fn canonical_retained_cargo_env(
    base_env: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut retained = BTreeMap::new();
    for &key in RETAINED_CARGO_ENV_KEYS {
        if let Some(val) = base_env.get(key) {
            if !val.is_empty() {
                retained.insert(key.to_string(), val.clone());
            }
        }
    }
    if !retained.contains_key("RUSTUP_HOME") {
        if let Some(home) = base_env.get("HOME") {
            let candidate = Path::new(home).join(".rustup");
            if candidate.is_dir() {
                retained.insert(
                    "RUSTUP_HOME".to_string(),
                    candidate.to_string_lossy().into_owned(),
                );
            }
        }
    }
    if let Some(hax_tools) = resolve_hax_tools_dir(base_env) {
        retained.insert(
            "HAX_TOOLS_DIR".to_string(),
            hax_tools.to_string_lossy().into_owned(),
        );
    }
    retained
}

fn resolve_hax_tools_dir(base_env: &BTreeMap<String, String>) -> Option<PathBuf> {
    if let Some(val) = base_env.get("HAX_TOOLS_DIR") {
        let p = PathBuf::from(val);
        if p.is_dir() {
            return Some(p);
        }
    }
    let xdg_cache = base_env.get("XDG_CACHE_HOME")?;
    let candidate = Path::new(xdg_cache).join("hax").join("tools");
    candidate.is_dir().then_some(candidate)
}

/// Build a deterministic, minimal whitelist environment for `cargo metadata` and `cargo hax`
/// subprocesses executed under `env_clear()`.
/// - `HOME`, `XDG_DATA_HOME`, `XDG_CACHE_HOME`, `CARGO_HOME`, `TMPDIR` ALWAYS point to fresh
///   isolated subdirs inside `temp_root` (completely decoupled from host user dirs).
/// - If a `hax/tools` directory is configured, a regular filesystem symlink is created at
///   `<temp_root>/_iso_xdg_cache/hax/tools` (not an OS read-only mount) so `cargo-hax` locates
///   `charon`/`aeneas` without exposing arbitrary host cache directories.
/// - Every remaining non-temp variable (`PATH`, `RUSTUP_HOME`, `RUSTUP_TOOLCHAIN`) comes strictly
///   from `canonical_retained_cargo_env(base_env)` and is bound into `ExtractCacheKeyInput`.
/// - The canonical parent directory of `temp_root` (`isolated_temp_parent`) is also bound into
///   `ExtractCacheKeyInput` so changing host `TMPDIR` never reuses stale cache entries.
pub fn build_isolated_cargo_env(
    base_env: &BTreeMap<String, String>,
    temp_root: &Path,
    target_dir: &Path,
    validated_cfgs: &[String],
) -> Result<BTreeMap<String, String>> {
    let iso_home = temp_root.join("_iso_home");
    let iso_xdg_data = temp_root.join("_iso_xdg_data");
    let iso_xdg_cache = temp_root.join("_iso_xdg_cache");
    let iso_cargo_home = temp_root.join("_iso_cargo_home");
    let iso_tmp = temp_root.join("_iso_tmp");
    for dir in [
        &iso_home,
        &iso_xdg_data,
        &iso_xdg_cache,
        &iso_cargo_home,
        &iso_tmp,
    ] {
        fs::create_dir_all(dir)
            .with_context(|| format!("failed to create isolated env dir {}", dir.display()))?;
    }

    let retained = canonical_retained_cargo_env(base_env);
    if let Some(hax_tools_str) = retained.get("HAX_TOOLS_DIR") {
        link_isolated_hax_tools(&iso_xdg_cache, Path::new(hax_tools_str))?;
    }

    let mut env = BTreeMap::new();
    for &key in RETAINED_CARGO_ENV_KEYS {
        if let Some(val) = retained.get(key) {
            env.insert(key.to_string(), val.clone());
        }
    }
    env.insert("HOME".to_string(), iso_home.to_string_lossy().into_owned());
    env.insert(
        "XDG_DATA_HOME".to_string(),
        iso_xdg_data.to_string_lossy().into_owned(),
    );
    env.insert(
        "XDG_CACHE_HOME".to_string(),
        iso_xdg_cache.to_string_lossy().into_owned(),
    );
    env.insert(
        "CARGO_HOME".to_string(),
        iso_cargo_home.to_string_lossy().into_owned(),
    );
    env.insert("TMPDIR".to_string(), iso_tmp.to_string_lossy().into_owned());
    env.insert(
        "CARGO_TARGET_DIR".to_string(),
        target_dir.to_string_lossy().into_owned(),
    );
    env.insert("CARGO_NET_OFFLINE".to_string(), "true".to_string());
    env.insert("CARGO_BUILD_JOBS".to_string(), "2".to_string());
    env.insert("CARGO_TERM_COLOR".to_string(), "never".to_string());
    env.insert("LC_ALL".to_string(), "C.UTF-8".to_string());
    env.insert("LANG".to_string(), "C.UTF-8".to_string());
    if !validated_cfgs.is_empty() {
        let mut encoded_parts = Vec::with_capacity(validated_cfgs.len() * 2);
        for flag in validated_cfgs {
            encoded_parts.push("--cfg".to_string());
            encoded_parts.push(flag.clone());
        }
        env.insert(
            "CARGO_ENCODED_RUSTFLAGS".to_string(),
            encoded_parts.join("\x1f"),
        );
    }
    Ok(env)
}

#[cfg(unix)]
fn link_isolated_hax_tools(iso_xdg_cache: &Path, hax_tools_src: &Path) -> Result<()> {
    let hax_dir = iso_xdg_cache.join("hax");
    fs::create_dir_all(&hax_dir)
        .with_context(|| format!("failed to create {}", hax_dir.display()))?;
    let link_path = hax_dir.join("tools");
    if let Ok(meta) = fs::symlink_metadata(&link_path) {
        if meta.file_type().is_symlink() {
            if fs::read_link(&link_path).ok().as_deref() == Some(hax_tools_src) {
                return Ok(());
            }
            fs::remove_file(&link_path)?;
        } else {
            bail!(
                "unexpected non-symlink at isolated hax tools path {}",
                link_path.display()
            );
        }
    }
    std::os::unix::fs::symlink(hax_tools_src, &link_path).with_context(|| {
        format!(
            "failed to symlink isolated hax tools {} -> {}",
            link_path.display(),
            hax_tools_src.display()
        )
    })?;
    Ok(())
}

#[cfg(not(unix))]
fn link_isolated_hax_tools(_iso_xdg_cache: &Path, _hax_tools_src: &Path) -> Result<()> {
    Ok(())
}

fn run_command_impl(
    program: &Path,
    args: &[String],
    cwd: Option<&Path>,
    env: &BTreeMap<String, String>,
    clear_env: bool,
    timeout: Duration,
) -> Result<CommandOutput> {
    let mut cmd = Command::new(program);
    if clear_env {
        cmd.env_clear();
    }
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    for (k, v) in env {
        cmd.env(k, v);
    }
    configure_process_group(&mut cmd);

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn `{}`", program.display()))?;

    let stdout_handle = spawn_reader(child.stdout.take());
    let stderr_handle = spawn_reader(child.stderr.take());

    let (exit_code, timed_out) = wait_with_deadline(&mut child, timeout)?;
    let stdout = join_reader(stdout_handle);
    let stderr = join_reader(stderr_handle);

    Ok(CommandOutput {
        exit_code,
        stdout,
        stderr,
        timed_out,
    })
}

#[cfg(unix)]
fn configure_process_group(cmd: &mut Command) {
    use std::os::unix::process::CommandExt;
    cmd.process_group(0);
}

#[cfg(not(unix))]
fn configure_process_group(_cmd: &mut Command) {}

#[cfg(unix)]
fn kill_process_tree(child: &mut Child) {
    let pgid = rustix::process::Pid::from_child(child);
    if !pgid.is_init() {
        let _ = rustix::process::kill_process_group(pgid, rustix::process::Signal::KILL);
    }
    let _ = child.kill();
}

#[cfg(not(unix))]
fn kill_process_tree(child: &mut Child) {
    let _ = child.kill();
}

fn spawn_reader<R: Read + Send + 'static>(pipe: Option<R>) -> thread::JoinHandle<String> {
    spawn_reader_with_limit(pipe, MAX_STREAM_CAPTURE_BYTES)
}

fn spawn_reader_with_limit<R: Read + Send + 'static>(
    pipe: Option<R>,
    max_bytes: usize,
) -> thread::JoinHandle<String> {
    thread::spawn(move || match pipe {
        Some(reader) => read_bounded_to_string(reader, max_bytes),
        None => String::new(),
    })
}

fn read_bounded_to_string<R: Read>(mut reader: R, max_bytes: usize) -> String {
    let mut buf = Vec::new();
    let _ = reader.by_ref().take(max_bytes as u64).read_to_end(&mut buf);
    let dropped_bytes = drain_remaining(&mut reader);
    let mut text = String::from_utf8_lossy(&buf).into_owned();
    if dropped_bytes > 0 {
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&format!(
            "[output truncated: exceeded {max_bytes} byte capture limit; discarded {dropped_bytes} additional bytes]"
        ));
    }
    text
}

fn drain_remaining<R: Read>(reader: &mut R) -> u64 {
    let mut discard = [0u8; 8192];
    let mut dropped: u64 = 0;
    loop {
        match reader.read(&mut discard) {
            Ok(0) => break,
            Ok(n) => dropped = dropped.saturating_add(n as u64),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    dropped
}

fn join_reader(handle: thread::JoinHandle<String>) -> String {
    handle.join().unwrap_or_default()
}

fn wait_with_deadline(child: &mut Child, timeout: Duration) -> Result<(i32, bool)> {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().context("failed to poll child process")? {
            return Ok((status.code().unwrap_or(-1), false));
        }
        if start.elapsed() >= timeout {
            kill_process_tree(child);
            let _ = child.wait();
            return Ok((-1, true));
        }
        thread::sleep(Duration::from_millis(25));
    }
}

pub fn tail_chars(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_string();
    }
    let mut start = text.len() - max_bytes;
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    text[start..].to_string()
}

pub fn require_exit_zero(output: &CommandOutput, label: &str) -> Result<()> {
    if output.timed_out {
        bail!("{label} timed out");
    }
    if output.exit_code != 0 {
        bail!("{label} exited with code {}", output.exit_code);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn bounded_reader_preserves_output_within_limit() {
        let exact = "a".repeat(64);
        let captured = read_bounded_to_string(Cursor::new(exact.as_bytes()), 64);
        assert_eq!(captured, exact);
        assert!(!captured.contains("[output truncated:"));
    }

    #[test]
    fn bounded_reader_caps_and_drains_oversized_stream() {
        let prefix = "hello\n";
        let overflow = "x".repeat(20_000);
        let payload = format!("{prefix}{overflow}");
        let limit = 16;

        let handle = spawn_reader_with_limit(Some(Cursor::new(payload.into_bytes())), limit);
        let captured = join_reader(handle);

        let expected_dropped = prefix.len() + overflow.len() - limit;
        assert!(captured.starts_with("hello\nxxxxxxxxxx"));
        assert!(
            captured.contains(&format!(
                "[output truncated: exceeded {limit} byte capture limit; discarded {expected_dropped} additional bytes]"
            )),
            "captured was: {captured}"
        );
        assert!(captured.len() < limit + 160);
    }

    #[cfg(unix)]
    #[test]
    fn timeout_kills_entire_process_group_including_grandchildren() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("grandchild.pid");
        let script = format!(
            "sleep 60 & echo $! > \"{}.tmp\" && mv \"{}.tmp\" \"{}\" && wait",
            pid_file.display(),
            pid_file.display(),
            pid_file.display()
        );
        let args = vec!["-c".to_string(), script];
        let env = BTreeMap::new();

        let started = Instant::now();
        let out = run_command_impl(
            Path::new("/bin/sh"),
            &args,
            None,
            &env,
            false,
            Duration::from_millis(400),
        )
        .unwrap();
        let elapsed = started.elapsed();

        assert!(out.timed_out, "expected command to time out");
        assert_eq!(out.exit_code, -1);
        assert!(
            elapsed < Duration::from_secs(5),
            "timed-out process tree hung readers for {elapsed:?}"
        );

        let raw_pid: i32 = fs::read_to_string(&pid_file)
            .expect("grandchild pid file should have been written before timeout")
            .trim()
            .parse()
            .expect("valid grandchild pid");
        let grandchild_pid = rustix::process::Pid::from_raw(raw_pid).expect("non-zero pid");

        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if matches!(
                rustix::process::test_kill_process(grandchild_pid),
                Err(rustix::io::Errno::SRCH)
            ) {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        panic!("grandchild process {raw_pid} survived process-group timeout cleanup");
    }
}
