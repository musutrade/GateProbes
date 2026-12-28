use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const ISOLATED_CARGO_ENV_WHITELIST: &[&str] = &[
    "PATH",
    "HOME",
    "RUSTUP_HOME",
    "RUSTUP_TOOLCHAIN",
    "XDG_CACHE_HOME",
    "XDG_DATA_HOME",
];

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
    run_command_impl(program, args, cwd, env, false, timeout_secs)
}

/// Execute a subprocess after `env_clear()`, injecting ONLY the explicit `env` map.
/// Prevents arbitrary host environment variables (such as user flags, `BONUS`, or
/// uncontrolled `RUSTFLAGS`/`CARGO_*` overrides) from leaking into deterministic
/// metadata/extraction steps.
pub fn run_with_clean_env_timeout(
    program: &Path,
    args: &[String],
    cwd: Option<&Path>,
    env: &BTreeMap<String, String>,
    timeout_secs: u64,
) -> Result<CommandOutput> {
    run_command_impl(program, args, cwd, env, true, timeout_secs)
}

/// Build a deterministic, minimal whitelist environment for `cargo metadata` and `cargo hax`
/// subprocesses executed under `env_clear()`. Never hashes or records the host environment.
pub fn build_isolated_cargo_env(
    base_env: &BTreeMap<String, String>,
    temp_root: &Path,
    target_dir: &Path,
    validated_cfgs: &[String],
) -> Result<BTreeMap<String, String>> {
    let iso_home = temp_root.join("_iso_home");
    let iso_cargo_home = temp_root.join("_iso_cargo_home");
    let iso_tmp = temp_root.join("_iso_tmp");
    for dir in [&iso_home, &iso_cargo_home, &iso_tmp] {
        fs::create_dir_all(dir)
            .with_context(|| format!("failed to create isolated env dir {}", dir.display()))?;
    }

    let mut env = BTreeMap::new();
    for &key in ISOLATED_CARGO_ENV_WHITELIST {
        if let Some(val) = base_env.get(key) {
            env.insert(key.to_string(), val.clone());
        }
    }
    if !env.contains_key("RUSTUP_HOME") {
        if let Some(home) = base_env.get("HOME") {
            let candidate = Path::new(home).join(".rustup");
            if candidate.is_dir() {
                env.insert(
                    "RUSTUP_HOME".to_string(),
                    candidate.to_string_lossy().into_owned(),
                );
            }
        }
    }
    if !env.contains_key("HOME") {
        env.insert("HOME".to_string(), iso_home.to_string_lossy().into_owned());
    }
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

fn run_command_impl(
    program: &Path,
    args: &[String],
    cwd: Option<&Path>,
    env: &BTreeMap<String, String>,
    clear_env: bool,
    timeout_secs: u64,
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

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn `{}`", program.display()))?;

    let stdout_handle = spawn_reader(child.stdout.take());
    let stderr_handle = spawn_reader(child.stderr.take());

    let (exit_code, timed_out) = wait_with_deadline(&mut child, Duration::from_secs(timeout_secs))?;
    let stdout = join_reader(stdout_handle);
    let stderr = join_reader(stderr_handle);

    Ok(CommandOutput {
        exit_code,
        stdout,
        stderr,
        timed_out,
    })
}

fn spawn_reader<R: Read + Send + 'static>(pipe: Option<R>) -> thread::JoinHandle<String> {
    thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut reader) = pipe {
            let _ = reader.read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    })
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
            let _ = child.kill();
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
