use crate::cli::{DoctorArgs, OutputFormat, ToolchainArgs};
use crate::process::run_with_timeout;
use anyhow::Result;
use serde::Serialize;
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

const DOCTOR_TIMEOUT_SECS: u64 = 15;

#[derive(Debug, Clone)]
pub struct ResolvedToolchain {
    pub cargo: Option<PathBuf>,
    pub rustc: Option<PathBuf>,
    pub cargo_hax: Option<PathBuf>,
    pub lean: Option<PathBuf>,
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ToolStatus {
    pub name: String,
    pub found: bool,
    pub path: Option<String>,
    pub version: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub schema: String,
    pub healthy: bool,
    pub tools: Vec<ToolStatus>,
}

pub fn discover_toolchain(args: &ToolchainArgs) -> ResolvedToolchain {
    let search_dirs = build_search_dirs(args);
    let cargo = resolve_binary(args.cargo.as_deref(), "cargo", &search_dirs);
    let rustc = resolve_binary(args.rustc.as_deref(), "rustc", &search_dirs);
    let cargo_hax = resolve_binary(args.cargo_hax.as_deref(), "cargo-hax", &search_dirs);
    let lean = resolve_binary(args.lean.as_deref(), "lean", &search_dirs);

    let env = build_process_env(args, &search_dirs, cargo_hax.as_deref());
    ResolvedToolchain {
        cargo,
        rustc,
        cargo_hax,
        lean,
        env,
    }
}

fn build_search_dirs(args: &ToolchainArgs) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(root) = &args.tools_dir {
        collect_tools_dir_bins(root, &mut dirs);
    }
    if let Some(path_os) = env::var_os("PATH") {
        dirs.extend(env::split_paths(&path_os));
    }
    dirs
}

fn collect_tools_dir_bins(root: &Path, dirs: &mut Vec<PathBuf>) {
    if !root.is_dir() {
        return;
    }
    dirs.push(root.to_path_buf());
    let bin = root.join("bin");
    if bin.is_dir() {
        dirs.push(bin);
    }
    let mut lean_bins = find_lean_subdirs(root);
    lean_bins.sort();
    lean_bins.reverse();
    dirs.extend(lean_bins);
}

fn find_lean_subdirs(root: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(root) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.starts_with("lean") {
            let bin = entry.path().join("bin");
            if bin.is_dir() {
                found.push(bin);
            }
        }
    }
    found
}

fn resolve_binary(explicit: Option<&Path>, name: &str, search_dirs: &[PathBuf]) -> Option<PathBuf> {
    if let Some(path) = explicit {
        return is_executable_file(path).then(|| path.to_path_buf());
    }
    for dir in search_dirs {
        let candidate = dir.join(name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path)
        .map(|meta| meta.is_file() && (meta.permissions().mode() & 0o111 != 0))
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}

fn build_process_env(
    args: &ToolchainArgs,
    search_dirs: &[PathBuf],
    cargo_hax: Option<&Path>,
) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if let Ok(joined) = env::join_paths(search_dirs) {
        if let Some(path_str) = joined.to_str() {
            map.insert("PATH".to_string(), path_str.to_string());
        }
    }
    if let Some(cache_home) = resolve_xdg_cache_home(args, cargo_hax) {
        map.insert(
            "XDG_CACHE_HOME".to_string(),
            cache_home.to_string_lossy().into_owned(),
        );
    }
    if let Some(root) = &args.tools_dir {
        let data = root.join("data");
        if data.is_dir() && env::var_os("XDG_DATA_HOME").is_none() {
            map.insert(
                "XDG_DATA_HOME".to_string(),
                data.to_string_lossy().into_owned(),
            );
        }
    }
    if env::var_os("CARGO_BUILD_JOBS").is_none() {
        map.insert("CARGO_BUILD_JOBS".to_string(), "2".to_string());
    }
    map
}

fn resolve_xdg_cache_home(args: &ToolchainArgs, cargo_hax: Option<&Path>) -> Option<PathBuf> {
    if let Some(dir) = &args.hax_cache_dir {
        return Some(normalize_hax_cache_home(dir));
    }
    if let Some(root) = &args.tools_dir {
        let cache = root.join("cache");
        if cache.is_dir() {
            return Some(cache);
        }
    }
    if let Some(hax_bin) = cargo_hax {
        if let Some(parent) = hax_bin.parent() {
            let sibling_cache = parent.join("cache");
            if sibling_cache.join("hax").is_dir() && !existing_xdg_has_hax() {
                return Some(sibling_cache);
            }
        }
    }
    None
}

fn normalize_hax_cache_home(dir: &Path) -> PathBuf {
    if dir.join("hax").is_dir() {
        return dir.to_path_buf();
    }
    if dir.file_name().and_then(|n| n.to_str()) == Some("hax") {
        if let Some(parent) = dir.parent() {
            return parent.to_path_buf();
        }
    }
    dir.to_path_buf()
}

fn existing_xdg_has_hax() -> bool {
    env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .map(|p| p.join("hax").is_dir())
        .unwrap_or(false)
}

pub fn run_doctor(toolchain: &ResolvedToolchain) -> DoctorReport {
    let entries = [
        ("cargo", toolchain.cargo.as_deref()),
        ("rustc", toolchain.rustc.as_deref()),
        ("cargo-hax", toolchain.cargo_hax.as_deref()),
        ("lean", toolchain.lean.as_deref()),
    ];
    let tools: Vec<ToolStatus> = entries
        .iter()
        .map(|(name, path)| probe_tool(name, *path, &toolchain.env))
        .collect();
    let healthy = tools.iter().all(|t| t.found && t.error.is_none());

    DoctorReport {
        schema: "gateprobes-rust-lean-doctor/v1".to_string(),
        healthy,
        tools,
    }
}

fn probe_tool(name: &str, path: Option<&Path>, env: &BTreeMap<String, String>) -> ToolStatus {
    let Some(bin) = path else {
        return ToolStatus {
            name: name.to_string(),
            found: false,
            path: None,
            version: None,
            error: Some(format!("`{name}` not found on PATH or --tools-dir")),
        };
    };

    let version_arg = vec!["--version".to_string()];
    match run_with_timeout(bin, &version_arg, None, env, DOCTOR_TIMEOUT_SECS) {
        Ok(out) if !out.timed_out && out.exit_code == 0 => ToolStatus {
            name: name.to_string(),
            found: true,
            path: Some(bin.display().to_string()),
            version: Some(normalize_version(&out.combined())),
            error: None,
        },
        Ok(out) => ToolStatus {
            name: name.to_string(),
            found: true,
            path: Some(bin.display().to_string()),
            version: None,
            error: Some(format!(
                "`{name} --version` failed (exit {}): {}",
                out.exit_code,
                out.combined()
            )),
        },
        Err(err) => ToolStatus {
            name: name.to_string(),
            found: false,
            path: Some(bin.display().to_string()),
            version: None,
            error: Some(err.to_string()),
        },
    }
}

fn normalize_version(raw: &str) -> String {
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn format_doctor_report(report: &DoctorReport, args: &DoctorArgs) -> Result<String> {
    match args.format {
        OutputFormat::Json => Ok(serde_json::to_string_pretty(report)?),
        OutputFormat::Text => Ok(render_doctor_text(report)),
    }
}

fn render_doctor_text(report: &DoctorReport) -> String {
    let mut lines = Vec::new();
    for tool in &report.tools {
        if tool.found && tool.error.is_none() {
            lines.push(format!(
                "[OK]   {:<10} {} ({})",
                tool.name,
                tool.version.as_deref().unwrap_or("unknown"),
                tool.path.as_deref().unwrap_or("")
            ));
        } else {
            lines.push(format!(
                "[FAIL] {:<10} {}",
                tool.name,
                tool.error.as_deref().unwrap_or("missing")
            ));
        }
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn normalizes_hax_cache_home_whether_parent_or_hax_subdir() {
        let dir = tempdir().unwrap();
        let hax = dir.path().join("hax");
        fs::create_dir_all(&hax).unwrap();
        assert_eq!(normalize_hax_cache_home(dir.path()), dir.path());
        assert_eq!(normalize_hax_cache_home(&hax), dir.path());
    }

    #[test]
    fn collects_lean_versioned_bin_subdir_from_tools_dir() {
        let dir = tempdir().unwrap();
        let lean_bin = dir.path().join("lean-4.36.0-linux").join("bin");
        fs::create_dir_all(&lean_bin).unwrap();
        let mut dirs = Vec::new();
        collect_tools_dir_bins(dir.path(), &mut dirs);
        assert!(dirs.contains(&dir.path().to_path_buf()));
        assert!(dirs.contains(&lean_bin));
    }

    #[test]
    fn missing_explicit_tool_fails_doctor() {
        let toolchain = ResolvedToolchain {
            cargo: None,
            rustc: None,
            cargo_hax: None,
            lean: None,
            env: BTreeMap::new(),
        };
        let report = run_doctor(&toolchain);
        assert!(!report.healthy);
        assert_eq!(report.tools.len(), 4);
        assert!(report.tools.iter().all(|t| !t.found));
    }
}
