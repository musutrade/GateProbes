use crate::cli::{DoctorArgs, OutputFormat, ToolchainArgs, VerificationMode};
use crate::diagnostics::{DiagnosticStage, RootCauseCategory, StructuredDiagnostic};
use crate::process::run_with_timeout;
use crate::runtime::{
    inspect_and_probe_runtime, HostToolVersions, ResolvedRuntimeConfig, RuntimeBundleInspection,
    RuntimeProbeReport, RuntimeProfile,
};
use anyhow::Result;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

const DOCTOR_TIMEOUT_SECS: u64 = 60;

#[derive(Debug, Clone)]
pub struct ResolvedToolchain {
    pub tools_dir: Option<PathBuf>,
    pub runtime_bundle: Option<PathBuf>,
    pub tool_lock: Option<PathBuf>,
    pub cache_dir: Option<PathBuf>,
    pub cargo: Option<PathBuf>,
    pub rustc: Option<PathBuf>,
    pub cargo_hax: Option<PathBuf>,
    pub charon: Option<PathBuf>,
    pub aeneas: Option<PathBuf>,
    pub lean: Option<PathBuf>,
    pub lake: Option<PathBuf>,
    pub bwrap: Option<PathBuf>,
    pub nanoda: Option<PathBuf>,
    pub env: BTreeMap<String, String>,
    /// Minimal deterministic base env for isolated `cargo metadata` / `cargo hax` subprocesses.
    /// Excludes host `HOME`, `XDG_DATA_HOME`, `XDG_CACHE_HOME`, and arbitrary `PATH` entries.
    pub cargo_env: BTreeMap<String, String>,
    /// Conflicts detected between explicit/probed `cargo`/`rustc` binaries and `RUSTUP_TOOLCHAIN`
    /// or isolated `PATH` resolution. Any entry causes Fail-Closed rejection before extraction.
    pub conflicts: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ToolStatus {
    pub name: String,
    pub found: bool,
    pub path: Option<String>,
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub schema: String,
    pub mode: VerificationMode,
    pub runtime_profile: RuntimeProfile,
    pub healthy: bool,
    pub toolchain_digest_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_lock_sha256: Option<String>,
    pub tools: Vec<ToolStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime: Option<RuntimeProbeReport>,
}

pub fn discover_toolchain(args: &ToolchainArgs) -> ResolvedToolchain {
    let search_dirs = build_search_dirs(args);
    let rustup_home = resolve_rustup_home(args);
    let rustup_tc = env::var("RUSTUP_TOOLCHAIN").ok().filter(|s| !s.is_empty());
    let tc_bin_dir = resolve_rustup_toolchain_bin(rustup_home.as_deref(), rustup_tc.as_deref());

    let cargo = resolve_unified_rust_tool(
        args.cargo.as_deref(),
        "cargo",
        tc_bin_dir.as_deref(),
        &search_dirs,
    );
    let rustc = resolve_unified_rust_tool(
        args.rustc.as_deref(),
        "rustc",
        tc_bin_dir.as_deref(),
        &search_dirs,
    );
    let cargo_hax = resolve_binary(args.cargo_hax.as_deref(), "cargo-hax", &search_dirs);
    let lean = resolve_binary(args.lean.as_deref(), "lean", &search_dirs);
    let lake = resolve_binary(args.lake.as_deref(), "lake", &search_dirs);
    let bwrap = resolve_binary(args.bwrap.as_deref(), "bwrap", &search_dirs);
    let nanoda = resolve_binary(args.nanoda.as_deref(), "nanoda_bin", &search_dirs);

    let env = build_process_env(args, &search_dirs, cargo_hax.as_deref(), bwrap.as_deref());
    let cache_home = env.get("XDG_CACHE_HOME").map(PathBuf::from);
    let aeneas = discover_hax_cached_tool(cache_home.as_deref(), "aeneas", "aeneas")
        .or_else(|| resolve_binary(None, "aeneas", &search_dirs));
    let charon = discover_hax_cached_tool(cache_home.as_deref(), "aeneas", "charon")
        .or_else(|| discover_hax_cached_tool(cache_home.as_deref(), "charon", "charon"))
        .or_else(|| resolve_binary(None, "charon", &search_dirs));
    let (cargo_env, conflicts) = build_isolated_cargo_base_env(
        args,
        &search_dirs,
        rustup_home.as_deref(),
        rustup_tc.as_deref(),
        tc_bin_dir.as_deref(),
        cargo.as_deref(),
        rustc.as_deref(),
        cargo_hax.as_deref(),
        charon.as_deref(),
        aeneas.as_deref(),
        cache_home.as_deref(),
    );

    ResolvedToolchain {
        tools_dir: args.tools_dir.clone(),
        runtime_bundle: args.runtime_bundle.clone(),
        tool_lock: args.tool_lock.clone(),
        cache_dir: args.cache_dir.clone(),
        cargo,
        rustc,
        cargo_hax,
        charon,
        aeneas,
        lean,
        lake,
        bwrap,
        nanoda,
        env,
        cargo_env,
        conflicts,
    }
}

fn resolve_unified_rust_tool(
    explicit: Option<&Path>,
    name: &str,
    tc_bin_dir: Option<&Path>,
    search_dirs: &[PathBuf],
) -> Option<PathBuf> {
    if explicit.is_some() {
        return resolve_binary(explicit, name, search_dirs);
    }
    if let Some(cand) = tc_bin_dir
        .map(|d| d.join(name))
        .filter(|p| is_executable_file(p))
    {
        return Some(cand);
    }
    resolve_binary(None, name, search_dirs)
}

#[allow(clippy::too_many_arguments)]
fn build_isolated_cargo_base_env(
    args: &ToolchainArgs,
    search_dirs: &[PathBuf],
    rustup_home: Option<&Path>,
    rustup_tc: Option<&str>,
    tc_bin_dir: Option<&Path>,
    cargo: Option<&Path>,
    rustc: Option<&Path>,
    cargo_hax: Option<&Path>,
    charon: Option<&Path>,
    aeneas: Option<&Path>,
    cache_home: Option<&Path>,
) -> (BTreeMap<String, String>, Vec<(String, String)>) {
    let mut map = BTreeMap::new();
    let real_rustup = resolve_real_rustup(search_dirs);
    let min_dirs = collect_minimal_cargo_path_dirs(
        cargo_hax,
        cargo,
        rustc,
        real_rustup.as_deref(),
        charon,
        aeneas,
    );
    let conflicts = detect_cargo_rustc_conflicts(
        args,
        cargo,
        rustc,
        rustup_home,
        rustup_tc,
        tc_bin_dir,
        &min_dirs,
    );
    if let Ok(joined) = env::join_paths(&min_dirs) {
        if let Some(s) = joined.to_str() {
            map.insert("PATH".to_string(), s.to_string());
        }
    }
    if let Some(rh) = rustup_home {
        map.insert("RUSTUP_HOME".to_string(), rh.to_string_lossy().into_owned());
    }
    if let Some(tc) = rustup_tc {
        map.insert("RUSTUP_TOOLCHAIN".to_string(), tc.to_string());
    }
    if let Some(tools) = cache_home.map(|c| c.join("hax").join("tools")) {
        if tools.is_dir() {
            map.insert(
                "HAX_TOOLS_DIR".to_string(),
                tools.to_string_lossy().into_owned(),
            );
        }
    }
    (map, conflicts)
}

fn collect_minimal_cargo_path_dirs(
    cargo_hax: Option<&Path>,
    cargo: Option<&Path>,
    rustc: Option<&Path>,
    real_rustup: Option<&Path>,
    charon: Option<&Path>,
    aeneas: Option<&Path>,
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut push_unique = |dir: PathBuf| {
        if dir.is_dir() && !dirs.contains(&dir) {
            dirs.push(dir);
        }
    };
    for bin in [cargo_hax, cargo, rustc, real_rustup, charon, aeneas]
        .into_iter()
        .flatten()
    {
        if let Some(p) = bin.parent() {
            push_unique(p.to_path_buf());
        }
    }
    for sys in ["/usr/local/bin", "/usr/bin", "/bin"] {
        push_unique(PathBuf::from(sys));
    }
    dirs
}

fn detect_cargo_rustc_conflicts(
    args: &ToolchainArgs,
    cargo: Option<&Path>,
    rustc: Option<&Path>,
    rustup_home: Option<&Path>,
    rustup_tc: Option<&str>,
    tc_bin_dir: Option<&Path>,
    min_dirs: &[PathBuf],
) -> Vec<(String, String)> {
    let mut conflicts = Vec::new();
    check_explicit_vs_rustup(
        "cargo",
        args.cargo.as_deref(),
        cargo,
        rustup_home,
        rustup_tc,
        tc_bin_dir,
        &mut conflicts,
    );
    check_explicit_vs_rustup(
        "rustc",
        args.rustc.as_deref(),
        rustc,
        rustup_home,
        rustup_tc,
        tc_bin_dir,
        &mut conflicts,
    );
    check_binary_matches_isolated_path("cargo", cargo, min_dirs, &mut conflicts);
    check_binary_matches_isolated_path("rustc", rustc, min_dirs, &mut conflicts);
    conflicts
}

fn check_explicit_vs_rustup(
    tool_name: &str,
    explicit: Option<&Path>,
    resolved: Option<&Path>,
    rustup_home: Option<&Path>,
    rustup_tc: Option<&str>,
    tc_bin_dir: Option<&Path>,
    conflicts: &mut Vec<(String, String)>,
) {
    if explicit.is_none() {
        return;
    }
    let Some(res_bin) = resolved else {
        return;
    };
    let Some(tc) = rustup_tc else {
        return;
    };
    if let Some(tc_dir) = tc_bin_dir {
        let tc_bin = tc_dir.join(tool_name);
        if is_executable_file(&tc_bin) && !same_canonical_path(res_bin, &tc_bin) {
            conflicts.push((
                tool_name.to_string(),
                format!(
                    "explicit `--{tool_name}` ({}) conflicts with RUSTUP_TOOLCHAIN=`{tc}` binary ({})",
                    res_bin.display(),
                    tc_bin.display()
                ),
            ));
        }
    } else if rustup_home.is_some() {
        conflicts.push((
            tool_name.to_string(),
            format!(
                "explicit `--{tool_name}` ({}) cannot be reconciled with unresolved RUSTUP_TOOLCHAIN=`{tc}`",
                res_bin.display()
            ),
        ));
    }
}

fn check_binary_matches_isolated_path(
    tool_name: &str,
    resolved: Option<&Path>,
    min_dirs: &[PathBuf],
    conflicts: &mut Vec<(String, String)>,
) {
    let Some(res_bin) = resolved else {
        return;
    };
    let Some(path_bin) = resolve_binary(None, tool_name, min_dirs) else {
        return;
    };
    if !same_canonical_path(res_bin, &path_bin) {
        conflicts.push((
            tool_name.to_string(),
            format!(
                "resolved `{tool_name}` ({}) conflicts with isolated PATH executable ({})",
                res_bin.display(),
                path_bin.display()
            ),
        ));
    }
}

fn same_canonical_path(a: &Path, b: &Path) -> bool {
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => a == b,
    }
}

#[cfg(test)]
pub(crate) fn evaluate_cargo_rustc_conflicts_for_test(
    args: &ToolchainArgs,
    rustup_home: Option<&Path>,
    rustup_tc: Option<&str>,
) -> Vec<(String, String)> {
    let search_dirs = build_search_dirs(args);
    let tc_bin_dir = resolve_rustup_toolchain_bin(rustup_home, rustup_tc);
    let cargo = resolve_unified_rust_tool(
        args.cargo.as_deref(),
        "cargo",
        tc_bin_dir.as_deref(),
        &search_dirs,
    );
    let rustc = resolve_unified_rust_tool(
        args.rustc.as_deref(),
        "rustc",
        tc_bin_dir.as_deref(),
        &search_dirs,
    );
    let real_rustup = resolve_real_rustup(&search_dirs);
    let min_dirs = collect_minimal_cargo_path_dirs(
        None,
        cargo.as_deref(),
        rustc.as_deref(),
        real_rustup.as_deref(),
        None,
        None,
    );
    detect_cargo_rustc_conflicts(
        args,
        cargo.as_deref(),
        rustc.as_deref(),
        rustup_home,
        rustup_tc,
        tc_bin_dir.as_deref(),
        &min_dirs,
    )
}

fn resolve_rustup_toolchain_bin(
    rustup_home: Option<&Path>,
    rustup_tc: Option<&str>,
) -> Option<PathBuf> {
    let tc_root = rustup_home?.join("toolchains");
    let prefix = rustup_tc?;
    let exact = tc_root.join(prefix).join("bin");
    if exact.join("cargo").is_file() && exact.join("rustc").is_file() {
        return Some(exact);
    }
    let mut matches: Vec<PathBuf> = fs::read_dir(&tc_root)
        .ok()?
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let ok = name == prefix || name.starts_with(&format!("{prefix}-"));
            let bin = e.path().join("bin");
            (ok && is_executable_file(&bin.join("cargo")) && is_executable_file(&bin.join("rustc")))
                .then_some(bin)
        })
        .collect();
    matches.sort();
    (matches.len() == 1).then(|| matches.remove(0))
}

fn resolve_real_rustup(search_dirs: &[PathBuf]) -> Option<PathBuf> {
    let mut fallback: Option<PathBuf> = None;
    for dir in search_dirs {
        let cand = dir.join("rustup");
        if !is_executable_file(&cand) {
            continue;
        }
        if !is_script_wrapper(&cand) {
            return Some(cand);
        }
        if fallback.is_none() {
            fallback = Some(cand);
        }
    }
    fallback
}

fn is_script_wrapper(path: &Path) -> bool {
    let Ok(mut f) = fs::File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 2];
    f.read_exact(&mut magic).is_ok() && magic == *b"#!"
}

fn discover_hax_cached_tool(
    cache_home: Option<&Path>,
    subdir: &str,
    bin_name: &str,
) -> Option<PathBuf> {
    let root = cache_home?.join("hax/tools").join(subdir);
    let entries = fs::read_dir(&root).ok()?;
    let mut found: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path().join(bin_name))
        .filter(|p| is_executable_file(p))
        .collect();
    found.sort();
    found.pop()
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
    bwrap: Option<&Path>,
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
    insert_xdg_data_and_rustup_env(args, &mut map);
    if let Some(bwrap_path) = bwrap {
        if args.bwrap.is_some() {
            map.insert(
                "COMPARATOR_BWRAP".to_string(),
                bwrap_path.to_string_lossy().into_owned(),
            );
        }
    }
    map.insert("CARGO_BUILD_JOBS".to_string(), "2".to_string());
    map
}

fn insert_xdg_data_and_rustup_env(args: &ToolchainArgs, map: &mut BTreeMap<String, String>) {
    if let Some(root) = &args.tools_dir {
        let data = root.join("data");
        if data.is_dir() && env::var_os("XDG_DATA_HOME").is_none() {
            map.insert(
                "XDG_DATA_HOME".to_string(),
                data.to_string_lossy().into_owned(),
            );
        }
    }
    if let Some(s) = env::var_os("XDG_DATA_HOME").and_then(|v| v.into_string().ok()) {
        map.entry("XDG_DATA_HOME".to_string()).or_insert(s);
    }
    if let Some(home) = env::var_os("HOME").and_then(|v| v.into_string().ok()) {
        if !home.is_empty() {
            map.insert("HOME".to_string(), home);
        }
    }
    if let Some(rustup_home) = resolve_rustup_home(args) {
        map.insert(
            "RUSTUP_HOME".to_string(),
            rustup_home.to_string_lossy().into_owned(),
        );
    }
    if let Ok(tc) = env::var("RUSTUP_TOOLCHAIN") {
        if !tc.is_empty() {
            map.insert("RUSTUP_TOOLCHAIN".to_string(), tc);
        }
    }
}

fn resolve_rustup_home(args: &ToolchainArgs) -> Option<PathBuf> {
    if let Some(val) = env::var_os("RUSTUP_HOME") {
        let p = PathBuf::from(val);
        if !p.as_os_str().is_empty() {
            return Some(p);
        }
    }
    if let Some(root) = &args.tools_dir {
        let bundled = root.join("rustup");
        if bundled.is_dir() {
            return Some(bundled);
        }
    }
    env::var_os("HOME")
        .map(PathBuf::from)
        .map(|h| h.join(".rustup"))
        .filter(|p| p.is_dir())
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
    run_doctor_for_mode(toolchain, VerificationMode::Lightweight)
}

pub fn run_doctor_for_mode(toolchain: &ResolvedToolchain, mode: VerificationMode) -> DoctorReport {
    run_doctor_for_profile(toolchain, mode, &ResolvedRuntimeConfig::default())
}

pub fn run_doctor_for_profile(
    toolchain: &ResolvedToolchain,
    mode: VerificationMode,
    runtime_cfg: &ResolvedRuntimeConfig,
) -> DoctorReport {
    let (report, _) = run_doctor_with_inspection(toolchain, mode, runtime_cfg);
    report
}

pub fn run_doctor_with_inspection(
    toolchain: &ResolvedToolchain,
    mode: VerificationMode,
    runtime_cfg: &ResolvedRuntimeConfig,
) -> (DoctorReport, RuntimeBundleInspection) {
    let mut effective_rt = runtime_cfg.clone();
    if effective_rt.bundle_dir.is_none() {
        effective_rt.bundle_dir = toolchain.runtime_bundle.clone();
    }
    if effective_rt.tool_lock_path.is_none() {
        if let Some(ref p) = toolchain.tool_lock {
            effective_rt.tool_lock_path = Some(p.clone());
            effective_rt.tool_lock_sha256 = sha256_file_opt(p);
        }
    }

    let mut tools = vec![
        probe_tool("cargo", toolchain.cargo.as_deref(), &toolchain.cargo_env),
        probe_tool("rustc", toolchain.rustc.as_deref(), &toolchain.cargo_env),
        probe_tool("cargo-hax", toolchain.cargo_hax.as_deref(), &toolchain.env),
        probe_tool_with_arg(
            "charon",
            toolchain.charon.as_deref(),
            "version",
            &toolchain.env,
        ),
        probe_tool_with_arg(
            "aeneas",
            toolchain.aeneas.as_deref(),
            "-version",
            &toolchain.env,
        ),
        probe_tool("lean", toolchain.lean.as_deref(), &toolchain.env),
    ];
    if mode.is_strict_or_higher() || effective_rt.profile == RuntimeProfile::AeneasCore {
        tools.push(probe_tool(
            "lake",
            toolchain.lake.as_deref(),
            &toolchain.env,
        ));
        tools.push(probe_bwrap(toolchain.bwrap.as_deref(), &toolchain.env));
    }
    if mode == VerificationMode::Critical
        || (effective_rt.tool_lock_path.is_some() && toolchain.nanoda.is_some())
    {
        tools.push(probe_nanoda(toolchain.nanoda.as_deref(), &toolchain.env));
    }

    let host_versions = HostToolVersions {
        lean_version: tools
            .iter()
            .find(|t| t.name == "lean")
            .and_then(|t| t.version.as_deref()),
        lake_version: tools
            .iter()
            .find(|t| t.name == "lake")
            .and_then(|t| t.version.as_deref()),
    };
    let mut inspection = inspect_and_probe_runtime(
        &effective_rt,
        toolchain.lean.as_deref(),
        toolchain.bwrap.as_deref(),
        &toolchain.env,
        toolchain.tools_dir.as_deref(),
        &host_versions,
        mode,
        &tools,
    );
    apply_toolchain_conflicts(&mut tools, &toolchain.conflicts, &mut inspection);

    let tools_ok = tools.iter().all(|t| t.found && t.error.is_none());
    let healthy = tools_ok && inspection.report.healthy && toolchain.conflicts.is_empty();
    let toolchain_digest_sha256 = compute_toolchain_digest(&tools);

    let report = DoctorReport {
        schema: "gateprobes-rust-lean-doctor/v1".to_string(),
        mode,
        runtime_profile: effective_rt.profile,
        healthy,
        toolchain_digest_sha256,
        tool_lock_sha256: effective_rt.tool_lock_sha256,
        tools,
        runtime: Some(inspection.report.clone()),
    };
    (report, inspection)
}

fn apply_toolchain_conflicts(
    tools: &mut [ToolStatus],
    conflicts: &[(String, String)],
    inspection: &mut RuntimeBundleInspection,
) {
    for (tool_name, reason) in conflicts {
        if let Some(status) = tools.iter_mut().find(|t| &t.name == tool_name) {
            status.error = Some(match &status.error {
                Some(prev) => format!("{prev}; {reason}"),
                None => reason.clone(),
            });
        }
        inspection.report.errors.push(reason.clone());
        inspection.report.diagnostics.push(StructuredDiagnostic {
            stage: DiagnosticStage::Preflight,
            category: RootCauseCategory::RuntimeDigestMismatch,
            message: reason.clone(),
            span: None,
            exit_code: None,
            symbol: Some(tool_name.clone()),
        });
        inspection.report.healthy = false;
    }
}

fn compute_toolchain_digest(tools: &[ToolStatus]) -> String {
    let mut hasher = Sha256::new();
    for tool in tools {
        hasher.update(tool.name.as_bytes());
        hasher.update(b"=");
        hasher.update(tool.version.as_deref().unwrap_or("<missing>").as_bytes());
        hasher.update(b"|");
        hasher.update(tool.sha256.as_deref().unwrap_or("<none>").as_bytes());
        hasher.update(b"\n");
    }
    format!("{:x}", hasher.finalize())
}

fn sha256_file_opt(path: &Path) -> Option<String> {
    let mut file = fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(format!("{:x}", hasher.finalize()))
}

fn probe_tool(name: &str, path: Option<&Path>, env: &BTreeMap<String, String>) -> ToolStatus {
    probe_tool_with_arg(name, path, "--version", env)
}

fn probe_tool_with_arg(
    name: &str,
    path: Option<&Path>,
    flag: &str,
    env: &BTreeMap<String, String>,
) -> ToolStatus {
    let Some(bin) = path else {
        return missing_tool(name);
    };

    let version_arg = vec![flag.to_string()];
    match run_with_timeout(bin, &version_arg, None, env, DOCTOR_TIMEOUT_SECS) {
        Ok(out) if !out.timed_out && out.exit_code == 0 => ToolStatus {
            name: name.to_string(),
            found: true,
            path: Some(bin.display().to_string()),
            version: Some(normalize_version(&out.combined())),
            sha256: sha256_file_opt(bin),
            error: None,
        },
        Ok(out) => failed_probe(name, bin, flag, out.exit_code, &out.combined()),
        Err(err) => spawn_error_probe(name, bin, &err.to_string()),
    }
}

fn probe_bwrap(path: Option<&Path>, env: &BTreeMap<String, String>) -> ToolStatus {
    let status = probe_tool("bwrap", path, env);
    if !status.found || status.error.is_some() {
        return status;
    }
    let Some(bin) = path else {
        return status;
    };
    let args = vec![
        "--ro-bind".to_string(),
        "/".to_string(),
        "/".to_string(),
        "--unshare-net".to_string(),
        "--".to_string(),
        "true".to_string(),
    ];
    match run_with_timeout(bin, &args, None, env, DOCTOR_TIMEOUT_SECS) {
        Ok(out) if !out.timed_out && out.exit_code == 0 => status,
        Ok(out) => ToolStatus {
            error: Some(format!(
                "bwrap sandbox smoke test failed (exit {}): {}",
                out.exit_code,
                out.combined()
            )),
            ..status
        },
        Err(err) => ToolStatus {
            error: Some(format!("bwrap sandbox smoke test error: {err}")),
            ..status
        },
    }
}

fn probe_nanoda(path: Option<&Path>, env: &BTreeMap<String, String>) -> ToolStatus {
    let Some(bin) = path else {
        return missing_tool("nanoda_bin");
    };
    let args = vec!["--help".to_string()];
    match run_with_timeout(bin, &args, None, env, DOCTOR_TIMEOUT_SECS) {
        Ok(out) if !out.timed_out && out.exit_code == 0 => {
            let first = out
                .combined()
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .unwrap_or("nanoda_bin")
                .to_string();
            ToolStatus {
                name: "nanoda_bin".to_string(),
                found: true,
                path: Some(bin.display().to_string()),
                version: Some(first),
                sha256: sha256_file_opt(bin),
                error: None,
            }
        }
        Ok(out) => failed_probe("nanoda_bin", bin, "--help", out.exit_code, &out.combined()),
        Err(err) => spawn_error_probe("nanoda_bin", bin, &err.to_string()),
    }
}

fn missing_tool(name: &str) -> ToolStatus {
    ToolStatus {
        name: name.to_string(),
        found: false,
        path: None,
        version: None,
        sha256: None,
        error: Some(format!("`{name}` not found on PATH or --tools-dir")),
    }
}

fn failed_probe(name: &str, bin: &Path, flag: &str, code: i32, output: &str) -> ToolStatus {
    ToolStatus {
        name: name.to_string(),
        found: true,
        path: Some(bin.display().to_string()),
        version: None,
        sha256: None,
        error: Some(format!("`{name} {flag}` failed (exit {code}): {output}")),
    }
}

fn spawn_error_probe(name: &str, bin: &Path, err: &str) -> ToolStatus {
    ToolStatus {
        name: name.to_string(),
        found: false,
        path: Some(bin.display().to_string()),
        version: None,
        sha256: None,
        error: Some(err.to_string()),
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
    fn discovers_lean_versioned_subdir_in_tools_dir() {
        let dir = tempdir().unwrap();
        let lean_bin = dir.path().join("lean-4.36.0-linux/bin");
        fs::create_dir_all(&lean_bin).unwrap();
        let cache = dir.path().join("cache/hax");
        fs::create_dir_all(&cache).unwrap();

        let lean_exe = lean_bin.join("lean");
        let lake_exe = lean_bin.join("lake");
        let nanoda_exe = lean_bin.join("nanoda_bin");
        let hax_exe = dir.path().join("cargo-hax");
        for exe in [&lean_exe, &lake_exe, &nanoda_exe, &hax_exe] {
            fs::write(exe, "#!/bin/sh\necho ok\n").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(exe, fs::Permissions::from_mode(0o755)).unwrap();
            }
        }

        let args = ToolchainArgs {
            tools_dir: Some(dir.path().to_path_buf()),
            ..ToolchainArgs::default()
        };
        let resolved = discover_toolchain(&args);
        assert_eq!(resolved.lean.as_deref(), Some(lean_exe.as_path()));
        assert_eq!(resolved.lake.as_deref(), Some(lake_exe.as_path()));
        assert_eq!(resolved.nanoda.as_deref(), Some(nanoda_exe.as_path()));
        assert_eq!(resolved.cargo_hax.as_deref(), Some(hax_exe.as_path()));
        assert_eq!(
            resolved.env.get("XDG_CACHE_HOME").map(String::as_str),
            Some(dir.path().join("cache").to_str().unwrap())
        );
    }

    #[test]
    fn normalize_hax_cache_accepts_either_parent_or_hax_leaf() {
        let dir = tempdir().unwrap();
        let hax_leaf = dir.path().join("hax");
        fs::create_dir_all(&hax_leaf).unwrap();
        assert_eq!(normalize_hax_cache_home(dir.path()), dir.path());
        assert_eq!(normalize_hax_cache_home(&hax_leaf), dir.path());
    }
}
