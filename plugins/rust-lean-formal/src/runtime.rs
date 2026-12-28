use crate::diagnostics::{
    classify_lean_diagnostics, DiagnosticStage, RootCauseCategory, StructuredDiagnostic,
};
use crate::extract::DEFAULT_PRELUDE;
use anyhow::{bail, Context, Result};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

pub const RUNTIME_MANIFEST_SCHEMA: &str = "gateprobes-lean-runtime/v1";

pub const AENEAS_CORE_PRELUDE: &str = "\
import Aeneas
import CoreModels
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow Error
open Std.Do
";

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, ValueEnum, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeProfile {
    #[default]
    #[value(name = "minimal_prelude", alias = "minimal-prelude")]
    MinimalPrelude,
    #[value(name = "aeneas_core", alias = "aeneas-core")]
    AeneasCore,
}

impl RuntimeProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MinimalPrelude => "minimal_prelude",
            Self::AeneasCore => "aeneas_core",
        }
    }

    pub fn default_required_modules(self) -> Vec<String> {
        match self {
            Self::MinimalPrelude => vec!["Std".to_string()],
            Self::AeneasCore => vec!["Aeneas".to_string(), "CoreModels".to_string()],
        }
    }

    pub fn builtin_prelude(self) -> &'static str {
        match self {
            Self::MinimalPrelude => DEFAULT_PRELUDE,
            Self::AeneasCore => AENEAS_CORE_PRELUDE,
        }
    }
}

impl fmt::Display for RuntimeProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeConfig {
    pub profile: Option<RuntimeProfile>,
    pub bundle_dir: Option<PathBuf>,
    pub manifest: Option<PathBuf>,
    pub manifest_sha256: Option<String>,
    pub bundle_sha256: Option<String>,
    pub lean_version: Option<String>,
    pub aeneas_version: Option<String>,
    pub hax_lean_version: Option<String>,
    #[serde(default)]
    pub required_modules: Vec<String>,
    #[serde(default)]
    pub required_packages: Vec<String>,
    #[serde(default)]
    pub required_symbols: Vec<String>,
    pub tool_lock: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedRuntimeConfig {
    pub profile: RuntimeProfile,
    pub bundle_dir: Option<PathBuf>,
    pub manifest_path: Option<PathBuf>,
    pub pinned_manifest_sha256: Option<String>,
    pub pinned_bundle_sha256: Option<String>,
    pub pinned_lean_version: Option<String>,
    pub pinned_aeneas_version: Option<String>,
    pub pinned_hax_lean_version: Option<String>,
    pub required_modules: Vec<String>,
    pub required_packages: Vec<String>,
    pub required_symbols: Vec<String>,
    pub tool_lock_path: Option<PathBuf>,
    pub tool_lock_sha256: Option<String>,
}

impl Default for ResolvedRuntimeConfig {
    fn default() -> Self {
        Self::for_profile(RuntimeProfile::MinimalPrelude)
    }
}

impl ResolvedRuntimeConfig {
    pub fn for_profile(profile: RuntimeProfile) -> Self {
        Self {
            profile,
            bundle_dir: None,
            manifest_path: None,
            pinned_manifest_sha256: None,
            pinned_bundle_sha256: None,
            pinned_lean_version: None,
            pinned_aeneas_version: None,
            pinned_hax_lean_version: None,
            required_modules: profile.default_required_modules(),
            required_packages: Vec::new(),
            required_symbols: Vec::new(),
            tool_lock_path: None,
            tool_lock_sha256: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct FrozenToolPin {
    version: String,
    #[serde(default)]
    commit: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct FrozenPackagePin {
    #[allow(dead_code)]
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    rev: Option<String>,
    #[serde(default)]
    version: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct FrozenRuntimeManifest {
    schema: String,
    profile: RuntimeProfile,
    lib_dir: String,
    lean: FrozenToolPin,
    lake: FrozenToolPin,
    packages: BTreeMap<String, FrozenPackagePin>,
    files_sha256: String,
    bundle_sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuntimeProbeReport {
    pub profile: RuntimeProfile,
    pub healthy: bool,
    pub offline_only: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_schema: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_file_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_digest_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lean_toolchain: Option<String>,
    #[serde(default)]
    pub declared_packages: BTreeMap<String, String>,
    #[serde(default)]
    pub missing_packages: Vec<String>,
    #[serde(default)]
    pub missing_modules: Vec<String>,
    #[serde(default)]
    pub probed_modules: BTreeMap<String, bool>,
    #[serde(default)]
    pub probed_symbols: BTreeMap<String, bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub import_probe_exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub import_probe_diagnostic: Option<String>,
    #[serde(default)]
    pub errors: Vec<String>,
    #[serde(default)]
    pub diagnostics: Vec<StructuredDiagnostic>,
}

#[derive(Debug, Clone)]
pub struct DiscoveredPackageDir {
    pub name: String,
    pub src_dir: PathBuf,
    pub config_file: String,
    pub manifest_file: String,
    pub inherited: bool,
    pub lib_lean_dir: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct RuntimeBundleInspection {
    pub report: RuntimeProbeReport,
    pub lean_path_entries: Vec<PathBuf>,
    pub package_dirs: Vec<DiscoveredPackageDir>,
    pub flat_lib_dir: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct StagedLakePackage {
    pub name: String,
    pub rel_dir: String,
    pub config_file: String,
    pub manifest_file: String,
    pub inherited: bool,
}

#[derive(Debug, Clone, Default)]
pub struct HostToolVersions<'a> {
    pub lean_version: Option<&'a str>,
    pub lake_version: Option<&'a str>,
}

pub fn resolve_runtime_config(
    base_dir: &Path,
    lean_profile: Option<RuntimeProfile>,
    raw: &RuntimeConfig,
    cli_profile: Option<RuntimeProfile>,
    cli_bundle: Option<&Path>,
) -> Result<ResolvedRuntimeConfig> {
    if let (Some(a), Some(b)) = (lean_profile, raw.profile) {
        if a != b {
            bail!(
                "conflicting runtime profiles: `[lean].runtime_profile = \"{a}\"` vs `[runtime].profile = \"{b}\"`"
            );
        }
    }
    let configured_profile = lean_profile.or(raw.profile).unwrap_or_default();
    let profile = cli_profile.unwrap_or(configured_profile);
    let bundle_dir = resolve_bundle_override(base_dir, raw.bundle_dir.as_deref(), cli_bundle);
    let manifest_path = raw
        .manifest
        .as_deref()
        .map(|p| resolve_relative(base_dir, p));
    let (tool_lock_path, tool_lock_sha256) = resolve_tool_lock(base_dir, raw.tool_lock.as_deref())?;
    let required_modules = if raw.required_modules.is_empty() {
        profile.default_required_modules()
    } else {
        raw.required_modules.clone()
    };

    Ok(ResolvedRuntimeConfig {
        profile,
        bundle_dir,
        manifest_path,
        pinned_manifest_sha256: raw.manifest_sha256.clone(),
        pinned_bundle_sha256: raw.bundle_sha256.clone(),
        pinned_lean_version: raw.lean_version.clone(),
        pinned_aeneas_version: raw.aeneas_version.clone(),
        pinned_hax_lean_version: raw.hax_lean_version.clone(),
        required_modules,
        required_packages: raw.required_packages.clone(),
        required_symbols: raw.required_symbols.clone(),
        tool_lock_path,
        tool_lock_sha256,
    })
}

fn resolve_bundle_override(
    base_dir: &Path,
    cfg_dir: Option<&Path>,
    cli_dir: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(p) = cli_dir {
        return Some(p.to_path_buf());
    }
    cfg_dir.map(|p| resolve_relative(base_dir, p))
}

fn resolve_tool_lock(
    base_dir: &Path,
    rel: Option<&Path>,
) -> Result<(Option<PathBuf>, Option<String>)> {
    let Some(path) = rel else {
        return Ok((None, None));
    };
    let abs = resolve_relative(base_dir, path);
    let bytes = fs::read(&abs)
        .with_context(|| format!("failed to read runtime tool_lock {}", abs.display()))?;
    Ok((Some(abs), Some(sha256_bytes(&bytes))))
}

fn resolve_relative(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

/// Inspect and actively probe the requested runtime profile strictly offline.
/// Supports the frozen `gateprobes-lean-runtime/v1` bundle layout (`runtime-manifest.json` +
/// `files.sha256` + `lib/lean` + `manifests`) as well as diagnosing legacy incomplete Aeneas
/// backend directories fail-closed. Never falls back from `aeneas_core` to `minimal_prelude`.
pub fn inspect_and_probe_runtime(
    cfg: &ResolvedRuntimeConfig,
    lean_bin: Option<&Path>,
    env_map: &BTreeMap<String, String>,
    tools_dir: Option<&Path>,
    host_versions: &HostToolVersions<'_>,
) -> RuntimeBundleInspection {
    match cfg.profile {
        RuntimeProfile::MinimalPrelude => inspect_minimal_prelude(cfg, lean_bin, env_map),
        RuntimeProfile::AeneasCore => {
            inspect_aeneas_core(cfg, lean_bin, env_map, tools_dir, host_versions)
        }
    }
}

fn inspect_minimal_prelude(
    cfg: &ResolvedRuntimeConfig,
    lean_bin: Option<&Path>,
    env_map: &BTreeMap<String, String>,
) -> RuntimeBundleInspection {
    let start = Instant::now();
    let bundle_sha = sha256_bytes(DEFAULT_PRELUDE.as_bytes());
    let digest_ms = start.elapsed().as_millis() as u64;
    let mut errors = Vec::new();
    let mut diagnostics = Vec::new();

    if let Some(expected) = &cfg.pinned_bundle_sha256 {
        if expected != &bundle_sha {
            let msg = format!(
                "minimal_prelude bundle SHA-256 mismatch: expected `{expected}`, computed `{bundle_sha}`"
            );
            diagnostics.push(runtime_diag(
                RootCauseCategory::RuntimeDigestMismatch,
                msg.clone(),
                None,
            ));
            errors.push(msg);
        }
    }

    let probe = run_lean_import_and_symbol_probe(
        lean_bin,
        env_map,
        &[],
        &cfg.required_modules,
        &cfg.required_symbols,
        Some(DEFAULT_PRELUDE),
    );
    merge_probe_into_errors(&probe, &mut errors, &mut diagnostics);

    let report = RuntimeProbeReport {
        profile: RuntimeProfile::MinimalPrelude,
        healthy: errors.is_empty(),
        offline_only: true,
        manifest_schema: None,
        bundle_dir: None,
        manifest_path: None,
        manifest_sha256: None,
        bundle_sha256: Some(bundle_sha),
        verified_file_count: None,
        bundle_digest_ms: Some(digest_ms),
        lean_toolchain: None,
        declared_packages: BTreeMap::new(),
        missing_packages: Vec::new(),
        missing_modules: Vec::new(),
        probed_modules: probe.probed_modules,
        probed_symbols: probe.probed_symbols,
        import_probe_exit_code: probe.exit_code,
        import_probe_diagnostic: probe.diagnostic,
        errors,
        diagnostics,
    };

    RuntimeBundleInspection {
        report,
        lean_path_entries: Vec::new(),
        package_dirs: Vec::new(),
        flat_lib_dir: None,
    }
}

fn inspect_aeneas_core(
    cfg: &ResolvedRuntimeConfig,
    lean_bin: Option<&Path>,
    env_map: &BTreeMap<String, String>,
    tools_dir: Option<&Path>,
    host_versions: &HostToolVersions<'_>,
) -> RuntimeBundleInspection {
    let mut errors = Vec::new();
    let mut diagnostics = Vec::new();
    let bundle_dir = discover_aeneas_bundle_dir(cfg, env_map, tools_dir);

    let Some(root) = bundle_dir else {
        let msg = "offline `aeneas_core` runtime bundle not found; pass `--runtime-bundle` / `RUST_LEAN_RUNTIME_DIR` or configure `[runtime].bundle_dir` (refusing fallback to minimal_prelude)".to_string();
        diagnostics.push(runtime_diag(
            RootCauseCategory::RuntimeBundleIncomplete,
            msg.clone(),
            None,
        ));
        errors.push(msg);
        return empty_failed_inspection(RuntimeProfile::AeneasCore, errors, diagnostics);
    };

    let frozen_manifest = cfg
        .manifest_path
        .clone()
        .unwrap_or_else(|| root.join("runtime-manifest.json"));
    if frozen_manifest.is_file() {
        return inspect_frozen_v1_bundle(
            cfg,
            &root,
            &frozen_manifest,
            lean_bin,
            env_map,
            host_versions,
        );
    }

    inspect_legacy_lake_bundle(cfg, &root, lean_bin, env_map)
}

fn inspect_frozen_v1_bundle(
    cfg: &ResolvedRuntimeConfig,
    root: &Path,
    manifest_path: &Path,
    lean_bin: Option<&Path>,
    env_map: &BTreeMap<String, String>,
    host_versions: &HostToolVersions<'_>,
) -> RuntimeBundleInspection {
    let mut errors = Vec::new();
    let mut diagnostics = Vec::new();

    let (manifest_sha, parsed) =
        parse_frozen_manifest(manifest_path, &mut errors, &mut diagnostics);
    let Some(manifest) = parsed else {
        return failed_v1_inspection(root, manifest_path, manifest_sha, errors, diagnostics);
    };

    validate_frozen_manifest_fields(&manifest, host_versions, &mut errors, &mut diagnostics);

    let declared_packages: BTreeMap<String, String> = manifest
        .packages
        .iter()
        .map(|(k, v)| (k.clone(), format_pkg_pin(v)))
        .collect();
    let missing_packages =
        find_missing_declared_packages(&manifest.packages, &cfg.required_packages);
    record_missing_packages(&missing_packages, &mut errors, &mut diagnostics);

    let lib_dir = validate_safe_rel_path(&manifest.lib_dir)
        .map(|rel| root.join(rel))
        .unwrap_or_else(|| root.join("lib/lean"));
    let start = Instant::now();
    let (actual_bundle_sha, verified_files) = verify_files_sha256_index(
        root,
        &manifest.files_sha256,
        &manifest.lib_dir,
        &manifest.bundle_sha256,
        &mut errors,
        &mut diagnostics,
    );
    let digest_ms = start.elapsed().as_millis() as u64;

    verify_v1_pins(
        cfg,
        manifest_sha.as_deref(),
        actual_bundle_sha.as_deref(),
        &manifest,
        &mut errors,
        &mut diagnostics,
    );

    let lean_path_entries = if lib_dir.is_dir() {
        vec![lib_dir.clone()]
    } else {
        Vec::new()
    };
    let missing_modules = find_missing_module_oleans(&cfg.required_modules, &lean_path_entries);
    record_missing_modules(&missing_modules, &mut errors, &mut diagnostics);

    let probe = run_lean_import_and_symbol_probe(
        lean_bin,
        env_map,
        &lean_path_entries,
        &cfg.required_modules,
        &cfg.required_symbols,
        None,
    );
    merge_probe_into_errors(&probe, &mut errors, &mut diagnostics);

    let report = RuntimeProbeReport {
        profile: RuntimeProfile::AeneasCore,
        healthy: errors.is_empty(),
        offline_only: true,
        manifest_schema: Some(manifest.schema),
        bundle_dir: Some(root.display().to_string()),
        manifest_path: Some(manifest_path.display().to_string()),
        manifest_sha256: manifest_sha,
        bundle_sha256: actual_bundle_sha.or(Some(manifest.bundle_sha256)),
        verified_file_count: Some(verified_files),
        bundle_digest_ms: Some(digest_ms),
        lean_toolchain: Some(manifest.lean.version),
        declared_packages,
        missing_packages,
        missing_modules,
        probed_modules: probe.probed_modules,
        probed_symbols: probe.probed_symbols,
        import_probe_exit_code: probe.exit_code,
        import_probe_diagnostic: probe.diagnostic,
        errors,
        diagnostics,
    };

    RuntimeBundleInspection {
        report,
        lean_path_entries,
        package_dirs: Vec::new(),
        flat_lib_dir: lib_dir.is_dir().then_some(lib_dir),
    }
}

fn parse_frozen_manifest(
    manifest_path: &Path,
    errors: &mut Vec<String>,
    diagnostics: &mut Vec<StructuredDiagnostic>,
) -> (Option<String>, Option<FrozenRuntimeManifest>) {
    let Ok(bytes) = fs::read(manifest_path) else {
        let msg = format!(
            "failed to read runtime manifest at {}",
            manifest_path.display()
        );
        diagnostics.push(runtime_diag(
            RootCauseCategory::RuntimeBundleIncomplete,
            msg.clone(),
            None,
        ));
        errors.push(msg);
        return (None, None);
    };
    let sha = sha256_bytes(&bytes);
    match serde_json::from_slice::<FrozenRuntimeManifest>(&bytes) {
        Ok(parsed) => (Some(sha), Some(parsed)),
        Err(err) => {
            let msg = format!(
                "malformed runtime-manifest.json at {}: {err}",
                manifest_path.display()
            );
            diagnostics.push(runtime_diag(
                RootCauseCategory::RuntimeBundleIncomplete,
                msg.clone(),
                None,
            ));
            errors.push(msg);
            (Some(sha), None)
        }
    }
}

fn failed_v1_inspection(
    root: &Path,
    manifest_path: &Path,
    manifest_sha: Option<String>,
    errors: Vec<String>,
    diagnostics: Vec<StructuredDiagnostic>,
) -> RuntimeBundleInspection {
    RuntimeBundleInspection {
        report: RuntimeProbeReport {
            profile: RuntimeProfile::AeneasCore,
            healthy: false,
            offline_only: true,
            manifest_schema: None,
            bundle_dir: Some(root.display().to_string()),
            manifest_path: Some(manifest_path.display().to_string()),
            manifest_sha256: manifest_sha,
            bundle_sha256: None,
            verified_file_count: None,
            bundle_digest_ms: None,
            lean_toolchain: None,
            declared_packages: BTreeMap::new(),
            missing_packages: Vec::new(),
            missing_modules: Vec::new(),
            probed_modules: BTreeMap::new(),
            probed_symbols: BTreeMap::new(),
            import_probe_exit_code: None,
            import_probe_diagnostic: None,
            errors,
            diagnostics,
        },
        lean_path_entries: Vec::new(),
        package_dirs: Vec::new(),
        flat_lib_dir: None,
    }
}

fn validate_frozen_manifest_fields(
    manifest: &FrozenRuntimeManifest,
    host_versions: &HostToolVersions<'_>,
    errors: &mut Vec<String>,
    diagnostics: &mut Vec<StructuredDiagnostic>,
) {
    if manifest.schema != RUNTIME_MANIFEST_SCHEMA {
        push_runtime_error(
            RootCauseCategory::RuntimeBundleIncomplete,
            format!(
                "unsupported runtime manifest schema `{}` (expected `{RUNTIME_MANIFEST_SCHEMA}`)",
                manifest.schema
            ),
            errors,
            diagnostics,
        );
    }
    if manifest.profile != RuntimeProfile::AeneasCore {
        push_runtime_error(
            RootCauseCategory::RuntimeBundleIncomplete,
            format!(
                "runtime manifest profile `{}` does not match `aeneas_core`",
                manifest.profile
            ),
            errors,
            diagnostics,
        );
    }
    if validate_safe_rel_path(&manifest.lib_dir).is_none() {
        push_runtime_error(
            RootCauseCategory::RuntimeBundleIncomplete,
            format!(
                "unsafe `lib_dir` path `{}` in runtime manifest",
                manifest.lib_dir
            ),
            errors,
            diagnostics,
        );
    }
    if validate_safe_rel_path(&manifest.files_sha256).is_none() {
        push_runtime_error(
            RootCauseCategory::RuntimeBundleIncomplete,
            format!(
                "unsafe `files_sha256` path `{}` in runtime manifest",
                manifest.files_sha256
            ),
            errors,
            diagnostics,
        );
    }
    check_host_tool_pin(
        "lean",
        &manifest.lean,
        host_versions.lean_version,
        errors,
        diagnostics,
    );
    check_host_tool_pin(
        "lake",
        &manifest.lake,
        host_versions.lake_version,
        errors,
        diagnostics,
    );
}

fn check_host_tool_pin(
    name: &str,
    pin: &FrozenToolPin,
    host_ver: Option<&str>,
    errors: &mut Vec<String>,
    diagnostics: &mut Vec<StructuredDiagnostic>,
) {
    let Some(actual) = host_ver else {
        return;
    };
    if !pin.version.is_empty() && !actual.contains(&pin.version) {
        push_runtime_error(
            RootCauseCategory::RuntimeDigestMismatch,
            format!(
                "runtime manifest requires `{name}` version `{}`, but host reports `{actual}`",
                pin.version
            ),
            errors,
            diagnostics,
        );
    }
    if let Some(commit) = pin.commit.as_deref().filter(|c| !c.is_empty()) {
        let short_matches = commit.len() >= 7 && actual.contains(&format!("+{}", &commit[..7]));
        if !actual.contains(commit) && !short_matches {
            push_runtime_error(
                RootCauseCategory::RuntimeDigestMismatch,
                format!(
                    "runtime manifest requires `{name}` commit `{commit}`, but host reports `{actual}`"
                ),
                errors,
                diagnostics,
            );
        }
    }
}

fn find_missing_declared_packages(
    packages: &BTreeMap<String, FrozenPackagePin>,
    extra_required: &[String],
) -> Vec<String> {
    let mut missing = Vec::new();
    for req in extra_required {
        if !packages.contains_key(req) {
            missing.push(req.clone());
        }
    }
    missing.sort();
    missing.dedup();
    missing
}

fn format_pkg_pin(pin: &FrozenPackagePin) -> String {
    let ver = pin.version.as_deref().unwrap_or("");
    let rev = pin.rev.as_deref().unwrap_or("");
    match (ver.is_empty(), rev.is_empty()) {
        (false, false) => format!("{ver}@{rev}"),
        (false, true) => ver.to_string(),
        (true, false) => rev.to_string(),
        (true, true) => "unknown".to_string(),
    }
}

/// Strictly verify `files.sha256`:
/// - `bundle_sha256 == sha256(files.sha256)`
/// - LF lines of `<64-hex>  <rel_path>`, byte-order sorted, excluding `runtime-manifest.json` & `files.sha256`
/// - Every listed file is a non-symlink regular file under `lib_dir` or `manifests` with matching SHA-256
/// - No symlinks and no unregistered extra files exist under `lib_dir` or `manifests`.
fn verify_files_sha256_index(
    root: &Path,
    index_rel: &str,
    lib_dir_rel: &str,
    expected_bundle_sha: &str,
    errors: &mut Vec<String>,
    diagnostics: &mut Vec<StructuredDiagnostic>,
) -> (Option<String>, usize) {
    let Some(safe_index) = validate_safe_rel_path(index_rel) else {
        return (None, 0);
    };
    let index_path = root.join(&safe_index);
    if is_symlink_path(&index_path) {
        push_runtime_error(
            RootCauseCategory::RuntimeDigestMismatch,
            format!("refusing symlink index file `{index_rel}`"),
            errors,
            diagnostics,
        );
        return (None, 0);
    }
    let Ok(raw_bytes) = fs::read(&index_path) else {
        push_runtime_error(
            RootCauseCategory::RuntimeBundleIncomplete,
            format!("missing runtime file index at {}", index_path.display()),
            errors,
            diagnostics,
        );
        return (None, 0);
    };

    let actual_bundle_sha = sha256_bytes(&raw_bytes);
    if !is_lowercase_sha256_hex(expected_bundle_sha) || actual_bundle_sha != expected_bundle_sha {
        push_runtime_error(
            RootCauseCategory::RuntimeDigestMismatch,
            format!(
                "runtime bundle_sha256 mismatch: manifest declares `{expected_bundle_sha}`, sha256({index_rel}) is `{actual_bundle_sha}`"
            ),
            errors,
            diagnostics,
        );
    }

    let entries = parse_files_sha256_lines(&raw_bytes, index_rel, lib_dir_rel, errors, diagnostics);
    let verified_count =
        verify_indexed_files_on_disk(root, lib_dir_rel, &entries, errors, diagnostics);
    (Some(actual_bundle_sha), verified_count)
}

fn parse_files_sha256_lines(
    raw_bytes: &[u8],
    index_rel: &str,
    lib_dir_rel: &str,
    errors: &mut Vec<String>,
    diagnostics: &mut Vec<StructuredDiagnostic>,
) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Ok(text) = std::str::from_utf8(raw_bytes) else {
        push_runtime_error(
            RootCauseCategory::RuntimeBundleIncomplete,
            format!("`{index_rel}` is not valid UTF-8"),
            errors,
            diagnostics,
        );
        return map;
    };
    if text.contains('\r') || (!text.is_empty() && !text.ends_with('\n')) {
        push_runtime_error(
            RootCauseCategory::RuntimeBundleIncomplete,
            format!("`{index_rel}` must use LF line endings with a trailing LF"),
            errors,
            diagnostics,
        );
    }

    let body = text.strip_suffix('\n').unwrap_or(text);
    if body.is_empty() {
        return map;
    }

    let lib_prefix = format!("{}/", lib_dir_rel.trim_end_matches('/'));
    let mut prev_path: Option<String> = None;

    for (idx, line) in body.split('\n').enumerate() {
        let Some((hex, rel)) = split_sha256_index_line(line) else {
            push_runtime_error(
                RootCauseCategory::RuntimeBundleIncomplete,
                format!(
                    "malformed entry at `{index_rel}` line {} (expected `<64-hex>  <path>`)",
                    idx + 1
                ),
                errors,
                diagnostics,
            );
            continue;
        };
        validate_index_entry(
            rel,
            hex,
            index_rel,
            &lib_prefix,
            &mut prev_path,
            &mut map,
            errors,
            diagnostics,
        );
    }
    map
}

fn split_sha256_index_line(line: &str) -> Option<(&str, &str)> {
    let (hex, rel) = line.split_once("  ")?;
    if !is_lowercase_sha256_hex(hex) || rel.is_empty() {
        return None;
    }
    Some((hex, rel))
}

#[allow(clippy::too_many_arguments)]
fn validate_index_entry(
    rel: &str,
    hex: &str,
    index_rel: &str,
    lib_prefix: &str,
    prev_path: &mut Option<String>,
    map: &mut BTreeMap<String, String>,
    errors: &mut Vec<String>,
    diagnostics: &mut Vec<StructuredDiagnostic>,
) {
    if rel == "runtime-manifest.json" || rel == index_rel {
        push_runtime_error(
            RootCauseCategory::RuntimeBundleIncomplete,
            format!("`{index_rel}` must not include self/manifest entry `{rel}`"),
            errors,
            diagnostics,
        );
        return;
    }
    if validate_safe_rel_path(rel).is_none()
        || (!rel.starts_with(lib_prefix) && !rel.starts_with("manifests/"))
    {
        push_runtime_error(
            RootCauseCategory::RuntimeBundleIncomplete,
            format!("`{index_rel}` contains out-of-scope or unsafe path `{rel}`"),
            errors,
            diagnostics,
        );
        return;
    }
    if let Some(prev) = prev_path.as_deref() {
        if rel.as_bytes() <= prev.as_bytes() {
            push_runtime_error(
                RootCauseCategory::RuntimeBundleIncomplete,
                format!("`{index_rel}` is not strictly sorted in byte order at `{rel}` (after `{prev}`)"),
                errors,
                diagnostics,
            );
        }
    }
    *prev_path = Some(rel.to_string());
    map.insert(rel.to_string(), hex.to_string());
}

fn verify_indexed_files_on_disk(
    root: &Path,
    lib_dir_rel: &str,
    expected: &BTreeMap<String, String>,
    errors: &mut Vec<String>,
    diagnostics: &mut Vec<StructuredDiagnostic>,
) -> usize {
    let mut disk_files = BTreeSet::new();
    for subdir in [lib_dir_rel.trim_end_matches('/'), "manifests"] {
        let dir_path = root.join(subdir);
        if dir_path.exists() {
            walk_verified_tree(root, &dir_path, &mut disk_files, errors, diagnostics);
        } else {
            push_runtime_error(
                RootCauseCategory::RuntimeBundleIncomplete,
                format!("runtime bundle is missing required directory `{subdir}`"),
                errors,
                diagnostics,
            );
        }
    }

    for disk_rel in &disk_files {
        if !expected.contains_key(disk_rel) {
            push_runtime_error(
                RootCauseCategory::RuntimeDigestMismatch,
                format!("unregistered extra file `{disk_rel}` found in frozen runtime bundle"),
                errors,
                diagnostics,
            );
        }
    }

    let mut to_hash: Vec<(&str, &str)> = Vec::new();
    for (rel, expected_hex) in expected {
        if !disk_files.contains(rel) {
            push_runtime_error(
                RootCauseCategory::RuntimeBundleIncomplete,
                format!("indexed runtime file `{rel}` is missing on disk"),
                errors,
                diagnostics,
            );
        } else {
            to_hash.push((rel.as_str(), expected_hex.as_str()));
        }
    }

    hash_indexed_files_parallel(root, &to_hash, errors, diagnostics)
}

fn hash_indexed_files_parallel(
    root: &Path,
    items: &[(&str, &str)],
    errors: &mut Vec<String>,
    diagnostics: &mut Vec<StructuredDiagnostic>,
) -> usize {
    if items.is_empty() {
        return 0;
    }
    let workers = std::thread::available_parallelism()
        .map(|n| n.get().min(8))
        .unwrap_or(4)
        .min(items.len());
    let chunk_size = items.len().div_ceil(workers);

    let results: Vec<(usize, Vec<(RootCauseCategory, String)>)> = std::thread::scope(|s| {
        let mut handles = Vec::new();
        for chunk in items.chunks(chunk_size) {
            handles.push(s.spawn(move || hash_chunk(root, chunk)));
        }
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_default())
            .collect()
    });

    let mut verified = 0usize;
    for (ok_cnt, chunk_errs) in results {
        verified += ok_cnt;
        for (cat, msg) in chunk_errs {
            push_runtime_error(cat, msg, errors, diagnostics);
        }
    }
    verified
}

fn hash_chunk(root: &Path, chunk: &[(&str, &str)]) -> (usize, Vec<(RootCauseCategory, String)>) {
    let mut verified = 0usize;
    let mut errs = Vec::new();
    for (rel, expected_hex) in chunk {
        match sha256_file_streaming(&root.join(rel)) {
            Ok(actual) if actual == *expected_hex => verified += 1,
            Ok(actual) => errs.push((
                RootCauseCategory::RuntimeDigestMismatch,
                format!(
                    "tampered runtime file `{rel}`: expected SHA-256 `{expected_hex}`, actual `{actual}`"
                ),
            )),
            Err(err) => errs.push((
                RootCauseCategory::RuntimeBundleIncomplete,
                format!("failed to hash runtime file `{rel}`: {err}"),
            )),
        }
    }
    (verified, errs)
}

fn walk_verified_tree(
    root: &Path,
    cur: &Path,
    out: &mut BTreeSet<String>,
    errors: &mut Vec<String>,
    diagnostics: &mut Vec<StructuredDiagnostic>,
) {
    let Ok(meta) = fs::symlink_metadata(cur) else {
        return;
    };
    if meta.file_type().is_symlink() {
        let rel = cur.strip_prefix(root).unwrap_or(cur).display();
        push_runtime_error(
            RootCauseCategory::RuntimeDigestMismatch,
            format!("symlink `{rel}` is forbidden inside frozen runtime bundle"),
            errors,
            diagnostics,
        );
        return;
    }
    if meta.is_file() {
        let rel = cur
            .strip_prefix(root)
            .unwrap_or(cur)
            .to_string_lossy()
            .replace('\\', "/");
        out.insert(rel);
        return;
    }
    if let Ok(entries) = fs::read_dir(cur) {
        for entry in entries.flatten() {
            walk_verified_tree(root, &entry.path(), out, errors, diagnostics);
        }
    }
}

fn verify_v1_pins(
    cfg: &ResolvedRuntimeConfig,
    actual_manifest_sha: Option<&str>,
    actual_bundle_sha: Option<&str>,
    manifest: &FrozenRuntimeManifest,
    errors: &mut Vec<String>,
    diagnostics: &mut Vec<StructuredDiagnostic>,
) {
    check_pin(
        "runtime manifest_sha256",
        cfg.pinned_manifest_sha256.as_deref(),
        actual_manifest_sha,
        errors,
        diagnostics,
    );
    check_pin(
        "runtime bundle_sha256",
        cfg.pinned_bundle_sha256.as_deref(),
        actual_bundle_sha,
        errors,
        diagnostics,
    );
    check_version_contains(
        "runtime lean_version",
        cfg.pinned_lean_version.as_deref(),
        Some(&manifest.lean.version),
        errors,
        diagnostics,
    );
    let aeneas_str = manifest.packages.get("aeneas").map(format_pkg_pin);
    check_version_contains(
        "runtime aeneas_version",
        cfg.pinned_aeneas_version.as_deref(),
        aeneas_str.as_deref(),
        errors,
        diagnostics,
    );
    let hax_str = manifest
        .packages
        .get("hax-lean")
        .or_else(|| manifest.packages.get("CoreModels"))
        .map(format_pkg_pin);
    check_version_contains(
        "runtime hax_lean_version",
        cfg.pinned_hax_lean_version.as_deref(),
        hax_str.as_deref(),
        errors,
        diagnostics,
    );
}

fn inspect_legacy_lake_bundle(
    cfg: &ResolvedRuntimeConfig,
    root: &Path,
    lean_bin: Option<&Path>,
    env_map: &BTreeMap<String, String>,
) -> RuntimeBundleInspection {
    let mut errors = Vec::new();
    let mut diagnostics = Vec::new();
    let manifest_path = root.join("lake-manifest.json");
    let (manifest_sha, declared_packages, manifest_entries) =
        read_lake_manifest(&manifest_path, &mut errors, &mut diagnostics);
    let lean_toolchain = fs::read_to_string(root.join("lean-toolchain"))
        .ok()
        .map(|s| s.trim().to_string());

    let (package_dirs, missing_packages) =
        locate_offline_packages(root, &manifest_entries, &cfg.required_packages);
    record_missing_packages(&missing_packages, &mut errors, &mut diagnostics);

    let lean_path_entries = collect_bundle_lean_paths(root, &package_dirs);
    let missing_modules = find_missing_module_oleans(&cfg.required_modules, &lean_path_entries);
    record_missing_modules(&missing_modules, &mut errors, &mut diagnostics);

    let start = Instant::now();
    let bundle_sha = compute_bundle_digest_once(root, &manifest_path, &lean_path_entries);
    let digest_ms = start.elapsed().as_millis() as u64;

    verify_legacy_pins(
        cfg,
        manifest_sha.as_deref(),
        bundle_sha.as_deref(),
        lean_toolchain.as_deref(),
        &declared_packages,
        root,
        &mut errors,
        &mut diagnostics,
    );

    let probe = run_lean_import_and_symbol_probe(
        lean_bin,
        env_map,
        &lean_path_entries,
        &cfg.required_modules,
        &cfg.required_symbols,
        None,
    );
    merge_probe_into_errors(&probe, &mut errors, &mut diagnostics);

    let report = RuntimeProbeReport {
        profile: RuntimeProfile::AeneasCore,
        healthy: errors.is_empty(),
        offline_only: true,
        manifest_schema: None,
        bundle_dir: Some(root.display().to_string()),
        manifest_path: manifest_path
            .is_file()
            .then(|| manifest_path.display().to_string()),
        manifest_sha256: manifest_sha,
        bundle_sha256: bundle_sha,
        verified_file_count: None,
        bundle_digest_ms: Some(digest_ms),
        lean_toolchain,
        declared_packages,
        missing_packages,
        missing_modules,
        probed_modules: probe.probed_modules,
        probed_symbols: probe.probed_symbols,
        import_probe_exit_code: probe.exit_code,
        import_probe_diagnostic: probe.diagnostic,
        errors,
        diagnostics,
    };

    RuntimeBundleInspection {
        report,
        lean_path_entries,
        package_dirs,
        flat_lib_dir: None,
    }
}

fn empty_failed_inspection(
    profile: RuntimeProfile,
    errors: Vec<String>,
    diagnostics: Vec<StructuredDiagnostic>,
) -> RuntimeBundleInspection {
    RuntimeBundleInspection {
        report: RuntimeProbeReport {
            profile,
            healthy: false,
            offline_only: true,
            manifest_schema: None,
            bundle_dir: None,
            manifest_path: None,
            manifest_sha256: None,
            bundle_sha256: None,
            verified_file_count: None,
            bundle_digest_ms: None,
            lean_toolchain: None,
            declared_packages: BTreeMap::new(),
            missing_packages: Vec::new(),
            missing_modules: Vec::new(),
            probed_modules: BTreeMap::new(),
            probed_symbols: BTreeMap::new(),
            import_probe_exit_code: None,
            import_probe_diagnostic: None,
            errors,
            diagnostics,
        },
        lean_path_entries: Vec::new(),
        package_dirs: Vec::new(),
        flat_lib_dir: None,
    }
}

fn discover_aeneas_bundle_dir(
    cfg: &ResolvedRuntimeConfig,
    env_map: &BTreeMap<String, String>,
    tools_dir: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(dir) = &cfg.bundle_dir {
        return dir.is_dir().then(|| dir.clone());
    }
    if let Ok(env_dir) = env::var("RUST_LEAN_RUNTIME_DIR") {
        let p = PathBuf::from(env_dir);
        if p.is_dir() {
            return Some(p);
        }
    }
    if let Some(root) = tools_dir {
        let explicit = root.join("runtime/aeneas_core");
        if explicit.is_dir() {
            return Some(explicit);
        }
    }
    let cache_home = env_map
        .get("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|| tools_dir.map(|t| t.join("cache")))?;
    find_aeneas_backend_dir(&cache_home.join("hax/tools/aeneas"))
}

fn find_aeneas_backend_dir(aeneas_tools: &Path) -> Option<PathBuf> {
    let entries = fs::read_dir(aeneas_tools).ok()?;
    let mut dirs: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path().join("backends/lean"))
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    dirs.pop()
}

fn validate_safe_rel_path(rel: &str) -> Option<PathBuf> {
    if rel.is_empty() || rel.starts_with('/') || rel.contains('\\') {
        return None;
    }
    let path = Path::new(rel);
    for comp in path.components() {
        if !matches!(comp, Component::Normal(_)) {
            return None;
        }
    }
    Some(path.to_path_buf())
}

fn is_lowercase_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_symlink_path(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

fn push_runtime_error(
    category: RootCauseCategory,
    message: String,
    errors: &mut Vec<String>,
    diagnostics: &mut Vec<StructuredDiagnostic>,
) {
    diagnostics.push(runtime_diag(category, message.clone(), None));
    errors.push(message);
}

struct ManifestPkgEntry {
    name: String,
    rev_or_dir: String,
    config_file: String,
    manifest_file: String,
    inherited: bool,
    explicit_dir: Option<String>,
}

fn read_lake_manifest(
    manifest_path: &Path,
    errors: &mut Vec<String>,
    diagnostics: &mut Vec<StructuredDiagnostic>,
) -> (
    Option<String>,
    BTreeMap<String, String>,
    Vec<ManifestPkgEntry>,
) {
    let Ok(bytes) = fs::read(manifest_path) else {
        push_runtime_error(
            RootCauseCategory::RuntimeBundleIncomplete,
            format!(
                "missing frozen runtime manifest (`runtime-manifest.json` or `lake-manifest.json`) at {}",
                manifest_path.display()
            ),
            errors,
            diagnostics,
        );
        return (None, BTreeMap::new(), Vec::new());
    };
    let sha = sha256_bytes(&bytes);
    let Ok(parsed) = serde_json::from_slice::<Value>(&bytes) else {
        push_runtime_error(
            RootCauseCategory::RuntimeBundleIncomplete,
            format!(
                "malformed Lake manifest JSON at {}",
                manifest_path.display()
            ),
            errors,
            diagnostics,
        );
        return (Some(sha), BTreeMap::new(), Vec::new());
    };
    let mut declared = BTreeMap::new();
    let mut entries = Vec::new();
    if let Some(pkgs) = parsed.get("packages").and_then(Value::as_array) {
        for pkg in pkgs {
            if let Some(entry) = parse_manifest_pkg(pkg) {
                declared.insert(entry.name.clone(), entry.rev_or_dir.clone());
                entries.push(entry);
            }
        }
    }
    (Some(sha), declared, entries)
}

fn parse_manifest_pkg(pkg: &Value) -> Option<ManifestPkgEntry> {
    let name = pkg.get("name").and_then(Value::as_str)?.to_string();
    let rev_or_dir = pkg
        .get("rev")
        .or_else(|| pkg.get("dir"))
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_string();
    let config_file = pkg
        .get("configFile")
        .and_then(Value::as_str)
        .unwrap_or("lakefile.toml")
        .to_string();
    let manifest_file = pkg
        .get("manifestFile")
        .and_then(Value::as_str)
        .unwrap_or("lake-manifest.json")
        .to_string();
    let inherited = pkg
        .get("inherited")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let explicit_dir = pkg.get("dir").and_then(Value::as_str).map(str::to_string);
    Some(ManifestPkgEntry {
        name,
        rev_or_dir,
        config_file,
        manifest_file,
        inherited,
        explicit_dir,
    })
}

fn locate_offline_packages(
    bundle_root: &Path,
    manifest_entries: &[ManifestPkgEntry],
    extra_required: &[String],
) -> (Vec<DiscoveredPackageDir>, Vec<String>) {
    let mut found = Vec::new();
    let mut missing = Vec::new();
    let mut seen_names = BTreeSet::new();

    if let Some(root_pkg) = inspect_package_dir(
        bundle_root,
        "aeneas",
        infer_lake_config_file(bundle_root),
        "lake-manifest.json",
        false,
    ) {
        seen_names.insert("aeneas".to_string());
        found.push(root_pkg);
    }

    for entry in manifest_entries {
        seen_names.insert(entry.name.clone());
        match find_package_dir_candidate(bundle_root, &entry.name, entry.explicit_dir.as_deref()) {
            Some(dir) => {
                if let Some(pkg) = inspect_package_dir(
                    &dir,
                    &entry.name,
                    &entry.config_file,
                    &entry.manifest_file,
                    entry.inherited,
                ) {
                    found.push(pkg);
                } else {
                    missing.push(entry.name.clone());
                }
            }
            None => missing.push(entry.name.clone()),
        }
    }

    for req in extra_required {
        if seen_names.contains(req) {
            continue;
        }
        match find_package_dir_candidate(bundle_root, req, None) {
            Some(dir) => {
                let cfg = infer_lake_config_file(&dir);
                if let Some(pkg) = inspect_package_dir(&dir, req, cfg, "lake-manifest.json", false)
                {
                    found.push(pkg);
                } else {
                    missing.push(req.clone());
                }
            }
            None => missing.push(req.clone()),
        }
    }

    missing.sort();
    missing.dedup();
    (found, missing)
}

fn find_package_dir_candidate(
    bundle_root: &Path,
    name: &str,
    explicit_dir: Option<&str>,
) -> Option<PathBuf> {
    if let Some(dir) = explicit_dir {
        let p = resolve_relative(bundle_root, Path::new(dir));
        if p.is_dir() {
            return Some(p);
        }
    }
    for rel in [
        PathBuf::from(".lake/packages").join(name),
        PathBuf::from("packages").join(name),
        PathBuf::from(name),
    ] {
        let p = bundle_root.join(rel);
        if p.is_dir() {
            return Some(p);
        }
    }
    None
}

fn inspect_package_dir(
    dir: &Path,
    name: &str,
    config_file: &str,
    manifest_file: &str,
    inherited: bool,
) -> Option<DiscoveredPackageDir> {
    let lib_dir = dir.join(".lake/build/lib/lean");
    let has_olean = lib_dir.is_dir() && dir_has_any_olean(&lib_dir);
    if !has_olean {
        return None;
    }
    Some(DiscoveredPackageDir {
        name: name.to_string(),
        src_dir: dir.to_path_buf(),
        config_file: config_file.to_string(),
        manifest_file: manifest_file.to_string(),
        inherited,
        lib_lean_dir: Some(lib_dir),
    })
}

fn infer_lake_config_file(dir: &Path) -> &'static str {
    if dir.join("lakefile.toml").is_file() {
        "lakefile.toml"
    } else {
        "lakefile.lean"
    }
}

fn dir_has_any_olean(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("olean") {
            return true;
        }
        if p.is_dir() && dir_has_any_olean(&p) {
            return true;
        }
    }
    false
}

fn collect_bundle_lean_paths(
    bundle_root: &Path,
    packages: &[DiscoveredPackageDir],
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let root_lib = bundle_root.join(".lake/build/lib/lean");
    if root_lib.is_dir() {
        dirs.push(root_lib);
    }
    let flat_lib = bundle_root.join("lib/lean");
    if flat_lib.is_dir() && !dirs.contains(&flat_lib) {
        dirs.push(flat_lib);
    }
    for pkg in packages {
        if let Some(lib) = &pkg.lib_lean_dir {
            if !dirs.contains(lib) {
                dirs.push(lib.clone());
            }
        }
    }
    dirs
}

fn find_missing_module_oleans(required_modules: &[String], lean_paths: &[PathBuf]) -> Vec<String> {
    let mut missing = Vec::new();
    for module in required_modules {
        let rel = module.replace('.', "/") + ".olean";
        let found = lean_paths.iter().any(|base| base.join(&rel).is_file());
        if !found {
            missing.push(module.clone());
        }
    }
    missing
}

fn compute_bundle_digest_once(
    bundle_root: &Path,
    manifest_path: &Path,
    lean_paths: &[PathBuf],
) -> Option<String> {
    let mut hasher = Sha256::new();
    let mut any_input = false;
    for path in [
        manifest_path.to_path_buf(),
        bundle_root.join("lean-toolchain"),
    ] {
        if let Ok(bytes) = fs::read(&path) {
            hasher.update(path.file_name().unwrap_or_default().as_encoded_bytes());
            hasher.update(b"\0");
            hasher.update(&bytes);
            hasher.update(b"\n");
            any_input = true;
        }
    }
    let mut olean_files = Vec::new();
    for lib_dir in lean_paths {
        collect_olean_files(lib_dir, lib_dir, &mut olean_files);
    }
    olean_files.sort_by(|a, b| a.0.cmp(&b.0));
    for (rel, abs) in olean_files {
        any_input = true;
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        let sidecar = PathBuf::from(format!("{}.hash", abs.display()));
        if let Ok(sidecar_bytes) = fs::read(&sidecar) {
            hasher.update(b"hash:");
            hasher.update(&sidecar_bytes);
        } else if let Ok(file_hash) = sha256_file_streaming(&abs) {
            hasher.update(b"sha256:");
            hasher.update(file_hash.as_bytes());
        }
        hasher.update(b"\n");
    }
    any_input.then(|| format!("{:x}", hasher.finalize()))
}

fn collect_olean_files(root: &Path, cur: &Path, out: &mut Vec<(String, PathBuf)>) {
    let Ok(entries) = fs::read_dir(cur) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_olean_files(root, &p, out);
        } else if p.extension().and_then(|e| e.to_str()) == Some("olean") {
            let rel = p
                .strip_prefix(root)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, p));
        }
    }
}

fn sha256_file_streaming(path: &Path) -> io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

#[allow(clippy::too_many_arguments)]
fn verify_legacy_pins(
    cfg: &ResolvedRuntimeConfig,
    actual_manifest_sha: Option<&str>,
    actual_bundle_sha: Option<&str>,
    actual_lean_toolchain: Option<&str>,
    declared_packages: &BTreeMap<String, String>,
    bundle_root: &Path,
    errors: &mut Vec<String>,
    diagnostics: &mut Vec<StructuredDiagnostic>,
) {
    check_pin(
        "runtime manifest_sha256",
        cfg.pinned_manifest_sha256.as_deref(),
        actual_manifest_sha,
        errors,
        diagnostics,
    );
    check_pin(
        "runtime bundle_sha256",
        cfg.pinned_bundle_sha256.as_deref(),
        actual_bundle_sha,
        errors,
        diagnostics,
    );
    check_version_contains(
        "runtime lean_version",
        cfg.pinned_lean_version.as_deref(),
        actual_lean_toolchain,
        errors,
        diagnostics,
    );
    let root_str = bundle_root.display().to_string();
    check_version_contains(
        "runtime aeneas_version",
        cfg.pinned_aeneas_version.as_deref(),
        Some(&root_str),
        errors,
        diagnostics,
    );
    let hax_lean_actual = declared_packages
        .get("hax-lean")
        .or_else(|| declared_packages.get("CoreModels"))
        .map(String::as_str);
    check_version_contains(
        "runtime hax_lean_version",
        cfg.pinned_hax_lean_version.as_deref(),
        hax_lean_actual,
        errors,
        diagnostics,
    );
}

fn check_version_contains(
    label: &str,
    expected: Option<&str>,
    actual: Option<&str>,
    errors: &mut Vec<String>,
    diagnostics: &mut Vec<StructuredDiagnostic>,
) {
    let Some(exp) = expected else {
        return;
    };
    let matched = actual.map(|val| val.contains(exp)).unwrap_or(false);
    if !matched {
        push_runtime_error(
            RootCauseCategory::RuntimeDigestMismatch,
            format!(
                "{label} mismatch: expected `{exp}`, found `{}`",
                actual.unwrap_or("<missing>")
            ),
            errors,
            diagnostics,
        );
    }
}

fn check_pin(
    label: &str,
    expected: Option<&str>,
    actual: Option<&str>,
    errors: &mut Vec<String>,
    diagnostics: &mut Vec<StructuredDiagnostic>,
) {
    let Some(exp) = expected else {
        return;
    };
    if actual != Some(exp) {
        push_runtime_error(
            RootCauseCategory::RuntimeDigestMismatch,
            format!(
                "{label} mismatch: expected `{exp}`, actual `{}`",
                actual.unwrap_or("<missing>")
            ),
            errors,
            diagnostics,
        );
    }
}

fn record_missing_packages(
    missing: &[String],
    errors: &mut Vec<String>,
    diagnostics: &mut Vec<StructuredDiagnostic>,
) {
    if missing.is_empty() {
        return;
    }
    push_runtime_error(
        RootCauseCategory::RuntimeBundleIncomplete,
        format!(
            "offline `aeneas_core` runtime bundle is missing {} transitive package(s): [{}]",
            missing.len(),
            missing.join(", ")
        ),
        errors,
        diagnostics,
    );
}

fn record_missing_modules(
    missing: &[String],
    errors: &mut Vec<String>,
    diagnostics: &mut Vec<StructuredDiagnostic>,
) {
    for module in missing {
        let msg = format!(
            "offline `aeneas_core` runtime bundle is missing compiled module `{module}.olean`"
        );
        diagnostics.push(runtime_diag(
            RootCauseCategory::RuntimeImportError,
            msg.clone(),
            Some(module.clone()),
        ));
        errors.push(msg);
    }
}

struct LeanProbeOutcome {
    exit_code: Option<i32>,
    diagnostic: Option<String>,
    probed_modules: BTreeMap<String, bool>,
    probed_symbols: BTreeMap<String, bool>,
    errors: Vec<String>,
    diagnostics: Vec<StructuredDiagnostic>,
}

fn run_lean_import_and_symbol_probe(
    lean_bin: Option<&Path>,
    env_map: &BTreeMap<String, String>,
    lean_paths: &[PathBuf],
    required_modules: &[String],
    required_symbols: &[String],
    extra_prelude: Option<&str>,
) -> LeanProbeOutcome {
    let mut probed_modules: BTreeMap<String, bool> = required_modules
        .iter()
        .map(|m| (m.clone(), false))
        .collect();
    let mut probed_symbols: BTreeMap<String, bool> = required_symbols
        .iter()
        .map(|s| (s.clone(), false))
        .collect();

    let Some(lean) = lean_bin else {
        return LeanProbeOutcome {
            exit_code: None,
            diagnostic: Some("`lean` executable unavailable for runtime probe".to_string()),
            probed_modules,
            probed_symbols,
            errors: vec!["`lean` executable unavailable for runtime probe".to_string()],
            diagnostics: vec![runtime_diag(
                RootCauseCategory::MissingTool,
                "`lean` executable unavailable for runtime probe".to_string(),
                Some("lean".to_string()),
            )],
        };
    };

    let snippet = build_probe_snippet(required_modules, required_symbols, extra_prelude);
    let mut probe_env = env_map.clone();
    if let Some(joined) = build_lean_path_env(lean, lean_paths) {
        probe_env.insert("LEAN_PATH".to_string(), joined);
    }

    match run_lean_stdin_probe(lean, &snippet, &probe_env) {
        Ok((0, _output)) => {
            for v in probed_modules.values_mut() {
                *v = true;
            }
            for v in probed_symbols.values_mut() {
                *v = true;
            }
            LeanProbeOutcome {
                exit_code: Some(0),
                diagnostic: None,
                probed_modules,
                probed_symbols,
                errors: Vec::new(),
                diagnostics: Vec::new(),
            }
        }
        Ok((code, output)) => {
            let mut diags =
                classify_lean_diagnostics(&output, Some(code), DiagnosticStage::RuntimeProfile);
            if diags.is_empty() {
                diags.push(runtime_diag(
                    RootCauseCategory::RuntimeImportError,
                    format!("Lean runtime probe failed (exit {code}): {}", output.trim()),
                    None,
                ));
            }
            LeanProbeOutcome {
                exit_code: Some(code),
                diagnostic: Some(output.trim().to_string()),
                probed_modules,
                probed_symbols,
                errors: vec![format!(
                    "runtime Lean import/symbol probe failed (exit {code})"
                )],
                diagnostics: diags,
            }
        }
        Err(err) => LeanProbeOutcome {
            exit_code: None,
            diagnostic: Some(err.to_string()),
            probed_modules,
            probed_symbols,
            errors: vec![format!("failed to execute Lean runtime probe: {err}")],
            diagnostics: vec![runtime_diag(
                RootCauseCategory::RuntimeImportError,
                err.to_string(),
                None,
            )],
        },
    }
}

fn build_probe_snippet(
    required_modules: &[String],
    required_symbols: &[String],
    extra_prelude: Option<&str>,
) -> String {
    let mut lines = Vec::new();
    for m in required_modules {
        lines.push(format!("import {m}"));
    }
    if required_modules.iter().any(|m| m == "CoreModels") {
        lines.push("open CoreModels Aeneas".to_string());
        lines.push("open Aeneas.Std hiding namespace core alloc".to_string());
        lines.push("open RustM ControlFlow Error".to_string());
    }
    if let Some(prelude) = extra_prelude {
        for l in prelude.lines() {
            if !l.trim().starts_with("import ") {
                lines.push(l.to_string());
            }
        }
    }
    for sym in required_symbols {
        if sym.contains(char::is_whitespace) {
            lines.push(format!("#check {sym}"));
        } else {
            lines.push(format!("#check @{sym}"));
        }
    }
    lines.push(String::new());
    lines.join("\n")
}

fn build_lean_path_env(lean_bin: &Path, extra_paths: &[PathBuf]) -> Option<String> {
    if extra_paths.is_empty() {
        return None;
    }
    let mut all = extra_paths.to_vec();
    if let Some(lib_lean) = lean_bin
        .parent()
        .and_then(Path::parent)
        .map(|p| p.join("lib/lean"))
    {
        if lib_lean.is_dir() && !all.contains(&lib_lean) {
            all.push(lib_lean);
        }
    }
    env::join_paths(&all)
        .ok()
        .and_then(|os| os.to_str().map(str::to_string))
}

fn run_lean_stdin_probe(
    lean: &Path,
    snippet: &str,
    env_map: &BTreeMap<String, String>,
) -> Result<(i32, String)> {
    let mut cmd = Command::new(lean);
    cmd.arg("--stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env_map {
        cmd.env(k, v);
    }
    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn `{}`", lean.display()))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(snippet.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let combined = match (stdout.trim(), stderr.trim()) {
        ("", "") => String::new(),
        (a, "") => a.to_string(),
        ("", b) => b.to_string(),
        (a, b) => format!("{a}\n{b}"),
    };
    Ok((code, combined))
}

fn merge_probe_into_errors(
    probe: &LeanProbeOutcome,
    errors: &mut Vec<String>,
    diagnostics: &mut Vec<StructuredDiagnostic>,
) {
    for e in &probe.errors {
        if !errors.contains(e) {
            errors.push(e.clone());
        }
    }
    diagnostics.extend(probe.diagnostics.clone());
}

fn runtime_diag(
    category: RootCauseCategory,
    message: String,
    symbol: Option<String>,
) -> StructuredDiagnostic {
    StructuredDiagnostic {
        stage: DiagnosticStage::RuntimeProfile,
        category,
        message,
        span: None,
        exit_code: None,
        symbol,
    }
}

/// Stage verified offline runtime packages (either a frozen `gateprobes-lean-runtime/v1` flat
/// `lib/lean` tree or legacy Lake package dirs) into `judge_dir/.lake/packages/<pkg>` as read-only
/// local path packages so `lake comparator` loads them strictly offline inside `bwrap`.
pub fn stage_runtime_packages_for_comparator(
    inspection: &RuntimeBundleInspection,
    judge_dir: &Path,
) -> Result<Vec<StagedLakePackage>> {
    if !inspection.report.healthy {
        bail!(
            "refusing to stage unhealthy `{}` runtime bundle: {}",
            inspection.report.profile,
            inspection.report.errors.join("; ")
        );
    }
    let pkg_root = judge_dir.join(".lake/packages");
    fs::create_dir_all(&pkg_root)?;

    if let Some(flat_lib) = &inspection.flat_lib_dir {
        return stage_flat_frozen_runtime_pkg(flat_lib, &pkg_root);
    }

    let mut staged = Vec::new();
    for pkg in &inspection.package_dirs {
        let dst = pkg_root.join(&pkg.name);
        stage_dir_hardlink_or_copy(&pkg.src_dir, &dst)?;
        set_tree_readonly(&dst);
        staged.push(StagedLakePackage {
            name: pkg.name.clone(),
            rel_dir: format!(".lake/packages/{}", pkg.name),
            config_file: pkg.config_file.clone(),
            manifest_file: pkg.manifest_file.clone(),
            inherited: pkg.inherited,
        });
    }
    Ok(staged)
}

fn stage_flat_frozen_runtime_pkg(
    flat_lib: &Path,
    pkg_root: &Path,
) -> Result<Vec<StagedLakePackage>> {
    let pkg_dir = pkg_root.join("frozen_runtime");
    let lib_dst = pkg_dir.join(".lake/build/lib/lean");
    stage_dir_hardlink_or_copy(flat_lib, &lib_dst)?;
    let lakefile_path = pkg_dir.join("lakefile.toml");
    let manifest_path = pkg_dir.join("lake-manifest.json");
    fs::write(
        &lakefile_path,
        "name = \"frozen_runtime\"\nversion = \"0.1.0\"\n",
    )?;
    fs::write(
        &manifest_path,
        "{\"version\":\"1.3.0\",\"packagesDir\":\".lake/packages\",\"packages\":[],\"name\":\"frozen_runtime\",\"lakeDir\":\".lake\",\"fixedToolchain\":false}\n",
    )?;
    set_file_readonly(&lakefile_path);
    set_file_readonly(&manifest_path);
    Ok(vec![StagedLakePackage {
        name: "frozen_runtime".to_string(),
        rel_dir: ".lake/packages/frozen_runtime".to_string(),
        config_file: "lakefile.toml".to_string(),
        manifest_file: "lake-manifest.json".to_string(),
        inherited: false,
    }])
}

#[cfg(unix)]
fn set_file_readonly(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        perms.set_mode(perms.mode() & !0o222);
        let _ = fs::set_permissions(path, perms);
    }
}

#[cfg(not(unix))]
fn set_file_readonly(_path: &Path) {}

/// Choose a temp directory on the same filesystem as `flat_lib_dir` when available (e.g. `/var/tmp`)
/// so staging 47k frozen runtime files uses O(files) zero-copy hardlinks instead of a multi-GB copy.
pub fn choose_judge_temp_parent(
    workspace_dir: &Path,
    flat_lib_dir: Option<&Path>,
) -> Option<PathBuf> {
    let lib_dir = flat_lib_dir?;
    if same_filesystem(workspace_dir, lib_dir) {
        return None;
    }
    let var_tmp = Path::new("/var/tmp");
    if var_tmp.is_dir() && same_filesystem(var_tmp, lib_dir) {
        return Some(var_tmp.to_path_buf());
    }
    None
}

#[cfg(unix)]
fn same_filesystem(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (fs::metadata(a), fs::metadata(b)) {
        (Ok(ma), Ok(mb)) => ma.dev() == mb.dev(),
        _ => false,
    }
}

#[cfg(not(unix))]
fn same_filesystem(_a: &Path, _b: &Path) -> bool {
    false
}

fn stage_dir_hardlink_or_copy(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == ".git" || name == "packages" {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst.join(&name);
        let ft = entry.file_type()?;
        if ft.is_dir() {
            stage_dir_hardlink_or_copy(&src_path, &dst_path)?;
        } else if ft.is_file() && fs::hard_link(&src_path, &dst_path).is_err() {
            fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn set_tree_readonly(root: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                set_tree_readonly(&p);
            } else if let Ok(meta) = fs::metadata(&p) {
                let mut perms = meta.permissions();
                perms.set_mode(perms.mode() & !0o222);
                let _ = fs::set_permissions(&p, perms);
            }
        }
    }
}

#[cfg(not(unix))]
fn set_tree_readonly(_root: &Path) {}

pub fn sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}
