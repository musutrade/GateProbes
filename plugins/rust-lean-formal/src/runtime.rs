use crate::cli::VerificationMode;
use crate::diagnostics::{
    classify_lean_diagnostics, DiagnosticStage, RootCauseCategory, StructuredDiagnostic,
};
use crate::extract::DEFAULT_PRELUDE;
use crate::process::{run_with_timeout, CommandOutput};
use crate::toolchain::ToolStatus;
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
pub const TOOL_LOCK_SCHEMA: &str = "gateprobes-tool-lock/v1";
const PROBE_TIMEOUT_SECS: u64 = 60;

pub const NATIVE_CLAMP_ADAPTER_ID: &str = "core_cmp_ord_clamp_i64_u32_v1";
pub const TRUSTED_NATIVE_CLAMP_RUNTIME_MANIFEST_SHA256: &str =
    "862aa8d5952c4fbc2560d2326be629b96f88ff206f9cd7418d54b3151cff8571";
pub const TRUSTED_NATIVE_CLAMP_RUNTIME_BUNDLE_SHA256: &str =
    "ce0625e1847eab76e363148ebd73828e147ee21a633bb6ce7da1cc23cda6f960";
const TRUSTED_NATIVE_CLAMP_LEAN_VERSION: &str = "4.36.0";
const TRUSTED_NATIVE_CLAMP_AENEAS_REV: &str = "cfd79c8dfbf5c40cce1fb0bcf0cd0698ba648139";
const TRUSTED_NATIVE_CLAMP_HAX_LEAN_REV: &str = "4ab7afa35b8f0e0d7902d7c660875d93af4ad88e";

pub const NATIVE_CLAMP_ADAPTER_LEAN: &str = "\
-- GateProbes audited restricted adapter: core_cmp_ord_clamp_i64_u32_v1
inductive GateProbesCompat.NativeClamp.ClampScope : {T : Type} → CoreModels.core.cmp.Ord T → Prop where
  | i64 : GateProbesCompat.NativeClamp.ClampScope CoreModels.core.I64.Insts.CoreCmpOrd
  | u32 : GateProbesCompat.NativeClamp.ClampScope CoreModels.core.U32.Insts.CoreCmpOrd
attribute [class] GateProbesCompat.NativeClamp.ClampScope
attribute [instance] GateProbesCompat.NativeClamp.ClampScope.i64 GateProbesCompat.NativeClamp.ClampScope.u32

abbrev CoreModels.core.cmp.Ord.clamp {T : Type} (o : CoreModels.core.cmp.Ord T)
    [GateProbesCompat.NativeClamp.ClampScope o] :=
  CoreModels.core.cmp.clamp o
";

pub const NATIVE_CLAMP_ADAPTER_SHA256: &str =
    "8fa2edbe832ca28420c69ffc9576b049cd3e2ed6bc14eeb777b48e1bea3bf549";

pub fn native_clamp_adapter_sha256() -> String {
    sha256_bytes(NATIVE_CLAMP_ADAPTER_LEAN.as_bytes())
}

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

    pub fn default_required_packages(self) -> Vec<String> {
        match self {
            Self::MinimalPrelude => Vec::new(),
            Self::AeneasCore => vec![
                "aeneas".to_string(),
                "hax-lean".to_string(),
                "mathlib".to_string(),
                "batteries".to_string(),
                "aesop".to_string(),
                "Qq".to_string(),
            ],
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
    #[serde(default)]
    pub native_clamp_adapter: bool,
    pub native_clamp_adapter_sha256: Option<String>,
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
    pub native_clamp_adapter: bool,
    pub native_clamp_adapter_sha256: Option<String>,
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
            required_packages: profile.default_required_packages(),
            required_symbols: Vec::new(),
            tool_lock_path: None,
            tool_lock_sha256: None,
            native_clamp_adapter: false,
            native_clamp_adapter_sha256: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ToolLockEntry {
    #[serde(default)]
    pub version: Option<String>,
    pub sha256: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ToolLockFile {
    pub schema: String,
    pub tools: BTreeMap<String, ToolLockEntry>,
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
    pub tool_lock_sha256: Option<String>,
    #[serde(default)]
    pub native_clamp_adapter_enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub native_clamp_adapter_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub native_clamp_adapter_sha256: Option<String>,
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
    pub bundle_root: Option<PathBuf>,
    pub runtime_lib_rel: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SandboxSpec<'a> {
    pub bwrap: &'a Path,
    pub lean_sysroot: &'a Path,
    pub runtime_root: Option<&'a Path>,
    pub runtime_lib_rel: Option<&'a str>,
    pub work_dir: &'a Path,
    pub extra_lean_paths: &'a [String],
    pub timeout_secs: u64,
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
    if !raw.native_clamp_adapter && raw.native_clamp_adapter_sha256.is_some() {
        bail!(
            "`[runtime].native_clamp_adapter_sha256` cannot be set when `native_clamp_adapter = false`"
        );
    }
    let required_modules = merge_unique(&profile.default_required_modules(), &raw.required_modules);
    let required_packages =
        merge_unique(&profile.default_required_packages(), &raw.required_packages);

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
        required_packages,
        required_symbols: raw.required_symbols.clone(),
        tool_lock_path,
        tool_lock_sha256,
        native_clamp_adapter: raw.native_clamp_adapter,
        native_clamp_adapter_sha256: raw.native_clamp_adapter_sha256.clone(),
    })
}

fn merge_unique(mandatory: &[String], extra: &[String]) -> Vec<String> {
    let mut merged = Vec::new();
    for item in mandatory.iter().chain(extra.iter()) {
        if !item.trim().is_empty() && !merged.contains(item) {
            merged.push(item.clone());
        }
    }
    merged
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
#[allow(clippy::too_many_arguments)]
pub fn inspect_and_probe_runtime(
    cfg: &ResolvedRuntimeConfig,
    lean_bin: Option<&Path>,
    bwrap_bin: Option<&Path>,
    env_map: &BTreeMap<String, String>,
    tools_dir: Option<&Path>,
    host_versions: &HostToolVersions<'_>,
    mode: VerificationMode,
    probed_tools: &[ToolStatus],
) -> RuntimeBundleInspection {
    let mut insp = match cfg.profile {
        RuntimeProfile::MinimalPrelude => inspect_minimal_prelude(cfg, lean_bin, env_map),
        RuntimeProfile::AeneasCore => {
            inspect_aeneas_core(cfg, lean_bin, bwrap_bin, env_map, tools_dir, host_versions)
        }
    };
    insp.report.tool_lock_sha256 = cfg.tool_lock_sha256.clone();
    if let Some(lock_path) = &cfg.tool_lock_path {
        verify_tool_lock_against_tools(
            lock_path,
            probed_tools,
            mode,
            cfg.profile,
            &mut insp.report.errors,
            &mut insp.report.diagnostics,
        );
        insp.report.healthy = insp.report.errors.is_empty();
    }
    insp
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

    if cfg.native_clamp_adapter {
        push_runtime_error(
            RootCauseCategory::RuntimeDigestMismatch,
            "restricted `native_clamp_adapter` is forbidden under `minimal_prelude`; requires audited frozen `aeneas_core` runtime".to_string(),
            &mut errors,
            &mut diagnostics,
        );
    }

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

    let required_modules = merge_unique(
        &RuntimeProfile::MinimalPrelude.default_required_modules(),
        &cfg.required_modules,
    );
    let probe = run_lean_import_and_symbol_probe(
        lean_bin,
        None,
        env_map,
        None,
        None,
        &required_modules,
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
        tool_lock_sha256: cfg.tool_lock_sha256.clone(),
        native_clamp_adapter_enabled: false,
        native_clamp_adapter_id: None,
        native_clamp_adapter_sha256: None,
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
        bundle_root: None,
        runtime_lib_rel: None,
    }
}

fn inspect_aeneas_core(
    cfg: &ResolvedRuntimeConfig,
    lean_bin: Option<&Path>,
    bwrap_bin: Option<&Path>,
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
            bwrap_bin,
            env_map,
            host_versions,
        );
    }

    inspect_legacy_lake_bundle(cfg, &root, lean_bin, bwrap_bin, env_map)
}

fn inspect_frozen_v1_bundle(
    cfg: &ResolvedRuntimeConfig,
    root: &Path,
    manifest_path: &Path,
    lean_bin: Option<&Path>,
    bwrap_bin: Option<&Path>,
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

    let effective_modules = merge_unique(
        &RuntimeProfile::AeneasCore.default_required_modules(),
        &cfg.required_modules,
    );
    let effective_packages = merge_unique(
        &RuntimeProfile::AeneasCore.default_required_packages(),
        &cfg.required_packages,
    );

    let declared_packages: BTreeMap<String, String> = manifest
        .packages
        .iter()
        .map(|(k, v)| (k.clone(), format_pkg_pin(v)))
        .collect();
    let missing_packages = find_missing_declared_packages(&manifest.packages, &effective_packages);
    record_missing_packages(&missing_packages, &mut errors, &mut diagnostics);

    let safe_lib_rel = validate_safe_rel_path(&manifest.lib_dir);
    let lib_dir = safe_lib_rel
        .as_ref()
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
    let adapter_binding_ok = validate_native_clamp_adapter_binding(
        cfg,
        manifest_sha.as_deref(),
        actual_bundle_sha.as_deref(),
        &manifest,
        &mut errors,
        &mut diagnostics,
    );

    let lean_path_entries = if safe_lib_rel.is_some() && lib_dir.is_dir() {
        vec![lib_dir.clone()]
    } else {
        Vec::new()
    };
    let missing_modules = find_missing_module_oleans(&effective_modules, &lean_path_entries);
    record_missing_modules(&missing_modules, &mut errors, &mut diagnostics);

    let effective_symbols = effective_probe_symbols(cfg);
    let probe = run_lean_import_and_symbol_probe(
        lean_bin,
        bwrap_bin,
        env_map,
        safe_lib_rel.as_ref().map(|_| root),
        safe_lib_rel.as_ref().map(|_| manifest.lib_dir.as_str()),
        &effective_modules,
        &effective_symbols,
        None,
    );
    merge_probe_into_errors(&probe, &mut errors, &mut diagnostics);

    let adapter_enabled = cfg.native_clamp_adapter && adapter_binding_ok;
    let adapter_id = adapter_enabled.then(|| NATIVE_CLAMP_ADAPTER_ID.to_string());
    let adapter_sha = adapter_enabled.then(native_clamp_adapter_sha256);

    let report = RuntimeProbeReport {
        profile: RuntimeProfile::AeneasCore,
        healthy: errors.is_empty(),
        offline_only: true,
        manifest_schema: Some(manifest.schema),
        bundle_dir: Some(root.display().to_string()),
        manifest_path: Some(manifest_path.display().to_string()),
        manifest_sha256: manifest_sha,
        bundle_sha256: actual_bundle_sha.or(Some(manifest.bundle_sha256)),
        tool_lock_sha256: cfg.tool_lock_sha256.clone(),
        native_clamp_adapter_enabled: adapter_enabled,
        native_clamp_adapter_id: adapter_id,
        native_clamp_adapter_sha256: adapter_sha,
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
        flat_lib_dir: (safe_lib_rel.is_some() && lib_dir.is_dir()).then_some(lib_dir),
        bundle_root: safe_lib_rel.as_ref().map(|_| root.to_path_buf()),
        runtime_lib_rel: safe_lib_rel.map(|_| manifest.lib_dir),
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
            tool_lock_sha256: None,
            native_clamp_adapter_enabled: false,
            native_clamp_adapter_id: None,
            native_clamp_adapter_sha256: None,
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
        bundle_root: None,
        runtime_lib_rel: None,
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

fn effective_probe_symbols(cfg: &ResolvedRuntimeConfig) -> Vec<String> {
    if !cfg.native_clamp_adapter {
        return cfg.required_symbols.clone();
    }
    let mandatory = [
        "core.cmp.clamp core.I64.Insts.CoreCmpOrd".to_string(),
        "core.cmp.clamp core.U32.Insts.CoreCmpOrd".to_string(),
    ];
    merge_unique(&mandatory, &cfg.required_symbols)
}

fn validate_native_clamp_adapter_binding(
    cfg: &ResolvedRuntimeConfig,
    actual_manifest_sha: Option<&str>,
    actual_bundle_sha: Option<&str>,
    manifest: &FrozenRuntimeManifest,
    errors: &mut Vec<String>,
    diagnostics: &mut Vec<StructuredDiagnostic>,
) -> bool {
    if !cfg.native_clamp_adapter {
        return false;
    }
    let before = errors.len();
    check_exact_adapter_pin(
        "contract pinned runtime manifest_sha256 for native_clamp_adapter",
        TRUSTED_NATIVE_CLAMP_RUNTIME_MANIFEST_SHA256,
        cfg.pinned_manifest_sha256.as_deref(),
        errors,
        diagnostics,
    );
    check_exact_adapter_pin(
        "contract pinned runtime bundle_sha256 for native_clamp_adapter",
        TRUSTED_NATIVE_CLAMP_RUNTIME_BUNDLE_SHA256,
        cfg.pinned_bundle_sha256.as_deref(),
        errors,
        diagnostics,
    );
    check_exact_adapter_pin(
        "inspected runtime manifest_sha256 for native_clamp_adapter",
        TRUSTED_NATIVE_CLAMP_RUNTIME_MANIFEST_SHA256,
        actual_manifest_sha,
        errors,
        diagnostics,
    );
    check_exact_adapter_pin(
        "inspected runtime bundle_sha256 for native_clamp_adapter",
        TRUSTED_NATIVE_CLAMP_RUNTIME_BUNDLE_SHA256,
        actual_bundle_sha,
        errors,
        diagnostics,
    );
    validate_native_clamp_manifest_versions(manifest, errors, diagnostics);
    let computed_sha = native_clamp_adapter_sha256();
    check_exact_adapter_pin(
        "built-in native_clamp_adapter SHA-256 self-check",
        NATIVE_CLAMP_ADAPTER_SHA256,
        Some(computed_sha.as_str()),
        errors,
        diagnostics,
    );
    check_exact_adapter_pin(
        "contract native_clamp_adapter_sha256",
        NATIVE_CLAMP_ADAPTER_SHA256,
        cfg.native_clamp_adapter_sha256.as_deref(),
        errors,
        diagnostics,
    );
    errors.len() == before
}

fn validate_native_clamp_manifest_versions(
    manifest: &FrozenRuntimeManifest,
    errors: &mut Vec<String>,
    diagnostics: &mut Vec<StructuredDiagnostic>,
) {
    check_exact_adapter_pin(
        "runtime manifest lean.version for native_clamp_adapter",
        TRUSTED_NATIVE_CLAMP_LEAN_VERSION,
        Some(manifest.lean.version.as_str()),
        errors,
        diagnostics,
    );
    let aeneas_rev = manifest
        .packages
        .get("aeneas")
        .and_then(|p| p.rev.as_deref());
    check_exact_adapter_pin(
        "runtime manifest aeneas rev for native_clamp_adapter",
        TRUSTED_NATIVE_CLAMP_AENEAS_REV,
        aeneas_rev,
        errors,
        diagnostics,
    );
    let hax_rev = manifest
        .packages
        .get("hax-lean")
        .and_then(|p| p.rev.as_deref());
    check_exact_adapter_pin(
        "runtime manifest hax-lean rev for native_clamp_adapter",
        TRUSTED_NATIVE_CLAMP_HAX_LEAN_REV,
        hax_rev,
        errors,
        diagnostics,
    );
}

fn check_exact_adapter_pin(
    label: &str,
    expected: &str,
    actual: Option<&str>,
    errors: &mut Vec<String>,
    diagnostics: &mut Vec<StructuredDiagnostic>,
) {
    if actual != Some(expected) {
        push_runtime_error(
            RootCauseCategory::RuntimeDigestMismatch,
            format!(
                "{label} mismatch: expected `{expected}`, got `{}`",
                actual.unwrap_or("<missing>")
            ),
            errors,
            diagnostics,
        );
    }
}

fn inspect_legacy_lake_bundle(
    cfg: &ResolvedRuntimeConfig,
    root: &Path,
    lean_bin: Option<&Path>,
    bwrap_bin: Option<&Path>,
    env_map: &BTreeMap<String, String>,
) -> RuntimeBundleInspection {
    let mut errors = Vec::new();
    let mut diagnostics = Vec::new();
    if cfg.native_clamp_adapter {
        push_runtime_error(
            RootCauseCategory::RuntimeDigestMismatch,
            "restricted `native_clamp_adapter` requires a frozen `gateprobes-lean-runtime/v1` runtime bundle".to_string(),
            &mut errors,
            &mut diagnostics,
        );
    }
    let manifest_path = root.join("lake-manifest.json");
    let (manifest_sha, declared_packages, manifest_entries) =
        read_lake_manifest(&manifest_path, &mut errors, &mut diagnostics);
    let lean_toolchain = fs::read_to_string(root.join("lean-toolchain"))
        .ok()
        .map(|s| s.trim().to_string());

    let effective_modules = merge_unique(
        &RuntimeProfile::AeneasCore.default_required_modules(),
        &cfg.required_modules,
    );
    let effective_packages = merge_unique(
        &RuntimeProfile::AeneasCore.default_required_packages(),
        &cfg.required_packages,
    );

    let (package_dirs, missing_packages) =
        locate_offline_packages(root, &manifest_entries, &effective_packages);
    record_missing_packages(&missing_packages, &mut errors, &mut diagnostics);

    let lean_path_entries = collect_bundle_lean_paths(root, &package_dirs);
    let missing_modules = find_missing_module_oleans(&effective_modules, &lean_path_entries);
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

    let legacy_lib_rel = if root.join("lib/lean").is_dir() {
        Some("lib/lean")
    } else if root.join(".lake/build/lib/lean").is_dir() {
        Some(".lake/build/lib/lean")
    } else {
        None
    };

    let probe = run_lean_import_and_symbol_probe(
        lean_bin,
        bwrap_bin,
        env_map,
        Some(root),
        legacy_lib_rel,
        &effective_modules,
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
        tool_lock_sha256: cfg.tool_lock_sha256.clone(),
        native_clamp_adapter_enabled: false,
        native_clamp_adapter_id: None,
        native_clamp_adapter_sha256: None,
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
        bundle_root: Some(root.to_path_buf()),
        runtime_lib_rel: legacy_lib_rel.map(str::to_string),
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
            tool_lock_sha256: None,
            native_clamp_adapter_enabled: false,
            native_clamp_adapter_id: None,
            native_clamp_adapter_sha256: None,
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
        bundle_root: None,
        runtime_lib_rel: None,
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

#[allow(clippy::too_many_arguments)]
fn run_lean_import_and_symbol_probe(
    lean_bin: Option<&Path>,
    bwrap_bin: Option<&Path>,
    env_map: &BTreeMap<String, String>,
    runtime_root: Option<&Path>,
    runtime_lib_rel: Option<&str>,
    required_modules: &[String],
    required_symbols: &[String],
    extra_prelude: Option<&str>,
) -> LeanProbeOutcome {
    let probed_modules: BTreeMap<String, bool> = required_modules
        .iter()
        .map(|m| (m.clone(), false))
        .collect();
    let probed_symbols: BTreeMap<String, bool> = required_symbols
        .iter()
        .map(|s| (s.clone(), false))
        .collect();

    let Some(lean) = lean_bin else {
        return probe_missing_tool_outcome("lean", probed_modules, probed_symbols);
    };

    let snippet = build_probe_snippet(required_modules, required_symbols, extra_prelude);
    let outcome = if let Some(rt_root) = runtime_root {
        let Some(bwrap) = bwrap_bin else {
            return probe_missing_tool_outcome("bwrap", probed_modules, probed_symbols);
        };
        run_sandboxed_lean_stdin_probe(bwrap, lean, rt_root, runtime_lib_rel, &snippet)
    } else {
        run_lean_stdin_probe(lean, &snippet, env_map)
    };

    finalize_lean_probe_outcome(outcome, probed_modules, probed_symbols)
}

fn probe_missing_tool_outcome(
    tool_name: &str,
    probed_modules: BTreeMap<String, bool>,
    probed_symbols: BTreeMap<String, bool>,
) -> LeanProbeOutcome {
    let msg = format!("`{tool_name}` executable unavailable for offline read-only runtime probe");
    LeanProbeOutcome {
        exit_code: None,
        diagnostic: Some(msg.clone()),
        probed_modules,
        probed_symbols,
        errors: vec![msg.clone()],
        diagnostics: vec![runtime_diag(
            RootCauseCategory::MissingTool,
            msg,
            Some(tool_name.to_string()),
        )],
    }
}

fn finalize_lean_probe_outcome(
    outcome: Result<(i32, String)>,
    mut probed_modules: BTreeMap<String, bool>,
    mut probed_symbols: BTreeMap<String, bool>,
) -> LeanProbeOutcome {
    match outcome {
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

fn run_sandboxed_lean_stdin_probe(
    bwrap: &Path,
    lean: &Path,
    runtime_root: &Path,
    runtime_lib_rel: Option<&str>,
    snippet: &str,
) -> Result<(i32, String)> {
    let sysroot = lean_sysroot_from_bin(lean)?;
    let work = tempfile::Builder::new()
        .prefix("hg-lean-probe-")
        .tempdir()
        .context("failed to create ephemeral probe workdir")?;
    let spec = SandboxSpec {
        bwrap,
        lean_sysroot: &sysroot,
        runtime_root: Some(runtime_root),
        runtime_lib_rel,
        work_dir: work.path(),
        extra_lean_paths: &[],
        timeout_secs: PROBE_TIMEOUT_SECS,
    };
    let args = vec!["--stdin".to_string()];
    let out = run_in_readonly_runtime_sandbox(&spec, lean, &args, Some(snippet.as_bytes()))?;
    Ok((out.exit_code, out.combined()))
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

/// Resolve the Lean sysroot directory (`<sysroot>/bin/lean` -> `<sysroot>`).
pub fn lean_sysroot_from_bin(lean_bin: &Path) -> Result<PathBuf> {
    let canonical = fs::canonicalize(lean_bin).unwrap_or_else(|_| lean_bin.to_path_buf());
    canonical
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .with_context(|| format!("cannot derive Lean sysroot from {}", lean_bin.display()))
}

/// Build `bwrap` arguments mounting `/` read-only, covering user homes, mounting the frozen
/// runtime root read-only at `/tmp/gp-runtime`, mounting the ephemeral build directory writable
/// at `/tmp/gp-work`, and unsharing network + namespaces (`--unshare-all`, no `--share-net`).
pub fn build_bwrap_args(spec: &SandboxSpec<'_>, cmd: &Path, cmd_args: &[String]) -> Vec<String> {
    let mut args: Vec<String> = [
        "--ro-bind",
        "/",
        "/",
        "--tmpfs",
        "/home",
        "--tmpfs",
        "/root",
        "--tmpfs",
        "/run/user",
        "--tmpfs",
        "/tmp",
        "--tmpfs",
        "/var",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--clearenv",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();

    let sysroot_str = spec.lean_sysroot.to_string_lossy().into_owned();
    args.extend(["--ro-bind".into(), sysroot_str.clone(), sysroot_str.clone()]);

    if let Some(rt_root) = spec.runtime_root {
        let rt_str = rt_root.to_string_lossy().into_owned();
        args.extend(["--ro-bind".into(), rt_str, "/tmp/gp-runtime".into()]);
    }

    let work_str = spec.work_dir.to_string_lossy().into_owned();
    args.extend(["--bind".into(), work_str, "/tmp/gp-work".into()]);

    let path_env = format!("{}/bin:/usr/bin:/bin", sysroot_str);
    let lean_path = compose_sandbox_lean_path(spec, &sysroot_str);
    args.extend([
        "--setenv".into(),
        "PATH".into(),
        path_env,
        "--setenv".into(),
        "LEAN_PATH".into(),
        lean_path,
        "--setenv".into(),
        "HOME".into(),
        "/tmp/gp-work/home".into(),
        "--setenv".into(),
        "LEAN_ABORT_ON_PANIC".into(),
        "1".into(),
        "--unshare-all".into(),
        "--die-with-parent".into(),
        "--new-session".into(),
        "--chdir".into(),
        "/tmp/gp-work".into(),
        "--".into(),
        cmd.to_string_lossy().into_owned(),
    ]);
    args.extend(cmd_args.iter().cloned());
    args
}

fn compose_sandbox_lean_path(spec: &SandboxSpec<'_>, sysroot_str: &str) -> String {
    let mut entries: Vec<String> = spec.extra_lean_paths.to_vec();
    if spec.runtime_root.is_some() {
        let lib_rel = spec
            .runtime_lib_rel
            .unwrap_or("lib/lean")
            .trim_start_matches('/');
        entries.push(format!("/tmp/gp-runtime/{lib_rel}"));
    }
    entries.push(format!("{sysroot_str}/lib/lean"));
    entries.join(":")
}

/// Execute `cmd` inside a read-only-runtime, network-isolated (`--unshare-all`) `bwrap` sandbox.
pub fn run_in_readonly_runtime_sandbox(
    spec: &SandboxSpec<'_>,
    cmd: &Path,
    cmd_args: &[String],
    stdin_bytes: Option<&[u8]>,
) -> Result<CommandOutput> {
    fs::create_dir_all(spec.work_dir.join("home"))?;
    let bwrap_args = build_bwrap_args(spec, cmd, cmd_args);
    if let Some(input) = stdin_bytes {
        return run_bwrap_with_stdin(spec.bwrap, &bwrap_args, input);
    }
    let empty_env = BTreeMap::new();
    run_with_timeout(spec.bwrap, &bwrap_args, None, &empty_env, spec.timeout_secs)
}

fn run_bwrap_with_stdin(bwrap: &Path, args: &[String], input: &[u8]) -> Result<CommandOutput> {
    let mut child = Command::new(bwrap)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("failed to spawn `{}`", bwrap.display()))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(input)?;
    }
    let out = child.wait_with_output()?;
    Ok(CommandOutput {
        exit_code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        timed_out: false,
    })
}

/// Parse a `gateprobes-tool-lock/v1` JSON or TOML file and verify every pinned tool's actual
/// version and SHA-256 digest against the live discovered toolchain.
pub fn verify_tool_lock_against_tools(
    lock_path: &Path,
    probed_tools: &[ToolStatus],
    mode: VerificationMode,
    profile: RuntimeProfile,
    errors: &mut Vec<String>,
    diagnostics: &mut Vec<StructuredDiagnostic>,
) {
    let parsed = match load_tool_lock_file(lock_path) {
        Ok(lock) => lock,
        Err(err) => {
            push_runtime_error(
                RootCauseCategory::RuntimeDigestMismatch,
                format!("invalid tool_lock at {}: {err}", lock_path.display()),
                errors,
                diagnostics,
            );
            return;
        }
    };
    if parsed.schema != TOOL_LOCK_SCHEMA {
        push_runtime_error(
            RootCauseCategory::RuntimeDigestMismatch,
            format!(
                "unsupported tool_lock schema `{}` (expected `{TOOL_LOCK_SCHEMA}`)",
                parsed.schema
            ),
            errors,
            diagnostics,
        );
        return;
    }
    if parsed.tools.is_empty() {
        push_runtime_error(
            RootCauseCategory::RuntimeDigestMismatch,
            "tool_lock declares zero pinned tools".to_string(),
            errors,
            diagnostics,
        );
        return;
    }

    verify_required_lock_entries(&parsed, mode, profile, errors, diagnostics);
    for (name, pin) in &parsed.tools {
        verify_single_tool_pin(name, pin, probed_tools, errors, diagnostics);
    }
}

fn load_tool_lock_file(lock_path: &Path) -> Result<ToolLockFile> {
    let raw = fs::read_to_string(lock_path)
        .with_context(|| format!("failed to read {}", lock_path.display()))?;
    let trimmed = raw.trim_start();
    if trimmed.starts_with('{') {
        Ok(serde_json::from_str(&raw)?)
    } else {
        Ok(toml::from_str(&raw)?)
    }
}

fn verify_required_lock_entries(
    lock: &ToolLockFile,
    mode: VerificationMode,
    profile: RuntimeProfile,
    errors: &mut Vec<String>,
    diagnostics: &mut Vec<StructuredDiagnostic>,
) {
    let mut required = vec!["cargo-hax", "charon", "aeneas", "lean"];
    if mode.is_strict_or_higher() || profile == RuntimeProfile::AeneasCore {
        required.push("lake");
    }
    if mode == VerificationMode::Critical {
        required.push("nanoda_bin");
    }
    for name in required {
        if !lock.tools.contains_key(name) {
            push_runtime_error(
                RootCauseCategory::RuntimeDigestMismatch,
                format!("tool_lock is missing required tool entry `{name}` for mode `{mode}`"),
                errors,
                diagnostics,
            );
        }
    }
}

fn verify_single_tool_pin(
    name: &str,
    pin: &ToolLockEntry,
    probed_tools: &[ToolStatus],
    errors: &mut Vec<String>,
    diagnostics: &mut Vec<StructuredDiagnostic>,
) {
    if !is_lowercase_sha256_hex(&pin.sha256) {
        push_runtime_error(
            RootCauseCategory::RuntimeDigestMismatch,
            format!(
                "tool_lock entry `{name}` has invalid sha256 `{}`",
                pin.sha256
            ),
            errors,
            diagnostics,
        );
        return;
    }
    let Some(actual) = probed_tools.iter().find(|t| t.name == name) else {
        push_runtime_error(
            RootCauseCategory::RuntimeDigestMismatch,
            format!("tool_lock pins `{name}`, which was not probed in host toolchain"),
            errors,
            diagnostics,
        );
        return;
    };
    if !actual.found || actual.error.is_some() {
        push_runtime_error(
            RootCauseCategory::RuntimeDigestMismatch,
            format!(
                "tool_lock pins `{name}`, but host tool is missing or unhealthy: {}",
                actual.error.as_deref().unwrap_or("missing")
            ),
            errors,
            diagnostics,
        );
        return;
    }
    if actual.sha256.as_deref() != Some(pin.sha256.as_str()) {
        push_runtime_error(
            RootCauseCategory::RuntimeDigestMismatch,
            format!(
                "tool_lock sha256 mismatch for `{name}`: expected `{}`, actual `{}`",
                pin.sha256,
                actual.sha256.as_deref().unwrap_or("<none>")
            ),
            errors,
            diagnostics,
        );
    }
    if let Some(exp_ver) = pin.version.as_deref().filter(|v| !v.is_empty()) {
        let ver_ok = actual
            .version
            .as_deref()
            .map(|v| v.contains(exp_ver))
            .unwrap_or(false);
        if !ver_ok {
            push_runtime_error(
                RootCauseCategory::RuntimeDigestMismatch,
                format!(
                    "tool_lock version mismatch for `{name}`: expected substring `{exp_ver}`, actual `{}`",
                    actual.version.as_deref().unwrap_or("<none>")
                ),
                errors,
                diagnostics,
            );
        }
    }
}

pub fn sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn aeneas_core_config_cannot_shrink_mandatory_modules_or_packages() {
        let dir = tempdir().unwrap();
        let raw = RuntimeConfig {
            profile: Some(RuntimeProfile::AeneasCore),
            required_modules: vec!["CustomMod".to_string()],
            required_packages: vec!["custom_pkg".to_string()],
            ..RuntimeConfig::default()
        };
        let resolved = resolve_runtime_config(dir.path(), None, &raw, None, None).unwrap();
        assert!(resolved.required_modules.contains(&"Aeneas".to_string()));
        assert!(resolved
            .required_modules
            .contains(&"CoreModels".to_string()));
        assert!(resolved.required_modules.contains(&"CustomMod".to_string()));
        for pkg in [
            "aeneas",
            "hax-lean",
            "mathlib",
            "batteries",
            "aesop",
            "Qq",
            "custom_pkg",
        ] {
            assert!(
                resolved.required_packages.contains(&pkg.to_string()),
                "missing mandatory package {pkg}"
            );
        }
    }

    #[test]
    fn frozen_v1_rejects_path_traversal_in_manifest_and_files_sha256() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("lib/lean")).unwrap();
        fs::create_dir_all(dir.path().join("manifests")).unwrap();
        let fake_sha = "a".repeat(64);
        let bad_index =
            format!("{fake_sha}  ../etc/passwd\n{fake_sha}  lib/lean/../../escape.olean\n");
        fs::write(dir.path().join("files.sha256"), &bad_index).unwrap();
        let bundle_sha = sha256_bytes(bad_index.as_bytes());
        let manifest = serde_json::json!({
            "schema": RUNTIME_MANIFEST_SCHEMA,
            "profile": "aeneas_core",
            "lib_dir": "../escape_lib",
            "lean": { "version": "4.36.0" },
            "lake": { "version": "5.0.0" },
            "packages": {},
            "files_sha256": "../files.sha256",
            "bundle_sha256": bundle_sha
        });
        fs::write(
            dir.path().join("runtime-manifest.json"),
            serde_json::to_string_pretty(&manifest).unwrap(),
        )
        .unwrap();

        let mut cfg = ResolvedRuntimeConfig::for_profile(RuntimeProfile::AeneasCore);
        cfg.bundle_dir = Some(dir.path().to_path_buf());
        let insp = inspect_and_probe_runtime(
            &cfg,
            None,
            None,
            &BTreeMap::new(),
            None,
            &HostToolVersions::default(),
            VerificationMode::Critical,
            &[],
        );
        assert!(!insp.report.healthy);
        let joined = insp.report.errors.join("\n");
        assert!(joined.contains("unsafe `lib_dir` path"));
        assert!(joined.contains("unsafe `files_sha256` path"));

        // Also test traversal directly inside files.sha256 when manifest paths are safe
        let manifest_safe = serde_json::json!({
            "schema": RUNTIME_MANIFEST_SCHEMA,
            "profile": "aeneas_core",
            "lib_dir": "lib/lean",
            "lean": { "version": "4.36.0" },
            "lake": { "version": "5.0.0" },
            "packages": {},
            "files_sha256": "files.sha256",
            "bundle_sha256": bundle_sha
        });
        fs::write(
            dir.path().join("runtime-manifest.json"),
            serde_json::to_string_pretty(&manifest_safe).unwrap(),
        )
        .unwrap();
        let insp2 = inspect_and_probe_runtime(
            &cfg,
            None,
            None,
            &BTreeMap::new(),
            None,
            &HostToolVersions::default(),
            VerificationMode::Critical,
            &[],
        );
        assert!(!insp2.report.healthy);
        assert!(insp2
            .report
            .errors
            .iter()
            .any(|e| e.contains("out-of-scope or unsafe path `../etc/passwd`")));
        assert!(insp2
            .report
            .errors
            .iter()
            .any(|e| e.contains("out-of-scope or unsafe path `lib/lean/../../escape.olean`")));
    }

    #[test]
    fn tool_lock_verifies_real_sha256_and_version_and_rejects_mismatch() {
        let dir = tempdir().unwrap();
        let make_tool = |name: &str, ver: &str, hex_char: char| ToolStatus {
            name: name.to_string(),
            found: true,
            path: Some(format!("/usr/bin/{name}")),
            version: Some(ver.to_string()),
            sha256: Some(hex_char.to_string().repeat(64)),
            error: None,
        };
        let tools = vec![
            make_tool("cargo-hax", "hax version=0.5.1", '1'),
            make_tool("charon", "0.1.333", '2'),
            make_tool("aeneas", "aeneas build-cfd79c8", '3'),
            make_tool("lean", "Lean (version 4.36.0)", '4'),
            make_tool("lake", "Lake version 5.0.0", '5'),
            make_tool("nanoda_bin", "nanoda_bin 0.4.17", '6'),
        ];

        let lock_path = dir.path().join("tool-lock.json");
        let write_lock = |aeneas_sha: String, lean_ver: &str| {
            let doc = serde_json::json!({
                "schema": TOOL_LOCK_SCHEMA,
                "tools": {
                    "cargo-hax": { "version": "0.5.1", "sha256": "1".repeat(64) },
                    "charon": { "version": "0.1.333", "sha256": "2".repeat(64) },
                    "aeneas": { "version": "build-cfd79c8", "sha256": aeneas_sha },
                    "lean": { "version": lean_ver, "sha256": "4".repeat(64) },
                    "lake": { "version": "5.0.0", "sha256": "5".repeat(64) },
                    "nanoda_bin": { "version": "0.4.17", "sha256": "6".repeat(64) }
                }
            });
            fs::write(&lock_path, serde_json::to_string_pretty(&doc).unwrap()).unwrap();
        };

        write_lock("3".repeat(64), "4.36.0");
        let mut errs = Vec::new();
        let mut diags = Vec::new();
        verify_tool_lock_against_tools(
            &lock_path,
            &tools,
            VerificationMode::Critical,
            RuntimeProfile::AeneasCore,
            &mut errs,
            &mut diags,
        );
        assert!(
            errs.is_empty(),
            "expected clean lock verification: {errs:?}"
        );

        write_lock("f".repeat(64), "4.99.0");
        let mut bad_errs = Vec::new();
        let mut bad_diags = Vec::new();
        verify_tool_lock_against_tools(
            &lock_path,
            &tools,
            VerificationMode::Critical,
            RuntimeProfile::AeneasCore,
            &mut bad_errs,
            &mut bad_diags,
        );
        assert!(bad_errs
            .iter()
            .any(|e| e.contains("tool_lock sha256 mismatch for `aeneas`")));
        assert!(bad_errs
            .iter()
            .any(|e| e.contains("tool_lock version mismatch for `lean`")));
        assert!(bad_diags
            .iter()
            .all(|d| d.category == RootCauseCategory::RuntimeDigestMismatch));
    }

    #[test]
    fn bwrap_sandbox_enforces_readonly_runtime_writable_work_and_network_isolation() {
        let bwrap = Path::new("/usr/bin/bwrap");
        if !bwrap.is_file() {
            return;
        }
        let temp = tempdir().unwrap();
        let rt_root = temp.path().join("fake_rt");
        let work_dir = temp.path().join("work");
        let sysroot = temp.path().join("sysroot");
        fs::create_dir_all(rt_root.join("lib/lean")).unwrap();
        fs::create_dir_all(&work_dir).unwrap();
        fs::create_dir_all(sysroot.join("bin")).unwrap();
        fs::create_dir_all(sysroot.join("lib/lean")).unwrap();

        let spec = SandboxSpec {
            bwrap,
            lean_sysroot: &sysroot,
            runtime_root: Some(&rt_root),
            runtime_lib_rel: Some("lib/lean"),
            work_dir: &work_dir,
            extra_lean_paths: &[],
            timeout_secs: 15,
        };
        let args = vec![
            "-c".to_string(),
            concat!(
                "touch /tmp/gp-work/writable_ok && echo WORK_OK; ",
                "if touch /tmp/gp-runtime/lib/lean/mutated 2>/dev/null; then echo RT_WRITABLE; else echo RT_RO_OK; fi; ",
                "printf 'NET='; awk -F: 'NR>2 {gsub(/ /,\"\",$1); printf \"%s,\", $1}' /proc/net/dev; echo"
            )
            .to_string(),
        ];
        let out = run_in_readonly_runtime_sandbox(&spec, Path::new("/bin/sh"), &args, None)
            .expect("run bwrap sandbox check");
        assert_eq!(out.exit_code, 0, "stderr={}", out.stderr);
        assert!(out.stdout.contains("WORK_OK"), "stdout={}", out.stdout);
        assert!(out.stdout.contains("RT_RO_OK"), "stdout={}", out.stdout);
        assert!(
            out.stdout.contains("NET=lo,"),
            "expected isolated loopback-only network namespace, stdout={}",
            out.stdout
        );
        assert!(work_dir.join("writable_ok").is_file());
        assert!(!rt_root.join("lib/lean/mutated").exists());
    }

    #[test]
    fn native_clamp_adapter_pins_enforce_aeneas_core_digests_and_forbid_minimal_or_tamper() {
        assert_eq!(native_clamp_adapter_sha256(), NATIVE_CLAMP_ADAPTER_SHA256);

        let dir = tempdir().unwrap();
        // Setting adapter sha without enabling flag must fail
        let bad_sha_only = RuntimeConfig {
            profile: Some(RuntimeProfile::AeneasCore),
            native_clamp_adapter: false,
            native_clamp_adapter_sha256: Some(NATIVE_CLAMP_ADAPTER_SHA256.to_string()),
            ..RuntimeConfig::default()
        };
        assert!(resolve_runtime_config(dir.path(), None, &bad_sha_only, None, None).is_err());

        // MinimalPrelude must reject native_clamp_adapter = true
        let mut min_cfg = ResolvedRuntimeConfig::for_profile(RuntimeProfile::MinimalPrelude);
        min_cfg.native_clamp_adapter = true;
        min_cfg.native_clamp_adapter_sha256 = Some(NATIVE_CLAMP_ADAPTER_SHA256.to_string());
        let min_insp = inspect_and_probe_runtime(
            &min_cfg,
            None,
            None,
            &BTreeMap::new(),
            None,
            &HostToolVersions::default(),
            VerificationMode::Critical,
            &[],
        );
        assert!(!min_insp.report.healthy);
        assert!(!min_insp.report.native_clamp_adapter_enabled);
        assert!(min_insp
            .report
            .errors
            .iter()
            .any(|e| e.contains("minimal_prelude")));

        // Frozen v1 bundle with wrong runtime manifest/bundle SHA or tampered adapter SHA must fail
        let fake_bundle = dir.path().join("fake_bundle");
        fs::create_dir_all(fake_bundle.join("lib/lean")).unwrap();
        fs::create_dir_all(fake_bundle.join("manifests")).unwrap();
        fs::write(fake_bundle.join("files.sha256"), "").unwrap();
        let empty_sha = sha256_bytes(b"");
        let manifest = serde_json::json!({
            "schema": RUNTIME_MANIFEST_SCHEMA,
            "profile": "aeneas_core",
            "lib_dir": "lib/lean",
            "lean": { "version": "4.36.0" },
            "lake": { "version": "5.0.0" },
            "packages": {
                "aeneas": { "rev": TRUSTED_NATIVE_CLAMP_AENEAS_REV, "version": "build-cfd79c8" },
                "hax-lean": { "rev": TRUSTED_NATIVE_CLAMP_HAX_LEAN_REV, "version": "v0.3.46" }
            },
            "files_sha256": "files.sha256",
            "bundle_sha256": empty_sha
        });
        fs::write(
            fake_bundle.join("runtime-manifest.json"),
            serde_json::to_string_pretty(&manifest).unwrap(),
        )
        .unwrap();

        let mut rt_cfg = ResolvedRuntimeConfig::for_profile(RuntimeProfile::AeneasCore);
        rt_cfg.bundle_dir = Some(fake_bundle);
        rt_cfg.native_clamp_adapter = true;
        rt_cfg.native_clamp_adapter_sha256 = Some("0".repeat(64));
        rt_cfg.pinned_manifest_sha256 = Some("1".repeat(64));
        rt_cfg.pinned_bundle_sha256 = Some("2".repeat(64));
        let bad_insp = inspect_and_probe_runtime(
            &rt_cfg,
            None,
            None,
            &BTreeMap::new(),
            None,
            &HostToolVersions::default(),
            VerificationMode::Critical,
            &[],
        );
        assert!(!bad_insp.report.healthy);
        assert!(!bad_insp.report.native_clamp_adapter_enabled);
        let joined = bad_insp.report.errors.join("\n");
        assert!(joined.contains("contract pinned runtime manifest_sha256 for native_clamp_adapter"));
        assert!(joined.contains("contract pinned runtime bundle_sha256 for native_clamp_adapter"));
        assert!(joined.contains("inspected runtime manifest_sha256 for native_clamp_adapter"));
        assert!(joined.contains("contract native_clamp_adapter_sha256"));
    }
}
