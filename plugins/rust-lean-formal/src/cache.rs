use crate::cli::VerificationMode;
use crate::process::CommandOutput;
use crate::runtime::{sha256_bytes, RuntimeProfile};
use crate::workspace::IsolatedWorkspace;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

pub const CACHE_REPORT_SCHEMA: &str = "gateprobes-cache/v1";
pub const EXTRACT_CACHE_SCHEMA: &str = "gateprobes-extract-cache/v1";
pub const MODEL_CACHE_SCHEMA: &str = "gateprobes-model-cache/v1";

const ENTRY_MANIFEST_NAME: &str = "entry.json";
const ENTRY_SIDECAR_NAME: &str = "entry.json.sha256";
const ENTRY_PAYLOAD_DIR: &str = "payload";
const STAGING_DIR_NAME: &str = ".staging";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheIntegrityError {
    pub layer: &'static str,
    pub message: String,
}

impl CacheIntegrityError {
    pub fn new(layer: &'static str, message: impl Into<String>) -> Self {
        Self {
            layer,
            message: message.into(),
        }
    }
}

impl fmt::Display for CacheIntegrityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "cache integrity error ({}): {}",
            self.layer, self.message
        )
    }
}

impl std::error::Error for CacheIntegrityError {}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CacheLayerReport {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stored: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_files: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl CacheLayerReport {
    pub fn disabled() -> Self {
        Self {
            status: "disabled".to_string(),
            key_sha256: None,
            stored: None,
            verified_files: None,
            elapsed_ms: None,
            detail: None,
        }
    }

    pub fn not_run() -> Self {
        Self {
            status: "not_run".to_string(),
            key_sha256: None,
            stored: None,
            verified_files: None,
            elapsed_ms: None,
            detail: None,
        }
    }

    pub fn not_applicable(detail: impl Into<String>) -> Self {
        Self {
            status: "not_applicable".to_string(),
            key_sha256: None,
            stored: None,
            verified_files: None,
            elapsed_ms: None,
            detail: Some(detail.into()),
        }
    }

    pub fn corrupted(key: Option<String>, detail: impl Into<String>) -> Self {
        Self {
            status: "corrupted".to_string(),
            key_sha256: key,
            stored: Some(false),
            verified_files: None,
            elapsed_ms: None,
            detail: Some(detail.into()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CacheReport {
    pub schema: String,
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_dir: Option<String>,
    pub verdicts_cached: bool,
    pub extract: CacheLayerReport,
    pub model: CacheLayerReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification_scope_sha256: Option<String>,
}

impl CacheReport {
    pub fn disabled() -> Self {
        Self {
            schema: CACHE_REPORT_SCHEMA.to_string(),
            enabled: false,
            cache_dir: None,
            verdicts_cached: false,
            extract: CacheLayerReport::disabled(),
            model: CacheLayerReport::disabled(),
            verification_scope_sha256: None,
        }
    }

    pub fn enabled(cache_dir: &Path) -> Self {
        Self {
            schema: CACHE_REPORT_SCHEMA.to_string(),
            enabled: true,
            cache_dir: Some(cache_dir.display().to_string()),
            verdicts_cached: false,
            extract: CacheLayerReport::not_run(),
            model: CacheLayerReport::not_run(),
            verification_scope_sha256: None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ExtractCacheKeyInput<'a> {
    pub schema: &'static str,
    pub plugin_version: &'static str,
    pub tool_lock_sha256: Option<&'a str>,
    pub toolchain_digest_sha256: &'a str,
    pub manifest_sha256: &'a str,
    pub rust_sources_closure_sha256: Option<&'a str>,
    pub cargo_lock_sha256: Option<&'a str>,
    pub is_workspace: bool,
    pub target_package: &'a str,
    pub target_crate_ident: &'a str,
    pub target_rel_dir: &'a str,
    pub target_has_default_feature: bool,
    pub target_resolved_features: &'a [String],
    pub extract_deps: Vec<ExtractDepKeyEntry<'a>>,
    pub requested_features: &'a [String],
    pub no_default_features: bool,
    pub resolved_features_by_pkg: &'a BTreeMap<String, Vec<String>>,
    pub active_cfg: &'a [String],
    pub include_namespaces: Option<&'a str>,
    pub charon_args: Option<&'a str>,
    pub aeneas_args: Option<&'a str>,
    pub keep_trait_impls: bool,
    pub extract_defs: &'a [String],
    pub runtime_profile: RuntimeProfile,
    pub runtime_manifest_sha256: Option<&'a str>,
    pub runtime_bundle_sha256: Option<&'a str>,
    pub native_clamp_adapter_enabled: bool,
    pub native_clamp_adapter_sha256: Option<&'a str>,
    /// Canonical map of all non-temporary host-derived variables retained for isolated
    /// `cargo metadata` / `cargo hax` subprocesses (`PATH`, `RUSTUP_HOME`, `RUSTUP_TOOLCHAIN`,
    /// `HAX_TOOLS_DIR`). Ensures any retained config change invalidates Layer 1 extract cache.
    pub retained_cargo_env: BTreeMap<String, String>,
    /// Stable canonical parent directory of the per-run isolated `TempDir` (excluding the
    /// random leaf directory name), closing host `TMPDIR` prefix drift across cold/warm runs.
    pub isolated_temp_parent: &'a str,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExtractDepKeyEntry<'a> {
    pub package_name: &'a str,
    pub crate_ident: &'a str,
    pub rel_dir: &'a str,
    pub has_default_feature: bool,
    pub resolved_features: &'a [String],
}

impl ExtractCacheKeyInput<'_> {
    pub fn compute_key(&self) -> Result<String, CacheIntegrityError> {
        let bytes = serde_json::to_vec(self).map_err(|e| {
            CacheIntegrityError::new("extract", format!("failed to serialize extract key: {e}"))
        })?;
        Ok(sha256_bytes(&bytes))
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ModelCacheKeyInput<'a> {
    pub schema: &'static str,
    pub plugin_version: &'static str,
    pub extract_cache_key: &'a str,
    pub model_lean_sha256: &'a str,
    pub prelude_source: &'a str,
    pub prelude_sha256: Option<&'a str>,
    pub helpers_sha256: &'a BTreeMap<String, String>,
    pub tool_lock_sha256: Option<&'a str>,
    pub toolchain_digest_sha256: &'a str,
    pub runtime_profile: RuntimeProfile,
    pub runtime_manifest_sha256: Option<&'a str>,
    pub runtime_bundle_sha256: Option<&'a str>,
    pub native_clamp_adapter_enabled: bool,
    pub native_clamp_adapter_sha256: Option<&'a str>,
}

impl ModelCacheKeyInput<'_> {
    pub fn compute_key(&self) -> Result<String, CacheIntegrityError> {
        let bytes = serde_json::to_vec(self).map_err(|e| {
            CacheIntegrityError::new("model", format!("failed to serialize model key: {e}"))
        })?;
        Ok(sha256_bytes(&bytes))
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct VerificationScopeKeyInput<'a> {
    pub extract_cache_key: Option<&'a str>,
    pub model_cache_key: Option<&'a str>,
    pub mode: VerificationMode,
    pub contract_sha256: Option<&'a str>,
    pub baseline_contract_sha256: Option<&'a str>,
    pub specs_sha256: &'a BTreeMap<String, String>,
    pub allowed_axioms: Vec<&'a str>,
}

impl VerificationScopeKeyInput<'_> {
    pub fn compute_key(&self) -> Option<String> {
        serde_json::to_vec(self).ok().map(|b| sha256_bytes(&b))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedCrateMeta {
    pub slot_id: String,
    pub package_name: String,
    pub crate_ident: String,
    pub rel_dir: String,
}

#[derive(Debug, Clone)]
pub struct ExtractCrateSlot<'a> {
    pub slot_id: String,
    pub package_name: &'a str,
    pub crate_ident: &'a str,
    pub rel_dir: &'a str,
    pub isolated_dir: &'a Path,
}

pub fn build_extract_crate_slots(isolated: &IsolatedWorkspace) -> Vec<ExtractCrateSlot<'_>> {
    let mut slots = Vec::with_capacity(isolated.extract_deps.len() + 1);
    for (idx, dep) in isolated.extract_deps.iter().enumerate() {
        slots.push(ExtractCrateSlot {
            slot_id: format!("dep_{idx}_{}", dep.crate_ident),
            package_name: &dep.package_name,
            crate_ident: &dep.crate_ident,
            rel_dir: &dep.rel_dir,
            isolated_dir: &dep.isolated_dir,
        });
    }
    slots.push(ExtractCrateSlot {
        slot_id: "target".to_string(),
        package_name: &isolated.crate_name,
        crate_ident: &isolated.crate_ident,
        rel_dir: &isolated.crate_rel_dir,
        isolated_dir: &isolated.crate_dir,
    });
    slots
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ExtractCacheManifest {
    schema: String,
    cache_key: String,
    crates: Vec<CachedCrateMeta>,
    exit_code: i32,
    timed_out: bool,
    stdout: String,
    stderr: String,
    files: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ModelCacheManifest {
    schema: String,
    cache_key: String,
    exit_code: i32,
    timed_out: bool,
    stdout: String,
    stderr: String,
    files: BTreeMap<String, String>,
}

#[derive(Debug)]
pub struct RestoredExtractCache {
    pub extract_output: CommandOutput,
    pub verified_files: usize,
    pub elapsed_ms: u64,
}

#[derive(Debug)]
pub enum ExtractCacheLookup {
    Miss,
    Hit(RestoredExtractCache),
}

#[derive(Debug)]
pub struct RestoredModelCache {
    pub output: CommandOutput,
    pub verified_files: usize,
    pub elapsed_ms: u64,
}

#[derive(Debug)]
pub enum ModelCacheLookup {
    Miss,
    Hit(RestoredModelCache),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheStoreOutcome {
    Skipped,
    Published { verified_files: usize },
    VerifiedConcurrentWinner { verified_files: usize },
}

/// Pre-validate cache root path integrity & runtime overlap with ZERO directory creation.
/// Used before workspace resolution so symlinks, invalid `..`, and runtime-bundle overlaps
/// fail closed immediately while deferring `mkdir` until workspace/member overlap checks finish.
pub fn precheck_cache_root_no_mkdir(
    cache_root: &Path,
    runtime_bundle_root: Option<&Path>,
) -> Result<(), CacheIntegrityError> {
    precheck_cache_root_no_mkdir_with_forbidden(cache_root, runtime_bundle_root, &[])
}

/// Pre-validate cache root path integrity & bidirectional overlap against all forbidden roots
/// (including explicitly configured runtime bundle paths under any profile) with ZERO `mkdir`.
pub fn precheck_cache_root_no_mkdir_with_forbidden(
    cache_root: &Path,
    runtime_bundle_root: Option<&Path>,
    forbidden_roots: &[(&str, &Path)],
) -> Result<(), CacheIntegrityError> {
    let (_, _, projected) =
        resolve_and_check_cache_root_projected(cache_root, runtime_bundle_root, forbidden_roots)?;
    let _ = projected;
    Ok(())
}

/// Validate and initialize the controlled cache root directory without following symlinks and
/// refusing any overlap with a read-only frozen Lean runtime bundle BEFORE creating any directory.
pub fn validate_cache_root(
    cache_root: &Path,
    runtime_bundle_root: Option<&Path>,
) -> Result<PathBuf, CacheIntegrityError> {
    validate_cache_root_with_forbidden(cache_root, runtime_bundle_root, &[])
}

/// Validate and initialize the controlled cache root directory without following symlinks and
/// refusing any bidirectional overlap with either the frozen Lean runtime bundle OR any
/// forbidden directory (workspace root, target crate dir, reachable member dirs) BEFORE
/// creating any directory.
pub fn validate_cache_root_with_forbidden(
    cache_root: &Path,
    runtime_bundle_root: Option<&Path>,
    forbidden_roots: &[(&str, &Path)],
) -> Result<PathBuf, CacheIntegrityError> {
    let (existing_prefix, missing_suffix, _projected) =
        resolve_and_check_cache_root_projected(cache_root, runtime_bundle_root, forbidden_roots)?;
    let abs_root = absolutize_cache_root(cache_root)?;
    create_missing_dirs_no_symlinks(&existing_prefix, &missing_suffix)?;
    ensure_real_directory(&abs_root, "root", false)?;
    let canon_cache = fs::canonicalize(&abs_root).map_err(|e| {
        CacheIntegrityError::new(
            "root",
            format!(
                "failed to canonicalize cache dir {}: {e}",
                cache_root.display()
            ),
        )
    })?;
    check_canonical_overlap(&canon_cache, runtime_bundle_root)?;
    check_forbidden_overlaps(&canon_cache, forbidden_roots)?;
    Ok(canon_cache)
}

fn resolve_and_check_cache_root_projected(
    cache_root: &Path,
    runtime_bundle_root: Option<&Path>,
    forbidden_roots: &[(&str, &Path)],
) -> Result<(PathBuf, Vec<OsString>, PathBuf), CacheIntegrityError> {
    if cache_root.as_os_str().is_empty() || cache_root.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(CacheIntegrityError::new(
            "root",
            "cache directory path must not be empty or contain NUL",
        ));
    }
    let abs_root = absolutize_cache_root(cache_root)?;
    let (existing_prefix, missing_suffix) = project_cache_root_before_create(&abs_root)?;
    let mut projected = fs::canonicalize(&existing_prefix).map_err(|e| {
        CacheIntegrityError::new(
            "root",
            format!(
                "failed to canonicalize existing cache ancestor {}: {e}",
                existing_prefix.display()
            ),
        )
    })?;
    for seg in &missing_suffix {
        projected.push(seg);
    }
    check_canonical_overlap(&projected, runtime_bundle_root)?;
    check_forbidden_overlaps(&projected, forbidden_roots)?;
    Ok((existing_prefix, missing_suffix, projected))
}

fn check_forbidden_overlaps(
    canon_cache: &Path,
    forbidden_roots: &[(&str, &Path)],
) -> Result<(), CacheIntegrityError> {
    for &(label, root) in forbidden_roots {
        check_canonical_overlap_labeled(canon_cache, root, label)?;
    }
    Ok(())
}

fn check_canonical_overlap_labeled(
    canon_cache: &Path,
    forbidden_root: &Path,
    label: &str,
) -> Result<(), CacheIntegrityError> {
    let canon_forbidden = resolve_forbidden_root_projected(forbidden_root, label)?;
    if canon_cache.starts_with(&canon_forbidden) || canon_forbidden.starts_with(canon_cache) {
        return Err(CacheIntegrityError::new(
            "root",
            format!(
                "cache directory {} overlaps with {label} {} (configure --cache-dir outside protected workspace/runtime trees)",
                canon_cache.display(),
                canon_forbidden.display()
            ),
        ));
    }
    Ok(())
}

fn resolve_forbidden_root_projected(
    forbidden_root: &Path,
    label: &str,
) -> Result<PathBuf, CacheIntegrityError> {
    if let Ok(canon) = fs::canonicalize(forbidden_root) {
        return Ok(canon);
    }
    let abs = absolutize_cache_root(forbidden_root)?;
    let (existing, missing) = project_cache_root_before_create(&abs).map_err(|e| {
        CacheIntegrityError::new(
            "root",
            format!(
                "failed to resolve {label} {} for cache overlap check: {}",
                forbidden_root.display(),
                e.message
            ),
        )
    })?;
    let mut projected = fs::canonicalize(&existing).map_err(|e| {
        CacheIntegrityError::new(
            "root",
            format!(
                "failed to canonicalize {label} ancestor {} for cache overlap check: {e}",
                existing.display()
            ),
        )
    })?;
    for seg in missing {
        projected.push(seg);
    }
    Ok(projected)
}

fn absolutize_cache_root(cache_root: &Path) -> Result<PathBuf, CacheIntegrityError> {
    if cache_root.is_absolute() {
        return Ok(cache_root.to_path_buf());
    }
    let cwd = std::env::current_dir().map_err(|e| {
        CacheIntegrityError::new("root", format!("failed to resolve current directory: {e}"))
    })?;
    Ok(cwd.join(cache_root))
}

fn project_cache_root_before_create(
    abs_root: &Path,
) -> Result<(PathBuf, Vec<OsString>), CacheIntegrityError> {
    let mut existing = PathBuf::new();
    let mut missing: Vec<OsString> = Vec::new();
    let mut in_missing_tail = false;

    for comp in abs_root.components() {
        match comp {
            Component::Prefix(p) => existing.push(p.as_os_str()),
            Component::RootDir => existing.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if in_missing_tail {
                    return Err(CacheIntegrityError::new(
                        "root",
                        format!(
                            "refusing `..` across non-existent directory in cache path {}",
                            abs_root.display()
                        ),
                    ));
                }
                if !existing.pop() {
                    return Err(CacheIntegrityError::new(
                        "root",
                        format!(
                            "cache directory path {} escapes filesystem root",
                            abs_root.display()
                        ),
                    ));
                }
            }
            Component::Normal(seg) => {
                if in_missing_tail {
                    missing.push(seg.to_os_string());
                    continue;
                }
                let next = existing.join(seg);
                if probe_existing_cache_dir_component(&next)? {
                    existing = next;
                } else {
                    in_missing_tail = true;
                    missing.push(seg.to_os_string());
                }
            }
        }
    }
    if existing.as_os_str().is_empty() {
        return Err(CacheIntegrityError::new(
            "root",
            format!("no existing ancestor for cache path {}", abs_root.display()),
        ));
    }
    Ok((existing, missing))
}

fn probe_existing_cache_dir_component(path: &Path) -> Result<bool, CacheIntegrityError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CacheIntegrityError::new(
                    "root",
                    format!(
                        "refusing symlink in cache directory path {}",
                        path.display()
                    ),
                ));
            }
            if !meta.file_type().is_dir() {
                return Err(CacheIntegrityError::new(
                    "root",
                    format!(
                        "cache path component {} exists and is not a directory",
                        path.display()
                    ),
                ));
            }
            Ok(true)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(CacheIntegrityError::new(
            "root",
            format!("failed to inspect cache path {}: {e}", path.display()),
        )),
    }
}

fn create_missing_dirs_no_symlinks(
    existing_prefix: &Path,
    missing_suffix: &[OsString],
) -> Result<(), CacheIntegrityError> {
    let mut cur = existing_prefix.to_path_buf();
    for seg in missing_suffix {
        cur.push(seg);
        match fs::create_dir(&cur) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(CacheIntegrityError::new(
                    "root",
                    format!("failed to create cache directory {}: {e}", cur.display()),
                ));
            }
        }
        ensure_real_directory(&cur, "root", false)?;
    }
    Ok(())
}

fn check_canonical_overlap(
    canon_cache: &Path,
    runtime_bundle_root: Option<&Path>,
) -> Result<(), CacheIntegrityError> {
    let Some(rt_root) = runtime_bundle_root else {
        return Ok(());
    };
    let canon_rt = fs::canonicalize(rt_root).map_err(|e| {
        CacheIntegrityError::new(
            "root",
            format!(
                "failed to canonicalize frozen runtime bundle {} for overlap check: {e}",
                rt_root.display()
            ),
        )
    })?;
    if canon_cache.starts_with(&canon_rt) || canon_rt.starts_with(canon_cache) {
        return Err(CacheIntegrityError::new(
            "root",
            format!(
                "cache directory {} overlaps with read-only frozen runtime bundle {}",
                canon_cache.display(),
                canon_rt.display()
            ),
        ));
    }
    Ok(())
}

pub fn lookup_extract_cache(
    cache_root: &Path,
    key: &str,
    slots: &[ExtractCrateSlot<'_>],
) -> Result<ExtractCacheLookup, CacheIntegrityError> {
    let started = Instant::now();
    let Some(entry_dir) = resolve_existing_entry_dir(cache_root, "extract", key)? else {
        return Ok(ExtractCacheLookup::Miss);
    };
    let expected_crates = slots_to_meta(slots);
    let (manifest, verified_payloads) = verify_extract_entry(&entry_dir, key, &expected_crates)?;
    let slot_map: BTreeMap<&str, &Path> = slots
        .iter()
        .map(|s| (s.slot_id.as_str(), s.isolated_dir))
        .collect();
    let staged_writes = map_extract_restore_paths(&verified_payloads, &slot_map)?;
    write_restored_files(&staged_writes, "extract")?;

    Ok(ExtractCacheLookup::Hit(RestoredExtractCache {
        extract_output: CommandOutput {
            exit_code: manifest.exit_code,
            stdout: manifest.stdout,
            stderr: manifest.stderr,
            timed_out: false,
        },
        verified_files: verified_payloads.len(),
        elapsed_ms: started.elapsed().as_millis() as u64,
    }))
}

pub fn store_extract_cache(
    cache_root: &Path,
    key: &str,
    slots: &[ExtractCrateSlot<'_>],
    extract_output: &CommandOutput,
) -> Result<CacheStoreOutcome, CacheIntegrityError> {
    if extract_output.timed_out || extract_output.exit_code != 0 {
        return Ok(CacheStoreOutcome::Skipped);
    }
    validate_cache_key_hex(key, "extract")?;
    let (base_dir, staging_root) = prepare_layer_dirs(cache_root, "extract")?;
    let staging = create_staging_dir(&staging_root, key, "extract")?;
    let payload_root = staging.path().join(ENTRY_PAYLOAD_DIR);
    fs::create_dir_all(&payload_root).map_err(|e| {
        CacheIntegrityError::new("extract", format!("create staging payload dir: {e}"))
    })?;

    let mut files = BTreeMap::new();
    for slot in slots {
        let lean_src = slot.isolated_dir.join("proofs").join("lean");
        if lean_src.is_dir() {
            let slot_dst = payload_root.join(&slot.slot_id);
            copy_dir_and_hash(
                &lean_src,
                &lean_src,
                &slot_dst,
                &slot.slot_id,
                "extract",
                &mut files,
            )?;
        }
    }

    let expected_crates = slots_to_meta(slots);
    let manifest = ExtractCacheManifest {
        schema: EXTRACT_CACHE_SCHEMA.to_string(),
        cache_key: key.to_string(),
        crates: expected_crates.clone(),
        exit_code: extract_output.exit_code,
        timed_out: false,
        stdout: extract_output.stdout.clone(),
        stderr: extract_output.stderr.clone(),
        files: files.clone(),
    };
    write_manifest_and_sidecar(staging.path(), &manifest, "extract")?;
    let final_dir = base_dir.join(key);
    publish_staging_atomically(staging, &final_dir, "extract", files.len(), |winner_dir| {
        verify_extract_entry(winner_dir, key, &expected_crates).map(|(_, p)| p.len())
    })
}

pub fn lookup_model_cache(
    cache_root: &Path,
    key: &str,
    out_dir: &Path,
) -> Result<ModelCacheLookup, CacheIntegrityError> {
    let started = Instant::now();
    let Some(entry_dir) = resolve_existing_entry_dir(cache_root, "model", key)? else {
        return Ok(ModelCacheLookup::Miss);
    };
    let (manifest, verified_payloads) = verify_model_entry(&entry_dir, key)?;
    let staged_writes: Vec<(PathBuf, Vec<u8>)> = verified_payloads
        .into_iter()
        .map(|(rel, bytes)| (out_dir.join(rel), bytes))
        .collect();
    let count = staged_writes.len();
    write_restored_files(&staged_writes, "model")?;

    Ok(ModelCacheLookup::Hit(RestoredModelCache {
        output: CommandOutput {
            exit_code: manifest.exit_code,
            stdout: manifest.stdout,
            stderr: manifest.stderr,
            timed_out: false,
        },
        verified_files: count,
        elapsed_ms: started.elapsed().as_millis() as u64,
    }))
}

pub fn store_model_cache(
    cache_root: &Path,
    key: &str,
    out_dir: &Path,
    model_output: &CommandOutput,
) -> Result<CacheStoreOutcome, CacheIntegrityError> {
    if model_output.timed_out || model_output.exit_code != 0 {
        return Ok(CacheStoreOutcome::Skipped);
    }
    validate_cache_key_hex(key, "model")?;
    let (base_dir, staging_root) = prepare_layer_dirs(cache_root, "model")?;
    let staging = create_staging_dir(&staging_root, key, "model")?;
    let payload_root = staging.path().join(ENTRY_PAYLOAD_DIR);
    fs::create_dir_all(&payload_root).map_err(|e| {
        CacheIntegrityError::new("model", format!("create model staging payload dir: {e}"))
    })?;

    let files = copy_model_outputs_and_hash(out_dir, &payload_root)?;
    if !files.contains_key("Model.olean") {
        return Err(CacheIntegrityError::new(
            "model",
            "compiled Model output directory missing `Model.olean`",
        ));
    }

    let manifest = ModelCacheManifest {
        schema: MODEL_CACHE_SCHEMA.to_string(),
        cache_key: key.to_string(),
        exit_code: model_output.exit_code,
        timed_out: false,
        stdout: model_output.stdout.clone(),
        stderr: model_output.stderr.clone(),
        files: files.clone(),
    };
    write_manifest_and_sidecar(staging.path(), &manifest, "model")?;
    let final_dir = base_dir.join(key);
    publish_staging_atomically(staging, &final_dir, "model", files.len(), |winner_dir| {
        verify_model_entry(winner_dir, key).map(|(_, p)| p.len())
    })
}

fn is_allowed_model_artifact_rel(rel: &str) -> bool {
    !rel.contains('/') && rel.starts_with("Model.") && rel.len() > "Model.".len()
}

fn is_allowed_extract_artifact_subpath(sub_rel: &str) -> bool {
    sub_rel.ends_with(".lean") || sub_rel.ends_with(".llbc")
}

fn validate_extract_payload_rel<'a>(
    rel: &'a str,
    allowed_slots: &BTreeSet<&str>,
) -> Result<(&'a str, &'a str), CacheIntegrityError> {
    validate_rel_cache_path(rel, "extract")?;
    let Some((slot_id, sub_rel)) = rel.split_once('/') else {
        return Err(CacheIntegrityError::new(
            "extract",
            format!("invalid extract payload path `{rel}` (missing crate slot prefix)"),
        ));
    };
    if !allowed_slots.contains(slot_id) {
        return Err(CacheIntegrityError::new(
            "extract",
            format!("unknown crate slot `{slot_id}` in cached extract payload `{rel}`"),
        ));
    }
    validate_rel_cache_path(sub_rel, "extract")?;
    if !is_allowed_extract_artifact_subpath(sub_rel) {
        return Err(CacheIntegrityError::new(
            "extract",
            format!(
                "disallowed extract artifact `{rel}` (only `.lean` and `.llbc` files are permitted)"
            ),
        ));
    }
    Ok((slot_id, sub_rel))
}

type PayloadEntries = Vec<(String, Vec<u8>)>;

fn verify_extract_entry(
    entry_dir: &Path,
    key: &str,
    expected_crates: &[CachedCrateMeta],
) -> Result<(ExtractCacheManifest, PayloadEntries), CacheIntegrityError> {
    let manifest: ExtractCacheManifest = read_and_verify_manifest(
        entry_dir,
        "extract",
        key,
        EXTRACT_CACHE_SCHEMA,
        |m: &ExtractCacheManifest| (&m.schema, &m.cache_key),
    )?;
    if manifest.exit_code != 0 || manifest.timed_out {
        return Err(CacheIntegrityError::new(
            "extract",
            "cached extract entry recorded non-zero exit or timeout",
        ));
    }
    if manifest.crates != expected_crates {
        return Err(CacheIntegrityError::new(
            "extract",
            "cached extract entry crate slot metadata does not match workspace closure",
        ));
    }
    let allowed_slots: BTreeSet<&str> =
        expected_crates.iter().map(|c| c.slot_id.as_str()).collect();
    for rel in manifest.files.keys() {
        validate_extract_payload_rel(rel, &allowed_slots)?;
    }
    let verified_payloads = verify_and_read_payload_files(entry_dir, "extract", &manifest.files)?;
    Ok((manifest, verified_payloads))
}

fn verify_model_entry(
    entry_dir: &Path,
    key: &str,
) -> Result<(ModelCacheManifest, PayloadEntries), CacheIntegrityError> {
    let manifest: ModelCacheManifest = read_and_verify_manifest(
        entry_dir,
        "model",
        key,
        MODEL_CACHE_SCHEMA,
        |m: &ModelCacheManifest| (&m.schema, &m.cache_key),
    )?;
    if manifest.exit_code != 0 || manifest.timed_out {
        return Err(CacheIntegrityError::new(
            "model",
            "cached model entry recorded non-zero exit or timeout",
        ));
    }
    if !manifest.files.contains_key("Model.olean") {
        return Err(CacheIntegrityError::new(
            "model",
            "cached model entry missing required `Model.olean` artifact",
        ));
    }
    for rel in manifest.files.keys() {
        validate_rel_cache_path(rel, "model")?;
        if !is_allowed_model_artifact_rel(rel) {
            return Err(CacheIntegrityError::new(
                "model",
                format!("disallowed model cache artifact `{rel}` (only `Model.*` files permitted)"),
            ));
        }
    }
    let verified_payloads = verify_and_read_payload_files(entry_dir, "model", &manifest.files)?;
    Ok((manifest, verified_payloads))
}

fn copy_model_outputs_and_hash(
    out_dir: &Path,
    payload_root: &Path,
) -> Result<BTreeMap<String, String>, CacheIntegrityError> {
    let mut files = BTreeMap::new();
    let entries = fs::read_dir(out_dir).map_err(|e| {
        CacheIntegrityError::new(
            "model",
            format!("read model out_dir {}: {e}", out_dir.display()),
        )
    })?;
    for entry in entries {
        let entry = entry.map_err(|e| {
            CacheIntegrityError::new("model", format!("read model out_dir entry: {e}"))
        })?;
        let name = os_name_strict(entry.file_name().as_os_str(), "model")?;
        if !is_allowed_model_artifact_rel(&name) {
            continue;
        }
        let src = entry.path();
        let meta = fs::symlink_metadata(&src).map_err(|e| {
            CacheIntegrityError::new("model", format!("stat {}: {e}", src.display()))
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(CacheIntegrityError::new(
                "model",
                format!("unexpected non-regular model artifact {}", src.display()),
            ));
        }
        let bytes = fs::read(&src).map_err(|e| {
            CacheIntegrityError::new("model", format!("read {}: {e}", src.display()))
        })?;
        fs::write(payload_root.join(&name), &bytes)
            .map_err(|e| CacheIntegrityError::new("model", format!("stage {}: {e}", name)))?;
        if files.insert(name.clone(), sha256_bytes(&bytes)).is_some() {
            return Err(CacheIntegrityError::new(
                "model",
                format!("duplicate model artifact key `{name}`"),
            ));
        }
    }
    Ok(files)
}

fn slots_to_meta(slots: &[ExtractCrateSlot<'_>]) -> Vec<CachedCrateMeta> {
    slots
        .iter()
        .map(|s| CachedCrateMeta {
            slot_id: s.slot_id.clone(),
            package_name: s.package_name.to_string(),
            crate_ident: s.crate_ident.to_string(),
            rel_dir: s.rel_dir.to_string(),
        })
        .collect()
}

fn map_extract_restore_paths(
    verified_payloads: &[(String, Vec<u8>)],
    slot_map: &BTreeMap<&str, &Path>,
) -> Result<Vec<(PathBuf, Vec<u8>)>, CacheIntegrityError> {
    let mut out = Vec::with_capacity(verified_payloads.len());
    for (rel, bytes) in verified_payloads {
        let Some((slot_id, sub_rel)) = rel.split_once('/') else {
            return Err(CacheIntegrityError::new(
                "extract",
                format!("invalid extract payload path `{rel}` (missing crate slot prefix)"),
            ));
        };
        let Some(iso_dir) = slot_map.get(slot_id) else {
            return Err(CacheIntegrityError::new(
                "extract",
                format!("unknown crate slot `{slot_id}` in cached extract payload `{rel}`"),
            ));
        };
        validate_rel_cache_path(sub_rel, "extract")?;
        out.push((
            iso_dir.join("proofs").join("lean").join(sub_rel),
            bytes.clone(),
        ));
    }
    Ok(out)
}

fn write_restored_files(
    writes: &[(PathBuf, Vec<u8>)],
    layer: &'static str,
) -> Result<(), CacheIntegrityError> {
    for (dst, bytes) in writes {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                CacheIntegrityError::new(
                    layer,
                    format!("create restore dir {}: {e}", parent.display()),
                )
            })?;
        }
        fs::write(dst, bytes).map_err(|e| {
            CacheIntegrityError::new(layer, format!("write restored {}: {e}", dst.display()))
        })?;
    }
    Ok(())
}

fn prepare_layer_dirs(
    cache_root: &Path,
    layer: &'static str,
) -> Result<(PathBuf, PathBuf), CacheIntegrityError> {
    ensure_real_directory(cache_root, layer, false)?;
    let layer_dir = cache_root.join(layer);
    ensure_real_directory(&layer_dir, layer, true)?;
    let v1_dir = layer_dir.join("v1");
    ensure_real_directory(&v1_dir, layer, true)?;
    let staging_dir = v1_dir.join(STAGING_DIR_NAME);
    ensure_real_directory(&staging_dir, layer, true)?;
    Ok((v1_dir, staging_dir))
}

fn create_staging_dir(
    staging_root: &Path,
    key: &str,
    layer: &'static str,
) -> Result<tempfile::TempDir, CacheIntegrityError> {
    let prefix = format!("{}-", &key[..key.len().min(16)]);
    tempfile::Builder::new()
        .prefix(&prefix)
        .tempdir_in(staging_root)
        .map_err(|e| {
            CacheIntegrityError::new(
                layer,
                format!(
                    "create unique staging dir in {}: {e}",
                    staging_root.display()
                ),
            )
        })
}

fn resolve_existing_entry_dir(
    cache_root: &Path,
    layer: &'static str,
    key: &str,
) -> Result<Option<PathBuf>, CacheIntegrityError> {
    validate_cache_key_hex(key, layer)?;
    ensure_real_directory(cache_root, layer, false)?;
    let layer_dir = cache_root.join(layer);
    if !check_existing_dir_no_symlink(&layer_dir, layer)? {
        return Ok(None);
    }
    let v1_dir = layer_dir.join("v1");
    if !check_existing_dir_no_symlink(&v1_dir, layer)? {
        return Ok(None);
    }
    let entry_dir = v1_dir.join(key);
    if !check_existing_dir_no_symlink(&entry_dir, layer)? {
        return Ok(None);
    }
    Ok(Some(entry_dir))
}

fn validate_cache_key_hex(key: &str, layer: &'static str) -> Result<(), CacheIntegrityError> {
    if key.len() != 64 || !key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(CacheIntegrityError::new(
            layer,
            format!("invalid cache key `{key}` (expected 64 lowercase hex chars)"),
        ));
    }
    Ok(())
}

fn check_existing_dir_no_symlink(
    path: &Path,
    layer: &'static str,
) -> Result<bool, CacheIntegrityError> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(CacheIntegrityError::new(
            layer,
            format!("failed to stat {}: {e}", path.display()),
        )),
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CacheIntegrityError::new(
                    layer,
                    format!("refusing symlink in cache path {}", path.display()),
                ));
            }
            if !meta.file_type().is_dir() {
                return Err(CacheIntegrityError::new(
                    layer,
                    format!("expected directory in cache path {}", path.display()),
                ));
            }
            Ok(true)
        }
    }
}

fn ensure_real_directory(
    path: &Path,
    layer: &'static str,
    create: bool,
) -> Result<(), CacheIntegrityError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CacheIntegrityError::new(
                    layer,
                    format!("refusing symlink at cache directory {}", path.display()),
                ));
            }
            if !meta.file_type().is_dir() {
                return Err(CacheIntegrityError::new(
                    layer,
                    format!(
                        "cache path {} exists and is not a directory",
                        path.display()
                    ),
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound && create => {
            fs::create_dir_all(path).map_err(|err| {
                CacheIntegrityError::new(
                    layer,
                    format!("failed to create cache directory {}: {err}", path.display()),
                )
            })?;
            ensure_real_directory(path, layer, false)
        }
        Err(e) => Err(CacheIntegrityError::new(
            layer,
            format!("cache directory {} unavailable: {e}", path.display()),
        )),
    }
}

fn read_and_verify_manifest<T, F>(
    entry_dir: &Path,
    layer: &'static str,
    expected_key: &str,
    expected_schema: &str,
    extract_header: F,
) -> Result<T, CacheIntegrityError>
where
    T: for<'de> Deserialize<'de>,
    F: FnOnce(&T) -> (&str, &str),
{
    verify_entry_root_layout(entry_dir, layer)?;
    let manifest_bytes = read_regular_file(&entry_dir.join(ENTRY_MANIFEST_NAME), layer)?;
    let sidecar_bytes = read_regular_file(&entry_dir.join(ENTRY_SIDECAR_NAME), layer)?;
    let sidecar_sha = std::str::from_utf8(&sidecar_bytes)
        .map_err(|_| CacheIntegrityError::new(layer, "entry.json.sha256 is not valid UTF-8"))?
        .trim();
    let actual_sha = sha256_bytes(&manifest_bytes);
    if actual_sha != sidecar_sha {
        return Err(CacheIntegrityError::new(
            layer,
            format!(
                "entry.json digest mismatch in {} (expected {sidecar_sha}, actual {actual_sha})",
                entry_dir.display()
            ),
        ));
    }
    let parsed: T = serde_json::from_slice(&manifest_bytes).map_err(|e| {
        CacheIntegrityError::new(
            layer,
            format!("malformed entry.json in {}: {e}", entry_dir.display()),
        )
    })?;
    let (schema, key) = extract_header(&parsed);
    if schema != expected_schema {
        return Err(CacheIntegrityError::new(
            layer,
            format!("unexpected cache entry schema `{schema}` (expected `{expected_schema}`)"),
        ));
    }
    if key != expected_key {
        return Err(CacheIntegrityError::new(
            layer,
            format!("cache entry key `{key}` does not match requested key `{expected_key}`"),
        ));
    }
    Ok(parsed)
}

fn verify_entry_root_layout(
    entry_dir: &Path,
    layer: &'static str,
) -> Result<(), CacheIntegrityError> {
    let mut names = BTreeSet::new();
    let entries = fs::read_dir(entry_dir).map_err(|e| {
        CacheIntegrityError::new(
            layer,
            format!("failed to read cache entry {}: {e}", entry_dir.display()),
        )
    })?;
    for entry in entries {
        let entry = entry.map_err(|e| {
            CacheIntegrityError::new(layer, format!("failed to inspect cache entry child: {e}"))
        })?;
        let name = os_name_strict(entry.file_name().as_os_str(), layer)?;
        let meta = fs::symlink_metadata(entry.path()).map_err(|e| {
            CacheIntegrityError::new(layer, format!("stat {}: {e}", entry.path().display()))
        })?;
        if meta.file_type().is_symlink() {
            return Err(CacheIntegrityError::new(
                layer,
                format!(
                    "symlink forbidden in cache entry: {}",
                    entry.path().display()
                ),
            ));
        }
        if !names.insert(name.clone()) {
            return Err(CacheIntegrityError::new(
                layer,
                format!("duplicate entry root name `{name}` in cache entry"),
            ));
        }
    }
    let expected: BTreeSet<String> = [ENTRY_MANIFEST_NAME, ENTRY_SIDECAR_NAME, ENTRY_PAYLOAD_DIR]
        .into_iter()
        .map(str::to_string)
        .collect();
    if names != expected {
        return Err(CacheIntegrityError::new(
            layer,
            format!(
                "unexpected cache entry layout in {} (found {:?}, expected {:?})",
                entry_dir.display(),
                names,
                expected
            ),
        ));
    }
    Ok(())
}

fn verify_and_read_payload_files(
    entry_dir: &Path,
    layer: &'static str,
    expected_files: &BTreeMap<String, String>,
) -> Result<Vec<(String, Vec<u8>)>, CacheIntegrityError> {
    let payload_dir = entry_dir.join(ENTRY_PAYLOAD_DIR);
    if !check_existing_dir_no_symlink(&payload_dir, layer)? {
        return Err(CacheIntegrityError::new(
            layer,
            format!("missing payload directory in {}", entry_dir.display()),
        ));
    }
    let mut actual_rel_paths = BTreeSet::new();
    collect_regular_rel_paths(&payload_dir, &payload_dir, layer, &mut actual_rel_paths)?;
    let expected_rel_paths: BTreeSet<String> = expected_files.keys().cloned().collect();
    if actual_rel_paths != expected_rel_paths {
        return Err(CacheIntegrityError::new(
            layer,
            format!(
                "cached payload file set mismatch in {} (actual {} files, manifest {} files)",
                entry_dir.display(),
                actual_rel_paths.len(),
                expected_rel_paths.len()
            ),
        ));
    }
    let mut out = Vec::with_capacity(expected_files.len());
    for (rel, expected_sha) in expected_files {
        validate_rel_cache_path(rel, layer)?;
        let file_path = payload_dir.join(rel);
        let bytes = read_regular_file(&file_path, layer)?;
        let actual_sha = sha256_bytes(&bytes);
        if &actual_sha != expected_sha {
            return Err(CacheIntegrityError::new(
                layer,
                format!(
                    "tampered cached file `{rel}` (expected sha256 {expected_sha}, actual {actual_sha})"
                ),
            ));
        }
        out.push((rel.clone(), bytes));
    }
    Ok(out)
}

fn collect_regular_rel_paths(
    root: &Path,
    cur: &Path,
    layer: &'static str,
    out: &mut BTreeSet<String>,
) -> Result<(), CacheIntegrityError> {
    let entries = fs::read_dir(cur).map_err(|e| {
        CacheIntegrityError::new(layer, format!("read payload dir {}: {e}", cur.display()))
    })?;
    for entry in entries {
        let entry = entry
            .map_err(|e| CacheIntegrityError::new(layer, format!("read payload entry: {e}")))?;
        let _ = os_name_strict(entry.file_name().as_os_str(), layer)?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| {
            CacheIntegrityError::new(layer, format!("stat payload {}: {e}", path.display()))
        })?;
        if meta.file_type().is_symlink() {
            return Err(CacheIntegrityError::new(
                layer,
                format!("symlink forbidden in cache payload: {}", path.display()),
            ));
        }
        if meta.file_type().is_dir() {
            collect_regular_rel_paths(root, &path, layer, out)?;
        } else if meta.file_type().is_file() {
            let rel = rel_path_strict(root, &path, layer)?;
            if !out.insert(rel.clone()) {
                return Err(CacheIntegrityError::new(
                    layer,
                    format!("duplicate normalized payload path `{rel}`"),
                ));
            }
        } else {
            return Err(CacheIntegrityError::new(
                layer,
                format!(
                    "non-regular file forbidden in cache payload: {}",
                    path.display()
                ),
            ));
        }
    }
    Ok(())
}

fn copy_dir_and_hash(
    src_root: &Path,
    cur_src: &Path,
    dst_root: &Path,
    slot_prefix: &str,
    layer: &'static str,
    files: &mut BTreeMap<String, String>,
) -> Result<(), CacheIntegrityError> {
    let entries = fs::read_dir(cur_src).map_err(|e| {
        CacheIntegrityError::new(
            layer,
            format!("read extract dir {}: {e}", cur_src.display()),
        )
    })?;
    for entry in entries {
        let entry = entry
            .map_err(|e| CacheIntegrityError::new(layer, format!("read extract entry: {e}")))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| {
            CacheIntegrityError::new(layer, format!("stat {}: {e}", path.display()))
        })?;
        if meta.file_type().is_symlink() {
            return Err(CacheIntegrityError::new(
                layer,
                format!("refusing to cache symlink {}", path.display()),
            ));
        }
        if meta.file_type().is_dir() {
            copy_dir_and_hash(src_root, &path, dst_root, slot_prefix, layer, files)?;
        } else if meta.file_type().is_file() {
            let rel = rel_path_strict(src_root, &path, layer)?;
            if !is_allowed_extract_artifact_subpath(&rel) {
                continue;
            }
            let bytes = fs::read(&path).map_err(|e| {
                CacheIntegrityError::new(layer, format!("read {}: {e}", path.display()))
            })?;
            let dst = dst_root.join(&rel);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent).map_err(|e| {
                    CacheIntegrityError::new(layer, format!("create staging dir: {e}"))
                })?;
            }
            fs::write(&dst, &bytes).map_err(|e| {
                CacheIntegrityError::new(
                    layer,
                    format!("write staging file {}: {e}", dst.display()),
                )
            })?;
            let full_key = format!("{slot_prefix}/{rel}");
            if files
                .insert(full_key.clone(), sha256_bytes(&bytes))
                .is_some()
            {
                return Err(CacheIntegrityError::new(
                    layer,
                    format!("duplicate extract payload key `{full_key}`"),
                ));
            }
        } else {
            return Err(CacheIntegrityError::new(
                layer,
                format!("refusing to cache non-regular file {}", path.display()),
            ));
        }
    }
    Ok(())
}

fn read_regular_file(path: &Path, layer: &'static str) -> Result<Vec<u8>, CacheIntegrityError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| CacheIntegrityError::new(layer, format!("stat {}: {e}", path.display())))?;
    if meta.file_type().is_symlink() {
        return Err(CacheIntegrityError::new(
            layer,
            format!("symlink forbidden in cache: {}", path.display()),
        ));
    }
    if !meta.file_type().is_file() {
        return Err(CacheIntegrityError::new(
            layer,
            format!("non-regular file in cache: {}", path.display()),
        ));
    }
    fs::read(path)
        .map_err(|e| CacheIntegrityError::new(layer, format!("read {}: {e}", path.display())))
}

fn write_manifest_and_sidecar<T: Serialize>(
    staging_dir: &Path,
    manifest: &T,
    layer: &'static str,
) -> Result<(), CacheIntegrityError> {
    let raw = serde_json::to_vec_pretty(manifest)
        .map_err(|e| CacheIntegrityError::new(layer, format!("serialize cache manifest: {e}")))?;
    let sha = sha256_bytes(&raw);
    fs::write(staging_dir.join(ENTRY_MANIFEST_NAME), &raw)
        .map_err(|e| CacheIntegrityError::new(layer, format!("write entry.json: {e}")))?;
    fs::write(staging_dir.join(ENTRY_SIDECAR_NAME), format!("{sha}\n"))
        .map_err(|e| CacheIntegrityError::new(layer, format!("write entry.json.sha256: {e}")))?;
    Ok(())
}

fn publish_staging_atomically<F>(
    staging: tempfile::TempDir,
    final_dir: &Path,
    layer: &'static str,
    staged_files: usize,
    verify_winner: F,
) -> Result<CacheStoreOutcome, CacheIntegrityError>
where
    F: FnOnce(&Path) -> Result<usize, CacheIntegrityError>,
{
    if check_existing_dir_no_symlink(final_dir, layer)? {
        drop(staging);
        let winner_files = verify_winner(final_dir)?;
        return Ok(CacheStoreOutcome::VerifiedConcurrentWinner {
            verified_files: winner_files,
        });
    }
    let staging_path = staging.keep();
    match fs::rename(&staging_path, final_dir) {
        Ok(()) => Ok(CacheStoreOutcome::Published {
            verified_files: staged_files,
        }),
        Err(err) => {
            let _ = fs::remove_dir_all(&staging_path);
            if check_existing_dir_no_symlink(final_dir, layer)? {
                let winner_files = verify_winner(final_dir)?;
                return Ok(CacheStoreOutcome::VerifiedConcurrentWinner {
                    verified_files: winner_files,
                });
            }
            Err(CacheIntegrityError::new(
                layer,
                format!(
                    "atomic publish of cache entry {} failed: {err}",
                    final_dir.display()
                ),
            ))
        }
    }
}

fn os_name_strict(name: &OsStr, layer: &'static str) -> Result<String, CacheIntegrityError> {
    let Some(s) = name.to_str() else {
        return Err(CacheIntegrityError::new(
            layer,
            "non-UTF-8 file name forbidden in cache",
        ));
    };
    if s.is_empty()
        || s == "."
        || s == ".."
        || s.contains('/')
        || s.contains('\\')
        || s.contains('\0')
    {
        return Err(CacheIntegrityError::new(
            layer,
            format!("invalid cache path segment `{s}`"),
        ));
    }
    Ok(s.to_string())
}

fn rel_path_strict(
    root: &Path,
    path: &Path,
    layer: &'static str,
) -> Result<String, CacheIntegrityError> {
    let rel = path
        .strip_prefix(root)
        .map_err(|_| CacheIntegrityError::new(layer, "cache payload strip_prefix failed"))?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        let Component::Normal(seg) = comp else {
            return Err(CacheIntegrityError::new(
                layer,
                format!("unsafe path component in cache path {}", path.display()),
            ));
        };
        parts.push(os_name_strict(seg, layer)?);
    }
    if parts.is_empty() {
        return Err(CacheIntegrityError::new(
            layer,
            format!("empty relative cache path for {}", path.display()),
        ));
    }
    let joined = parts.join("/");
    validate_rel_cache_path(&joined, layer)?;
    Ok(joined)
}

fn validate_rel_cache_path(rel: &str, layer: &'static str) -> Result<(), CacheIntegrityError> {
    if rel.is_empty()
        || rel.contains('\0')
        || rel.contains('\\')
        || rel.starts_with('/')
        || rel.ends_with('/')
        || rel.contains("//")
    {
        return Err(CacheIntegrityError::new(
            layer,
            format!("invalid relative cache payload path `{rel}`"),
        ));
    }
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(CacheIntegrityError::new(
                layer,
                format!("unsafe path segment `{seg}` in cache payload path `{rel}`"),
            ));
        }
    }
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(seg) if !seg.is_empty() => {}
            _ => {
                return Err(CacheIntegrityError::new(
                    layer,
                    format!("unsafe path component in cache payload path `{rel}`"),
                ));
            }
        }
    }
    Ok(())
}
