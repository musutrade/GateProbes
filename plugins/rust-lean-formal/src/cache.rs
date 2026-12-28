use crate::cli::VerificationMode;
use crate::process::CommandOutput;
use crate::runtime::{sha256_bytes, RuntimeProfile};
use crate::workspace::IsolatedWorkspace;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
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

/// Validate and initialize the controlled cache root directory without following symlinks and
/// refusing any overlap with a read-only frozen Lean runtime bundle.
pub fn validate_cache_root(
    cache_root: &Path,
    runtime_bundle_root: Option<&Path>,
) -> Result<PathBuf, CacheIntegrityError> {
    if cache_root.as_os_str().is_empty() {
        return Err(CacheIntegrityError::new(
            "root",
            "cache directory path must not be empty",
        ));
    }
    check_cache_root_not_overlapping_runtime_before_create(cache_root, runtime_bundle_root)?;
    ensure_real_directory(cache_root, "root", true)?;
    let canon_cache = fs::canonicalize(cache_root).map_err(|e| {
        CacheIntegrityError::new(
            "root",
            format!(
                "failed to canonicalize cache dir {}: {e}",
                cache_root.display()
            ),
        )
    })?;
    check_canonical_overlap(&canon_cache, runtime_bundle_root)?;
    Ok(canon_cache)
}

fn check_cache_root_not_overlapping_runtime_before_create(
    cache_root: &Path,
    runtime_bundle_root: Option<&Path>,
) -> Result<(), CacheIntegrityError> {
    if let Ok(meta) = fs::symlink_metadata(cache_root) {
        if meta.file_type().is_symlink() {
            return Err(CacheIntegrityError::new(
                "root",
                format!(
                    "refusing symlink at cache directory {}",
                    cache_root.display()
                ),
            ));
        }
    }
    let Some(rt_root) = runtime_bundle_root else {
        return Ok(());
    };
    let mut probe = cache_root.to_path_buf();
    let mut suffix = Vec::new();
    while !probe.exists() {
        let Some(name) = probe.file_name() else {
            break;
        };
        suffix.push(name.to_os_string());
        let Some(parent) = probe.parent() else {
            break;
        };
        probe = parent.to_path_buf();
    }
    if let Ok(mut projected) = fs::canonicalize(&probe) {
        for seg in suffix.into_iter().rev() {
            projected.push(seg);
        }
        check_canonical_overlap(&projected, Some(rt_root))?;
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
    if let Ok(canon_rt) = fs::canonicalize(rt_root) {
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
    let manifest: ExtractCacheManifest = read_and_verify_manifest(
        &entry_dir,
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
    let expected_crates = slots_to_meta(slots);
    if manifest.crates != expected_crates {
        return Err(CacheIntegrityError::new(
            "extract",
            "cached extract entry crate slot metadata does not match workspace closure",
        ));
    }

    let verified_payloads = verify_and_read_payload_files(&entry_dir, "extract", &manifest.files)?;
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
) -> Result<usize, CacheIntegrityError> {
    if extract_output.timed_out || extract_output.exit_code != 0 {
        return Ok(0);
    }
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

    let manifest = ExtractCacheManifest {
        schema: EXTRACT_CACHE_SCHEMA.to_string(),
        cache_key: key.to_string(),
        crates: slots_to_meta(slots),
        exit_code: extract_output.exit_code,
        timed_out: false,
        stdout: extract_output.stdout.clone(),
        stderr: extract_output.stderr.clone(),
        files: files.clone(),
    };
    write_manifest_and_sidecar(staging.path(), &manifest, "extract")?;
    let final_dir = base_dir.join(key);
    publish_staging_atomically(staging, &final_dir, "extract", key, EXTRACT_CACHE_SCHEMA)?;
    Ok(files.len())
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
    let manifest: ModelCacheManifest = read_and_verify_manifest(
        &entry_dir,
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

    let verified_payloads = verify_and_read_payload_files(&entry_dir, "model", &manifest.files)?;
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
) -> Result<usize, CacheIntegrityError> {
    if model_output.timed_out || model_output.exit_code != 0 {
        return Ok(0);
    }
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
    publish_staging_atomically(staging, &final_dir, "model", key, MODEL_CACHE_SCHEMA)?;
    Ok(files.len())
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
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with("Model.") {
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
        files.insert(name, sha256_bytes(&bytes));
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
        let name = entry.file_name().to_string_lossy().into_owned();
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
        names.insert(name);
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
            let rel = path
                .strip_prefix(root)
                .map_err(|_| CacheIntegrityError::new(layer, "payload strip_prefix failed"))?
                .to_string_lossy()
                .replace('\\', "/");
            out.insert(rel);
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
            let rel = path
                .strip_prefix(src_root)
                .map_err(|_| CacheIntegrityError::new(layer, "extract strip_prefix failed"))?
                .to_string_lossy()
                .replace('\\', "/");
            validate_rel_cache_path(&rel, layer)?;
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
            files.insert(format!("{slot_prefix}/{rel}"), sha256_bytes(&bytes));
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

fn publish_staging_atomically(
    staging: tempfile::TempDir,
    final_dir: &Path,
    layer: &'static str,
    key: &str,
    expected_schema: &str,
) -> Result<(), CacheIntegrityError> {
    if check_existing_dir_no_symlink(final_dir, layer)? {
        verify_published_winner(final_dir, layer, key, expected_schema)?;
        return Ok(());
    }
    let staging_path = staging.keep();
    match fs::rename(&staging_path, final_dir) {
        Ok(()) => Ok(()),
        Err(err) => {
            let _ = fs::remove_dir_all(&staging_path);
            if check_existing_dir_no_symlink(final_dir, layer)? {
                verify_published_winner(final_dir, layer, key, expected_schema)?;
                return Ok(());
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

fn verify_published_winner(
    final_dir: &Path,
    layer: &'static str,
    key: &str,
    expected_schema: &str,
) -> Result<(), CacheIntegrityError> {
    if expected_schema == EXTRACT_CACHE_SCHEMA {
        let m: ExtractCacheManifest = read_and_verify_manifest(
            final_dir,
            layer,
            key,
            expected_schema,
            |m: &ExtractCacheManifest| (&m.schema, &m.cache_key),
        )?;
        let _ = verify_and_read_payload_files(final_dir, layer, &m.files)?;
    } else {
        let m: ModelCacheManifest = read_and_verify_manifest(
            final_dir,
            layer,
            key,
            expected_schema,
            |m: &ModelCacheManifest| (&m.schema, &m.cache_key),
        )?;
        let _ = verify_and_read_payload_files(final_dir, layer, &m.files)?;
    }
    Ok(())
}

fn validate_rel_cache_path(rel: &str, layer: &'static str) -> Result<(), CacheIntegrityError> {
    if rel.is_empty()
        || rel.contains('\0')
        || rel.contains('\\')
        || rel.starts_with('/')
        || rel.contains("//")
    {
        return Err(CacheIntegrityError::new(
            layer,
            format!("invalid relative cache payload path `{rel}`"),
        ));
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
