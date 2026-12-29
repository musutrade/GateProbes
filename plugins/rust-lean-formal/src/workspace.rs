use crate::diagnostics::RootCauseCategory;
use crate::process::{build_isolated_cargo_env, run_with_clean_env_timeout};
use crate::runtime::sha256_bytes;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};
use tempfile::TempDir;

const SKIP_DIRS: &[&str] = &["target", ".git", "node_modules"];
const METADATA_TIMEOUT_SECS: u64 = 120;
const BUILD_DEP_SECTIONS: &[&str] = &["build-dependencies", "build_dependencies"];
const NORMAL_AND_BUILD_DEP_SECTIONS: &[&str] =
    &["dependencies", "build-dependencies", "build_dependencies"];
const ALL_DEP_SECTIONS: &[&str] = &[
    "dependencies",
    "build-dependencies",
    "build_dependencies",
    "dev-dependencies",
    "dev_dependencies",
];

const FORBIDDEN_CFG_KEYS: &[&str] = &[
    "test",
    "debug_assertions",
    "hax",
    "hax_compilation",
    "hax_backend_lean",
    "anodized_hax",
    "feature",
    "not",
    "all",
    "any",
    "cfg",
];

#[derive(Debug, Clone)]
pub struct WorkspacePrepError {
    pub category: RootCauseCategory,
    pub message: String,
    pub path: Option<String>,
    pub exit_code: Option<i32>,
    pub raw_diagnostics: String,
}

impl WorkspacePrepError {
    pub fn escape(path: impl Into<String>, message: impl Into<String>) -> Self {
        let msg = message.into();
        Self {
            category: RootCauseCategory::WorkspaceBoundaryEscape,
            raw_diagnostics: msg.clone(),
            message: msg,
            path: Some(path.into()),
            exit_code: None,
        }
    }

    pub fn missing_dep(path: impl Into<String>, message: impl Into<String>) -> Self {
        let msg = message.into();
        Self {
            category: RootCauseCategory::MissingWorkspaceDependency,
            raw_diagnostics: msg.clone(),
            message: msg,
            path: Some(path.into()),
            exit_code: None,
        }
    }

    pub fn lockfile(path: Option<String>, message: impl Into<String>, raw: String) -> Self {
        Self {
            category: RootCauseCategory::LockfileError,
            message: message.into(),
            path,
            exit_code: None,
            raw_diagnostics: raw,
        }
    }

    pub fn unsupported_dep(path: Option<String>, message: impl Into<String>, raw: String) -> Self {
        Self {
            category: RootCauseCategory::UnsupportedDependency,
            message: message.into(),
            path,
            exit_code: None,
            raw_diagnostics: raw,
        }
    }

    pub fn unsupported_flag(message: impl Into<String>, raw: String) -> Self {
        Self {
            category: RootCauseCategory::UnsupportedFeatureOrCfg,
            message: message.into(),
            path: None,
            exit_code: None,
            raw_diagnostics: raw,
        }
    }

    pub fn resolution(path: Option<String>, message: impl Into<String>, raw: String) -> Self {
        Self {
            category: RootCauseCategory::WorkspaceResolutionError,
            message: message.into(),
            path,
            exit_code: None,
            raw_diagnostics: raw,
        }
    }

    pub fn with_exit_code(mut self, code: Option<i32>) -> Self {
        self.exit_code = code;
        self
    }
}

impl fmt::Display for WorkspacePrepError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for WorkspacePrepError {}

#[derive(Debug, Clone, Default)]
pub struct WorkspaceBuildOptions<'a> {
    pub package: Option<&'a str>,
    pub features: &'a [String],
    pub no_default_features: bool,
    pub cfg: &'a [String],
    pub require_lockfile: bool,
}

#[derive(Debug, Clone)]
pub struct WorkspacePackageCopy {
    pub package_id: String,
    pub package_name: String,
    pub crate_ident: String,
    pub rel_dir: String,
    pub source_dir: PathBuf,
    pub isolated_dir: PathBuf,
    pub resolved_features: Vec<String>,
    pub has_default_feature: bool,
    pub is_extract_dep: bool,
    pub is_target: bool,
}

#[derive(Debug)]
pub struct IsolatedWorkspace {
    pub _temp: TempDir,
    /// Stable canonical parent directory of the per-run `TempDir` (excluding the random leaf
    /// directory name). Bound into `ExtractCacheKeyInput` so host `TMPDIR` prefix changes
    /// invalidate Layer 1 extraction cache instead of causing cold/warm semantic drift.
    pub temp_parent_dir: PathBuf,
    pub source_workspace_root: PathBuf,
    pub source_crate_dir: PathBuf,
    pub workspace_root: PathBuf,
    pub crate_dir: PathBuf,
    pub crate_rel_dir: String,
    pub crate_name: String,
    pub crate_ident: String,
    pub target_dir: PathBuf,
    pub is_workspace: bool,
    pub manifest_sha256: String,
    pub cargo_lock_sha256: Option<String>,
    pub rust_sources_sha256: BTreeMap<String, String>,
    pub packages: Vec<WorkspacePackageCopy>,
    pub extract_deps: Vec<WorkspacePackageCopy>,
    pub target_resolved_features: Vec<String>,
    pub target_has_default_feature: bool,
    pub resolved_features_by_pkg: BTreeMap<String, Vec<String>>,
    pub validated_cfgs: Vec<String>,
}

struct LocatedWorkspace {
    ws_root: PathBuf,
    is_workspace: bool,
    ws_parsed: Option<toml::Value>,
    target_manifest: PathBuf,
    manifest_sha256: String,
    has_lockfile: bool,
    cargo_lock_sha256: Option<String>,
}

#[derive(Debug, Clone)]
struct MetadataPackage {
    id: String,
    name: String,
    crate_ident: String,
    has_lib_target: bool,
    manifest_path: PathBuf,
    crate_dir: PathBuf,
    rel_dir: String,
    target_src_paths: BTreeSet<PathBuf>,
    resolved_features: Vec<String>,
    resolved_dep_enables: BTreeSet<String>,
}

struct StaticPrecheckResult {
    reachable_dirs: BTreeSet<PathBuf>,
    parsed_manifests: BTreeMap<PathBuf, toml::Value>,
    extra_files_by_dir: BTreeMap<PathBuf, BTreeSet<PathBuf>>,
    #[cfg(test)]
    reachable_scan_counts: BTreeMap<PathBuf, usize>,
}

type ClosureGraph = (
    BTreeSet<String>,
    BTreeMap<String, Vec<String>>,
    BTreeMap<String, Vec<String>>,
);

/// Validate configured Cargo `features` and `--cfg` flags fail-closed before touching Cargo.
pub fn validate_build_flags(
    features: &[String],
    cfgs: &[String],
) -> Result<Vec<String>, WorkspacePrepError> {
    for feat in features {
        validate_feature_name(feat)?;
    }
    let mut validated = Vec::with_capacity(cfgs.len());
    for raw in cfgs {
        validated.push(validate_cfg_flag(raw)?);
    }
    Ok(validated)
}

fn validate_feature_name(feat: &str) -> Result<(), WorkspacePrepError> {
    let f = feat.trim();
    if f.is_empty() || f != feat || f.starts_with('-') || f.contains("..") {
        let msg = format!("invalid or unsupported Cargo feature name `{feat}`");
        return Err(WorkspacePrepError::unsupported_flag(msg.clone(), msg));
    }
    let ok = f
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'/' | b'.' | b'+'));
    if !ok {
        let msg = format!("unsupported character in Cargo feature name `{feat}`");
        return Err(WorkspacePrepError::unsupported_flag(msg.clone(), msg));
    }
    Ok(())
}

fn validate_cfg_flag(raw: &str) -> Result<String, WorkspacePrepError> {
    let s = raw.trim();
    if s.is_empty() || s != raw || s.starts_with('-') {
        let msg = format!("invalid or unsupported `--cfg` expression `{raw}`");
        return Err(WorkspacePrepError::unsupported_flag(msg.clone(), msg));
    }
    if let Some((k, v)) = s.split_once('=') {
        validate_cfg_ident(k, raw)?;
        let inner = v
            .strip_prefix('"')
            .and_then(|rest| rest.strip_suffix('"'))
            .ok_or_else(|| {
                let msg =
                    format!("unsupported `--cfg` value syntax `{raw}` (expected `key=\"value\"`)");
                WorkspacePrepError::unsupported_flag(msg.clone(), msg)
            })?;
        let val_ok = inner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':'));
        if !val_ok {
            let msg = format!("unsupported character in `--cfg` value `{raw}`");
            return Err(WorkspacePrepError::unsupported_flag(msg.clone(), msg));
        }
        return Ok(s.to_string());
    }
    validate_cfg_ident(s, raw)?;
    Ok(s.to_string())
}

fn validate_cfg_ident(ident: &str, full: &str) -> Result<(), WorkspacePrepError> {
    let mut bytes = ident.bytes();
    let Some(first) = bytes.next() else {
        let msg = format!("empty `--cfg` identifier in `{full}`");
        return Err(WorkspacePrepError::unsupported_flag(msg.clone(), msg));
    };
    let head_ok = first.is_ascii_alphabetic() || first == b'_';
    let tail_ok = bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if !head_ok || !tail_ok {
        let msg = format!("invalid `--cfg` identifier `{ident}` in `{full}`");
        return Err(WorkspacePrepError::unsupported_flag(msg.clone(), msg));
    }
    if FORBIDDEN_CFG_KEYS.contains(&ident) {
        let msg = format!("disallowed reserved `--cfg` key `{ident}` in `{full}`");
        return Err(WorkspacePrepError::unsupported_flag(msg.clone(), msg));
    }
    Ok(())
}

/// Safely hash a manifest file only after verifying it does not traverse an escaping symlink.
pub fn safe_manifest_sha256(manifest_path: &Path) -> Result<String, WorkspacePrepError> {
    let canon = precheck_raw_manifest_entry_before_read(manifest_path)?;
    let bytes = fs::read(&canon).map_err(|e| {
        let msg = format!("failed to read manifest {}: {e}", canon.display());
        WorkspacePrepError::missing_dep(canon.display().to_string(), msg)
    })?;
    Ok(sha256_bytes(&bytes))
}

/// Prepare a fail-closed isolated workspace closure for `manifest_path`:
/// 1. Validates build flags (`features`, `cfg`).
/// 2. Statically pre-checks workspace boundary, symlinks, members, `exclude`, `[patch]`/`[replace]`,
///    `[workspace.dependencies]`, non-virtual root package, `build.rs`, `#[path]`, and all reachable
///    `path` dependencies (including static cycle detection) BEFORE invoking `cargo metadata`
///    (zero reads outside `ws_root`).
/// 3. Runs offline `cargo metadata` (`--locked` when `Cargo.lock` exists) to resolve the exact
///    transitive normal + build dependency closure and per-package feature sets, rejecting divergent
///    normal vs build-dependency feature sets on shared packages.
/// 4. Copies ONLY the validated closure into an isolated `TempDir`, hashes original closure
///    sources/manifests/build scripts and `Cargo.lock` (propagating all read errors), and applies
///    isolated feature activation.
pub fn prepare_isolated_workspace(
    manifest_path: &Path,
    opts: &WorkspaceBuildOptions<'_>,
    cargo_bin: &Path,
    base_env: &BTreeMap<String, String>,
) -> Result<IsolatedWorkspace, WorkspacePrepError> {
    let validated_cfgs = validate_build_flags(opts.features, opts.cfg)?;
    let located = locate_workspace_and_target(manifest_path, opts.package)?;
    let static_res = static_precheck_workspace(&located)?;
    if opts.require_lockfile && !located.has_lockfile {
        let lock_path = located.ws_root.join("Cargo.lock");
        let msg = format!(
            "`require_lockfile` is enabled but Cargo.lock is missing at {}",
            lock_path.display()
        );
        return Err(WorkspacePrepError::lockfile(
            Some(lock_path.display().to_string()),
            msg.clone(),
            msg,
        ));
    }

    let (temp, temp_parent_dir) = create_isolated_temp_dir_in(&std::env::temp_dir())?;
    let target_dir = temp.path().join("target");
    let ws_dest = temp.path().join("ws");

    let meta_json = run_offline_metadata(
        &located,
        &static_res.reachable_dirs,
        opts,
        cargo_bin,
        base_env,
        temp.path(),
        &target_dir,
    )?;

    let (all_pkgs, extract_dep_ids, target_id) =
        resolve_metadata_closure(&located, &meta_json, &static_res.parsed_manifests, opts)?;

    let mut extra_files_by_dir = static_res.extra_files_by_dir;
    refine_extra_files_with_metadata_targets(&located, &all_pkgs, &mut extra_files_by_dir)?;

    copy_closure_into_dest(&located, &all_pkgs, &extra_files_by_dir, &ws_dest)?;
    let rust_sources_sha256 =
        collect_closure_digests(&located, &all_pkgs, &extra_files_by_dir, &ws_dest)?;
    let pkg_copies = build_package_copies(&all_pkgs, &extract_dep_ids, &target_id, &ws_dest)?;
    apply_isolated_feature_activation(&located, &all_pkgs, &ws_dest, opts)?;

    finalize_isolated_workspace(
        temp,
        temp_parent_dir,
        ws_dest,
        target_dir,
        located,
        pkg_copies,
        extract_dep_ids,
        rust_sources_sha256,
        validated_cfgs,
    )
}

/// Canonicalize the stable temporary parent directory BEFORE creating the per-run random
/// `TempDir` via `tempdir_in(&canonical_parent)`. This ensures `isolated.temp_parent_dir`
/// (bound into `ExtractCacheKey`), `isolated._temp.path()`, and every derived isolated
/// subprocess env path (`HOME`/`TMPDIR`/`XDG_*`/`CARGO_HOME`) share the exact same
/// canonical parent representation even when host `TMPDIR` uses non-canonical spellings
/// (e.g. `/tmp/./g4-b`) or symlinks.
pub(crate) fn create_isolated_temp_dir_in(
    raw_parent: &Path,
) -> Result<(TempDir, PathBuf), WorkspacePrepError> {
    let canonical_parent = fs::canonicalize(raw_parent).map_err(|e| {
        let msg = format!(
            "failed to canonicalize isolated temp parent {}: {e}",
            raw_parent.display()
        );
        WorkspacePrepError::resolution(None, msg.clone(), msg)
    })?;
    let temp = tempfile::Builder::new()
        .prefix("hg-rust-lean-")
        .tempdir_in(&canonical_parent)
        .map_err(|e| {
            let msg = format!(
                "failed to create isolated temp directory in {}: {e}",
                canonical_parent.display()
            );
            WorkspacePrepError::resolution(None, msg.clone(), msg)
        })?;
    Ok((temp, canonical_parent))
}

#[allow(clippy::too_many_arguments)]
fn finalize_isolated_workspace(
    temp: TempDir,
    temp_parent_dir: PathBuf,
    ws_dest: PathBuf,
    target_dir: PathBuf,
    located: LocatedWorkspace,
    pkg_copies: Vec<WorkspacePackageCopy>,
    extract_dep_ids: Vec<String>,
    rust_sources_sha256: BTreeMap<String, String>,
    validated_cfgs: Vec<String>,
) -> Result<IsolatedWorkspace, WorkspacePrepError> {
    let target_pkg = pkg_copies
        .iter()
        .find(|p| p.is_target)
        .ok_or_else(|| {
            let msg = "internal error: target package missing from resolved closure".to_string();
            WorkspacePrepError::resolution(None, msg.clone(), msg)
        })?
        .clone();
    let by_id: BTreeMap<&str, &WorkspacePackageCopy> = pkg_copies
        .iter()
        .map(|p| (p.package_id.as_str(), p))
        .collect();
    let extract_deps: Vec<WorkspacePackageCopy> = extract_dep_ids
        .iter()
        .filter_map(|id| by_id.get(id.as_str()).map(|p| (*p).clone()))
        .collect();
    let resolved_features_by_pkg: BTreeMap<String, Vec<String>> = pkg_copies
        .iter()
        .map(|p| (p.package_name.clone(), p.resolved_features.clone()))
        .collect();

    Ok(IsolatedWorkspace {
        _temp: temp,
        temp_parent_dir,
        source_workspace_root: located.ws_root,
        source_crate_dir: target_pkg.source_dir,
        workspace_root: ws_dest,
        crate_dir: target_pkg.isolated_dir,
        crate_rel_dir: target_pkg.rel_dir,
        crate_name: target_pkg.package_name,
        crate_ident: target_pkg.crate_ident,
        target_dir,
        is_workspace: located.is_workspace,
        manifest_sha256: located.manifest_sha256,
        cargo_lock_sha256: located.cargo_lock_sha256,
        rust_sources_sha256,
        packages: pkg_copies,
        extract_deps,
        target_resolved_features: target_pkg.resolved_features,
        target_has_default_feature: target_pkg.has_default_feature,
        resolved_features_by_pkg,
        validated_cfgs,
    })
}

fn precheck_raw_manifest_entry_before_read(
    manifest_path: &Path,
) -> Result<PathBuf, WorkspacePrepError> {
    let abs_manifest = if manifest_path.is_absolute() {
        manifest_path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| {
                let msg = format!("failed to resolve current directory: {e}");
                WorkspacePrepError::resolution(None, msg.clone(), msg)
            })?
            .join(manifest_path)
    };
    let lex_manifest = normalize_lexical(&abs_manifest).ok_or_else(|| {
        WorkspacePrepError::escape(
            manifest_path.display().to_string(),
            format!(
                "manifest path `{}` escapes filesystem root",
                manifest_path.display()
            ),
        )
    })?;
    let lex_parent = lex_manifest.parent().ok_or_else(|| {
        let msg = format!("manifest has no parent: {}", lex_manifest.display());
        WorkspacePrepError::resolution(Some(lex_manifest.display().to_string()), msg.clone(), msg)
    })?;
    check_manifest_ancestors_before_read(&lex_manifest, lex_parent)?;
    check_file_not_escaping_dir(&lex_manifest, lex_parent, "manifest path")?;
    let canon = fs::canonicalize(&lex_manifest).map_err(|e| {
        let msg = format!(
            "failed to resolve manifest {}: {e}",
            manifest_path.display()
        );
        WorkspacePrepError::missing_dep(manifest_path.display().to_string(), msg)
    })?;
    if !canon.is_file() {
        let msg = format!("manifest path is not a file: {}", manifest_path.display());
        return Err(WorkspacePrepError::missing_dep(
            manifest_path.display().to_string(),
            msg,
        ));
    }
    Ok(canon)
}

fn check_manifest_ancestors_before_read(
    lex_manifest: &Path,
    lex_parent: &Path,
) -> Result<(), WorkspacePrepError> {
    if let Ok(pm) = fs::symlink_metadata(lex_parent) {
        if pm.file_type().is_symlink() {
            let grand = lex_parent.parent().unwrap_or(lex_parent);
            let canon_grand = fs::canonicalize(grand).unwrap_or_else(|_| grand.to_path_buf());
            validate_symlink_stays_inside(lex_parent, &canon_grand, "manifest parent directory")?;
        }
    }
    let mut anc = lex_parent.parent();
    while let Some(dir) = anc {
        let cand = dir.join("Cargo.toml");
        if is_workspace_toml_candidate(&cand, dir)? {
            let canon_ws = fs::canonicalize(dir).map_err(|e| {
                let msg = format!("failed to canonicalize {}: {e}", dir.display());
                WorkspacePrepError::resolution(Some(dir.display().to_string()), msg.clone(), msg)
            })?;
            verify_no_escaping_symlinks_between_lex(dir, &canon_ws, lex_manifest)?;
            break;
        }
        anc = dir.parent();
    }
    Ok(())
}

fn is_workspace_toml_candidate(cand: &Path, dir: &Path) -> Result<bool, WorkspacePrepError> {
    match fs::symlink_metadata(cand) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => {
            let msg = format!("failed to inspect {}: {e}", cand.display());
            Err(WorkspacePrepError::resolution(
                Some(cand.display().to_string()),
                msg.clone(),
                msg,
            ))
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                check_file_not_escaping_dir(cand, dir, "enclosing workspace Cargo.toml")?;
            }
            if !meta.file_type().is_file() && !meta.file_type().is_symlink() {
                return Ok(false);
            }
            let parsed = read_toml_file(cand)?;
            Ok(parsed.get("workspace").is_some())
        }
    }
}

fn check_file_not_escaping_dir(
    file_path: &Path,
    dir: &Path,
    label: &str,
) -> Result<(), WorkspacePrepError> {
    let meta = fs::symlink_metadata(file_path).map_err(|e| {
        let msg = format!("manifest not found at {}: {e}", file_path.display());
        WorkspacePrepError::missing_dep(file_path.display().to_string(), msg)
    })?;
    if !meta.file_type().is_file() && !meta.file_type().is_symlink() {
        let msg = format!("path is not a file: {}", file_path.display());
        return Err(WorkspacePrepError::missing_dep(
            file_path.display().to_string(),
            msg,
        ));
    }
    if meta.file_type().is_symlink() {
        let canon_dir = fs::canonicalize(dir).map_err(|e| {
            let msg = format!("failed to canonicalize {}: {e}", dir.display());
            WorkspacePrepError::missing_dep(dir.display().to_string(), msg)
        })?;
        validate_symlink_stays_inside(file_path, &canon_dir, label)?;
    }
    Ok(())
}

fn verify_no_escaping_symlinks_between_lex(
    lex_root: &Path,
    canon_root: &Path,
    lex_path: &Path,
) -> Result<(), WorkspacePrepError> {
    let Ok(rel) = lex_path.strip_prefix(lex_root) else {
        return Ok(());
    };
    let mut cur = lex_root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                let msg = format!("failed to inspect {}: {e}", cur.display());
                return Err(WorkspacePrepError::resolution(
                    Some(cur.display().to_string()),
                    msg.clone(),
                    msg,
                ));
            }
            Ok(meta) if meta.file_type().is_symlink() => {
                validate_symlink_stays_inside(&cur, canon_root, "manifest path")?;
            }
            Ok(_) => {}
        }
    }
    Ok(())
}

fn locate_workspace_and_target(
    manifest_path: &Path,
    package: Option<&str>,
) -> Result<LocatedWorkspace, WorkspacePrepError> {
    let canon_manifest = precheck_raw_manifest_entry_before_read(manifest_path)?;
    let (raw_bytes, parsed) = read_toml_file_with_bytes(&canon_manifest)?;
    let manifest_sha256 = sha256_bytes(&raw_bytes);
    let manifest_dir = canon_manifest
        .parent()
        .ok_or_else(|| {
            let msg = format!("manifest has no parent: {}", canon_manifest.display());
            WorkspacePrepError::resolution(
                Some(canon_manifest.display().to_string()),
                msg.clone(),
                msg,
            )
        })?
        .to_path_buf();

    let (ws_root, is_workspace, ws_parsed) =
        discover_workspace_root(&canon_manifest, &manifest_dir, &parsed)?;
    verify_no_escaping_symlinks_between(&ws_root, manifest_path)?;

    if let Some(ref ws_toml) = ws_parsed {
        precheck_workspace_root_toml(&ws_root, ws_toml)?;
    }
    let target_manifest =
        resolve_target_manifest_safe(&ws_root, &canon_manifest, &parsed, package)?;

    let (has_lockfile, cargo_lock_sha256) = inspect_lockfile_present(&ws_root)?;
    check_optional_root_files(&ws_root)?;

    Ok(LocatedWorkspace {
        ws_root,
        is_workspace,
        ws_parsed,
        target_manifest,
        manifest_sha256,
        has_lockfile,
        cargo_lock_sha256,
    })
}

fn discover_workspace_root(
    canon_manifest: &Path,
    manifest_dir: &Path,
    parsed: &toml::Value,
) -> Result<(PathBuf, bool, Option<toml::Value>), WorkspacePrepError> {
    if parsed.get("workspace").is_some() {
        return Ok((manifest_dir.to_path_buf(), true, Some(parsed.clone())));
    }
    if let Some(ws_rel) = parsed
        .get("package")
        .and_then(|p| p.get("workspace"))
        .and_then(toml::Value::as_str)
    {
        return resolve_explicit_package_workspace(manifest_dir, ws_rel);
    }
    if let Some((anc_dir, anc_toml)) = find_enclosing_workspace_checked(manifest_dir, parsed)? {
        return Ok((anc_dir, true, Some(anc_toml)));
    }
    let _ = canon_manifest;
    Ok((manifest_dir.to_path_buf(), false, None))
}

fn resolve_explicit_package_workspace(
    manifest_dir: &Path,
    ws_rel: &str,
) -> Result<(PathBuf, bool, Option<toml::Value>), WorkspacePrepError> {
    let joined = manifest_dir.join(ws_rel);
    let lex_ws = normalize_lexical(&joined).ok_or_else(|| {
        WorkspacePrepError::escape(
            ws_rel,
            format!("package.workspace `{ws_rel}` escapes filesystem root"),
        )
    })?;
    if !manifest_dir.starts_with(&lex_ws) {
        return Err(WorkspacePrepError::escape(
            ws_rel,
            format!(
                "package.workspace `{ws_rel}` resolves to {} which does not enclose {}",
                lex_ws.display(),
                manifest_dir.display()
            ),
        ));
    }
    let raw_ws_manifest = lex_ws.join("Cargo.toml");
    check_file_not_escaping_dir(&raw_ws_manifest, &lex_ws, "package.workspace Cargo.toml")?;
    let canon_ws = fs::canonicalize(&lex_ws).map_err(|e| {
        let msg = format!("package.workspace `{ws_rel}` cannot be resolved: {e}");
        WorkspacePrepError::missing_dep(joined.display().to_string(), msg)
    })?;
    if !manifest_dir.starts_with(&canon_ws) {
        return Err(WorkspacePrepError::escape(
            ws_rel,
            format!(
                "package.workspace `{ws_rel}` resolves to {} which does not enclose {}",
                canon_ws.display(),
                manifest_dir.display()
            ),
        ));
    }
    let ws_manifest = canon_ws.join("Cargo.toml");
    let ws_toml = read_toml_file(&ws_manifest)?;
    if ws_toml.get("workspace").is_none() {
        let msg = format!(
            "package.workspace `{}` has no [workspace] section",
            ws_manifest.display()
        );
        return Err(WorkspacePrepError::resolution(
            Some(ws_manifest.display().to_string()),
            msg.clone(),
            msg,
        ));
    }
    Ok((canon_ws, true, Some(ws_toml)))
}

fn find_enclosing_workspace_checked(
    manifest_dir: &Path,
    crate_parsed: &toml::Value,
) -> Result<Option<(PathBuf, toml::Value)>, WorkspacePrepError> {
    let mut cur = manifest_dir.parent();
    while let Some(dir) = cur {
        let candidate = dir.join("Cargo.toml");
        if is_workspace_toml_candidate(&candidate, dir)? {
            let parsed = read_toml_file(&candidate)?;
            let canon_ws = fs::canonicalize(dir).map_err(|e| {
                let msg = format!("failed to canonicalize {}: {e}", dir.display());
                WorkspacePrepError::resolution(Some(dir.display().to_string()), msg.clone(), msg)
            })?;
            if let Some(ws) = parsed.get("workspace") {
                if is_dir_in_workspace(&canon_ws, ws, manifest_dir, crate_parsed) {
                    return Ok(Some((canon_ws, parsed)));
                }
            }
            return Ok(None);
        }
        cur = dir.parent();
    }
    Ok(None)
}

fn is_dir_in_workspace(
    ws_root: &Path,
    ws_table: &toml::Value,
    manifest_dir: &Path,
    crate_parsed: &toml::Value,
) -> bool {
    let Ok(rel) = manifest_dir.strip_prefix(ws_root) else {
        return false;
    };
    let rel_str = rel.to_string_lossy().replace('\\', "/");
    if let Some(excludes) = ws_table.get("exclude").and_then(toml::Value::as_array) {
        for ex in excludes.iter().filter_map(toml::Value::as_str) {
            if glob_matches_rel(ex, &rel_str) {
                return false;
            }
        }
    }
    if let Some(members) = ws_table.get("members").and_then(toml::Value::as_array) {
        for m in members.iter().filter_map(toml::Value::as_str) {
            if glob_matches_rel(m, &rel_str) {
                return true;
            }
        }
    }
    manifest_uses_workspace_or_parent_dep(crate_parsed)
}

fn manifest_uses_workspace_or_parent_dep(parsed: &toml::Value) -> bool {
    if let Some(pkg) = parsed.get("package").and_then(toml::Value::as_table) {
        if pkg
            .values()
            .any(|v| v.get("workspace").and_then(toml::Value::as_bool) == Some(true))
        {
            return true;
        }
    }
    for key in ALL_DEP_SECTIONS {
        if let Some(tbl) = parsed.get(key).and_then(toml::Value::as_table) {
            for dep in tbl.values() {
                if dep.get("workspace").and_then(toml::Value::as_bool) == Some(true) {
                    return true;
                }
                if dep
                    .get("path")
                    .and_then(toml::Value::as_str)
                    .is_some_and(|p| p.starts_with(".."))
                {
                    return true;
                }
            }
        }
    }
    false
}

fn inspect_lockfile_present(ws_root: &Path) -> Result<(bool, Option<String>), WorkspacePrepError> {
    let lock_path = ws_root.join("Cargo.lock");
    match fs::symlink_metadata(&lock_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((false, None)),
        Err(e) => {
            let msg = format!("failed to inspect {}: {e}", lock_path.display());
            Err(WorkspacePrepError::lockfile(
                Some(lock_path.display().to_string()),
                msg.clone(),
                msg,
            ))
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                validate_symlink_stays_inside(&lock_path, ws_root, "Cargo.lock")?;
            }
            let bytes = fs::read(&lock_path).map_err(|e| {
                let msg = format!("failed to read {}: {e}", lock_path.display());
                WorkspacePrepError::lockfile(
                    Some(lock_path.display().to_string()),
                    msg.clone(),
                    msg,
                )
            })?;
            Ok((true, Some(sha256_bytes(&bytes))))
        }
    }
}

fn check_optional_root_files(ws_root: &Path) -> Result<(), WorkspacePrepError> {
    for rel in [
        "rust-toolchain.toml",
        "rust-toolchain",
        ".cargo",
        ".cargo/config.toml",
        ".cargo/config",
    ] {
        let p = ws_root.join(rel);
        match fs::symlink_metadata(&p) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                let msg = format!("failed to inspect {}: {e}", p.display());
                return Err(WorkspacePrepError::resolution(
                    Some(p.display().to_string()),
                    msg.clone(),
                    msg,
                ));
            }
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    validate_symlink_stays_inside(&p, ws_root, rel)?;
                }
            }
        }
    }
    Ok(())
}

fn precheck_workspace_root_toml(
    ws_root: &Path,
    ws_toml: &toml::Value,
) -> Result<(), WorkspacePrepError> {
    precheck_patch_and_replace(ws_root, ws_root, ws_toml, None, true)?;
    if let Some(ws) = ws_toml.get("workspace") {
        if let Some(ws_deps) = ws.get("dependencies").and_then(toml::Value::as_table) {
            for (name, spec) in ws_deps {
                if let Some(path_str) = spec.get("path").and_then(toml::Value::as_str) {
                    let label = format!("workspace.dependencies.{name}");
                    let dep_dir =
                        validate_path_within_workspace(ws_root, path_str, ws_root, &label, true)?;
                    validate_existing_file_inside(&dep_dir.join("Cargo.toml"), ws_root, &label)?;
                }
            }
        }
        for (key, must_exist) in [
            ("members", true),
            ("default-members", true),
            ("exclude", false),
        ] {
            if let Some(arr) = ws.get(key).and_then(toml::Value::as_array) {
                for item in arr {
                    let pat = item.as_str().ok_or_else(|| {
                        let msg = format!("non-string entry in [workspace].{key}");
                        WorkspacePrepError::resolution(None, msg.clone(), msg)
                    })?;
                    validate_member_pattern_within_workspace(ws_root, pat, key, must_exist)?;
                }
            }
        }
    }
    Ok(())
}

fn precheck_patch_and_replace(
    manifest_dir: &Path,
    ws_root: &Path,
    parsed: &toml::Value,
    mut queue: Option<&mut VecDeque<(PathBuf, bool)>>,
    strict_dep: bool,
) -> Result<(), WorkspacePrepError> {
    if let Some(patch_tbl) = parsed.get("patch").and_then(toml::Value::as_table) {
        for (source_key, entries) in patch_tbl {
            let Some(entries_tbl) = entries.as_table() else {
                continue;
            };
            for (pkg_name, spec) in entries_tbl {
                let label = format!("patch.{source_key}.{pkg_name}");
                precheck_patch_entry(
                    manifest_dir,
                    ws_root,
                    spec,
                    &label,
                    queue.as_deref_mut(),
                    strict_dep,
                )?;
            }
        }
    }
    if let Some(replace_tbl) = parsed.get("replace").and_then(toml::Value::as_table) {
        for (spec_key, spec) in replace_tbl {
            let label = format!("replace.{spec_key}");
            precheck_patch_entry(
                manifest_dir,
                ws_root,
                spec,
                &label,
                queue.as_deref_mut(),
                strict_dep,
            )?;
        }
    }
    Ok(())
}

fn precheck_patch_entry(
    manifest_dir: &Path,
    ws_root: &Path,
    spec: &toml::Value,
    label: &str,
    queue: Option<&mut VecDeque<(PathBuf, bool)>>,
    strict_dep: bool,
) -> Result<(), WorkspacePrepError> {
    if spec.get("git").is_some() {
        let msg = format!("unsupported git override in `{label}` (offline-only policy)");
        return Err(WorkspacePrepError::unsupported_dep(
            Some(label.to_string()),
            msg.clone(),
            msg,
        ));
    }
    if let Some(path_str) = spec.get("path").and_then(toml::Value::as_str) {
        let dep_dir = validate_path_within_workspace(manifest_dir, path_str, ws_root, label, true)?;
        let dep_manifest =
            validate_existing_file_inside(&dep_dir.join("Cargo.toml"), ws_root, label)?;
        if let Some(q) = queue {
            q.push_back((dep_manifest, strict_dep));
        }
    }
    Ok(())
}

fn resolve_target_manifest_safe(
    ws_root: &Path,
    canon_manifest: &Path,
    parsed: &toml::Value,
    package: Option<&str>,
) -> Result<PathBuf, WorkspacePrepError> {
    if let Some(name) = parsed
        .get("package")
        .and_then(|p| p.get("name"))
        .and_then(toml::Value::as_str)
    {
        if package.is_none() || package == Some(name) {
            return Ok(canon_manifest.to_path_buf());
        }
        if parsed.get("workspace").is_none() {
            let wanted = package.unwrap_or_default();
            let msg =
                format!("manifest package `{name}` does not match requested package `{wanted}`");
            return Err(WorkspacePrepError::resolution(
                Some(canon_manifest.display().to_string()),
                msg.clone(),
                msg,
            ));
        }
    }
    let wanted = package.ok_or_else(|| {
        let msg = "workspace manifest requires `--package` / `crate.package`".to_string();
        WorkspacePrepError::resolution(Some(canon_manifest.display().to_string()), msg.clone(), msg)
    })?;
    let members = expand_workspace_members(ws_root, parsed)?;
    for member_dir in members {
        let cand = member_dir.join("Cargo.toml");
        let Some(safe_cand) =
            validate_member_manifest_if_present(&cand, ws_root, "workspace member Cargo.toml")?
        else {
            continue;
        };
        let m_toml = read_toml_file(&safe_cand)?;
        let pkg_name = m_toml
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(toml::Value::as_str);
        if pkg_name == Some(wanted) {
            return Ok(safe_cand);
        }
    }
    let msg = format!("package `{wanted}` not found in workspace members");
    Err(WorkspacePrepError::missing_dep(wanted, msg))
}

fn validate_member_manifest_if_present(
    cand: &Path,
    ws_root: &Path,
    label: &str,
) -> Result<Option<PathBuf>, WorkspacePrepError> {
    match fs::symlink_metadata(cand) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => {
            let msg = format!("failed to inspect {}: {e}", cand.display());
            Err(WorkspacePrepError::resolution(
                Some(cand.display().to_string()),
                msg.clone(),
                msg,
            ))
        }
        Ok(meta) => {
            if meta.file_type().is_dir() {
                return Ok(None);
            }
            let canon = validate_existing_file_inside(cand, ws_root, label)?;
            Ok(Some(canon))
        }
    }
}

fn expand_workspace_members(
    ws_root: &Path,
    ws_toml: &toml::Value,
) -> Result<Vec<PathBuf>, WorkspacePrepError> {
    let Some(members) = ws_toml
        .get("workspace")
        .and_then(|w| w.get("members"))
        .and_then(toml::Value::as_array)
    else {
        return Ok(Vec::new());
    };
    let mut excludes: Vec<&str> = Vec::new();
    if let Some(arr) = ws_toml
        .get("workspace")
        .and_then(|w| w.get("exclude"))
        .and_then(toml::Value::as_array)
    {
        for item in arr {
            let ex = item.as_str().ok_or_else(|| {
                let msg = "non-string entry in [workspace].exclude".to_string();
                WorkspacePrepError::resolution(None, msg.clone(), msg)
            })?;
            validate_member_pattern_within_workspace(ws_root, ex, "exclude", false)?;
            excludes.push(ex);
        }
    }
    let mut dirs = BTreeSet::new();
    for item in members {
        let pat = item.as_str().ok_or_else(|| {
            let msg = "non-string entry in [workspace].members".to_string();
            WorkspacePrepError::resolution(None, msg.clone(), msg)
        })?;
        expand_member_pattern(ws_root, pat, &excludes, &mut dirs)?;
    }
    Ok(dirs.into_iter().collect())
}

fn validate_member_pattern_within_workspace(
    ws_root: &Path,
    pat: &str,
    field: &str,
    must_exist: bool,
) -> Result<(), WorkspacePrepError> {
    if pat.is_empty() || Path::new(pat).is_absolute() {
        return Err(WorkspacePrepError::escape(
            pat,
            format!("[workspace].{field} entry `{pat}` must be a workspace-relative path"),
        ));
    }
    for comp in Path::new(pat).components() {
        if matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(WorkspacePrepError::escape(
                pat,
                format!(
                    "[workspace].{field} entry `{pat}` escapes workspace root {}",
                    ws_root.display()
                ),
            ));
        }
    }
    let label = format!("workspace.{field}");
    if !pat.contains('*') && !pat.contains('?') {
        validate_path_within_workspace(ws_root, pat, ws_root, &label, must_exist)?;
    } else if let Some(prefix) = static_glob_prefix(pat) {
        validate_path_within_workspace(ws_root, &prefix, ws_root, &label, false)?;
    }
    Ok(())
}

fn static_glob_prefix(pat: &str) -> Option<String> {
    let mut parts = Vec::new();
    for seg in pat.split('/') {
        if seg.contains('*') || seg.contains('?') {
            break;
        }
        if !seg.is_empty() {
            parts.push(seg);
        }
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}

fn expand_member_pattern(
    ws_root: &Path,
    pat: &str,
    excludes: &[&str],
    out: &mut BTreeSet<PathBuf>,
) -> Result<(), WorkspacePrepError> {
    validate_member_pattern_within_workspace(ws_root, pat, "members", true)?;
    if !pat.contains('*') && !pat.contains('?') {
        let dir = validate_path_within_workspace(ws_root, pat, ws_root, "workspace.members", true)?;
        let rel = rel_slash(ws_root, &dir);
        if !excludes.iter().any(|ex| glob_matches_rel(ex, &rel)) {
            out.insert(dir);
        }
        return Ok(());
    }
    let mut candidates = Vec::new();
    collect_dirs_matching_glob(ws_root, ws_root, pat, &mut candidates)?;
    for dir in candidates {
        let rel = rel_slash(ws_root, &dir);
        if excludes.iter().any(|ex| glob_matches_rel(ex, &rel)) {
            continue;
        }
        if validate_member_manifest_if_present(
            &dir.join("Cargo.toml"),
            ws_root,
            "workspace.members",
        )?
        .is_some()
        {
            out.insert(dir);
        }
    }
    Ok(())
}

fn collect_dirs_matching_glob(
    ws_root: &Path,
    cur: &Path,
    pat: &str,
    out: &mut Vec<PathBuf>,
) -> Result<(), WorkspacePrepError> {
    let entries = fs::read_dir(cur).map_err(|e| {
        let msg = format!("failed to read directory {}: {e}", cur.display());
        WorkspacePrepError::resolution(Some(cur.display().to_string()), msg.clone(), msg)
    })?;
    for entry in entries {
        let entry = entry.map_err(|e| {
            let msg = format!("failed to read entry under {}: {e}", cur.display());
            WorkspacePrepError::resolution(Some(cur.display().to_string()), msg.clone(), msg)
        })?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if SKIP_DIRS.contains(&name_str.as_ref()) {
            continue;
        }
        let path = entry.path();
        let ft = entry.file_type().map_err(|e| {
            let msg = format!("failed to stat {}: {e}", path.display());
            WorkspacePrepError::resolution(Some(path.display().to_string()), msg.clone(), msg)
        })?;
        if ft.is_symlink() {
            validate_symlink_stays_inside(&path, ws_root, "workspace member glob")?;
            continue;
        }
        if ft.is_dir() {
            let rel = rel_slash(ws_root, &path);
            if glob_matches_rel(pat, &rel) {
                out.push(path.clone());
            }
            if glob_could_match_descendant(pat, &rel) {
                collect_dirs_matching_glob(ws_root, &path, pat, out)?;
            }
        }
    }
    Ok(())
}

fn static_precheck_workspace(
    located: &LocatedWorkspace,
) -> Result<StaticPrecheckResult, WorkspacePrepError> {
    let ws_deps = located
        .ws_parsed
        .as_ref()
        .and_then(|v| v.get("workspace"))
        .and_then(|w| w.get("dependencies"))
        .and_then(toml::Value::as_table);

    let mut queue = VecDeque::new();
    let mut processed_state: BTreeMap<PathBuf, bool> = BTreeMap::new();
    let mut reachable_manifests = BTreeSet::new();
    let mut reachable_dirs = BTreeSet::new();
    let mut dep_edges: BTreeMap<PathBuf, BTreeSet<PathBuf>> = BTreeMap::new();
    let mut parsed_manifests: BTreeMap<PathBuf, toml::Value> = BTreeMap::new();
    let mut extra_files_by_dir: BTreeMap<PathBuf, BTreeSet<PathBuf>> = BTreeMap::new();
    #[cfg(test)]
    let mut reachable_scan_counts: BTreeMap<PathBuf, usize> = BTreeMap::new();

    seed_precheck_queue(located, &mut queue)?;

    while let Some((manifest, is_reachable)) = queue.pop_front() {
        let canon = validate_existing_file_inside(&manifest, &located.ws_root, "Cargo.toml")?;
        if !should_process_manifest(&processed_state, &canon, is_reachable) {
            continue;
        }
        processed_state.insert(canon.clone(), is_reachable);
        #[cfg(test)]
        if is_reachable {
            *reachable_scan_counts.entry(canon.clone()).or_insert(0) += 1;
        }
        let crate_dir = manifest_parent_dir(&canon)?;
        let parsed = match parsed_manifests.get(&canon) {
            Some(existing) => existing.clone(),
            None => {
                let p = read_toml_file(&canon)?;
                parsed_manifests.insert(canon.clone(), p.clone());
                p
            }
        };
        let extra = precheck_single_manifest(
            &located.ws_root,
            &canon,
            &crate_dir,
            &parsed,
            ws_deps,
            is_reachable,
            &mut queue,
            &mut dep_edges,
        )?;
        if is_reachable {
            reachable_manifests.insert(canon);
            reachable_dirs.insert(crate_dir.clone());
            precheck_dir_tree_symlinks(&crate_dir, &located.ws_root)?;
            let mut crate_extra = extra;
            precheck_crate_rust_path_attrs(
                &crate_dir,
                &located.ws_root,
                &parsed,
                &mut crate_extra,
            )?;
            if !crate_extra.is_empty() {
                extra_files_by_dir
                    .entry(crate_dir)
                    .or_default()
                    .extend(crate_extra);
            }
        }
    }

    detect_manifest_dep_cycle(&reachable_manifests, &dep_edges)?;

    Ok(StaticPrecheckResult {
        reachable_dirs,
        parsed_manifests,
        extra_files_by_dir,
        #[cfg(test)]
        reachable_scan_counts,
    })
}

#[cfg(test)]
pub(crate) fn precheck_workspace_reachable_scan_counts(
    manifest_path: &Path,
    package: Option<&str>,
) -> Result<BTreeMap<PathBuf, usize>, WorkspacePrepError> {
    let located = locate_workspace_and_target(manifest_path, package)?;
    let res = static_precheck_workspace(&located)?;
    Ok(res.reachable_scan_counts)
}

fn should_process_manifest(
    processed_state: &BTreeMap<PathBuf, bool>,
    canon: &Path,
    is_reachable: bool,
) -> bool {
    match processed_state.get(canon) {
        Some(&true) => false,
        Some(&false) => is_reachable,
        None => true,
    }
}

fn manifest_parent_dir(canon: &Path) -> Result<PathBuf, WorkspacePrepError> {
    canon.parent().map(Path::to_path_buf).ok_or_else(|| {
        let msg = format!("manifest has no parent: {}", canon.display());
        WorkspacePrepError::resolution(Some(canon.display().to_string()), msg.clone(), msg)
    })
}

fn seed_precheck_queue(
    located: &LocatedWorkspace,
    queue: &mut VecDeque<(PathBuf, bool)>,
) -> Result<(), WorkspacePrepError> {
    queue.push_back((located.target_manifest.clone(), true));
    let Some(ref ws_toml) = located.ws_parsed else {
        return Ok(());
    };
    if !located.is_workspace {
        return Ok(());
    }
    if ws_toml.get("package").is_some() {
        queue.push_back((located.ws_root.join("Cargo.toml"), false));
    }
    precheck_patch_and_replace(
        &located.ws_root,
        &located.ws_root,
        ws_toml,
        Some(queue),
        true,
    )?;
    if let Some(ws_deps) = ws_toml
        .get("workspace")
        .and_then(|w| w.get("dependencies"))
        .and_then(toml::Value::as_table)
    {
        for (name, spec) in ws_deps {
            if let Some(path_str) = spec.get("path").and_then(toml::Value::as_str) {
                let label = format!("workspace.dependencies.{name}");
                let dep_dir = validate_path_within_workspace(
                    &located.ws_root,
                    path_str,
                    &located.ws_root,
                    &label,
                    true,
                )?;
                let dep_m = validate_existing_file_inside(
                    &dep_dir.join("Cargo.toml"),
                    &located.ws_root,
                    &label,
                )?;
                queue.push_back((dep_m, false));
            }
        }
    }
    for member_dir in expand_workspace_members(&located.ws_root, ws_toml)? {
        let m = member_dir.join("Cargo.toml");
        if let Some(safe_m) = validate_member_manifest_if_present(
            &m,
            &located.ws_root,
            "workspace member Cargo.toml",
        )? {
            queue.push_back((safe_m, false));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn precheck_single_manifest(
    ws_root: &Path,
    canon_manifest: &Path,
    crate_dir: &Path,
    parsed: &toml::Value,
    ws_deps: Option<&toml::map::Map<String, toml::Value>>,
    is_reachable: bool,
    queue: &mut VecDeque<(PathBuf, bool)>,
    dep_edges: &mut BTreeMap<PathBuf, BTreeSet<PathBuf>>,
) -> Result<BTreeSet<PathBuf>, WorkspacePrepError> {
    precheck_patch_and_replace(crate_dir, ws_root, parsed, Some(queue), is_reachable)?;
    let extra_files = precheck_package_file_paths(ws_root, crate_dir, parsed)?;
    precheck_manifest_dep_sections(
        ws_root,
        canon_manifest,
        crate_dir,
        parsed,
        ws_deps,
        is_reachable,
        "",
        queue,
        dep_edges,
    )?;
    if let Some(targets) = parsed.get("target").and_then(toml::Value::as_table) {
        for (cfg_key, tgt_val) in targets {
            let prefix = format!("target.{cfg_key}.");
            precheck_manifest_dep_sections(
                ws_root,
                canon_manifest,
                crate_dir,
                tgt_val,
                ws_deps,
                is_reachable,
                &prefix,
                queue,
                dep_edges,
            )?;
        }
    }
    Ok(extra_files)
}

fn reject_duplicate_legacy_dep_sections(
    table_owner: &toml::Value,
    prefix: &str,
) -> Result<(), WorkspacePrepError> {
    let scope = if prefix.is_empty() {
        "manifest root"
    } else {
        prefix.trim_end_matches('.')
    };
    for (kebab, snake) in [
        ("build-dependencies", "build_dependencies"),
        ("dev-dependencies", "dev_dependencies"),
    ] {
        if table_owner.get(kebab).is_some() && table_owner.get(snake).is_some() {
            let msg = format!("`{scope}` declares both `{kebab}` and legacy `{snake}`");
            return Err(WorkspacePrepError::resolution(None, msg.clone(), msg));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn precheck_manifest_dep_sections(
    ws_root: &Path,
    canon_manifest: &Path,
    crate_dir: &Path,
    table_owner: &toml::Value,
    ws_deps: Option<&toml::map::Map<String, toml::Value>>,
    is_reachable: bool,
    prefix: &str,
    queue: &mut VecDeque<(PathBuf, bool)>,
    dep_edges: &mut BTreeMap<PathBuf, BTreeSet<PathBuf>>,
) -> Result<(), WorkspacePrepError> {
    reject_duplicate_legacy_dep_sections(table_owner, prefix)?;
    for (section, strict_dep, track_cycle) in [
        ("dependencies", is_reachable, true),
        ("build-dependencies", is_reachable, true),
        ("build_dependencies", is_reachable, true),
        ("dev-dependencies", false, false),
        ("dev_dependencies", false, false),
    ] {
        if let Some(tbl) = table_owner.get(section).and_then(toml::Value::as_table) {
            let lbl = format!("{prefix}{section}");
            precheck_dep_table(
                ws_root,
                canon_manifest,
                crate_dir,
                tbl,
                ws_deps,
                strict_dep,
                track_cycle,
                &lbl,
                queue,
                dep_edges,
            )?;
        }
    }
    Ok(())
}

fn precheck_package_file_paths(
    ws_root: &Path,
    crate_dir: &Path,
    parsed: &toml::Value,
) -> Result<BTreeSet<PathBuf>, WorkspacePrepError> {
    let mut extra_files = BTreeSet::new();
    if let Some(pkg) = parsed.get("package") {
        if let Some(build_canon) = precheck_package_section_paths(ws_root, crate_dir, pkg)? {
            extra_files.insert(build_canon);
        }
    }
    let default_build = crate_dir.join("build.rs");
    match fs::symlink_metadata(&default_build) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            let msg = format!("failed to inspect {}: {e}", default_build.display());
            return Err(WorkspacePrepError::resolution(
                Some(default_build.display().to_string()),
                msg.clone(),
                msg,
            ));
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                let target = validate_symlink_stays_inside(&default_build, ws_root, "build.rs")?;
                extra_files.insert(target);
            } else if meta.file_type().is_file() {
                extra_files.insert(default_build);
            }
        }
    }
    if let Some(lib_path) = parsed
        .get("lib")
        .and_then(|l| l.get("path"))
        .and_then(toml::Value::as_str)
    {
        let lib_canon =
            validate_path_within_workspace(crate_dir, lib_path, ws_root, "lib.path", true)?;
        reject_excluded_dir_file(crate_dir, &lib_canon, "lib.path")?;
        extra_files.insert(lib_canon);
    }
    precheck_target_array_paths(ws_root, crate_dir, parsed, &mut extra_files)?;
    Ok(extra_files)
}

fn precheck_package_section_paths(
    ws_root: &Path,
    crate_dir: &Path,
    pkg: &toml::Value,
) -> Result<Option<PathBuf>, WorkspacePrepError> {
    let mut build_file = None;
    if let Some(build_str) = pkg.get("build").and_then(toml::Value::as_str) {
        let canon =
            validate_path_within_workspace(crate_dir, build_str, ws_root, "package.build", true)?;
        reject_excluded_dir_file(crate_dir, &canon, "package.build")?;
        build_file = Some(canon);
    }
    if let Some(ws_str) = pkg.get("workspace").and_then(toml::Value::as_str) {
        let resolved = normalize_lexical(&crate_dir.join(ws_str));
        if resolved.as_deref() != Some(ws_root) {
            return Err(WorkspacePrepError::escape(
                ws_str,
                format!("package.workspace `{ws_str}` escapes workspace root"),
            ));
        }
    }
    Ok(build_file)
}

fn precheck_target_array_paths(
    ws_root: &Path,
    crate_dir: &Path,
    parsed: &toml::Value,
    extra_files: &mut BTreeSet<PathBuf>,
) -> Result<(), WorkspacePrepError> {
    for arr_key in ["bin", "example", "test", "bench"] {
        let Some(items) = parsed.get(arr_key).and_then(toml::Value::as_array) else {
            continue;
        };
        for item in items {
            if let Some(p) = item.get("path").and_then(toml::Value::as_str) {
                let target = validate_path_within_workspace(crate_dir, p, ws_root, arr_key, false)?;
                reject_excluded_dir_file(crate_dir, &target, arr_key)?;
                if target.is_file() {
                    extra_files.insert(target);
                }
            }
        }
    }
    Ok(())
}

fn reject_excluded_dir_file(
    crate_dir: &Path,
    file_path: &Path,
    label: &str,
) -> Result<(), WorkspacePrepError> {
    reject_excluded_dir_path(crate_dir, file_path, label, false)
}

fn reject_excluded_dir_path(
    crate_dir: &Path,
    target_path: &Path,
    label: &str,
    include_leaf: bool,
) -> Result<(), WorkspacePrepError> {
    let Ok(rel) = target_path.strip_prefix(crate_dir) else {
        return Ok(());
    };
    let mut cur = crate_dir.to_path_buf();
    let comps: Vec<_> = rel.components().collect();
    let check_len = if include_leaf {
        comps.len()
    } else {
        comps.len().saturating_sub(1)
    };
    for comp in comps.iter().take(check_len) {
        cur.push(comp);
        let seg = comp.as_os_str().to_string_lossy();
        if should_skip_dir(&seg, &cur) {
            return Err(WorkspacePrepError::escape(
                target_path.display().to_string(),
                format!(
                    "`{label}` path `{}` resides inside excluded directory `{}`",
                    rel.display(),
                    cur.display()
                ),
            ));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn precheck_dep_table(
    ws_root: &Path,
    canon_manifest: &Path,
    crate_dir: &Path,
    tbl: &toml::map::Map<String, toml::Value>,
    ws_deps: Option<&toml::map::Map<String, toml::Value>>,
    strict_dep: bool,
    track_cycle: bool,
    section: &str,
    queue: &mut VecDeque<(PathBuf, bool)>,
    dep_edges: &mut BTreeMap<PathBuf, BTreeSet<PathBuf>>,
) -> Result<(), WorkspacePrepError> {
    for (dep_key, dep_val) in tbl {
        let label = format!("{section}.{dep_key}");
        if dep_val.get("git").is_some() && strict_dep {
            let msg = format!("unsupported git dependency `{label}` (offline workspace policy)");
            return Err(WorkspacePrepError::unsupported_dep(
                Some(label),
                msg.clone(),
                msg,
            ));
        }
        if let Some(path_str) = dep_val.get("path").and_then(toml::Value::as_str) {
            let dep_dir =
                validate_path_within_workspace(crate_dir, path_str, ws_root, &label, true)?;
            let dep_manifest =
                validate_existing_file_inside(&dep_dir.join("Cargo.toml"), ws_root, &label)?;
            if track_cycle {
                dep_edges
                    .entry(canon_manifest.to_path_buf())
                    .or_default()
                    .insert(dep_manifest.clone());
            }
            queue.push_back((dep_manifest, strict_dep));
            continue;
        }
        if dep_val.get("workspace").and_then(toml::Value::as_bool) == Some(true) {
            precheck_workspace_inherited_dep(
                ws_root,
                canon_manifest,
                dep_key,
                dep_val,
                ws_deps,
                strict_dep,
                track_cycle,
                &label,
                queue,
                dep_edges,
            )?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn precheck_workspace_inherited_dep(
    ws_root: &Path,
    canon_manifest: &Path,
    dep_key: &str,
    dep_val: &toml::Value,
    ws_deps: Option<&toml::map::Map<String, toml::Value>>,
    strict_dep: bool,
    track_cycle: bool,
    label: &str,
    queue: &mut VecDeque<(PathBuf, bool)>,
    dep_edges: &mut BTreeMap<PathBuf, BTreeSet<PathBuf>>,
) -> Result<(), WorkspacePrepError> {
    let lookup = dep_val
        .get("package")
        .and_then(toml::Value::as_str)
        .unwrap_or(dep_key);
    let Some(ws_spec) = ws_deps.and_then(|m| m.get(lookup)) else {
        let msg = format!(
            "dependency `{label}` specifies `workspace = true`, but `{lookup}` is missing from [workspace.dependencies]"
        );
        return Err(WorkspacePrepError::missing_dep(label, msg));
    };
    if ws_spec.get("git").is_some() && strict_dep {
        let msg = format!("unsupported workspace git dependency `{label}`");
        return Err(WorkspacePrepError::unsupported_dep(
            Some(label.to_string()),
            msg.clone(),
            msg,
        ));
    }
    if let Some(path_str) = ws_spec.get("path").and_then(toml::Value::as_str) {
        let dep_dir = validate_path_within_workspace(ws_root, path_str, ws_root, label, true)?;
        let dep_manifest =
            validate_existing_file_inside(&dep_dir.join("Cargo.toml"), ws_root, label)?;
        if track_cycle {
            dep_edges
                .entry(canon_manifest.to_path_buf())
                .or_default()
                .insert(dep_manifest.clone());
        }
        queue.push_back((dep_manifest, strict_dep));
    }
    Ok(())
}

fn detect_manifest_dep_cycle(
    reachable_manifests: &BTreeSet<PathBuf>,
    dep_edges: &BTreeMap<PathBuf, BTreeSet<PathBuf>>,
) -> Result<(), WorkspacePrepError> {
    let mut color: BTreeMap<&Path, u8> = BTreeMap::new();
    let mut stack: Vec<&Path> = Vec::new();
    for node in reachable_manifests {
        if color.get(node.as_path()).copied().unwrap_or(0) == 0 {
            dfs_manifest_cycle(node.as_path(), dep_edges, &mut color, &mut stack)?;
        }
    }
    Ok(())
}

fn dfs_manifest_cycle<'a>(
    node: &'a Path,
    dep_edges: &'a BTreeMap<PathBuf, BTreeSet<PathBuf>>,
    color: &mut BTreeMap<&'a Path, u8>,
    stack: &mut Vec<&'a Path>,
) -> Result<(), WorkspacePrepError> {
    color.insert(node, 1);
    stack.push(node);
    if let Some(neighbors) = dep_edges.get(node) {
        for next in neighbors {
            let st = color.get(next.as_path()).copied().unwrap_or(0);
            if st == 1 {
                let chain = format_cycle_chain(stack, next.as_path());
                let msg = format!("cyclic workspace path dependency detected: {chain}");
                return Err(WorkspacePrepError::resolution(
                    Some(next.display().to_string()),
                    msg.clone(),
                    msg,
                ));
            }
            if st == 0 {
                dfs_manifest_cycle(next.as_path(), dep_edges, color, stack)?;
            }
        }
    }
    stack.pop();
    color.insert(node, 2);
    Ok(())
}

fn format_cycle_chain(stack: &[&Path], target: &Path) -> String {
    let start = stack.iter().position(|&p| p == target).unwrap_or(0);
    let mut parts: Vec<String> = stack[start..]
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    parts.push(target.display().to_string());
    parts.join(" -> ")
}

fn precheck_crate_rust_path_attrs(
    crate_dir: &Path,
    ws_root: &Path,
    parsed: &toml::Value,
    extra_files: &mut BTreeSet<PathBuf>,
) -> Result<(), WorkspacePrepError> {
    let explicit_roots: BTreeSet<PathBuf> = extra_files
        .iter()
        .filter(|f| f.is_file())
        .cloned()
        .collect();
    let mut rs_files = BTreeSet::new();
    collect_crate_rs_paths(crate_dir, crate_dir, &mut rs_files)?;
    let mut pending: BTreeSet<(PathBuf, bool)> = BTreeSet::new();
    for f in &explicit_roots {
        pending.insert((f.clone(), true));
    }
    for f in rs_files {
        let is_mod_rs =
            explicit_roots.contains(&f) || is_statically_possible_root_file(crate_dir, &f, parsed);
        pending.insert((f, is_mod_rs));
    }
    run_mod_path_worklist(crate_dir, ws_root, pending, extra_files)
}

fn refine_extra_files_with_metadata_targets(
    located: &LocatedWorkspace,
    pkgs: &[MetadataPackage],
    extra_files_by_dir: &mut BTreeMap<PathBuf, BTreeSet<PathBuf>>,
) -> Result<(), WorkspacePrepError> {
    for pkg in pkgs {
        let mut rs_files = BTreeSet::new();
        collect_crate_rs_paths(&pkg.crate_dir, &pkg.crate_dir, &mut rs_files)?;
        let mut pending: BTreeSet<(PathBuf, bool)> = BTreeSet::new();
        for t in &pkg.target_src_paths {
            if t.is_file() {
                pending.insert((t.clone(), true));
            }
        }
        for f in rs_files {
            if f.file_name().and_then(|n| n.to_str()) == Some("mod.rs") {
                pending.insert((f, true));
            } else if !pkg.target_src_paths.contains(&f) {
                pending.insert((f, false));
            }
        }
        let extra = extra_files_by_dir.entry(pkg.crate_dir.clone()).or_default();
        run_mod_path_worklist(&pkg.crate_dir, &located.ws_root, pending, extra)?;
    }
    Ok(())
}

fn run_mod_path_worklist(
    crate_dir: &Path,
    ws_root: &Path,
    mut pending: BTreeSet<(PathBuf, bool)>,
    extra_files: &mut BTreeSet<PathBuf>,
) -> Result<(), WorkspacePrepError> {
    let mut visited: BTreeSet<(PathBuf, bool)> = BTreeSet::new();
    while let Some((file_path, is_mod_rs)) = pending.pop_first() {
        if !visited.insert((file_path.clone(), is_mod_rs)) {
            continue;
        }
        let scan = precheck_single_rust_file_paths(crate_dir, ws_root, &file_path, is_mod_rs)?;
        for target in scan.extra_files {
            extra_files.insert(target);
        }
        for (mod_file, mod_is_root) in scan.discovered_mods {
            if mod_file.is_file() && !visited.contains(&(mod_file.clone(), mod_is_root)) {
                pending.insert((mod_file, mod_is_root));
            }
        }
    }
    Ok(())
}

fn is_statically_possible_root_file(
    crate_dir: &Path,
    file_path: &Path,
    parsed: &toml::Value,
) -> bool {
    if file_path.file_name().and_then(|n| n.to_str()) == Some("mod.rs") {
        return true;
    }
    let Ok(rel) = file_path.strip_prefix(crate_dir) else {
        return false;
    };
    let comps: Vec<&str> = rel
        .components()
        .filter_map(|c| c.as_os_str().to_str())
        .collect();
    let pkg = parsed.get("package");
    match comps.as_slice() {
        ["build.rs"] | ["src", "lib.rs"] | ["src", "main.rs"] => true,
        ["src", "bin", _] | ["src", "bin", _, "main.rs"] => pkg_auto_enabled(pkg, "autobins"),
        ["examples", _] | ["examples", _, "main.rs"] => pkg_auto_enabled(pkg, "autoexamples"),
        ["tests", _] | ["tests", _, "main.rs"] => pkg_auto_enabled(pkg, "autotests"),
        ["benches", _] | ["benches", _, "main.rs"] => pkg_auto_enabled(pkg, "autobenches"),
        _ => false,
    }
}

fn pkg_auto_enabled(pkg: Option<&toml::Value>, key: &str) -> bool {
    pkg.and_then(|p| p.get(key))
        .and_then(toml::Value::as_bool)
        .unwrap_or(true)
}

fn collect_crate_rs_paths(
    crate_dir: &Path,
    cur: &Path,
    out: &mut BTreeSet<PathBuf>,
) -> Result<(), WorkspacePrepError> {
    let entries = fs::read_dir(cur).map_err(|e| {
        let msg = format!("failed to read directory {}: {e}", cur.display());
        WorkspacePrepError::resolution(Some(cur.display().to_string()), msg.clone(), msg)
    })?;
    for entry in entries {
        let entry = entry.map_err(|e| {
            let msg = format!("failed to read entry in {}: {e}", cur.display());
            WorkspacePrepError::resolution(Some(cur.display().to_string()), msg.clone(), msg)
        })?;
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let ft = entry.file_type().map_err(|e| {
            let msg = format!("failed to stat {}: {e}", path.display());
            WorkspacePrepError::resolution(Some(path.display().to_string()), msg.clone(), msg)
        })?;
        if ft.is_dir() && !should_skip_dir(&name_str, &path) {
            collect_crate_rs_paths(crate_dir, &path, out)?;
        } else if (ft.is_file() || ft.is_symlink())
            && path.extension().and_then(|e| e.to_str()) == Some("rs")
        {
            out.insert(path);
        }
    }
    let _ = crate_dir;
    Ok(())
}

struct SingleFilePathScan {
    extra_files: Vec<PathBuf>,
    discovered_mods: Vec<(PathBuf, bool)>,
}

fn precheck_single_rust_file_paths(
    crate_dir: &Path,
    ws_root: &Path,
    file_path: &Path,
    is_mod_rs: bool,
) -> Result<SingleFilePathScan, WorkspacePrepError> {
    let raw = fs::read_to_string(file_path).map_err(|e| {
        let msg = format!("failed to read Rust source {}: {e}", file_path.display());
        WorkspacePrepError::resolution(Some(file_path.display().to_string()), msg.clone(), msg)
    })?;
    let (tokens, parsed) = match parse_rust_tokens_and_file(&raw, file_path)? {
        Some(pair) => pair,
        None => {
            return Ok(SingleFilePathScan {
                extra_files: Vec::new(),
                discovered_mods: Vec::new(),
            });
        }
    };
    let mut token_mod_spans = BTreeSet::new();
    collect_token_stream_mod_spans(tokens, &mut token_mod_spans);

    let parent_dir = file_path.parent().unwrap_or(crate_dir);
    let inline_child_base = if is_mod_rs {
        parent_dir.to_path_buf()
    } else {
        match file_path.file_stem() {
            Some(stem) => parent_dir.join(stem),
            None => parent_dir.to_path_buf(),
        }
    };
    let mut extra_files = Vec::new();
    let mut discovered_mods = Vec::new();
    let mut visited_mod_spans = BTreeSet::new();
    let mut walker = PathAttrWalker {
        crate_dir,
        ws_root,
        source_file: file_path,
        extra_files: &mut extra_files,
        discovered_mods: &mut discovered_mods,
        visited_mod_spans: &mut visited_mod_spans,
    };
    let scope = ModDirScope {
        attr_base: parent_dir,
        inline_child_base: &inline_child_base,
    };
    walker.visit_items(&parsed.items, scope)?;
    verify_all_mod_tokens_visited(file_path, &token_mod_spans, &visited_mod_spans)?;
    Ok(SingleFilePathScan {
        extra_files,
        discovered_mods,
    })
}

fn parse_rust_tokens_and_file(
    raw: &str,
    file_path: &Path,
) -> Result<Option<(proc_macro2::TokenStream, syn::File)>, WorkspacePrepError> {
    let tokens: proc_macro2::TokenStream = match raw.parse() {
        Ok(ts) => ts,
        Err(err) => {
            if raw.contains("path") || raw.contains("cfg_attr") || raw.contains("mod") {
                let msg = format!(
                    "failed to tokenize Rust source {} to verify `mod`/`#[path]` attributes: {err}",
                    file_path.display()
                );
                return Err(WorkspacePrepError::resolution(
                    Some(file_path.display().to_string()),
                    msg.clone(),
                    msg,
                ));
            }
            return Ok(None);
        }
    };
    match syn::parse2::<syn::File>(tokens.clone()) {
        Ok(f) => Ok(Some((tokens, f))),
        Err(err) => {
            if raw.contains("path") || raw.contains("cfg_attr") || raw.contains("mod") {
                let msg = format!(
                    "failed to parse Rust source {} to verify `#[path]` / `#[cfg_attr]` attributes: {err}",
                    file_path.display()
                );
                return Err(WorkspacePrepError::resolution(
                    Some(file_path.display().to_string()),
                    msg.clone(),
                    msg,
                ));
            }
            Ok(None)
        }
    }
}

fn collect_token_stream_mod_spans(
    stream: proc_macro2::TokenStream,
    out: &mut BTreeSet<(usize, usize)>,
) {
    for tt in stream {
        match tt {
            proc_macro2::TokenTree::Ident(id) if id == "mod" => {
                let sp = id.span().start();
                out.insert((sp.line, sp.column));
            }
            proc_macro2::TokenTree::Group(g) => {
                collect_token_stream_mod_spans(g.stream(), out);
            }
            _ => {}
        }
    }
}

fn verify_all_mod_tokens_visited(
    file_path: &Path,
    token_mod_spans: &BTreeSet<(usize, usize)>,
    visited_mod_spans: &BTreeSet<(usize, usize)>,
) -> Result<(), WorkspacePrepError> {
    if let Some(&(line, col)) = token_mod_spans
        .iter()
        .find(|sp| !visited_mod_spans.contains(sp))
    {
        let msg = format!(
            "unverified `mod` declaration at {}:{}:{} (for example inside a macro or unsupported syntax position); failing closed so `#[path]`/`#[cfg_attr]` cannot bypass workspace precheck",
            file_path.display(),
            line,
            col
        );
        return Err(WorkspacePrepError::resolution(
            Some(file_path.display().to_string()),
            msg.clone(),
            msg,
        ));
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct ModDirScope<'a> {
    attr_base: &'a Path,
    inline_child_base: &'a Path,
}

struct PathAttrWalker<'a> {
    crate_dir: &'a Path,
    ws_root: &'a Path,
    source_file: &'a Path,
    extra_files: &'a mut Vec<PathBuf>,
    discovered_mods: &'a mut Vec<(PathBuf, bool)>,
    visited_mod_spans: &'a mut BTreeSet<(usize, usize)>,
}

impl PathAttrWalker<'_> {
    fn visit_items(
        &mut self,
        items: &[syn::Item],
        scope: ModDirScope<'_>,
    ) -> Result<(), WorkspacePrepError> {
        for item in items {
            self.visit_item(item, scope)?;
        }
        Ok(())
    }

    fn visit_item(
        &mut self,
        item: &syn::Item,
        scope: ModDirScope<'_>,
    ) -> Result<(), WorkspacePrepError> {
        match item {
            syn::Item::Mod(m) => self.visit_mod(m, scope),
            syn::Item::Fn(f) => {
                self.visit_signature(&f.sig, scope)?;
                self.visit_block(&f.block, scope)
            }
            syn::Item::Const(c) => {
                self.visit_generics(&c.generics, scope)?;
                self.visit_type(&c.ty, scope)?;
                self.visit_expr(&c.expr, scope)
            }
            syn::Item::Static(s) => {
                self.visit_type(&s.ty, scope)?;
                self.visit_expr(&s.expr, scope)
            }
            syn::Item::Type(t) => {
                self.visit_generics(&t.generics, scope)?;
                self.visit_type(&t.ty, scope)
            }
            _ => self.visit_adt_or_trait_item(item, scope),
        }
    }

    fn visit_adt_or_trait_item(
        &mut self,
        item: &syn::Item,
        scope: ModDirScope<'_>,
    ) -> Result<(), WorkspacePrepError> {
        match item {
            syn::Item::Struct(s) => {
                self.visit_generics(&s.generics, scope)?;
                self.visit_fields(&s.fields, scope)
            }
            syn::Item::Union(u) => {
                self.visit_generics(&u.generics, scope)?;
                self.visit_fields_named(&u.fields, scope)
            }
            syn::Item::Enum(e) => {
                self.visit_generics(&e.generics, scope)?;
                self.visit_enum_variants(e, scope)
            }
            syn::Item::Impl(i) => self.visit_item_impl(i, scope),
            syn::Item::Trait(t) => {
                self.visit_generics(&t.generics, scope)?;
                self.visit_type_param_bounds(&t.supertraits, scope)?;
                self.visit_trait_items(&t.items, scope)
            }
            syn::Item::TraitAlias(ta) => {
                self.visit_generics(&ta.generics, scope)?;
                self.visit_type_param_bounds(&ta.bounds, scope)
            }
            syn::Item::ForeignMod(fm) => self.visit_foreign_items(&fm.items, scope),
            _ => Ok(()),
        }
    }

    fn visit_item_impl(
        &mut self,
        item_impl: &syn::ItemImpl,
        scope: ModDirScope<'_>,
    ) -> Result<(), WorkspacePrepError> {
        self.visit_generics(&item_impl.generics, scope)?;
        if let Some((_, ref path, _)) = item_impl.trait_ {
            self.visit_path(path, scope)?;
        }
        self.visit_type(&item_impl.self_ty, scope)?;
        self.visit_impl_items(&item_impl.items, scope)
    }

    fn visit_impl_items(
        &mut self,
        items: &[syn::ImplItem],
        scope: ModDirScope<'_>,
    ) -> Result<(), WorkspacePrepError> {
        for item in items {
            match item {
                syn::ImplItem::Fn(f) => {
                    self.visit_signature(&f.sig, scope)?;
                    self.visit_block(&f.block, scope)?;
                }
                syn::ImplItem::Const(c) => {
                    self.visit_generics(&c.generics, scope)?;
                    self.visit_type(&c.ty, scope)?;
                    self.visit_expr(&c.expr, scope)?;
                }
                syn::ImplItem::Type(t) => {
                    self.visit_generics(&t.generics, scope)?;
                    self.visit_type(&t.ty, scope)?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn visit_trait_items(
        &mut self,
        items: &[syn::TraitItem],
        scope: ModDirScope<'_>,
    ) -> Result<(), WorkspacePrepError> {
        for item in items {
            match item {
                syn::TraitItem::Fn(f) => {
                    self.visit_signature(&f.sig, scope)?;
                    if let Some(ref blk) = f.default {
                        self.visit_block(blk, scope)?;
                    }
                }
                syn::TraitItem::Const(c) => {
                    self.visit_generics(&c.generics, scope)?;
                    self.visit_type(&c.ty, scope)?;
                    if let Some((_, ref expr)) = c.default {
                        self.visit_expr(expr, scope)?;
                    }
                }
                syn::TraitItem::Type(t) => {
                    self.visit_generics(&t.generics, scope)?;
                    self.visit_type_param_bounds(&t.bounds, scope)?;
                    if let Some((_, ref ty)) = t.default {
                        self.visit_type(ty, scope)?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn visit_foreign_items(
        &mut self,
        items: &[syn::ForeignItem],
        scope: ModDirScope<'_>,
    ) -> Result<(), WorkspacePrepError> {
        for item in items {
            match item {
                syn::ForeignItem::Fn(f) => self.visit_signature(&f.sig, scope)?,
                syn::ForeignItem::Static(s) => self.visit_type(&s.ty, scope)?,
                syn::ForeignItem::Type(t) => self.visit_generics(&t.generics, scope)?,
                _ => {}
            }
        }
        Ok(())
    }

    fn visit_enum_variants(
        &mut self,
        item_enum: &syn::ItemEnum,
        scope: ModDirScope<'_>,
    ) -> Result<(), WorkspacePrepError> {
        for var in &item_enum.variants {
            self.visit_fields(&var.fields, scope)?;
            if let Some((_, ref expr)) = var.discriminant {
                self.visit_expr(expr, scope)?;
            }
        }
        Ok(())
    }

    fn visit_fields(
        &mut self,
        fields: &syn::Fields,
        scope: ModDirScope<'_>,
    ) -> Result<(), WorkspacePrepError> {
        match fields {
            syn::Fields::Named(n) => self.visit_fields_named(n, scope),
            syn::Fields::Unnamed(u) => {
                for f in &u.unnamed {
                    self.visit_type(&f.ty, scope)?;
                }
                Ok(())
            }
            syn::Fields::Unit => Ok(()),
        }
    }

    fn visit_fields_named(
        &mut self,
        named: &syn::FieldsNamed,
        scope: ModDirScope<'_>,
    ) -> Result<(), WorkspacePrepError> {
        for f in &named.named {
            self.visit_type(&f.ty, scope)?;
        }
        Ok(())
    }

    fn visit_signature(
        &mut self,
        sig: &syn::Signature,
        scope: ModDirScope<'_>,
    ) -> Result<(), WorkspacePrepError> {
        self.visit_generics(&sig.generics, scope)?;
        for arg in &sig.inputs {
            match arg {
                syn::FnArg::Receiver(r) => self.visit_type(&r.ty, scope)?,
                syn::FnArg::Typed(pt) => self.visit_type(&pt.ty, scope)?,
            }
        }
        self.visit_return_type(&sig.output, scope)
    }

    fn visit_return_type(
        &mut self,
        ret: &syn::ReturnType,
        scope: ModDirScope<'_>,
    ) -> Result<(), WorkspacePrepError> {
        if let syn::ReturnType::Type(_, ty) = ret {
            self.visit_type(ty, scope)?;
        }
        Ok(())
    }

    fn visit_generics(
        &mut self,
        generics: &syn::Generics,
        scope: ModDirScope<'_>,
    ) -> Result<(), WorkspacePrepError> {
        for param in &generics.params {
            match param {
                syn::GenericParam::Type(tp) => {
                    self.visit_type_param_bounds(&tp.bounds, scope)?;
                    if let Some(ref ty) = tp.default {
                        self.visit_type(ty, scope)?;
                    }
                }
                syn::GenericParam::Const(cp) => {
                    self.visit_type(&cp.ty, scope)?;
                    if let Some(ref expr) = cp.default {
                        self.visit_expr(expr, scope)?;
                    }
                }
                syn::GenericParam::Lifetime(_) => {}
            }
        }
        if let Some(ref wc) = generics.where_clause {
            for pred in &wc.predicates {
                if let syn::WherePredicate::Type(pt) = pred {
                    self.visit_type(&pt.bounded_ty, scope)?;
                    self.visit_type_param_bounds(&pt.bounds, scope)?;
                }
            }
        }
        Ok(())
    }

    fn visit_type_param_bounds(
        &mut self,
        bounds: &syn::punctuated::Punctuated<syn::TypeParamBound, syn::Token![+]>,
        scope: ModDirScope<'_>,
    ) -> Result<(), WorkspacePrepError> {
        for bound in bounds {
            if let syn::TypeParamBound::Trait(tb) = bound {
                self.visit_path(&tb.path, scope)?;
            }
        }
        Ok(())
    }

    fn visit_type(
        &mut self,
        ty: &syn::Type,
        scope: ModDirScope<'_>,
    ) -> Result<(), WorkspacePrepError> {
        match ty {
            syn::Type::Array(t) => {
                self.visit_type(&t.elem, scope)?;
                self.visit_expr(&t.len, scope)
            }
            syn::Type::Path(t) => {
                self.visit_qself(&t.qself, scope)?;
                self.visit_path(&t.path, scope)
            }
            syn::Type::Reference(t) => self.visit_type(&t.elem, scope),
            syn::Type::Ptr(t) => self.visit_type(&t.elem, scope),
            syn::Type::Slice(t) => self.visit_type(&t.elem, scope),
            syn::Type::Paren(t) => self.visit_type(&t.elem, scope),
            syn::Type::Group(t) => self.visit_type(&t.elem, scope),
            syn::Type::Tuple(t) => self.visit_type_iter(t.elems.iter(), scope),
            syn::Type::BareFn(t) => {
                self.visit_type_iter(t.inputs.iter().map(|i| &i.ty), scope)?;
                self.visit_return_type(&t.output, scope)
            }
            syn::Type::TraitObject(t) => self.visit_type_param_bounds(&t.bounds, scope),
            syn::Type::ImplTrait(t) => self.visit_type_param_bounds(&t.bounds, scope),
            _ => Ok(()),
        }
    }

    fn visit_type_iter<'t, I>(
        &mut self,
        iter: I,
        scope: ModDirScope<'_>,
    ) -> Result<(), WorkspacePrepError>
    where
        I: IntoIterator<Item = &'t syn::Type>,
    {
        for ty in iter {
            self.visit_type(ty, scope)?;
        }
        Ok(())
    }

    fn visit_qself(
        &mut self,
        qself: &Option<syn::QSelf>,
        scope: ModDirScope<'_>,
    ) -> Result<(), WorkspacePrepError> {
        if let Some(qs) = qself {
            self.visit_type(&qs.ty, scope)?;
        }
        Ok(())
    }

    fn visit_path(
        &mut self,
        path: &syn::Path,
        scope: ModDirScope<'_>,
    ) -> Result<(), WorkspacePrepError> {
        for seg in &path.segments {
            match &seg.arguments {
                syn::PathArguments::None => {}
                syn::PathArguments::AngleBracketed(ab) => {
                    self.visit_angle_bracketed_args(ab, scope)?;
                }
                syn::PathArguments::Parenthesized(p) => {
                    self.visit_type_iter(p.inputs.iter(), scope)?;
                    self.visit_return_type(&p.output, scope)?;
                }
            }
        }
        Ok(())
    }

    fn visit_angle_bracketed_args(
        &mut self,
        ab: &syn::AngleBracketedGenericArguments,
        scope: ModDirScope<'_>,
    ) -> Result<(), WorkspacePrepError> {
        for arg in &ab.args {
            match arg {
                syn::GenericArgument::Type(ty) => self.visit_type(ty, scope)?,
                syn::GenericArgument::Const(expr) => self.visit_expr(expr, scope)?,
                syn::GenericArgument::AssocType(a) => {
                    if let Some(ref g) = a.generics {
                        self.visit_angle_bracketed_args(g, scope)?;
                    }
                    self.visit_type(&a.ty, scope)?;
                }
                syn::GenericArgument::AssocConst(a) => {
                    if let Some(ref g) = a.generics {
                        self.visit_angle_bracketed_args(g, scope)?;
                    }
                    self.visit_expr(&a.value, scope)?;
                }
                syn::GenericArgument::Constraint(c) => {
                    if let Some(ref g) = c.generics {
                        self.visit_angle_bracketed_args(g, scope)?;
                    }
                    self.visit_type_param_bounds(&c.bounds, scope)?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn visit_pat(
        &mut self,
        pat: &syn::Pat,
        scope: ModDirScope<'_>,
    ) -> Result<(), WorkspacePrepError> {
        match pat {
            syn::Pat::Type(pt) => {
                self.visit_pat(&pt.pat, scope)?;
                self.visit_type(&pt.ty, scope)
            }
            syn::Pat::Const(pc) => self.visit_block(&pc.block, scope),
            syn::Pat::Path(pp) => {
                self.visit_qself(&pp.qself, scope)?;
                self.visit_path(&pp.path, scope)
            }
            syn::Pat::Paren(p) => self.visit_pat(&p.pat, scope),
            syn::Pat::Reference(r) => self.visit_pat(&r.pat, scope),
            syn::Pat::Ident(i) => match i.subpat {
                Some((_, ref sub)) => self.visit_pat(sub, scope),
                None => Ok(()),
            },
            syn::Pat::Tuple(t) => self.visit_pat_iter(t.elems.iter(), scope),
            syn::Pat::Slice(s) => self.visit_pat_iter(s.elems.iter(), scope),
            syn::Pat::Or(o) => self.visit_pat_iter(o.cases.iter(), scope),
            _ => Ok(()),
        }
    }

    fn visit_pat_iter<'p, I>(
        &mut self,
        iter: I,
        scope: ModDirScope<'_>,
    ) -> Result<(), WorkspacePrepError>
    where
        I: IntoIterator<Item = &'p syn::Pat>,
    {
        for p in iter {
            self.visit_pat(p, scope)?;
        }
        Ok(())
    }

    fn visit_block(
        &mut self,
        block: &syn::Block,
        scope: ModDirScope<'_>,
    ) -> Result<(), WorkspacePrepError> {
        for stmt in &block.stmts {
            match stmt {
                syn::Stmt::Item(it) => self.visit_item(it, scope)?,
                syn::Stmt::Expr(expr, _) => self.visit_expr(expr, scope)?,
                syn::Stmt::Local(local) => {
                    self.visit_pat(&local.pat, scope)?;
                    if let Some(ref init) = local.init {
                        self.visit_expr(&init.expr, scope)?;
                        if let Some((_, ref diverge)) = init.diverge {
                            self.visit_expr(diverge, scope)?;
                        }
                    }
                }
                syn::Stmt::Macro(_) => {}
            }
        }
        Ok(())
    }

    fn visit_expr(
        &mut self,
        expr: &syn::Expr,
        scope: ModDirScope<'_>,
    ) -> Result<(), WorkspacePrepError> {
        if self.visit_block_or_control_expr(expr, scope)? {
            return Ok(());
        }
        if self.visit_compound_expr(expr, scope)? {
            return Ok(());
        }
        self.visit_unary_expr(expr, scope)
    }

    fn visit_block_or_control_expr(
        &mut self,
        expr: &syn::Expr,
        scope: ModDirScope<'_>,
    ) -> Result<bool, WorkspacePrepError> {
        match expr {
            syn::Expr::Block(e) => self.visit_block(&e.block, scope)?,
            syn::Expr::Unsafe(e) => self.visit_block(&e.block, scope)?,
            syn::Expr::Async(e) => self.visit_block(&e.block, scope)?,
            syn::Expr::Const(e) => self.visit_block(&e.block, scope)?,
            syn::Expr::TryBlock(e) => self.visit_block(&e.block, scope)?,
            syn::Expr::Loop(e) => self.visit_block(&e.body, scope)?,
            syn::Expr::While(e) => {
                self.visit_expr(&e.cond, scope)?;
                self.visit_block(&e.body, scope)?;
            }
            syn::Expr::ForLoop(e) => {
                self.visit_pat(&e.pat, scope)?;
                self.visit_expr(&e.expr, scope)?;
                self.visit_block(&e.body, scope)?;
            }
            syn::Expr::If(e) => self.visit_if_expr(e, scope)?,
            syn::Expr::Match(e) => self.visit_match_expr(e, scope)?,
            syn::Expr::Closure(e) => {
                self.visit_pat_iter(e.inputs.iter(), scope)?;
                self.visit_return_type(&e.output, scope)?;
                self.visit_expr(&e.body, scope)?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn visit_if_expr(
        &mut self,
        expr_if: &syn::ExprIf,
        scope: ModDirScope<'_>,
    ) -> Result<(), WorkspacePrepError> {
        self.visit_expr(&expr_if.cond, scope)?;
        self.visit_block(&expr_if.then_branch, scope)?;
        if let Some((_, ref else_branch)) = expr_if.else_branch {
            self.visit_expr(else_branch, scope)?;
        }
        Ok(())
    }

    fn visit_match_expr(
        &mut self,
        expr_match: &syn::ExprMatch,
        scope: ModDirScope<'_>,
    ) -> Result<(), WorkspacePrepError> {
        self.visit_expr(&expr_match.expr, scope)?;
        for arm in &expr_match.arms {
            self.visit_pat(&arm.pat, scope)?;
            if let Some((_, ref guard)) = arm.guard {
                self.visit_expr(guard, scope)?;
            }
            self.visit_expr(&arm.body, scope)?;
        }
        Ok(())
    }

    fn visit_compound_expr(
        &mut self,
        expr: &syn::Expr,
        scope: ModDirScope<'_>,
    ) -> Result<bool, WorkspacePrepError> {
        match expr {
            syn::Expr::Array(e) => self.visit_expr_iter(e.elems.iter(), scope)?,
            syn::Expr::Tuple(e) => self.visit_expr_iter(e.elems.iter(), scope)?,
            syn::Expr::Call(e) => {
                self.visit_expr(&e.func, scope)?;
                self.visit_expr_iter(e.args.iter(), scope)?;
            }
            syn::Expr::MethodCall(e) => {
                self.visit_expr(&e.receiver, scope)?;
                if let Some(ref tf) = e.turbofish {
                    self.visit_angle_bracketed_args(tf, scope)?;
                }
                self.visit_expr_iter(e.args.iter(), scope)?;
            }
            syn::Expr::Struct(e) => {
                self.visit_qself(&e.qself, scope)?;
                self.visit_path(&e.path, scope)?;
                self.visit_expr_iter(e.fields.iter().map(|f| &f.expr), scope)?;
                if let Some(ref rest) = e.rest {
                    self.visit_expr(rest, scope)?;
                }
            }
            syn::Expr::Binary(e) => {
                self.visit_expr(&e.left, scope)?;
                self.visit_expr(&e.right, scope)?;
            }
            syn::Expr::Assign(e) => {
                self.visit_expr(&e.left, scope)?;
                self.visit_expr(&e.right, scope)?;
            }
            syn::Expr::Index(e) => {
                self.visit_expr(&e.expr, scope)?;
                self.visit_expr(&e.index, scope)?;
            }
            syn::Expr::Range(e) => {
                self.visit_opt_expr(e.start.as_deref(), scope)?;
                self.visit_opt_expr(e.end.as_deref(), scope)?;
            }
            syn::Expr::Repeat(e) => {
                self.visit_expr(&e.expr, scope)?;
                self.visit_expr(&e.len, scope)?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn visit_unary_expr(
        &mut self,
        expr: &syn::Expr,
        scope: ModDirScope<'_>,
    ) -> Result<(), WorkspacePrepError> {
        match expr {
            syn::Expr::Path(e) => {
                self.visit_qself(&e.qself, scope)?;
                self.visit_path(&e.path, scope)
            }
            syn::Expr::Await(e) => self.visit_expr(&e.base, scope),
            syn::Expr::Break(e) => self.visit_opt_expr(e.expr.as_deref(), scope),
            syn::Expr::Cast(e) => {
                self.visit_expr(&e.expr, scope)?;
                self.visit_type(&e.ty, scope)
            }
            syn::Expr::Field(e) => self.visit_expr(&e.base, scope),
            syn::Expr::Group(e) => self.visit_expr(&e.expr, scope),
            syn::Expr::Let(e) => {
                self.visit_pat(&e.pat, scope)?;
                self.visit_expr(&e.expr, scope)
            }
            syn::Expr::Paren(e) => self.visit_expr(&e.expr, scope),
            syn::Expr::RawAddr(e) => self.visit_expr(&e.expr, scope),
            syn::Expr::Reference(e) => self.visit_expr(&e.expr, scope),
            syn::Expr::Return(e) => self.visit_opt_expr(e.expr.as_deref(), scope),
            syn::Expr::Try(e) => self.visit_expr(&e.expr, scope),
            syn::Expr::Unary(e) => self.visit_expr(&e.expr, scope),
            syn::Expr::Yield(e) => self.visit_opt_expr(e.expr.as_deref(), scope),
            _ => Ok(()),
        }
    }

    fn visit_opt_expr(
        &mut self,
        expr: Option<&syn::Expr>,
        scope: ModDirScope<'_>,
    ) -> Result<(), WorkspacePrepError> {
        if let Some(e) = expr {
            self.visit_expr(e, scope)?;
        }
        Ok(())
    }

    fn visit_expr_iter<'e, I>(
        &mut self,
        iter: I,
        scope: ModDirScope<'_>,
    ) -> Result<(), WorkspacePrepError>
    where
        I: IntoIterator<Item = &'e syn::Expr>,
    {
        for e in iter {
            self.visit_expr(e, scope)?;
        }
        Ok(())
    }

    fn visit_mod(
        &mut self,
        item_mod: &syn::ItemMod,
        scope: ModDirScope<'_>,
    ) -> Result<(), WorkspacePrepError> {
        let sp = item_mod.mod_token.span.start();
        self.visited_mod_spans.insert((sp.line, sp.column));
        let mod_name = ident_unraw(&item_mod.ident);
        let label = format!("{}::mod {mod_name} #[path]", self.source_file.display());
        let is_inline = item_mod.content.is_some();
        let path_attrs = extract_mod_path_attr_values(&item_mod.attrs, &label)?;
        let unconditional = self.validate_mod_paths(
            &path_attrs.unconditional,
            scope.attr_base,
            &label,
            is_inline,
        )?;
        let conditional =
            self.validate_mod_paths(&path_attrs.conditional, scope.attr_base, &label, is_inline)?;
        let Some((_, ref inline_items)) = item_mod.content else {
            if unconditional.is_empty() {
                self.record_default_out_of_line_mods(scope.inline_child_base, &mod_name);
            }
            for resolved in unconditional.into_iter().chain(conditional) {
                if resolved.is_file() {
                    self.extra_files.push(resolved.clone());
                    self.discovered_mods.push((resolved, true));
                }
            }
            return Ok(());
        };
        let mut candidate_dirs = BTreeSet::new();
        if unconditional.is_empty() {
            candidate_dirs.insert(scope.inline_child_base.join(&mod_name));
        }
        candidate_dirs.extend(unconditional);
        candidate_dirs.extend(conditional);
        for dir in candidate_dirs {
            let child_scope = ModDirScope {
                attr_base: &dir,
                inline_child_base: &dir,
            };
            self.visit_items(inline_items, child_scope)?;
        }
        Ok(())
    }

    fn record_default_out_of_line_mods(&mut self, inline_child_base: &Path, mod_name: &str) {
        let direct = inline_child_base.join(format!("{mod_name}.rs"));
        if direct.starts_with(self.crate_dir) && direct.is_file() {
            self.discovered_mods.push((direct, false));
        }
        let nested = inline_child_base.join(mod_name).join("mod.rs");
        if nested.starts_with(self.crate_dir) && nested.is_file() {
            self.discovered_mods.push((nested, true));
        }
    }

    fn validate_mod_paths(
        &self,
        raw_paths: &[String],
        attr_base: &Path,
        label: &str,
        is_inline: bool,
    ) -> Result<Vec<PathBuf>, WorkspacePrepError> {
        let mut out = Vec::with_capacity(raw_paths.len());
        for custom_rel in raw_paths {
            let resolved = validate_path_within_workspace(
                attr_base,
                custom_rel,
                self.crate_dir,
                label,
                false,
            )?;
            if !resolved.starts_with(self.ws_root) {
                return Err(WorkspacePrepError::escape(
                    custom_rel,
                    format!(
                        "`{label}` escapes workspace root {}",
                        self.ws_root.display()
                    ),
                ));
            }
            reject_excluded_dir_path(self.crate_dir, &resolved, label, is_inline)?;
            out.push(resolved);
        }
        Ok(out)
    }
}

const MAX_CFG_ATTR_DEPTH: usize = 16;

struct ModPathAttrs {
    unconditional: Vec<String>,
    conditional: Vec<String>,
}

/// Strip leading Rust raw-identifier prefix `r#` (per Rust Reference, `r#` is not part of the
/// identifier itself).
pub(crate) fn ident_unraw(ident: &syn::Ident) -> String {
    let raw = ident.to_string();
    raw.strip_prefix("r#").unwrap_or(&raw).to_string()
}

/// If `path` is a single unqualified segment with no generic arguments, return its unraw name.
pub(crate) fn path_single_unraw_ident(path: &syn::Path) -> Option<String> {
    if path.leading_colon.is_some() || path.segments.len() != 1 {
        return None;
    }
    let seg = path.segments.first()?;
    if !matches!(seg.arguments, syn::PathArguments::None) {
        return None;
    }
    Some(ident_unraw(&seg.ident))
}

pub(crate) fn path_is_unraw_ident(path: &syn::Path, expected: &str) -> bool {
    path_single_unraw_ident(path).as_deref() == Some(expected)
}

fn format_syn_path_compact(path: &syn::Path) -> String {
    let prefix = if path.leading_colon.is_some() {
        "::"
    } else {
        ""
    };
    let segs: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
    format!("{prefix}{}", segs.join("::"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ModPathAttrKind {
    Path,
    CfgAttr,
    Ambiguous(String),
    Other,
}

pub(crate) fn classify_mod_path_attr(path: &syn::Path) -> ModPathAttrKind {
    if let Some(id) = path_single_unraw_ident(path) {
        return match id.as_str() {
            "path" => ModPathAttrKind::Path,
            "cfg_attr" => ModPathAttrKind::CfgAttr,
            _ => ModPathAttrKind::Other,
        };
    }
    if path
        .segments
        .iter()
        .any(|seg| matches!(ident_unraw(&seg.ident).as_str(), "path" | "cfg_attr"))
    {
        return ModPathAttrKind::Ambiguous(format_syn_path_compact(path));
    }
    ModPathAttrKind::Other
}

fn extract_mod_path_attr_values(
    attrs: &[syn::Attribute],
    label: &str,
) -> Result<ModPathAttrs, WorkspacePrepError> {
    let mut out = ModPathAttrs {
        unconditional: Vec::new(),
        conditional: Vec::new(),
    };
    for attr in attrs {
        match classify_mod_path_attr(attr.path()) {
            ModPathAttrKind::Path => {
                out.unconditional
                    .push(parse_path_meta_str(&attr.meta, label)?);
            }
            ModPathAttrKind::CfgAttr => {
                extract_cfg_attr_meta(&attr.meta, label, 0, &mut out.conditional)?;
            }
            ModPathAttrKind::Ambiguous(path_str) => {
                return Err(WorkspacePrepError::escape(
                    label,
                    format!(
                        "unsupported multi-segment or qualified path/cfg_attr attribute `#[{path_str}]` on `{label}`"
                    ),
                ));
            }
            ModPathAttrKind::Other => {}
        }
    }
    Ok(out)
}

fn extract_cfg_attr_meta(
    meta: &syn::Meta,
    label: &str,
    depth: usize,
    out: &mut Vec<String>,
) -> Result<(), WorkspacePrepError> {
    if depth >= MAX_CFG_ATTR_DEPTH {
        return Err(WorkspacePrepError::escape(
            label,
            format!("nested `#[cfg_attr]` depth limit exceeded on `{label}`"),
        ));
    }
    let syn::Meta::List(list) = meta else {
        return Err(WorkspacePrepError::escape(
            label,
            format!("malformed `#[cfg_attr]` attribute on `{label}`"),
        ));
    };
    use syn::punctuated::Punctuated;
    let items = list
        .parse_args_with(Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated)
        .map_err(|e| {
            WorkspacePrepError::escape(
                label,
                format!("cannot statically parse `#[cfg_attr]` on `{label}`: {e}"),
            )
        })?;
    if items.is_empty() {
        return Err(WorkspacePrepError::escape(
            label,
            format!("empty `#[cfg_attr()]` attribute on `{label}`"),
        ));
    }
    for inner in items.iter().skip(1) {
        match classify_mod_path_attr(inner.path()) {
            ModPathAttrKind::Path => {
                out.push(parse_path_meta_str(inner, label)?);
            }
            ModPathAttrKind::CfgAttr => {
                extract_cfg_attr_meta(inner, label, depth + 1, out)?;
            }
            ModPathAttrKind::Ambiguous(path_str) => {
                return Err(WorkspacePrepError::escape(
                    label,
                    format!(
                        "unsupported multi-segment or qualified path/cfg_attr attribute `{path_str}` inside `#[cfg_attr]` on `{label}`"
                    ),
                ));
            }
            ModPathAttrKind::Other => {}
        }
    }
    Ok(())
}

fn parse_path_meta_str(meta: &syn::Meta, label: &str) -> Result<String, WorkspacePrepError> {
    if let syn::Meta::NameValue(nv) = meta {
        if let syn::Expr::Lit(expr_lit) = &nv.value {
            if let syn::Lit::Str(lit_str) = &expr_lit.lit {
                return Ok(lit_str.value());
            }
        }
    }
    Err(WorkspacePrepError::escape(
        label,
        format!("unsupported non-literal `#[path]` attribute in `{label}`"),
    ))
}

fn precheck_dir_tree_symlinks(dir: &Path, ws_root: &Path) -> Result<(), WorkspacePrepError> {
    let entries = fs::read_dir(dir).map_err(|e| {
        let msg = format!("failed to read directory {}: {e}", dir.display());
        WorkspacePrepError::resolution(Some(dir.display().to_string()), msg.clone(), msg)
    })?;
    for entry in entries {
        let entry = entry.map_err(|e| {
            let msg = format!("failed to read entry in {}: {e}", dir.display());
            WorkspacePrepError::resolution(Some(dir.display().to_string()), msg.clone(), msg)
        })?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let path = entry.path();
        let ft = entry.file_type().map_err(|e| {
            let msg = format!("failed to stat {}: {e}", path.display());
            WorkspacePrepError::resolution(Some(path.display().to_string()), msg.clone(), msg)
        })?;
        if ft.is_symlink() {
            validate_symlink_stays_inside(&path, ws_root, &path.display().to_string())?;
        } else if ft.is_dir() && !should_skip_dir(&name_str, &path) {
            precheck_dir_tree_symlinks(&path, ws_root)?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_offline_metadata(
    located: &LocatedWorkspace,
    static_crates: &BTreeSet<PathBuf>,
    opts: &WorkspaceBuildOptions<'_>,
    cargo_bin: &Path,
    base_env: &BTreeMap<String, String>,
    temp_root: &Path,
    target_dir: &Path,
) -> Result<(Value, PathBuf), WorkspacePrepError> {
    let (meta_manifest, meta_base_root) = if located.has_lockfile {
        (located.target_manifest.clone(), located.ws_root.clone())
    } else {
        let stage_root = temp_root.join("_meta_stage");
        stage_lockless_workspace(located, static_crates, &stage_root)?;
        let rel_target = located
            .target_manifest
            .strip_prefix(&located.ws_root)
            .map_err(|_| {
                let msg = "target manifest outside workspace root".to_string();
                WorkspacePrepError::escape(located.target_manifest.display().to_string(), msg)
            })?;
        (stage_root.join(rel_target), stage_root)
    };

    let mut args = vec![
        "metadata".to_string(),
        "--format-version".to_string(),
        "1".to_string(),
        "--offline".to_string(),
        "--manifest-path".to_string(),
        meta_manifest.to_string_lossy().into_owned(),
    ];
    if located.has_lockfile {
        args.push("--locked".to_string());
    }
    if opts.no_default_features {
        args.push("--no-default-features".to_string());
    }
    if !opts.features.is_empty() {
        args.push("--features".to_string());
        args.push(opts.features.join(","));
    }

    let env = build_isolated_cargo_env(base_env, temp_root, target_dir, &[]).map_err(|e| {
        let msg = format!("failed to prepare isolated metadata env: {e}");
        WorkspacePrepError::resolution(None, msg.clone(), msg)
    })?;

    let out = run_with_clean_env_timeout(
        cargo_bin,
        &args,
        Some(&meta_base_root),
        &env,
        METADATA_TIMEOUT_SECS,
    )
    .map_err(|e| {
        let msg = format!("failed to invoke `cargo metadata`: {e}");
        WorkspacePrepError::resolution(None, msg.clone(), msg)
    })?;

    if out.timed_out || out.exit_code != 0 {
        return Err(classify_cargo_metadata_failure(
            &out.combined(),
            out.exit_code,
            located.has_lockfile,
        ));
    }

    let parsed: Value = serde_json::from_str(&out.stdout).map_err(|e| {
        let msg = format!("malformed JSON from `cargo metadata`: {e}");
        WorkspacePrepError::resolution(None, msg.clone(), out.combined())
    })?;
    Ok((parsed, meta_base_root))
}

fn stage_lockless_workspace(
    located: &LocatedWorkspace,
    static_crates: &BTreeSet<PathBuf>,
    stage_root: &Path,
) -> Result<(), WorkspacePrepError> {
    fs::create_dir_all(stage_root).map_err(|e| {
        let msg = format!("failed to create metadata stage dir: {e}");
        WorkspacePrepError::resolution(None, msg.clone(), msg)
    })?;
    let mut member_rels = Vec::new();
    for dir in static_crates {
        let rel = dir.strip_prefix(&located.ws_root).map_err(|_| {
            WorkspacePrepError::escape(dir.display().to_string(), "crate escapes workspace root")
        })?;
        let dst = stage_root.join(rel);
        copy_crate_dir_safe(dir, dir, &dst, &located.ws_root, None)?;
        let rel_s = rel.to_string_lossy().replace('\\', "/");
        if !rel_s.is_empty() {
            member_rels.push(rel_s);
        }
    }
    if located.is_workspace {
        member_rels.sort();
        member_rels.dedup();
        write_pruned_workspace_root_toml(
            located,
            &member_rels,
            &BTreeSet::new(),
            &BTreeSet::new(),
            stage_root,
        )?;
    }
    Ok(())
}

fn classify_cargo_metadata_failure(
    combined: &str,
    exit_code: i32,
    has_lockfile: bool,
) -> WorkspacePrepError {
    let lower = combined.to_ascii_lowercase();
    if has_lockfile
        && (lower.contains("cargo.lock")
            || lower.contains("needs to be updated")
            || lower.contains("--locked")
            || lower.contains("failed to parse lock file"))
    {
        return WorkspacePrepError::lockfile(
            Some("Cargo.lock".to_string()),
            format!(
                "Cargo.lock consistency check failed under `--locked --offline` (exit {exit_code})"
            ),
            combined.to_string(),
        )
        .with_exit_code(Some(exit_code));
    }
    if lower.contains("does not have feature")
        || lower.contains("does not have these features")
        || lower.contains("does not contain this feature")
        || lower.contains("contains this feature")
        || lower.contains("contains these features")
        || lower.contains("unknown feature")
        || lower.contains("cannot specify")
    {
        return WorkspacePrepError::unsupported_flag(
            format!("invalid or unsupported Cargo feature selection (exit {exit_code})"),
            combined.to_string(),
        )
        .with_exit_code(Some(exit_code));
    }
    if lower.contains("no matching package named")
        || lower.contains("failed to select a version")
        || lower.contains("offline")
        || lower.contains("failed to load source for dependency")
        || lower.contains("attempting to make an http request")
    {
        return WorkspacePrepError::unsupported_dep(
            None,
            format!("unsupported or offline-unavailable dependency rejected by `cargo metadata --offline` (exit {exit_code})"),
            combined.to_string(),
        )
        .with_exit_code(Some(exit_code));
    }
    WorkspacePrepError::resolution(
        None,
        format!("`cargo metadata --offline` failed (exit {exit_code})"),
        combined.to_string(),
    )
    .with_exit_code(Some(exit_code))
}

fn resolve_metadata_closure(
    located: &LocatedWorkspace,
    meta_pair: &(Value, PathBuf),
    parsed_manifests: &BTreeMap<PathBuf, toml::Value>,
    opts: &WorkspaceBuildOptions<'_>,
) -> Result<(Vec<MetadataPackage>, Vec<String>, String), WorkspacePrepError> {
    let (meta, meta_base_root) = meta_pair;
    let packages_arr = meta
        .get("packages")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            let msg = "`cargo metadata` missing `packages` array".to_string();
            WorkspacePrepError::resolution(None, msg.clone(), msg)
        })?;
    let nodes_arr = meta
        .get("resolve")
        .and_then(|r| r.get("nodes"))
        .and_then(Value::as_array)
        .ok_or_else(|| {
            let msg = "`cargo metadata` missing `resolve.nodes` array".to_string();
            WorkspacePrepError::resolution(None, msg.clone(), msg)
        })?;

    let pkg_by_id: BTreeMap<String, &Value> = packages_arr
        .iter()
        .filter_map(|p| Some((p.get("id")?.as_str()?.to_string(), p)))
        .collect();
    let node_by_id: BTreeMap<String, &Value> = nodes_arr
        .iter()
        .filter_map(|n| Some((n.get("id")?.as_str()?.to_string(), n)))
        .collect();

    let target_rel = located
        .target_manifest
        .strip_prefix(&located.ws_root)
        .map_err(|_| {
            WorkspacePrepError::escape(
                located.target_manifest.display().to_string(),
                "target manifest outside workspace root",
            )
        })?;
    let expected_meta_manifest =
        fs::canonicalize(meta_base_root.join(target_rel)).map_err(|e| {
            let msg = format!("failed to resolve metadata target manifest: {e}");
            WorkspacePrepError::resolution(None, msg.clone(), msg)
        })?;
    let target_id = find_target_package_id(packages_arr, &expected_meta_manifest)?;

    let (all_ids, mut normal_edges, build_edges) = traverse_closure_graph(&target_id, &node_by_id)?;
    let mut resolved_pkgs = Vec::new();
    for id in &all_ids {
        let pkg_val = pkg_by_id.get(id).ok_or_else(|| {
            let msg = format!("resolved package `{id}` missing from metadata `packages`");
            WorkspacePrepError::resolution(None, msg.clone(), msg)
        })?;
        let node_val = node_by_id.get(id).ok_or_else(|| {
            let msg = format!("resolved package `{id}` missing from metadata `resolve.nodes`");
            WorkspacePrepError::resolution(None, msg.clone(), msg)
        })?;
        resolved_pkgs.push(parse_metadata_package(
            located,
            meta_base_root,
            pkg_val,
            node_val,
        )?);
    }

    verify_and_refine_closure_features(
        located,
        &target_id,
        &mut resolved_pkgs,
        &mut normal_edges,
        &build_edges,
        parsed_manifests,
        opts,
    )?;

    let extract_dep_ids = topo_sort_normal_deps(&target_id, &normal_edges, &resolved_pkgs)?;
    Ok((resolved_pkgs, extract_dep_ids, target_id))
}

fn find_target_package_id(
    packages_arr: &[Value],
    expected_manifest: &Path,
) -> Result<String, WorkspacePrepError> {
    for pkg in packages_arr {
        let Some(mp) = pkg.get("manifest_path").and_then(Value::as_str) else {
            continue;
        };
        if let Ok(canon) = fs::canonicalize(mp) {
            if canon == expected_manifest {
                if let Some(id) = pkg.get("id").and_then(Value::as_str) {
                    return Ok(id.to_string());
                }
            }
        }
    }
    let msg = format!(
        "target manifest {} not found in `cargo metadata` packages",
        expected_manifest.display()
    );
    Err(WorkspacePrepError::resolution(
        Some(expected_manifest.display().to_string()),
        msg.clone(),
        msg,
    ))
}

fn traverse_closure_graph(
    target_id: &str,
    node_by_id: &BTreeMap<String, &Value>,
) -> Result<ClosureGraph, WorkspacePrepError> {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    let mut normal_edges: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut build_edges: BTreeMap<String, Vec<String>> = BTreeMap::new();
    visited.insert(target_id.to_string());
    queue.push_back(target_id.to_string());

    while let Some(cur_id) = queue.pop_front() {
        let node = node_by_id.get(&cur_id).ok_or_else(|| {
            let msg = format!("dependency node `{cur_id}` missing from resolve graph");
            WorkspacePrepError::resolution(None, msg.clone(), msg)
        })?;
        let (normal, build) = extract_node_dep_ids(node);
        for dep_id in normal.iter().chain(build.iter()) {
            if visited.insert(dep_id.clone()) {
                queue.push_back(dep_id.clone());
            }
        }
        normal_edges.insert(cur_id.clone(), normal);
        build_edges.insert(cur_id, build);
    }
    Ok((visited, normal_edges, build_edges))
}

fn verify_and_refine_closure_features(
    located: &LocatedWorkspace,
    target_id: &str,
    pkgs: &mut Vec<MetadataPackage>,
    normal_edges: &mut BTreeMap<String, Vec<String>>,
    build_edges: &BTreeMap<String, Vec<String>>,
    parsed_manifests: &BTreeMap<PathBuf, toml::Value>,
    opts: &WorkspaceBuildOptions<'_>,
) -> Result<(), WorkspacePrepError> {
    let ws_parsed = located.ws_parsed.as_ref();
    let ws_deps = ws_parsed
        .and_then(|v| v.get("workspace"))
        .and_then(|w| w.get("dependencies"))
        .and_then(toml::Value::as_table);
    let pkg_by_id: BTreeMap<String, String> = pkgs
        .iter()
        .map(|p| (p.id.clone(), p.name.clone()))
        .collect();
    let pkg_id_by_name: BTreeMap<String, String> = pkgs
        .iter()
        .map(|p| (p.name.clone(), p.id.clone()))
        .collect();

    let manifests = load_closure_manifests(pkgs, parsed_manifests)?;
    let normal = compute_normal_graph_features(
        target_id,
        opts,
        &pkg_id_by_name,
        &manifests,
        ws_deps,
        ws_parsed,
    )?;
    let active_normal_ids: BTreeSet<String> = normal.feats.keys().cloned().collect();
    reject_reachable_target_cfg_deps(&active_normal_ids, &manifests, &pkg_by_id)?;
    verify_unvisited_normal_edges_are_inactive_optional(
        &active_normal_ids,
        normal_edges,
        &normal.enables,
        &manifests,
        &pkg_by_id,
        ws_deps,
    )?;

    let build =
        compute_build_graph_features(&normal, &pkg_id_by_name, &manifests, ws_deps, ws_parsed)?;
    let active_build_ids: BTreeSet<String> = build.feats.keys().cloned().collect();
    reject_reachable_target_cfg_deps(&active_build_ids, &manifests, &pkg_by_id)?;
    verify_unvisited_build_edges_are_inactive_optional(
        &active_normal_ids,
        &active_build_ids,
        normal_edges,
        build_edges,
        &normal.enables,
        &build.enables,
        &manifests,
        &pkg_by_id,
        ws_deps,
    )?;

    let shared_ids: BTreeSet<String> = active_normal_ids
        .intersection(&active_build_ids)
        .cloned()
        .collect();
    for pid in &shared_ids {
        let n_set = &normal.feats[pid];
        let b_set = &build.feats[pid];
        if n_set != b_set {
            let pkg_name = pkg_by_id.get(pid).map(String::as_str).unwrap_or(pid);
            let n_list: Vec<&str> = n_set.iter().map(String::as_str).collect();
            let b_list: Vec<&str> = b_set.iter().map(String::as_str).collect();
            let msg = format!(
                "divergent features on shared normal/build dependency `{pkg_name}` (normal={n_list:?}, build={b_list:?}); single-model extraction rejects mixed normal/build feature sets to prevent model pollution"
            );
            return Err(WorkspacePrepError::unsupported_flag(msg.clone(), msg));
        }
    }

    pkgs.retain(|p| active_normal_ids.contains(&p.id) || active_build_ids.contains(&p.id));
    normal_edges.retain(|k, _| active_normal_ids.contains(k));
    for deps in normal_edges.values_mut() {
        deps.retain(|d| active_normal_ids.contains(d));
    }
    for pkg in pkgs.iter_mut() {
        let (exact, enables) = if active_normal_ids.contains(&pkg.id) {
            (&normal.feats[&pkg.id], normal.enables.get(&pkg.id))
        } else {
            (&build.feats[&pkg.id], build.enables.get(&pkg.id))
        };
        pkg.resolved_features = exact.iter().cloned().collect();
        pkg.resolved_dep_enables = enables.cloned().unwrap_or_default();
    }
    Ok(())
}

fn verify_unvisited_normal_edges_are_inactive_optional(
    active_normal_ids: &BTreeSet<String>,
    normal_edges: &BTreeMap<String, Vec<String>>,
    normal_enables: &BTreeMap<String, BTreeSet<String>>,
    manifests: &BTreeMap<String, toml::Value>,
    pkg_by_id: &BTreeMap<String, String>,
    ws_deps: Option<&toml::map::Map<String, toml::Value>>,
) -> Result<(), WorkspacePrepError> {
    verify_unvisited_edges_for_section(
        active_normal_ids,
        active_normal_ids,
        normal_edges,
        normal_enables,
        manifests,
        pkg_by_id,
        ws_deps,
        &["dependencies"],
        "normal",
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_unvisited_build_edges_are_inactive_optional(
    active_normal_ids: &BTreeSet<String>,
    active_build_ids: &BTreeSet<String>,
    normal_edges: &BTreeMap<String, Vec<String>>,
    build_edges: &BTreeMap<String, Vec<String>>,
    normal_enables: &BTreeMap<String, BTreeSet<String>>,
    build_enables: &BTreeMap<String, BTreeSet<String>>,
    manifests: &BTreeMap<String, toml::Value>,
    pkg_by_id: &BTreeMap<String, String>,
    ws_deps: Option<&toml::map::Map<String, toml::Value>>,
) -> Result<(), WorkspacePrepError> {
    verify_unvisited_edges_for_section(
        active_normal_ids,
        active_build_ids,
        build_edges,
        normal_enables,
        manifests,
        pkg_by_id,
        ws_deps,
        BUILD_DEP_SECTIONS,
        "build",
    )?;
    verify_unvisited_edges_for_section(
        active_build_ids,
        active_build_ids,
        normal_edges,
        build_enables,
        manifests,
        pkg_by_id,
        ws_deps,
        &["dependencies"],
        "build",
    )?;
    verify_unvisited_edges_for_section(
        active_build_ids,
        active_build_ids,
        build_edges,
        build_enables,
        manifests,
        pkg_by_id,
        ws_deps,
        BUILD_DEP_SECTIONS,
        "build",
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_unvisited_edges_for_section(
    src_ids: &BTreeSet<String>,
    active_dst_ids: &BTreeSet<String>,
    edges: &BTreeMap<String, Vec<String>>,
    src_enables: &BTreeMap<String, BTreeSet<String>>,
    manifests: &BTreeMap<String, toml::Value>,
    pkg_by_id: &BTreeMap<String, String>,
    ws_deps: Option<&toml::map::Map<String, toml::Value>>,
    sections: &[&str],
    graph_kind: &str,
) -> Result<(), WorkspacePrepError> {
    let empty_enables = BTreeSet::new();
    for src_id in src_ids {
        let Some(dsts) = edges.get(src_id) else {
            continue;
        };
        let manifest = manifests.get(src_id);
        let enables = src_enables.get(src_id).unwrap_or(&empty_enables);
        for dst_id in dsts {
            if active_dst_ids.contains(dst_id) {
                continue;
            }
            let dst_name = pkg_by_id.get(dst_id).map(String::as_str).unwrap_or(dst_id);
            if !is_only_inactive_optional_dep(manifest, sections, dst_name, enables, ws_deps)? {
                let msg = format!(
                    "cannot reliably reconstruct {graph_kind}-dependency feature set for package `{dst_name}` (for example via target-conditional or unsupported dependency redirection); failing closed instead of falling back to merged metadata features"
                );
                return Err(WorkspacePrepError::unsupported_flag(msg.clone(), msg));
            }
        }
    }
    Ok(())
}

fn is_only_inactive_optional_dep(
    manifest: Option<&toml::Value>,
    sections: &[&str],
    dst_pkg_name: &str,
    enables: &BTreeSet<String>,
    ws_deps: Option<&toml::map::Map<String, toml::Value>>,
) -> Result<bool, WorkspacePrepError> {
    let Some(m) = manifest else {
        return Ok(false);
    };
    let mut found_inactive_opt = false;
    for &section in sections {
        let Some(tbl) = m.get(section).and_then(toml::Value::as_table) else {
            continue;
        };
        for (dep_key, dep_val) in tbl {
            if resolve_dep_real_pkg_name(dep_key, dep_val, ws_deps)? != dst_pkg_name {
                continue;
            }
            let is_opt = dep_val.get("optional").and_then(toml::Value::as_bool) == Some(true);
            if !is_opt || enables.contains(dep_key) {
                return Ok(false);
            }
            found_inactive_opt = true;
        }
    }
    Ok(found_inactive_opt)
}

fn load_closure_manifests(
    pkgs: &[MetadataPackage],
    cached: &BTreeMap<PathBuf, toml::Value>,
) -> Result<BTreeMap<String, toml::Value>, WorkspacePrepError> {
    let mut out = BTreeMap::new();
    for pkg in pkgs {
        let parsed = match cached.get(&pkg.manifest_path) {
            Some(v) => v.clone(),
            None => read_toml_file(&pkg.manifest_path)?,
        };
        out.insert(pkg.id.clone(), parsed);
    }
    Ok(out)
}

fn resolve_dep_real_pkg_name(
    dep_key: &str,
    dep_val: &toml::Value,
    ws_deps: Option<&toml::map::Map<String, toml::Value>>,
) -> Result<String, WorkspacePrepError> {
    if dep_val.get("workspace").and_then(toml::Value::as_bool) == Some(true) {
        let ws_key = dep_val
            .get("package")
            .and_then(toml::Value::as_str)
            .unwrap_or(dep_key);
        let Some(ws_spec) = ws_deps.and_then(|m| m.get(ws_key)) else {
            let msg = format!(
                "workspace dependency `{dep_key}` (`{ws_key}`) is missing from [workspace.dependencies]"
            );
            return Err(WorkspacePrepError::missing_dep(dep_key, msg));
        };
        return Ok(ws_spec
            .get("package")
            .and_then(toml::Value::as_str)
            .unwrap_or(ws_key)
            .to_string());
    }
    Ok(dep_val
        .get("package")
        .and_then(toml::Value::as_str)
        .unwrap_or(dep_key)
        .to_string())
}

fn reject_reachable_target_cfg_deps(
    active_ids: &BTreeSet<String>,
    manifests: &BTreeMap<String, toml::Value>,
    pkg_by_id: &BTreeMap<String, String>,
) -> Result<(), WorkspacePrepError> {
    for pid in active_ids {
        let Some(targets) = manifests
            .get(pid)
            .and_then(|m| m.get("target"))
            .and_then(toml::Value::as_table)
        else {
            continue;
        };
        let pkg_name = pkg_by_id.get(pid).map(String::as_str).unwrap_or(pid);
        for (cfg_expr, tgt_val) in targets {
            check_target_table_nonempty_deps(pkg_name, cfg_expr, tgt_val)?;
        }
    }
    Ok(())
}

fn check_target_table_nonempty_deps(
    pkg_name: &str,
    cfg_expr: &str,
    tgt_val: &toml::Value,
) -> Result<(), WorkspacePrepError> {
    for sec in NORMAL_AND_BUILD_DEP_SECTIONS {
        let Some(tbl) = tgt_val.get(sec).and_then(toml::Value::as_table) else {
            continue;
        };
        if let Some(first_dep) = tbl.keys().next() {
            let msg = format!(
                "package `{pkg_name}` declares target-conditional `[target.{cfg_expr}.{sec}]` dependency `{first_dep}`; single-model extraction rejects target-conditional normal/build dependency edges (`unsupported_feature_or_cfg`) to prevent silent feature or dependency mismatch"
            );
            return Err(WorkspacePrepError::unsupported_flag(msg.clone(), msg));
        }
    }
    Ok(())
}

struct GraphFeatures {
    feats: BTreeMap<String, BTreeSet<String>>,
    enables: BTreeMap<String, BTreeSet<String>>,
    dep_reqs: BTreeMap<String, BTreeMap<String, BTreeSet<String>>>,
}

fn compute_normal_graph_features(
    target_id: &str,
    opts: &WorkspaceBuildOptions<'_>,
    pkg_id_by_name: &BTreeMap<String, String>,
    manifests: &BTreeMap<String, toml::Value>,
    ws_deps: Option<&toml::map::Map<String, toml::Value>>,
    ws_parsed: Option<&toml::Value>,
) -> Result<GraphFeatures, WorkspacePrepError> {
    let mut feats: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut enables: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut all_dep_reqs: BTreeMap<String, BTreeMap<String, BTreeSet<String>>> = BTreeMap::new();
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    let target_entry = feats.entry(target_id.to_string()).or_default();
    if !opts.no_default_features && manifest_has_default_feature(manifests.get(target_id)) {
        target_entry.insert("default".to_string());
    }
    for f in opts.features {
        target_entry.insert(f.clone());
    }
    visited.insert(target_id.to_string());
    queue.push_back(target_id.to_string());

    propagate_dep_sections_features(
        &mut queue,
        &mut visited,
        &mut feats,
        &mut enables,
        &mut all_dep_reqs,
        &["dependencies"],
        pkg_id_by_name,
        manifests,
        ws_deps,
        ws_parsed,
    )?;
    Ok(GraphFeatures {
        feats,
        enables,
        dep_reqs: all_dep_reqs,
    })
}

fn compute_build_graph_features(
    normal: &GraphFeatures,
    pkg_id_by_name: &BTreeMap<String, String>,
    manifests: &BTreeMap<String, toml::Value>,
    ws_deps: Option<&toml::map::Map<String, toml::Value>>,
    ws_parsed: Option<&toml::Value>,
) -> Result<GraphFeatures, WorkspacePrepError> {
    let mut feats: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut enables: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut all_dep_reqs: BTreeMap<String, BTreeMap<String, BTreeSet<String>>> = BTreeMap::new();
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    let empty_enables = BTreeSet::new();
    let empty_reqs = BTreeMap::new();
    for pkg_id in normal.feats.keys() {
        let Some(manifest) = manifests.get(pkg_id) else {
            continue;
        };
        let dep_enables = normal.enables.get(pkg_id).unwrap_or(&empty_enables);
        let dep_reqs = normal.dep_reqs.get(pkg_id).unwrap_or(&empty_reqs);
        for &section in BUILD_DEP_SECTIONS {
            apply_section_dep_edges(
                manifest,
                section,
                dep_enables,
                dep_reqs,
                ws_deps,
                ws_parsed,
                pkg_id_by_name,
                manifests,
                &mut visited,
                &mut feats,
                &mut queue,
            )?;
        }
    }
    propagate_dep_sections_features(
        &mut queue,
        &mut visited,
        &mut feats,
        &mut enables,
        &mut all_dep_reqs,
        NORMAL_AND_BUILD_DEP_SECTIONS,
        pkg_id_by_name,
        manifests,
        ws_deps,
        ws_parsed,
    )?;
    Ok(GraphFeatures {
        feats,
        enables,
        dep_reqs: all_dep_reqs,
    })
}

#[allow(clippy::too_many_arguments)]
fn propagate_dep_sections_features(
    queue: &mut VecDeque<String>,
    visited: &mut BTreeSet<String>,
    feats: &mut BTreeMap<String, BTreeSet<String>>,
    enables: &mut BTreeMap<String, BTreeSet<String>>,
    all_dep_reqs: &mut BTreeMap<String, BTreeMap<String, BTreeSet<String>>>,
    sections: &[&str],
    pkg_id_by_name: &BTreeMap<String, String>,
    manifests: &BTreeMap<String, toml::Value>,
    ws_deps: Option<&toml::map::Map<String, toml::Value>>,
    ws_parsed: Option<&toml::Value>,
) -> Result<(), WorkspacePrepError> {
    while let Some(cur_id) = queue.pop_front() {
        let Some(manifest) = manifests.get(&cur_id) else {
            continue;
        };
        let initial = feats.get(&cur_id).cloned().unwrap_or_default();
        let (expanded, dep_enables, dep_reqs) = expand_pkg_features(manifest, &initial);
        feats.insert(cur_id.clone(), expanded);
        let pkg_enables = enables.entry(cur_id.clone()).or_default();
        pkg_enables.extend(dep_enables);
        let pkg_reqs = all_dep_reqs.entry(cur_id.clone()).or_default();
        for (dep_k, sub_feats) in dep_reqs {
            pkg_reqs.entry(dep_k).or_default().extend(sub_feats);
        }
        for &section in sections {
            apply_section_dep_edges(
                manifest,
                section,
                pkg_enables,
                pkg_reqs,
                ws_deps,
                ws_parsed,
                pkg_id_by_name,
                manifests,
                visited,
                feats,
                queue,
            )?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn apply_section_dep_edges(
    manifest: &toml::Value,
    section: &str,
    dep_enables: &BTreeSet<String>,
    dep_reqs: &BTreeMap<String, BTreeSet<String>>,
    ws_deps: Option<&toml::map::Map<String, toml::Value>>,
    ws_parsed: Option<&toml::Value>,
    pkg_id_by_name: &BTreeMap<String, String>,
    manifests: &BTreeMap<String, toml::Value>,
    visited: &mut BTreeSet<String>,
    feats: &mut BTreeMap<String, BTreeSet<String>>,
    queue: &mut VecDeque<String>,
) -> Result<(), WorkspacePrepError> {
    let Some(tbl) = manifest.get(section).and_then(toml::Value::as_table) else {
        return Ok(());
    };
    let edition_year = resolve_pkg_edition_year(manifest, ws_parsed)?;
    for (dep_key, dep_val) in tbl {
        let is_optional = dep_val.get("optional").and_then(toml::Value::as_bool) == Some(true);
        if is_optional && !dep_enables.contains(dep_key) {
            continue;
        }
        let target_name = resolve_dep_real_pkg_name(dep_key, dep_val, ws_deps)?;
        let Some(dep_id) = pkg_id_by_name.get(&target_name) else {
            continue;
        };
        let (use_default, mut edge_feats) =
            resolve_dep_edge_features(dep_key, dep_val, ws_deps, edition_year)?;
        if let Some(extra) = dep_reqs.get(dep_key) {
            edge_feats.extend(extra.iter().cloned());
        }
        let dep_manifest = manifests.get(dep_id);
        let entry = feats.entry(dep_id.clone()).or_default();
        let before_len = entry.len();
        if use_default && manifest_has_default_feature(dep_manifest) {
            entry.insert("default".to_string());
        }
        entry.extend(edge_feats);
        let is_new = visited.insert(dep_id.clone());
        if is_new || entry.len() > before_len {
            queue.push_back(dep_id.clone());
        }
    }
    Ok(())
}

fn resolve_pkg_edition_year(
    manifest: &toml::Value,
    ws_parsed: Option<&toml::Value>,
) -> Result<u32, WorkspacePrepError> {
    let Some(ed_val) = manifest.get("package").and_then(|p| p.get("edition")) else {
        return Ok(2015);
    };
    if let Some(s) = ed_val.as_str() {
        return parse_edition_year(s);
    }
    if ed_val.get("workspace").and_then(toml::Value::as_bool) == Some(true) {
        let ws_ed = ws_parsed
            .and_then(|w| w.get("workspace"))
            .and_then(|w| w.get("package"))
            .and_then(|p| p.get("edition"))
            .and_then(toml::Value::as_str)
            .ok_or_else(|| {
                let msg = "package sets `edition.workspace = true`, but `[workspace.package].edition` is missing or invalid".to_string();
                WorkspacePrepError::resolution(None, msg.clone(), msg)
            })?;
        return parse_edition_year(ws_ed);
    }
    let msg = "unsupported `package.edition` value in Cargo.toml".to_string();
    Err(WorkspacePrepError::resolution(None, msg.clone(), msg))
}

fn parse_edition_year(raw: &str) -> Result<u32, WorkspacePrepError> {
    let year = raw.parse::<u32>().map_err(|_| {
        let msg = format!("unsupported Cargo edition `{raw}`");
        WorkspacePrepError::resolution(None, msg.clone(), msg)
    })?;
    if year < 2015 {
        let msg = format!("unsupported Cargo edition `{raw}`");
        return Err(WorkspacePrepError::resolution(None, msg.clone(), msg));
    }
    Ok(year)
}

fn get_default_features_flag(val: &toml::Value) -> Result<Option<bool>, WorkspacePrepError> {
    let kebab = val.get("default-features");
    let snake = val.get("default_features");
    if kebab.is_some() && snake.is_some() {
        let msg = "dependency specifies both `default-features` and `default_features`".to_string();
        return Err(WorkspacePrepError::resolution(None, msg.clone(), msg));
    }
    let Some(raw) = kebab.or(snake) else {
        return Ok(None);
    };
    let Some(b) = raw.as_bool() else {
        let msg = "non-boolean `default-features` value in dependency specification".to_string();
        return Err(WorkspacePrepError::resolution(None, msg.clone(), msg));
    };
    Ok(Some(b))
}

fn resolve_dep_edge_features(
    dep_key: &str,
    dep_val: &toml::Value,
    ws_deps: Option<&toml::map::Map<String, toml::Value>>,
    edition_year: u32,
) -> Result<(bool, BTreeSet<String>), WorkspacePrepError> {
    let mut feats = BTreeSet::new();
    let is_ws = dep_val.get("workspace").and_then(toml::Value::as_bool) == Some(true);
    let member_df = get_default_features_flag(dep_val)?;
    let use_default = if is_ws {
        let lookup = dep_val
            .get("package")
            .and_then(toml::Value::as_str)
            .unwrap_or(dep_key);
        let ws_spec = ws_deps.and_then(|m| m.get(lookup));
        let ws_df = match ws_spec {
            Some(spec) => get_default_features_flag(spec)?.unwrap_or(true),
            None => true,
        };
        collect_str_features(ws_spec.and_then(|s| s.get("features")), &mut feats);
        match member_df {
            Some(true) => true,
            Some(false) => edition_year < 2024 && ws_df,
            None => ws_df,
        }
    } else {
        member_df.unwrap_or(true)
    };
    collect_str_features(dep_val.get("features"), &mut feats);
    Ok((use_default, feats))
}

fn collect_str_features(val: Option<&toml::Value>, out: &mut BTreeSet<String>) {
    if let Some(arr) = val.and_then(toml::Value::as_array) {
        out.extend(
            arr.iter()
                .filter_map(toml::Value::as_str)
                .map(str::to_string),
        );
    }
}

fn manifest_has_default_feature(manifest: Option<&toml::Value>) -> bool {
    manifest
        .and_then(|m| m.get("features"))
        .and_then(toml::Value::as_table)
        .is_some_and(|t| t.contains_key("default"))
}

type ExpandedFeatures = (
    BTreeSet<String>,
    BTreeSet<String>,
    BTreeMap<String, BTreeSet<String>>,
);

struct FeatureExpandMeta {
    optional_deps: BTreeSet<String>,
    dep_suppressed: BTreeSet<String>,
    explicit_feats: BTreeSet<String>,
}

fn build_feature_expand_meta(manifest: &toml::Value) -> FeatureExpandMeta {
    let optional_deps = collect_optional_dep_keys(manifest);
    let mut dep_suppressed = BTreeSet::new();
    let mut explicit_feats = BTreeSet::new();
    if let Some(tbl) = manifest.get("features").and_then(toml::Value::as_table) {
        for (k, v) in tbl {
            explicit_feats.insert(k.clone());
            if let Some(arr) = v.as_array() {
                for item in arr.iter().filter_map(toml::Value::as_str) {
                    if let Some(dep_name) = item.strip_prefix("dep:") {
                        dep_suppressed.insert(dep_name.to_string());
                    }
                }
            }
        }
    }
    FeatureExpandMeta {
        optional_deps,
        dep_suppressed,
        explicit_feats,
    }
}

fn expand_pkg_features(manifest: &toml::Value, initial: &BTreeSet<String>) -> ExpandedFeatures {
    let feats_tbl = manifest.get("features").and_then(toml::Value::as_table);
    let meta = build_feature_expand_meta(manifest);
    let mut active = BTreeSet::new();
    let mut dep_enables = BTreeSet::new();
    let mut dep_reqs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut q = VecDeque::new();
    for f in initial {
        record_feature_spec(
            f,
            &meta,
            &mut active,
            &mut dep_enables,
            &mut dep_reqs,
            &mut q,
        );
    }
    while let Some(cur) = q.pop_front() {
        let Some(entries) = feats_tbl
            .and_then(|t| t.get(&cur))
            .and_then(toml::Value::as_array)
        else {
            continue;
        };
        for item in entries.iter().filter_map(toml::Value::as_str) {
            record_feature_spec(
                item,
                &meta,
                &mut active,
                &mut dep_enables,
                &mut dep_reqs,
                &mut q,
            );
        }
    }
    (active, dep_enables, dep_reqs)
}

fn record_feature_spec(
    spec: &str,
    meta: &FeatureExpandMeta,
    active: &mut BTreeSet<String>,
    dep_enables: &mut BTreeSet<String>,
    dep_reqs: &mut BTreeMap<String, BTreeSet<String>>,
    q: &mut VecDeque<String>,
) {
    if let Some(dep_name) = spec.strip_prefix("dep:") {
        dep_enables.insert(dep_name.to_string());
        return;
    }
    if let Some((dep, sub, weak)) = split_dep_feature_spec(spec) {
        dep_reqs
            .entry(dep.to_string())
            .or_default()
            .insert(sub.to_string());
        if !weak {
            dep_enables.insert(dep.to_string());
            let has_feature = meta.explicit_feats.contains(dep)
                || (meta.optional_deps.contains(dep) && !meta.dep_suppressed.contains(dep));
            if has_feature && active.insert(dep.to_string()) {
                q.push_back(dep.to_string());
            }
        }
        return;
    }
    if meta.optional_deps.contains(spec) {
        dep_enables.insert(spec.to_string());
    }
    if active.insert(spec.to_string()) {
        q.push_back(spec.to_string());
    }
}

fn collect_optional_dep_keys(manifest: &toml::Value) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for sec in NORMAL_AND_BUILD_DEP_SECTIONS {
        if let Some(tbl) = manifest.get(sec).and_then(toml::Value::as_table) {
            for (k, v) in tbl {
                if v.get("optional").and_then(toml::Value::as_bool) == Some(true) {
                    out.insert(k.clone());
                }
            }
        }
    }
    out
}

fn split_dep_feature_spec(spec: &str) -> Option<(&str, &str, bool)> {
    let (left, right) = spec.split_once('/')?;
    if let Some(dep) = left.strip_suffix('?') {
        Some((dep, right, true))
    } else {
        Some((left, right, false))
    }
}

fn extract_node_dep_ids(node: &Value) -> (Vec<String>, Vec<String>) {
    let mut normal = Vec::new();
    let mut build = Vec::new();
    let Some(deps) = node.get("deps").and_then(Value::as_array) else {
        return (normal, build);
    };
    for dep in deps {
        let Some(pkg_id) = dep.get("pkg").and_then(Value::as_str) else {
            continue;
        };
        let kinds = dep.get("dep_kinds").and_then(Value::as_array);
        let (is_normal, is_build) = classify_dep_kinds(kinds);
        if is_normal {
            normal.push(pkg_id.to_string());
        }
        if is_build {
            build.push(pkg_id.to_string());
        }
    }
    (normal, build)
}

fn classify_dep_kinds(kinds: Option<&Vec<Value>>) -> (bool, bool) {
    let Some(arr) = kinds else {
        return (true, false);
    };
    if arr.is_empty() {
        return (true, false);
    }
    let mut is_normal = false;
    let mut is_build = false;
    for dk in arr {
        match dk.get("kind").and_then(Value::as_str) {
            None => is_normal = true,
            Some("build") => is_build = true,
            Some(_) => {}
        }
    }
    (is_normal, is_build)
}

fn parse_metadata_package(
    located: &LocatedWorkspace,
    meta_base_root: &Path,
    pkg_val: &Value,
    node_val: &Value,
) -> Result<MetadataPackage, WorkspacePrepError> {
    let id = pkg_val
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let name = pkg_val
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let source = pkg_val
        .get("source")
        .and_then(Value::as_str)
        .map(str::to_string);
    if let Some(ref src) = source {
        let msg = format!(
            "unsupported external dependency `{name}` (source `{src}`); only workspace-internal `path` dependencies are permitted"
        );
        return Err(WorkspacePrepError::unsupported_dep(
            Some(name),
            msg.clone(),
            msg,
        ));
    }

    let mp_raw = pkg_val
        .get("manifest_path")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            let msg = format!("package `{name}` missing `manifest_path` in metadata");
            WorkspacePrepError::resolution(Some(name.clone()), msg.clone(), msg)
        })?;
    let mp_canon = fs::canonicalize(mp_raw).map_err(|e| {
        let msg = format!("failed to canonicalize package manifest {mp_raw}: {e}");
        WorkspacePrepError::missing_dep(mp_raw, msg)
    })?;
    let rel_manifest = mp_canon.strip_prefix(meta_base_root).map_err(|_| {
        WorkspacePrepError::escape(
            mp_raw,
            format!(
                "resolved dependency `{name}` at {} escapes workspace root {}",
                mp_canon.display(),
                located.ws_root.display()
            ),
        )
    })?;
    let orig_manifest = validate_existing_file_inside(
        &located.ws_root.join(rel_manifest),
        &located.ws_root,
        &name,
    )?;
    let crate_dir = orig_manifest
        .parent()
        .ok_or_else(|| {
            let msg = format!("package `{name}` manifest has no parent");
            WorkspacePrepError::resolution(Some(name.clone()), msg.clone(), msg)
        })?
        .to_path_buf();
    let rel_dir = rel_slash(&located.ws_root, &crate_dir);

    let (crate_ident, has_lib_target) = extract_lib_target_ident(pkg_val, &name);
    let target_src_paths = extract_metadata_target_src_paths(located, meta_base_root, pkg_val)?;
    let mut resolved_features: Vec<String> = node_val
        .get("features")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    resolved_features.sort();
    resolved_features.dedup();

    Ok(MetadataPackage {
        id,
        name,
        crate_ident,
        has_lib_target,
        manifest_path: orig_manifest,
        crate_dir,
        rel_dir,
        target_src_paths,
        resolved_features,
        resolved_dep_enables: BTreeSet::new(),
    })
}

fn extract_metadata_target_src_paths(
    located: &LocatedWorkspace,
    meta_base_root: &Path,
    pkg_val: &Value,
) -> Result<BTreeSet<PathBuf>, WorkspacePrepError> {
    let mut out = BTreeSet::new();
    let Some(targets) = pkg_val.get("targets").and_then(Value::as_array) else {
        return Ok(out);
    };
    for t in targets {
        let Some(src_raw) = t.get("src_path").and_then(Value::as_str) else {
            continue;
        };
        let Ok(src_canon) = fs::canonicalize(src_raw) else {
            continue;
        };
        let rel = src_canon.strip_prefix(meta_base_root).map_err(|_| {
            WorkspacePrepError::escape(
                src_raw,
                format!(
                    "target src_path {} escapes workspace root {}",
                    src_canon.display(),
                    located.ws_root.display()
                ),
            )
        })?;
        let orig = validate_existing_file_inside(
            &located.ws_root.join(rel),
            &located.ws_root,
            "target.src_path",
        )?;
        out.insert(orig);
    }
    Ok(out)
}

fn extract_lib_target_ident(pkg_val: &Value, fallback_name: &str) -> (String, bool) {
    if let Some(targets) = pkg_val.get("targets").and_then(Value::as_array) {
        for t in targets {
            let kinds = t.get("kind").and_then(Value::as_array);
            let is_lib = kinds.is_some_and(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .any(|k| matches!(k, "lib" | "rlib"))
            });
            if is_lib {
                if let Some(tname) = t.get("name").and_then(Value::as_str) {
                    return (tname.replace('-', "_"), true);
                }
            }
        }
    }
    (fallback_name.replace('-', "_"), false)
}

fn topo_sort_normal_deps(
    target_id: &str,
    normal_edges: &BTreeMap<String, Vec<String>>,
    pkgs: &[MetadataPackage],
) -> Result<Vec<String>, WorkspacePrepError> {
    let normal_dep_set = collect_normal_dep_ids(target_id, normal_edges);
    let pkg_map: BTreeMap<&str, &MetadataPackage> =
        pkgs.iter().map(|p| (p.id.as_str(), p)).collect();
    let (mut in_degree, dependents) =
        build_normal_dep_dag(&normal_dep_set, normal_edges, &pkg_map)?;
    kahn_topo_sort(&normal_dep_set, &pkg_map, &mut in_degree, &dependents)
}

fn collect_normal_dep_ids(
    target_id: &str,
    normal_edges: &BTreeMap<String, Vec<String>>,
) -> BTreeSet<String> {
    let mut normal_dep_set = BTreeSet::new();
    let mut q = VecDeque::new();
    if let Some(direct) = normal_edges.get(target_id) {
        for d in direct {
            if normal_dep_set.insert(d.clone()) {
                q.push_back(d.clone());
            }
        }
    }
    while let Some(cur) = q.pop_front() {
        if let Some(children) = normal_edges.get(&cur) {
            for c in children {
                if c != target_id && normal_dep_set.insert(c.clone()) {
                    q.push_back(c.clone());
                }
            }
        }
    }
    normal_dep_set
}

type DepDag = (BTreeMap<String, usize>, BTreeMap<String, Vec<String>>);

fn build_normal_dep_dag(
    normal_dep_set: &BTreeSet<String>,
    normal_edges: &BTreeMap<String, Vec<String>>,
    pkg_map: &BTreeMap<&str, &MetadataPackage>,
) -> Result<DepDag, WorkspacePrepError> {
    let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for id in normal_dep_set {
        let pkg = pkg_map.get(id.as_str()).ok_or_else(|| {
            let msg = format!("missing normal dependency metadata for `{id}`");
            WorkspacePrepError::resolution(None, msg.clone(), msg)
        })?;
        if !pkg.has_lib_target {
            let msg = format!(
                "workspace dependency `{}` has no Rust library target (`lib`/`rlib`) and cannot be Lean-extracted",
                pkg.name
            );
            return Err(WorkspacePrepError::unsupported_dep(
                Some(pkg.name.clone()),
                msg.clone(),
                msg,
            ));
        }
        in_degree.entry(id.clone()).or_insert(0);
        if let Some(deps) = normal_edges.get(id) {
            for dep in deps {
                if normal_dep_set.contains(dep) {
                    *in_degree.entry(id.clone()).or_insert(0) += 1;
                    dependents.entry(dep.clone()).or_default().push(id.clone());
                }
            }
        }
    }
    Ok((in_degree, dependents))
}

fn kahn_topo_sort(
    normal_dep_set: &BTreeSet<String>,
    pkg_map: &BTreeMap<&str, &MetadataPackage>,
    in_degree: &mut BTreeMap<String, usize>,
    dependents: &BTreeMap<String, Vec<String>>,
) -> Result<Vec<String>, WorkspacePrepError> {
    let mut ready: BTreeSet<(String, String)> = in_degree
        .iter()
        .filter(|&(_, &deg)| deg == 0)
        .map(|(id, _)| (pkg_map[id.as_str()].name.clone(), id.clone()))
        .collect();
    let mut ordered = Vec::with_capacity(normal_dep_set.len());
    while let Some((_, next)) = ready.pop_first() {
        ordered.push(next.clone());
        if let Some(children) = dependents.get(&next) {
            for child in children {
                if let Some(deg) = in_degree.get_mut(child) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        ready.insert((pkg_map[child.as_str()].name.clone(), child.clone()));
                    }
                }
            }
        }
    }
    if ordered.len() != normal_dep_set.len() {
        let msg = "cyclic workspace dependency graph detected".to_string();
        return Err(WorkspacePrepError::resolution(None, msg.clone(), msg));
    }
    Ok(ordered)
}

fn copy_closure_into_dest(
    located: &LocatedWorkspace,
    pkgs: &[MetadataPackage],
    extra_files_by_dir: &BTreeMap<PathBuf, BTreeSet<PathBuf>>,
    ws_dest: &Path,
) -> Result<(), WorkspacePrepError> {
    fs::create_dir_all(ws_dest).map_err(|e| {
        let msg = format!("failed to create isolated workspace root: {e}");
        WorkspacePrepError::resolution(None, msg.clone(), msg)
    })?;
    for pkg in pkgs {
        let dst = if pkg.rel_dir.is_empty() {
            ws_dest.to_path_buf()
        } else {
            ws_dest.join(&pkg.rel_dir)
        };
        let extra = extra_files_by_dir.get(&pkg.crate_dir);
        copy_crate_dir_safe(
            &pkg.crate_dir,
            &pkg.crate_dir,
            &dst,
            &located.ws_root,
            extra,
        )?;
    }
    if located.is_workspace {
        let mut member_rels: Vec<String> = pkgs
            .iter()
            .filter(|p| !p.rel_dir.is_empty())
            .map(|p| p.rel_dir.clone())
            .collect();
        member_rels.sort();
        member_rels.dedup();
        let kept_names: BTreeSet<String> = pkgs.iter().map(|p| p.name.clone()).collect();
        let no_default_names: BTreeSet<String> = pkgs
            .iter()
            .filter(|p| !p.resolved_features.iter().any(|f| f == "default"))
            .map(|p| p.name.clone())
            .collect();
        write_pruned_workspace_root_toml(
            located,
            &member_rels,
            &kept_names,
            &no_default_names,
            ws_dest,
        )?;
        for optional in ["Cargo.lock", "rust-toolchain.toml", "rust-toolchain"] {
            let src = located.ws_root.join(optional);
            if fs::symlink_metadata(&src).is_ok() {
                let safe_src = validate_existing_file_inside(&src, &located.ws_root, optional)?;
                fs::copy(&safe_src, ws_dest.join(optional)).map_err(|e| {
                    let msg = format!("failed to copy workspace file {optional}: {e}");
                    WorkspacePrepError::resolution(Some(optional.to_string()), msg.clone(), msg)
                })?;
            }
        }
    }
    Ok(())
}

fn write_pruned_workspace_root_toml(
    located: &LocatedWorkspace,
    member_rels: &[String],
    kept_names: &BTreeSet<String>,
    no_default_names: &BTreeSet<String>,
    dest_root: &Path,
) -> Result<(), WorkspacePrepError> {
    let mut parsed = located.ws_parsed.clone().ok_or_else(|| {
        let msg = "workspace root Cargo.toml missing parsed value".to_string();
        WorkspacePrepError::resolution(None, msg.clone(), msg)
    })?;
    if let Some(ws) = parsed
        .get_mut("workspace")
        .and_then(toml::Value::as_table_mut)
    {
        ws.insert(
            "members".to_string(),
            toml::Value::Array(
                member_rels
                    .iter()
                    .cloned()
                    .map(toml::Value::String)
                    .collect(),
            ),
        );
        ws.remove("default-members");
        ws.remove("exclude");
        prune_workspace_dependencies(ws, kept_names, no_default_names);
    }
    let rendered = toml::to_string_pretty(&parsed).map_err(|e| {
        let msg = format!("failed to serialize isolated workspace Cargo.toml: {e}");
        WorkspacePrepError::resolution(None, msg.clone(), msg)
    })?;
    fs::write(dest_root.join("Cargo.toml"), rendered).map_err(|e| {
        let msg = format!("failed to write isolated workspace Cargo.toml: {e}");
        WorkspacePrepError::resolution(None, msg.clone(), msg)
    })
}

fn prune_workspace_dependencies(
    ws: &mut toml::map::Map<String, toml::Value>,
    kept_names: &BTreeSet<String>,
    no_default_names: &BTreeSet<String>,
) {
    let Some(deps) = ws
        .get_mut("dependencies")
        .and_then(toml::Value::as_table_mut)
    else {
        return;
    };
    if !kept_names.is_empty() {
        deps.retain(|k, v| {
            let pkg_name = v.get("package").and_then(toml::Value::as_str).unwrap_or(k);
            kept_names.contains(pkg_name) || kept_names.contains(k)
        });
    }
    for (k, v) in deps.iter_mut() {
        let pkg_name = v
            .get("package")
            .and_then(toml::Value::as_str)
            .unwrap_or(k)
            .to_string();
        if no_default_names.contains(&pkg_name) {
            if let Some(tbl) = v.as_table_mut() {
                tbl.remove("default_features");
                tbl.insert("default-features".to_string(), toml::Value::Boolean(false));
            }
        }
    }
}

fn build_package_copies(
    pkgs: &[MetadataPackage],
    extract_dep_ids: &[String],
    target_id: &str,
    ws_dest: &Path,
) -> Result<Vec<WorkspacePackageCopy>, WorkspacePrepError> {
    let extract_set: BTreeSet<&str> = extract_dep_ids.iter().map(String::as_str).collect();
    let mut out = Vec::with_capacity(pkgs.len());
    for pkg in pkgs {
        let isolated_dir = if pkg.rel_dir.is_empty() {
            ws_dest.to_path_buf()
        } else {
            ws_dest.join(&pkg.rel_dir)
        };
        let has_default_feature = pkg.resolved_features.iter().any(|f| f == "default");
        out.push(WorkspacePackageCopy {
            package_id: pkg.id.clone(),
            package_name: pkg.name.clone(),
            crate_ident: pkg.crate_ident.clone(),
            rel_dir: pkg.rel_dir.clone(),
            source_dir: pkg.crate_dir.clone(),
            isolated_dir,
            resolved_features: pkg.resolved_features.clone(),
            has_default_feature,
            is_extract_dep: extract_set.contains(pkg.id.as_str()),
            is_target: pkg.id == target_id,
        });
    }
    Ok(out)
}

fn apply_isolated_feature_activation(
    located: &LocatedWorkspace,
    pkgs: &[MetadataPackage],
    ws_dest: &Path,
    opts: &WorkspaceBuildOptions<'_>,
) -> Result<(), WorkspacePrepError> {
    let ws_deps = located
        .ws_parsed
        .as_ref()
        .and_then(|v| v.get("workspace"))
        .and_then(|w| w.get("dependencies"))
        .and_then(toml::Value::as_table);
    let by_name: BTreeMap<&str, &MetadataPackage> =
        pkgs.iter().map(|p| (p.name.as_str(), p)).collect();
    let _ = opts;

    for pkg in pkgs {
        let iso_dir = if pkg.rel_dir.is_empty() {
            ws_dest.to_path_buf()
        } else {
            ws_dest.join(&pkg.rel_dir)
        };
        let iso_manifest = iso_dir.join("Cargo.toml");
        let mut parsed = read_toml_file(&iso_manifest)?;
        let changed = rewrite_package_features_and_deps(&mut parsed, pkg, &by_name, ws_deps)?;
        if changed {
            let rendered = toml::to_string_pretty(&parsed).map_err(|e| {
                let msg = format!(
                    "failed to serialize isolated manifest for `{}`: {e}",
                    pkg.name
                );
                WorkspacePrepError::resolution(Some(pkg.name.clone()), msg.clone(), msg)
            })?;
            fs::write(&iso_manifest, rendered).map_err(|e| {
                let msg = format!("failed to write isolated manifest for `{}`: {e}", pkg.name);
                WorkspacePrepError::resolution(Some(pkg.name.clone()), msg.clone(), msg)
            })?;
        }
    }
    Ok(())
}

fn rewrite_package_features_and_deps(
    parsed: &mut toml::Value,
    pkg: &MetadataPackage,
    by_name: &BTreeMap<&str, &MetadataPackage>,
    ws_deps: Option<&toml::map::Map<String, toml::Value>>,
) -> Result<bool, WorkspacePrepError> {
    let has_default = pkg.resolved_features.iter().any(|f| f == "default");
    let non_default_feats: Vec<String> = pkg
        .resolved_features
        .iter()
        .filter(|f| f.as_str() != "default")
        .cloned()
        .collect();
    let had_optional = !collect_optional_dep_keys(parsed).is_empty();

    let mut changed = rewrite_features_table(parsed, has_default, &non_default_feats, had_optional);
    for section in NORMAL_AND_BUILD_DEP_SECTIONS {
        if let Some(tbl) = parsed.get_mut(section).and_then(toml::Value::as_table_mut) {
            if rewrite_dep_table_features(tbl, &pkg.resolved_dep_enables, by_name, ws_deps)? {
                changed = true;
            }
        }
    }
    Ok(changed)
}

fn rewrite_features_table(
    parsed: &mut toml::Value,
    has_default: bool,
    non_default_feats: &[String],
    had_optional: bool,
) -> bool {
    let Some(root) = parsed.as_table_mut() else {
        return false;
    };
    let has_features_tbl = root
        .get("features")
        .and_then(toml::Value::as_table)
        .is_some();
    if !has_features_tbl && non_default_feats.is_empty() && !had_optional {
        return false;
    }
    let feats_tbl = root
        .entry("features".to_string())
        .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
    let Some(tbl) = feats_tbl.as_table_mut() else {
        return false;
    };
    let before = tbl.clone();
    for (k, v) in tbl.iter_mut() {
        if k != "default" {
            *v = toml::Value::Array(Vec::new());
        }
    }
    for feat in non_default_feats {
        tbl.entry(feat.clone())
            .or_insert_with(|| toml::Value::Array(Vec::new()));
    }
    if has_default {
        let new_default = toml::Value::Array(
            non_default_feats
                .iter()
                .cloned()
                .map(toml::Value::String)
                .collect(),
        );
        tbl.insert("default".to_string(), new_default);
    } else {
        tbl.remove("default");
    }
    *tbl != before
}

fn rewrite_dep_table_features(
    tbl: &mut toml::map::Map<String, toml::Value>,
    active_dep_enables: &BTreeSet<String>,
    by_name: &BTreeMap<&str, &MetadataPackage>,
    ws_deps: Option<&toml::map::Map<String, toml::Value>>,
) -> Result<bool, WorkspacePrepError> {
    let mut changed = false;
    let mut remove_keys = Vec::new();
    for (dep_key, dep_val) in tbl.iter_mut() {
        let target_name = resolve_dep_real_pkg_name(dep_key, dep_val, ws_deps)?;
        let Some(dep_tbl) = dep_val.as_table_mut() else {
            continue;
        };
        if dep_tbl.get("optional").and_then(toml::Value::as_bool) == Some(true) {
            if active_dep_enables.contains(dep_key) && by_name.contains_key(target_name.as_str()) {
                dep_tbl.insert("optional".to_string(), toml::Value::Boolean(false));
                changed = true;
            } else {
                remove_keys.push(dep_key.clone());
                changed = true;
                continue;
            }
        }
        if let Some(dep_pkg) = by_name.get(target_name.as_str()) {
            if apply_dep_resolved_features(dep_tbl, dep_pkg) {
                changed = true;
            }
        }
    }
    for key in remove_keys {
        tbl.remove(&key);
    }
    Ok(changed)
}

fn apply_dep_resolved_features(
    dep_tbl: &mut toml::map::Map<String, toml::Value>,
    dep_pkg: &MetadataPackage,
) -> bool {
    let mut changed = false;
    let dep_has_default = dep_pkg.resolved_features.iter().any(|f| f == "default");
    let dep_non_default: Vec<toml::Value> = dep_pkg
        .resolved_features
        .iter()
        .filter(|f| f.as_str() != "default")
        .cloned()
        .map(toml::Value::String)
        .collect();
    let is_ws = dep_tbl.get("workspace").and_then(toml::Value::as_bool) == Some(true);
    if !dep_has_default && !is_ws {
        let df = toml::Value::Boolean(false);
        if dep_tbl.remove("default_features").is_some() {
            changed = true;
        }
        if dep_tbl.get("default-features") != Some(&df) {
            dep_tbl.insert("default-features".to_string(), df);
            changed = true;
        }
    }
    if !dep_non_default.is_empty() {
        let arr = toml::Value::Array(dep_non_default);
        if dep_tbl.get("features") != Some(&arr) {
            dep_tbl.insert("features".to_string(), arr);
            changed = true;
        }
    } else if !dep_has_default && dep_tbl.remove("features").is_some() {
        changed = true;
    }
    changed
}

fn collect_closure_digests(
    located: &LocatedWorkspace,
    pkgs: &[MetadataPackage],
    extra_files_by_dir: &BTreeMap<PathBuf, BTreeSet<PathBuf>>,
    ws_dest: &Path,
) -> Result<BTreeMap<String, String>, WorkspacePrepError> {
    let _ = located;
    let mut map = BTreeMap::new();
    collect_all_regular_files_under(ws_dest, ws_dest, &mut map)?;
    for pkg in pkgs {
        verify_extra_files_present_in_digest(pkg, extra_files_by_dir, ws_dest, &map)?;
    }
    Ok(map)
}

fn verify_extra_files_present_in_digest(
    pkg: &MetadataPackage,
    extra_files_by_dir: &BTreeMap<PathBuf, BTreeSet<PathBuf>>,
    ws_dest: &Path,
    digests: &BTreeMap<String, String>,
) -> Result<(), WorkspacePrepError> {
    let Some(extra_files) = extra_files_by_dir.get(&pkg.crate_dir) else {
        return Ok(());
    };
    let iso_dir = if pkg.rel_dir.is_empty() {
        ws_dest.to_path_buf()
    } else {
        ws_dest.join(&pkg.rel_dir)
    };
    for orig_file in extra_files {
        let Ok(rel_in_crate) = orig_file.strip_prefix(&pkg.crate_dir) else {
            continue;
        };
        let iso_file = iso_dir.join(rel_in_crate);
        let rel_key = rel_slash(ws_dest, &iso_file);
        if !digests.contains_key(&rel_key) {
            let msg = format!(
                "build/module file `{rel_key}` missing from isolated workspace closure digest"
            );
            return Err(WorkspacePrepError::resolution(
                Some(iso_file.display().to_string()),
                msg.clone(),
                msg,
            ));
        }
    }
    Ok(())
}

fn collect_all_regular_files_under(
    root: &Path,
    cur: &Path,
    out: &mut BTreeMap<String, String>,
) -> Result<(), WorkspacePrepError> {
    let entries = fs::read_dir(cur).map_err(|e| {
        let msg = format!(
            "failed to read directory {} for closure digest: {e}",
            cur.display()
        );
        WorkspacePrepError::resolution(Some(cur.display().to_string()), msg.clone(), msg)
    })?;
    for entry in entries {
        let entry = entry.map_err(|e| {
            let msg = format!(
                "failed to read directory entry under {} for closure digest: {e}",
                cur.display()
            );
            WorkspacePrepError::resolution(Some(cur.display().to_string()), msg.clone(), msg)
        })?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| {
            let msg = format!(
                "failed to inspect {} for closure digest: {e}",
                path.display()
            );
            WorkspacePrepError::resolution(Some(path.display().to_string()), msg.clone(), msg)
        })?;
        if meta.file_type().is_symlink() {
            let msg = format!(
                "unexpected symlink `{}` inside isolated extraction workspace",
                path.display()
            );
            return Err(WorkspacePrepError::escape(path.display().to_string(), msg));
        }
        if meta.file_type().is_dir() {
            collect_all_regular_files_under(root, &path, out)?;
        } else if meta.file_type().is_file() {
            let bytes = fs::read(&path).map_err(|e| {
                let msg = format!(
                    "failed to read isolated workspace input {} for closure digest: {e}",
                    path.display()
                );
                WorkspacePrepError::resolution(Some(path.display().to_string()), msg.clone(), msg)
            })?;
            let rel = strict_rel_slash(root, &path)?;
            if out.insert(rel.clone(), sha256_bytes(&bytes)).is_some() {
                let msg = format!("duplicate normalized file key `{rel}` in isolated workspace");
                return Err(WorkspacePrepError::resolution(
                    Some(path.display().to_string()),
                    msg.clone(),
                    msg,
                ));
            }
        } else {
            let msg = format!(
                "unsupported non-regular file `{}` inside isolated extraction workspace",
                path.display()
            );
            return Err(WorkspacePrepError::resolution(
                Some(path.display().to_string()),
                msg.clone(),
                msg,
            ));
        }
    }
    Ok(())
}

fn strict_rel_slash(root: &Path, path: &Path) -> Result<String, WorkspacePrepError> {
    let rel = path.strip_prefix(root).map_err(|_| {
        let msg = format!("file {} escaped isolated workspace root", path.display());
        WorkspacePrepError::escape(path.display().to_string(), msg)
    })?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        let Component::Normal(seg) = comp else {
            let msg = format!("unsafe path component in {}", path.display());
            return Err(WorkspacePrepError::escape(path.display().to_string(), msg));
        };
        let Some(s) = seg.to_str() else {
            let msg = format!(
                "non-UTF-8 path segment forbidden in isolated workspace: {}",
                path.display()
            );
            return Err(WorkspacePrepError::resolution(
                Some(path.display().to_string()),
                msg.clone(),
                msg,
            ));
        };
        if s.is_empty() || s.contains('/') || s.contains('\\') || s.contains('\0') {
            let msg = format!("invalid path segment `{s}` in isolated workspace");
            return Err(WorkspacePrepError::resolution(
                Some(path.display().to_string()),
                msg.clone(),
                msg,
            ));
        }
        parts.push(s);
    }
    if parts.is_empty() {
        let msg = format!(
            "empty relative path in isolated workspace: {}",
            path.display()
        );
        return Err(WorkspacePrepError::resolution(
            Some(path.display().to_string()),
            msg.clone(),
            msg,
        ));
    }
    Ok(parts.join("/"))
}

fn copy_crate_dir_safe(
    crate_root: &Path,
    src: &Path,
    dst: &Path,
    ws_root: &Path,
    extra_files: Option<&BTreeSet<PathBuf>>,
) -> Result<(), WorkspacePrepError> {
    fs::create_dir_all(dst).map_err(|e| {
        let msg = format!("failed to create directory {}: {e}", dst.display());
        WorkspacePrepError::resolution(Some(dst.display().to_string()), msg.clone(), msg)
    })?;
    let entries = fs::read_dir(src).map_err(|e| {
        let msg = format!("failed to read directory {}: {e}", src.display());
        WorkspacePrepError::resolution(Some(src.display().to_string()), msg.clone(), msg)
    })?;
    for entry in entries {
        let entry = entry.map_err(|e| {
            let msg = format!("failed to read entry in {}: {e}", src.display());
            WorkspacePrepError::resolution(Some(src.display().to_string()), msg.clone(), msg)
        })?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let src_path = entry.path();
        let dst_path = dst.join(&name);
        let rel_in_crate = src_path.strip_prefix(crate_root).unwrap_or(&src_path);
        let ft = entry.file_type().map_err(|e| {
            let msg = format!("failed to stat {}: {e}", src_path.display());
            WorkspacePrepError::resolution(Some(src_path.display().to_string()), msg.clone(), msg)
        })?;
        if ft.is_symlink() {
            copy_crate_symlink_safe(&src_path, &dst_path, rel_in_crate, ws_root, extra_files)?;
        } else if ft.is_dir() {
            if should_skip_dir(&name_str, &src_path) {
                continue;
            }
            copy_crate_dir_safe(crate_root, &src_path, &dst_path, ws_root, extra_files)?;
        } else if ft.is_file() {
            if should_skip_copied_file(rel_in_crate, &src_path, extra_files) {
                continue;
            }
            fs::copy(&src_path, &dst_path).map_err(|e| {
                let msg = format!("failed to copy {}: {e}", src_path.display());
                WorkspacePrepError::resolution(
                    Some(src_path.display().to_string()),
                    msg.clone(),
                    msg,
                )
            })?;
        }
    }
    Ok(())
}

fn copy_crate_symlink_safe(
    src_path: &Path,
    dst_path: &Path,
    rel_in_crate: &Path,
    ws_root: &Path,
    extra_files: Option<&BTreeSet<PathBuf>>,
) -> Result<(), WorkspacePrepError> {
    let target = validate_symlink_stays_inside(src_path, ws_root, &src_path.display().to_string())?;
    if target.is_dir() {
        return Err(WorkspacePrepError::escape(
            src_path.display().to_string(),
            format!(
                "directory symlink `{}` inside workspace crate is disallowed",
                src_path.display()
            ),
        ));
    }
    if should_skip_copied_file(rel_in_crate, src_path, extra_files) {
        return Ok(());
    }
    fs::copy(&target, dst_path).map_err(|e| {
        let msg = format!("failed to copy symlink target {}: {e}", src_path.display());
        WorkspacePrepError::resolution(Some(src_path.display().to_string()), msg.clone(), msg)
    })?;
    Ok(())
}

/// Skip pure GateProbes proof/contract metadata files under `proofs/` (`*.lean`,
/// `formal-contract.toml`, `tool-lock.json`) from being copied into the isolated Rust
/// extraction workspace unless explicitly referenced by a Rust `#[path]` module.
/// This keeps the set of copied build inputs strictly equal to `rust_sources_closure_sha256`
/// while preserving Layer 1 extract cache reuse on Lean-only helper/spec edits and strict/critical
/// `rust_sources_closure_sha256` parity.
fn should_skip_copied_file(
    rel_in_crate: &Path,
    orig_path: &Path,
    extra_files: Option<&BTreeSet<PathBuf>>,
) -> bool {
    if extra_files.is_some_and(|set| set.contains(orig_path)) {
        return false;
    }
    let under_proofs = matches!(
        rel_in_crate.components().next(),
        Some(Component::Normal(seg)) if seg == "proofs"
    );
    if !under_proofs {
        return false;
    }
    if rel_in_crate.extension().and_then(|e| e.to_str()) == Some("lean") {
        return true;
    }
    matches!(
        rel_in_crate.file_name().and_then(|n| n.to_str()),
        Some("formal-contract.toml" | "tool-lock.json")
    )
}

fn should_skip_dir(name: &str, full_path: &Path) -> bool {
    if SKIP_DIRS.contains(&name) {
        return true;
    }
    if name == "reports"
        && full_path.parent().and_then(|p| p.file_name()) == Some(".harness-gate".as_ref())
    {
        return true;
    }
    name == "lean" && full_path.parent().and_then(|p| p.file_name()) == Some("proofs".as_ref())
}

fn validate_path_within_workspace(
    base_dir: &Path,
    raw_rel: &str,
    ws_root: &Path,
    label: &str,
    must_exist: bool,
) -> Result<PathBuf, WorkspacePrepError> {
    if raw_rel.is_empty() || raw_rel.contains('\0') {
        return Err(WorkspacePrepError::escape(
            raw_rel,
            format!("invalid empty/NUL path in `{label}`"),
        ));
    }
    let joined = if Path::new(raw_rel).is_absolute() {
        PathBuf::from(raw_rel)
    } else {
        base_dir.join(raw_rel)
    };
    let Some(lexical) = normalize_lexical(&joined) else {
        return Err(WorkspacePrepError::escape(
            raw_rel,
            format!("path `{raw_rel}` in `{label}` escapes filesystem root"),
        ));
    };
    if !lexical.starts_with(ws_root) {
        return Err(WorkspacePrepError::escape(
            raw_rel,
            format!(
                "path `{raw_rel}` in `{label}` escapes workspace root {} (zero out-of-workspace reads allowed)",
                ws_root.display()
            ),
        ));
    }
    let rel = lexical.strip_prefix(ws_root).unwrap_or(Path::new(""));
    let mut cur = ws_root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if must_exist {
                    return Err(WorkspacePrepError::missing_dep(
                        raw_rel,
                        format!(
                            "missing workspace dependency/path `{raw_rel}` in `{label}` (expected {})",
                            lexical.display()
                        ),
                    ));
                }
                return Ok(lexical);
            }
            Err(e) => {
                let msg = format!("failed to inspect {} in `{label}`: {e}", cur.display());
                return Err(WorkspacePrepError::resolution(
                    Some(cur.display().to_string()),
                    msg.clone(),
                    msg,
                ));
            }
            Ok(meta) if meta.file_type().is_symlink() => {
                validate_symlink_stays_inside(&cur, ws_root, label)?;
            }
            Ok(_) => {}
        }
    }
    if must_exist {
        let canon = fs::canonicalize(&lexical).map_err(|e| {
            WorkspacePrepError::missing_dep(
                raw_rel,
                format!("failed to resolve `{raw_rel}` in `{label}`: {e}"),
            )
        })?;
        if !canon.starts_with(ws_root) {
            return Err(WorkspacePrepError::escape(
                raw_rel,
                format!(
                    "resolved path `{}` in `{label}` escapes workspace root {}",
                    canon.display(),
                    ws_root.display()
                ),
            ));
        }
        return Ok(canon);
    }
    Ok(lexical)
}

fn validate_existing_file_inside(
    path: &Path,
    ws_root: &Path,
    label: &str,
) -> Result<PathBuf, WorkspacePrepError> {
    let rel = path.strip_prefix(ws_root).map_err(|_| {
        WorkspacePrepError::escape(
            path.display().to_string(),
            format!(
                "path {} in `{label}` is outside workspace root",
                path.display()
            ),
        )
    })?;
    let rel_s = rel.to_string_lossy().replace('\\', "/");
    let canon = validate_path_within_workspace(ws_root, &rel_s, ws_root, label, true)?;
    if !canon.is_file() {
        return Err(WorkspacePrepError::missing_dep(
            rel_s,
            format!("expected regular file {} for `{label}`", canon.display()),
        ));
    }
    Ok(canon)
}

fn validate_symlink_stays_inside(
    link_path: &Path,
    ws_root: &Path,
    label: &str,
) -> Result<PathBuf, WorkspacePrepError> {
    let raw_target = fs::read_link(link_path).map_err(|e| {
        WorkspacePrepError::escape(
            link_path.display().to_string(),
            format!(
                "failed to inspect symlink {} ({label}): {e}",
                link_path.display()
            ),
        )
    })?;
    let joined = if raw_target.is_absolute() {
        raw_target.clone()
    } else {
        link_path.parent().unwrap_or(ws_root).join(&raw_target)
    };
    let Some(lex) = normalize_lexical(&joined) else {
        return Err(WorkspacePrepError::escape(
            link_path.display().to_string(),
            format!(
                "symlink `{}` ({label}) targets `{}` escaping filesystem root",
                link_path.display(),
                raw_target.display()
            ),
        ));
    };
    if !lex.starts_with(ws_root) {
        return Err(WorkspacePrepError::escape(
            link_path.display().to_string(),
            format!(
                "symlink `{}` ({label}) points outside workspace root {} (target `{}`)",
                link_path.display(),
                ws_root.display(),
                raw_target.display()
            ),
        ));
    }
    let canon = fs::canonicalize(link_path).map_err(|e| {
        WorkspacePrepError::escape(
            link_path.display().to_string(),
            format!(
                "broken or cyclic symlink `{}` ({label}): {e}",
                link_path.display()
            ),
        )
    })?;
    if !canon.starts_with(ws_root) {
        return Err(WorkspacePrepError::escape(
            link_path.display().to_string(),
            format!(
                "symlink `{}` ({label}) resolves outside workspace root {}",
                link_path.display(),
                ws_root.display()
            ),
        ));
    }
    Ok(canon)
}

fn verify_no_escaping_symlinks_between(
    ws_root: &Path,
    raw_path: &Path,
) -> Result<(), WorkspacePrepError> {
    let Some(lex) = normalize_lexical(raw_path) else {
        return Ok(());
    };
    let Ok(rel) = lex.strip_prefix(ws_root) else {
        return Ok(());
    };
    let mut cur = ws_root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                validate_symlink_stays_inside(&cur, ws_root, "manifest path")?;
            }
        }
    }
    Ok(())
}

fn read_toml_file(path: &Path) -> Result<toml::Value, WorkspacePrepError> {
    read_toml_file_with_bytes(path).map(|(_, v)| v)
}

fn read_toml_file_with_bytes(path: &Path) -> Result<(Vec<u8>, toml::Value), WorkspacePrepError> {
    let bytes = fs::read(path).map_err(|e| {
        let msg = format!("failed to read {}: {e}", path.display());
        WorkspacePrepError::missing_dep(path.display().to_string(), msg)
    })?;
    let raw = std::str::from_utf8(&bytes).map_err(|e| {
        let msg = format!("non-UTF-8 Cargo.toml at {}: {e}", path.display());
        WorkspacePrepError::resolution(Some(path.display().to_string()), msg.clone(), msg)
    })?;
    let val = toml::from_str(raw).map_err(|e| {
        let msg = format!("invalid Cargo.toml at {}: {e}", path.display());
        WorkspacePrepError::resolution(Some(path.display().to_string()), msg.clone(), msg)
    })?;
    Ok((bytes, val))
}

fn normalize_lexical(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    return None;
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    Some(out)
}

fn rel_slash(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn glob_matches_rel(pattern: &str, rel: &str) -> bool {
    let pat = pattern.trim_end_matches('/');
    let path = rel.trim_end_matches('/');
    if pat == path {
        return true;
    }
    let pat_segs: Vec<&str> = pat.split('/').collect();
    let path_segs: Vec<&str> = path.split('/').collect();
    match_segments(&pat_segs, &path_segs)
}

fn glob_could_match_descendant(pattern: &str, rel: &str) -> bool {
    let pat_segs: Vec<&str> = pattern.trim_end_matches('/').split('/').collect();
    let path_segs: Vec<&str> = rel.trim_end_matches('/').split('/').collect();
    if pat_segs.contains(&"**") {
        return true;
    }
    if path_segs.len() >= pat_segs.len() {
        return false;
    }
    path_segs
        .iter()
        .zip(pat_segs.iter())
        .all(|(s, p)| wildcard_match(p, s))
}

fn match_segments(pat: &[&str], path: &[&str]) -> bool {
    match (pat.first(), path.first()) {
        (None, None) => true,
        (Some(&"**"), _) => {
            match_segments(&pat[1..], path) || (!path.is_empty() && match_segments(pat, &path[1..]))
        }
        (Some(p), Some(s)) => wildcard_match(p, s) && match_segments(&pat[1..], &path[1..]),
        _ => false,
    }
}

fn wildcard_match(pat: &str, text: &str) -> bool {
    let (p, t) = (pat.as_bytes(), text.as_bytes());
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}
