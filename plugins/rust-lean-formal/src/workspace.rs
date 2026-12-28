use crate::diagnostics::RootCauseCategory;
use crate::process::run_with_timeout;
use crate::runtime::sha256_bytes;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};
use tempfile::TempDir;

const SKIP_DIRS: &[&str] = &["target", ".git", "node_modules"];
const METADATA_TIMEOUT_SECS: u64 = 120;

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
    pub isolated_dir: PathBuf,
    pub resolved_features: Vec<String>,
    pub has_default_feature: bool,
    pub is_extract_dep: bool,
    pub is_target: bool,
}

#[derive(Debug)]
pub struct IsolatedWorkspace {
    pub _temp: TempDir,
    pub workspace_root: PathBuf,
    pub crate_dir: PathBuf,
    pub crate_rel_dir: String,
    pub crate_name: String,
    pub crate_ident: String,
    pub target_dir: PathBuf,
    pub is_workspace: bool,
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
    resolved_features: Vec<String>,
    resolved_normal_deps: Vec<String>,
    resolved_build_deps: Vec<String>,
}

type ClosureGraph = (BTreeSet<String>, BTreeMap<String, Vec<String>>);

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

/// Prepare a fail-closed isolated workspace closure for `manifest_path`:
/// 1. Validates build flags (`features`, `cfg`).
/// 2. Statically pre-checks workspace boundary, symlinks, members, `[patch]`/`[replace]`,
///    `[workspace.dependencies]`, `build.rs`, and all reachable `path` dependencies BEFORE
///    invoking `cargo metadata` (zero reads outside `ws_root`).
/// 3. Runs offline `cargo metadata` (`--locked` when `Cargo.lock` exists) to resolve the exact
///    transitive normal + build dependency closure and per-package feature sets.
/// 4. Copies ONLY the validated closure into an isolated `TempDir`, hashes original closure
///    sources/manifests and `Cargo.lock`, and applies isolated feature activation.
pub fn prepare_isolated_workspace(
    manifest_path: &Path,
    opts: &WorkspaceBuildOptions<'_>,
    cargo_bin: &Path,
    base_env: &BTreeMap<String, String>,
) -> Result<IsolatedWorkspace, WorkspacePrepError> {
    let validated_cfgs = validate_build_flags(opts.features, opts.cfg)?;
    let located = locate_workspace_and_target(manifest_path, opts.package)?;
    let static_crates = static_precheck_workspace(&located)?;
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

    let temp = tempfile::Builder::new()
        .prefix("hg-rust-lean-")
        .tempdir()
        .map_err(|e| {
            let msg = format!("failed to create isolated temp directory: {e}");
            WorkspacePrepError::resolution(None, msg.clone(), msg)
        })?;
    let target_dir = temp.path().join("target");
    let ws_dest = temp.path().join("ws");

    let meta_json = run_offline_metadata(
        &located,
        &static_crates,
        opts,
        cargo_bin,
        base_env,
        temp.path(),
        &target_dir,
    )?;

    let (all_pkgs, extract_dep_ids, target_id) =
        resolve_metadata_closure(&located, &meta_json, opts)?;

    copy_closure_into_dest(&located, &all_pkgs, &ws_dest)?;
    let rust_sources_sha256 = collect_closure_digests(&located, &all_pkgs, &ws_dest)?;
    let pkg_copies = build_package_copies(&all_pkgs, &extract_dep_ids, &target_id, &ws_dest)?;
    apply_isolated_feature_activation(&located, &all_pkgs, &ws_dest, opts)?;

    finalize_isolated_workspace(
        temp,
        ws_dest,
        target_dir,
        located,
        pkg_copies,
        extract_dep_ids,
        rust_sources_sha256,
        validated_cfgs,
    )
}

#[allow(clippy::too_many_arguments)]
fn finalize_isolated_workspace(
    temp: TempDir,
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
        workspace_root: ws_dest,
        crate_dir: target_pkg.isolated_dir,
        crate_rel_dir: target_pkg.rel_dir,
        crate_name: target_pkg.package_name,
        crate_ident: target_pkg.crate_ident,
        target_dir,
        is_workspace: located.is_workspace,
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

fn locate_workspace_and_target(
    manifest_path: &Path,
    package: Option<&str>,
) -> Result<LocatedWorkspace, WorkspacePrepError> {
    let meta = fs::symlink_metadata(manifest_path).map_err(|e| {
        let msg = format!("manifest not found at {}: {e}", manifest_path.display());
        WorkspacePrepError::missing_dep(manifest_path.display().to_string(), msg)
    })?;
    if !meta.file_type().is_file() && !meta.file_type().is_symlink() {
        let msg = format!("manifest path is not a file: {}", manifest_path.display());
        return Err(WorkspacePrepError::missing_dep(
            manifest_path.display().to_string(),
            msg,
        ));
    }
    let canon_manifest = fs::canonicalize(manifest_path).map_err(|e| {
        let msg = format!(
            "failed to resolve manifest {}: {e}",
            manifest_path.display()
        );
        WorkspacePrepError::missing_dep(manifest_path.display().to_string(), msg)
    })?;
    let parsed = read_toml_file(&canon_manifest)?;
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
    let canon_ws = fs::canonicalize(&joined).map_err(|e| {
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
        if candidate.is_file() {
            let parsed = read_toml_file(&candidate)?;
            if let Some(ws) = parsed.get("workspace") {
                let canon_ws = fs::canonicalize(dir).map_err(|e| {
                    let msg = format!("failed to canonicalize {}: {e}", dir.display());
                    WorkspacePrepError::resolution(
                        Some(dir.display().to_string()),
                        msg.clone(),
                        msg,
                    )
                })?;
                if is_dir_in_workspace(&canon_ws, ws, manifest_dir, crate_parsed) {
                    return Ok(Some((canon_ws, parsed)));
                }
                return Ok(None);
            }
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
    for key in ["dependencies", "build-dependencies", "dev-dependencies"] {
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
    precheck_patch_and_replace(ws_root, ws_root, ws_toml)?;
    if let Some(ws) = ws_toml.get("workspace") {
        if let Some(ws_deps) = ws.get("dependencies").and_then(toml::Value::as_table) {
            for (name, spec) in ws_deps {
                if let Some(path_str) = spec.get("path").and_then(toml::Value::as_str) {
                    let label = format!("workspace.dependencies.{name}");
                    validate_path_within_workspace(ws_root, path_str, ws_root, &label, true)?;
                }
            }
        }
        for key in ["members", "default-members"] {
            if let Some(arr) = ws.get(key).and_then(toml::Value::as_array) {
                for item in arr {
                    let pat = item.as_str().ok_or_else(|| {
                        let msg = format!("non-string entry in [workspace].{key}");
                        WorkspacePrepError::resolution(None, msg.clone(), msg)
                    })?;
                    validate_member_pattern_within_workspace(ws_root, pat, key)?;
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
) -> Result<(), WorkspacePrepError> {
    if let Some(patch_tbl) = parsed.get("patch").and_then(toml::Value::as_table) {
        for (source_key, entries) in patch_tbl {
            let Some(entries_tbl) = entries.as_table() else {
                continue;
            };
            for (pkg_name, spec) in entries_tbl {
                let label = format!("patch.{source_key}.{pkg_name}");
                precheck_patch_entry(manifest_dir, ws_root, spec, &label)?;
            }
        }
    }
    if let Some(replace_tbl) = parsed.get("replace").and_then(toml::Value::as_table) {
        for (spec_key, spec) in replace_tbl {
            let label = format!("replace.{spec_key}");
            precheck_patch_entry(manifest_dir, ws_root, spec, &label)?;
        }
    }
    Ok(())
}

fn precheck_patch_entry(
    manifest_dir: &Path,
    ws_root: &Path,
    spec: &toml::Value,
    label: &str,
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
        validate_path_within_workspace(manifest_dir, path_str, ws_root, label, true)?;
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
        if !cand.is_file() {
            continue;
        }
        let m_toml = read_toml_file(&cand)?;
        let pkg_name = m_toml
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(toml::Value::as_str);
        if pkg_name == Some(wanted) {
            return Ok(cand);
        }
    }
    let msg = format!("package `{wanted}` not found in workspace members");
    Err(WorkspacePrepError::missing_dep(wanted, msg))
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
    let excludes: Vec<&str> = ws_toml
        .get("workspace")
        .and_then(|w| w.get("exclude"))
        .and_then(toml::Value::as_array)
        .map(|arr| arr.iter().filter_map(toml::Value::as_str).collect())
        .unwrap_or_default();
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
    if !pat.contains('*') && !pat.contains('?') {
        validate_path_within_workspace(ws_root, pat, ws_root, &format!("workspace.{field}"), true)?;
    }
    Ok(())
}

fn expand_member_pattern(
    ws_root: &Path,
    pat: &str,
    excludes: &[&str],
    out: &mut BTreeSet<PathBuf>,
) -> Result<(), WorkspacePrepError> {
    validate_member_pattern_within_workspace(ws_root, pat, "members")?;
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
        if !excludes.iter().any(|ex| glob_matches_rel(ex, &rel)) && dir.join("Cargo.toml").is_file()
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
) -> Result<BTreeSet<PathBuf>, WorkspacePrepError> {
    let ws_deps = located
        .ws_parsed
        .as_ref()
        .and_then(|v| v.get("workspace"))
        .and_then(|w| w.get("dependencies"))
        .and_then(toml::Value::as_table);

    let mut queue = VecDeque::new();
    let mut visited_manifests = BTreeSet::new();
    let mut reachable_dirs = BTreeSet::new();

    queue.push_back((located.target_manifest.clone(), true));
    if located.is_workspace {
        if let Some(ref ws_toml) = located.ws_parsed {
            for member_dir in expand_workspace_members(&located.ws_root, ws_toml)? {
                let m = member_dir.join("Cargo.toml");
                if m.is_file() {
                    queue.push_back((m, false));
                }
            }
        }
    }

    while let Some((manifest, is_reachable)) = queue.pop_front() {
        let canon = validate_existing_file_inside(&manifest, &located.ws_root, "Cargo.toml")?;
        let already = !visited_manifests.insert(canon.clone());
        let crate_dir = canon
            .parent()
            .ok_or_else(|| {
                let msg = format!("manifest has no parent: {}", canon.display());
                WorkspacePrepError::resolution(Some(canon.display().to_string()), msg.clone(), msg)
            })?
            .to_path_buf();
        if is_reachable {
            reachable_dirs.insert(crate_dir.clone());
        }
        if already && !is_reachable {
            continue;
        }
        let parsed = read_toml_file(&canon)?;
        precheck_single_manifest(
            &located.ws_root,
            &crate_dir,
            &parsed,
            ws_deps,
            is_reachable,
            &mut queue,
        )?;
        if is_reachable {
            precheck_dir_tree_symlinks(&crate_dir, &located.ws_root)?;
        }
    }

    Ok(reachable_dirs)
}

fn precheck_single_manifest(
    ws_root: &Path,
    crate_dir: &Path,
    parsed: &toml::Value,
    ws_deps: Option<&toml::map::Map<String, toml::Value>>,
    is_reachable: bool,
    queue: &mut VecDeque<(PathBuf, bool)>,
) -> Result<(), WorkspacePrepError> {
    precheck_patch_and_replace(crate_dir, ws_root, parsed)?;
    precheck_package_file_paths(ws_root, crate_dir, parsed)?;
    for (section, strict_dep) in [
        ("dependencies", is_reachable),
        ("build-dependencies", is_reachable),
        ("dev-dependencies", false),
    ] {
        if let Some(tbl) = parsed.get(section).and_then(toml::Value::as_table) {
            precheck_dep_table(ws_root, crate_dir, tbl, ws_deps, strict_dep, section, queue)?;
        }
    }
    if let Some(targets) = parsed.get("target").and_then(toml::Value::as_table) {
        for (cfg_key, tgt_val) in targets {
            for (section, strict_dep) in [
                ("dependencies", is_reachable),
                ("build-dependencies", is_reachable),
                ("dev-dependencies", false),
            ] {
                if let Some(tbl) = tgt_val.get(section).and_then(toml::Value::as_table) {
                    let lbl = format!("target.{cfg_key}.{section}");
                    precheck_dep_table(ws_root, crate_dir, tbl, ws_deps, strict_dep, &lbl, queue)?;
                }
            }
        }
    }
    Ok(())
}

fn precheck_package_file_paths(
    ws_root: &Path,
    crate_dir: &Path,
    parsed: &toml::Value,
) -> Result<(), WorkspacePrepError> {
    if let Some(pkg) = parsed.get("package") {
        precheck_package_section_paths(ws_root, crate_dir, pkg)?;
    }
    let default_build = crate_dir.join("build.rs");
    if let Ok(meta) = fs::symlink_metadata(&default_build) {
        if meta.file_type().is_symlink() {
            validate_symlink_stays_inside(&default_build, ws_root, "build.rs")?;
        }
    }
    if let Some(lib_path) = parsed
        .get("lib")
        .and_then(|l| l.get("path"))
        .and_then(toml::Value::as_str)
    {
        validate_path_within_workspace(crate_dir, lib_path, ws_root, "lib.path", true)?;
    }
    precheck_target_array_paths(ws_root, crate_dir, parsed)
}

fn precheck_package_section_paths(
    ws_root: &Path,
    crate_dir: &Path,
    pkg: &toml::Value,
) -> Result<(), WorkspacePrepError> {
    if let Some(build_str) = pkg.get("build").and_then(toml::Value::as_str) {
        validate_path_within_workspace(crate_dir, build_str, ws_root, "package.build", true)?;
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
    Ok(())
}

fn precheck_target_array_paths(
    ws_root: &Path,
    crate_dir: &Path,
    parsed: &toml::Value,
) -> Result<(), WorkspacePrepError> {
    for arr_key in ["bin", "example", "test", "bench"] {
        let Some(items) = parsed.get(arr_key).and_then(toml::Value::as_array) else {
            continue;
        };
        for item in items {
            if let Some(p) = item.get("path").and_then(toml::Value::as_str) {
                validate_path_within_workspace(crate_dir, p, ws_root, arr_key, false)?;
            }
        }
    }
    Ok(())
}

fn precheck_dep_table(
    ws_root: &Path,
    crate_dir: &Path,
    tbl: &toml::map::Map<String, toml::Value>,
    ws_deps: Option<&toml::map::Map<String, toml::Value>>,
    strict_dep: bool,
    section: &str,
    queue: &mut VecDeque<(PathBuf, bool)>,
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
            queue.push_back((dep_manifest, strict_dep));
            continue;
        }
        if dep_val.get("workspace").and_then(toml::Value::as_bool) == Some(true) {
            precheck_workspace_inherited_dep(
                ws_root, dep_key, dep_val, ws_deps, strict_dep, &label, queue,
            )?;
        }
    }
    Ok(())
}

fn precheck_workspace_inherited_dep(
    ws_root: &Path,
    dep_key: &str,
    dep_val: &toml::Value,
    ws_deps: Option<&toml::map::Map<String, toml::Value>>,
    strict_dep: bool,
    label: &str,
    queue: &mut VecDeque<(PathBuf, bool)>,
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
        queue.push_back((dep_manifest, strict_dep));
    }
    Ok(())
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

    let mut env = base_env.clone();
    env.insert("CARGO_NET_OFFLINE".to_string(), "true".to_string());
    env.insert(
        "CARGO_TARGET_DIR".to_string(),
        target_dir.to_string_lossy().into_owned(),
    );

    let out = run_with_timeout(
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
        copy_crate_dir_safe(dir, &dst, &located.ws_root)?;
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
    _opts: &WorkspaceBuildOptions<'_>,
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

    let (all_ids, normal_edges) = traverse_closure_graph(&target_id, &node_by_id)?;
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
        normal_edges.insert(cur_id, normal);
    }
    Ok((visited, normal_edges))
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
    let (resolved_normal_deps, resolved_build_deps) = extract_node_dep_ids(node_val);

    Ok(MetadataPackage {
        id,
        name,
        crate_ident,
        has_lib_target,
        manifest_path: orig_manifest,
        crate_dir,
        rel_dir,
        resolved_features,
        resolved_normal_deps,
        resolved_build_deps,
    })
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
        copy_crate_dir_safe(&pkg.crate_dir, &dst, &located.ws_root)?;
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
            if src.is_file() {
                fs::copy(&src, ws_dest.join(optional)).map_err(|e| {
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
    if !opts.no_default_features && opts.features.is_empty() && pkgs.len() == 1 {
        return Ok(());
    }
    let by_id: BTreeMap<&str, &MetadataPackage> = pkgs.iter().map(|p| (p.id.as_str(), p)).collect();
    let by_name: BTreeMap<&str, &MetadataPackage> =
        pkgs.iter().map(|p| (p.name.as_str(), p)).collect();

    for pkg in pkgs {
        let iso_dir = if pkg.rel_dir.is_empty() {
            ws_dest.to_path_buf()
        } else {
            ws_dest.join(&pkg.rel_dir)
        };
        let iso_manifest = iso_dir.join("Cargo.toml");
        let mut parsed = read_toml_file(&iso_manifest)?;
        let changed = rewrite_package_features_and_deps(&mut parsed, pkg, &by_id, &by_name);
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
    let _ = located;
    Ok(())
}

fn rewrite_package_features_and_deps(
    parsed: &mut toml::Value,
    pkg: &MetadataPackage,
    by_id: &BTreeMap<&str, &MetadataPackage>,
    by_name: &BTreeMap<&str, &MetadataPackage>,
) -> bool {
    let has_default = pkg.resolved_features.iter().any(|f| f == "default");
    let non_default_feats: Vec<String> = pkg
        .resolved_features
        .iter()
        .filter(|f| f.as_str() != "default")
        .cloned()
        .collect();
    let active_dep_names: BTreeSet<String> = pkg
        .resolved_normal_deps
        .iter()
        .chain(pkg.resolved_build_deps.iter())
        .filter_map(|id| by_id.get(id.as_str()).map(|p| p.name.clone()))
        .collect();

    let mut changed = rewrite_features_table(parsed, has_default, &non_default_feats);
    for section in ["dependencies", "build-dependencies"] {
        if let Some(tbl) = parsed.get_mut(section).and_then(toml::Value::as_table_mut) {
            if rewrite_dep_table_features(tbl, &active_dep_names, by_name) {
                changed = true;
            }
        }
    }
    changed
}

fn rewrite_features_table(
    parsed: &mut toml::Value,
    has_default: bool,
    non_default_feats: &[String],
) -> bool {
    let Some(root) = parsed.as_table_mut() else {
        return false;
    };
    let existing_has_default = root
        .get("features")
        .and_then(toml::Value::as_table)
        .is_some_and(|f| f.contains_key("default"));

    if has_default {
        if non_default_feats.is_empty() && !existing_has_default {
            return false;
        }
        let feats_tbl = root
            .entry("features".to_string())
            .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
        if let Some(tbl) = feats_tbl.as_table_mut() {
            let new_default = toml::Value::Array(
                non_default_feats
                    .iter()
                    .cloned()
                    .map(toml::Value::String)
                    .collect(),
            );
            if tbl.get("default") != Some(&new_default) {
                tbl.insert("default".to_string(), new_default);
                return true;
            }
        }
        return false;
    }

    if existing_has_default {
        if let Some(tbl) = root.get_mut("features").and_then(toml::Value::as_table_mut) {
            tbl.remove("default");
            return true;
        }
    }
    false
}

fn rewrite_dep_table_features(
    tbl: &mut toml::map::Map<String, toml::Value>,
    active_dep_names: &BTreeSet<String>,
    by_name: &BTreeMap<&str, &MetadataPackage>,
) -> bool {
    let mut changed = false;
    for (dep_key, dep_val) in tbl.iter_mut() {
        let Some(dep_tbl) = dep_val.as_table_mut() else {
            continue;
        };
        let target_name = dep_tbl
            .get("package")
            .and_then(toml::Value::as_str)
            .unwrap_or(dep_key)
            .to_string();
        if dep_tbl.get("optional").and_then(toml::Value::as_bool) == Some(true)
            && active_dep_names.contains(&target_name)
        {
            dep_tbl.insert("optional".to_string(), toml::Value::Boolean(false));
            changed = true;
        }
        if let Some(dep_pkg) = by_name.get(target_name.as_str()) {
            let dep_has_default = dep_pkg.resolved_features.iter().any(|f| f == "default");
            let dep_non_default: Vec<toml::Value> = dep_pkg
                .resolved_features
                .iter()
                .filter(|f| f.as_str() != "default")
                .cloned()
                .map(toml::Value::String)
                .collect();
            if !dep_has_default {
                dep_tbl.insert("default-features".to_string(), toml::Value::Boolean(false));
                if !dep_non_default.is_empty() {
                    dep_tbl.insert("features".to_string(), toml::Value::Array(dep_non_default));
                }
                changed = true;
            }
        }
    }
    changed
}

fn collect_closure_digests(
    located: &LocatedWorkspace,
    pkgs: &[MetadataPackage],
    ws_dest: &Path,
) -> Result<BTreeMap<String, String>, WorkspacePrepError> {
    let mut map = BTreeMap::new();
    if !located.is_workspace && pkgs.len() == 1 {
        collect_rs_under(ws_dest, ws_dest, &mut map);
        return Ok(map);
    }
    let orig_root_toml = located.ws_root.join("Cargo.toml");
    if let Ok(bytes) = fs::read(&orig_root_toml) {
        map.insert("Cargo.toml".to_string(), sha256_bytes(&bytes));
    }
    for pkg in pkgs {
        if let Ok(bytes) = fs::read(&pkg.manifest_path) {
            let rel_m = rel_slash(&located.ws_root, &pkg.manifest_path);
            map.insert(rel_m, sha256_bytes(&bytes));
        }
        let iso_dir = if pkg.rel_dir.is_empty() {
            ws_dest.to_path_buf()
        } else {
            ws_dest.join(&pkg.rel_dir)
        };
        collect_rs_under(ws_dest, &iso_dir, &mut map);
    }
    Ok(map)
}

fn collect_rs_under(root: &Path, cur: &Path, out: &mut BTreeMap<String, String>) {
    let Ok(entries) = fs::read_dir(cur) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if path.is_dir() {
            if SKIP_DIRS.contains(&name_str.as_ref()) || name_str == "proofs" {
                continue;
            }
            collect_rs_under(root, &path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            if let Ok(bytes) = fs::read(&path) {
                let rel = rel_slash(root, &path);
                out.insert(rel, sha256_bytes(&bytes));
            }
        }
    }
}

fn copy_crate_dir_safe(src: &Path, dst: &Path, ws_root: &Path) -> Result<(), WorkspacePrepError> {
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
        let ft = entry.file_type().map_err(|e| {
            let msg = format!("failed to stat {}: {e}", src_path.display());
            WorkspacePrepError::resolution(Some(src_path.display().to_string()), msg.clone(), msg)
        })?;
        if ft.is_symlink() {
            let target =
                validate_symlink_stays_inside(&src_path, ws_root, &src_path.display().to_string())?;
            if target.is_dir() {
                return Err(WorkspacePrepError::escape(
                    src_path.display().to_string(),
                    format!(
                        "directory symlink `{}` inside workspace crate is disallowed",
                        src_path.display()
                    ),
                ));
            }
            fs::copy(&target, &dst_path).map_err(|e| {
                let msg = format!("failed to copy symlink target {}: {e}", src_path.display());
                WorkspacePrepError::resolution(
                    Some(src_path.display().to_string()),
                    msg.clone(),
                    msg,
                )
            })?;
        } else if ft.is_dir() {
            if should_skip_dir(&name_str, &src_path) {
                continue;
            }
            copy_crate_dir_safe(&src_path, &dst_path, ws_root)?;
        } else if ft.is_file() {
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
    let raw = fs::read_to_string(path).map_err(|e| {
        let msg = format!("failed to read {}: {e}", path.display());
        WorkspacePrepError::missing_dep(path.display().to_string(), msg)
    })?;
    toml::from_str(&raw).map_err(|e| {
        let msg = format!("invalid Cargo.toml at {}: {e}", path.display());
        WorkspacePrepError::resolution(Some(path.display().to_string()), msg.clone(), msg)
    })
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
