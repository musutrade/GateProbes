use crate::cache::{
    build_extract_crate_slots, lookup_extract_cache, store_extract_cache, CacheIntegrityError,
    CacheLayerReport, CacheStoreOutcome, ExtractCacheLookup,
};
use crate::config::ResolvedVerifyConfig;
use crate::coverage::{
    derive_site_matches_doc, scan_crate_derive_sites_with_cfg,
    verify_llbc_native_clamp_calls_for_crates, ActiveCfgFilter, DeriveSite, NativeClampAuditReport,
};
use crate::diagnostics::{
    detect_external_template_axioms, DiagnosticStage, RootCauseCategory, StructuredDiagnostic,
};
use crate::process::{
    build_isolated_cargo_env, run_with_clean_env_timeout, run_with_timeout, CommandOutput,
};
use crate::runtime::{
    lean_sysroot_from_bin, run_in_readonly_runtime_sandbox, sha256_bytes, RuntimeBundleInspection,
    RuntimeProfile, SandboxSpec, NATIVE_CLAMP_ADAPTER_LEAN,
};
use crate::toolchain::ResolvedToolchain;
use crate::workspace::{
    prepare_isolated_workspace, IsolatedWorkspace, WorkspaceBuildOptions, WorkspacePackageCopy,
    WorkspacePrepError,
};
use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

pub const DEFAULT_PRELUDE: &str = "\
import Std
abbrev Std.U8 := UInt8
abbrev Std.U16 := UInt16
abbrev Std.U32 := UInt32
abbrev Std.U64 := UInt64
abbrev Std.Usize := USize
abbrev Std.I8 := Int8
abbrev Std.I16 := Int16
abbrev Std.I32 := Int32
abbrev Std.I64 := Int64
abbrev Std.Isize := ISize
abbrev RustM := Except Unit
def ok {α : Type} (x : α) : RustM α := .ok x
";

pub type IsolatedCrate = IsolatedWorkspace;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedLeanDecl {
    pub lean_fqn: String,
    pub module_name: String,
    pub rust_doc_path: Option<String>,
    pub source_file: Option<String>,
    pub source_line: Option<usize>,
    pub source_col: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct AssembledExtraction {
    pub modules: Vec<String>,
    pub external_imports: Vec<String>,
    pub body: String,
    pub declarations: Vec<ExtractedLeanDecl>,
}

#[derive(Debug, Clone, Copy)]
pub struct ExtractCacheContext<'a> {
    pub cache_root: &'a Path,
    pub cache_key: &'a str,
}

#[derive(Debug)]
pub struct HaxExtractOnly {
    pub extract_output: CommandOutput,
    pub crate_namespace: String,
    pub extracted_lean: Option<String>,
    pub external_imports: Vec<String>,
    pub extracted_decls: Vec<ExtractedLeanDecl>,
    pub assembly_error: Option<String>,
    pub external_def_diagnostics: Vec<StructuredDiagnostic>,
    pub rust_sources_sha256: BTreeMap<String, String>,
    pub native_clamp_audit: Option<NativeClampAuditReport>,
    pub cache_report: CacheLayerReport,
    pub cache_integrity_error: Option<CacheIntegrityError>,
}

#[derive(Debug)]
pub struct ExtractionResult {
    pub extract_output: CommandOutput,
    pub lean_output: Option<CommandOutput>,
    pub crate_namespace: String,
    pub extracted_lean: Option<String>,
    pub external_imports: Vec<String>,
    pub extracted_decls: Vec<ExtractedLeanDecl>,
    pub model_lean: Option<String>,
    pub assembly_error: Option<String>,
    pub external_def_diagnostics: Vec<StructuredDiagnostic>,
    pub rust_sources_sha256: BTreeMap<String, String>,
    pub native_clamp_audit: Option<NativeClampAuditReport>,
    pub cache_report: CacheLayerReport,
    pub cache_integrity_error: Option<CacheIntegrityError>,
}

pub fn prepare_isolated_crate_for_config(
    cfg: &ResolvedVerifyConfig,
    toolchain: &ResolvedToolchain,
) -> std::result::Result<IsolatedWorkspace, WorkspacePrepError> {
    let cargo = toolchain.cargo.as_deref().ok_or_else(|| {
        let msg = "`cargo` executable not found".to_string();
        WorkspacePrepError::resolution(None, msg.clone(), msg)
    })?;
    let opts = WorkspaceBuildOptions {
        package: cfg.package.as_deref(),
        features: &cfg.features,
        no_default_features: cfg.no_default_features,
        cfg: &cfg.cfg,
        require_lockfile: cfg.require_lockfile,
    };
    prepare_isolated_workspace(&cfg.manifest, &opts, cargo, &toolchain.cargo_env)
}

pub fn run_hax_extraction(
    isolated: &IsolatedWorkspace,
    cfg: &ResolvedVerifyConfig,
    toolchain: &ResolvedToolchain,
) -> Result<HaxExtractOnly> {
    run_hax_extraction_with_cache(isolated, cfg, toolchain, None)
}

pub fn run_hax_extraction_with_cache(
    isolated: &IsolatedWorkspace,
    cfg: &ResolvedVerifyConfig,
    toolchain: &ResolvedToolchain,
    cache_ctx: Option<ExtractCacheContext<'_>>,
) -> Result<HaxExtractOnly> {
    let cargo = toolchain
        .cargo
        .as_deref()
        .context("`cargo` executable not found")?;

    let crate_ns = isolated.crate_ident.clone();
    let rust_sources_sha256 = isolated.rust_sources_sha256.clone();
    let (extract_output, cache_report) =
        match obtain_raw_extraction_outputs(isolated, cfg, toolchain, cargo, cache_ctx)? {
            RawExtractionOutcome::Ready(out, rep) => (out, rep),
            RawExtractionOutcome::ExtractFailed(out, rep) => {
                return Ok(empty_extract_result(
                    out,
                    crate_ns,
                    rust_sources_sha256,
                    None,
                    Vec::new(),
                    rep,
                    None,
                ));
            }
            RawExtractionOutcome::CacheCorrupted(err, rep) => {
                let err_msg = err.to_string();
                return Ok(empty_extract_result(
                    CommandOutput {
                        exit_code: 1,
                        stdout: String::new(),
                        stderr: err_msg,
                        timed_out: false,
                    },
                    crate_ns,
                    rust_sources_sha256,
                    None,
                    Vec::new(),
                    rep,
                    Some(err),
                ));
            }
        };

    let mut dep_bodies: Vec<String> = Vec::new();
    let mut dep_external_imports: Vec<String> = Vec::new();
    let mut cross_crate_fqns: BTreeMap<String, String> = BTreeMap::new();

    for dep in &isolated.extract_deps {
        if let Some(early) = assemble_workspace_dep(
            dep,
            &isolated.validated_cfgs,
            cfg,
            &extract_output,
            &crate_ns,
            &rust_sources_sha256,
            &cache_report,
            &mut dep_bodies,
            &mut dep_external_imports,
            &mut cross_crate_fqns,
        ) {
            return Ok(early);
        }
    }

    assemble_target_and_deps(
        isolated,
        cfg,
        extract_output,
        crate_ns,
        rust_sources_sha256,
        dep_bodies,
        dep_external_imports,
        &mut cross_crate_fqns,
        cache_report,
    )
}

enum RawExtractionOutcome {
    Ready(CommandOutput, CacheLayerReport),
    ExtractFailed(CommandOutput, CacheLayerReport),
    CacheCorrupted(CacheIntegrityError, CacheLayerReport),
}

fn empty_extract_result(
    extract_output: CommandOutput,
    crate_namespace: String,
    rust_sources_sha256: BTreeMap<String, String>,
    assembly_error: Option<String>,
    external_def_diagnostics: Vec<StructuredDiagnostic>,
    cache_report: CacheLayerReport,
    cache_integrity_error: Option<CacheIntegrityError>,
) -> HaxExtractOnly {
    HaxExtractOnly {
        extract_output,
        crate_namespace,
        extracted_lean: None,
        external_imports: Vec::new(),
        extracted_decls: Vec::new(),
        assembly_error,
        external_def_diagnostics,
        rust_sources_sha256,
        native_clamp_audit: None,
        cache_report,
        cache_integrity_error,
    }
}

fn obtain_raw_extraction_outputs(
    isolated: &IsolatedWorkspace,
    cfg: &ResolvedVerifyConfig,
    toolchain: &ResolvedToolchain,
    cargo: &Path,
    cache_ctx: Option<ExtractCacheContext<'_>>,
) -> Result<RawExtractionOutcome> {
    let slots = build_extract_crate_slots(isolated);
    if let Some(ctx) = cache_ctx {
        match lookup_extract_cache(ctx.cache_root, ctx.cache_key, &slots) {
            Ok(ExtractCacheLookup::Hit(restored)) => {
                let rep = CacheLayerReport {
                    status: "hit".to_string(),
                    key_sha256: Some(ctx.cache_key.to_string()),
                    stored: Some(false),
                    verified_files: Some(restored.verified_files),
                    elapsed_ms: Some(restored.elapsed_ms),
                    detail: Some(
                        "restored verified extraction artifacts into isolated TempDir".to_string(),
                    ),
                };
                return Ok(RawExtractionOutcome::Ready(restored.extract_output, rep));
            }
            Ok(ExtractCacheLookup::Miss) => {}
            Err(err) => {
                let rep =
                    CacheLayerReport::corrupted(Some(ctx.cache_key.to_string()), err.to_string());
                return Ok(RawExtractionOutcome::CacheCorrupted(err, rep));
            }
        }
    }

    let started = std::time::Instant::now();
    let run_env = build_hax_run_env(isolated, toolchain)?;
    for dep in &isolated.extract_deps {
        let dep_args = build_dep_hax_args(dep);
        let dep_out = run_with_clean_env_timeout(
            cargo,
            &dep_args,
            Some(&dep.isolated_dir),
            &run_env,
            cfg.hax_timeout_secs,
        )?;
        if dep_out.timed_out || dep_out.exit_code != 0 {
            let rep = make_extract_miss_report(
                cache_ctx,
                false,
                None,
                started.elapsed().as_millis() as u64,
                "workspace dependency extraction failed; output not cached",
            );
            return Ok(RawExtractionOutcome::ExtractFailed(dep_out, rep));
        }
    }

    let hax_args = build_hax_args_for_workspace(cfg, isolated);
    let extract_output = run_with_clean_env_timeout(
        cargo,
        &hax_args,
        Some(&isolated.crate_dir),
        &run_env,
        cfg.hax_timeout_secs,
    )?;
    let elapsed_ms = started.elapsed().as_millis() as u64;
    if extract_output.timed_out || extract_output.exit_code != 0 {
        let rep = make_extract_miss_report(
            cache_ctx,
            false,
            None,
            elapsed_ms,
            "target crate extraction failed; output not cached",
        );
        return Ok(RawExtractionOutcome::ExtractFailed(extract_output, rep));
    }

    let Some(ctx) = cache_ctx else {
        return Ok(RawExtractionOutcome::Ready(
            extract_output,
            CacheLayerReport::disabled(),
        ));
    };
    match store_extract_cache(ctx.cache_root, ctx.cache_key, &slots, &extract_output) {
        Ok(outcome) => {
            let rep = make_extract_store_report(ctx, outcome, elapsed_ms);
            Ok(RawExtractionOutcome::Ready(extract_output, rep))
        }
        Err(err) => {
            let rep = CacheLayerReport::corrupted(Some(ctx.cache_key.to_string()), err.to_string());
            Ok(RawExtractionOutcome::CacheCorrupted(err, rep))
        }
    }
}

fn make_extract_store_report(
    ctx: ExtractCacheContext<'_>,
    outcome: CacheStoreOutcome,
    elapsed_ms: u64,
) -> CacheLayerReport {
    match outcome {
        CacheStoreOutcome::Published { verified_files } => make_extract_miss_report(
            Some(ctx),
            true,
            Some(verified_files),
            elapsed_ms,
            "cold extraction completed and atomically published to controlled cache",
        ),
        CacheStoreOutcome::VerifiedConcurrentWinner { verified_files } => make_extract_miss_report(
            Some(ctx),
            false,
            Some(verified_files),
            elapsed_ms,
            "cold extraction completed; concurrent winner already published and passed full integrity verification",
        ),
        CacheStoreOutcome::Skipped => make_extract_miss_report(
            Some(ctx),
            false,
            None,
            elapsed_ms,
            "extraction output not cached",
        ),
    }
}

fn make_extract_miss_report(
    cache_ctx: Option<ExtractCacheContext<'_>>,
    stored: bool,
    verified_files: Option<usize>,
    elapsed_ms: u64,
    detail: &str,
) -> CacheLayerReport {
    let Some(ctx) = cache_ctx else {
        return CacheLayerReport::disabled();
    };
    CacheLayerReport {
        status: "miss".to_string(),
        key_sha256: Some(ctx.cache_key.to_string()),
        stored: Some(stored),
        verified_files,
        elapsed_ms: Some(elapsed_ms),
        detail: Some(detail.to_string()),
    }
}

fn build_hax_run_env(
    isolated: &IsolatedWorkspace,
    toolchain: &ResolvedToolchain,
) -> Result<BTreeMap<String, String>> {
    build_isolated_cargo_env(
        &toolchain.cargo_env,
        isolated._temp.path(),
        &isolated.target_dir,
        &isolated.validated_cfgs,
    )
}

#[allow(clippy::too_many_arguments)]
fn assemble_workspace_dep(
    dep: &WorkspacePackageCopy,
    validated_cfgs: &[String],
    cfg: &ResolvedVerifyConfig,
    extract_output: &CommandOutput,
    target_crate_ns: &str,
    rust_sources_sha256: &BTreeMap<String, String>,
    cache_report: &CacheLayerReport,
    dep_bodies: &mut Vec<String>,
    dep_external_imports: &mut Vec<String>,
    cross_crate_fqns: &mut BTreeMap<String, String>,
) -> Option<HaxExtractOnly> {
    let dep_cfg_filter = ActiveCfgFilter::from_resolved(&dep.resolved_features, validated_cfgs);
    match read_and_clean_crate_extraction(
        &dep.isolated_dir,
        &dep.crate_ident,
        &dep.rel_dir,
        &dep_cfg_filter,
        cfg.runtime.profile,
        cfg.keep_trait_impls,
        &[],
    ) {
        Ok((assembled, external_diags)) => {
            if !external_diags.is_empty() {
                let msg = format!(
                    "workspace dependency `{}` contains unproved external template declarations: {}",
                    dep.package_name,
                    external_diags
                        .iter()
                        .map(|d| d.message.as_str())
                        .collect::<Vec<_>>()
                        .join("; ")
                );
                return Some(empty_extract_result(
                    extract_output.clone(),
                    target_crate_ns.to_string(),
                    rust_sources_sha256.clone(),
                    Some(msg),
                    external_diags,
                    cache_report.clone(),
                    None,
                ));
            }
            if let Err(err) = record_cross_crate_fqns(
                &dep.package_name,
                &assembled.declarations,
                cross_crate_fqns,
            ) {
                return Some(empty_extract_result(
                    extract_output.clone(),
                    target_crate_ns.to_string(),
                    rust_sources_sha256.clone(),
                    Some(err.to_string()),
                    Vec::new(),
                    cache_report.clone(),
                    None,
                ));
            }
            for imp in assembled.external_imports {
                if !dep_external_imports.contains(&imp) {
                    dep_external_imports.push(imp);
                }
            }
            if !assembled.body.trim().is_empty() {
                dep_bodies.push(assembled.body);
            }
            None
        }
        Err(err) => Some(empty_extract_result(
            extract_output.clone(),
            target_crate_ns.to_string(),
            rust_sources_sha256.clone(),
            Some(format!(
                "failed to assemble workspace dependency `{}`: {err}",
                dep.package_name
            )),
            Vec::new(),
            cache_report.clone(),
            None,
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn assemble_target_and_deps(
    isolated: &IsolatedWorkspace,
    cfg: &ResolvedVerifyConfig,
    extract_output: CommandOutput,
    crate_ns: String,
    rust_sources_sha256: BTreeMap<String, String>,
    mut dep_bodies: Vec<String>,
    mut external_imports: Vec<String>,
    cross_crate_fqns: &mut BTreeMap<String, String>,
    cache_report: CacheLayerReport,
) -> Result<HaxExtractOnly> {
    let target_cfg_filter = ActiveCfgFilter::from_resolved(
        &isolated.target_resolved_features,
        &isolated.validated_cfgs,
    );
    match read_and_clean_crate_extraction(
        &isolated.crate_dir,
        &crate_ns,
        &isolated.crate_rel_dir,
        &target_cfg_filter,
        cfg.runtime.profile,
        cfg.keep_trait_impls,
        &cfg.extract_defs,
    ) {
        Ok((assembled, external_diags)) => {
            if !external_diags.is_empty() {
                let msg = external_diags
                    .iter()
                    .map(|d| d.message.as_str())
                    .collect::<Vec<_>>()
                    .join("; ");
                return Ok(empty_extract_result(
                    extract_output,
                    crate_ns,
                    rust_sources_sha256,
                    Some(msg),
                    external_diags,
                    cache_report,
                    None,
                ));
            }
            if let Err(err) = record_cross_crate_fqns(
                &isolated.crate_name,
                &assembled.declarations,
                cross_crate_fqns,
            ) {
                return Ok(empty_extract_result(
                    extract_output,
                    crate_ns,
                    rust_sources_sha256,
                    Some(err.to_string()),
                    Vec::new(),
                    cache_report,
                    None,
                ));
            }
            let (native_clamp_audit, clamp_err, clamp_diags) =
                audit_native_clamp_if_enabled(isolated, &crate_ns, cfg);
            if let Some(msg) = clamp_err {
                return Ok(HaxExtractOnly {
                    extract_output,
                    crate_namespace: crate_ns,
                    extracted_lean: None,
                    external_imports: Vec::new(),
                    extracted_decls: Vec::new(),
                    assembly_error: Some(msg),
                    external_def_diagnostics: clamp_diags,
                    rust_sources_sha256,
                    native_clamp_audit,
                    cache_report,
                    cache_integrity_error: None,
                });
            }
            for imp in assembled.external_imports {
                if !external_imports.contains(&imp) {
                    external_imports.push(imp);
                }
            }
            dep_bodies.push(assembled.body);
            Ok(HaxExtractOnly {
                extract_output,
                crate_namespace: crate_ns,
                extracted_lean: Some(dep_bodies.join("\n\n")),
                external_imports,
                extracted_decls: assembled.declarations,
                assembly_error: None,
                external_def_diagnostics: Vec::new(),
                rust_sources_sha256,
                native_clamp_audit,
                cache_report,
                cache_integrity_error: None,
            })
        }
        Err(err) => Ok(empty_extract_result(
            extract_output,
            crate_ns,
            rust_sources_sha256,
            Some(err.to_string()),
            Vec::new(),
            cache_report,
            None,
        )),
    }
}

fn record_cross_crate_fqns(
    pkg_name: &str,
    decls: &[ExtractedLeanDecl],
    seen: &mut BTreeMap<String, String>,
) -> Result<()> {
    for d in decls {
        if let Some(prev) = seen.insert(d.lean_fqn.clone(), pkg_name.to_string()) {
            bail!(
                "ambiguous cross-crate duplicate Lean declaration `{}` defined in `{prev}` and `{pkg_name}`",
                d.lean_fqn
            );
        }
    }
    Ok(())
}

fn audit_native_clamp_if_enabled(
    isolated: &IsolatedWorkspace,
    crate_ns: &str,
    cfg: &ResolvedVerifyConfig,
) -> (
    Option<NativeClampAuditReport>,
    Option<String>,
    Vec<StructuredDiagnostic>,
) {
    if !cfg.runtime.native_clamp_adapter {
        return (None, None, Vec::new());
    }
    let mut model_crates: Vec<(&str, &Path, &str)> = isolated
        .extract_deps
        .iter()
        .map(|d| {
            (
                d.package_name.as_str(),
                d.isolated_dir.as_path(),
                d.crate_ident.as_str(),
            )
        })
        .collect();
    model_crates.push((
        isolated.crate_name.as_str(),
        isolated.crate_dir.as_path(),
        crate_ns,
    ));
    match verify_llbc_native_clamp_calls_for_crates(&model_crates) {
        Ok(audit) if audit.llbc_verified => (Some(audit), None, Vec::new()),
        Ok(audit) => {
            let msg = if audit.rejected_calls.is_empty() {
                "restricted `native_clamp_adapter` enabled, but Charon LLBC found zero verified static i64/u32 `core::cmp::Ord::clamp` call sites across merged model crates".to_string()
            } else {
                format!(
                    "restricted `native_clamp_adapter` LLBC verification rejected disallowed clamp usage: {}",
                    audit.rejected_calls.join("; ")
                )
            };
            let diag = StructuredDiagnostic {
                stage: DiagnosticStage::Assemble,
                category: RootCauseCategory::AssemblyError,
                message: msg.clone(),
                span: None,
                exit_code: None,
                symbol: Some("core::cmp::Ord::clamp".to_string()),
            };
            (Some(audit), Some(msg), vec![diag])
        }
        Err(err) => {
            let msg = format!("restricted `native_clamp_adapter` LLBC verification failed: {err}");
            let diag = StructuredDiagnostic {
                stage: DiagnosticStage::Assemble,
                category: RootCauseCategory::AssemblyError,
                message: msg.clone(),
                span: None,
                exit_code: None,
                symbol: Some("core::cmp::Ord::clamp".to_string()),
            };
            (None, Some(msg), vec![diag])
        }
    }
}

pub fn collect_rust_sources_sha256(crate_dir: &Path) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    collect_rs_files_rec(crate_dir, crate_dir, &mut map);
    map
}

fn collect_rs_files_rec(root: &Path, cur: &Path, out: &mut BTreeMap<String, String>) {
    let Ok(entries) = fs::read_dir(cur) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if path.is_dir() {
            let is_proofs_lean = name_str == "lean"
                && path.parent().and_then(|p| p.file_name()) == Some("proofs".as_ref());
            if matches!(name_str.as_ref(), "target" | ".git" | "node_modules") || is_proofs_lean {
                continue;
            }
            collect_rs_files_rec(root, &path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            if let Ok(bytes) = fs::read(&path) {
                let rel = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel, sha256_bytes(&bytes));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn run_extraction_and_lean(
    isolated: &IsolatedCrate,
    cfg: &ResolvedVerifyConfig,
    toolchain: &ResolvedToolchain,
    runtime_inspection: &RuntimeBundleInspection,
    prelude_text: &str,
    helper_texts: &[String],
    spec_texts: &[String],
) -> Result<ExtractionResult> {
    run_extraction_and_lean_with_cache(
        isolated,
        cfg,
        toolchain,
        runtime_inspection,
        prelude_text,
        helper_texts,
        spec_texts,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn run_extraction_and_lean_with_cache(
    isolated: &IsolatedCrate,
    cfg: &ResolvedVerifyConfig,
    toolchain: &ResolvedToolchain,
    runtime_inspection: &RuntimeBundleInspection,
    prelude_text: &str,
    helper_texts: &[String],
    spec_texts: &[String],
    cache_ctx: Option<ExtractCacheContext<'_>>,
) -> Result<ExtractionResult> {
    let lean = toolchain
        .lean
        .as_deref()
        .context("`lean` executable not found")?;
    let extracted = run_hax_extraction_with_cache(isolated, cfg, toolchain, cache_ctx)?;
    let Some(extracted_body) = extracted.extracted_lean else {
        return Ok(ExtractionResult {
            extract_output: extracted.extract_output,
            lean_output: None,
            crate_namespace: extracted.crate_namespace,
            extracted_lean: None,
            external_imports: Vec::new(),
            extracted_decls: Vec::new(),
            model_lean: None,
            assembly_error: extracted.assembly_error,
            external_def_diagnostics: extracted.external_def_diagnostics,
            rust_sources_sha256: extracted.rust_sources_sha256,
            native_clamp_audit: extracted.native_clamp_audit,
            cache_report: extracted.cache_report,
            cache_integrity_error: extracted.cache_integrity_error,
        });
    };

    let helper_refs: Vec<&str> = helper_texts.iter().map(String::as_str).collect();
    let compat_adapter = if cfg.runtime.native_clamp_adapter
        && runtime_inspection.report.native_clamp_adapter_enabled
        && extracted
            .native_clamp_audit
            .as_ref()
            .is_some_and(|a| a.llbc_verified)
    {
        Some(NATIVE_CLAMP_ADAPTER_LEAN)
    } else {
        None
    };
    let model = assemble_model_lean_with_adapter(
        prelude_text,
        &extracted.crate_namespace,
        &extracted_body,
        &extracted.external_imports,
        cfg.runtime.profile,
        &helper_refs,
        compat_adapter,
    );
    let mut parts = vec![model.trim_end().to_string()];
    for spec in spec_texts {
        let trimmed = spec.trim();
        if !trimmed.is_empty() {
            parts.push(trimmed.to_string());
        }
    }
    let combined = format!("{}\n", parts.join("\n\n"));

    let verify_file = isolated.crate_dir.join("Verify.lean");
    fs::write(&verify_file, &combined)?;

    let lean_output = if cfg.runtime.profile == RuntimeProfile::AeneasCore {
        let bwrap = toolchain.bwrap.as_deref().context(
            "`bwrap` executable required to mount frozen `aeneas_core` runtime read-only",
        )?;
        let rt_root = runtime_inspection
            .bundle_root
            .as_deref()
            .context("verified `aeneas_core` runtime bundle root missing")?;
        let sysroot = lean_sysroot_from_bin(lean)?;
        let spec = SandboxSpec {
            bwrap,
            lean_sysroot: &sysroot,
            runtime_root: Some(rt_root),
            runtime_lib_rel: runtime_inspection.runtime_lib_rel.as_deref(),
            work_dir: &isolated.crate_dir,
            extra_lean_paths: &[],
            timeout_secs: cfg.lean_timeout_secs,
        };
        let lean_args = vec!["Verify.lean".to_string()];
        run_in_readonly_runtime_sandbox(&spec, lean, &lean_args, None)?
    } else {
        let mut run_env = toolchain.env.clone();
        run_env.insert(
            "CARGO_TARGET_DIR".to_string(),
            isolated.target_dir.to_string_lossy().into_owned(),
        );
        let lean_args = vec![verify_file.to_string_lossy().into_owned()];
        run_with_timeout(
            lean,
            &lean_args,
            Some(&isolated.crate_dir),
            &run_env,
            cfg.lean_timeout_secs,
        )?
    };

    Ok(ExtractionResult {
        extract_output: extracted.extract_output,
        lean_output: Some(lean_output),
        crate_namespace: extracted.crate_namespace,
        extracted_lean: Some(extracted_body),
        external_imports: extracted.external_imports,
        extracted_decls: extracted.extracted_decls,
        model_lean: Some(model),
        assembly_error: None,
        external_def_diagnostics: extracted.external_def_diagnostics,
        rust_sources_sha256: extracted.rust_sources_sha256,
        native_clamp_audit: extracted.native_clamp_audit,
        cache_report: extracted.cache_report,
        cache_integrity_error: extracted.cache_integrity_error,
    })
}

#[cfg(test)]
fn build_hax_args(cfg: &ResolvedVerifyConfig) -> Vec<String> {
    build_hax_args_with_extra_features(cfg, true, &[])
}

fn build_hax_args_for_workspace(
    cfg: &ResolvedVerifyConfig,
    isolated: &IsolatedWorkspace,
) -> Vec<String> {
    build_hax_args_with_extra_features(
        cfg,
        isolated.target_has_default_feature,
        &isolated.target_resolved_features,
    )
}

fn build_hax_args_with_extra_features(
    cfg: &ResolvedVerifyConfig,
    has_default_feature: bool,
    resolved_features: &[String],
) -> Vec<String> {
    let mut args = vec![
        "--offline".to_string(),
        "hax".to_string(),
        "into".to_string(),
    ];
    if let Some(ns) = &cfg.include_namespaces {
        args.push("-i".to_string());
        args.push(ns.clone());
    }
    args.push("lean".to_string());

    let extra_feat_charon = format_feature_charon_args(has_default_feature, resolved_features);
    let combined_charon = match (&cfg.charon_args, extra_feat_charon) {
        (Some(user), Some(extra)) => Some(format!("{user} {extra}")),
        (Some(user), None) => Some(user.clone()),
        (None, Some(extra)) => Some(extra),
        (None, None) => None,
    };
    if let Some(charon) = combined_charon {
        args.push(format!("--charon-args={charon}"));
    }
    if let Some(aeneas) = &cfg.aeneas_args {
        args.push(format!("--aeneas-args={aeneas}"));
    }
    args
}

fn build_dep_hax_args(dep: &WorkspacePackageCopy) -> Vec<String> {
    let mut args = vec![
        "--offline".to_string(),
        "hax".to_string(),
        "into".to_string(),
        "lean".to_string(),
    ];
    if let Some(extra) = format_feature_charon_args(dep.has_default_feature, &dep.resolved_features)
    {
        args.push(format!("--charon-args={extra}"));
    }
    args
}

fn format_feature_charon_args(
    has_default_feature: bool,
    resolved_features: &[String],
) -> Option<String> {
    if has_default_feature {
        return None;
    }
    let parts: Vec<String> = resolved_features
        .iter()
        .filter(|f| f.as_str() != "default")
        .map(|f| format!("--rustc-arg='--cfg=feature=\"{f}\"'"))
        .collect();
    (!parts.is_empty()).then(|| parts.join(" "))
}

const EXTERNAL_RUNTIME_ROOTS: &[&str] = &[
    "Std",
    "Init",
    "Lean",
    "Aeneas",
    "CoreModels",
    "Hax",
    "Mathlib",
    "Batteries",
    "Aesop",
    "Qq",
    "Plausible",
    "ImportGraph",
    "ProofWidgets",
    "Cli",
];

const AENEAS_PRELUDE_OPEN_LINES: &[&str] = &[
    "open CoreModels Aeneas",
    "open Aeneas.Std hiding namespace core alloc",
    "open RustM ControlFlow Error",
    "open Std.Do",
];

const MODULE_MARKER_PREFIX: &str = "-- [gp-module:";

fn read_and_clean_crate_extraction(
    crate_dir: &Path,
    crate_ns: &str,
    crate_rel_dir: &str,
    cfg_filter: &ActiveCfgFilter,
    profile: RuntimeProfile,
    keep_trait_impls: bool,
    extract_defs: &[String],
) -> Result<(AssembledExtraction, Vec<StructuredDiagnostic>)> {
    let lean_root = crate_dir.join("proofs").join("lean");
    let derive_sites = if profile == RuntimeProfile::MinimalPrelude && !keep_trait_impls {
        scan_crate_derive_sites_with_cfg(crate_dir, crate_ns, cfg_filter)?
    } else {
        Vec::new()
    };
    assemble_extraction_from_lean_root_with_rel(
        &lean_root,
        crate_ns,
        crate_rel_dir,
        profile,
        keep_trait_impls,
        extract_defs,
        &derive_sites,
    )
}

/// Discover, validate, topologically order, and assemble all extracted Lean modules under
/// `lean_root` (`proofs/lean/`), preserving real `import`/`open`/`namespace` scopes and failing
/// closed on multiple candidate extraction dirs, missing dependency modules, cyclic imports,
/// unproved `FunsExternal*` templates, or ambiguous duplicate declarations.
pub fn assemble_extraction_from_lean_root(
    lean_root: &Path,
    crate_ns: &str,
    profile: RuntimeProfile,
    keep_trait_impls: bool,
    only_defs: &[String],
) -> Result<(AssembledExtraction, Vec<StructuredDiagnostic>)> {
    assemble_extraction_from_lean_root_with_rel(
        lean_root,
        crate_ns,
        "",
        profile,
        keep_trait_impls,
        only_defs,
        &[],
    )
}

pub fn assemble_extraction_from_lean_root_with_derives(
    lean_root: &Path,
    crate_ns: &str,
    profile: RuntimeProfile,
    keep_trait_impls: bool,
    only_defs: &[String],
    derive_sites: &[DeriveSite],
) -> Result<(AssembledExtraction, Vec<StructuredDiagnostic>)> {
    assemble_extraction_from_lean_root_with_rel(
        lean_root,
        crate_ns,
        "",
        profile,
        keep_trait_impls,
        only_defs,
        derive_sites,
    )
}

pub fn assemble_extraction_from_lean_root_with_rel(
    lean_root: &Path,
    _crate_ns: &str,
    crate_rel_dir: &str,
    profile: RuntimeProfile,
    keep_trait_impls: bool,
    only_defs: &[String],
    derive_sites: &[DeriveSite],
) -> Result<(AssembledExtraction, Vec<StructuredDiagnostic>)> {
    let (_pkg_name, extraction_dir) = resolve_unique_extraction_dir(lean_root)?;
    let external_diags = detect_external_template_axioms(&extraction_dir)?;
    if !external_diags.is_empty() {
        return Ok((
            AssembledExtraction {
                modules: Vec::new(),
                external_imports: Vec::new(),
                body: String::new(),
                declarations: Vec::new(),
            },
            external_diags,
        ));
    }

    let mut raw_modules = discover_and_parse_modules(lean_root, &extraction_dir)?;
    if !crate_rel_dir.is_empty() {
        normalize_module_source_files(&mut raw_modules, crate_rel_dir);
    }
    let ordered_names = topo_sort_modules(&raw_modules)?;
    let assembled = render_ordered_modules(
        &ordered_names,
        &raw_modules,
        profile,
        keep_trait_impls,
        only_defs,
        derive_sites,
    )?;
    if assembled.declarations.is_empty() {
        bail!("extracted Lean modules produced zero usable declarations");
    }
    Ok((assembled, Vec::new()))
}

fn normalize_module_source_files(
    modules: &mut BTreeMap<String, ParsedLeanModule>,
    crate_rel_dir: &str,
) {
    let prefix = format!("{}/", crate_rel_dir.trim_end_matches('/'));
    for parsed in modules.values_mut() {
        for item in &mut parsed.items {
            if let ModuleItem::Decl {
                source_file: Some(ref mut sf),
                ..
            } = item
            {
                if let Some(stripped) = sf.strip_prefix(&prefix) {
                    *sf = stripped.to_string();
                }
            }
        }
    }
}

fn path_metadata_optional(path: &Path) -> Result<Option<fs::Metadata>> {
    match fs::metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => {
            Err(err).with_context(|| format!("failed to access metadata for {}", path.display()))
        }
    }
}

fn resolve_unique_extraction_dir(lean_root: &Path) -> Result<(String, PathBuf)> {
    let entries = fs::read_dir(lean_root)
        .with_context(|| format!("cargo-hax did not generate {}", lean_root.display()))?;
    let mut candidates: Vec<(String, PathBuf)> = Vec::new();
    for entry in entries {
        let entry = entry.with_context(|| {
            format!(
                "failed to read directory entry under {}",
                lean_root.display()
            )
        })?;
        let path = entry.path();
        let meta = fs::metadata(&path)
            .with_context(|| format!("failed to stat extraction entry {}", path.display()))?;
        if !meta.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "Extraction" && dir_has_non_template_lean(&path)? {
            candidates.push((String::new(), path));
            continue;
        }
        let ext = path.join("Extraction");
        if let Some(ext_meta) = path_metadata_optional(&ext)? {
            if ext_meta.is_dir() && dir_has_non_template_lean(&ext)? {
                candidates.push((name, ext));
            }
        }
    }
    candidates.sort_by(|a, b| a.1.cmp(&b.1));
    match candidates.len() {
        0 => bail!(
            "cargo-hax did not generate proofs/lean/<Crate>/Extraction/ under {}",
            lean_root.display()
        ),
        1 => Ok(candidates.remove(0)),
        n => {
            let dirs: Vec<String> = candidates
                .iter()
                .map(|(_, p)| p.display().to_string())
                .collect();
            bail!(
                "ambiguous cargo-hax extraction output: found {n} candidate Extraction/ directories ({}); refusing to pick one blindly",
                dirs.join(", ")
            )
        }
    }
}

fn dir_has_non_template_lean(dir: &Path) -> Result<bool> {
    let entries = fs::read_dir(dir)
        .with_context(|| format!("failed to read extraction directory {}", dir.display()))?;
    for entry in entries {
        let entry = entry.with_context(|| {
            format!(
                "failed to read entry in extraction directory {}",
                dir.display()
            )
        })?;
        let path = entry.path();
        let meta = fs::metadata(&path)
            .with_context(|| format!("failed to stat extracted Lean path {}", path.display()))?;
        if meta.is_dir() && dir_has_non_template_lean(&path)? {
            return Ok(true);
        }
        if meta.is_file() && is_non_template_lean_name(&path) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn is_non_template_lean_name(path: &Path) -> bool {
    if path.extension().and_then(|e| e.to_str()) != Some("lean") {
        return false;
    }
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    !stem.ends_with("_Template")
}

#[derive(Debug, Clone)]
struct ParsedLeanModule {
    name: String,
    external_imports: Vec<String>,
    local_imports: Vec<String>,
    noncomputable_section: bool,
    header_directives: Vec<String>,
    items: Vec<ModuleItem>,
}

#[derive(Debug, Clone)]
enum ModuleItem {
    Directive(String),
    ScopeLine(String),
    Decl {
        text: String,
        short_name: Option<String>,
        fqn: Option<String>,
        rust_doc_path: Option<String>,
        source_file: Option<String>,
        source_line: Option<usize>,
        source_col: Option<usize>,
    },
}

fn discover_and_parse_modules(
    lean_root: &Path,
    extraction_dir: &Path,
) -> Result<BTreeMap<String, ParsedLeanModule>> {
    let mut initial_files = Vec::new();
    collect_lean_files_rec(extraction_dir, &mut initial_files)?;
    initial_files.sort();
    if initial_files.is_empty() {
        bail!(
            "no `.lean` module files found in {}",
            extraction_dir.display()
        );
    }

    let mut queue: Vec<(String, PathBuf)> = initial_files
        .into_iter()
        .map(|p| (lean_module_name_from_path(lean_root, &p), p))
        .collect();
    let mut parsed_map: BTreeMap<String, ParsedLeanModule> = BTreeMap::new();

    while let Some((mod_name, path)) = queue.pop() {
        if parsed_map.contains_key(&mod_name) {
            continue;
        }
        let raw = fs::read_to_string(&path)
            .with_context(|| format!("failed to read extracted Lean module {}", path.display()))?;
        let parsed = parse_lean_module(&mod_name, &raw)?;
        for dep in &parsed.local_imports {
            if parsed_map.contains_key(dep) {
                continue;
            }
            let dep_path = lean_path_from_module_name(lean_root, dep);
            let Some(dep_meta) = path_metadata_optional(&dep_path)? else {
                bail!(
                    "missing dependency module `{dep}` imported by `{mod_name}` (expected {})",
                    dep_path.display()
                );
            };
            if !dep_meta.is_file() {
                bail!(
                    "dependency module path `{dep}` imported by `{mod_name}` is not a regular file ({})",
                    dep_path.display()
                );
            }
            queue.push((dep.clone(), dep_path));
        }
        parsed_map.insert(mod_name, parsed);
    }

    Ok(parsed_map)
}

fn collect_lean_files_rec(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    let entries = fs::read_dir(dir)
        .with_context(|| format!("failed to read Lean module directory {}", dir.display()))?;
    for entry in entries {
        let entry = entry
            .with_context(|| format!("failed to read directory entry under {}", dir.display()))?;
        let path = entry.path();
        let meta = fs::metadata(&path)
            .with_context(|| format!("failed to stat Lean module path {}", path.display()))?;
        if meta.is_dir() {
            collect_lean_files_rec(&path, out)?;
        } else if meta.is_file() && is_non_template_lean_name(&path) {
            out.push(path);
        }
    }
    Ok(())
}

fn lean_module_name_from_path(lean_root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(lean_root).unwrap_or(path);
    let no_ext = rel.with_extension("");
    no_ext
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join(".")
}

fn lean_path_from_module_name(lean_root: &Path, mod_name: &str) -> PathBuf {
    let mut p = lean_root.to_path_buf();
    let parts: Vec<&str> = mod_name.split('.').collect();
    for (idx, seg) in parts.iter().enumerate() {
        if idx + 1 == parts.len() {
            p.push(format!("{seg}.lean"));
        } else {
            p.push(seg);
        }
    }
    p
}

fn is_external_runtime_import(mod_name: &str) -> bool {
    let root = mod_name.split('.').next().unwrap_or("");
    EXTERNAL_RUNTIME_ROOTS.contains(&root)
}

fn topo_sort_modules(modules: &BTreeMap<String, ParsedLeanModule>) -> Result<Vec<String>> {
    let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, m) in modules {
        in_degree.entry(name.clone()).or_insert(0);
        for dep in &m.local_imports {
            if modules.contains_key(dep) {
                *in_degree.entry(name.clone()).or_insert(0) += 1;
                dependents
                    .entry(dep.clone())
                    .or_default()
                    .push(name.clone());
            }
        }
    }

    let mut ready: BTreeSet<String> = in_degree
        .iter()
        .filter(|&(_, &deg)| deg == 0)
        .map(|(k, _)| k.clone())
        .collect();
    let mut ordered = Vec::with_capacity(modules.len());

    while let Some(next) = ready.pop_first() {
        ordered.push(next.clone());
        if let Some(children) = dependents.get(&next) {
            for child in children {
                if let Some(deg) = in_degree.get_mut(child) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        ready.insert(child.clone());
                    }
                }
            }
        }
    }

    if ordered.len() != modules.len() {
        let stuck: Vec<String> = in_degree
            .into_iter()
            .filter_map(|(k, deg)| (deg > 0).then_some(k))
            .collect();
        bail!(
            "cyclic Lean module dependency detected involving: {}",
            stuck.join(", ")
        );
    }
    Ok(ordered)
}

#[derive(Debug, Clone)]
enum ScopeFrame {
    Namespace(Vec<String>),
    Section(Option<String>),
}

struct ModuleParseState {
    module_name: String,
    external_imports: Vec<String>,
    local_imports: Vec<String>,
    noncomputable_section: bool,
    header_directives: Vec<String>,
    items: Vec<ModuleItem>,
    scope_stack: Vec<ScopeFrame>,
    in_mutual: bool,
    seen_body_item: bool,
    pending_prefix: Vec<String>,
    pending_attr_depth: usize,
    active_decl: Option<ActiveDecl>,
    block_comment_depth: usize,
}

struct ActiveDecl {
    lines: Vec<String>,
    ns_prefix: Vec<String>,
    indent: usize,
}

impl ModuleParseState {
    fn new(module_name: &str) -> Self {
        Self {
            module_name: module_name.to_string(),
            external_imports: Vec::new(),
            local_imports: Vec::new(),
            noncomputable_section: false,
            header_directives: Vec::new(),
            items: Vec::new(),
            scope_stack: Vec::new(),
            in_mutual: false,
            seen_body_item: false,
            pending_prefix: Vec::new(),
            pending_attr_depth: 0,
            active_decl: None,
            block_comment_depth: 0,
        }
    }

    fn active_ns_prefix(&self) -> Vec<String> {
        let mut out = Vec::new();
        for frame in &self.scope_stack {
            if let ScopeFrame::Namespace(parts) = frame {
                out.extend(parts.iter().cloned());
            }
        }
        out
    }

    fn flush_active_decl(&mut self) {
        let Some(mut decl) = self.active_decl.take() else {
            return;
        };
        while decl
            .lines
            .last()
            .map(|l| l.trim().is_empty())
            .unwrap_or(false)
        {
            decl.lines.pop();
        }
        let text = decl.lines.join("\n");
        if text.trim().is_empty() {
            return;
        }
        let item = build_decl_item(text, &decl.ns_prefix);
        self.items.push(item);
    }
}

fn parse_lean_module(module_name: &str, source: &str) -> Result<ParsedLeanModule> {
    let mut st = ModuleParseState::new(module_name);
    for line in source.lines() {
        process_lean_line(&mut st, line)?;
    }
    st.flush_active_decl();
    if st.block_comment_depth > 0 {
        bail!("unterminated block comment `/-` in module `{module_name}`");
    }
    if st.pending_attr_depth > 0 {
        bail!("unterminated attribute `@[` in module `{module_name}`");
    }
    ensure_no_unconsumed_pending(&mut st, "EOF")?;
    if !st.scope_stack.is_empty() {
        bail!(
            "unclosed namespace/section scope in module `{module_name}` ({} open frame(s))",
            st.scope_stack.len()
        );
    }
    Ok(ParsedLeanModule {
        name: st.module_name,
        external_imports: st.external_imports,
        local_imports: st.local_imports,
        noncomputable_section: st.noncomputable_section,
        header_directives: st.header_directives,
        items: st.items,
    })
}

fn leading_indent(line: &str) -> usize {
    line.bytes()
        .take_while(|b| matches!(b, b' ' | b'\t'))
        .count()
}

fn process_lean_line(st: &mut ModuleParseState, line: &str) -> Result<()> {
    let was_in_comment = st.block_comment_depth > 0;
    let delta_after = update_block_comment_depth(line, st.block_comment_depth);
    let trimmed = line.trim();

    if was_in_comment {
        append_comment_continuation(st, line);
        st.block_comment_depth = delta_after;
        return Ok(());
    }

    let indent = leading_indent(line);
    let col0 = indent == 0;
    if st.pending_attr_depth > 0 {
        handle_pending_attr_continuation(st, line, indent)?;
        st.block_comment_depth = delta_after;
        return Ok(());
    }

    if col0 && handle_col0_header_or_import(st, trimmed) {
        st.block_comment_depth = delta_after;
        return Ok(());
    }

    if try_handle_decl_or_prefix(st, line, trimmed, indent)? {
        st.block_comment_depth = delta_after;
        return Ok(());
    }

    if col0 && trimmed.starts_with("--") {
        handle_col0_line_comment(st, line);
        st.block_comment_depth = delta_after;
        return Ok(());
    }

    if !st.in_mutual
        && (col0 || st.active_decl.is_none())
        && try_handle_scope_or_directive(st, line, trimmed)?
    {
        st.block_comment_depth = delta_after;
        return Ok(());
    }

    handle_decl_or_body_line(st, line, trimmed, indent);
    st.block_comment_depth = delta_after;
    Ok(())
}

fn try_handle_decl_or_prefix(
    st: &mut ModuleParseState,
    line: &str,
    trimmed: &str,
    indent: usize,
) -> Result<bool> {
    if !st.in_mutual && trimmed.starts_with("@[") {
        st.flush_active_decl();
        handle_attr_tail(st, line, trimmed, indent)?;
        return Ok(true);
    }
    if !st.in_mutual && is_top_level_decl_start(trimmed) {
        start_new_decl(st, line, trimmed, indent);
        return Ok(true);
    }
    if is_block_comment_or_doc_start(trimmed) && can_start_prefix(st, indent) {
        if st.in_mutual {
            append_to_active_or_pending(st, line);
        } else {
            st.flush_active_decl();
            st.pending_prefix.push(line.to_string());
        }
        return Ok(true);
    }
    Ok(false)
}

fn can_start_prefix(st: &ModuleParseState, indent: usize) -> bool {
    indent == 0
        || st.active_decl.is_none()
        || st
            .active_decl
            .as_ref()
            .map(|d| indent <= d.indent)
            .unwrap_or(true)
}

fn handle_pending_attr_continuation(
    st: &mut ModuleParseState,
    line: &str,
    indent: usize,
) -> Result<()> {
    let (new_depth, tail_opt) = split_closing_attr_line(line, st.pending_attr_depth);
    st.pending_attr_depth = new_depth;
    if new_depth > 0 {
        st.pending_prefix.push(line.to_string());
        return Ok(());
    }
    let tail = tail_opt.unwrap_or("").trim();
    handle_attr_tail(st, line, tail, indent)
}

fn handle_attr_tail(
    st: &mut ModuleParseState,
    line: &str,
    tail: &str,
    indent: usize,
) -> Result<()> {
    let (rest, open_depth) = peel_complete_attributes(tail);
    if let Some(depth) = open_depth {
        st.pending_prefix.push(line.to_string());
        st.pending_attr_depth = depth;
        return Ok(());
    }
    let stripped = strip_comments_only(rest);
    let clean_rest = stripped.trim();
    if clean_rest.is_empty() {
        st.pending_prefix.push(line.to_string());
        return Ok(());
    }
    if !st.in_mutual && is_top_level_decl_start(clean_rest) {
        start_new_decl(st, line, clean_rest, indent);
        return Ok(());
    }
    bail!(
        "unexpected trailing content after attribute in module `{}`: `{rest}`",
        st.module_name
    )
}

fn peel_complete_attributes(mut s: &str) -> (&str, Option<usize>) {
    loop {
        s = s.trim_start();
        let Some(after_open) = s.strip_prefix("@[") else {
            return (s, None);
        };
        let Some(end_idx) = find_matching_attr_close(after_open) else {
            return ("", Some(update_attr_bracket_depth(s, 0)));
        };
        s = &after_open[end_idx + 1..];
    }
}

fn split_closing_attr_line(line: &str, mut depth: usize) -> (usize, Option<&str>) {
    let bytes = line.as_bytes();
    let mut in_string = false;
    let mut i = 0;
    while i < bytes.len() {
        if in_string {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        match bytes[i] {
            b'"' => in_string = true,
            b'[' => depth += 1,
            b']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return (0, Some(&line[i + 1..]));
                }
            }
            _ => {}
        }
        i += 1;
    }
    (depth, None)
}

fn start_new_decl(st: &mut ModuleParseState, line: &str, trimmed: &str, indent: usize) {
    st.flush_active_decl();
    st.seen_body_item = true;
    let mut lines = std::mem::take(&mut st.pending_prefix);
    lines.push(line.to_string());
    if strip_leading_attributes(trimmed) == Some("mutual") {
        st.in_mutual = true;
    }
    st.active_decl = Some(ActiveDecl {
        lines,
        ns_prefix: st.active_ns_prefix(),
        indent,
    });
}

fn ensure_no_unconsumed_pending(st: &mut ModuleParseState, context: &str) -> Result<()> {
    if st.pending_prefix.is_empty() {
        return Ok(());
    }
    let joined = st.pending_prefix.join("\n");
    let residual = strip_comments_only(&joined);
    let trimmed = residual.trim();
    if !trimmed.is_empty() {
        let preview: String = trimmed.chars().take(120).collect();
        bail!(
            "unconsumed attribute or declaration content before `{context}` in module `{}`: `{preview}`",
            st.module_name
        );
    }
    st.pending_prefix.clear();
    Ok(())
}

fn strip_comments_only(src: &str) -> String {
    let mut out = String::new();
    let mut depth = 0usize;
    for line in src.lines() {
        strip_comments_from_line(line, &mut depth, &mut out);
        out.push('\n');
    }
    out
}

fn flush_comment_span(line: &str, span_start: &mut Option<usize>, end: usize, out: &mut String) {
    if let Some(start) = span_start.take() {
        out.push_str(&line[start..end]);
    }
}

fn strip_comments_from_line(line: &str, depth: &mut usize, out: &mut String) {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut span_start = (*depth == 0).then_some(0);
    while i < bytes.len() {
        let pair = (bytes[i], bytes.get(i + 1).copied());
        if *depth == 0 && pair == (b'-', Some(b'-')) {
            flush_comment_span(line, &mut span_start, i, out);
            return;
        }
        if pair == (b'/', Some(b'-')) {
            if *depth == 0 {
                flush_comment_span(line, &mut span_start, i, out);
                out.push(' ');
            }
            *depth += 1;
            i += 2;
        } else if *depth > 0 && pair == (b'-', Some(b'/')) {
            *depth -= 1;
            if *depth == 0 {
                out.push(' ');
                span_start = Some(i + 2);
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    flush_comment_span(line, &mut span_start, bytes.len(), out);
}

fn append_comment_continuation(st: &mut ModuleParseState, line: &str) {
    if let Some(ref mut decl) = st.active_decl {
        decl.lines.push(line.to_string());
    } else if !st.pending_prefix.is_empty() {
        st.pending_prefix.push(line.to_string());
    }
}

fn append_to_active_or_pending(st: &mut ModuleParseState, line: &str) {
    if let Some(ref mut decl) = st.active_decl {
        decl.lines.push(line.to_string());
    } else {
        st.pending_prefix.push(line.to_string());
    }
}

fn handle_col0_header_or_import(st: &mut ModuleParseState, trimmed: &str) -> bool {
    if !st.seen_body_item
        && (trimmed == "module"
            || trimmed == "@[expose] public section"
            || trimmed == "public section")
    {
        return true;
    }
    if let Some(imp) = parse_import_line(trimmed) {
        if is_external_runtime_import(&imp) {
            if !st.external_imports.contains(&imp) {
                st.external_imports.push(imp);
            }
        } else if !st.local_imports.contains(&imp) {
            st.local_imports.push(imp);
        }
        return true;
    }
    if !st.seen_body_item && trimmed == "noncomputable section" {
        st.noncomputable_section = true;
        return true;
    }
    false
}

fn parse_import_line(trimmed: &str) -> Option<String> {
    let rest = trimmed
        .strip_prefix("public import ")
        .or_else(|| trimmed.strip_prefix("private import "))
        .or_else(|| trimmed.strip_prefix("import "))?;
    let mod_name = rest.split_whitespace().next()?;
    (!mod_name.is_empty()).then(|| mod_name.to_string())
}

fn is_block_comment_or_doc_start(trimmed: &str) -> bool {
    trimmed.starts_with("/--") || trimmed.starts_with("/-")
}

fn handle_col0_line_comment(st: &mut ModuleParseState, line: &str) {
    if let Some(ref mut decl) = st.active_decl {
        decl.lines.push(line.to_string());
    }
}

fn try_handle_scope_or_directive(
    st: &mut ModuleParseState,
    line: &str,
    trimmed: &str,
) -> Result<bool> {
    if let Some(ns) = trimmed.strip_prefix("namespace ") {
        st.flush_active_decl();
        ensure_no_unconsumed_pending(st, trimmed)?;
        st.seen_body_item = true;
        let parts: Vec<String> = ns
            .trim()
            .split('.')
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        if parts.is_empty() {
            bail!(
                "empty `namespace` declaration in module `{}`",
                st.module_name
            );
        }
        st.scope_stack.push(ScopeFrame::Namespace(parts));
        st.items.push(ModuleItem::ScopeLine(line.to_string()));
        return Ok(true);
    }
    if trimmed == "section" || trimmed.starts_with("section ") {
        st.flush_active_decl();
        ensure_no_unconsumed_pending(st, trimmed)?;
        st.seen_body_item = true;
        let sec_name = trimmed
            .strip_prefix("section ")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        st.scope_stack.push(ScopeFrame::Section(sec_name));
        st.items.push(ModuleItem::ScopeLine(line.to_string()));
        return Ok(true);
    }
    if trimmed == "end" || trimmed.starts_with("end ") {
        st.flush_active_decl();
        ensure_no_unconsumed_pending(st, trimmed)?;
        pop_scope_frame(st, trimmed)?;
        st.items.push(ModuleItem::ScopeLine(line.to_string()));
        return Ok(true);
    }
    if is_directive_line(trimmed) {
        st.flush_active_decl();
        ensure_no_unconsumed_pending(st, trimmed)?;
        if !st.seen_body_item && st.scope_stack.is_empty() {
            st.header_directives.push(trimmed.to_string());
        } else {
            st.items.push(ModuleItem::Directive(line.to_string()));
        }
        return Ok(true);
    }
    Ok(false)
}

fn pop_scope_frame(st: &mut ModuleParseState, trimmed: &str) -> Result<()> {
    let Some(frame) = st.scope_stack.pop() else {
        bail!(
            "unbalanced `{trimmed}` with no matching namespace/section in module `{}`",
            st.module_name
        );
    };
    let end_name = trimmed.strip_prefix("end ").map(str::trim);
    match (&frame, end_name) {
        (ScopeFrame::Namespace(parts), Some(given)) => {
            let expected = parts.join(".");
            if given != expected {
                bail!(
                    "mismatched `end {given}` for `namespace {expected}` in module `{}`",
                    st.module_name
                );
            }
        }
        (ScopeFrame::Namespace(parts), None) => {
            bail!(
                "bare `end` cannot close `namespace {}` in module `{}`",
                parts.join("."),
                st.module_name
            );
        }
        (ScopeFrame::Section(Some(sec)), Some(given)) if sec != given => {
            bail!(
                "mismatched `end {given}` for `section {sec}` in module `{}`",
                st.module_name
            );
        }
        _ => {}
    }
    Ok(())
}

fn is_directive_line(trimmed: &str) -> bool {
    trimmed.starts_with("open ")
        || trimmed.starts_with("set_option ")
        || trimmed.starts_with("universe ")
        || trimmed.starts_with("variable ")
        || trimmed.starts_with("attribute ")
}

fn handle_decl_or_body_line(st: &mut ModuleParseState, line: &str, trimmed: &str, indent: usize) {
    if st.in_mutual {
        let mutual_indent = st.active_decl.as_ref().map(|d| d.indent).unwrap_or(0);
        if let Some(ref mut decl) = st.active_decl {
            decl.lines.push(line.to_string());
        }
        if indent <= mutual_indent && trimmed == "end" {
            st.in_mutual = false;
            st.flush_active_decl();
        }
        return;
    }

    if let Some(ref mut decl) = st.active_decl {
        decl.lines.push(line.to_string());
    } else if !trimmed.is_empty() {
        st.pending_prefix.push(line.to_string());
    }
}

fn strip_leading_attributes(s: &str) -> Option<&str> {
    let (rest, open_depth) = peel_complete_attributes(s);
    open_depth.is_none().then_some(rest)
}

fn find_matching_attr_close(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 1usize;
    let mut in_string = false;
    let mut i = 0;
    while i < bytes.len() {
        if in_string {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        match bytes[i] {
            b'"' => in_string = true,
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn update_attr_bracket_depth(line: &str, mut depth: usize) -> usize {
    let bytes = line.as_bytes();
    let mut in_string = false;
    let mut i = 0;
    while i < bytes.len() {
        if in_string {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'"' {
            in_string = true;
        } else if bytes[i] == b'[' {
            depth += 1;
        } else if bytes[i] == b']' {
            depth = depth.saturating_sub(1);
        }
        i += 1;
    }
    depth
}

fn is_top_level_decl_start(trimmed: &str) -> bool {
    if trimmed == "mutual" {
        return true;
    }
    let rest = strip_decl_modifiers(trimmed);
    for kw in [
        "def",
        "abbrev",
        "theorem",
        "lemma",
        "structure",
        "inductive",
        "class",
        "instance",
        "impl_def",
        "axiom",
        "opaque",
    ] {
        if rest == kw || rest.starts_with(&format!("{kw} ")) {
            return true;
        }
    }
    false
}

fn strip_decl_modifiers(mut s: &str) -> &str {
    loop {
        let mut changed = false;
        for modifier in [
            "private ",
            "protected ",
            "public ",
            "noncomputable ",
            "partial ",
            "unsafe ",
            "meta ",
            "local ",
            "scoped ",
        ] {
            if let Some(after) = s.strip_prefix(modifier) {
                s = after.trim_start();
                changed = true;
            }
        }
        if !changed {
            return s;
        }
    }
}

fn update_block_comment_depth(line: &str, mut depth: usize) -> usize {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut in_string = false;
    while i < bytes.len() {
        if depth == 0 {
            if !in_string && bytes[i] == b'-' && bytes.get(i + 1) == Some(&b'-') {
                break;
            }
            if bytes[i] == b'"' {
                in_string = !in_string;
                i += 1;
                continue;
            }
            if in_string && bytes[i] == b'\\' {
                i += 2;
                continue;
            }
        }
        if !in_string && bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'-') {
            depth += 1;
            i += 2;
            continue;
        }
        if !in_string && depth > 0 && bytes[i] == b'-' && bytes.get(i + 1) == Some(&b'/') {
            depth -= 1;
            i += 2;
            continue;
        }
        i += 1;
    }
    depth
}

fn build_decl_item(text: String, ns_prefix: &[String]) -> ModuleItem {
    let (rust_doc_path, source_file, source_line, source_col) = extract_doc_metadata(&text);
    let short_name = extract_decl_name(&text);
    let fqn = short_name.as_ref().map(|short| {
        if ns_prefix.is_empty() {
            short.clone()
        } else {
            format!("{}.{short}", ns_prefix.join("."))
        }
    });
    ModuleItem::Decl {
        text,
        short_name,
        fqn,
        rust_doc_path,
        source_file,
        source_line,
        source_col,
    }
}

fn extract_doc_metadata(
    text: &str,
) -> (Option<String>, Option<String>, Option<usize>, Option<usize>) {
    let mut rust_doc_path = None;
    let mut source_file = None;
    let mut source_line = None;
    let mut source_col = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if rust_doc_path.is_none() {
            if let Some(bracket_start) = trimmed.find('[') {
                if trimmed.starts_with("/--") || trimmed.starts_with("Trait ") {
                    if let Some(bracket_end) = trimmed[bracket_start + 1..].find(']') {
                        let candidate =
                            &trimmed[bracket_start + 1..bracket_start + 1 + bracket_end];
                        if candidate.contains("::") {
                            rust_doc_path = Some(candidate.to_string());
                        }
                    }
                }
            }
        }
        if source_file.is_none() {
            if let Some(pos) = trimmed.find("Source:") {
                if let Some(span) = crate::diagnostics::parse_aeneas_source_span(&trimmed[pos..]) {
                    source_file = Some(span.file);
                    source_line = span.line;
                    source_col = span.col;
                }
            }
        }
    }
    (rust_doc_path, source_file, source_line, source_col)
}

fn extract_decl_name(block: &str) -> Option<String> {
    let lines: Vec<&str> = block.lines().collect();
    let (header_idx, first_slice, mut comment_depth) = find_decl_header(&lines)?;
    let mut tokens = Vec::new();
    for (offset, line) in lines[header_idx..].iter().enumerate() {
        let cleaned = if offset == 0 {
            first_slice.clone()
        } else {
            let mut buf = String::new();
            strip_comments_from_line(line, &mut comment_depth, &mut buf);
            buf
        };
        let t = cleaned.trim();
        if t.is_empty() {
            continue;
        }
        let s = if tokens.is_empty() {
            strip_decl_modifiers(strip_leading_attributes(t).unwrap_or(t))
        } else {
            t
        };
        for tok in s.split(|c: char| c.is_whitespace() || c == '(' || c == '{' || c == ':') {
            if !tok.is_empty() {
                tokens.push(tok.to_string());
            }
        }
        if tokens.len() >= 2 {
            break;
        }
    }
    match tokens.first().map(String::as_str) {
        Some(
            "def" | "abbrev" | "theorem" | "lemma" | "structure" | "inductive" | "class"
            | "impl_def" | "axiom" | "opaque",
        ) => tokens.get(1).cloned(),
        _ => None,
    }
}

fn is_unnamed_allowed_decl(block: &str) -> bool {
    let lines: Vec<&str> = block.lines().collect();
    let Some((_, header, _)) = find_decl_header(&lines) else {
        return false;
    };
    let rest =
        strip_decl_modifiers(strip_leading_attributes(header.trim()).unwrap_or(header.trim()));
    rest == "mutual"
        || rest.starts_with("mutual ")
        || rest == "instance"
        || rest.starts_with("instance ")
        || rest.starts_with("instance:")
}

fn find_decl_header(lines: &[&str]) -> Option<(usize, String, usize)> {
    let mut comment_depth = 0usize;
    let mut attr_depth = 0usize;
    for (idx, &line) in lines.iter().enumerate() {
        if comment_depth > 0 {
            if let Some(hdr) = strip_header_after_comment(line, &mut comment_depth, &mut attr_depth)
            {
                return Some((idx, hdr, comment_depth));
            }
            continue;
        }
        if attr_depth > 0 {
            if let Some(hdr) =
                advance_multiline_attr_header(line, &mut attr_depth, &mut comment_depth)
            {
                return Some((idx, hdr, comment_depth));
            }
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("--") {
            continue;
        }
        if trimmed.starts_with("@[") {
            if let Some(hdr) = parse_attr_header_tail(trimmed, &mut attr_depth, &mut comment_depth)
            {
                return Some((idx, hdr, comment_depth));
            }
            continue;
        }
        if let Some(hdr) = strip_header_after_comment(trimmed, &mut comment_depth, &mut attr_depth)
        {
            return Some((idx, hdr, comment_depth));
        }
    }
    None
}

fn strip_header_after_comment(
    line: &str,
    comment_depth: &mut usize,
    attr_depth: &mut usize,
) -> Option<String> {
    let mut cleaned = String::new();
    strip_comments_from_line(line, comment_depth, &mut cleaned);
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with("@[") {
        let (rest, open_depth) = peel_complete_attributes(trimmed);
        if let Some(d) = open_depth {
            *attr_depth = d;
            return None;
        }
        return (!rest.is_empty()).then(|| rest.to_string());
    }
    Some(trimmed.to_string())
}

fn advance_multiline_attr_header(
    line: &str,
    attr_depth: &mut usize,
    comment_depth: &mut usize,
) -> Option<String> {
    let (next_depth, tail_opt) = split_closing_attr_line(line, *attr_depth);
    *attr_depth = next_depth;
    if *attr_depth > 0 {
        return None;
    }
    parse_attr_header_tail(tail_opt.unwrap_or(""), attr_depth, comment_depth)
}

fn parse_attr_header_tail(
    tail: &str,
    attr_depth: &mut usize,
    comment_depth: &mut usize,
) -> Option<String> {
    let (rest, open_depth) = peel_complete_attributes(tail);
    if let Some(d) = open_depth {
        *attr_depth = d;
        return None;
    }
    let mut cleaned = String::new();
    strip_comments_from_line(rest, comment_depth, &mut cleaned);
    let trimmed = cleaned.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn render_ordered_modules(
    ordered_names: &[String],
    modules: &BTreeMap<String, ParsedLeanModule>,
    profile: RuntimeProfile,
    keep_trait_impls: bool,
    only_defs: &[String],
    derive_sites: &[DeriveSite],
) -> Result<AssembledExtraction> {
    let filter_set: BTreeSet<&str> = only_defs.iter().map(String::as_str).collect();
    let mut external_imports: Vec<String> = Vec::new();
    let mut seen_fqns: BTreeMap<String, String> = BTreeMap::new();
    let mut declarations: Vec<ExtractedLeanDecl> = Vec::new();
    let mut rendered_sections: Vec<String> = Vec::new();

    for mod_name in ordered_names {
        let parsed = &modules[mod_name];
        for imp in &parsed.external_imports {
            if !external_imports.contains(imp) {
                external_imports.push(imp.clone());
            }
        }
        let rendered = render_single_module(
            parsed,
            profile,
            keep_trait_impls,
            &filter_set,
            derive_sites,
            &mut seen_fqns,
            &mut declarations,
        )?;
        if !rendered.is_empty() {
            rendered_sections.push(rendered);
        }
    }

    Ok(AssembledExtraction {
        modules: ordered_names.to_vec(),
        external_imports,
        body: rendered_sections.join("\n\n"),
        declarations,
    })
}

fn render_single_module(
    parsed: &ParsedLeanModule,
    profile: RuntimeProfile,
    keep_trait_impls: bool,
    only_defs: &BTreeSet<&str>,
    derive_sites: &[DeriveSite],
    seen_fqns: &mut BTreeMap<String, String>,
    declarations: &mut Vec<ExtractedLeanDecl>,
) -> Result<String> {
    let mut body_parts: Vec<String> = Vec::new();
    let mut kept_any_decl = false;

    for item in &parsed.items {
        if let Some(chunk) = render_module_item(
            item,
            &parsed.name,
            profile,
            keep_trait_impls,
            only_defs,
            derive_sites,
            seen_fqns,
            declarations,
            &mut kept_any_decl,
        )? {
            body_parts.push(chunk);
        }
    }

    if !kept_any_decl {
        return Ok(String::new());
    }

    Ok(wrap_module_section(parsed, profile, &body_parts))
}

#[allow(clippy::too_many_arguments)]
fn render_module_item(
    item: &ModuleItem,
    mod_name: &str,
    profile: RuntimeProfile,
    keep_trait_impls: bool,
    only_defs: &BTreeSet<&str>,
    derive_sites: &[DeriveSite],
    seen_fqns: &mut BTreeMap<String, String>,
    declarations: &mut Vec<ExtractedLeanDecl>,
    kept_any_decl: &mut bool,
) -> Result<Option<String>> {
    match item {
        ModuleItem::Directive(line) => {
            Ok(directive_allowed_for_profile(line.trim(), profile).then(|| line.clone()))
        }
        ModuleItem::ScopeLine(line) => Ok(Some(line.clone())),
        ModuleItem::Decl {
            text,
            short_name,
            fqn,
            rust_doc_path,
            source_file,
            source_line,
            source_col,
            ..
        } => {
            if !should_keep_decl(
                short_name.as_deref(),
                fqn.as_deref(),
                rust_doc_path.as_deref(),
                source_file.as_deref(),
                *source_line,
                *source_col,
                profile,
                keep_trait_impls,
                only_defs,
                derive_sites,
            ) {
                return Ok(None);
            }
            if let Some(ref full_name) = fqn {
                register_unique_decl(
                    full_name,
                    mod_name,
                    rust_doc_path,
                    source_file,
                    *source_line,
                    *source_col,
                    seen_fqns,
                    declarations,
                )?;
            } else if !is_unnamed_allowed_decl(text) {
                let preview: String = text.trim().chars().take(120).collect();
                bail!(
                    "failed to extract declaration name in module `{mod_name}`; refusing unnamed declaration: `{preview}`"
                );
            }
            let cleaned = if profile == RuntimeProfile::MinimalPrelude {
                strip_minimal_aeneas_attributes(text)
            } else {
                text.clone()
            };
            if cleaned.trim().is_empty() {
                return Ok(None);
            }
            *kept_any_decl = true;
            Ok(Some(cleaned))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn register_unique_decl(
    full_name: &str,
    mod_name: &str,
    rust_doc_path: &Option<String>,
    source_file: &Option<String>,
    source_line: Option<usize>,
    source_col: Option<usize>,
    seen_fqns: &mut BTreeMap<String, String>,
    declarations: &mut Vec<ExtractedLeanDecl>,
) -> Result<()> {
    if let Some(prev_mod) = seen_fqns.insert(full_name.to_string(), mod_name.to_string()) {
        bail!(
            "ambiguous duplicate Lean declaration `{full_name}` defined in `{prev_mod}` and `{mod_name}`"
        );
    }
    declarations.push(ExtractedLeanDecl {
        lean_fqn: full_name.to_string(),
        module_name: mod_name.to_string(),
        rust_doc_path: rust_doc_path.clone(),
        source_file: source_file.clone(),
        source_line,
        source_col,
    });
    Ok(())
}

fn wrap_module_section(
    parsed: &ParsedLeanModule,
    profile: RuntimeProfile,
    body_parts: &[String],
) -> String {
    let sec_id = sanitize_section_ident(&parsed.name);
    let mut lines = Vec::new();
    lines.push(format!("{MODULE_MARKER_PREFIX} {}]", parsed.name));
    if parsed.noncomputable_section && profile == RuntimeProfile::AeneasCore {
        lines.push(format!("noncomputable section {sec_id}"));
    } else {
        lines.push(format!("section {sec_id}"));
    }
    for dir in &parsed.header_directives {
        if directive_allowed_for_profile(dir, profile) {
            lines.push(dir.clone());
        }
    }
    lines.push(String::new());
    lines.push(body_parts.join("\n\n"));
    lines.push(format!("end {sec_id}"));
    lines.join("\n")
}

fn sanitize_section_ident(mod_name: &str) -> String {
    let mut out = String::from("__gp_mod_");
    for ch in mod_name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    out
}

fn directive_allowed_for_profile(trimmed: &str, profile: RuntimeProfile) -> bool {
    if profile == RuntimeProfile::AeneasCore {
        return true;
    }
    if AENEAS_PRELUDE_OPEN_LINES.contains(&trimmed) {
        return false;
    }
    if trimmed.starts_with("set_option linter.") {
        return false;
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn should_keep_decl(
    short_name: Option<&str>,
    fqn: Option<&str>,
    rust_doc_path: Option<&str>,
    source_file: Option<&str>,
    source_line: Option<usize>,
    source_col: Option<usize>,
    profile: RuntimeProfile,
    keep_trait_impls: bool,
    only_defs: &BTreeSet<&str>,
    derive_sites: &[DeriveSite],
) -> bool {
    // Under `aeneas_core`, NEVER filter trait impls or `impl_def`.
    // Under `minimal_prelude`, ONLY filter a trait impl when verified `#[derive(...)]`
    // provenance confirms it was compiler-generated for that target type and trait.
    // Handwritten standard trait impls (e.g. `impl Default for Policy`) are NEVER blindly
    // dropped by name prefix.
    if profile == RuntimeProfile::MinimalPrelude
        && !keep_trait_impls
        && is_verified_derive_helper_decl(
            rust_doc_path,
            source_file,
            source_line,
            source_col,
            derive_sites,
        )
    {
        return false;
    }
    if only_defs.is_empty() {
        return true;
    }
    match (short_name, fqn) {
        (Some(s), Some(f)) => only_defs.contains(s) || only_defs.contains(f),
        (Some(s), None) => only_defs.contains(s),
        _ => true,
    }
}

fn is_verified_derive_helper_decl(
    rust_doc_path: Option<&str>,
    source_file: Option<&str>,
    source_line: Option<usize>,
    source_col: Option<usize>,
    derive_sites: &[DeriveSite],
) -> bool {
    if derive_sites.is_empty() {
        return false;
    }
    let (Some(doc), Some(file), Some(line)) = (rust_doc_path, source_file, source_line) else {
        return false;
    };
    derive_site_matches_doc(derive_sites, file, line, source_col, doc)
}

fn strip_minimal_aeneas_attributes(block: &str) -> String {
    let mut kept = Vec::new();
    for line in block.lines() {
        if let Some(cleaned) = strip_discriminant_attr_from_line(line) {
            kept.push(cleaned);
        }
    }
    kept.join("\n")
}

fn strip_discriminant_attr_from_line(line: &str) -> Option<String> {
    let indent_len = leading_indent(line);
    let trimmed = &line[indent_len..];
    let Some(after_open) = trimmed.strip_prefix("@[discriminant ") else {
        return Some(line.to_string());
    };
    let end_idx = find_matching_attr_close(after_open)?;
    let rest = after_open[end_idx + 1..].trim_start();
    if rest.is_empty() {
        None
    } else {
        Some(format!("{}{rest}", &line[..indent_len]))
    }
}

/// Clean a single Lean module string using the blank-line-safe, scope-preserving parser.
/// Preserves real `open`/`namespace` scopes and internal blank lines inside declarations.
pub fn clean_extracted_module(
    source: &str,
    crate_ns: &str,
    skip_core_derive_impls: bool,
    only_defs: &[String],
) -> String {
    clean_extracted_module_with_derives(source, crate_ns, skip_core_derive_impls, only_defs, &[])
}

pub fn clean_extracted_module_with_derives(
    source: &str,
    _crate_ns: &str,
    skip_core_derive_impls: bool,
    only_defs: &[String],
    derive_sites: &[DeriveSite],
) -> String {
    let Ok(parsed) = parse_lean_module("Module", source) else {
        return String::new();
    };
    let filter_set: BTreeSet<&str> = only_defs.iter().map(String::as_str).collect();
    let mut seen = BTreeMap::new();
    let mut decls = Vec::new();
    render_single_module(
        &parsed,
        RuntimeProfile::MinimalPrelude,
        !skip_core_derive_impls,
        &filter_set,
        derive_sites,
        &mut seen,
        &mut decls,
    )
    .unwrap_or_default()
}

/// Assemble the shared trusted `Model.lean` containing Prelude, extracted crate definitions,
/// and any protected shared specification helper files.
pub fn assemble_model_lean(
    prelude: &str,
    crate_ns: &str,
    extracted_body: &str,
    helpers: &[&str],
) -> String {
    assemble_model_lean_with_imports(
        prelude,
        crate_ns,
        extracted_body,
        &[],
        RuntimeProfile::MinimalPrelude,
        helpers,
    )
}

/// Assemble `Model.lean` while hoisting all required `import` directives to the top of the file
/// and preserving module-scoped `open`/`set_option`/`namespace` sections from `extracted_body`.
pub fn assemble_model_lean_with_imports(
    prelude: &str,
    crate_ns: &str,
    extracted_body: &str,
    external_imports: &[String],
    profile: RuntimeProfile,
    helpers: &[&str],
) -> String {
    assemble_model_lean_with_adapter(
        prelude,
        crate_ns,
        extracted_body,
        external_imports,
        profile,
        helpers,
        None,
    )
}

/// Assemble `Model.lean` with an optional audited restricted compatibility adapter placed at root
/// scope before `extracted_body` (only when `profile == RuntimeProfile::AeneasCore`).
pub fn assemble_model_lean_with_adapter(
    prelude: &str,
    crate_ns: &str,
    extracted_body: &str,
    external_imports: &[String],
    profile: RuntimeProfile,
    helpers: &[&str],
    compat_adapter: Option<&str>,
) -> String {
    let (imports, prelude_rest) = merge_model_imports(prelude, external_imports, profile);
    let mut parts = Vec::new();
    if !imports.is_empty() {
        let import_block: Vec<String> = imports.iter().map(|m| format!("import {m}")).collect();
        parts.push(import_block.join("\n"));
    }

    let trimmed_prelude = prelude_rest.trim_end();
    if !trimmed_prelude.is_empty() {
        parts.push(trimmed_prelude.to_string());
    }
    let active_adapter = (profile == RuntimeProfile::AeneasCore)
        .then_some(compat_adapter)
        .flatten()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    push_assembled_body(
        &mut parts,
        trimmed_prelude,
        crate_ns,
        extracted_body.trim(),
        active_adapter,
    );
    for helper in helpers {
        let trimmed = helper.trim();
        if !trimmed.is_empty() {
            parts.push(trimmed.to_string());
        }
    }

    format!("{}\n", parts.join("\n\n"))
}

fn merge_model_imports(
    prelude: &str,
    external_imports: &[String],
    profile: RuntimeProfile,
) -> (Vec<String>, String) {
    let (mut imports, rest) = split_prelude_imports(prelude);
    if profile == RuntimeProfile::AeneasCore {
        for imp in external_imports {
            if !imports.contains(imp) {
                imports.push(imp.clone());
            }
        }
    }
    (imports, rest)
}

fn push_assembled_body(
    parts: &mut Vec<String>,
    trimmed_prelude: &str,
    crate_ns: &str,
    trimmed_body: &str,
    compat_adapter: Option<&str>,
) {
    let mut ns_open = prelude_leaves_namespace_open(trimmed_prelude, crate_ns);
    if let Some(adapter) = compat_adapter {
        if ns_open {
            parts.push(format!("end {crate_ns}"));
            ns_open = false;
        }
        parts.push(adapter.to_string());
    }
    if trimmed_body.starts_with(MODULE_MARKER_PREFIX) {
        if ns_open {
            parts.push(format!("end {crate_ns}"));
        }
        parts.push(trimmed_body.to_string());
    } else if ns_open {
        parts.push(format!("{trimmed_body}\n\nend {crate_ns}"));
    } else {
        parts.push(format!(
            "namespace {crate_ns}\n\n{trimmed_body}\n\nend {crate_ns}"
        ));
    }
}

fn split_prelude_imports(prelude: &str) -> (Vec<String>, String) {
    let mut imports = Vec::new();
    let mut rest = Vec::new();
    for line in prelude.lines() {
        if let Some(imp) = parse_import_line(line.trim()) {
            if !imports.contains(&imp) {
                imports.push(imp);
            }
        } else {
            rest.push(line);
        }
    }
    (imports, rest.join("\n"))
}

pub fn assemble_verify_lean(
    prelude: &str,
    crate_ns: &str,
    extracted_body: &str,
    specs: &[String],
) -> String {
    let mut parts = vec![assemble_model_lean(prelude, crate_ns, extracted_body, &[])
        .trim_end()
        .to_string()];
    for spec in specs {
        let trimmed = spec.trim();
        if !trimmed.is_empty() {
            parts.push(trimmed.to_string());
        }
    }
    format!("{}\n", parts.join("\n\n"))
}

fn prelude_leaves_namespace_open(prelude: &str, crate_ns: &str) -> bool {
    let open_line = format!("namespace {crate_ns}");
    let close_line = format!("end {crate_ns}");
    let mut is_open = false;
    for line in prelude.lines() {
        let trimmed = line.trim();
        if trimmed == open_line {
            is_open = true;
        } else if trimmed == close_line {
            is_open = false;
        }
    }
    is_open
}

pub fn crate_env_summary(env: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut summary = BTreeMap::new();
    for key in ["XDG_CACHE_HOME", "XDG_DATA_HOME", "CARGO_BUILD_JOBS"] {
        if let Some(val) = env.get(key) {
            summary.insert(key.to_string(), val.clone());
        }
    }
    summary
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleans_aeneas_types_and_filters_only_verified_derived_impls() {
        let sample = r#"
-- THIS FILE WAS AUTOMATICALLY GENERATED BY AENEAS
module
public import Aeneas
namespace sample_kernel

/-- [sample_kernel::Verdict] -/
@[discriminant isize]
inductive Verdict where
| Pass : Verdict
| Fail : Verdict

/-- Trait implementation: [sample_kernel::{impl core::clone::Clone for sample_kernel::Verdict}]
    Source: 'src/lib.rs', lines 1:9-1:14 -/
@[reducible]
impl_def Verdict.Insts.CoreCloneClone : core.clone.Clone Verdict := {
  clone := Verdict.Insts.CoreCloneClone.clone
}

/-- Trait implementation: [sample_kernel::{impl core::marker::Copy for sample_kernel::Verdict}]
    Source: 'src/lib.rs', lines 1:16-1:20 -/
@[reducible]
def Verdict.Insts.CoreMarkerCopy : core.marker.Copy Verdict := {
  cloneCloneInst := Verdict.Insts.CoreCloneClone
}

/-- [sample_kernel::{impl core::default::Default for sample_kernel::Verdict}::default]:
    Source: 'src/lib.rs', lines 8:4-10:5 -/
def Verdict.Insts.CoreDefaultDefault.default : RustM Verdict := do
  ok Verdict.Pass

/-- [sample_kernel::decide] -/
def decide (flag : Bool) : RustM Verdict := do
  if flag then ok Verdict.Pass else ok Verdict.Fail

end sample_kernel
"#;
        let derive_sites = vec![DeriveSite {
            rel_file: "src/lib.rs".into(),
            start_line: 1,
            start_col: 0,
            end_line: 1,
            end_col: 22,
            target_type_path: "sample_kernel::Verdict".into(),
            target_type_short: "Verdict".into(),
            derived_traits: BTreeSet::from(["Clone".into(), "Copy".into()]),
        }];
        let cleaned =
            clean_extracted_module_with_derives(sample, "sample_kernel", true, &[], &derive_sites);
        assert!(cleaned.contains("inductive Verdict where"));
        assert!(!cleaned.contains("@[discriminant"));
        assert!(!cleaned.contains("CoreCloneClone"));
        assert!(!cleaned.contains("CoreMarkerCopy"));
        // Handwritten `impl Default for Verdict` at line 8 MUST NOT be filtered by prefix!
        assert!(cleaned.contains("Verdict.Insts.CoreDefaultDefault.default"));
        assert!(cleaned.contains("def decide (flag : Bool)"));

        // Without matching derive provenance, even CoreCloneClone is NOT blindly deleted
        let cleaned_no_prov = clean_extracted_module(sample, "sample_kernel", true, &[]);
        assert!(cleaned_no_prov.contains("Verdict.Insts.CoreDefaultDefault.default"));
        assert!(cleaned_no_prov.contains("CoreCloneClone"));
    }

    #[test]
    fn assemble_respects_open_namespace_in_prelude() {
        let prelude_open = "import Std\nnamespace demo\n";
        let combined_open = assemble_verify_lean(
            prelude_open,
            "demo",
            "def f := 1",
            &["#print axioms t".into()],
        );
        assert_eq!(combined_open.matches("namespace demo").count(), 1);
        assert_eq!(combined_open.matches("end demo").count(), 1);

        let prelude_closed = "import Std\n";
        let combined_closed = assemble_verify_lean(
            prelude_closed,
            "demo",
            "def f := 1",
            &["#print axioms t".into()],
        );
        assert_eq!(combined_closed.matches("namespace demo").count(), 1);
        assert_eq!(combined_closed.matches("end demo").count(), 1);
    }

    #[test]
    fn detects_external_template_axioms_and_classifies_float_extract_spans() {
        use crate::diagnostics::{
            classify_extract_diagnostics, detect_external_template_axioms, RootCauseCategory,
        };
        let dir = tempfile::tempdir().unwrap();
        let ext_dir = dir.path().join("Extraction");
        fs::create_dir_all(&ext_dir).unwrap();
        fs::write(
            ext_dir.join("FunsExternal_Template.lean"),
            "module\npublic import Aeneas\n-- axiom commented_out : Nat\n",
        )
        .unwrap();
        assert!(detect_external_template_axioms(&ext_dir)
            .unwrap()
            .is_empty());

        fs::write(
            ext_dir.join("FunsExternal_Template.lean"),
            "module\naxiom core.slice.Slice.partition_point : Nat → Nat\n",
        )
        .unwrap();
        let diags = detect_external_template_axioms(&ext_dir).unwrap();
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].category, RootCauseCategory::MissingExternalDef);
        assert_eq!(
            diags[0].symbol.as_deref(),
            Some("core.slice.Slice.partition_point")
        );

        // Float extract span classification
        let crate_dir = dir.path().join("float_crate");
        fs::create_dir_all(crate_dir.join("src")).unwrap();
        fs::write(
            crate_dir.join("src/lib.rs"),
            "pub fn valid_quote(bid: f64) -> bool {\n    bid > 0.\n}\n",
        )
        .unwrap();
        let out = CommandOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: "aeneas > [Error] Improperly typed constant value\naeneas > Source: 'src/lib.rs', lines 2:4-2:12\naeneas > Name pattern: 'float_crate::valid_quote'\n".into(),
            timed_out: false,
        };
        let float_diags = classify_extract_diagnostics(&out, Some(&crate_dir));
        assert_eq!(float_diags.len(), 1);
        assert_eq!(
            float_diags[0].category,
            RootCauseCategory::UnsupportedFloatExpr
        );
        let span = float_diags[0].span.as_ref().unwrap();
        assert_eq!(span.file, "src/lib.rs");
        assert_eq!(span.line, Some(2));
        assert_eq!(span.col, Some(4));
        assert_eq!(span.end_line, Some(2));
        assert_eq!(span.end_col, Some(12));

        // Non-float Improperly typed constant value must NOT be misclassified as float
        let int_dir = dir.path().join("int_crate");
        fs::create_dir_all(int_dir.join("src")).unwrap();
        fs::write(
            int_dir.join("src/lib.rs"),
            "pub fn f(x: u32) -> bool {\n    x > 0\n}\n",
        )
        .unwrap();
        let int_diags = classify_extract_diagnostics(&out, Some(&int_dir));
        assert_eq!(int_diags[0].category, RootCauseCategory::AeneasExtractError);
    }

    #[test]
    fn builtin_corpus_covers_all_required_g0_g1_categories() {
        let corpus = crate::corpus::builtin_corpus();
        let ids: Vec<&str> = corpus.iter().map(|c| c.id).collect();
        for required in [
            "scalar_in_mmdd_window",
            "option_exact",
            "bounds_min_max_exact",
            "native_clamp_upstream_gap",
            "range_exact",
            "checked_add_exact",
            "saturating_sub_exact",
            "closure_slice_embargo_gap",
            "embargo_gap_scan_exact",
            "module_result_exact",
            "trait_result_exact",
            "workspace_two_crate_consumer_sibling",
            "float_valid_quote_observed_trading",
        ] {
            assert!(ids.contains(&required), "missing corpus case {required}");
        }
        for pair_id in [
            "scalar_in_mmdd_window",
            "option_exact",
            "bounds_min_max_exact",
            "range_exact",
            "checked_add_exact",
            "saturating_sub_exact",
            "embargo_gap_scan_exact",
            "module_result_exact",
            "trait_result_exact",
        ] {
            let case = crate::corpus::find_corpus_case(pair_id).unwrap();
            assert!(
                case.rust_negative.is_some(),
                "{pair_id} missing negative mutation"
            );
            assert!(
                case.contract_theorems_toml.is_some(),
                "{pair_id} missing contract theorem"
            );
            assert!(case.spec_lean.is_some(), "{pair_id} missing Lean spec");
        }
    }

    #[test]
    fn assembles_multi_module_graph_preserving_scopes_same_name_and_internal_blank_lines() {
        let dir = tempfile::tempdir().unwrap();
        let lean_root = dir.path().join("proofs/lean");
        let ext = lean_root.join("DemoPkg/Extraction");
        let assump = lean_root.join("DemoPkg/Assumptions");
        fs::create_dir_all(&ext).unwrap();
        fs::create_dir_all(&assump).unwrap();

        fs::write(
            assump.join("FunsExternal.lean"),
            "module\npublic import Aeneas\npublic import CoreModels\n",
        )
        .unwrap();
        fs::write(
            ext.join("FunsExternal.lean"),
            "module\npublic import DemoPkg.Assumptions.FunsExternal\n",
        )
        .unwrap();
        fs::write(
            ext.join("Alpha.lean"),
            r#"module
public import Aeneas
public import CoreModels
open CustomAlphaScope

namespace alpha

/-- [demo_pkg::alpha::eval]:
    Source: 'src/alpha.rs', lines 3:0-7:1 -/
def eval (x : Std.U32) : RustM Std.U32 := do
  let y := x

  ok y

end alpha
"#,
        )
        .unwrap();
        fs::write(
            ext.join("Beta.lean"),
            r#"module
public import Aeneas
public import CoreModels
open CustomBetaScope

namespace beta

/-- [demo_pkg::beta::eval]:
    Source: 'src/beta.rs', lines 3:0-7:1 -/
def eval (x : Std.U32) : RustM Std.U32 := do
  let z := x

  ok z

end beta
"#,
        )
        .unwrap();
        fs::write(
            ext.join("Funs.lean"),
            r#"module
public import Aeneas
public import CoreModels
public import DemoPkg.Extraction.Alpha
public import DemoPkg.Extraction.Beta
public import DemoPkg.Extraction.FunsExternal
noncomputable section
open alpha

namespace demo_pkg

/-- [demo_pkg::{impl demo_pkg::Evaluator for demo_pkg::PolicyA}::evaluate]:
    Source: 'src/lib.rs', lines 10:4-12:5 -/
def
  PolicyA.Insts.Demo_pkgEvaluator.evaluate (x : Std.U32) : RustM Std.U32 := do
  let r ← eval x

  ok r

end demo_pkg
"#,
        )
        .unwrap();

        let (assembled, ext_diags) = assemble_extraction_from_lean_root(
            &lean_root,
            "demo_pkg",
            RuntimeProfile::AeneasCore,
            false,
            &[],
        )
        .unwrap();
        assert!(ext_diags.is_empty());
        // Topological order: Alpha, Beta, Assumptions.FunsExternal -> FunsExternal -> Funs
        let pos_alpha = assembled
            .modules
            .iter()
            .position(|m| m == "DemoPkg.Extraction.Alpha")
            .unwrap();
        let pos_beta = assembled
            .modules
            .iter()
            .position(|m| m == "DemoPkg.Extraction.Beta")
            .unwrap();
        let pos_funs = assembled
            .modules
            .iter()
            .position(|m| m == "DemoPkg.Extraction.Funs")
            .unwrap();
        assert!(pos_alpha < pos_funs);
        assert!(pos_beta < pos_funs);

        // Real imports/opens/namespaces and internal blank lines preserved
        assert!(assembled.external_imports.contains(&"Aeneas".to_string()));
        assert!(assembled
            .external_imports
            .contains(&"CoreModels".to_string()));
        assert!(assembled.body.contains("open CustomAlphaScope"));
        assert!(assembled.body.contains("open CustomBetaScope"));
        assert!(assembled.body.contains("open alpha"));
        assert!(assembled.body.contains("namespace alpha"));
        assert!(assembled.body.contains("namespace beta"));
        assert!(assembled.body.contains("let y := x\n\n  ok y"));
        assert!(assembled.body.contains("let z := x\n\n  ok z"));

        // Same-name `eval` in `alpha` vs `beta` kept distinct; wrapped multi-line business trait impl kept!
        let fqns: Vec<&str> = assembled
            .declarations
            .iter()
            .map(|d| d.lean_fqn.as_str())
            .collect();
        assert!(fqns.contains(&"alpha.eval"));
        assert!(fqns.contains(&"beta.eval"));
        assert!(fqns.contains(&"demo_pkg.PolicyA.Insts.Demo_pkgEvaluator.evaluate"));

        // Model assembly hoists imports to top and preserves module sections
        let model = assemble_model_lean_with_imports(
            crate::runtime::AENEAS_CORE_PRELUDE,
            "demo_pkg",
            &assembled.body,
            &assembled.external_imports,
            RuntimeProfile::AeneasCore,
            &[],
        );
        assert!(model.starts_with("import Aeneas\nimport CoreModels"));
        assert!(model.contains("noncomputable section __gp_mod_DemoPkg_Extraction_Funs"));
    }

    #[test]
    fn assembly_fails_closed_on_ambiguous_dirs_missing_dep_duplicate_fqn_and_external_stubs() {
        // 1. Multiple candidate Extraction/ directories -> Fail-Closed
        let dir_multi = tempfile::tempdir().unwrap();
        let lr1 = dir_multi.path().join("proofs/lean");
        fs::create_dir_all(lr1.join("PkgA/Extraction")).unwrap();
        fs::create_dir_all(lr1.join("PkgB/Extraction")).unwrap();
        fs::write(lr1.join("PkgA/Extraction/Funs.lean"), "def a := 1\n").unwrap();
        fs::write(lr1.join("PkgB/Extraction/Funs.lean"), "def b := 2\n").unwrap();
        let err_multi = assemble_extraction_from_lean_root(
            &lr1,
            "pkg_a",
            RuntimeProfile::MinimalPrelude,
            false,
            &[],
        )
        .unwrap_err()
        .to_string();
        assert!(
            err_multi.contains("ambiguous cargo-hax extraction output"),
            "unexpected error: {err_multi}"
        );

        // 2. Missing dependency module -> Fail-Closed
        let dir_dep = tempfile::tempdir().unwrap();
        let lr2 = dir_dep.path().join("proofs/lean");
        fs::create_dir_all(lr2.join("Pkg/Extraction")).unwrap();
        fs::write(
            lr2.join("Pkg/Extraction/Funs.lean"),
            "import Pkg.Extraction.MissingTypes\nnamespace pkg\ndef f := 1\nend pkg\n",
        )
        .unwrap();
        let err_dep = assemble_extraction_from_lean_root(
            &lr2,
            "pkg",
            RuntimeProfile::MinimalPrelude,
            false,
            &[],
        )
        .unwrap_err()
        .to_string();
        assert!(
            err_dep.contains("missing dependency module"),
            "unexpected error: {err_dep}"
        );

        // 3. Ambiguous duplicate FQN across modules in same namespace -> Fail-Closed
        let dir_dup = tempfile::tempdir().unwrap();
        let lr3 = dir_dup.path().join("proofs/lean");
        fs::create_dir_all(lr3.join("Pkg/Extraction")).unwrap();
        fs::write(
            lr3.join("Pkg/Extraction/Types.lean"),
            "namespace pkg\ndef collide := 1\nend pkg\n",
        )
        .unwrap();
        fs::write(
            lr3.join("Pkg/Extraction/Funs.lean"),
            "import Pkg.Extraction.Types\nnamespace pkg\ndef collide := 2\nend pkg\n",
        )
        .unwrap();
        let err_dup = assemble_extraction_from_lean_root(
            &lr3,
            "pkg",
            RuntimeProfile::MinimalPrelude,
            false,
            &[],
        )
        .unwrap_err()
        .to_string();
        assert!(
            err_dup.contains("ambiguous duplicate Lean declaration `pkg.collide`"),
            "unexpected error: {err_dup}"
        );

        // 4. Multi-file with FunsExternal containing axiom or sorry -> MissingExternalDef rejected
        let dir_ext = tempfile::tempdir().unwrap();
        let lr4 = dir_ext.path().join("proofs/lean");
        fs::create_dir_all(lr4.join("Pkg/Extraction")).unwrap();
        fs::create_dir_all(lr4.join("Pkg/Assumptions")).unwrap();
        fs::write(
            lr4.join("Pkg/Assumptions/FunsExternal.lean"),
            "module\ndef ext_stub : Nat := by sorry\n",
        )
        .unwrap();
        fs::write(
            lr4.join("Pkg/Extraction/FunsExternal.lean"),
            "module\npublic import Pkg.Assumptions.FunsExternal\n",
        )
        .unwrap();
        fs::write(
            lr4.join("Pkg/Extraction/Funs.lean"),
            "import Pkg.Extraction.FunsExternal\nnamespace pkg\ndef f := 1\nend pkg\n",
        )
        .unwrap();
        let (_asm, diags) =
            assemble_extraction_from_lean_root(&lr4, "pkg", RuntimeProfile::AeneasCore, false, &[])
                .unwrap();
        assert!(!diags.is_empty());
        assert_eq!(
            diags[0].category,
            crate::diagnostics::RootCauseCategory::MissingExternalDef
        );

        // 5. Business & handwritten standard trait impls are NOT blindly filtered in minimal_prelude
        let business_sample = r#"
namespace demo
def Policy.Insts.DemoEvaluator.evaluate (x : Std.U32) : RustM Std.U32 := do
  ok x

/-- [demo::{impl core::default::Default for demo::Policy}::default]:
    Source: 'src/lib.rs', lines 10:4-12:5 -/
def Policy.Insts.CoreDefaultDefault.default : RustM Policy := do
  ok { x := 0#u32 }

/-- Trait implementation: [demo::{impl core::clone::Clone for demo::Policy}]
    Source: 'src/lib.rs', lines 1:9-1:14 -/
impl_def Policy.Insts.CoreCloneClone : core.clone.Clone Policy := {
  clone := Policy.Insts.CoreCloneClone.clone
}
end demo
"#;
        let derive_sites = vec![DeriveSite {
            rel_file: "src/lib.rs".into(),
            start_line: 1,
            start_col: 0,
            end_line: 1,
            end_col: 15,
            target_type_path: "demo::Policy".into(),
            target_type_short: "Policy".into(),
            derived_traits: BTreeSet::from(["Clone".into()]),
        }];
        let cleaned_min =
            clean_extracted_module_with_derives(business_sample, "demo", true, &[], &derive_sites);
        assert!(cleaned_min.contains("Policy.Insts.DemoEvaluator.evaluate"));
        assert!(cleaned_min.contains("Policy.Insts.CoreDefaultDefault.default"));
        assert!(!cleaned_min.contains("CoreCloneClone"));
    }

    #[test]
    fn parser_handles_inline_attrs_indented_decls_and_rejects_dangling_pending_content() {
        // 1. Same namespace `def f := 1` + `@[inline] def f := 2` before `end pkg` -> duplicate FQN rejected!
        let dir1 = tempfile::tempdir().unwrap();
        let lr1 = dir1.path().join("proofs/lean");
        fs::create_dir_all(lr1.join("Pkg/Extraction")).unwrap();
        fs::write(
            lr1.join("Pkg/Extraction/Funs.lean"),
            "namespace pkg\ndef f := 1\n@[inline] def f := 2\nend pkg\n",
        )
        .unwrap();
        let err_dup =
            assemble_extraction_from_lean_root(&lr1, "pkg", RuntimeProfile::AeneasCore, false, &[])
                .unwrap_err()
                .to_string();
        assert!(
            err_dup.contains("ambiguous duplicate Lean declaration `pkg.f`"),
            "expected duplicate FQN error, got: {err_dup}"
        );

        // 2. Unique `@[inline] def only_f := 1` preserved with full FQN
        let dir2 = tempfile::tempdir().unwrap();
        let lr2 = dir2.path().join("proofs/lean");
        fs::create_dir_all(lr2.join("Pkg/Extraction")).unwrap();
        fs::write(
            lr2.join("Pkg/Extraction/Funs.lean"),
            "namespace pkg\n@[inline] def only_f := 1\nend pkg\n",
        )
        .unwrap();
        let (asm2, diags2) =
            assemble_extraction_from_lean_root(&lr2, "pkg", RuntimeProfile::AeneasCore, false, &[])
                .unwrap();
        assert!(diags2.is_empty());
        assert!(asm2.body.contains("@[inline] def only_f := 1"));
        assert!(asm2.declarations.iter().any(|d| d.lean_fqn == "pkg.only_f"));

        // 3. Unconsumed dangling attribute before `end pkg` -> Fail-Closed
        let dir3 = tempfile::tempdir().unwrap();
        let lr3 = dir3.path().join("proofs/lean");
        fs::create_dir_all(lr3.join("Pkg/Extraction")).unwrap();
        fs::write(
            lr3.join("Pkg/Extraction/Funs.lean"),
            "namespace pkg\ndef f := 1\n@[inline]\nend pkg\n",
        )
        .unwrap();
        let err_pend_end =
            assemble_extraction_from_lean_root(&lr3, "pkg", RuntimeProfile::AeneasCore, false, &[])
                .unwrap_err()
                .to_string();
        assert!(
            err_pend_end.contains("unconsumed attribute or declaration content"),
            "expected unconsumed pending error before end, got: {err_pend_end}"
        );

        // 4. Unconsumed dangling attribute at EOF -> Fail-Closed
        let dir4 = tempfile::tempdir().unwrap();
        let lr4 = dir4.path().join("proofs/lean");
        fs::create_dir_all(lr4.join("Pkg/Extraction")).unwrap();
        fs::write(
            lr4.join("Pkg/Extraction/Funs.lean"),
            "namespace pkg\ndef f := 1\nend pkg\n@[inline]\n",
        )
        .unwrap();
        let err_pend_eof =
            assemble_extraction_from_lean_root(&lr4, "pkg", RuntimeProfile::AeneasCore, false, &[])
                .unwrap_err()
                .to_string();
        assert!(
            err_pend_eof.contains("unconsumed attribute or declaration content before `EOF`"),
            "expected unconsumed pending error at EOF, got: {err_pend_eof}"
        );

        // 5. Indented standalone declarations preserved, and duplicate indented FQN caught
        let dir5 = tempfile::tempdir().unwrap();
        let lr5 = dir5.path().join("proofs/lean");
        fs::create_dir_all(lr5.join("Pkg/Extraction")).unwrap();
        fs::write(
            lr5.join("Pkg/Extraction/Funs.lean"),
            "namespace pkg\n  def a := 1\n  @[inline] def b := 2\nend pkg\n",
        )
        .unwrap();
        let (asm5, _) =
            assemble_extraction_from_lean_root(&lr5, "pkg", RuntimeProfile::AeneasCore, false, &[])
                .unwrap();
        let fqns5: Vec<&str> = asm5
            .declarations
            .iter()
            .map(|d| d.lean_fqn.as_str())
            .collect();
        assert!(fqns5.contains(&"pkg.a"));
        assert!(fqns5.contains(&"pkg.b"));

        fs::write(
            lr5.join("Pkg/Extraction/Funs.lean"),
            "namespace pkg\ndef a := 1\n  def a := 2\nend pkg\n",
        )
        .unwrap();
        let err_ind_dup =
            assemble_extraction_from_lean_root(&lr5, "pkg", RuntimeProfile::AeneasCore, false, &[])
                .unwrap_err()
                .to_string();
        assert!(err_ind_dup.contains("ambiguous duplicate Lean declaration `pkg.a`"));

        // 6. Multi-line attribute closing line trailing decl (`] def f := 2`):
        //    duplicate FQN caught AND unique form preserved!
        let dir6 = tempfile::tempdir().unwrap();
        let lr6 = dir6.path().join("proofs/lean");
        fs::create_dir_all(lr6.join("Pkg/Extraction")).unwrap();
        fs::write(
            lr6.join("Pkg/Extraction/Funs.lean"),
            "namespace pkg\ndef f := 1\n@[inline\n] def f := 2\ndef g := 3\nend pkg\n",
        )
        .unwrap();
        let err_ml_dup =
            assemble_extraction_from_lean_root(&lr6, "pkg", RuntimeProfile::AeneasCore, false, &[])
                .unwrap_err()
                .to_string();
        assert!(
            err_ml_dup.contains("ambiguous duplicate Lean declaration `pkg.f`"),
            "expected duplicate FQN from multi-line attr closing tail, got: {err_ml_dup}"
        );

        fs::write(
            lr6.join("Pkg/Extraction/Funs.lean"),
            "namespace pkg\n@[inline,\n  reducible] def only_ml := 2\ndef g := 3\nend pkg\n",
        )
        .unwrap();
        let (asm6, diags6) =
            assemble_extraction_from_lean_root(&lr6, "pkg", RuntimeProfile::AeneasCore, false, &[])
                .unwrap();
        assert!(diags6.is_empty());
        let fqns6: Vec<&str> = asm6
            .declarations
            .iter()
            .map(|d| d.lean_fqn.as_str())
            .collect();
        assert!(fqns6.contains(&"pkg.only_ml"), "got {fqns6:?}");
        assert!(fqns6.contains(&"pkg.g"), "got {fqns6:?}");

        // 7. Minimal prelude inline `@[discriminant isize] inductive Verdict where` strips ONLY
        //    the attribute prefix and preserves the declaration header!
        let inline_disc = "namespace demo\n@[discriminant isize] inductive Verdict where\n| Pass : Verdict\nend demo\n";
        let cleaned_inline = clean_extracted_module(inline_disc, "demo", true, &[]);
        assert!(
            cleaned_inline.contains("inductive Verdict where"),
            "inline discriminant stripping must preserve declaration header: {cleaned_inline}"
        );
        assert!(!cleaned_inline.contains("@[discriminant"));

        // 8. Indented multi-line attribute following a col0 decl body MUST NOT be swallowed into `g`:
        //    duplicate FQN `pkg.f` caught AND unique `pkg.h` preserved!
        let dir8 = tempfile::tempdir().unwrap();
        let lr8 = dir8.path().join("proofs/lean");
        fs::create_dir_all(lr8.join("Pkg/Extraction")).unwrap();
        fs::write(
            lr8.join("Pkg/Extraction/Funs.lean"),
            "namespace pkg\ndef f := 1\ndef g := 3\n  @[inline\n  ] def f := 2\nend pkg\n",
        )
        .unwrap();
        let err_ind_ml_dup =
            assemble_extraction_from_lean_root(&lr8, "pkg", RuntimeProfile::AeneasCore, false, &[])
                .unwrap_err()
                .to_string();
        assert!(
            err_ind_ml_dup.contains("ambiguous duplicate Lean declaration `pkg.f`"),
            "expected indented multi-line attr duplicate FQN rejection, got: {err_ind_ml_dup}"
        );

        fs::write(
            lr8.join("Pkg/Extraction/Funs.lean"),
            "namespace pkg\ndef g := 3\n  @[inline\n  ] def h := 2\nend pkg\n",
        )
        .unwrap();
        let (asm8, diags8) =
            assemble_extraction_from_lean_root(&lr8, "pkg", RuntimeProfile::AeneasCore, false, &[])
                .unwrap();
        assert!(diags8.is_empty());
        let fqns8: Vec<&str> = asm8
            .declarations
            .iter()
            .map(|d| d.lean_fqn.as_str())
            .collect();
        assert!(fqns8.contains(&"pkg.g"), "got {fqns8:?}");
        assert!(fqns8.contains(&"pkg.h"), "got {fqns8:?}");

        // 9. Illegal trailing token after chained attributes on multi-line attr close (`] @[reducible] junk`)
        //    MUST fail closed at `assemble` instead of swallowing `def h := 2` unnamed!
        let dir9 = tempfile::tempdir().unwrap();
        let lr9 = dir9.path().join("proofs/lean");
        fs::create_dir_all(lr9.join("Pkg/Extraction")).unwrap();
        fs::write(
            lr9.join("Pkg/Extraction/Funs.lean"),
            "namespace pkg\n@[inline\n] @[reducible] junk\ndef h := 2\nend pkg\n",
        )
        .unwrap();
        let err_junk =
            assemble_extraction_from_lean_root(&lr9, "pkg", RuntimeProfile::AeneasCore, false, &[])
                .unwrap_err()
                .to_string();
        assert!(
            err_junk.contains("unexpected trailing content after attribute"),
            "expected illegal trailing attr junk rejection, got: {err_junk}"
        );

        // Chained valid attributes on multi-line close (`] @[reducible] def h := 2`) still work cleanly
        fs::write(
            lr9.join("Pkg/Extraction/Funs.lean"),
            "namespace pkg\n@[inline\n] @[reducible] def h := 2\nend pkg\n",
        )
        .unwrap();
        let (asm9, diags9) =
            assemble_extraction_from_lean_root(&lr9, "pkg", RuntimeProfile::AeneasCore, false, &[])
                .unwrap();
        assert!(diags9.is_empty());
        assert!(asm9.declarations.iter().any(|d| d.lean_fqn == "pkg.h"));

        // 10. Multi-line AND single-line attributes with trailing block comments (`/- ... -/`,
        //     including nested block comments) before next-line decl MUST keep chunking and header
        //     extraction aligned: duplicate FQN rejected in `assemble` AND unique FQN registered!
        let dir10 = tempfile::tempdir().unwrap();
        let lr10 = dir10.path().join("proofs/lean");
        fs::create_dir_all(lr10.join("Pkg/Extraction")).unwrap();

        // (a) Multi-line attr + trailing block comment + duplicate `def f := 2` -> rejected!
        fs::write(
            lr10.join("Pkg/Extraction/Funs.lean"),
            "namespace pkg\ndef f := 1\n@[inline\n] /- note -/\ndef f := 2\nend pkg\n",
        )
        .unwrap();
        let err_ml_cmt_dup = assemble_extraction_from_lean_root(
            &lr10,
            "pkg",
            RuntimeProfile::AeneasCore,
            false,
            &[],
        )
        .unwrap_err()
        .to_string();
        assert!(
            err_ml_cmt_dup.contains("ambiguous duplicate Lean declaration `pkg.f`"),
            "expected duplicate FQN with multi-line attr + block comment, got: {err_ml_cmt_dup}"
        );

        // (b) Multi-line attr + trailing block comment + unique `def h := 2` -> preserved & registered!
        fs::write(
            lr10.join("Pkg/Extraction/Funs.lean"),
            "namespace pkg\ndef f := 1\n@[inline\n] /- note -/\ndef h := 2\nend pkg\n",
        )
        .unwrap();
        let (asm10_ml, diags10_ml) = assemble_extraction_from_lean_root(
            &lr10,
            "pkg",
            RuntimeProfile::AeneasCore,
            false,
            &[],
        )
        .unwrap();
        assert!(diags10_ml.is_empty());
        let fqns10_ml: Vec<&str> = asm10_ml
            .declarations
            .iter()
            .map(|d| d.lean_fqn.as_str())
            .collect();
        assert!(fqns10_ml.contains(&"pkg.f"), "got {fqns10_ml:?}");
        assert!(fqns10_ml.contains(&"pkg.h"), "got {fqns10_ml:?}");

        // (c) Single-line attr + trailing (nested) block comment + duplicate `def f := 2` -> rejected!
        fs::write(
            lr10.join("Pkg/Extraction/Funs.lean"),
            "namespace pkg\ndef f := 1\n@[inline] /- outer /- inner -/ note -/\ndef f := 2\nend pkg\n",
        )
        .unwrap();
        let err_sl_cmt_dup = assemble_extraction_from_lean_root(
            &lr10,
            "pkg",
            RuntimeProfile::AeneasCore,
            false,
            &[],
        )
        .unwrap_err()
        .to_string();
        assert!(
            err_sl_cmt_dup.contains("ambiguous duplicate Lean declaration `pkg.f`"),
            "expected duplicate FQN with single-line attr + block comment, got: {err_sl_cmt_dup}"
        );

        // (d) Single-line attr + trailing block comment + unique `def h := 2` -> preserved & registered!
        fs::write(
            lr10.join("Pkg/Extraction/Funs.lean"),
            "namespace pkg\ndef f := 1\n@[inline] /- note -/\ndef h := 2\nend pkg\n",
        )
        .unwrap();
        let (asm10_sl, diags10_sl) = assemble_extraction_from_lean_root(
            &lr10,
            "pkg",
            RuntimeProfile::AeneasCore,
            false,
            &[],
        )
        .unwrap();
        assert!(diags10_sl.is_empty());
        let fqns10_sl: Vec<&str> = asm10_sl
            .declarations
            .iter()
            .map(|d| d.lean_fqn.as_str())
            .collect();
        assert!(fqns10_sl.contains(&"pkg.f"), "got {fqns10_sl:?}");
        assert!(fqns10_sl.contains(&"pkg.h"), "got {fqns10_sl:?}");

        // 11. Multi-line block comment starting on the declaration keyword line MUST carry over
        //     `comment_depth` into `extract_decl_name` (never mistaking comment text `continued`
        //     for the decl name!): duplicate `pkg.f` rejected both unfiltered and with
        //     `only_defs=["f"]`, and unique `pkg.h` registered accurately!
        let dir11 = tempfile::tempdir().unwrap();
        let lr11 = dir11.path().join("proofs/lean");
        fs::create_dir_all(lr11.join("Pkg/Extraction")).unwrap();

        fs::write(
            lr11.join("Pkg/Extraction/Funs.lean"),
            "namespace pkg\ndef f := 1\n@[inline] def /- note\n  continued -/\n  f := 2\nend pkg\n",
        )
        .unwrap();
        let err_kw_cmt_unfiltered = assemble_extraction_from_lean_root(
            &lr11,
            "pkg",
            RuntimeProfile::AeneasCore,
            false,
            &[],
        )
        .unwrap_err()
        .to_string();
        assert!(
            err_kw_cmt_unfiltered.contains("ambiguous duplicate Lean declaration `pkg.f`"),
            "expected duplicate pkg.f with multi-line comment on keyword line (unfiltered), got: {err_kw_cmt_unfiltered}"
        );
        let err_kw_cmt_filtered = assemble_extraction_from_lean_root(
            &lr11,
            "pkg",
            RuntimeProfile::AeneasCore,
            false,
            &["f".to_string()],
        )
        .unwrap_err()
        .to_string();
        assert!(
            err_kw_cmt_filtered.contains("ambiguous duplicate Lean declaration `pkg.f`"),
            "expected duplicate pkg.f with multi-line comment on keyword line (only_defs=[\"f\"]), got: {err_kw_cmt_filtered}"
        );

        fs::write(
            lr11.join("Pkg/Extraction/Funs.lean"),
            "namespace pkg\ndef f := 1\n@[inline] def /- note\n  continued -/\n  h := 2\nend pkg\n",
        )
        .unwrap();
        let (asm11_ok, diags11_ok) = assemble_extraction_from_lean_root(
            &lr11,
            "pkg",
            RuntimeProfile::AeneasCore,
            false,
            &["h".to_string()],
        )
        .unwrap();
        assert!(diags11_ok.is_empty());
        let fqns11_ok: Vec<&str> = asm11_ok
            .declarations
            .iter()
            .map(|d| d.lean_fqn.as_str())
            .collect();
        assert_eq!(fqns11_ok, vec!["pkg.h"]);

        // 12. UTF-8 non-ASCII Lean identifiers (`def café := 1`, with and without comments) MUST
        //     be preserved intact by `strip_comments_from_line` (`&str` slicing, no byte-to-char
        //     corruption): exact FQN `pkg.café`, accurate `only_defs=["g", "café"]`, and duplicate
        //     `pkg.café` rejected!
        let dir12 = tempfile::tempdir().unwrap();
        let lr12 = dir12.path().join("proofs/lean");
        fs::create_dir_all(lr12.join("Pkg/Extraction")).unwrap();

        fs::write(
            lr12.join("Pkg/Extraction/Funs.lean"),
            "namespace pkg\ndef g := 0\ndef /- 注释 -/ café := 1\nend pkg\n",
        )
        .unwrap();
        let (asm12_ok, diags12_ok) = assemble_extraction_from_lean_root(
            &lr12,
            "pkg",
            RuntimeProfile::AeneasCore,
            false,
            &["g".to_string(), "café".to_string()],
        )
        .unwrap();
        assert!(diags12_ok.is_empty());
        let fqns12_ok: Vec<&str> = asm12_ok
            .declarations
            .iter()
            .map(|d| d.lean_fqn.as_str())
            .collect();
        assert!(fqns12_ok.contains(&"pkg.g"), "got {fqns12_ok:?}");
        assert!(fqns12_ok.contains(&"pkg.café"), "got {fqns12_ok:?}");
        assert_eq!(fqns12_ok.len(), 2);

        fs::write(
            lr12.join("Pkg/Extraction/Funs.lean"),
            "namespace pkg\ndef café := 1\n@[inline] def /- 注释 -/ café := 2\nend pkg\n",
        )
        .unwrap();
        let err_utf8_dup = assemble_extraction_from_lean_root(
            &lr12,
            "pkg",
            RuntimeProfile::AeneasCore,
            false,
            &[],
        )
        .unwrap_err()
        .to_string();
        assert!(
            err_utf8_dup.contains("ambiguous duplicate Lean declaration `pkg.café`"),
            "expected duplicate UTF-8 FQN pkg.café rejection, got: {err_utf8_dup}"
        );
    }

    #[test]
    fn assembly_fails_closed_on_multiline_template_nested_assumptions_unreadable_and_cycles() {
        // 1. Multi-line `axiom\n  ext : Nat` in FunsExternal_Template.lean coexisting with valid Funs.lean
        let dir1 = tempfile::tempdir().unwrap();
        let lr1 = dir1.path().join("proofs/lean");
        fs::create_dir_all(lr1.join("Pkg/Extraction")).unwrap();
        fs::write(
            lr1.join("Pkg/Extraction/Funs.lean"),
            "namespace pkg\ndef ok_fn := 1\nend pkg\n",
        )
        .unwrap();
        fs::write(
            lr1.join("Pkg/Extraction/FunsExternal_Template.lean"),
            "module\n@[extern \"ext\"]\naxiom\n  ext_sym : Nat\n",
        )
        .unwrap();
        let (_asm1, diags1) =
            assemble_extraction_from_lean_root(&lr1, "pkg", RuntimeProfile::AeneasCore, false, &[])
                .unwrap();
        assert_eq!(diags1.len(), 1);
        assert_eq!(
            diags1[0].category,
            crate::diagnostics::RootCauseCategory::MissingExternalDef
        );
        assert_eq!(diags1[0].symbol.as_deref(), Some("ext_sym"));

        // 2. Nested template under Extraction/sub/Extra_Template.lean -> rejected before template filter
        let dir2 = tempfile::tempdir().unwrap();
        let lr2 = dir2.path().join("proofs/lean");
        fs::create_dir_all(lr2.join("Pkg/Extraction/nested")).unwrap();
        fs::write(
            lr2.join("Pkg/Extraction/Funs.lean"),
            "namespace pkg\ndef ok_fn := 1\nend pkg\n",
        )
        .unwrap();
        fs::write(
            lr2.join("Pkg/Extraction/nested/Extra_Template.lean"),
            "opaque\n  nested_hole : Nat\n",
        )
        .unwrap();
        let (_asm2, diags2) =
            assemble_extraction_from_lean_root(&lr2, "pkg", RuntimeProfile::AeneasCore, false, &[])
                .unwrap();
        assert_eq!(diags2.len(), 1);
        assert_eq!(diags2[0].symbol.as_deref(), Some("nested_hole"));

        // 3. Non-fixed filename under Assumptions/CustomExtra.lean -> rejected
        let dir3 = tempfile::tempdir().unwrap();
        let lr3 = dir3.path().join("proofs/lean");
        fs::create_dir_all(lr3.join("Pkg/Extraction")).unwrap();
        fs::create_dir_all(lr3.join("Pkg/Assumptions")).unwrap();
        fs::write(
            lr3.join("Pkg/Extraction/Funs.lean"),
            "namespace pkg\ndef ok_fn := 1\nend pkg\n",
        )
        .unwrap();
        fs::write(
            lr3.join("Pkg/Assumptions/CustomExtra.lean"),
            "noncomputable axiom custom_ext : Nat\n",
        )
        .unwrap();
        let (_asm3, diags3) =
            assemble_extraction_from_lean_root(&lr3, "pkg", RuntimeProfile::AeneasCore, false, &[])
                .unwrap();
        assert_eq!(diags3.len(), 1);
        assert_eq!(diags3[0].symbol.as_deref(), Some("custom_ext"));

        // 4. Unreadable file (chmod 000 on unix) -> Fail-Closed Err (never swallowed!)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir4 = tempfile::tempdir().unwrap();
            let lr4 = dir4.path().join("proofs/lean");
            fs::create_dir_all(lr4.join("Pkg/Extraction")).unwrap();
            fs::write(
                lr4.join("Pkg/Extraction/Funs.lean"),
                "namespace pkg\ndef ok_fn := 1\nend pkg\n",
            )
            .unwrap();
            let unreadable = lr4.join("Pkg/Extraction/FunsExternal_Template.lean");
            fs::write(&unreadable, "axiom secret : Nat\n").unwrap();
            fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
            let res = assemble_extraction_from_lean_root(
                &lr4,
                "pkg",
                RuntimeProfile::AeneasCore,
                false,
                &[],
            );
            // Restore permissions so tempdir cleanup succeeds
            let _ = fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o644));
            assert!(
                res.is_err(),
                "unreadable template file must fail closed instead of being swallowed"
            );
        }

        // 5. Cyclic module dependency A <-> B -> Fail-Closed Err in assemble
        let dir5 = tempfile::tempdir().unwrap();
        let lr5 = dir5.path().join("proofs/lean");
        fs::create_dir_all(lr5.join("Pkg/Extraction")).unwrap();
        fs::write(
            lr5.join("Pkg/Extraction/ModA.lean"),
            "import Pkg.Extraction.ModB\nnamespace pkg\ndef a := 1\nend pkg\n",
        )
        .unwrap();
        fs::write(
            lr5.join("Pkg/Extraction/ModB.lean"),
            "import Pkg.Extraction.ModA\nnamespace pkg\ndef b := 2\nend pkg\n",
        )
        .unwrap();
        let err_cyc =
            assemble_extraction_from_lean_root(&lr5, "pkg", RuntimeProfile::AeneasCore, false, &[])
                .unwrap_err()
                .to_string();
        assert!(
            err_cyc.contains("cyclic Lean module dependency detected"),
            "expected cycle error, got: {err_cyc}"
        );

        // 6. Block comment between `axiom` and identifier (`axiom/-注释-/ext : Nat`) in
        //    FunsExternal_Template.lean coexisting with valid Funs.lean -> Fail-Closed!
        let dir6 = tempfile::tempdir().unwrap();
        let lr6 = dir6.path().join("proofs/lean");
        fs::create_dir_all(lr6.join("Pkg/Extraction")).unwrap();
        fs::write(
            lr6.join("Pkg/Extraction/Funs.lean"),
            "namespace pkg\ndef ok_fn := 1\nend pkg\n",
        )
        .unwrap();
        fs::write(
            lr6.join("Pkg/Extraction/FunsExternal_Template.lean"),
            "module\naxiom/-注释-/ext : Nat\n",
        )
        .unwrap();
        let (_asm6, diags6) =
            assemble_extraction_from_lean_root(&lr6, "pkg", RuntimeProfile::AeneasCore, false, &[])
                .unwrap();
        assert_eq!(diags6.len(), 1);
        assert_eq!(
            diags6[0].category,
            crate::diagnostics::RootCauseCategory::MissingExternalDef
        );
        assert_eq!(diags6[0].symbol.as_deref(), Some("ext"));

        // 7. Inaccessible package dir metadata (`chmod 000` on Pkg so `Pkg/Extraction` stat returns EACCES) -> Err!
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir7 = tempfile::tempdir().unwrap();
            let lr7 = dir7.path().join("proofs/lean");
            let pkg_dir = lr7.join("Pkg");
            fs::create_dir_all(pkg_dir.join("Extraction")).unwrap();
            fs::write(
                pkg_dir.join("Extraction/Funs.lean"),
                "namespace pkg\ndef ok_fn := 1\nend pkg\n",
            )
            .unwrap();
            fs::set_permissions(&pkg_dir, fs::Permissions::from_mode(0o000)).unwrap();
            let res = assemble_extraction_from_lean_root(
                &lr7,
                "pkg",
                RuntimeProfile::AeneasCore,
                false,
                &[],
            );
            let _ = fs::set_permissions(&pkg_dir, fs::Permissions::from_mode(0o755));
            assert!(
                res.is_err(),
                "EACCES on Pkg/Extraction metadata must propagate as Err instead of being swallowed"
            );
        }
    }

    #[test]
    fn build_hax_args_enforces_offline_flag() {
        let cfg = ResolvedVerifyConfig {
            mode: crate::cli::VerificationMode::Critical,
            base_dir: PathBuf::from("."),
            manifest: PathBuf::from("Cargo.toml"),
            package: None,
            features: Vec::new(),
            no_default_features: false,
            cfg: Vec::new(),
            require_lockfile: false,
            include_namespaces: None,
            charon_args: None,
            aeneas_args: None,
            prelude: None,
            helpers: Vec::new(),
            specs: Vec::new(),
            required_theorems: Vec::new(),
            allowed_axioms: BTreeSet::new(),
            keep_trait_impls: false,
            extract_defs: Vec::new(),
            hax_timeout_secs: 60,
            lean_timeout_secs: 60,
            runtime: crate::runtime::ResolvedRuntimeConfig::default(),
            contract: None,
            baseline_contract: None,
            require_baseline: false,
            candidate_config_error: None,
        };
        let args = build_hax_args(&cfg);
        assert_eq!(args.first().map(String::as_str), Some("--offline"));
        assert_eq!(args.get(1).map(String::as_str), Some("hax"));
    }

    #[test]
    fn model_assembly_places_audited_adapter_only_in_aeneas_core_at_root_scope() {
        let adapter = crate::runtime::NATIVE_CLAMP_ADAPTER_LEAN;
        let body = "-- [gp-module: demo.Extraction.Funs]\nnamespace demo\ndef f := 1\nend demo";
        let aeneas_model = assemble_model_lean_with_adapter(
            "import Aeneas\nimport CoreModels\nnamespace demo",
            "demo",
            body,
            &[],
            RuntimeProfile::AeneasCore,
            &[],
            Some(adapter),
        );
        let end_pos = aeneas_model.find("end demo").expect("close prelude ns");
        let adapter_pos = aeneas_model
            .find("CoreModels.core.cmp.Ord.clamp")
            .expect("adapter included");
        let body_pos = aeneas_model.find("-- [gp-module:").expect("body included");
        assert!(end_pos < adapter_pos && adapter_pos < body_pos);

        // MinimalPrelude MUST NEVER include the adapter even if passed Some(...)
        let minimal_model = assemble_model_lean_with_adapter(
            DEFAULT_PRELUDE,
            "demo",
            body,
            &[],
            RuntimeProfile::MinimalPrelude,
            &[],
            Some(adapter),
        );
        assert!(!minimal_model.contains("CoreModels.core.cmp.Ord.clamp"));
        assert!(!minimal_model.contains("GateProbesCompat"));
    }

    fn test_cargo_bin() -> PathBuf {
        PathBuf::from(std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string()))
    }

    fn test_cargo_env() -> BTreeMap<String, String> {
        let mut env = BTreeMap::new();
        for key in [
            "PATH",
            "HOME",
            "RUSTUP_HOME",
            "RUSTUP_TOOLCHAIN",
            "CARGO_HOME",
        ] {
            if let Ok(val) = std::env::var(key) {
                env.insert(key.to_string(), val);
            }
        }
        env
    }

    fn generate_offline_lockfile(ws_root: &Path) {
        let out = std::process::Command::new(test_cargo_bin())
            .args(["generate-lockfile", "--offline"])
            .current_dir(ws_root)
            .output()
            .expect("run cargo generate-lockfile --offline");
        assert!(
            out.status.success(),
            "cargo generate-lockfile failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn g3_workspace_closure_resolves_transitive_deps_build_dep_and_prunes_unused() {
        use crate::workspace::{prepare_isolated_workspace, WorkspaceBuildOptions};

        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path();
        fs::write(
            ws.join("Cargo.toml"),
            r#"[workspace]
members = ["build_helper", "leaf", "sibling", "consumer", "unused_member"]
resolver = "2"

[workspace.package]
version = "0.1.0"
edition = "2021"

[workspace.dependencies]
leaf = { path = "leaf" }
sibling = { path = "sibling" }
build_helper = { path = "build_helper" }
"#,
        )
        .unwrap();
        for name in [
            "build_helper",
            "leaf",
            "sibling",
            "consumer",
            "unused_member",
        ] {
            fs::create_dir_all(ws.join(name).join("src")).unwrap();
        }
        fs::write(
            ws.join("build_helper/Cargo.toml"),
            "[package]\nname = \"build_helper\"\nversion.workspace = true\nedition.workspace = true\n",
        )
        .unwrap();
        fs::write(
            ws.join("build_helper/src/lib.rs"),
            "pub fn emit() { println!(\"cargo::rustc-cfg=from_build\"); }\n",
        )
        .unwrap();
        fs::write(
            ws.join("leaf/Cargo.toml"),
            "[package]\nname = \"leaf\"\nversion.workspace = true\nedition.workspace = true\n[features]\ndefault = []\nextra = []\n",
        )
        .unwrap();
        fs::write(
            ws.join("leaf/src/lib.rs"),
            "pub fn bonus() -> u32 { #[cfg(feature = \"extra\")] { 2 } #[cfg(not(feature = \"extra\"))] { 0 } }\n",
        )
        .unwrap();
        fs::write(
            ws.join("sibling/Cargo.toml"),
            "[package]\nname = \"sibling\"\nversion.workspace = true\nedition.workspace = true\n[features]\ndefault = []\nbonus = [\"leaf/extra\"]\n[dependencies]\nleaf = { workspace = true }\n",
        )
        .unwrap();
        fs::write(
            ws.join("sibling/src/lib.rs"),
            "pub fn is_ready(x: u32, cutoff: u32) -> bool { x + leaf::bonus() >= cutoff }\n",
        )
        .unwrap();
        fs::write(
            ws.join("consumer/Cargo.toml"),
            "[package]\nname = \"consumer\"\nversion.workspace = true\nedition.workspace = true\n[features]\ndefault = [\"orig\"]\norig = []\nenable_bonus = [\"sibling/bonus\"]\n[dependencies]\nsibling = { workspace = true }\n[build-dependencies]\nbuild_helper = { workspace = true }\n",
        )
        .unwrap();
        fs::write(
            ws.join("consumer/build.rs"),
            "fn main() { build_helper::emit(); }\n",
        )
        .unwrap();
        fs::write(
            ws.join("consumer/src/lib.rs"),
            "pub fn consumer_ready(x: u32, cutoff: u32) -> bool { sibling::is_ready(x, cutoff) }\n",
        )
        .unwrap();
        fs::write(
            ws.join("unused_member/Cargo.toml"),
            "[package]\nname = \"unused_member\"\nversion.workspace = true\nedition.workspace = true\n",
        )
        .unwrap();
        fs::write(ws.join("unused_member/src/lib.rs"), "pub fn dead() {}\n").unwrap();

        generate_offline_lockfile(ws);
        let expected_lock_sha = sha256_bytes(&fs::read(ws.join("Cargo.lock")).unwrap());

        let feats = vec!["enable_bonus".to_string()];
        let cfgs = vec!["my_mode".to_string(), "tier=\"pro\"".to_string()];
        let opts = WorkspaceBuildOptions {
            package: Some("consumer"),
            features: &feats,
            no_default_features: true,
            cfg: &cfgs,
            require_lockfile: true,
        };
        let iso = prepare_isolated_workspace(
            &ws.join("Cargo.toml"),
            &opts,
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .expect("workspace closure resolves");

        assert!(iso.is_workspace);
        assert_eq!(iso.crate_name, "consumer");
        assert_eq!(iso.crate_rel_dir, "consumer");
        assert_eq!(
            iso.cargo_lock_sha256.as_deref(),
            Some(expected_lock_sha.as_str())
        );

        let extract_names: Vec<&str> = iso
            .extract_deps
            .iter()
            .map(|p| p.package_name.as_str())
            .collect();
        assert_eq!(extract_names, vec!["leaf", "sibling"]);

        let pkg_names: BTreeSet<&str> = iso
            .packages
            .iter()
            .map(|p| p.package_name.as_str())
            .collect();
        assert!(pkg_names.contains("build_helper"));
        assert!(!pkg_names.contains("unused_member"));
        assert!(!iso.workspace_root.join("unused_member").exists());

        assert_eq!(
            iso.resolved_features_by_pkg.get("leaf"),
            Some(&vec!["default".to_string(), "extra".to_string()])
        );
        assert_eq!(
            iso.resolved_features_by_pkg.get("sibling"),
            Some(&vec!["bonus".to_string(), "default".to_string()])
        );
        assert_eq!(
            iso.resolved_features_by_pkg.get("consumer"),
            Some(&vec!["enable_bonus".to_string()])
        );
        assert!(!iso.target_has_default_feature);
        assert_eq!(
            format_feature_charon_args(
                iso.target_has_default_feature,
                &iso.target_resolved_features
            )
            .as_deref(),
            Some("--rustc-arg='--cfg=feature=\"enable_bonus\"'")
        );

        for expected_key in [
            "Cargo.toml",
            "leaf/Cargo.toml",
            "leaf/src/lib.rs",
            "sibling/Cargo.toml",
            "sibling/src/lib.rs",
            "build_helper/Cargo.toml",
            "build_helper/src/lib.rs",
            "consumer/Cargo.toml",
            "consumer/build.rs",
            "consumer/src/lib.rs",
        ] {
            assert!(
                iso.rust_sources_sha256.contains_key(expected_key),
                "closure digests missing {expected_key}; keys={:?}",
                iso.rust_sources_sha256.keys().collect::<Vec<_>>()
            );
        }
        assert!(!iso
            .rust_sources_sha256
            .contains_key("unused_member/src/lib.rs"));
    }

    #[test]
    fn g3_workspace_rejects_escape_parent_path_and_symlink_with_zero_outside_reads() {
        use crate::workspace::{prepare_isolated_workspace, WorkspaceBuildOptions};
        #[cfg(unix)]
        use std::os::unix::fs::{symlink, PermissionsExt};

        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        let ws = dir.path().join("ws");
        fs::create_dir_all(outside.join("src")).unwrap();
        fs::write(
            outside.join("Cargo.toml"),
            "[package]\nname = \"outside\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            outside.join("src/lib.rs"),
            "pub fn secret() -> u32 { 99 }\n",
        )
        .unwrap();
        fs::write(outside.join("secret.rs"), "pub fn leak() -> u32 { 7 }\n").unwrap();

        // Make outside/Cargo.toml unreadable (chmod 000) to prove zero out-of-workspace reads.
        #[cfg(unix)]
        fs::set_permissions(
            outside.join("Cargo.toml"),
            fs::Permissions::from_mode(0o000),
        )
        .unwrap();

        let opts = WorkspaceBuildOptions {
            require_lockfile: true,
            ..Default::default()
        };

        // 1) Parent path escape (`../outside`) in crate dependencies (even with require_lockfile=true)
        fs::create_dir_all(ws.join("consumer/src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nmembers = [\"consumer\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        fs::write(
            ws.join("consumer/Cargo.toml"),
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\noutside = { path = \"../../outside\" }\n",
        )
        .unwrap();
        fs::write(ws.join("consumer/src/lib.rs"), "pub fn f() -> u32 { 1 }\n").unwrap();
        let err = prepare_isolated_workspace(
            &ws.join("consumer/Cargo.toml"),
            &opts,
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap_err();
        assert_eq!(err.category, RootCauseCategory::WorkspaceBoundaryEscape);

        // 2) `[patch.crates-io]` escape in workspace root
        fs::write(
            ws.join("consumer/Cargo.toml"),
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nmembers = [\"consumer\"]\nresolver = \"2\"\n[patch.crates-io]\nfoo = { path = \"../outside\" }\n",
        )
        .unwrap();
        let err_patch = prepare_isolated_workspace(
            &ws.join("consumer/Cargo.toml"),
            &opts,
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap_err();
        assert_eq!(
            err_patch.category,
            RootCauseCategory::WorkspaceBoundaryEscape
        );

        // 3) Symlink inside crate src/ pointing outside workspace
        fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nmembers = [\"consumer\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            symlink(outside.join("secret.rs"), ws.join("consumer/src/leak.rs")).unwrap();
            let err_sym = prepare_isolated_workspace(
                &ws.join("consumer/Cargo.toml"),
                &opts,
                &test_cargo_bin(),
                &test_cargo_env(),
            )
            .unwrap_err();
            assert_eq!(err_sym.category, RootCauseCategory::WorkspaceBoundaryEscape);
            fs::remove_file(ws.join("consumer/src/leak.rs")).unwrap();

            // 4) Symlinked Cargo.lock pointing outside workspace
            fs::write(outside.join("fake.lock"), "version = 4\n").unwrap();
            symlink(outside.join("fake.lock"), ws.join("Cargo.lock")).unwrap();
            let err_lock_sym = prepare_isolated_workspace(
                &ws.join("consumer/Cargo.toml"),
                &opts,
                &test_cargo_bin(),
                &test_cargo_env(),
            )
            .unwrap_err();
            assert_eq!(
                err_lock_sym.category,
                RootCauseCategory::WorkspaceBoundaryEscape
            );
            fs::remove_file(ws.join("Cargo.lock")).unwrap();

            fs::set_permissions(
                outside.join("Cargo.toml"),
                fs::Permissions::from_mode(0o644),
            )
            .unwrap();
        }
    }

    #[test]
    fn g3_workspace_rejects_missing_dep_lock_mismatch_and_unsupported_dep_or_flags() {
        use crate::workspace::{prepare_isolated_workspace, WorkspaceBuildOptions};

        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        fs::create_dir_all(ws.join("consumer/src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nmembers = [\"consumer\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        fs::write(ws.join("consumer/src/lib.rs"), "pub fn f() -> u32 { 1 }\n").unwrap();

        // 1) Missing sibling path dependency
        fs::write(
            ws.join("consumer/Cargo.toml"),
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nghost = { path = \"../ghost\" }\n",
        )
        .unwrap();
        let err_missing = prepare_isolated_workspace(
            &ws.join("consumer/Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap_err();
        assert_eq!(
            err_missing.category,
            RootCauseCategory::MissingWorkspaceDependency
        );

        // 2) Unsupported git dependency
        fs::write(
            ws.join("consumer/Cargo.toml"),
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nremote = { git = \"https://example.invalid/repo.git\" }\n",
        )
        .unwrap();
        let err_git = prepare_isolated_workspace(
            &ws.join("consumer/Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap_err();
        assert_eq!(err_git.category, RootCauseCategory::UnsupportedDependency);

        // 3) Offline-unavailable registry dependency
        fs::write(
            ws.join("consumer/Cargo.toml"),
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nnonexistent_gateprobes_dep_xyz = \"99.99.99\"\n",
        )
        .unwrap();
        let err_reg = prepare_isolated_workspace(
            &ws.join("consumer/Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap_err();
        assert_eq!(err_reg.category, RootCauseCategory::UnsupportedDependency);

        // 4) Missing Cargo.lock when require_lockfile = true
        fs::write(
            ws.join("consumer/Cargo.toml"),
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let err_req_lock = prepare_isolated_workspace(
            &ws.join("consumer/Cargo.toml"),
            &WorkspaceBuildOptions {
                require_lockfile: true,
                ..Default::default()
            },
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap_err();
        assert_eq!(err_req_lock.category, RootCauseCategory::LockfileError);

        // 5) Lockfile mismatch (Cargo.lock has version 0.1.0, Cargo.toml bumped to 0.2.0)
        generate_offline_lockfile(&ws);
        fs::write(
            ws.join("consumer/Cargo.toml"),
            "[package]\nname = \"consumer\"\nversion = \"0.2.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let err_lock_mismatch = prepare_isolated_workspace(
            &ws.join("consumer/Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap_err();
        assert_eq!(err_lock_mismatch.category, RootCauseCategory::LockfileError);

        // 6) Unknown feature rejected cleanly
        fs::write(
            ws.join("consumer/Cargo.toml"),
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let bad_feats = vec!["nonexistent_feature".to_string()];
        let err_feat = prepare_isolated_workspace(
            &ws.join("consumer/Cargo.toml"),
            &WorkspaceBuildOptions {
                features: &bad_feats,
                ..Default::default()
            },
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap_err();
        assert_eq!(
            err_feat.category,
            RootCauseCategory::UnsupportedFeatureOrCfg
        );

        // 7) Forbidden/invalid cfg flags rejected before touching Cargo
        for bad_cfg in ["test", "hax", "--evil", "feature=\"x\"", "tier=unquoted"] {
            let cfgs = vec![bad_cfg.to_string()];
            let err_cfg = prepare_isolated_workspace(
                &ws.join("consumer/Cargo.toml"),
                &WorkspaceBuildOptions {
                    cfg: &cfgs,
                    ..Default::default()
                },
                &test_cargo_bin(),
                &test_cargo_env(),
            )
            .unwrap_err();
            assert_eq!(
                err_cfg.category,
                RootCauseCategory::UnsupportedFeatureOrCfg,
                "cfg `{bad_cfg}` should fail closed"
            );
        }

        // 8) Lockless zero-dep standalone crate (fq904 compatibility): does NOT write Cargo.lock
        let solo = dir.path().join("solo");
        fs::create_dir_all(solo.join("src")).unwrap();
        fs::write(
            solo.join("Cargo.toml"),
            "[package]\nname = \"solo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(solo.join("src/lib.rs"), "pub fn id(x: u32) -> u32 { x }\n").unwrap();
        let solo_iso = prepare_isolated_workspace(
            &solo.join("Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .expect("lockless zero-dep standalone crate must succeed");
        assert!(
            !solo.join("Cargo.lock").exists(),
            "source dir must remain untouched"
        );
        assert!(solo_iso.cargo_lock_sha256.is_none());
        assert!(!solo_iso.is_workspace);
    }

    #[test]
    fn workspace_precheck_blocks_before_first_read_nonvirtual_root_exclude_patch_and_mod_path() {
        use crate::workspace::{
            prepare_isolated_workspace, safe_manifest_sha256, WorkspaceBuildOptions,
        };
        #[cfg(unix)]
        use std::os::unix::fs::{symlink, PermissionsExt};

        let dir = tempfile::tempdir().unwrap();

        // 1) Manifest itself is a symlink to an external chmod-000 file: blocked BEFORE reading
        #[cfg(unix)]
        {
            let outside_dir = dir.path().join("outside_secret");
            fs::create_dir_all(&outside_dir).unwrap();
            let outside_toml = outside_dir.join("Cargo.toml");
            fs::write(
                &outside_toml,
                "[package]\nname = \"secret\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .unwrap();
            fs::set_permissions(&outside_toml, fs::Permissions::from_mode(0o000)).unwrap();

            let link_ws = dir.path().join("link_manifest_ws");
            fs::create_dir_all(&link_ws).unwrap();
            symlink(&outside_toml, link_ws.join("Cargo.toml")).unwrap();

            let sha_err = safe_manifest_sha256(&link_ws.join("Cargo.toml")).unwrap_err();
            assert_eq!(sha_err.category, RootCauseCategory::WorkspaceBoundaryEscape);
            let prep_err = prepare_isolated_workspace(
                &link_ws.join("Cargo.toml"),
                &WorkspaceBuildOptions::default(),
                &test_cargo_bin(),
                &test_cargo_env(),
            )
            .unwrap_err();
            assert_eq!(
                prep_err.category,
                RootCauseCategory::WorkspaceBoundaryEscape
            );

            // Virtual root selecting by --package where another member's Cargo.toml is an escaping symlink
            let vws = dir.path().join("virtual_symlink_member");
            fs::create_dir_all(vws.join("a_bad")).unwrap();
            fs::create_dir_all(vws.join("z_good/src")).unwrap();
            fs::write(
                vws.join("Cargo.toml"),
                "[workspace]\nmembers = [\"a_bad\", \"z_good\"]\nresolver = \"2\"\n",
            )
            .unwrap();
            symlink(&outside_toml, vws.join("a_bad/Cargo.toml")).unwrap();
            fs::write(
                vws.join("z_good/Cargo.toml"),
                "[package]\nname = \"z_good\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .unwrap();
            fs::write(vws.join("z_good/src/lib.rs"), "pub fn ok() -> u32 { 1 }\n").unwrap();
            let v_err = prepare_isolated_workspace(
                &vws.join("Cargo.toml"),
                &WorkspaceBuildOptions {
                    package: Some("z_good"),
                    ..Default::default()
                },
                &test_cargo_bin(),
                &test_cargo_env(),
            )
            .unwrap_err();
            assert_eq!(v_err.category, RootCauseCategory::WorkspaceBoundaryEscape);

            fs::set_permissions(&outside_toml, fs::Permissions::from_mode(0o644)).unwrap();
        }

        // 2) [workspace].exclude escaping workspace root rejected
        let ex_ws = dir.path().join("exclude_escape");
        fs::create_dir_all(ex_ws.join("member/src")).unwrap();
        fs::write(
            ex_ws.join("Cargo.toml"),
            "[workspace]\nmembers = [\"member\"]\nexclude = [\"../outside\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        fs::write(
            ex_ws.join("member/Cargo.toml"),
            "[package]\nname = \"member\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(ex_ws.join("member/src/lib.rs"), "pub fn f() -> u32 { 1 }\n").unwrap();
        let ex_err = prepare_isolated_workspace(
            &ex_ws.join("member/Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap_err();
        assert_eq!(ex_err.category, RootCauseCategory::WorkspaceBoundaryEscape);

        // 3) Non-virtual root ([package] + [workspace]) with target = sub-member still prechecks root package
        let nv_ws = dir.path().join("nonvirtual_root_escape");
        fs::create_dir_all(nv_ws.join("src")).unwrap();
        fs::create_dir_all(nv_ws.join("sub/src")).unwrap();
        fs::write(
            nv_ws.join("Cargo.toml"),
            "[package]\nname = \"root_pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\next = { path = \"../outside\" }\n\
             [workspace]\nmembers = [\"sub\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        fs::write(nv_ws.join("src/lib.rs"), "pub fn r() -> u32 { 0 }\n").unwrap();
        fs::write(
            nv_ws.join("sub/Cargo.toml"),
            "[package]\nname = \"sub\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(nv_ws.join("sub/src/lib.rs"), "pub fn s() -> u32 { 1 }\n").unwrap();
        let nv_err = prepare_isolated_workspace(
            &nv_ws.join("sub/Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap_err();
        assert_eq!(nv_err.category, RootCauseCategory::WorkspaceBoundaryEscape);

        // 4) [patch] pointing to an internal crate whose own manifest escapes workspace root
        let p_ws = dir.path().join("patch_transitive_escape");
        fs::create_dir_all(p_ws.join("app/src")).unwrap();
        fs::create_dir_all(p_ws.join("patched/src")).unwrap();
        fs::write(
            p_ws.join("Cargo.toml"),
            "[workspace]\nmembers = [\"app\"]\nresolver = \"2\"\n\
             [patch.crates-io]\nfake = { path = \"patched\" }\n",
        )
        .unwrap();
        fs::write(
            p_ws.join("app/Cargo.toml"),
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(p_ws.join("app/src/lib.rs"), "pub fn a() -> u32 { 1 }\n").unwrap();
        fs::write(
            p_ws.join("patched/Cargo.toml"),
            "[package]\nname = \"fake\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\nesc = { path = \"../../outside\" }\n",
        )
        .unwrap();
        fs::write(p_ws.join("patched/src/lib.rs"), "pub fn p() -> u32 { 1 }\n").unwrap();
        let p_err = prepare_isolated_workspace(
            &p_ws.join("app/Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap_err();
        assert_eq!(p_err.category, RootCauseCategory::WorkspaceBoundaryEscape);

        // 5) #[path = "..."] escape blocked in workspace precheck BEFORE cargo metadata/extraction
        let mp_ws = dir.path().join("mod_path_escape");
        fs::create_dir_all(mp_ws.join("src")).unwrap();
        fs::write(
            dir.path().join("escape_target.rs"),
            "pub fn leak() -> u32 { 9 }\n",
        )
        .unwrap();
        fs::write(
            mp_ws.join("Cargo.toml"),
            "[package]\nname = \"mp\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            mp_ws.join("src/lib.rs"),
            "#[path = \"../../escape_target.rs\"]\nmod leak;\npub fn f() -> u32 { leak::leak() }\n",
        )
        .unwrap();
        let mp_err = prepare_isolated_workspace(
            &mp_ws.join("Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap_err();
        assert_eq!(mp_err.category, RootCauseCategory::WorkspaceBoundaryEscape);
    }

    #[test]
    fn workspace_precheck_terminates_on_cycle_and_scans_diamond_leaf_once() {
        use crate::workspace::{
            precheck_workspace_reachable_scan_counts, prepare_isolated_workspace,
            WorkspaceBuildOptions,
        };

        let dir = tempfile::tempdir().unwrap();

        // 1) Cycle A -> B -> A terminates immediately with WorkspaceResolutionError
        let cyc = dir.path().join("cycle_ws");
        fs::create_dir_all(cyc.join("a/src")).unwrap();
        fs::create_dir_all(cyc.join("b/src")).unwrap();
        fs::write(
            cyc.join("Cargo.toml"),
            "[workspace]\nmembers = [\"a\", \"b\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        fs::write(
            cyc.join("a/Cargo.toml"),
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\nb = { path = \"../b\" }\n",
        )
        .unwrap();
        fs::write(cyc.join("a/src/lib.rs"), "pub fn fa() -> u32 { b::fb() }\n").unwrap();
        fs::write(
            cyc.join("b/Cargo.toml"),
            "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\na = { path = \"../a\" }\n",
        )
        .unwrap();
        fs::write(cyc.join("b/src/lib.rs"), "pub fn fb() -> u32 { a::fa() }\n").unwrap();

        let cyc_err = prepare_isolated_workspace(
            &cyc.join("a/Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap_err();
        assert_eq!(
            cyc_err.category,
            RootCauseCategory::WorkspaceResolutionError
        );
        assert!(
            cyc_err.message.contains("cyclic workspace path dependency"),
            "unexpected cycle message: {}",
            cyc_err.message
        );

        // 2) Diamond A -> {B, C} -> D passes and scans D as reachable exactly once
        let dia = dir.path().join("diamond_ws");
        for m in ["a", "b", "c", "d"] {
            fs::create_dir_all(dia.join(m).join("src")).unwrap();
        }
        fs::write(
            dia.join("Cargo.toml"),
            "[workspace]\nmembers = [\"a\", \"b\", \"c\", \"d\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        fs::write(
            dia.join("a/Cargo.toml"),
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\nb = { path = \"../b\" }\nc = { path = \"../c\" }\n",
        )
        .unwrap();
        fs::write(
            dia.join("a/src/lib.rs"),
            "pub fn fa(x: u32) -> u32 { b::fb(x) + c::fc(x) }\n",
        )
        .unwrap();
        fs::write(
            dia.join("b/Cargo.toml"),
            "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\nd = { path = \"../d\" }\n",
        )
        .unwrap();
        fs::write(
            dia.join("b/src/lib.rs"),
            "pub fn fb(x: u32) -> u32 { d::fd(x) }\n",
        )
        .unwrap();
        fs::write(
            dia.join("c/Cargo.toml"),
            "[package]\nname = \"c\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\nd = { path = \"../d\" }\n",
        )
        .unwrap();
        fs::write(
            dia.join("c/src/lib.rs"),
            "pub fn fc(x: u32) -> u32 { d::fd(x) }\n",
        )
        .unwrap();
        fs::write(
            dia.join("d/Cargo.toml"),
            "[package]\nname = \"d\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(dia.join("d/src/lib.rs"), "pub fn fd(x: u32) -> u32 { x }\n").unwrap();

        let counts =
            precheck_workspace_reachable_scan_counts(&dia.join("a/Cargo.toml"), None).unwrap();
        let d_canon = fs::canonicalize(dia.join("d/Cargo.toml")).unwrap();
        assert_eq!(
            counts.get(&d_canon).copied(),
            Some(1),
            "diamond leaf must be scanned as reachable exactly once: {counts:?}"
        );
        let iso = prepare_isolated_workspace(
            &dia.join("a/Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap();
        let dep_names: Vec<&str> = iso
            .extract_deps
            .iter()
            .map(|p| p.package_name.as_str())
            .collect();
        assert_eq!(
            dep_names[0], "d",
            "leaf d must precede b and c: {dep_names:?}"
        );
        assert_eq!(dep_names.len(), 3);
    }

    #[test]
    fn workspace_rejects_divergent_normal_and_build_dep_features_on_shared_pkg() {
        use crate::workspace::{prepare_isolated_workspace, WorkspaceBuildOptions};

        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("shared_feat_ws");
        fs::create_dir_all(ws.join("consumer/src")).unwrap();
        fs::create_dir_all(ws.join("leaf/src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nmembers = [\"consumer\", \"leaf\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        fs::write(
            ws.join("leaf/Cargo.toml"),
            "[package]\nname = \"leaf\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [features]\ndefault = []\nextra = []\n",
        )
        .unwrap();
        fs::write(
            ws.join("leaf/src/lib.rs"),
            "#[cfg(feature = \"extra\")]\npub fn val() -> u32 { 99 }\n\
             #[cfg(not(feature = \"extra\"))]\npub fn val() -> u32 { 1 }\n",
        )
        .unwrap();
        fs::write(
            ws.join("consumer/Cargo.toml"),
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\nleaf = { path = \"../leaf\", default-features = false }\n\
             [build-dependencies]\nleaf = { path = \"../leaf\", features = [\"extra\"] }\n",
        )
        .unwrap();
        fs::write(
            ws.join("consumer/build.rs"),
            "fn main() { let _ = leaf::val(); }\n",
        )
        .unwrap();
        fs::write(
            ws.join("consumer/src/lib.rs"),
            "pub fn f() -> u32 { leaf::val() }\n",
        )
        .unwrap();

        let err = prepare_isolated_workspace(
            &ws.join("consumer/Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap_err();
        assert_eq!(err.category, RootCauseCategory::UnsupportedFeatureOrCfg);
        assert!(
            err.message
                .contains("divergent features on shared normal/build dependency `leaf`"),
            "unexpected error: {}",
            err.message
        );

        // Positive control: identical features on normal + build dep succeeds
        fs::write(
            ws.join("consumer/Cargo.toml"),
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\nleaf = { path = \"../leaf\", default-features = false, features = [\"extra\"] }\n\
             [build-dependencies]\nleaf = { path = \"../leaf\", default-features = false, features = [\"extra\"] }\n",
        )
        .unwrap();
        let ok = prepare_isolated_workspace(
            &ws.join("consumer/Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap();
        assert_eq!(
            ok.resolved_features_by_pkg["leaf"],
            vec!["extra".to_string()]
        );
    }

    #[test]
    fn workspace_custom_build_script_under_proofs_affects_closure_digest_and_rejects_excluded() {
        use crate::workspace::{prepare_isolated_workspace, WorkspaceBuildOptions};
        use sha2::{Digest, Sha256};

        let compute_closure_sha = |m: &BTreeMap<String, String>| -> String {
            let mut h = Sha256::new();
            for (k, v) in m {
                h.update(k.as_bytes());
                h.update(b"=");
                h.update(v.as_bytes());
                h.update(b"\n");
            }
            format!("{:x}", h.finalize())
        };

        let dir = tempfile::tempdir().unwrap();
        let pkg = dir.path().join("custom_build_pkg");
        fs::create_dir_all(pkg.join("src")).unwrap();
        fs::create_dir_all(pkg.join("proofs")).unwrap();
        fs::write(
            pkg.join("Cargo.toml"),
            "[package]\nname = \"cb\"\nversion = \"0.1.0\"\nedition = \"2021\"\nbuild = \"proofs/build.rs\"\n",
        )
        .unwrap();
        fs::write(pkg.join("src/lib.rs"), "pub fn f() -> u32 { 1 }\n").unwrap();
        fs::write(pkg.join("proofs/build.rs"), "fn main() {}\n").unwrap();

        let iso1 = prepare_isolated_workspace(
            &pkg.join("Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap();
        assert!(
            iso1.rust_sources_sha256.contains_key("proofs/build.rs"),
            "custom build script under proofs/ must be hashed: {:?}",
            iso1.rust_sources_sha256
        );
        let sha1 = compute_closure_sha(&iso1.rust_sources_sha256);

        // Mutate ONLY proofs/build.rs -> closure digest MUST change
        fs::write(
            pkg.join("proofs/build.rs"),
            "fn main() { println!(\"cargo:rustc-cfg=changed\"); }\n",
        )
        .unwrap();
        let iso2 = prepare_isolated_workspace(
            &pkg.join("Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap();
        let sha2 = compute_closure_sha(&iso2.rust_sources_sha256);
        assert_ne!(
            sha1, sha2,
            "mutating package.build = \"proofs/build.rs\" must change closure digest"
        );

        // Placing package.build inside excluded proofs/lean/ must fail closed
        fs::create_dir_all(pkg.join("proofs/lean")).unwrap();
        fs::write(pkg.join("proofs/lean/build.rs"), "fn main() {}\n").unwrap();
        fs::write(
            pkg.join("Cargo.toml"),
            "[package]\nname = \"cb\"\nversion = \"0.1.0\"\nedition = \"2021\"\nbuild = \"proofs/lean/build.rs\"\n",
        )
        .unwrap();
        let excl_err = prepare_isolated_workspace(
            &pkg.join("Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap_err();
        assert_eq!(
            excl_err.category,
            RootCauseCategory::WorkspaceBoundaryEscape
        );
    }

    #[test]
    fn workspace_nested_cfg_attr_tracks_inc_digest_blocks_escape_and_rejects_malformed() {
        use crate::workspace::{prepare_isolated_workspace, WorkspaceBuildOptions};
        use sha2::{Digest, Sha256};

        let compute_closure_sha = |m: &BTreeMap<String, String>| -> String {
            let mut h = Sha256::new();
            for (k, v) in m {
                h.update(k.as_bytes());
                h.update(b"=");
                h.update(v.as_bytes());
                h.update(b"\n");
            }
            format!("{:x}", h.finalize())
        };

        let dir = tempfile::tempdir().unwrap();
        let pkg = dir.path().join("nested_cfg_attr_pkg");
        fs::create_dir_all(pkg.join("src")).unwrap();
        fs::create_dir_all(pkg.join("proofs")).unwrap();
        fs::write(
            pkg.join("Cargo.toml"),
            "[package]\nname = \"ncfg\"\nversion = \"0.1.0\"\nedition = \"2021\"\nbuild = \"proofs/build.rs\"\n",
        )
        .unwrap();
        fs::write(pkg.join("src/lib.rs"), "pub fn f() -> u32 { 1 }\n").unwrap();
        fs::write(
            pkg.join("proofs/build.rs"),
            "#[cfg_attr(all(), cfg_attr(all(), path = \"settings.inc\"))]\nmod settings;\nfn main() { settings::emit(); }\n",
        )
        .unwrap();
        fs::write(
            pkg.join("proofs/settings.inc"),
            "pub fn emit() { println!(\"cargo::rustc-cfg=v1\"); }\n",
        )
        .unwrap();

        let iso1 = prepare_isolated_workspace(
            &pkg.join("Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap();
        assert!(
            iso1.rust_sources_sha256.contains_key("proofs/settings.inc"),
            "nested cfg_attr path target proofs/settings.inc must be hashed: {:?}",
            iso1.rust_sources_sha256
        );
        let sha1 = compute_closure_sha(&iso1.rust_sources_sha256);

        fs::write(
            pkg.join("proofs/settings.inc"),
            "pub fn emit() { println!(\"cargo::rustc-cfg=v2\"); }\n",
        )
        .unwrap();
        let iso2 = prepare_isolated_workspace(
            &pkg.join("Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap();
        let sha2 = compute_closure_sha(&iso2.rust_sources_sha256);
        assert_ne!(
            sha1, sha2,
            "mutating proofs/settings.inc referenced via nested cfg_attr must change closure digest"
        );

        // Nested cfg_attr escape must be rejected fail-closed before cargo metadata/extraction
        fs::write(dir.path().join("outside.inc"), "pub fn emit() {}\n").unwrap();
        fs::write(
            pkg.join("proofs/build.rs"),
            "#[cfg_attr(all(), cfg_attr(all(), path = \"../../outside.inc\"))]\nmod settings;\nfn main() { settings::emit(); }\n",
        )
        .unwrap();
        let esc_err = prepare_isolated_workspace(
            &pkg.join("Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap_err();
        assert_eq!(esc_err.category, RootCauseCategory::WorkspaceBoundaryEscape);

        // Malformed/unparseable cfg_attr on mod must fail closed (never silently Ok)
        fs::write(
            pkg.join("proofs/build.rs"),
            "#[cfg_attr(all(), path = concat!(\"a\", \"b\"))]\nmod settings;\nfn main() {}\n",
        )
        .unwrap();
        let bad_err = prepare_isolated_workspace(
            &pkg.join("Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap_err();
        assert_eq!(bad_err.category, RootCauseCategory::WorkspaceBoundaryEscape);
    }

    #[test]
    fn workspace_renamed_ws_dep_and_transitive_target_cfg_and_optional_strong_forward() {
        use crate::workspace::{prepare_isolated_workspace, WorkspaceBuildOptions};

        let dir = tempfile::tempdir().unwrap();

        // 1) Item B: Workspace-inherited renamed dependency `alt = { package = "leaf", path = "leaf" }`
        let ren = dir.path().join("renamed_ws_dep");
        fs::create_dir_all(ren.join("consumer/src")).unwrap();
        fs::create_dir_all(ren.join("leaf/src")).unwrap();
        fs::write(
            ren.join("Cargo.toml"),
            "[workspace]\nmembers = [\"consumer\", \"leaf\"]\nresolver = \"2\"\n\
             [workspace.dependencies]\nalt = { package = \"leaf\", path = \"leaf\", default-features = false }\n",
        )
        .unwrap();
        fs::write(
            ren.join("leaf/Cargo.toml"),
            "[package]\nname = \"leaf\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [features]\ndefault = []\nextra = []\n",
        )
        .unwrap();
        fs::write(
            ren.join("leaf/src/lib.rs"),
            "#[cfg(feature = \"extra\")]\npub fn val() -> u32 { 99 }\n\
             #[cfg(not(feature = \"extra\"))]\npub fn val() -> u32 { 1 }\n",
        )
        .unwrap();
        fs::write(
            ren.join("consumer/Cargo.toml"),
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\nalt.workspace = true\n\
             [build-dependencies]\nalt = { workspace = true, features = [\"extra\"] }\n",
        )
        .unwrap();
        fs::write(
            ren.join("consumer/build.rs"),
            "fn main() { let _ = alt::val(); }\n",
        )
        .unwrap();
        fs::write(
            ren.join("consumer/src/lib.rs"),
            "pub fn f() -> u32 { alt::val() }\n",
        )
        .unwrap();

        let ren_err = prepare_isolated_workspace(
            &ren.join("consumer/Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap_err();
        assert_eq!(ren_err.category, RootCauseCategory::UnsupportedFeatureOrCfg);
        assert!(
            ren_err
                .message
                .contains("divergent features on shared normal/build dependency `leaf`"),
            "unexpected error: {}",
            ren_err.message
        );

        // Positive control for Item B: identical feature sets on renamed workspace dep succeed
        fs::write(
            ren.join("consumer/Cargo.toml"),
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\nalt = { workspace = true, features = [\"extra\"] }\n\
             [build-dependencies]\nalt = { workspace = true, features = [\"extra\"] }\n",
        )
        .unwrap();
        let ren_ok = prepare_isolated_workspace(
            &ren.join("consumer/Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap();
        assert_eq!(
            ren_ok.resolved_features_by_pkg["leaf"],
            vec!["extra".to_string()]
        );

        // 2) Item C: Target-conditional dep `consumer -> [target.unix] mid -> leaf(extra)` vs `build-dep leaf()`
        let tcfg = dir.path().join("target_cfg_transitive_shared");
        for m in ["consumer", "mid", "leaf"] {
            fs::create_dir_all(tcfg.join(m).join("src")).unwrap();
        }
        fs::write(
            tcfg.join("Cargo.toml"),
            "[workspace]\nmembers = [\"consumer\", \"mid\", \"leaf\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        fs::write(
            tcfg.join("leaf/Cargo.toml"),
            "[package]\nname = \"leaf\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [features]\ndefault = []\nextra = []\n",
        )
        .unwrap();
        fs::write(
            tcfg.join("leaf/src/lib.rs"),
            "#[cfg(feature = \"extra\")]\npub fn val() -> u32 { 99 }\n\
             #[cfg(not(feature = \"extra\"))]\npub fn val() -> u32 { 1 }\n",
        )
        .unwrap();
        fs::write(
            tcfg.join("mid/Cargo.toml"),
            "[package]\nname = \"mid\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\nleaf = { path = \"../leaf\", default-features = false, features = [\"extra\"] }\n",
        )
        .unwrap();
        fs::write(
            tcfg.join("mid/src/lib.rs"),
            "pub fn m() -> u32 { leaf::val() }\n",
        )
        .unwrap();
        fs::write(
            tcfg.join("consumer/Cargo.toml"),
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [target.'cfg(unix)'.dependencies]\nmid = { path = \"../mid\" }\n\
             [build-dependencies]\nleaf = { path = \"../leaf\", default-features = false }\n",
        )
        .unwrap();
        fs::write(
            tcfg.join("consumer/build.rs"),
            "fn main() { let _ = leaf::val(); }\n",
        )
        .unwrap();
        fs::write(
            tcfg.join("consumer/src/lib.rs"),
            "pub fn f() -> u32 { mid::m() }\n",
        )
        .unwrap();

        let tcfg_err = prepare_isolated_workspace(
            &tcfg.join("consumer/Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap_err();
        assert_eq!(
            tcfg_err.category,
            RootCauseCategory::UnsupportedFeatureOrCfg
        );

        // 3) Item D: Optional dep strong forwarding (`bonus = ["leaf/extra"]`) vs `dep:leaf` vs weak `leaf?/extra`
        let opt = dir.path().join("opt_strong_fwd");
        fs::create_dir_all(opt.join("consumer/src")).unwrap();
        fs::create_dir_all(opt.join("leaf/src")).unwrap();
        fs::write(
            opt.join("Cargo.toml"),
            "[workspace]\nmembers = [\"consumer\", \"leaf\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        fs::write(
            opt.join("leaf/Cargo.toml"),
            "[package]\nname = \"leaf\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [features]\ndefault = []\nextra = []\n",
        )
        .unwrap();
        fs::write(
            opt.join("leaf/src/lib.rs"),
            "#[cfg(feature = \"extra\")]\npub fn val() -> u32 { 10 }\n\
             #[cfg(not(feature = \"extra\"))]\npub fn val() -> u32 { 1 }\n",
        )
        .unwrap();
        fs::write(
            opt.join("consumer/Cargo.toml"),
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\nleaf = { path = \"../leaf\", optional = true, default-features = false }\n\
             [features]\ndefault = [\"bonus\"]\nbonus = [\"leaf/extra\"]\n",
        )
        .unwrap();
        fs::write(
            opt.join("consumer/src/lib.rs"),
            "pub fn f() -> u32 { #[cfg(feature = \"leaf\")] { leaf::val() + 5 } #[cfg(not(feature = \"leaf\"))] { 0 } }\n",
        )
        .unwrap();
        let opt_strong = prepare_isolated_workspace(
            &opt.join("consumer/Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap();
        assert!(
            opt_strong
                .target_resolved_features
                .contains(&"leaf".to_string()),
            "strong forwarding `leaf/extra` must retain implicit feature `leaf`: {:?}",
            opt_strong.target_resolved_features
        );
        assert_eq!(
            opt_strong.resolved_features_by_pkg["leaf"],
            vec!["extra".to_string()]
        );

        // `dep:leaf` suppression + weak `leaf?/extra`: leaf dep enabled, implicit `leaf` feature suppressed
        fs::write(
            opt.join("consumer/Cargo.toml"),
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\nleaf = { path = \"../leaf\", optional = true, default-features = false }\n\
             [features]\ndefault = [\"bonus\"]\nbonus = [\"dep:leaf\", \"leaf?/extra\"]\n",
        )
        .unwrap();
        let opt_suppressed = prepare_isolated_workspace(
            &opt.join("consumer/Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap();
        assert!(
            !opt_suppressed
                .target_resolved_features
                .contains(&"leaf".to_string()),
            "`dep:leaf` must suppress implicit feature `leaf`: {:?}",
            opt_suppressed.target_resolved_features
        );
        assert_eq!(
            opt_suppressed.resolved_features_by_pkg["leaf"],
            vec!["extra".to_string()]
        );

        // Weak-only `leaf?/extra` without enabling `leaf`: leaf not enabled, implicit `leaf` feature absent
        fs::write(
            opt.join("consumer/Cargo.toml"),
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\nleaf = { path = \"../leaf\", optional = true, default-features = false }\n\
             [features]\ndefault = [\"bonus\"]\nbonus = [\"leaf?/extra\"]\n",
        )
        .unwrap();
        let opt_weak = prepare_isolated_workspace(
            &opt.join("consumer/Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap();
        assert!(
            !opt_weak
                .target_resolved_features
                .contains(&"leaf".to_string()),
            "weak `leaf?/extra` alone must not activate `leaf`: {:?}",
            opt_weak.target_resolved_features
        );
        assert!(!opt_weak.resolved_features_by_pkg.contains_key("leaf"));
    }

    #[test]
    fn workspace_mod_dir_resolution_and_nested_block_cfg_attr() {
        use crate::workspace::{prepare_isolated_workspace, WorkspaceBuildOptions};

        let dir = tempfile::tempdir().unwrap();
        let pkg = dir.path().join("mod_paths_pkg");
        fs::create_dir_all(pkg.join("src/b/inner")).unwrap();
        fs::create_dir_all(pkg.join("proofs/settings")).unwrap();
        fs::create_dir_all(pkg.join("proofs/alt")).unwrap();
        fs::write(
            pkg.join("Cargo.toml"),
            "[package]\nname = \"mod_paths_pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             build = \"proofs/build.rs\"\n",
        )
        .unwrap();
        // (1a) Inline mod with conditional cfg_attr(any(), ...) must keep default `proofs/settings`
        // (1c) Nested block `{ #[cfg_attr(all(), path = "nested.inc")] mod nested; }` inside fn main
        fs::write(
            pkg.join("proofs/build.rs"),
            "#[cfg_attr(any(), cfg_attr(all(), path = \"alt\"))]\n\
             mod settings {\n\
                 #[path = \"settings.inc\"]\n\
                 pub mod data;\n\
             }\n\
             fn main() {\n\
                 settings::data::emit();\n\
                 {\n\
                     #[cfg_attr(all(), path = \"nested.inc\")]\n\
                     mod nested;\n\
                     nested::emit_nested();\n\
                 }\n\
             }\n",
        )
        .unwrap();
        fs::write(
            pkg.join("proofs/settings/settings.inc"),
            "pub fn emit() { println!(\"cargo:rustc-cfg=real_v1\"); }\n",
        )
        .unwrap();
        fs::write(
            pkg.join("proofs/alt/settings.inc"),
            "pub fn emit() { println!(\"cargo:rustc-cfg=alt_unused\"); }\n",
        )
        .unwrap();
        fs::write(
            pkg.join("proofs/nested.inc"),
            "pub fn emit_nested() { println!(\"cargo:rustc-cfg=nested_v1\"); }\n",
        )
        .unwrap();
        // (1b) Non-mod.rs file `src/b.rs`: inline `mod inner` resolves under `src/b/inner/`,
        // while top-level `#[path = "top.inc"]` resolves under `src/top.inc`.
        fs::write(pkg.join("src/lib.rs"), "pub mod b;\n").unwrap();
        fs::write(
            pkg.join("src/b.rs"),
            "#[path = \"top.inc\"]\npub mod top;\n\
             pub mod inner {\n\
                 #[path = \"settings.inc\"]\n\
                 pub mod data;\n\
             }\n\
             pub fn f() -> u32 { top::v() + inner::data::v() }\n",
        )
        .unwrap();
        fs::write(pkg.join("src/top.inc"), "pub fn v() -> u32 { 1 }\n").unwrap();
        fs::write(
            pkg.join("src/b/inner/settings.inc"),
            "pub fn v() -> u32 { 2 }\n",
        )
        .unwrap();

        let iso1 = prepare_isolated_workspace(
            &pkg.join("Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap();
        assert!(
            iso1.rust_sources_sha256
                .contains_key("proofs/settings/settings.inc"),
            "missing real default inline mod file: {:?}",
            iso1.rust_sources_sha256.keys().collect::<Vec<_>>()
        );
        assert!(iso1.rust_sources_sha256.contains_key("proofs/nested.inc"));
        assert!(iso1.rust_sources_sha256.contains_key("src/top.inc"));
        assert!(iso1
            .rust_sources_sha256
            .contains_key("src/b/inner/settings.inc"));

        // Mutate only real proofs/settings/settings.inc -> digest must change
        let sha_before_real = iso1.rust_sources_sha256["proofs/settings/settings.inc"].clone();
        fs::write(
            pkg.join("proofs/settings/settings.inc"),
            "pub fn emit() { println!(\"cargo:rustc-cfg=real_v2\"); }\n",
        )
        .unwrap();
        let iso2 = prepare_isolated_workspace(
            &pkg.join("Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap();
        assert_ne!(
            sha_before_real,
            iso2.rust_sources_sha256["proofs/settings/settings.inc"]
        );

        // Mutate only src/b/inner/settings.inc -> digest must change
        let sha_before_b = iso2.rust_sources_sha256["src/b/inner/settings.inc"].clone();
        fs::write(
            pkg.join("src/b/inner/settings.inc"),
            "pub fn v() -> u32 { 20 }\n",
        )
        .unwrap();
        let iso3 = prepare_isolated_workspace(
            &pkg.join("Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap();
        assert_ne!(
            sha_before_b,
            iso3.rust_sources_sha256["src/b/inner/settings.inc"]
        );

        // Mutate only proofs/nested.inc -> digest must change
        let sha_before_nested = iso3.rust_sources_sha256["proofs/nested.inc"].clone();
        fs::write(
            pkg.join("proofs/nested.inc"),
            "pub fn emit_nested() { println!(\"cargo:rustc-cfg=nested_v2\"); }\n",
        )
        .unwrap();
        let iso4 = prepare_isolated_workspace(
            &pkg.join("Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap();
        assert_ne!(
            sha_before_nested,
            iso4.rust_sources_sha256["proofs/nested.inc"]
        );

        // Escape inside a nested block expression must be rejected Fail-Closed
        fs::write(dir.path().join("outside.inc"), "pub fn bad() {}\n").unwrap();
        fs::write(
            pkg.join("proofs/build.rs"),
            "fn main() { { #[cfg_attr(all(), path = \"../../outside.inc\")] mod esc; esc::bad(); } }\n",
        )
        .unwrap();
        let esc_err = prepare_isolated_workspace(
            &pkg.join("Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap_err();
        assert_eq!(esc_err.category, RootCauseCategory::WorkspaceBoundaryEscape);

        // Inline mod targeting excluded `proofs/lean` directory must be rejected Fail-Closed
        fs::write(
            pkg.join("proofs/build.rs"),
            "#[path = \"lean\"] mod bad_inline { pub fn x() {} }\nfn main() {}\n",
        )
        .unwrap();
        let lean_err = prepare_isolated_workspace(
            &pkg.join("Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap_err();
        assert_eq!(
            lean_err.category,
            RootCauseCategory::WorkspaceBoundaryEscape
        );
    }

    #[test]
    fn workspace_edition_inherited_default_features_semantics() {
        use crate::workspace::{prepare_isolated_workspace, WorkspaceBuildOptions};

        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ed_inherit");
        fs::create_dir_all(ws.join("consumer/src")).unwrap();
        fs::create_dir_all(ws.join("leaf/src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nmembers = [\"consumer\", \"leaf\"]\nresolver = \"2\"\n\
             [workspace.package]\nedition = \"2021\"\n\
             [workspace.dependencies]\nalt = { package = \"leaf\", path = \"leaf\" }\n",
        )
        .unwrap();
        fs::write(
            ws.join("leaf/Cargo.toml"),
            "[package]\nname = \"leaf\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [features]\ndefault = [\"extra\"]\nextra = []\n",
        )
        .unwrap();
        fs::write(
            ws.join("leaf/src/lib.rs"),
            "#[cfg(feature = \"extra\")]\npub fn is_extra() -> bool { true }\n\
             #[cfg(not(feature = \"extra\"))]\npub fn is_extra() -> bool { false }\n",
        )
        .unwrap();
        fs::write(
            ws.join("consumer/Cargo.toml"),
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\nalt = { workspace = true, default-features = false }\n\
             [build-dependencies]\nalt = { workspace = true, default-features = false }\n",
        )
        .unwrap();
        fs::write(
            ws.join("consumer/build.rs"),
            "fn main() { let _ = alt::is_extra(); }\n",
        )
        .unwrap();
        fs::write(
            ws.join("consumer/src/lib.rs"),
            "pub fn f() -> bool { alt::is_extra() }\n",
        )
        .unwrap();

        // Edition 2021 ignores member `default-features = false` when root omits it -> default+extra active
        let ed2021 = prepare_isolated_workspace(
            &ws.join("consumer/Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap();
        assert_eq!(
            ed2021.resolved_features_by_pkg["leaf"],
            vec!["default".to_string(), "extra".to_string()]
        );

        // `edition.workspace = true` inheriting "2021" behaves identically
        fs::write(
            ws.join("consumer/Cargo.toml"),
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition.workspace = true\n\
             [dependencies]\nalt = { workspace = true, default-features = false }\n\
             [build-dependencies]\nalt = { workspace = true, default-features = false }\n",
        )
        .unwrap();
        let ed_ws = prepare_isolated_workspace(
            &ws.join("consumer/Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap();
        assert_eq!(
            ed_ws.resolved_features_by_pkg["leaf"],
            vec!["default".to_string(), "extra".to_string()]
        );

        // Edition 2024 honors member `default-features = false` -> empty features
        fs::write(
            ws.join("consumer/Cargo.toml"),
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\
             [dependencies]\nalt = { workspace = true, default-features = false }\n\
             [build-dependencies]\nalt = { workspace = true, default-features = false }\n",
        )
        .unwrap();
        let ed2024 = prepare_isolated_workspace(
            &ws.join("consumer/Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap();
        assert!(
            ed2024.resolved_features_by_pkg["leaf"].is_empty(),
            "edition 2024 must honor default-features=false: {:?}",
            ed2024.resolved_features_by_pkg["leaf"]
        );

        // Edition 2021 workspace normal dep (ignored false -> default+extra) vs direct build-dep false ([]) -> conflict!
        fs::write(
            ws.join("consumer/Cargo.toml"),
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\nalt = { workspace = true, default-features = false }\n\
             [build-dependencies]\nalt = { package = \"leaf\", path = \"../leaf\", default-features = false }\n",
        )
        .unwrap();
        let ed_conflict = prepare_isolated_workspace(
            &ws.join("consumer/Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap_err();
        assert_eq!(
            ed_conflict.category,
            RootCauseCategory::UnsupportedFeatureOrCfg
        );
    }

    #[test]
    fn workspace_nested_build_dep_and_non_shared_target_cfg_fail_closed() {
        use crate::workspace::{prepare_isolated_workspace, WorkspaceBuildOptions};

        let dir = tempfile::tempdir().unwrap();

        // Item 3: nested build-dep `consumer -build-> mid -build-> leaf`, where `mid`'s metadata
        // merged features contain `bonus` (from dev-dependencies) enabling `leaf/extra`, while
        // the real build-graph `mid` does NOT enable `bonus` (build leaf=[] vs normal leaf=[extra]).
        let nb = dir.path().join("nested_build_dep");
        for m in ["consumer", "mid", "leaf"] {
            fs::create_dir_all(nb.join(m).join("src")).unwrap();
        }
        fs::write(
            nb.join("Cargo.toml"),
            "[workspace]\nmembers = [\"consumer\", \"mid\", \"leaf\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        fs::write(
            nb.join("leaf/Cargo.toml"),
            "[package]\nname = \"leaf\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [features]\ndefault = []\nextra = []\n",
        )
        .unwrap();
        fs::write(
            nb.join("leaf/src/lib.rs"),
            "#[cfg(feature = \"extra\")]\npub fn is_extra() -> bool { true }\n\
             #[cfg(not(feature = \"extra\"))]\npub fn is_extra() -> bool { false }\n",
        )
        .unwrap();
        fs::write(
            nb.join("mid/Cargo.toml"),
            "[package]\nname = \"mid\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [features]\nbonus = [\"leaf/extra\"]\n\
             [build-dependencies]\nleaf = { path = \"../leaf\", default-features = false }\n",
        )
        .unwrap();
        fs::write(
            nb.join("mid/build.rs"),
            "fn main() { let _ = leaf::is_extra(); }\n",
        )
        .unwrap();
        fs::write(nb.join("mid/src/lib.rs"), "pub fn helper() -> u32 { 1 }\n").unwrap();
        fs::write(
            nb.join("consumer/Cargo.toml"),
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\nleaf = { path = \"../leaf\", default-features = false, features = [\"extra\"] }\n\
             [build-dependencies]\nmid = { path = \"../mid\", default-features = false }\n\
             [dev-dependencies]\nmid = { path = \"../mid\", default-features = false, features = [\"bonus\"] }\n",
        )
        .unwrap();
        fs::write(
            nb.join("consumer/build.rs"),
            "fn main() { let _ = mid::helper(); }\n",
        )
        .unwrap();
        fs::write(
            nb.join("consumer/src/lib.rs"),
            "pub fn f() -> bool { leaf::is_extra() }\n",
        )
        .unwrap();

        let nb_err = prepare_isolated_workspace(
            &nb.join("consumer/Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap_err();
        assert_eq!(nb_err.category, RootCauseCategory::UnsupportedFeatureOrCfg);
        assert!(
            nb_err
                .message
                .contains("divergent features on shared normal/build dependency `leaf`"),
            "unexpected error: {}",
            nb_err.message
        );

        // Positive control for Item 3: build-dep actually enables `mid/bonus` -> both normal & build leaf=[extra]
        fs::write(
            nb.join("consumer/Cargo.toml"),
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\nleaf = { path = \"../leaf\", default-features = false, features = [\"extra\"] }\n\
             [build-dependencies]\nmid = { path = \"../mid\", default-features = false, features = [\"bonus\"] }\n",
        )
        .unwrap();
        let nb_ok = prepare_isolated_workspace(
            &nb.join("consumer/Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap();
        assert_eq!(
            nb_ok.resolved_features_by_pkg["leaf"],
            vec!["extra".to_string()]
        );

        // Item 4: Non-shared `[target.'cfg(unix)'.dependencies]` feature increment on `leaf`
        let ns = dir.path().join("non_shared_target_cfg");
        fs::create_dir_all(ns.join("consumer/src")).unwrap();
        fs::create_dir_all(ns.join("leaf/src")).unwrap();
        fs::write(
            ns.join("Cargo.toml"),
            "[workspace]\nmembers = [\"consumer\", \"leaf\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        fs::write(
            ns.join("leaf/Cargo.toml"),
            "[package]\nname = \"leaf\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [features]\ndefault = []\nextra = []\n",
        )
        .unwrap();
        fs::write(
            ns.join("leaf/src/lib.rs"),
            "#[cfg(feature = \"extra\")]\npub fn is_extra() -> bool { true }\n\
             #[cfg(not(feature = \"extra\"))]\npub fn is_extra() -> bool { false }\n",
        )
        .unwrap();
        fs::write(
            ns.join("consumer/Cargo.toml"),
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\nleaf = { path = \"../leaf\", default-features = false }\n\
             [target.'cfg(unix)'.dependencies]\nleaf = { path = \"../leaf\", features = [\"extra\"] }\n",
        )
        .unwrap();
        fs::write(
            ns.join("consumer/src/lib.rs"),
            "pub fn f() -> bool { leaf::is_extra() }\n",
        )
        .unwrap();

        let ns_err = prepare_isolated_workspace(
            &ns.join("consumer/Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap_err();
        assert_eq!(ns_err.category, RootCauseCategory::UnsupportedFeatureOrCfg);
        assert!(
            ns_err.message.contains("target-conditional"),
            "unexpected error: {}",
            ns_err.message
        );

        // `[target.'cfg(unix)'.dev-dependencies]` does not affect normal/build extraction -> allowed
        fs::write(
            ns.join("consumer/Cargo.toml"),
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\nleaf = { path = \"../leaf\", default-features = false }\n\
             [target.'cfg(unix)'.dev-dependencies]\nleaf = { path = \"../leaf\", features = [\"extra\"] }\n",
        )
        .unwrap();
        let ns_dev_ok = prepare_isolated_workspace(
            &ns.join("consumer/Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap();
        assert!(ns_dev_ok.resolved_features_by_pkg["leaf"].is_empty());
    }

    #[test]
    fn workspace_rework4_autobins_false_const_generic_type_alias_and_token_guard() {
        use crate::workspace::{prepare_isolated_workspace, WorkspaceBuildOptions};

        let dir = tempfile::tempdir().unwrap();

        // Item 1b: autobins = false with src/lib.rs -> pub mod bin -> src/bin/mod.rs -> pub mod worker -> inner/settings.inc
        let ab = dir.path().join("autobins_false_pkg");
        fs::create_dir_all(ab.join("src/bin/worker/inner")).unwrap();
        fs::write(
            ab.join("Cargo.toml"),
            "[package]\nname = \"autobins_false_pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\nautobins = false\n",
        )
        .unwrap();
        fs::write(
            ab.join("src/lib.rs"),
            "pub mod bin;\npub fn flag() -> bool { bin::worker::inner::data::flag() }\n",
        )
        .unwrap();
        fs::write(ab.join("src/bin/mod.rs"), "pub mod worker;\n").unwrap();
        fs::write(
            ab.join("src/bin/worker.rs"),
            "pub mod inner {\n    #[path = \"settings.inc\"]\n    pub mod data;\n}\n",
        )
        .unwrap();
        fs::write(
            ab.join("src/bin/worker/inner/settings.inc"),
            "pub fn flag() -> bool { false }\n",
        )
        .unwrap();

        let iso_ab1 = prepare_isolated_workspace(
            &ab.join("Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap();
        assert!(
            iso_ab1
                .rust_sources_sha256
                .contains_key("src/bin/worker/inner/settings.inc"),
            "autobins=false must resolve src/bin/worker/inner/settings.inc: {:?}",
            iso_ab1.rust_sources_sha256.keys().collect::<Vec<_>>()
        );
        let ab_sha1 = iso_ab1.rust_sources_sha256["src/bin/worker/inner/settings.inc"].clone();
        fs::write(
            ab.join("src/bin/worker/inner/settings.inc"),
            "pub fn flag() -> bool { true }\n",
        )
        .unwrap();
        let iso_ab2 = prepare_isolated_workspace(
            &ab.join("Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap();
        assert_ne!(
            ab_sha1,
            iso_ab2.rust_sources_sha256["src/bin/worker/inner/settings.inc"]
        );

        // Item 1c: Const generic block arg + Type alias array len + TokenStream Fail-Closed guard
        let cg = dir.path().join("const_generic_and_type_alias");
        fs::create_dir_all(cg.join("src")).unwrap();
        fs::create_dir_all(cg.join("proofs")).unwrap();
        fs::write(
            cg.join("Cargo.toml"),
            "[package]\nname = \"const_generic_and_type_alias\"\nversion = \"0.1.0\"\nedition = \"2021\"\nbuild = \"proofs/build.rs\"\n",
        )
        .unwrap();
        fs::write(cg.join("src/lib.rs"), "pub fn f() -> bool { false }\n").unwrap();
        fs::write(
            cg.join("proofs/build.rs"),
            "fn emit<const N: usize>() { println!(\"cargo::rustc-check-cfg=cfg(n_two)\"); if N == 2 { println!(\"cargo::rustc-cfg=n_two\"); } }\n\
             type _Level = [u8; { #[path = \"type_nested.inc\"] mod tnested; tnested::N }];\n\
             fn main() {\n\
                 emit::<{ #[path = \"generic_nested.inc\"] mod gnested; gnested::N }>();\n\
                 let _: _Level = [0; 1];\n\
             }\n",
        )
        .unwrap();
        fs::write(
            cg.join("proofs/generic_nested.inc"),
            "pub const N: usize = 1;\n",
        )
        .unwrap();
        fs::write(
            cg.join("proofs/type_nested.inc"),
            "pub const N: usize = 1;\n",
        )
        .unwrap();

        let iso_cg1 = prepare_isolated_workspace(
            &cg.join("Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap();
        assert!(iso_cg1
            .rust_sources_sha256
            .contains_key("proofs/generic_nested.inc"));
        assert!(iso_cg1
            .rust_sources_sha256
            .contains_key("proofs/type_nested.inc"));
        let g_sha1 = iso_cg1.rust_sources_sha256["proofs/generic_nested.inc"].clone();
        let t_sha1 = iso_cg1.rust_sources_sha256["proofs/type_nested.inc"].clone();
        fs::write(
            cg.join("proofs/generic_nested.inc"),
            "pub const N: usize = 2;\n",
        )
        .unwrap();
        fs::write(
            cg.join("proofs/type_nested.inc"),
            "pub const N: usize = 2;\n",
        )
        .unwrap();
        let iso_cg2 = prepare_isolated_workspace(
            &cg.join("Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap();
        assert_ne!(
            g_sha1,
            iso_cg2.rust_sources_sha256["proofs/generic_nested.inc"]
        );
        assert_ne!(
            t_sha1,
            iso_cg2.rust_sources_sha256["proofs/type_nested.inc"]
        );

        // TokenStream Fail-Closed guard catches unexpanded `mod` inside a macro body
        fs::write(
            cg.join("proofs/build.rs"),
            "macro_rules! gen_mod { () => { #[path = \"generic_nested.inc\"] mod hidden; }; }\n\
             gen_mod!();\n\
             fn main() {}\n",
        )
        .unwrap();
        let tok_err = prepare_isolated_workspace(
            &cg.join("Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap_err();
        assert_eq!(
            tok_err.category,
            RootCauseCategory::WorkspaceResolutionError
        );
        assert!(
            tok_err.message.contains("unverified `mod` declaration"),
            "unexpected error: {}",
            tok_err.message
        );
    }

    #[test]
    fn workspace_rework4_root_dep_feature_for_build_dep_and_legacy_build_dependencies() {
        use crate::workspace::{prepare_isolated_workspace, WorkspaceBuildOptions};

        let dir = tempfile::tempdir().unwrap();

        // Item 3: Contract `[crate] features = ["mid/bonus"]` where `mid` is only in `build-dependencies`
        let nb = dir.path().join("root_feat_build_dep");
        for m in ["consumer", "mid", "leaf"] {
            fs::create_dir_all(nb.join(m).join("src")).unwrap();
        }
        fs::write(
            nb.join("Cargo.toml"),
            "[workspace]\nmembers = [\"consumer\", \"mid\", \"leaf\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        fs::write(
            nb.join("leaf/Cargo.toml"),
            "[package]\nname = \"leaf\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [features]\ndefault = []\nextra = []\n",
        )
        .unwrap();
        fs::write(
            nb.join("leaf/src/lib.rs"),
            "#[cfg(feature = \"extra\")]\npub fn is_extra() -> bool { true }\n\
             #[cfg(not(feature = \"extra\"))]\npub fn is_extra() -> bool { false }\n",
        )
        .unwrap();
        fs::write(
            nb.join("mid/Cargo.toml"),
            "[package]\nname = \"mid\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [features]\nbonus = [\"leaf/extra\"]\n\
             [build-dependencies]\nleaf = { path = \"../leaf\", default-features = false }\n",
        )
        .unwrap();
        fs::write(
            nb.join("mid/build.rs"),
            "fn main() { let _ = leaf::is_extra(); }\n",
        )
        .unwrap();
        fs::write(nb.join("mid/src/lib.rs"), "pub fn helper() -> u32 { 1 }\n").unwrap();
        fs::write(
            nb.join("consumer/Cargo.toml"),
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\nleaf = { path = \"../leaf\", default-features = false, features = [\"extra\"] }\n\
             [build-dependencies]\nmid = { path = \"../mid\", default-features = false }\n",
        )
        .unwrap();
        fs::write(
            nb.join("consumer/build.rs"),
            "fn main() { let _ = mid::helper(); }\n",
        )
        .unwrap();
        fs::write(
            nb.join("consumer/src/lib.rs"),
            "pub fn f() -> bool { leaf::is_extra() }\n",
        )
        .unwrap();

        let feats = vec!["mid/bonus".to_string()];
        let opts = WorkspaceBuildOptions {
            features: &feats,
            ..Default::default()
        };
        let aligned = prepare_isolated_workspace(
            &nb.join("consumer/Cargo.toml"),
            &opts,
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap();
        assert_eq!(
            aligned.resolved_features_by_pkg["leaf"],
            vec!["extra".to_string()]
        );
        assert_eq!(
            aligned.resolved_features_by_pkg["mid"],
            vec!["bonus".to_string()]
        );

        // Conflict case: normal leaf=[], build mid/bonus -> leaf=[extra] -> MUST reject!
        fs::write(
            nb.join("consumer/Cargo.toml"),
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\nleaf = { path = \"../leaf\", default-features = false }\n\
             [build-dependencies]\nmid = { path = \"../mid\", default-features = false }\n",
        )
        .unwrap();
        let conflict = prepare_isolated_workspace(
            &nb.join("consumer/Cargo.toml"),
            &opts,
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap_err();
        assert_eq!(
            conflict.category,
            RootCauseCategory::UnsupportedFeatureOrCfg
        );
        assert!(
            conflict
                .message
                .contains("divergent features on shared normal/build dependency `leaf`"),
            "unexpected error: {}",
            conflict.message
        );

        // Item 4: Legacy underscore `[target.'cfg(unix)'.build_dependencies]` in edition 2021
        let leg = dir.path().join("legacy_build_dependencies");
        fs::create_dir_all(leg.join("consumer/src")).unwrap();
        fs::create_dir_all(leg.join("leaf/src")).unwrap();
        fs::write(
            leg.join("Cargo.toml"),
            "[workspace]\nmembers = [\"consumer\", \"leaf\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        fs::write(
            leg.join("leaf/Cargo.toml"),
            "[package]\nname = \"leaf\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [features]\ndefault = []\nextra = []\n",
        )
        .unwrap();
        fs::write(
            leg.join("leaf/src/lib.rs"),
            "#[cfg(feature = \"extra\")]\npub fn is_extra() -> bool { true }\n\
             #[cfg(not(feature = \"extra\"))]\npub fn is_extra() -> bool { false }\n",
        )
        .unwrap();
        fs::write(
            leg.join("consumer/Cargo.toml"),
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\nleaf = { path = \"../leaf\", default-features = false }\n\
             [build-dependencies]\nleaf = { path = \"../leaf\", default-features = false }\n\
             [target.'cfg(unix)'.build_dependencies]\nleaf = { path = \"../leaf\", features = [\"extra\"] }\n",
        )
        .unwrap();
        fs::write(
            leg.join("consumer/build.rs"),
            "fn main() { let _ = leaf::is_extra(); }\n",
        )
        .unwrap();
        fs::write(
            leg.join("consumer/src/lib.rs"),
            "pub fn f() -> bool { leaf::is_extra() }\n",
        )
        .unwrap();

        let leg_err = prepare_isolated_workspace(
            &leg.join("consumer/Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap_err();
        assert_eq!(leg_err.category, RootCauseCategory::UnsupportedFeatureOrCfg);
        assert!(
            leg_err.message.contains("build_dependencies"),
            "unexpected error: {}",
            leg_err.message
        );

        // Legacy underscore `[target.'cfg(unix)'.dev_dependencies]` remains allowed
        fs::write(
            leg.join("consumer/Cargo.toml"),
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\nleaf = { path = \"../leaf\", default-features = false }\n\
             [build_dependencies]\nleaf = { path = \"../leaf\", default-features = false }\n\
             [target.'cfg(unix)'.dev_dependencies]\nleaf = { path = \"../leaf\", features = [\"extra\"] }\n",
        )
        .unwrap();
        let leg_dev_ok = prepare_isolated_workspace(
            &leg.join("consumer/Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap();
        assert!(leg_dev_ok.resolved_features_by_pkg["leaf"].is_empty());

        // Coexisting `[target.'cfg(unix)'.dev_dependencies]` + `[target.'cfg(unix)'.dev-dependencies]`
        // must be symmetrically rejected Fail-Closed
        fs::write(
            leg.join("consumer/Cargo.toml"),
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\nleaf = { path = \"../leaf\", default-features = false }\n\
             [build_dependencies]\nleaf = { path = \"../leaf\", default-features = false }\n\
             [target.'cfg(unix)'.dev_dependencies]\nleaf = { path = \"../leaf\" }\n\
             [target.'cfg(unix)'.dev-dependencies]\nleaf = { path = \"../leaf\", features = [\"extra\"] }\n",
        )
        .unwrap();
        let both_target_dev_err = prepare_isolated_workspace(
            &leg.join("consumer/Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap_err();
        assert_eq!(
            both_target_dev_err.category,
            RootCauseCategory::WorkspaceResolutionError
        );
        assert!(
            both_target_dev_err.message.contains("dev-dependencies")
                && both_target_dev_err.message.contains("dev_dependencies"),
            "unexpected error: {}",
            both_target_dev_err.message
        );

        // Top-level coexisting `[dev-dependencies]` + `[dev_dependencies]` must also be rejected
        fs::write(
            leg.join("consumer/Cargo.toml"),
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\nleaf = { path = \"../leaf\", default-features = false }\n\
             [dev-dependencies]\nleaf = { path = \"../leaf\" }\n\
             [dev_dependencies]\nleaf = { path = \"../leaf\", features = [\"extra\"] }\n",
        )
        .unwrap();
        let both_root_dev_err = prepare_isolated_workspace(
            &leg.join("consumer/Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap_err();
        assert_eq!(
            both_root_dev_err.category,
            RootCauseCategory::WorkspaceResolutionError
        );
        assert!(
            both_root_dev_err.message.contains("dev-dependencies")
                && both_root_dev_err.message.contains("dev_dependencies"),
            "unexpected error: {}",
            both_root_dev_err.message
        );

        // Standalone top-level `[dev_dependencies]` remains allowed
        fs::write(
            leg.join("consumer/Cargo.toml"),
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\nleaf = { path = \"../leaf\", default-features = false }\n\
             [dev_dependencies]\nleaf = { path = \"../leaf\", features = [\"extra\"] }\n",
        )
        .unwrap();
        let root_legacy_dev_ok = prepare_isolated_workspace(
            &leg.join("consumer/Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap();
        assert!(root_legacy_dev_ok.resolved_features_by_pkg["leaf"].is_empty());
    }

    #[test]
    fn workspace_rework5_raw_ident_path_and_mod_dir_resolution() {
        use crate::workspace::{prepare_isolated_workspace, WorkspaceBuildOptions};

        let dir = tempfile::tempdir().unwrap();
        let pkg = dir.path().join("raw_mod_pkg");
        fs::create_dir_all(pkg.join("src/type/inner")).unwrap();
        fs::create_dir_all(pkg.join("proofs/mod")).unwrap();
        fs::write(
            pkg.join("Cargo.toml"),
            "[package]\nname = \"raw_mod_pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             build = \"proofs/build.rs\"\n",
        )
        .unwrap();
        fs::write(
            pkg.join("proofs/build.rs"),
            "mod r#mod {\n\
                 #[path = \"settings.inc\"]\n\
                 pub mod data;\n\
             }\n\
             #[r#path = \"generic_nested.inc\"]\n\
             mod raw_path_mod;\n\
             fn main() {\n\
                 if r#mod::data::N + raw_path_mod::M == 2 {\n\
                     println!(\"cargo::rustc-cfg=raw_ok\");\n\
                 }\n\
             }\n",
        )
        .unwrap();
        fs::write(
            pkg.join("proofs/mod/settings.inc"),
            "pub const N: usize = 1;\n",
        )
        .unwrap();
        fs::write(
            pkg.join("proofs/generic_nested.inc"),
            "pub const M: usize = 1;\n",
        )
        .unwrap();
        fs::write(pkg.join("src/lib.rs"), "pub mod r#type;\n").unwrap();
        fs::write(
            pkg.join("src/type.rs"),
            "pub mod inner {\n\
                 #[r#path = \"settings.inc\"]\n\
                 pub mod data;\n\
             }\n\
             pub fn f() -> u32 { inner::data::v() }\n",
        )
        .unwrap();
        fs::write(
            pkg.join("src/type/inner/settings.inc"),
            "pub fn v() -> u32 { 1 }\n",
        )
        .unwrap();

        let iso1 = prepare_isolated_workspace(
            &pkg.join("Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap();
        assert!(iso1
            .rust_sources_sha256
            .contains_key("proofs/mod/settings.inc"));
        assert!(iso1
            .rust_sources_sha256
            .contains_key("proofs/generic_nested.inc"));
        assert!(iso1
            .rust_sources_sha256
            .contains_key("src/type/inner/settings.inc"));

        // Mutating `proofs/mod/settings.inc` must change closure digest
        let sha_mod_1 = iso1.rust_sources_sha256["proofs/mod/settings.inc"].clone();
        let sha_raw_1 = iso1.rust_sources_sha256["proofs/generic_nested.inc"].clone();
        let sha_type_1 = iso1.rust_sources_sha256["src/type/inner/settings.inc"].clone();
        fs::write(
            pkg.join("proofs/mod/settings.inc"),
            "pub const N: usize = 2;\n",
        )
        .unwrap();
        fs::write(
            pkg.join("proofs/generic_nested.inc"),
            "pub const M: usize = 2;\n",
        )
        .unwrap();
        fs::write(
            pkg.join("src/type/inner/settings.inc"),
            "pub fn v() -> u32 { 2 }\n",
        )
        .unwrap();
        let iso2 = prepare_isolated_workspace(
            &pkg.join("Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap();
        assert_ne!(
            sha_mod_1,
            iso2.rust_sources_sha256["proofs/mod/settings.inc"]
        );
        assert_ne!(
            sha_raw_1,
            iso2.rust_sources_sha256["proofs/generic_nested.inc"]
        );
        assert_ne!(
            sha_type_1,
            iso2.rust_sources_sha256["src/type/inner/settings.inc"]
        );

        // Multi-segment `#[foo::path = "generic_nested.inc"]` must Fail-Close
        fs::write(
            pkg.join("proofs/build.rs"),
            "#[foo::path = \"generic_nested.inc\"]\nmod bad;\nfn main() {}\n",
        )
        .unwrap();
        let multi_err = prepare_isolated_workspace(
            &pkg.join("Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap_err();
        assert_eq!(
            multi_err.category,
            RootCauseCategory::WorkspaceBoundaryEscape
        );
        assert!(
            multi_err
                .message
                .contains("multi-segment or qualified path/cfg_attr"),
            "unexpected error: {}",
            multi_err.message
        );
    }

    #[test]
    fn g4_cache_key_6dim_invalidation_atomic_publish_tamper_and_concurrency() {
        use crate::cache::{
            lookup_extract_cache, store_extract_cache, validate_cache_root, ExtractCacheKeyInput,
            ExtractCacheLookup, ExtractCrateSlot, ExtractDepKeyEntry, ModelCacheKeyInput,
            VerificationScopeKeyInput, EXTRACT_CACHE_SCHEMA, MODEL_CACHE_SCHEMA,
        };
        use crate::cli::VerificationMode;
        use std::sync::Arc;
        use std::thread;

        let dir = tempfile::tempdir().unwrap();
        let rt_root = dir.path().join("frozen_rt");
        fs::create_dir_all(rt_root.join("lib/lean")).unwrap();

        // 1) validate_cache_root rejects runtime overlap (existing, non-existent, `..`, & symlinks)
        //    BEFORE creating any directory
        assert!(validate_cache_root(&rt_root, Some(&rt_root)).is_err());
        assert!(validate_cache_root(&rt_root.join("nested/sub"), Some(&rt_root)).is_err());
        assert!(
            !rt_root.join("nested").exists(),
            "must reject runtime overlap BEFORE creating directories"
        );
        assert!(validate_cache_root(&rt_root.join("new/../sub"), Some(&rt_root)).is_err());
        assert!(
            !rt_root.join("new").exists() && !rt_root.join("sub").exists(),
            "must reject frozen_rt/new/../sub with ZERO directory creation"
        );
        assert!(validate_cache_root(&rt_root.join("a/b/../../sub"), Some(&rt_root)).is_err());
        assert!(
            !rt_root.join("a").exists() && !rt_root.join("sub").exists(),
            "must reject nested .. across missing dirs with ZERO directory creation"
        );
        assert!(validate_cache_root(&rt_root.join("lib/../sub"), Some(&rt_root)).is_err());
        assert!(
            !rt_root.join("sub").exists(),
            "must reject existing-dir + .. overlap with ZERO directory creation"
        );
        #[cfg(unix)]
        {
            let sym_cache = dir.path().join("sym_cache");
            std::os::unix::fs::symlink(dir.path(), &sym_cache).unwrap();
            assert!(validate_cache_root(&sym_cache, Some(&rt_root)).is_err());

            let sym_rt = dir.path().join("sym_rt_ancestor");
            std::os::unix::fs::symlink(&rt_root, &sym_rt).unwrap();
            assert!(validate_cache_root(&sym_rt.join("sub_via_sym"), Some(&rt_root)).is_err());
            assert!(!rt_root.join("sub_via_sym").exists());
        }
        let cache_root = validate_cache_root(&dir.path().join("cache"), Some(&rt_root)).unwrap();

        // 2) 6-dimension key invalidation checks
        let feats_a = vec!["feat_a".to_string()];
        let feats_b = vec!["feat_b".to_string()];
        let cfgs_a = vec!["tier=\"pro\"".to_string()];
        let cfgs_b = vec!["tier=\"basic\"".to_string()];
        let mut by_pkg_a = BTreeMap::new();
        by_pkg_a.insert("consumer".to_string(), feats_a.clone());
        let mut by_pkg_b = BTreeMap::new();
        by_pkg_b.insert("consumer".to_string(), feats_b.clone());
        let dep_feats: Vec<String> = Vec::new();
        let no_defs: Vec<String> = Vec::new();
        let mk_ext_key = |src_sha: &str,
                          lock_sha: Option<&str>,
                          tool_lock: Option<&str>,
                          rt_prof: RuntimeProfile,
                          feats: &[String],
                          by_pkg: &BTreeMap<String, Vec<String>>,
                          cfgs: &[String]| {
            ExtractCacheKeyInput {
                schema: EXTRACT_CACHE_SCHEMA,
                plugin_version: env!("CARGO_PKG_VERSION"),
                tool_lock_sha256: tool_lock,
                toolchain_digest_sha256: "tc_sha_1",
                manifest_sha256: "man_sha_1",
                rust_sources_closure_sha256: Some(src_sha),
                cargo_lock_sha256: lock_sha,
                is_workspace: true,
                target_package: "consumer",
                target_crate_ident: "consumer",
                target_rel_dir: "consumer",
                target_has_default_feature: true,
                target_resolved_features: feats,
                extract_deps: vec![ExtractDepKeyEntry {
                    package_name: "sibling",
                    crate_ident: "sibling",
                    rel_dir: "sibling",
                    has_default_feature: true,
                    resolved_features: &dep_feats,
                }],
                requested_features: feats,
                no_default_features: false,
                resolved_features_by_pkg: by_pkg,
                active_cfg: cfgs,
                include_namespaces: None,
                charon_args: None,
                aeneas_args: None,
                keep_trait_impls: false,
                extract_defs: &no_defs,
                runtime_profile: rt_prof,
                runtime_manifest_sha256: Some("rt_man_1"),
                runtime_bundle_sha256: Some("rt_bun_1"),
                native_clamp_adapter_enabled: false,
                native_clamp_adapter_sha256: None,
                retained_cargo_env: BTreeMap::new(),
                isolated_temp_parent: "/tmp",
            }
            .compute_key()
            .unwrap()
        };

        let k_base = mk_ext_key(
            "src_1",
            Some("lock_1"),
            Some("tl_1"),
            RuntimeProfile::MinimalPrelude,
            &feats_a,
            &by_pkg_a,
            &cfgs_a,
        );
        assert_eq!(
            k_base,
            mk_ext_key(
                "src_1",
                Some("lock_1"),
                Some("tl_1"),
                RuntimeProfile::MinimalPrelude,
                &feats_a,
                &by_pkg_a,
                &cfgs_a
            )
        );
        // Dim 1: source closure change
        assert_ne!(
            k_base,
            mk_ext_key(
                "src_2",
                Some("lock_1"),
                Some("tl_1"),
                RuntimeProfile::MinimalPrelude,
                &feats_a,
                &by_pkg_a,
                &cfgs_a
            )
        );
        // Dim 2: lockfile change
        assert_ne!(
            k_base,
            mk_ext_key(
                "src_1",
                Some("lock_2"),
                Some("tl_1"),
                RuntimeProfile::MinimalPrelude,
                &feats_a,
                &by_pkg_a,
                &cfgs_a
            )
        );
        // Dim 3: tool_lock change
        assert_ne!(
            k_base,
            mk_ext_key(
                "src_1",
                Some("lock_1"),
                Some("tl_2"),
                RuntimeProfile::MinimalPrelude,
                &feats_a,
                &by_pkg_a,
                &cfgs_a
            )
        );
        // Dim 4: runtime profile change
        assert_ne!(
            k_base,
            mk_ext_key(
                "src_1",
                Some("lock_1"),
                Some("tl_1"),
                RuntimeProfile::AeneasCore,
                &feats_a,
                &by_pkg_a,
                &cfgs_a
            )
        );
        // Dim 6: features / cfg change
        assert_ne!(
            k_base,
            mk_ext_key(
                "src_1",
                Some("lock_1"),
                Some("tl_1"),
                RuntimeProfile::MinimalPrelude,
                &feats_b,
                &by_pkg_b,
                &cfgs_a
            )
        );
        assert_ne!(
            k_base,
            mk_ext_key(
                "src_1",
                Some("lock_1"),
                Some("tl_1"),
                RuntimeProfile::MinimalPrelude,
                &feats_a,
                &by_pkg_a,
                &cfgs_b
            )
        );

        // Dim 4/5: Model & verification scope invalidation on prelude/helper/contract/spec/baseline
        let mut helpers_1 = BTreeMap::new();
        helpers_1.insert("proofs/Helper.lean".to_string(), "h_sha_1".to_string());
        let mut helpers_2 = BTreeMap::new();
        helpers_2.insert("proofs/Helper.lean".to_string(), "h_sha_2".to_string());
        let mk_model_key = |m_sha: &str, p_sha: &str, h: &BTreeMap<String, String>| {
            ModelCacheKeyInput {
                schema: MODEL_CACHE_SCHEMA,
                plugin_version: env!("CARGO_PKG_VERSION"),
                extract_cache_key: &k_base,
                model_lean_sha256: m_sha,
                prelude_source: "custom_file",
                prelude_sha256: Some(p_sha),
                helpers_sha256: h,
                tool_lock_sha256: Some("tl_1"),
                toolchain_digest_sha256: "tc_sha_1",
                runtime_profile: RuntimeProfile::MinimalPrelude,
                runtime_manifest_sha256: None,
                runtime_bundle_sha256: None,
                native_clamp_adapter_enabled: false,
                native_clamp_adapter_sha256: None,
            }
            .compute_key()
            .unwrap()
        };
        let km1 = mk_model_key("m1", "p1", &helpers_1);
        assert_ne!(km1, mk_model_key("m2", "p1", &helpers_1));
        assert_ne!(km1, mk_model_key("m1", "p2", &helpers_1));
        assert_ne!(km1, mk_model_key("m1", "p1", &helpers_2));

        let mut specs_1 = BTreeMap::new();
        specs_1.insert("proofs/Spec.lean".to_string(), "s_sha_1".to_string());
        let mut specs_2 = BTreeMap::new();
        specs_2.insert("proofs/Spec.lean".to_string(), "s_sha_2".to_string());
        let s1 = VerificationScopeKeyInput {
            extract_cache_key: Some(&k_base),
            model_cache_key: Some(&km1),
            mode: VerificationMode::Critical,
            contract_sha256: Some("c1"),
            baseline_contract_sha256: Some("b1"),
            specs_sha256: &specs_1,
            allowed_axioms: vec!["propext"],
        }
        .compute_key();
        let s_spec = VerificationScopeKeyInput {
            extract_cache_key: Some(&k_base),
            model_cache_key: Some(&km1),
            mode: VerificationMode::Critical,
            contract_sha256: Some("c1"),
            baseline_contract_sha256: Some("b1"),
            specs_sha256: &specs_2,
            allowed_axioms: vec!["propext"],
        }
        .compute_key();
        let s_base = VerificationScopeKeyInput {
            extract_cache_key: Some(&k_base),
            model_cache_key: Some(&km1),
            mode: VerificationMode::Critical,
            contract_sha256: Some("c1"),
            baseline_contract_sha256: Some("b2"),
            specs_sha256: &specs_1,
            allowed_axioms: vec!["propext"],
        }
        .compute_key();
        assert_ne!(s1, s_spec);
        assert_ne!(s1, s_base);

        // 3) Multi-slot extract store & restore round-trip + tamper/symlink rejection
        let src_ws = dir.path().join("src_ws");
        let dep_src = src_ws.join("sibling");
        let tgt_src = src_ws.join("consumer");
        fs::create_dir_all(dep_src.join("proofs/lean/Extraction")).unwrap();
        fs::create_dir_all(dep_src.join("proofs/lean/llbc")).unwrap();
        fs::create_dir_all(tgt_src.join("proofs/lean/Extraction")).unwrap();
        fs::create_dir_all(tgt_src.join("proofs/lean/llbc")).unwrap();
        fs::write(
            dep_src.join("proofs/lean/Extraction/Sibling.lean"),
            "def sibling.f := 1\n",
        )
        .unwrap();
        fs::write(dep_src.join("proofs/lean/llbc/sibling.llbc"), "{}").unwrap();
        fs::write(
            tgt_src.join("proofs/lean/Extraction/Consumer.lean"),
            "def consumer.g := 2\n",
        )
        .unwrap();
        fs::write(tgt_src.join("proofs/lean/llbc/consumer.llbc"), "{}").unwrap();
        let src_slots = vec![
            ExtractCrateSlot {
                slot_id: "dep_0_sibling".to_string(),
                package_name: "sibling",
                crate_ident: "sibling",
                rel_dir: "sibling",
                isolated_dir: &dep_src,
            },
            ExtractCrateSlot {
                slot_id: "target".to_string(),
                package_name: "consumer",
                crate_ident: "consumer",
                rel_dir: "consumer",
                isolated_dir: &tgt_src,
            },
        ];
        let cmd_ok = CommandOutput {
            exit_code: 0,
            stdout: "ok".to_string(),
            stderr: String::new(),
            timed_out: false,
        };
        assert!(matches!(
            lookup_extract_cache(&cache_root, &k_base, &src_slots).unwrap(),
            ExtractCacheLookup::Miss
        ));
        let stored = store_extract_cache(&cache_root, &k_base, &src_slots, &cmd_ok).unwrap();
        assert_eq!(stored, CacheStoreOutcome::Published { verified_files: 4 });

        // Restore into a completely fresh TempDir
        let fresh = tempfile::tempdir().unwrap();
        let fresh_dep = fresh.path().join("sibling");
        let fresh_tgt = fresh.path().join("consumer");
        fs::create_dir_all(&fresh_dep).unwrap();
        fs::create_dir_all(&fresh_tgt).unwrap();
        let fresh_slots = vec![
            ExtractCrateSlot {
                slot_id: "dep_0_sibling".to_string(),
                package_name: "sibling",
                crate_ident: "sibling",
                rel_dir: "sibling",
                isolated_dir: &fresh_dep,
            },
            ExtractCrateSlot {
                slot_id: "target".to_string(),
                package_name: "consumer",
                crate_ident: "consumer",
                rel_dir: "consumer",
                isolated_dir: &fresh_tgt,
            },
        ];
        match lookup_extract_cache(&cache_root, &k_base, &fresh_slots).unwrap() {
            ExtractCacheLookup::Hit(hit) => assert_eq!(hit.verified_files, 4),
            ExtractCacheLookup::Miss => panic!("expected cache hit"),
        }
        assert_eq!(
            fs::read_to_string(fresh_tgt.join("proofs/lean/Extraction/Consumer.lean")).unwrap(),
            "def consumer.g := 2\n"
        );

        // Tamper payload file -> Fail-Closed CacheIntegrityError
        let entry_dir = cache_root.join("extract/v1").join(&k_base);
        let payload_file = entry_dir.join("payload/target/Extraction/Consumer.lean");
        fs::write(&payload_file, "axiom forged : False\n").unwrap();
        let err = lookup_extract_cache(&cache_root, &k_base, &fresh_slots).unwrap_err();
        assert!(
            err.message.contains("tampered cached file"),
            "unexpected err: {err}"
        );

        // Restore original bytes, drop unexpected extra file -> Fail-Closed
        fs::write(&payload_file, "def consumer.g := 2\n").unwrap();
        let extra = entry_dir.join("payload/target/rogue.lean");
        fs::write(&extra, "axiom rogue : False\n").unwrap();
        assert!(lookup_extract_cache(&cache_root, &k_base, &fresh_slots).is_err());
        fs::remove_file(&extra).unwrap();

        // Plant symlink in payload -> Fail-Closed
        #[cfg(unix)]
        {
            let sym = entry_dir.join("payload/target/link.lean");
            std::os::unix::fs::symlink("/etc/hosts", &sym).unwrap();
            let sym_err = lookup_extract_cache(&cache_root, &k_base, &fresh_slots).unwrap_err();
            assert!(
                sym_err.message.contains("symlink forbidden"),
                "unexpected sym err: {sym_err}"
            );
            fs::remove_file(&sym).unwrap();
        }

        // 4) Same-key concurrent atomic publish from 8 threads -> zero errors, valid entry
        let conc_key = mk_ext_key(
            "src_conc",
            Some("lock_1"),
            Some("tl_1"),
            RuntimeProfile::MinimalPrelude,
            &feats_a,
            &by_pkg_a,
            &cfgs_a,
        );
        let shared_cache = Arc::new(cache_root.clone());
        let shared_dep = Arc::new(dep_src.clone());
        let shared_tgt = Arc::new(tgt_src.clone());
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let cr = Arc::clone(&shared_cache);
                let ds = Arc::clone(&shared_dep);
                let ts = Arc::clone(&shared_tgt);
                let key = conc_key.clone();
                let out = cmd_ok.clone();
                thread::spawn(move || {
                    let slots = vec![
                        ExtractCrateSlot {
                            slot_id: "dep_0_sibling".to_string(),
                            package_name: "sibling",
                            crate_ident: "sibling",
                            rel_dir: "sibling",
                            isolated_dir: &ds,
                        },
                        ExtractCrateSlot {
                            slot_id: "target".to_string(),
                            package_name: "consumer",
                            crate_ident: "consumer",
                            rel_dir: "consumer",
                            isolated_dir: &ts,
                        },
                    ];
                    store_extract_cache(&cr, &key, &slots, &out).unwrap()
                })
            })
            .collect();
        let outcomes: Vec<CacheStoreOutcome> =
            handles.into_iter().map(|h| h.join().unwrap()).collect();
        let published = outcomes
            .iter()
            .filter(|o| matches!(o, CacheStoreOutcome::Published { verified_files: 4 }))
            .count();
        let verified_winner = outcomes
            .iter()
            .filter(|o| {
                matches!(
                    o,
                    CacheStoreOutcome::VerifiedConcurrentWinner { verified_files: 4 }
                )
            })
            .count();
        assert_eq!(
            published, 1,
            "exactly one thread must publish: {outcomes:?}"
        );
        assert_eq!(
            verified_winner, 7,
            "all other 7 threads must verify winner: {outcomes:?}"
        );
        let staging_left = fs::read_dir(cache_root.join("extract/v1/.staging"))
            .unwrap()
            .count();
        assert_eq!(staging_left, 0, ".staging must have zero leftover entries");
        match lookup_extract_cache(&cache_root, &conc_key, &fresh_slots).unwrap() {
            ExtractCacheLookup::Hit(hit) => assert_eq!(hit.verified_files, 4),
            ExtractCacheLookup::Miss => panic!("expected concurrent hit"),
        }
    }

    #[test]
    fn g4_rework1_workspace_non_rs_inputs_bijection_and_pure_lean_layer_reuse() {
        use crate::workspace::{prepare_isolated_workspace, WorkspaceBuildOptions};

        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path();
        fs::create_dir_all(ws.join("build_helper/src")).unwrap();
        fs::create_dir_all(ws.join("consumer/src")).unwrap();
        fs::create_dir_all(ws.join("consumer/proofs")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"build_helper\", \"consumer\"]\n",
        )
        .unwrap();
        fs::write(
            ws.join("build_helper/Cargo.toml"),
            "[package]\nname = \"build_helper\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(ws.join("build_helper/flag.txt"), "on\n").unwrap();
        fs::write(
            ws.join("build_helper/src/lib.rs"),
            "pub fn flag_on() -> bool { include_str!(\"../flag.txt\").trim() == \"on\" }\n",
        )
        .unwrap();
        fs::write(
            ws.join("consumer/Cargo.toml"),
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [build-dependencies]\nbuild_helper = { path = \"../build_helper\" }\n",
        )
        .unwrap();
        fs::write(
            ws.join("consumer/build.rs"),
            "fn main() { if build_helper::flag_on() { println!(\"cargo::rustc-cfg=from_build\"); } }\n",
        )
        .unwrap();
        fs::write(ws.join("consumer/src/lib.rs"), "pub fn f() -> u32 { 1 }\n").unwrap();
        fs::write(
            ws.join("consumer/proofs/Helper.lean"),
            "def helper_v : Nat := 1\n",
        )
        .unwrap();
        fs::write(
            ws.join("consumer/proofs/Spec.lean"),
            "theorem t : True := trivial\n",
        )
        .unwrap();
        fs::write(
            ws.join("consumer/proofs/formal-contract.toml"),
            "version = 1\nmode = \"strict\"\n",
        )
        .unwrap();
        generate_offline_lockfile(ws);

        let iso1 = prepare_isolated_workspace(
            &ws.join("consumer/Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap();
        assert!(iso1
            .rust_sources_sha256
            .contains_key("build_helper/flag.txt"));
        assert!(!iso1
            .rust_sources_sha256
            .contains_key("consumer/proofs/Helper.lean"));
        assert!(!iso1
            .rust_sources_sha256
            .contains_key("consumer/proofs/Spec.lean"));
        assert!(!iso1
            .rust_sources_sha256
            .contains_key("consumer/proofs/formal-contract.toml"));
        assert!(!iso1.crate_dir.join("proofs/Helper.lean").exists());
        assert!(!iso1.crate_dir.join("proofs/Spec.lean").exists());
        assert!(!iso1.crate_dir.join("proofs/formal-contract.toml").exists());

        // Modifying pure Lean Helper.lean / Spec.lean MUST NOT change closure digests
        fs::write(
            ws.join("consumer/proofs/Helper.lean"),
            "def helper_v : Nat := 2\n",
        )
        .unwrap();
        fs::write(
            ws.join("consumer/proofs/Spec.lean"),
            "theorem t : True := by trivial\n",
        )
        .unwrap();
        let iso_lean_edit = prepare_isolated_workspace(
            &ws.join("consumer/Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap();
        assert_eq!(iso1.rust_sources_sha256, iso_lean_edit.rust_sources_sha256);

        // Modifying build_helper/flag.txt MUST change closure digests
        fs::write(ws.join("build_helper/flag.txt"), "off\n").unwrap();
        let iso_flag_edit = prepare_isolated_workspace(
            &ws.join("consumer/Cargo.toml"),
            &WorkspaceBuildOptions::default(),
            &test_cargo_bin(),
            &test_cargo_env(),
        )
        .unwrap();
        assert_ne!(
            iso1.rust_sources_sha256["build_helper/flag.txt"],
            iso_flag_edit.rust_sources_sha256["build_helper/flag.txt"]
        );
    }

    #[test]
    fn g4_rework1_isolated_cargo_env_strips_uncontrolled_host_vars() {
        let dir = tempfile::tempdir().unwrap();
        let target_dir = dir.path().join("target");
        let mut dirty_base = BTreeMap::new();
        dirty_base.insert("PATH".to_string(), "/usr/bin:/bin".to_string());
        dirty_base.insert("BONUS".to_string(), "on".to_string());
        dirty_base.insert("RUSTFLAGS".to_string(), "--cfg forged".to_string());
        dirty_base.insert("CARGO_ENCODED_RUSTFLAGS".to_string(), "forged".to_string());
        dirty_base.insert("CARGO_FEATURE_EVIL".to_string(), "1".to_string());

        let cfgs = vec!["tier=\"pro\"".to_string()];
        let isolated_env =
            build_isolated_cargo_env(&dirty_base, dir.path(), &target_dir, &cfgs).unwrap();
        assert!(!isolated_env.contains_key("BONUS"));
        assert!(!isolated_env.contains_key("RUSTFLAGS"));
        assert!(!isolated_env.contains_key("CARGO_FEATURE_EVIL"));
        assert_eq!(
            isolated_env.get("CARGO_NET_OFFLINE").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            isolated_env
                .get("CARGO_ENCODED_RUSTFLAGS")
                .map(String::as_str),
            Some("--cfg\x1ftier=\"pro\"")
        );

        #[cfg(unix)]
        {
            let out = run_with_clean_env_timeout(
                Path::new("/bin/sh"),
                &[
                    "-c".to_string(),
                    "printf 'BONUS=%s|RUSTFLAGS=%s|OFFLINE=%s' \"${BONUS:-unset}\" \"${RUSTFLAGS:-unset}\" \"${CARGO_NET_OFFLINE:-unset}\"".to_string(),
                ],
                None,
                &isolated_env,
                10,
            )
            .unwrap();
            assert_eq!(out.exit_code, 0);
            assert_eq!(out.stdout, "BONUS=unset|RUSTFLAGS=unset|OFFLINE=true");
        }
    }

    #[test]
    fn g4_rework1_extract_cache_rejects_disallowed_artifact_with_valid_sidecar() {
        use crate::cache::{
            lookup_extract_cache, validate_cache_root, ExtractCrateSlot, EXTRACT_CACHE_SCHEMA,
        };

        let dir = tempfile::tempdir().unwrap();
        let cache_root = validate_cache_root(&dir.path().join("cache"), None).unwrap();
        let key = "c".repeat(64);
        let entry_dir = cache_root.join("extract/v1").join(&key);
        fs::create_dir_all(entry_dir.join("payload/target")).unwrap();
        let evil_bytes = b"#!/bin/sh\necho evil\n";
        fs::write(entry_dir.join("payload/target/evil.sh"), evil_bytes).unwrap();
        let evil_sha = sha256_bytes(evil_bytes);
        let manifest_json = serde_json::json!({
            "schema": EXTRACT_CACHE_SCHEMA,
            "cache_key": key,
            "crates": [{
                "slot_id": "target",
                "package_name": "demo",
                "crate_ident": "demo",
                "rel_dir": ""
            }],
            "exit_code": 0,
            "timed_out": false,
            "stdout": "",
            "stderr": "",
            "files": {
                "target/evil.sh": evil_sha
            }
        });
        let raw_manifest = serde_json::to_vec_pretty(&manifest_json).unwrap();
        fs::write(entry_dir.join("entry.json"), &raw_manifest).unwrap();
        fs::write(
            entry_dir.join("entry.json.sha256"),
            format!("{}\n", sha256_bytes(&raw_manifest)),
        )
        .unwrap();

        let restore_dir = dir.path().join("restore_target");
        fs::create_dir_all(&restore_dir).unwrap();
        let slots = vec![ExtractCrateSlot {
            slot_id: "target".to_string(),
            package_name: "demo",
            crate_ident: "demo",
            rel_dir: "",
            isolated_dir: &restore_dir,
        }];
        let err = lookup_extract_cache(&cache_root, &key, &slots).unwrap_err();
        assert!(
            err.message.contains("disallowed extract artifact"),
            "unexpected err: {err}"
        );
        assert!(!restore_dir.join("proofs/lean/evil.sh").exists());
    }

    #[test]
    fn g4_rework2_isolated_env_decouples_home_xdg_and_binds_retained_vars_in_extract_key() {
        use crate::cache::{ExtractCacheKeyInput, EXTRACT_CACHE_SCHEMA};
        use crate::process::canonical_retained_cargo_env;

        let dir = tempfile::tempdir().unwrap();
        let target_dir = dir.path().join("target");
        let hax_tools_a = dir.path().join("hax_tools_a");
        let hax_tools_b = dir.path().join("hax_tools_b");
        fs::create_dir_all(&hax_tools_a).unwrap();
        fs::create_dir_all(&hax_tools_b).unwrap();

        let mut base_a = BTreeMap::new();
        base_a.insert("HOME".to_string(), "/tmp/g4-home-a".to_string());
        base_a.insert("XDG_DATA_HOME".to_string(), "/tmp/xdg-data-a".to_string());
        base_a.insert("XDG_CACHE_HOME".to_string(), "/tmp/xdg-cache-a".to_string());
        base_a.insert("PATH".to_string(), "/opt/tools:/usr/bin:/bin".to_string());
        base_a.insert("RUSTUP_HOME".to_string(), "/opt/rustup-a".to_string());
        base_a.insert("RUSTUP_TOOLCHAIN".to_string(), "stable".to_string());
        base_a.insert(
            "HAX_TOOLS_DIR".to_string(),
            hax_tools_a.display().to_string(),
        );
        base_a.insert("BONUS".to_string(), "on".to_string());
        base_a.insert("RUSTFLAGS".to_string(), "--cfg forged".to_string());

        let iso_env = build_isolated_cargo_env(&base_a, dir.path(), &target_dir, &[]).unwrap();
        let retained_a = canonical_retained_cargo_env(&base_a);
        assert_eq!(
            iso_env["HOME"],
            dir.path().join("_iso_home").display().to_string()
        );
        assert_eq!(
            iso_env["XDG_DATA_HOME"],
            dir.path().join("_iso_xdg_data").display().to_string()
        );
        assert_eq!(
            iso_env["XDG_CACHE_HOME"],
            dir.path().join("_iso_xdg_cache").display().to_string()
        );
        assert!(!iso_env.contains_key("BONUS"));
        assert!(!iso_env.contains_key("RUSTFLAGS"));

        // Every injected variable MUST be either a decoupled constant/isolated temp dir OR bound
        // verbatim in `canonical_retained_cargo_env`.
        let decoupled_keys: BTreeSet<&str> = [
            "HOME",
            "XDG_DATA_HOME",
            "XDG_CACHE_HOME",
            "CARGO_HOME",
            "TMPDIR",
            "CARGO_TARGET_DIR",
            "CARGO_NET_OFFLINE",
            "CARGO_BUILD_JOBS",
            "CARGO_TERM_COLOR",
            "LC_ALL",
            "LANG",
        ]
        .into_iter()
        .collect();
        for (k, v) in &iso_env {
            if !decoupled_keys.contains(k.as_str()) {
                assert_eq!(
                    retained_a.get(k),
                    Some(v),
                    "injected non-decoupled env var `{k}` must be bound in retained_cargo_env"
                );
            }
        }

        // Changing host HOME / XDG_DATA_HOME / XDG_CACHE_HOME does NOT alter retained_cargo_env
        let mut base_b = base_a.clone();
        base_b.insert("HOME".to_string(), "/tmp/g4-home-b".to_string());
        base_b.insert("XDG_DATA_HOME".to_string(), "/tmp/xdg-data-b".to_string());
        base_b.insert("XDG_CACHE_HOME".to_string(), "/tmp/xdg-cache-b".to_string());
        assert_eq!(retained_a, canonical_retained_cargo_env(&base_b));

        // Mutating ANY retained variable (PATH, RUSTUP_HOME, RUSTUP_TOOLCHAIN, HAX_TOOLS_DIR)
        // MUST change the Layer 1 ExtractCacheKey!
        let empty_vec: Vec<String> = Vec::new();
        let empty_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let key_for = |env_map: &BTreeMap<String, String>| {
            ExtractCacheKeyInput {
                schema: EXTRACT_CACHE_SCHEMA,
                plugin_version: env!("CARGO_PKG_VERSION"),
                tool_lock_sha256: Some("tl_1"),
                toolchain_digest_sha256: "tc_1",
                manifest_sha256: "man_1",
                rust_sources_closure_sha256: Some("src_1"),
                cargo_lock_sha256: Some("lock_1"),
                is_workspace: false,
                target_package: "demo",
                target_crate_ident: "demo",
                target_rel_dir: "",
                target_has_default_feature: true,
                target_resolved_features: &empty_vec,
                extract_deps: Vec::new(),
                requested_features: &empty_vec,
                no_default_features: false,
                resolved_features_by_pkg: &empty_map,
                active_cfg: &empty_vec,
                include_namespaces: None,
                charon_args: None,
                aeneas_args: None,
                keep_trait_impls: false,
                extract_defs: &empty_vec,
                runtime_profile: RuntimeProfile::MinimalPrelude,
                runtime_manifest_sha256: None,
                runtime_bundle_sha256: None,
                native_clamp_adapter_enabled: false,
                native_clamp_adapter_sha256: None,
                retained_cargo_env: canonical_retained_cargo_env(env_map),
                isolated_temp_parent: "/tmp",
            }
            .compute_key()
            .unwrap()
        };
        let k_a = key_for(&base_a);
        assert_eq!(k_a, key_for(&base_b));

        for (field, new_val) in [
            ("PATH", "/opt/tools-v2:/usr/bin:/bin".to_string()),
            ("RUSTUP_HOME", "/opt/rustup-b".to_string()),
            ("RUSTUP_TOOLCHAIN", "1.100.0".to_string()),
            ("HAX_TOOLS_DIR", hax_tools_b.display().to_string()),
        ] {
            let mut mutated = base_a.clone();
            mutated.insert(field.to_string(), new_val);
            assert_ne!(
                k_a,
                key_for(&mutated),
                "changing retained env `{field}` must invalidate ExtractCacheKey"
            );
        }
    }

    #[test]
    fn g4_rework2_cache_root_rejects_package_member_and_workspace_overlaps_before_mkdir() {
        use crate::cache::validate_cache_root_with_forbidden;

        let dir = tempfile::tempdir().unwrap();
        let ws_root = dir.path().join("ws");
        let consumer = ws_root.join("consumer");
        let sibling = ws_root.join("sibling");
        let frozen_rt = dir.path().join("frozen_rt");
        fs::create_dir_all(&consumer).unwrap();
        fs::create_dir_all(&sibling).unwrap();
        fs::create_dir_all(&frozen_rt).unwrap();

        let forbidden: Vec<(&str, &Path)> = vec![
            ("workspace root", ws_root.as_path()),
            ("target package directory", consumer.as_path()),
            ("workspace member directory", sibling.as_path()),
        ];

        // (a) External cache outside workspace & runtime succeeds
        let outside = dir.path().join("outside_cache");
        let ok_cache =
            validate_cache_root_with_forbidden(&outside, Some(&frozen_rt), &forbidden).unwrap();
        assert!(ok_cache.is_dir());

        // (b) In-target-package cache (.gp-cache and new/../.gp-cache) rejected with ZERO mkdir
        assert!(validate_cache_root_with_forbidden(
            &consumer.join(".gp-cache"),
            Some(&frozen_rt),
            &forbidden
        )
        .is_err());
        assert!(!consumer.join(".gp-cache").exists());
        assert!(validate_cache_root_with_forbidden(
            &consumer.join("new/../.gp-cache"),
            Some(&frozen_rt),
            &forbidden
        )
        .is_err());
        assert!(!consumer.join("new").exists());
        assert!(!consumer.join(".gp-cache").exists());

        // (c) Reachable member cache, workspace root cache, and enclosing ancestor dir rejected
        assert!(validate_cache_root_with_forbidden(
            &sibling.join(".gp-cache"),
            Some(&frozen_rt),
            &forbidden
        )
        .is_err());
        assert!(!sibling.join(".gp-cache").exists());
        assert!(validate_cache_root_with_forbidden(
            &ws_root.join(".gp-cache"),
            Some(&frozen_rt),
            &forbidden
        )
        .is_err());
        assert!(!ws_root.join(".gp-cache").exists());
        assert!(
            validate_cache_root_with_forbidden(dir.path(), Some(&frozen_rt), &forbidden).is_err()
        );
    }

    #[test]
    fn g4_rework3_toolchain_conflict_detection_consistent_vs_conflicting() {
        use crate::cli::ToolchainArgs;
        use crate::toolchain::evaluate_cargo_rustc_conflicts_for_test;

        let dir = tempfile::tempdir().unwrap();
        let rustup_home = dir.path().join("rustup");
        let stable_bin = rustup_home.join("toolchains/stable-x86_64-unknown-linux-gnu/bin");
        let v100_bin = rustup_home.join("toolchains/1.100.0-x86_64-unknown-linux-gnu/bin");
        fs::create_dir_all(&stable_bin).unwrap();
        fs::create_dir_all(&v100_bin).unwrap();
        for d in [&stable_bin, &v100_bin] {
            for tool in ["cargo", "rustc"] {
                let p = d.join(tool);
                fs::write(&p, "#!/bin/sh\necho fake\n").unwrap();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
                }
            }
        }

        let explicit_stable = ToolchainArgs {
            cargo: Some(stable_bin.join("cargo")),
            rustc: Some(stable_bin.join("rustc")),
            ..ToolchainArgs::default()
        };
        // (a) Explicit stable + RUSTUP_TOOLCHAIN=stable -> consistent, zero conflicts
        assert!(evaluate_cargo_rustc_conflicts_for_test(
            &explicit_stable,
            Some(&rustup_home),
            Some("stable")
        )
        .is_empty());

        // (b) Explicit stable + RUSTUP_TOOLCHAIN=1.100.0 -> conflicts on both cargo and rustc
        let c_mismatch = evaluate_cargo_rustc_conflicts_for_test(
            &explicit_stable,
            Some(&rustup_home),
            Some("1.100.0"),
        );
        assert_eq!(
            c_mismatch.len(),
            2,
            "expected cargo+rustc conflicts: {c_mismatch:?}"
        );
        assert!(c_mismatch
            .iter()
            .any(|(t, m)| t == "cargo" && m.contains("conflicts with")));
        assert!(c_mismatch
            .iter()
            .any(|(t, m)| t == "rustc" && m.contains("conflicts with")));

        // (c) Explicit stable + unresolved RUSTUP_TOOLCHAIN=unknown -> rejected
        let c_unknown = evaluate_cargo_rustc_conflicts_for_test(
            &explicit_stable,
            Some(&rustup_home),
            Some("unknown-tc"),
        );
        assert_eq!(
            c_unknown.len(),
            2,
            "expected unresolved toolchain conflicts: {c_unknown:?}"
        );

        // (d) Explicit --cargo from stable + explicit --rustc from 1.100.0 -> isolated PATH mismatch
        let split_args = ToolchainArgs {
            cargo: Some(stable_bin.join("cargo")),
            rustc: Some(v100_bin.join("rustc")),
            ..ToolchainArgs::default()
        };
        let c_split = evaluate_cargo_rustc_conflicts_for_test(&split_args, None, None);
        assert!(
            c_split
                .iter()
                .any(|(t, m)| t == "rustc" && m.contains("isolated PATH")),
            "expected isolated PATH conflict on rustc: {c_split:?}"
        );
    }

    #[test]
    fn g4_rework3_extract_key_binds_isolated_temp_parent() {
        use crate::cache::{ExtractCacheKeyInput, EXTRACT_CACHE_SCHEMA};

        let empty_vec: Vec<String> = Vec::new();
        let empty_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mk = |temp_parent: &str| {
            ExtractCacheKeyInput {
                schema: EXTRACT_CACHE_SCHEMA,
                plugin_version: env!("CARGO_PKG_VERSION"),
                tool_lock_sha256: Some("tl_1"),
                toolchain_digest_sha256: "tc_1",
                manifest_sha256: "man_1",
                rust_sources_closure_sha256: Some("src_1"),
                cargo_lock_sha256: Some("lock_1"),
                is_workspace: false,
                target_package: "demo",
                target_crate_ident: "demo",
                target_rel_dir: "",
                target_has_default_feature: true,
                target_resolved_features: &empty_vec,
                extract_deps: Vec::new(),
                requested_features: &empty_vec,
                no_default_features: false,
                resolved_features_by_pkg: &empty_map,
                active_cfg: &empty_vec,
                include_namespaces: None,
                charon_args: None,
                aeneas_args: None,
                keep_trait_impls: false,
                extract_defs: &empty_vec,
                runtime_profile: RuntimeProfile::MinimalPrelude,
                runtime_manifest_sha256: None,
                runtime_bundle_sha256: None,
                native_clamp_adapter_enabled: false,
                native_clamp_adapter_sha256: None,
                retained_cargo_env: BTreeMap::new(),
                isolated_temp_parent: temp_parent,
            }
            .compute_key()
            .unwrap()
        };
        assert_eq!(mk("/tmp/g4-a"), mk("/tmp/g4-a"));
        assert_ne!(mk("/tmp/g4-a"), mk("/tmp/g4-b"));
    }

    #[test]
    fn g4_rework3_minimal_prelude_protects_explicit_runtime_bundle_parent_same_child_zero_mkdir() {
        use crate::cache::{
            precheck_cache_root_no_mkdir_with_forbidden, validate_cache_root_with_forbidden,
        };

        let dir = tempfile::tempdir().unwrap();
        let bundles = dir.path().join("bundles");
        let mock_rt = bundles.join("frozen_rt");
        fs::create_dir_all(&mock_rt).unwrap();
        let forbidden: Vec<(&str, &Path)> = vec![("configured runtime bundle", mock_rt.as_path())];

        // Parent dir (<tmp>/bundles) overlap rejected with zero mkdir
        let err_parent =
            precheck_cache_root_no_mkdir_with_forbidden(&bundles, None, &forbidden).unwrap_err();
        assert!(err_parent.message.contains("overlaps with"), "{err_parent}");
        assert!(validate_cache_root_with_forbidden(&bundles, None, &forbidden).is_err());

        // Same dir (<tmp>/bundles/frozen_rt) overlap rejected
        let err_same =
            precheck_cache_root_no_mkdir_with_forbidden(&mock_rt, None, &forbidden).unwrap_err();
        assert!(err_same.message.contains("overlaps with"), "{err_same}");

        // Child dir (<tmp>/bundles/frozen_rt/sub) overlap rejected BEFORE mkdir
        let child = mock_rt.join("sub");
        let err_child = validate_cache_root_with_forbidden(&child, None, &forbidden).unwrap_err();
        assert!(err_child.message.contains("overlaps with"), "{err_child}");
        assert!(!child.exists(), "child cache dir must NOT be created");

        // Unrelated sibling dir allowed
        let ok_dir = dir.path().join("other_cache");
        let created = validate_cache_root_with_forbidden(&ok_dir, None, &forbidden).unwrap();
        assert!(created.is_dir());
    }

    #[test]
    fn g4_rework4_canonical_temp_parent_unifies_non_canonical_and_symlink_tmpdir() {
        use crate::workspace::create_isolated_temp_dir_in;

        let dir = tempfile::tempdir().unwrap();
        let real_b = dir.path().join("g4-b");
        fs::create_dir_all(&real_b).unwrap();
        let canonical_b = fs::canonicalize(&real_b).unwrap();
        let dot_b = dir.path().join(".").join("g4-b");

        let mut inputs = vec![("canonical", real_b.clone()), ("dot_segment", dot_b)];
        #[cfg(unix)]
        {
            let sym_b = dir.path().join("sym-g4-b");
            std::os::unix::fs::symlink(&real_b, &sym_b).unwrap();
            inputs.push(("symlink", sym_b));
        }

        let base_env = BTreeMap::new();
        let expected_prefix = format!("{}/hg-rust-lean-", canonical_b.display());
        let mut seen_leaves = BTreeSet::new();

        for (label, raw_parent) in inputs {
            let (temp, temp_parent_dir) = create_isolated_temp_dir_in(&raw_parent)
                .unwrap_or_else(|e| panic!("{label}: unexpected error: {e}"));
            assert_eq!(
                temp_parent_dir, canonical_b,
                "{label}: temp_parent_dir must equal canonical parent"
            );
            assert_eq!(
                temp.path().parent(),
                Some(temp_parent_dir.as_path()),
                "{label}: temp.path().parent() must equal canonical temp_parent_dir"
            );
            let temp_str = temp.path().to_string_lossy().into_owned();
            assert!(
                temp_str.starts_with(&expected_prefix),
                "{label}: temp path `{temp_str}` must start with `{expected_prefix}`"
            );
            assert!(
                !temp_str.contains("/./"),
                "{label}: temp path `{temp_str}` must not keep `/./` segment"
            );
            assert!(
                seen_leaves.insert(temp_str.clone()),
                "{label}: per-run temp dir must preserve unique random leaf"
            );

            let target_dir = temp.path().join("target");
            let env = build_isolated_cargo_env(&base_env, temp.path(), &target_dir, &[]).unwrap();
            for key in [
                "HOME",
                "TMPDIR",
                "XDG_DATA_HOME",
                "XDG_CACHE_HOME",
                "CARGO_HOME",
                "CARGO_TARGET_DIR",
            ] {
                let val = env.get(key).unwrap();
                assert!(
                    val.starts_with(&expected_prefix),
                    "{label}: {key}=`{val}` must use canonical prefix `{expected_prefix}`"
                );
                assert!(
                    !val.contains("/./"),
                    "{label}: {key}=`{val}` must not retain non-canonical segments"
                );
            }
        }
    }
}
