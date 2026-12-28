use crate::axioms::{
    discover_printed_theorems, extract_counterexamples, verify_axioms, TheoremReport,
};
use crate::cache::{
    precheck_cache_root_no_mkdir_with_forbidden, validate_cache_root_with_forbidden,
    CacheIntegrityError, CacheLayerReport, CacheReport, ExtractCacheKeyInput, ExtractDepKeyEntry,
    VerificationScopeKeyInput, EXTRACT_CACHE_SCHEMA,
};
use crate::cli::{ToolchainArgs, VerificationMode, VerifyArgs};
use crate::comparator::{
    run_lake_comparator, ComparatorInput, ComparatorOutcome, ComparatorReport, ModelCacheContext,
};
use crate::config::{resolve_verify_config, ResolvedVerifyConfig};
use crate::contract::{
    verify_against_baseline_with_build, BaselineAudit, EffectiveBuildFlags, ResolvedContract,
    STARTER_THEOREM_NAME,
};
use crate::coverage::{
    build_lean_const_map, evaluate_obligation_coverage, parse_charon_llbc_with_workspace_context,
    scan_rust_crate_full_with_cfg, ActiveCfgFilter, CoverageEvalInput, CoverageReport,
    NativeClampAuditReport, PendingObligation,
};
use crate::diagnostics::{
    classify_extract_diagnostics, classify_lean_diagnostics, detect_forbidden_lean_constructs,
    detect_user_compat_alias_injection, DiagnosticStage, RootCauseCategory, SourceSpan,
    StageBreakdown, StageOutcome, StructuredDiagnostic,
};
use crate::extract::{
    prepare_isolated_crate_for_config, run_extraction_and_lean_with_cache,
    run_hax_extraction_with_cache, ExtractCacheContext, ExtractedLeanDecl, ExtractionResult,
};
use crate::process::{canonical_retained_cargo_env, tail_chars};
use crate::runtime::{
    sha256_bytes, RuntimeBundleInspection, RuntimeProbeReport, RuntimeProfile,
    NATIVE_CLAMP_ADAPTER_LEAN,
};
use crate::toolchain::{
    discover_toolchain, run_doctor_with_inspection, DoctorReport, ResolvedToolchain,
};
use crate::workspace::{safe_manifest_sha256, IsolatedWorkspace, WorkspacePrepError};
use anyhow::{Context, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

const DIAGNOSTICS_TAIL_BYTES: usize = 4000;

#[derive(Debug, Clone, Serialize)]
pub struct VerifyReport {
    pub schema: String,
    pub mode: VerificationMode,
    pub runtime_profile: RuntimeProfile,
    pub diagnostic_only: bool,
    pub passed: bool,
    pub elapsed_ms: u64,
    pub crate_name: String,
    pub allowed_kernel_axioms: Vec<String>,
    pub inputs: InputDigests,
    pub cache: CacheReport,
    pub summary: VerifySummary,
    pub stages: StageBreakdown,
    pub theorems: Vec<TheoremReport>,
    pub counterexamples: Vec<String>,
    pub errors: Vec<String>,
    pub structured_diagnostics: Vec<StructuredDiagnostic>,
    pub extract_exit_code: Option<i32>,
    pub lean_exit_code: Option<i32>,
    pub diagnostics: String,
    pub doctor: DoctorReport,
    pub runtime: RuntimeProbeReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline_audit: Option<BaselineAudit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comparator: Option<ComparatorReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage: Option<CoverageReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub native_clamp_audit: Option<NativeClampAuditReport>,
    #[serde(default)]
    pub pending_obligations: Vec<PendingObligation>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InputDigests {
    pub manifest_sha256: String,
    pub prelude_source: String,
    pub prelude_sha256: Option<String>,
    #[serde(default)]
    pub helpers_sha256: BTreeMap<String, String>,
    pub specs_sha256: BTreeMap<String, String>,
    #[serde(default)]
    pub rust_sources_sha256: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rust_sources_closure_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cargo_lock_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workspace_members_closure: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub resolved_features: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_cfg: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extracted_lean_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_lean_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contract_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline_contract_sha256: Option<String>,
    pub runtime_profile: RuntimeProfile,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime_manifest_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime_bundle_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_lock_sha256: Option<String>,
    pub toolchain_digest_sha256: String,
    #[serde(default)]
    pub native_clamp_adapter_enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub native_clamp_adapter_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub native_clamp_adapter_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifySummary {
    pub required_theorems: usize,
    pub verified_theorems: usize,
    pub diagnostic_passed_theorems: usize,
    pub counterexample_count: usize,
    pub error_count: usize,
    pub pending_obligation_count: usize,
    pub mapped_unproved_functions: usize,
    pub unmapped_functions: usize,
    pub ungrounded_mappings: usize,
    pub unextracted_functions: usize,
}

struct VerifyContext<'a> {
    cfg: &'a ResolvedVerifyConfig,
    toolchain: &'a ResolvedToolchain,
    doctor: DoctorReport,
    runtime_inspection: RuntimeBundleInspection,
    baseline_audit: Option<BaselineAudit>,
    inputs: InputDigests,
    raw_cache_dir: Option<PathBuf>,
    cache_root: Option<PathBuf>,
    cache_report: CacheReport,
    started: Instant,
}

pub fn run_verify(args: &VerifyArgs, toolchain_args: &ToolchainArgs) -> Result<VerifyReport> {
    let started = Instant::now();
    let cwd = env::current_dir().context("resolve current directory")?;
    let cfg = resolve_verify_config(args, &cwd)?;
    let effective_doctor_mode = cfg
        .baseline_contract
        .as_ref()
        .map(|b| b.mode.max(cfg.mode))
        .unwrap_or(cfg.mode);
    let toolchain = discover_toolchain(toolchain_args);
    let (doctor, runtime_inspection) =
        run_doctor_with_inspection(&toolchain, effective_doctor_mode, &cfg.runtime);

    let initial_cache_report = toolchain
        .cache_dir
        .as_deref()
        .map(CacheReport::enabled)
        .unwrap_or_else(CacheReport::disabled);

    let baseline_audit = evaluate_baseline_policy(&cfg);
    if let Some(ref audit) = baseline_audit {
        if !audit.passed {
            let inputs = safe_input_digests(&cfg, &doctor, &runtime_inspection.report);
            return Ok(build_baseline_failure_report(
                &cfg,
                inputs,
                initial_cache_report,
                doctor,
                runtime_inspection.report,
                audit.clone(),
                started,
            ));
        }
    }

    if let Some(ref cfg_err) = cfg.candidate_config_error {
        let inputs = safe_input_digests(&cfg, &doctor, &runtime_inspection.report);
        let diag = simple_diag(
            DiagnosticStage::Baseline,
            RootCauseCategory::BaselineViolation,
            cfg_err.clone(),
        );
        return Ok(build_early_failure(
            &cfg,
            cfg.package.as_deref().unwrap_or("unknown"),
            inputs,
            initial_cache_report,
            doctor,
            runtime_inspection.report,
            baseline_audit,
            0,
            vec![cfg_err.clone()],
            vec![diag],
            cfg_err.clone(),
            started,
        ));
    }

    let (prelude_text, prelude_source, prelude_sha) = load_prelude(&cfg)?;
    let (helper_texts, helpers_sha) = load_text_files(&cfg.helpers, &cfg.base_dir, "helper")?;
    let (spec_texts, specs_sha) = load_text_files(&cfg.specs, &cfg.base_dir, "spec")?;
    let inputs = build_initial_inputs(
        &cfg,
        &doctor,
        &runtime_inspection.report,
        prelude_source,
        prelude_sha,
        helpers_sha,
        specs_sha,
    );

    if !doctor.healthy {
        let mut inputs = inputs;
        if inputs.manifest_sha256.is_empty() {
            inputs.manifest_sha256 = safe_manifest_sha256(&cfg.manifest).unwrap_or_default();
        }
        return Ok(failed_preflight_report(
            &cfg,
            inputs,
            initial_cache_report,
            doctor,
            runtime_inspection.report,
            baseline_audit,
            started,
        ));
    }

    // Pre-check cache root path integrity & protected runtime bundle overlap with ZERO mkdir
    // (applies under BOTH `aeneas_core` and `minimal_prelude` whenever any runtime bundle path is
    // configured via CLI `--runtime-bundle` or contract config). Actual `mkdir` is deferred until
    // after workspace closure resolution so workspace/target/member overlaps also fail before mkdir.
    let protected_runtime_roots =
        collect_protected_runtime_roots(&cfg, &toolchain, &runtime_inspection);
    let rt_forbidden: Vec<(&str, &Path)> = protected_runtime_roots
        .iter()
        .map(|p| ("configured runtime bundle", p.as_path()))
        .collect();
    let (raw_cache_dir, mut cache_report) = match &toolchain.cache_dir {
        Some(raw_dir) => {
            if let Err(cache_err) = precheck_cache_root_no_mkdir_with_forbidden(
                raw_dir,
                runtime_inspection.bundle_root.as_deref(),
                &rt_forbidden,
            ) {
                let mut bad_cache = CacheReport::enabled(raw_dir);
                bad_cache.extract = CacheLayerReport::corrupted(None, cache_err.to_string());
                let msg = cache_err.to_string();
                let diag = simple_diag(
                    DiagnosticStage::Preflight,
                    RootCauseCategory::CacheIntegrityError,
                    msg.clone(),
                );
                return Ok(build_early_failure(
                    &cfg,
                    cfg.package.as_deref().unwrap_or("unknown"),
                    inputs,
                    bad_cache,
                    doctor,
                    runtime_inspection.report,
                    baseline_audit,
                    cfg.required_theorems.len(),
                    vec![msg.clone()],
                    vec![diag],
                    msg,
                    started,
                ));
            }
            (Some(raw_dir.clone()), CacheReport::enabled(raw_dir))
        }
        None => (None, CacheReport::disabled()),
    };
    if cfg.mode == VerificationMode::Lightweight && cache_report.enabled {
        cache_report.model = CacheLayerReport::not_applicable(
            "lightweight mode compiles combined Verify.lean without Model.olean",
        );
    }

    let ctx = VerifyContext {
        cfg: &cfg,
        toolchain: &toolchain,
        doctor,
        runtime_inspection,
        baseline_audit,
        inputs,
        raw_cache_dir,
        cache_root: None,
        cache_report,
        started,
    };

    if cfg.mode.is_strict_or_higher() {
        let contract = cfg
            .contract
            .as_ref()
            .context("strict/critical mode requires a resolved formal contract")?;
        return run_strict_or_critical(ctx, contract, &prelude_text, &spec_texts);
    }

    run_lightweight(ctx, &prelude_text, &helper_texts, &spec_texts)
}

fn build_initial_inputs(
    cfg: &ResolvedVerifyConfig,
    doctor: &DoctorReport,
    runtime: &RuntimeProbeReport,
    prelude_source: String,
    prelude_sha: String,
    helpers_sha: BTreeMap<String, String>,
    specs_sha: BTreeMap<String, String>,
) -> InputDigests {
    InputDigests {
        manifest_sha256: String::new(),
        prelude_source,
        prelude_sha256: Some(prelude_sha),
        helpers_sha256: helpers_sha,
        specs_sha256: specs_sha,
        rust_sources_sha256: BTreeMap::new(),
        rust_sources_closure_sha256: None,
        cargo_lock_sha256: None,
        workspace_members_closure: Vec::new(),
        resolved_features: BTreeMap::new(),
        active_cfg: Vec::new(),
        extracted_lean_sha256: None,
        model_lean_sha256: None,
        contract_sha256: cfg.contract.as_ref().map(|c| c.contract_sha256.clone()),
        baseline_contract_sha256: cfg
            .baseline_contract
            .as_ref()
            .map(|b| b.contract_sha256.clone()),
        runtime_profile: cfg.runtime.profile,
        runtime_manifest_sha256: runtime.manifest_sha256.clone(),
        runtime_bundle_sha256: runtime.bundle_sha256.clone(),
        tool_lock_sha256: cfg
            .runtime
            .tool_lock_sha256
            .clone()
            .or_else(|| doctor.tool_lock_sha256.clone()),
        toolchain_digest_sha256: doctor.toolchain_digest_sha256.clone(),
        native_clamp_adapter_enabled: runtime.native_clamp_adapter_enabled,
        native_clamp_adapter_id: runtime.native_clamp_adapter_id.clone(),
        native_clamp_adapter_sha256: runtime.native_clamp_adapter_sha256.clone(),
    }
}

fn evaluate_baseline_policy(cfg: &ResolvedVerifyConfig) -> Option<BaselineAudit> {
    if let Some(ref baseline) = cfg.baseline_contract {
        let eff_build = EffectiveBuildFlags {
            features: &cfg.features,
            no_default_features: cfg.no_default_features,
            cfg: &cfg.cfg,
            require_lockfile: cfg.require_lockfile,
        };
        let mut audit = verify_against_baseline_with_build(
            baseline,
            cfg.mode,
            cfg.runtime.profile,
            &eff_build,
            cfg.contract.as_ref(),
        );
        if let Some(ref cfg_err) = cfg.candidate_config_error {
            audit.passed = false;
            audit.violations.push(cfg_err.clone());
        }
        return Some(audit);
    }
    if cfg.require_baseline {
        return Some(BaselineAudit {
            baseline_attested: false,
            baseline_contract_sha256: None,
            candidate_contract_sha256: cfg.contract.as_ref().map(|c| c.contract_sha256.clone()),
            passed: false,
            violations: vec![
                "`--require-baseline` was set but `--baseline-contract` was not provided"
                    .to_string(),
            ],
        });
    }
    if cfg.mode.is_strict_or_higher() {
        return Some(BaselineAudit {
            baseline_attested: false,
            baseline_contract_sha256: None,
            candidate_contract_sha256: cfg.contract.as_ref().map(|c| c.contract_sha256.clone()),
            passed: true,
            violations: Vec::new(),
        });
    }
    None
}

fn run_strict_or_critical(
    mut ctx: VerifyContext<'_>,
    contract: &ResolvedContract,
    prelude_text: &str,
    spec_texts: &[String],
) -> Result<VerifyReport> {
    let isolated = match prepare_isolated_crate_for_config(ctx.cfg, ctx.toolchain) {
        Ok(iso) => iso,
        Err(ws_err) => {
            return Ok(build_workspace_prep_failure_report(
                ctx,
                ws_err,
                contract.theorems.len(),
                contract.coverage.enabled,
            ));
        }
    };
    attach_workspace_inputs(&mut ctx.inputs, &isolated);
    let crate_name = isolated.crate_name.clone();
    let crate_ns = isolated.crate_ident.clone();

    if let Err(cache_err) = finalize_cache_root_after_workspace(&mut ctx, &isolated) {
        return Ok(build_extract_cache_failure_report(
            ctx,
            &crate_name,
            cache_err,
            contract.theorems.len(),
            contract.coverage.enabled,
        ));
    }

    if let Some(starter_err) = check_starter_forbidden(spec_texts) {
        let diag = simple_diag(
            DiagnosticStage::Baseline,
            RootCauseCategory::ForbiddenConstruct,
            starter_err.clone(),
        );
        return Ok(build_early_failure(
            ctx.cfg,
            &crate_name,
            ctx.inputs,
            ctx.cache_report,
            ctx.doctor,
            ctx.runtime_inspection.report,
            ctx.baseline_audit,
            contract.theorems.len(),
            vec![starter_err.clone()],
            vec![diag],
            starter_err,
            ctx.started,
        ));
    }

    let extract_key = compute_extract_key_if_cached(&ctx, &isolated)?;
    let extract_cache_ctx = match (&ctx.cache_root, &extract_key) {
        (Some(root), Some(key)) => Some(ExtractCacheContext {
            cache_root: root,
            cache_key: key,
        }),
        _ => None,
    };

    let extracted =
        run_hax_extraction_with_cache(&isolated, ctx.cfg, ctx.toolchain, extract_cache_ctx)?;
    ctx.cache_report.extract = extracted.cache_report;
    attach_rust_sources_digest(&mut ctx.inputs, extracted.rust_sources_sha256);
    let extract_code = Some(extracted.extract_output.exit_code);

    if let Some(cache_err) = extracted.cache_integrity_error {
        return Ok(build_extract_cache_failure_report(
            ctx,
            &crate_name,
            cache_err,
            contract.theorems.len(),
            contract.coverage.enabled,
        ));
    }

    let Some(extracted_body) = extracted.extracted_lean else {
        finalize_verification_scope_key(&mut ctx);
        return Ok(build_strict_extract_or_assemble_failure(
            ctx,
            contract,
            &crate_name,
            &isolated.crate_dir,
            extract_code,
            extracted.extract_output,
            extracted.assembly_error,
            extracted.external_def_diagnostics,
            extracted.native_clamp_audit,
        ));
    };

    ctx.inputs.extracted_lean_sha256 = Some(sha256_bytes(extracted_body.as_bytes()));

    let compat_adapter_lean = (ctx.cfg.runtime.native_clamp_adapter
        && ctx.runtime_inspection.report.native_clamp_adapter_enabled
        && extracted
            .native_clamp_audit
            .as_ref()
            .is_some_and(|a| a.llbc_verified))
    .then_some(NATIVE_CLAMP_ADAPTER_LEAN);

    let model_cache = match (&ctx.cache_root, &extract_key) {
        (Some(root), Some(key)) => Some(ModelCacheContext {
            cache_root: root,
            extract_cache_key: key,
            prelude_source: &ctx.inputs.prelude_source,
            prelude_sha256: ctx.inputs.prelude_sha256.as_deref(),
            helpers_sha256: &ctx.inputs.helpers_sha256,
            tool_lock_sha256: ctx.inputs.tool_lock_sha256.as_deref(),
            toolchain_digest_sha256: &ctx.inputs.toolchain_digest_sha256,
            runtime_manifest_sha256: ctx.inputs.runtime_manifest_sha256.as_deref(),
            runtime_bundle_sha256: ctx.inputs.runtime_bundle_sha256.as_deref(),
            native_clamp_adapter_enabled: ctx.inputs.native_clamp_adapter_enabled,
            native_clamp_adapter_sha256: ctx.inputs.native_clamp_adapter_sha256.as_deref(),
        }),
        _ => None,
    };

    let cmp = run_lake_comparator(&ComparatorInput {
        workspace_dir: isolated._temp.path(),
        crate_ns: &crate_ns,
        prelude_text,
        extracted_body: &extracted_body,
        external_imports: &extracted.external_imports,
        spec_texts,
        contract,
        mode: ctx.cfg.mode,
        runtime_profile: ctx.cfg.runtime.profile,
        runtime_inspection: Some(&ctx.runtime_inspection),
        compat_adapter_lean,
        toolchain: ctx.toolchain,
        model_cache,
    })?;
    ctx.cache_report.model = cmp.model_cache_report.clone();
    finalize_verification_scope_key(&mut ctx);
    ctx.inputs.model_lean_sha256 = Some(cmp.report.model_lean_sha256.clone());

    let cfg_filter = ActiveCfgFilter::from_resolved(
        &isolated.target_resolved_features,
        &isolated.validated_cfgs,
    );
    let coverage = if cmp.cache_integrity_error.is_some() {
        None
    } else {
        run_coverage_phase(
            &isolated.crate_dir,
            &crate_ns,
            &isolated.crate_rel_dir,
            &cfg_filter,
            contract,
            ctx.cfg.baseline_contract.as_ref(),
            &extracted.extracted_decls,
            &cmp.proved_theorems,
            &cmp.elaborated_type_constants,
        )
    };

    Ok(assemble_strict_report(
        ctx,
        contract,
        crate_name,
        extract_code,
        cmp,
        coverage,
        extracted.native_clamp_audit,
    ))
}

#[allow(clippy::too_many_arguments)]
fn build_strict_extract_or_assemble_failure(
    ctx: VerifyContext<'_>,
    contract: &ResolvedContract,
    crate_name: &str,
    crate_dir: &Path,
    extract_code: Option<i32>,
    extract_output: crate::process::CommandOutput,
    assembly_error: Option<String>,
    external_diags: Vec<StructuredDiagnostic>,
    native_clamp_audit: Option<NativeClampAuditReport>,
) -> VerifyReport {
    let needs_lean_kernel = ctx.cfg.mode.is_strict_or_higher();
    let needs_nanoda = ctx.cfg.mode == VerificationMode::Critical;
    let mut stages =
        StageBreakdown::not_run_all(needs_lean_kernel, needs_nanoda, contract.coverage.enabled);
    let (errors, structured_diagnostics) = if let Some(asm_err) = assembly_error {
        stages.extract = StageOutcome::passed(extract_code, 1, None);
        stages.assemble = StageOutcome::failed(None, 1, 0, 1, Some(asm_err.clone()));
        let diags = if external_diags.is_empty() {
            vec![simple_diag(
                DiagnosticStage::Assemble,
                RootCauseCategory::AssemblyError,
                asm_err.clone(),
            )]
        } else {
            external_diags
        };
        (vec![asm_err], diags)
    } else {
        let msg = format_extract_failure(&extract_output);
        stages.extract = StageOutcome::failed(extract_code, 1, 0, 1, Some(msg.clone()));
        let diags = classify_extract_diagnostics(&extract_output, Some(crate_dir));
        (vec![msg], diags)
    };

    build_report_from_parts(
        ctx.cfg,
        crate_name.to_string(),
        false,
        ctx.inputs,
        ctx.cache_report,
        stages,
        Vec::new(),
        Vec::new(),
        errors,
        structured_diagnostics,
        extract_code,
        None,
        tail_chars(&extract_output.combined(), DIAGNOSTICS_TAIL_BYTES),
        ctx.doctor,
        ctx.runtime_inspection.report,
        ctx.baseline_audit,
        None,
        None,
        native_clamp_audit,
        Vec::new(),
        contract.theorems.len(),
        ctx.started,
    )
}

fn assemble_strict_report(
    ctx: VerifyContext<'_>,
    contract: &ResolvedContract,
    crate_name: String,
    extract_code: Option<i32>,
    cmp: ComparatorOutcome,
    coverage: Option<CoverageReport>,
    native_clamp_audit: Option<NativeClampAuditReport>,
) -> VerifyReport {
    let mut errors = cmp.report.errors.clone();
    let mut pending = Vec::new();
    let mut structured = cmp.static_diagnostics.clone();
    if let Some(ref cache_err) = cmp.cache_integrity_error {
        structured.push(simple_diag(
            DiagnosticStage::Lean,
            RootCauseCategory::CacheIntegrityError,
            cache_err.to_string(),
        ));
    } else if structured.is_empty() && !cmp.report.solution_okay {
        structured.extend(classify_lean_diagnostics(
            &cmp.command_output.combined(),
            cmp.report.exit_code,
            DiagnosticStage::Lean,
        ));
    }
    if let Some(ref cov) = coverage {
        errors.extend(cov.errors.clone());
        pending.extend(cov.pending_obligations.clone());
        structured.extend(collect_coverage_diagnostics(cov));
    }

    let stages = build_strict_stages(
        ctx.cfg.mode,
        contract,
        extract_code,
        &cmp.report,
        &cmp.static_diagnostics,
        coverage.as_ref(),
    );
    let coverage_ok = coverage.as_ref().map(|c| c.passed).unwrap_or(true);
    let passed = cmp.cache_integrity_error.is_none()
        && errors.is_empty()
        && coverage_ok
        && !cmp.theorems.is_empty();
    let diag_text = tail_chars(&cmp.command_output.combined(), DIAGNOSTICS_TAIL_BYTES);
    let lean_code = cmp.report.exit_code;

    build_report_from_parts(
        ctx.cfg,
        crate_name,
        passed,
        ctx.inputs,
        ctx.cache_report,
        stages,
        cmp.theorems,
        cmp.counterexamples,
        errors,
        structured,
        extract_code,
        lean_code,
        diag_text,
        ctx.doctor,
        ctx.runtime_inspection.report,
        ctx.baseline_audit,
        Some(cmp.report),
        coverage,
        native_clamp_audit,
        pending,
        contract.theorems.len(),
        ctx.started,
    )
}

fn build_strict_stages(
    mode: VerificationMode,
    contract: &ResolvedContract,
    extract_code: Option<i32>,
    cmp: &ComparatorReport,
    static_diags: &[StructuredDiagnostic],
    coverage: Option<&CoverageReport>,
) -> StageBreakdown {
    let thm_count = contract.theorems.len();
    let static_rejected = !static_diags.is_empty();
    let assemble = if static_rejected {
        StageOutcome::failed(None, 1, 0, 1, Some(static_rejection_detail(static_diags)))
    } else {
        StageOutcome::passed(None, 1, None)
    };
    let lean = build_strict_lean_stage(static_rejected, cmp, thm_count);
    let lean_kernel = build_lean_kernel_stage(cmp, thm_count);
    let nanoda_kernel = build_nanoda_kernel_stage(mode, cmp, thm_count);
    let unmapped = build_coverage_stage(contract.coverage.enabled, coverage);

    StageBreakdown {
        extract: StageOutcome::passed(extract_code, 1, None),
        assemble,
        lean,
        lean_kernel,
        nanoda_kernel,
        unmapped,
    }
}

fn static_rejection_detail(static_diags: &[StructuredDiagnostic]) -> String {
    let has_model = static_diags
        .iter()
        .any(|d| d.stage == DiagnosticStage::Assemble);
    let has_solution = static_diags
        .iter()
        .any(|d| d.stage == DiagnosticStage::Lean);
    match (has_model, has_solution) {
        (true, true) => {
            "static policy rejected forbidden construct(s) in Model.lean and Solution.lean before Lean compilation".to_string()
        }
        (true, false) => {
            "static policy rejected forbidden construct(s) in Model.lean before Lean compilation".to_string()
        }
        (false, true) => {
            "static policy rejected forbidden construct(s) in Solution.lean before Lean compilation".to_string()
        }
        (false, false) => "static policy rejected candidate before Lean compilation".to_string(),
    }
}

fn build_strict_lean_stage(
    static_rejected: bool,
    cmp: &ComparatorReport,
    thm_count: usize,
) -> StageOutcome {
    if static_rejected {
        return StageOutcome::not_run_with_detail(
            "Lean compiler not run: static policy rejected forbidden construct before compilation",
        );
    }
    if !cmp.lean_build_passed {
        return StageOutcome::failed(
            cmp.exit_code,
            thm_count.max(1),
            0,
            thm_count.max(1),
            Some("Lean compilation/export failed".to_string()),
        );
    }
    if !cmp.lean_kernel_ran && !cmp.nanoda_kernel_ran && !cmp.solution_okay {
        return StageOutcome::failed(
            cmp.exit_code,
            thm_count.max(1),
            0,
            thm_count.max(1),
            Some("comparator pre-kernel check rejected candidate before kernels ran".to_string()),
        );
    }
    StageOutcome::passed(Some(0), thm_count, None)
}

fn build_lean_kernel_stage(cmp: &ComparatorReport, thm_count: usize) -> StageOutcome {
    if cmp.lean_kernel_accepted {
        StageOutcome::passed(Some(0), thm_count, None)
    } else if cmp.lean_kernel_ran {
        StageOutcome::failed(
            cmp.exit_code,
            thm_count.max(1),
            0,
            thm_count.max(1),
            Some("Lean default kernel did not accept candidate solution".to_string()),
        )
    } else {
        StageOutcome::not_run()
    }
}

fn build_nanoda_kernel_stage(
    mode: VerificationMode,
    cmp: &ComparatorReport,
    thm_count: usize,
) -> StageOutcome {
    if mode != VerificationMode::Critical {
        return StageOutcome::not_applicable(
            "nanoda external kernel applies only to critical mode",
        );
    }
    if cmp.nanoda_kernel_accepted == Some(true) {
        StageOutcome::passed(Some(0), thm_count, None)
    } else if cmp.nanoda_kernel_ran {
        StageOutcome::failed(
            cmp.exit_code,
            thm_count.max(1),
            0,
            thm_count.max(1),
            Some("external kernel nanoda_bin did not accept candidate solution".to_string()),
        )
    } else {
        StageOutcome::not_run()
    }
}

fn build_coverage_stage(enabled: bool, coverage: Option<&CoverageReport>) -> StageOutcome {
    if !enabled {
        return StageOutcome::not_applicable("obligation coverage disabled in contract");
    }
    let Some(cov) = coverage else {
        return StageOutcome::not_run();
    };
    let s = &cov.summary;
    let mapping_gaps = s.unmapped_functions
        + s.ungrounded_mappings
        + s.syn_only_unextracted_functions
        + s.stale_obligations
        + s.invalid_waivers;
    let detail = Some(format!(
        "unmapped={}, ungrounded={}, unextracted={}, stale={}, invalid_waivers={}, mapped_unproved={}",
        s.unmapped_functions,
        s.ungrounded_mappings,
        s.syn_only_unextracted_functions,
        s.stale_obligations,
        s.invalid_waivers,
        s.mapped_theorem_failed_functions
    ));
    if mapping_gaps == 0 && cov.errors.is_empty() {
        StageOutcome::passed(None, cov.functions.len(), detail)
    } else {
        let failed = mapping_gaps.max(cov.errors.len());
        let ok_cnt = s.contract_covered_theorems_verified_functions
            + s.waived_functions
            + s.mapped_theorem_failed_functions;
        StageOutcome::failed(None, ok_cnt + failed, ok_cnt, failed, detail)
    }
}

fn collect_coverage_diagnostics(cov: &CoverageReport) -> Vec<StructuredDiagnostic> {
    let mut diags = Vec::new();
    for rec in &cov.functions {
        let category = match rec.registration_status.as_str() {
            "unmapped" => Some(RootCauseCategory::UnmappedFunction),
            "mapped_ungrounded" => Some(RootCauseCategory::UngroundedMapping),
            "syn_only_unextracted" => Some(RootCauseCategory::UnextractedFunction),
            "waiver_rejected" => Some(RootCauseCategory::InvalidWaiver),
            _ => None,
        };
        if let Some(cat) = category {
            let span = rec.file.as_ref().map(|f| SourceSpan {
                file: f.clone(),
                line: rec.line,
                col: rec.col,
                end_line: None,
                end_col: None,
            });
            diags.push(StructuredDiagnostic {
                stage: DiagnosticStage::Coverage,
                category: cat,
                message: format!(
                    "function `{}` coverage status `{}` (grounding `{}`)",
                    rec.function, rec.registration_status, rec.mapping_grounding
                ),
                span,
                exit_code: None,
                symbol: Some(rec.function.clone()),
            });
        }
    }
    for p in &cov.pending_obligations {
        if p.source == "contract_only" {
            diags.push(StructuredDiagnostic {
                stage: DiagnosticStage::Coverage,
                category: RootCauseCategory::StaleObligation,
                message: p.reason.clone(),
                span: None,
                exit_code: None,
                symbol: Some(p.function.clone()),
            });
        }
    }
    diags
}

fn check_starter_forbidden(spec_texts: &[String]) -> Option<String> {
    let refs: Vec<&str> = spec_texts.iter().map(String::as_str).collect();
    let discovered = discover_printed_theorems(&refs);
    if discovered.iter().any(|t| t == STARTER_THEOREM_NAME)
        || spec_texts
            .iter()
            .any(|s| s.contains(&format!("theorem {STARTER_THEOREM_NAME}")))
    {
        return Some(format!(
            "`{STARTER_THEOREM_NAME}` is forbidden in strict/critical verification mode"
        ));
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn run_coverage_phase(
    isolated_crate_dir: &Path,
    crate_ns: &str,
    crate_rel_dir: &str,
    cfg_filter: &ActiveCfgFilter,
    contract: &ResolvedContract,
    baseline_contract: Option<&ResolvedContract>,
    extracted_decls: &[ExtractedLeanDecl],
    proved_theorems: &std::collections::BTreeSet<String>,
    elaborated_type_constants: &BTreeMap<String, std::collections::BTreeSet<String>>,
) -> Option<CoverageReport> {
    if !contract.coverage.enabled {
        return None;
    }
    let syn_scan = match scan_rust_crate_full_with_cfg(
        isolated_crate_dir,
        crate_ns,
        &contract.coverage,
        cfg_filter,
    ) {
        Ok(scan) => scan,
        Err(err) => {
            return Some(failed_coverage_report(format!("syn scan failed: {err}")));
        }
    };
    let llbc = match parse_charon_llbc_with_workspace_context(
        isolated_crate_dir,
        crate_ns,
        crate_rel_dir,
        &syn_scan.all_fns,
        &syn_scan.derive_sites,
    ) {
        Ok(res) => res,
        Err(err) => {
            return Some(failed_coverage_report(format!(
                "Charon LLBC verification failed: {err}"
            )));
        }
    };
    let lean_const_by_function =
        match build_lean_const_map(&llbc.functions, &syn_scan.all_fns, extracted_decls) {
            Ok(map) => map,
            Err(err) => {
                return Some(failed_coverage_report(format!(
                    "Lean constant alignment failed: {err}"
                )));
            }
        };
    Some(evaluate_obligation_coverage(&CoverageEvalInput {
        contract,
        baseline_contract,
        syn_fns: &syn_scan.filtered_fns,
        llbc_fns: &llbc.functions,
        llbc_path: Some(&llbc.llbc_path),
        skipped_derived_helper_impls: &llbc.skipped_derived_helper_impls,
        lean_const_by_function: &lean_const_by_function,
        proved_theorems,
        elaborated_type_constants,
    }))
}

fn failed_coverage_report(error: String) -> CoverageReport {
    CoverageReport {
        enabled: true,
        passed: false,
        scope_note: "Obligation coverage tracks contract registration & theorem-dependency grounding; Lean/nanoda kernels verify declared theorem statements, not unstated business requirements.".to_string(),
        llbc_path: None,
        summary: Default::default(),
        functions: Vec::new(),
        skipped_derived_helper_impls: Vec::new(),
        pending_obligations: Vec::new(),
        errors: vec![error],
    }
}

fn run_lightweight(
    mut ctx: VerifyContext<'_>,
    prelude_text: &str,
    helper_texts: &[String],
    spec_texts: &[String],
) -> Result<VerifyReport> {
    let required_theorems = resolve_theorems(ctx.cfg, spec_texts);
    let injection_diags =
        collect_lightweight_compat_injection_diags(prelude_text, helper_texts, spec_texts);
    if !injection_diags.is_empty() {
        let errors: Vec<String> = injection_diags.iter().map(|d| d.message.clone()).collect();
        let diag_text = errors.join("\n");
        return Ok(build_early_failure(
            ctx.cfg,
            ctx.cfg.package.as_deref().unwrap_or("unknown"),
            ctx.inputs,
            ctx.cache_report,
            ctx.doctor,
            ctx.runtime_inspection.report,
            ctx.baseline_audit,
            required_theorems.len(),
            errors,
            injection_diags,
            diag_text,
            ctx.started,
        ));
    }
    let isolated = match prepare_isolated_crate_for_config(ctx.cfg, ctx.toolchain) {
        Ok(iso) => iso,
        Err(ws_err) => {
            return Ok(build_workspace_prep_failure_report(
                ctx,
                ws_err,
                required_theorems.len(),
                false,
            ));
        }
    };
    attach_workspace_inputs(&mut ctx.inputs, &isolated);
    let crate_name = isolated.crate_name.clone();
    if let Err(cache_err) = finalize_cache_root_after_workspace(&mut ctx, &isolated) {
        return Ok(build_extract_cache_failure_report(
            ctx,
            &crate_name,
            cache_err,
            required_theorems.len(),
            false,
        ));
    }
    let extract_key = compute_extract_key_if_cached(&ctx, &isolated)?;
    let extract_cache_ctx = match (&ctx.cache_root, &extract_key) {
        (Some(root), Some(key)) => Some(ExtractCacheContext {
            cache_root: root,
            cache_key: key,
        }),
        _ => None,
    };
    let result = run_extraction_and_lean_with_cache(
        &isolated,
        ctx.cfg,
        ctx.toolchain,
        &ctx.runtime_inspection,
        prelude_text,
        helper_texts,
        spec_texts,
        extract_cache_ctx,
    )?;
    ctx.cache_report.extract = result.cache_report.clone();
    finalize_verification_scope_key(&mut ctx);

    if let Some(cache_err) = result.cache_integrity_error {
        return Ok(build_extract_cache_failure_report(
            ctx,
            &crate_name,
            cache_err,
            required_theorems.len(),
            false,
        ));
    }

    attach_rust_sources_digest(&mut ctx.inputs, result.rust_sources_sha256.clone());
    if let Some(ref ext) = result.extracted_lean {
        ctx.inputs.extracted_lean_sha256 = Some(sha256_bytes(ext.as_bytes()));
    }
    if let Some(ref model) = result.model_lean {
        ctx.inputs.model_lean_sha256 = Some(sha256_bytes(model.as_bytes()));
    }

    Ok(build_lightweight_report(
        ctx,
        &crate_name,
        &isolated.crate_dir,
        &required_theorems,
        result,
    ))
}

fn collect_lightweight_compat_injection_diags(
    prelude_text: &str,
    helper_texts: &[String],
    spec_texts: &[String],
) -> Vec<StructuredDiagnostic> {
    let mut combined = String::from(prelude_text);
    for helper in helper_texts {
        if !combined.is_empty() {
            combined.push_str("\n\n");
        }
        combined.push_str(helper);
    }
    let mut diags = detect_user_compat_alias_injection(
        "Model.lean(prelude+helpers)",
        &combined,
        DiagnosticStage::Assemble,
    );
    if !diags.is_empty() {
        return diags;
    }
    for spec in spec_texts {
        if !combined.is_empty() {
            combined.push_str("\n\n");
        }
        combined.push_str(spec);
    }
    diags.extend(detect_user_compat_alias_injection(
        "Verify.lean(prelude+helpers+specs)",
        &combined,
        DiagnosticStage::Lean,
    ));
    diags
}

fn build_lightweight_report(
    ctx: VerifyContext<'_>,
    crate_name: &str,
    crate_dir: &Path,
    required_theorems: &[String],
    result: ExtractionResult,
) -> VerifyReport {
    let extract_code = Some(result.extract_output.exit_code);
    let mut stages = StageBreakdown::not_run_all(false, false, false);

    if result.extract_output.timed_out || result.extract_output.exit_code != 0 {
        let msg = format_extract_failure(&result.extract_output);
        stages.extract = StageOutcome::failed(extract_code, 1, 0, 1, Some(msg.clone()));
        let diags = classify_extract_diagnostics(&result.extract_output, Some(crate_dir));
        return build_report_from_parts(
            ctx.cfg,
            crate_name.to_string(),
            false,
            ctx.inputs,
            ctx.cache_report,
            stages,
            Vec::new(),
            Vec::new(),
            vec![msg],
            diags,
            extract_code,
            None,
            tail_chars(&result.extract_output.combined(), DIAGNOSTICS_TAIL_BYTES),
            ctx.doctor,
            ctx.runtime_inspection.report,
            ctx.baseline_audit,
            None,
            None,
            result.native_clamp_audit,
            Vec::new(),
            required_theorems.len(),
            ctx.started,
        );
    }

    stages.extract = StageOutcome::passed(extract_code, 1, None);
    if let Some(err) = result.assembly_error {
        stages.assemble = StageOutcome::failed(None, 1, 0, 1, Some(err.clone()));
        let diags = if result.external_def_diagnostics.is_empty() {
            vec![simple_diag(
                DiagnosticStage::Assemble,
                RootCauseCategory::AssemblyError,
                err.clone(),
            )]
        } else {
            result.external_def_diagnostics
        };
        return build_report_from_parts(
            ctx.cfg,
            crate_name.to_string(),
            false,
            ctx.inputs,
            ctx.cache_report,
            stages,
            Vec::new(),
            Vec::new(),
            vec![err],
            diags,
            extract_code,
            None,
            tail_chars(&result.extract_output.combined(), DIAGNOSTICS_TAIL_BYTES),
            ctx.doctor,
            ctx.runtime_inspection.report,
            ctx.baseline_audit,
            None,
            None,
            result.native_clamp_audit,
            Vec::new(),
            required_theorems.len(),
            ctx.started,
        );
    }

    stages.assemble = StageOutcome::passed(None, 1, None);
    finalize_lightweight_lean(
        ctx,
        crate_name,
        required_theorems,
        extract_code,
        stages,
        result,
    )
}

fn finalize_lightweight_lean(
    ctx: VerifyContext<'_>,
    crate_name: &str,
    required_theorems: &[String],
    extract_code: Option<i32>,
    mut stages: StageBreakdown,
    result: ExtractionResult,
) -> VerifyReport {
    let Some(lean_out) = result.lean_output else {
        stages.lean = StageOutcome::not_run();
        return build_report_from_parts(
            ctx.cfg,
            crate_name.to_string(),
            false,
            ctx.inputs,
            ctx.cache_report,
            stages,
            Vec::new(),
            Vec::new(),
            vec!["lean process did not run".to_string()],
            Vec::new(),
            extract_code,
            None,
            String::new(),
            ctx.doctor,
            ctx.runtime_inspection.report,
            ctx.baseline_audit,
            None,
            None,
            result.native_clamp_audit,
            Vec::new(),
            required_theorems.len(),
            ctx.started,
        );
    };

    let combined = lean_out.combined();
    let lean_code = if lean_out.timed_out {
        -1
    } else {
        lean_out.exit_code
    };
    let mut audit = verify_axioms(
        &combined,
        lean_code,
        required_theorems,
        &ctx.cfg.allowed_axioms,
    );
    if lean_out.timed_out {
        audit.errors.push("lean verification timed out".to_string());
    }
    let counterexamples = extract_counterexamples(&combined);
    let mut structured = Vec::new();
    let mut static_errors = Vec::new();
    if let Some(ref model) = result.model_lean {
        for d in detect_forbidden_lean_constructs("Model.lean", model, DiagnosticStage::Assemble) {
            static_errors.push(d.message.clone());
            structured.push(d);
        }
    }
    audit.errors.extend(static_errors);
    let passed = audit.errors.is_empty()
        && !audit.theorems.is_empty()
        && audit.theorems.iter().all(|t| t.verified);

    let thm_total = required_theorems.len().max(1);
    if lean_code == 0 && !lean_out.timed_out && passed {
        stages.lean = StageOutcome::passed(
            Some(0),
            audit.theorems.len().max(1),
            Some("lightweight diagnostic check passed (not formally kernel-verified)".to_string()),
        );
    } else {
        let diag_ok = audit.theorems.iter().filter(|t| t.verified).count();
        let total = audit.theorems.len().max(thm_total);
        stages.lean = StageOutcome::failed(
            Some(lean_code),
            total,
            diag_ok,
            total.saturating_sub(diag_ok).max(1),
            None,
        );
    }
    stages.lean_kernel = StageOutcome::not_applicable(
        "lightweight mode is diagnostic-only and does not run comparator/kernel verification",
    );

    if !passed {
        structured.extend(classify_lean_diagnostics(
            &combined,
            Some(lean_code),
            DiagnosticStage::Lean,
        ));
    }

    build_report_from_parts(
        ctx.cfg,
        crate_name.to_string(),
        passed,
        ctx.inputs,
        ctx.cache_report,
        stages,
        audit.theorems,
        counterexamples,
        audit.errors,
        structured,
        extract_code,
        Some(lean_out.exit_code),
        tail_chars(&combined, DIAGNOSTICS_TAIL_BYTES),
        ctx.doctor,
        ctx.runtime_inspection.report,
        ctx.baseline_audit,
        None,
        None,
        result.native_clamp_audit,
        Vec::new(),
        required_theorems.len(),
        ctx.started,
    )
}

fn load_prelude(cfg: &ResolvedVerifyConfig) -> Result<(String, String, String)> {
    let Some(path) = &cfg.prelude else {
        let builtin = cfg.runtime.profile.builtin_prelude().to_string();
        let source = match cfg.runtime.profile {
            RuntimeProfile::MinimalPrelude => "builtin_minimal_prelude",
            RuntimeProfile::AeneasCore => "aeneas_core_runtime",
        };
        let sha = sha256_bytes(builtin.as_bytes());
        return Ok((builtin, source.to_string(), sha));
    };
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read Lean prelude {}", path.display()))?;
    let text =
        if cfg.runtime.profile == RuntimeProfile::AeneasCore && !raw.contains("import Aeneas") {
            format!("{}\n{raw}", cfg.runtime.profile.builtin_prelude())
        } else {
            raw
        };
    let sha = sha256_bytes(text.as_bytes());
    Ok((text, "custom_file".to_string(), sha))
}

fn load_text_files(
    paths: &[std::path::PathBuf],
    base_dir: &Path,
    label: &str,
) -> Result<(Vec<String>, BTreeMap<String, String>)> {
    let mut texts = Vec::new();
    let mut digests = BTreeMap::new();
    for path in paths {
        let text = fs::read_to_string(path)
            .with_context(|| format!("failed to read Lean {label} {}", path.display()))?;
        let key = path
            .strip_prefix(base_dir)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        digests.insert(key, sha256_bytes(text.as_bytes()));
        texts.push(text);
    }
    Ok((texts, digests))
}

fn attach_workspace_inputs(inputs: &mut InputDigests, isolated: &IsolatedWorkspace) {
    inputs.manifest_sha256 = isolated.manifest_sha256.clone();
    inputs.cargo_lock_sha256 = isolated.cargo_lock_sha256.clone();
    attach_rust_sources_digest(inputs, isolated.rust_sources_sha256.clone());
    if isolated.is_workspace || isolated.packages.len() > 1 {
        let mut members: Vec<String> = isolated
            .packages
            .iter()
            .map(|p| {
                if p.rel_dir.is_empty() {
                    p.package_name.clone()
                } else {
                    format!("{} ({})", p.package_name, p.rel_dir)
                }
            })
            .collect();
        members.sort();
        inputs.workspace_members_closure = members;
    }
    let has_any_feat = isolated
        .resolved_features_by_pkg
        .values()
        .any(|v| !v.is_empty());
    if has_any_feat || isolated.is_workspace || isolated.packages.len() > 1 {
        inputs.resolved_features = isolated.resolved_features_by_pkg.clone();
    }
    inputs.active_cfg = isolated.validated_cfgs.clone();
}

fn build_workspace_prep_failure_report(
    ctx: VerifyContext<'_>,
    ws_err: WorkspacePrepError,
    required_count: usize,
    needs_coverage: bool,
) -> VerifyReport {
    let needs_lean_kernel = ctx.cfg.mode.is_strict_or_higher();
    let needs_nanoda = ctx.cfg.mode == VerificationMode::Critical;
    let mut stages = StageBreakdown::not_run_all(needs_lean_kernel, needs_nanoda, needs_coverage);
    stages.extract = StageOutcome::failed(ws_err.exit_code, 1, 0, 1, Some(ws_err.message.clone()));
    let span = ws_err.path.as_ref().map(|p| SourceSpan {
        file: p.clone(),
        line: None,
        col: None,
        end_line: None,
        end_col: None,
    });
    let diag = StructuredDiagnostic {
        stage: DiagnosticStage::Extract,
        category: ws_err.category,
        message: ws_err.message.clone(),
        span,
        exit_code: ws_err.exit_code,
        symbol: None,
    };
    build_report_from_parts(
        ctx.cfg,
        ctx.cfg.package.as_deref().unwrap_or("unknown").to_string(),
        false,
        ctx.inputs,
        ctx.cache_report,
        stages,
        Vec::new(),
        Vec::new(),
        vec![ws_err.message],
        vec![diag],
        ws_err.exit_code,
        None,
        tail_chars(&ws_err.raw_diagnostics, DIAGNOSTICS_TAIL_BYTES),
        ctx.doctor,
        ctx.runtime_inspection.report,
        ctx.baseline_audit,
        None,
        None,
        None,
        Vec::new(),
        required_count,
        ctx.started,
    )
}

fn collect_protected_runtime_roots(
    cfg: &ResolvedVerifyConfig,
    toolchain: &ResolvedToolchain,
    inspection: &RuntimeBundleInspection,
) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for cand in [
        inspection.bundle_root.as_ref(),
        cfg.runtime.bundle_dir.as_ref(),
        toolchain.runtime_bundle.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        if !roots.contains(cand) {
            roots.push(cand.clone());
        }
    }
    roots
}

fn finalize_cache_root_after_workspace(
    ctx: &mut VerifyContext<'_>,
    isolated: &IsolatedWorkspace,
) -> std::result::Result<(), CacheIntegrityError> {
    let Some(ref raw_dir) = ctx.raw_cache_dir else {
        return Ok(());
    };
    let protected_rt =
        collect_protected_runtime_roots(ctx.cfg, ctx.toolchain, &ctx.runtime_inspection);
    let mut forbidden: Vec<(&str, &Path)> = protected_rt
        .iter()
        .map(|p| ("configured runtime bundle", p.as_path()))
        .collect();
    forbidden.push(("workspace root", isolated.source_workspace_root.as_path()));
    forbidden.push((
        "target package directory",
        isolated.source_crate_dir.as_path(),
    ));
    for pkg in &isolated.packages {
        forbidden.push(("workspace member directory", pkg.source_dir.as_path()));
    }
    match validate_cache_root_with_forbidden(
        raw_dir,
        ctx.runtime_inspection.bundle_root.as_deref(),
        &forbidden,
    ) {
        Ok(canon) => {
            ctx.cache_report.cache_dir = Some(canon.display().to_string());
            ctx.cache_root = Some(canon);
            Ok(())
        }
        Err(err) => {
            ctx.cache_report.extract = CacheLayerReport::corrupted(None, err.to_string());
            Err(err)
        }
    }
}

fn compute_extract_key_if_cached(
    ctx: &VerifyContext<'_>,
    isolated: &IsolatedWorkspace,
) -> Result<Option<String>> {
    if ctx.cache_root.is_none() {
        return Ok(None);
    }
    let deps: Vec<ExtractDepKeyEntry<'_>> = isolated
        .extract_deps
        .iter()
        .map(|d| ExtractDepKeyEntry {
            package_name: &d.package_name,
            crate_ident: &d.crate_ident,
            rel_dir: &d.rel_dir,
            has_default_feature: d.has_default_feature,
            resolved_features: &d.resolved_features,
        })
        .collect();
    let retained_cargo_env = canonical_retained_cargo_env(&ctx.toolchain.cargo_env);
    let isolated_temp_parent = isolated.temp_parent_dir.to_string_lossy();
    let input = ExtractCacheKeyInput {
        schema: EXTRACT_CACHE_SCHEMA,
        plugin_version: env!("CARGO_PKG_VERSION"),
        tool_lock_sha256: ctx.inputs.tool_lock_sha256.as_deref(),
        toolchain_digest_sha256: &ctx.inputs.toolchain_digest_sha256,
        manifest_sha256: &ctx.inputs.manifest_sha256,
        rust_sources_closure_sha256: ctx.inputs.rust_sources_closure_sha256.as_deref(),
        cargo_lock_sha256: ctx.inputs.cargo_lock_sha256.as_deref(),
        is_workspace: isolated.is_workspace,
        target_package: &isolated.crate_name,
        target_crate_ident: &isolated.crate_ident,
        target_rel_dir: &isolated.crate_rel_dir,
        target_has_default_feature: isolated.target_has_default_feature,
        target_resolved_features: &isolated.target_resolved_features,
        extract_deps: deps,
        requested_features: &ctx.cfg.features,
        no_default_features: ctx.cfg.no_default_features,
        resolved_features_by_pkg: &isolated.resolved_features_by_pkg,
        active_cfg: &isolated.validated_cfgs,
        include_namespaces: ctx.cfg.include_namespaces.as_deref(),
        charon_args: ctx.cfg.charon_args.as_deref(),
        aeneas_args: ctx.cfg.aeneas_args.as_deref(),
        keep_trait_impls: ctx.cfg.keep_trait_impls,
        extract_defs: &ctx.cfg.extract_defs,
        runtime_profile: ctx.cfg.runtime.profile,
        runtime_manifest_sha256: ctx.inputs.runtime_manifest_sha256.as_deref(),
        runtime_bundle_sha256: ctx.inputs.runtime_bundle_sha256.as_deref(),
        native_clamp_adapter_enabled: ctx.inputs.native_clamp_adapter_enabled,
        native_clamp_adapter_sha256: ctx.inputs.native_clamp_adapter_sha256.as_deref(),
        retained_cargo_env,
        isolated_temp_parent: &isolated_temp_parent,
    };
    Ok(Some(input.compute_key()?))
}

fn finalize_verification_scope_key(ctx: &mut VerifyContext<'_>) {
    if !ctx.cache_report.enabled {
        return;
    }
    let scope = VerificationScopeKeyInput {
        extract_cache_key: ctx.cache_report.extract.key_sha256.as_deref(),
        model_cache_key: ctx.cache_report.model.key_sha256.as_deref(),
        mode: ctx.cfg.mode,
        contract_sha256: ctx.inputs.contract_sha256.as_deref(),
        baseline_contract_sha256: ctx.inputs.baseline_contract_sha256.as_deref(),
        specs_sha256: &ctx.inputs.specs_sha256,
        allowed_axioms: ctx.cfg.allowed_axioms.iter().map(String::as_str).collect(),
    };
    ctx.cache_report.verification_scope_sha256 = scope.compute_key();
}

fn build_extract_cache_failure_report(
    mut ctx: VerifyContext<'_>,
    crate_name: &str,
    cache_err: CacheIntegrityError,
    required_count: usize,
    needs_coverage: bool,
) -> VerifyReport {
    finalize_verification_scope_key(&mut ctx);
    let needs_lean_kernel = ctx.cfg.mode.is_strict_or_higher();
    let needs_nanoda = ctx.cfg.mode == VerificationMode::Critical;
    let mut stages = StageBreakdown::not_run_all(needs_lean_kernel, needs_nanoda, needs_coverage);
    let msg = cache_err.to_string();
    stages.extract = StageOutcome::failed(Some(1), 1, 0, 1, Some(msg.clone()));
    let diag = simple_diag(
        DiagnosticStage::Extract,
        RootCauseCategory::CacheIntegrityError,
        msg.clone(),
    );
    build_report_from_parts(
        ctx.cfg,
        crate_name.to_string(),
        false,
        ctx.inputs,
        ctx.cache_report,
        stages,
        Vec::new(),
        Vec::new(),
        vec![msg.clone()],
        vec![diag],
        Some(1),
        None,
        msg,
        ctx.doctor,
        ctx.runtime_inspection.report,
        ctx.baseline_audit,
        None,
        None,
        None,
        Vec::new(),
        required_count,
        ctx.started,
    )
}

fn attach_rust_sources_digest(inputs: &mut InputDigests, map: BTreeMap<String, String>) {
    if !map.is_empty() {
        let mut hasher = Sha256::new();
        for (rel, sha) in &map {
            hasher.update(rel.as_bytes());
            hasher.update(b"=");
            hasher.update(sha.as_bytes());
            hasher.update(b"\n");
        }
        inputs.rust_sources_closure_sha256 = Some(format!("{:x}", hasher.finalize()));
    }
    inputs.rust_sources_sha256 = map;
}

fn safe_input_digests(
    cfg: &ResolvedVerifyConfig,
    doctor: &DoctorReport,
    runtime: &RuntimeProbeReport,
) -> InputDigests {
    let (prelude_source, prelude_sha) = match &cfg.prelude {
        Some(p) => ("custom_file".to_string(), sha256_file(p).ok()),
        None => {
            let src = match cfg.runtime.profile {
                RuntimeProfile::MinimalPrelude => "builtin_minimal_prelude",
                RuntimeProfile::AeneasCore => "aeneas_core_runtime",
            };
            let sha = sha256_bytes(cfg.runtime.profile.builtin_prelude().as_bytes());
            (src.to_string(), Some(sha))
        }
    };
    InputDigests {
        manifest_sha256: safe_manifest_sha256(&cfg.manifest).unwrap_or_default(),
        prelude_source,
        prelude_sha256: prelude_sha,
        helpers_sha256: BTreeMap::new(),
        specs_sha256: BTreeMap::new(),
        rust_sources_sha256: BTreeMap::new(),
        rust_sources_closure_sha256: None,
        cargo_lock_sha256: None,
        workspace_members_closure: Vec::new(),
        resolved_features: BTreeMap::new(),
        active_cfg: Vec::new(),
        extracted_lean_sha256: None,
        model_lean_sha256: None,
        contract_sha256: cfg.contract.as_ref().map(|c| c.contract_sha256.clone()),
        baseline_contract_sha256: cfg
            .baseline_contract
            .as_ref()
            .map(|b| b.contract_sha256.clone()),
        runtime_profile: cfg.runtime.profile,
        runtime_manifest_sha256: runtime.manifest_sha256.clone(),
        runtime_bundle_sha256: runtime.bundle_sha256.clone(),
        tool_lock_sha256: cfg
            .runtime
            .tool_lock_sha256
            .clone()
            .or_else(|| doctor.tool_lock_sha256.clone()),
        toolchain_digest_sha256: doctor.toolchain_digest_sha256.clone(),
        native_clamp_adapter_enabled: runtime.native_clamp_adapter_enabled,
        native_clamp_adapter_id: runtime.native_clamp_adapter_id.clone(),
        native_clamp_adapter_sha256: runtime.native_clamp_adapter_sha256.clone(),
    }
}

fn resolve_theorems(cfg: &ResolvedVerifyConfig, spec_texts: &[String]) -> Vec<String> {
    if !cfg.required_theorems.is_empty() {
        return cfg.required_theorems.clone();
    }
    let refs: Vec<&str> = spec_texts.iter().map(String::as_str).collect();
    discover_printed_theorems(&refs)
}

fn format_extract_failure(out: &crate::process::CommandOutput) -> String {
    if out.timed_out {
        "cargo-hax extraction timed out".to_string()
    } else {
        format!("cargo-hax extraction failed (exit {})", out.exit_code)
    }
}

fn build_baseline_failure_report(
    cfg: &ResolvedVerifyConfig,
    inputs: InputDigests,
    cache: CacheReport,
    doctor: DoctorReport,
    runtime: RuntimeProbeReport,
    audit: BaselineAudit,
    started: Instant,
) -> VerifyReport {
    let errors = audit.violations.clone();
    let structured: Vec<StructuredDiagnostic> = errors
        .iter()
        .map(|e| {
            simple_diag(
                DiagnosticStage::Baseline,
                RootCauseCategory::BaselineViolation,
                e.clone(),
            )
        })
        .collect();
    let diag = errors.join("\n");
    build_early_failure(
        cfg,
        cfg.package.as_deref().unwrap_or("unknown"),
        inputs,
        cache,
        doctor,
        runtime,
        Some(audit),
        cfg.required_theorems.len(),
        errors,
        structured,
        diag,
        started,
    )
}

fn failed_preflight_report(
    cfg: &ResolvedVerifyConfig,
    inputs: InputDigests,
    cache: CacheReport,
    doctor: DoctorReport,
    runtime: RuntimeProbeReport,
    baseline_audit: Option<BaselineAudit>,
    started: Instant,
) -> VerifyReport {
    let mut errors: Vec<String> = doctor
        .tools
        .iter()
        .filter_map(|t| t.error.clone())
        .collect();
    let mut structured: Vec<StructuredDiagnostic> = doctor
        .tools
        .iter()
        .filter_map(|t| {
            t.error.as_ref().map(|err| StructuredDiagnostic {
                stage: DiagnosticStage::Preflight,
                category: RootCauseCategory::MissingTool,
                message: err.clone(),
                span: None,
                exit_code: None,
                symbol: Some(t.name.clone()),
            })
        })
        .collect();
    for err in &runtime.errors {
        if !errors.contains(err) {
            errors.push(err.clone());
        }
    }
    structured.extend(runtime.diagnostics.clone());
    let diag = runtime.import_probe_diagnostic.clone().unwrap_or_else(|| {
        "preflight tool/runtime check failed; run `gateprobes-rust-lean doctor`".to_string()
    });
    build_early_failure(
        cfg,
        cfg.package.as_deref().unwrap_or("unknown"),
        inputs,
        cache,
        doctor,
        runtime,
        baseline_audit,
        cfg.required_theorems.len(),
        errors,
        structured,
        diag,
        started,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_early_failure(
    cfg: &ResolvedVerifyConfig,
    crate_name: &str,
    inputs: InputDigests,
    cache: CacheReport,
    doctor: DoctorReport,
    runtime: RuntimeProbeReport,
    baseline_audit: Option<BaselineAudit>,
    required_count: usize,
    errors: Vec<String>,
    structured: Vec<StructuredDiagnostic>,
    diagnostics: String,
    started: Instant,
) -> VerifyReport {
    let needs_lean_kernel = cfg.mode.is_strict_or_higher();
    let needs_nanoda = cfg.mode == VerificationMode::Critical;
    let needs_cov = cfg
        .contract
        .as_ref()
        .map(|c| c.coverage.enabled)
        .unwrap_or(false);
    let stages = StageBreakdown::not_run_all(needs_lean_kernel, needs_nanoda, needs_cov);
    build_report_from_parts(
        cfg,
        crate_name.to_string(),
        false,
        inputs,
        cache,
        stages,
        Vec::new(),
        Vec::new(),
        errors,
        structured,
        None,
        None,
        diagnostics,
        doctor,
        runtime,
        baseline_audit,
        None,
        None,
        None,
        Vec::new(),
        required_count,
        started,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_report_from_parts(
    cfg: &ResolvedVerifyConfig,
    crate_name: String,
    passed: bool,
    inputs: InputDigests,
    cache: CacheReport,
    stages: StageBreakdown,
    theorems: Vec<TheoremReport>,
    counterexamples: Vec<String>,
    errors: Vec<String>,
    structured_diagnostics: Vec<StructuredDiagnostic>,
    extract_exit_code: Option<i32>,
    lean_exit_code: Option<i32>,
    diagnostics: String,
    doctor: DoctorReport,
    runtime: RuntimeProbeReport,
    baseline_audit: Option<BaselineAudit>,
    comparator: Option<ComparatorReport>,
    coverage: Option<CoverageReport>,
    native_clamp_audit: Option<NativeClampAuditReport>,
    pending_obligations: Vec<PendingObligation>,
    required_theorems: usize,
    started: Instant,
) -> VerifyReport {
    let diagnostic_only = cfg.mode == VerificationMode::Lightweight;
    let passed_count = if passed {
        theorems.iter().filter(|t| t.verified).count()
    } else {
        0
    };
    let (verified_theorems, diagnostic_passed_theorems) = if diagnostic_only {
        (0, passed_count)
    } else {
        (passed_count, 0)
    };
    let (mapped_unproved_functions, unmapped_functions, ungrounded_mappings, unextracted_functions) =
        coverage
            .as_ref()
            .map(|c| {
                (
                    c.summary.mapped_theorem_failed_functions,
                    c.summary.unmapped_functions,
                    c.summary.ungrounded_mappings,
                    c.summary.syn_only_unextracted_functions,
                )
            })
            .unwrap_or((0, 0, 0, 0));

    VerifyReport {
        schema: "gateprobes-rust-lean/v1".to_string(),
        mode: cfg.mode,
        runtime_profile: cfg.runtime.profile,
        diagnostic_only,
        passed,
        elapsed_ms: started.elapsed().as_millis() as u64,
        crate_name,
        allowed_kernel_axioms: cfg.allowed_axioms.iter().cloned().collect(),
        inputs,
        cache,
        summary: VerifySummary {
            required_theorems,
            verified_theorems,
            diagnostic_passed_theorems,
            counterexample_count: counterexamples.len(),
            error_count: errors.len(),
            pending_obligation_count: pending_obligations.len(),
            mapped_unproved_functions,
            unmapped_functions,
            ungrounded_mappings,
            unextracted_functions,
        },
        stages,
        theorems,
        counterexamples,
        errors,
        structured_diagnostics,
        extract_exit_code,
        lean_exit_code,
        diagnostics,
        doctor,
        runtime,
        baseline_audit,
        comparator,
        coverage,
        native_clamp_audit,
        pending_obligations,
    }
}

fn simple_diag(
    stage: DiagnosticStage,
    category: RootCauseCategory,
    message: String,
) -> StructuredDiagnostic {
    StructuredDiagnostic {
        stage,
        category,
        message,
        span: None,
        exit_code: None,
        symbol: None,
    }
}

fn sha256_file(path: &Path) -> Result<String> {
    let bytes =
        fs::read(path).with_context(|| format!("failed to read {} for hashing", path.display()))?;
    Ok(sha256_bytes(&bytes))
}
