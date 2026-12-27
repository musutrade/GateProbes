use crate::axioms::{
    discover_printed_theorems, extract_counterexamples, verify_axioms, TheoremReport,
};
use crate::cli::{ToolchainArgs, VerificationMode, VerifyArgs};
use crate::comparator::{run_lake_comparator, ComparatorInput, ComparatorReport};
use crate::config::{resolve_verify_config, ResolvedVerifyConfig};
use crate::contract::{
    verify_against_baseline, BaselineAudit, ResolvedContract, STARTER_THEOREM_NAME,
};
use crate::coverage::{
    evaluate_obligation_coverage, parse_charon_llbc_functions, scan_rust_crate_functions,
    CoverageEvalInput, CoverageReport, PendingObligation,
};
use crate::extract::{
    prepare_isolated_crate, run_extraction_and_lean, run_hax_extraction, DEFAULT_PRELUDE,
};
use crate::process::tail_chars;
use crate::toolchain::{discover_toolchain, run_doctor_for_mode, DoctorReport, ResolvedToolchain};
use anyhow::{Context, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::Path;

const DIAGNOSTICS_TAIL_BYTES: usize = 4000;

#[derive(Debug, Clone, Serialize)]
pub struct VerifyReport {
    pub schema: String,
    pub mode: VerificationMode,
    pub passed: bool,
    pub crate_name: String,
    pub allowed_kernel_axioms: Vec<String>,
    pub inputs: InputDigests,
    pub summary: VerifySummary,
    pub theorems: Vec<TheoremReport>,
    pub counterexamples: Vec<String>,
    pub errors: Vec<String>,
    pub extract_exit_code: Option<i32>,
    pub lean_exit_code: Option<i32>,
    pub diagnostics: String,
    pub doctor: DoctorReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline_audit: Option<BaselineAudit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comparator: Option<ComparatorReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage: Option<CoverageReport>,
    #[serde(default)]
    pub pending_obligations: Vec<PendingObligation>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InputDigests {
    pub manifest_sha256: String,
    pub prelude_sha256: Option<String>,
    #[serde(default)]
    pub helpers_sha256: BTreeMap<String, String>,
    pub specs_sha256: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contract_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline_contract_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifySummary {
    pub required_theorems: usize,
    pub verified_theorems: usize,
    pub counterexample_count: usize,
    pub error_count: usize,
    pub pending_obligation_count: usize,
}

pub fn run_verify(args: &VerifyArgs, toolchain_args: &ToolchainArgs) -> Result<VerifyReport> {
    let cwd = env::current_dir().context("resolve current directory")?;
    let cfg = resolve_verify_config(args, &cwd)?;
    let effective_doctor_mode = cfg
        .baseline_contract
        .as_ref()
        .map(|b| b.mode.max(cfg.mode))
        .unwrap_or(cfg.mode);
    let toolchain = discover_toolchain(toolchain_args);
    let doctor = run_doctor_for_mode(&toolchain, effective_doctor_mode);

    let baseline_audit = evaluate_baseline_policy(&cfg);
    if let Some(ref audit) = baseline_audit {
        if !audit.passed {
            let inputs = safe_input_digests(&cfg);
            return Ok(build_baseline_failure_report(
                &cfg,
                inputs,
                doctor,
                audit.clone(),
            ));
        }
    }

    if let Some(ref cfg_err) = cfg.candidate_config_error {
        let inputs = safe_input_digests(&cfg);
        return Ok(build_error_report(
            &cfg,
            cfg.package.as_deref().unwrap_or("unknown"),
            inputs,
            doctor,
            baseline_audit,
            None,
            None,
            0,
            None,
            None,
            vec![cfg_err.clone()],
            cfg_err.clone(),
        ));
    }

    let (prelude_text, prelude_sha) = load_prelude(&cfg)?;
    let (helper_texts, helpers_sha) = load_text_files(&cfg.helpers, &cfg.base_dir, "helper")?;
    let (spec_texts, specs_sha) = load_text_files(&cfg.specs, &cfg.base_dir, "spec")?;
    let manifest_sha = sha256_file(&cfg.manifest)?;
    let inputs = InputDigests {
        manifest_sha256: manifest_sha,
        prelude_sha256: prelude_sha,
        helpers_sha256: helpers_sha,
        specs_sha256: specs_sha,
        contract_sha256: cfg.contract.as_ref().map(|c| c.contract_sha256.clone()),
        baseline_contract_sha256: cfg
            .baseline_contract
            .as_ref()
            .map(|b| b.contract_sha256.clone()),
    };

    if !doctor.healthy {
        return Ok(failed_preflight_report(
            &cfg,
            inputs,
            doctor,
            baseline_audit,
        ));
    }

    if cfg.mode.is_strict_or_higher() {
        let contract = cfg
            .contract
            .as_ref()
            .context("strict/critical mode requires a resolved formal contract")?;
        return run_strict_or_critical(
            &cfg,
            contract,
            &toolchain,
            &prelude_text,
            &spec_texts,
            inputs,
            doctor,
            baseline_audit,
        );
    }

    run_lightweight(
        &cfg,
        &toolchain,
        &prelude_text,
        &helper_texts,
        &spec_texts,
        inputs,
        doctor,
        baseline_audit,
    )
}

fn evaluate_baseline_policy(cfg: &ResolvedVerifyConfig) -> Option<BaselineAudit> {
    if let Some(ref baseline) = cfg.baseline_contract {
        let mut audit = verify_against_baseline(baseline, cfg.mode, cfg.contract.as_ref());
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

#[allow(clippy::too_many_arguments)]
fn run_strict_or_critical(
    cfg: &ResolvedVerifyConfig,
    contract: &ResolvedContract,
    toolchain: &ResolvedToolchain,
    prelude_text: &str,
    spec_texts: &[String],
    inputs: InputDigests,
    doctor: DoctorReport,
    baseline_audit: Option<BaselineAudit>,
) -> Result<VerifyReport> {
    let isolated = prepare_isolated_crate(&cfg.manifest, cfg.package.as_deref())?;
    let crate_name = isolated.crate_name.clone();
    let crate_ns = crate_name.replace('-', "_");

    if let Some(starter_err) = check_starter_forbidden(spec_texts) {
        return Ok(build_error_report(
            cfg,
            &crate_name,
            inputs,
            doctor,
            baseline_audit,
            None,
            None,
            contract.theorems.len(),
            None,
            None,
            vec![starter_err.clone()],
            starter_err,
        ));
    }

    let extracted = run_hax_extraction(&isolated, cfg, toolchain)?;
    let extract_code = Some(extracted.extract_output.exit_code);
    let Some(extracted_body) = extracted.extracted_lean else {
        let msg = extracted
            .assembly_error
            .unwrap_or_else(|| format_extract_failure(&extracted.extract_output));
        return Ok(build_error_report(
            cfg,
            &crate_name,
            inputs,
            doctor,
            baseline_audit,
            None,
            None,
            contract.theorems.len(),
            extract_code,
            None,
            vec![msg],
            tail_chars(&extracted.extract_output.combined(), DIAGNOSTICS_TAIL_BYTES),
        ));
    };

    let cmp = run_lake_comparator(&ComparatorInput {
        workspace_dir: isolated._temp.path(),
        crate_ns: &crate_ns,
        prelude_text,
        extracted_body: &extracted_body,
        spec_texts,
        contract,
        mode: cfg.mode,
        toolchain,
    })?;

    let coverage = run_coverage_phase(
        &isolated.crate_dir,
        &crate_ns,
        contract,
        cfg.baseline_contract.as_ref(),
        &cmp.proved_theorems,
        &cmp.elaborated_type_constants,
    );

    let mut errors = cmp.report.errors.clone();
    let mut pending = Vec::new();
    if let Some(ref cov) = coverage {
        errors.extend(cov.errors.clone());
        pending.extend(cov.pending_obligations.clone());
    }
    let coverage_ok = coverage.as_ref().map(|c| c.passed).unwrap_or(true);
    let passed = errors.is_empty() && coverage_ok && !cmp.theorems.is_empty();
    let verified_count = if passed {
        cmp.theorems.iter().filter(|t| t.verified).count()
    } else {
        0
    };

    Ok(VerifyReport {
        schema: "gateprobes-rust-lean/v1".to_string(),
        mode: cfg.mode,
        passed,
        crate_name,
        allowed_kernel_axioms: cfg.allowed_axioms.iter().cloned().collect(),
        inputs,
        summary: VerifySummary {
            required_theorems: contract.theorems.len(),
            verified_theorems: verified_count,
            counterexample_count: cmp.counterexamples.len(),
            error_count: errors.len(),
            pending_obligation_count: pending.len(),
        },
        theorems: cmp.theorems,
        counterexamples: cmp.counterexamples,
        errors,
        extract_exit_code: extract_code,
        lean_exit_code: cmp.report.exit_code,
        diagnostics: tail_chars(&cmp.command_output.combined(), DIAGNOSTICS_TAIL_BYTES),
        doctor,
        baseline_audit,
        comparator: Some(cmp.report),
        coverage,
        pending_obligations: pending,
    })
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

fn run_coverage_phase(
    isolated_crate_dir: &Path,
    crate_ns: &str,
    contract: &ResolvedContract,
    baseline_contract: Option<&ResolvedContract>,
    proved_theorems: &std::collections::BTreeSet<String>,
    elaborated_type_constants: &BTreeMap<String, std::collections::BTreeSet<String>>,
) -> Option<CoverageReport> {
    if !contract.coverage.enabled {
        return None;
    }
    let syn_fns = match scan_rust_crate_functions(isolated_crate_dir, crate_ns, &contract.coverage)
    {
        Ok(fns) => fns,
        Err(err) => {
            return Some(failed_coverage_report(format!("syn scan failed: {err}")));
        }
    };
    let (llbc_path, llbc_fns) =
        match parse_charon_llbc_functions(isolated_crate_dir, crate_ns, &syn_fns) {
            Ok(pair) => pair,
            Err(err) => {
                return Some(failed_coverage_report(format!(
                    "Charon LLBC verification failed: {err}"
                )));
            }
        };
    Some(evaluate_obligation_coverage(&CoverageEvalInput {
        contract,
        baseline_contract,
        syn_fns: &syn_fns,
        llbc_fns: &llbc_fns,
        llbc_path: Some(&llbc_path),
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
        pending_obligations: Vec::new(),
        errors: vec![error],
    }
}

#[allow(clippy::too_many_arguments)]
fn run_lightweight(
    cfg: &ResolvedVerifyConfig,
    toolchain: &ResolvedToolchain,
    prelude_text: &str,
    helper_texts: &[String],
    spec_texts: &[String],
    inputs: InputDigests,
    doctor: DoctorReport,
    baseline_audit: Option<BaselineAudit>,
) -> Result<VerifyReport> {
    let required_theorems = resolve_theorems(cfg, spec_texts);
    let isolated = prepare_isolated_crate(&cfg.manifest, cfg.package.as_deref())?;
    let crate_name = isolated.crate_name.clone();
    let result = run_extraction_and_lean(
        &isolated,
        cfg,
        toolchain,
        prelude_text,
        helper_texts,
        spec_texts,
    )?;

    Ok(build_lightweight_report(
        cfg,
        &crate_name,
        inputs,
        doctor,
        baseline_audit,
        &required_theorems,
        result,
    ))
}

fn load_prelude(cfg: &ResolvedVerifyConfig) -> Result<(String, Option<String>)> {
    let Some(path) = &cfg.prelude else {
        return Ok((DEFAULT_PRELUDE.to_string(), None));
    };
    let text = fs::read_to_string(path)
        .with_context(|| format!("failed to read Lean prelude {}", path.display()))?;
    let sha = sha256_bytes(text.as_bytes());
    Ok((text, Some(sha)))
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

fn safe_input_digests(cfg: &ResolvedVerifyConfig) -> InputDigests {
    InputDigests {
        manifest_sha256: sha256_file(&cfg.manifest).unwrap_or_default(),
        prelude_sha256: cfg.prelude.as_deref().and_then(|p| sha256_file(p).ok()),
        helpers_sha256: BTreeMap::new(),
        specs_sha256: BTreeMap::new(),
        contract_sha256: cfg.contract.as_ref().map(|c| c.contract_sha256.clone()),
        baseline_contract_sha256: cfg
            .baseline_contract
            .as_ref()
            .map(|b| b.contract_sha256.clone()),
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
    doctor: DoctorReport,
    audit: BaselineAudit,
) -> VerifyReport {
    let errors = audit.violations.clone();
    let diag = errors.join("\n");
    build_error_report(
        cfg,
        cfg.package.as_deref().unwrap_or("unknown"),
        inputs,
        doctor,
        Some(audit),
        None,
        None,
        cfg.required_theorems.len(),
        None,
        None,
        errors,
        diag,
    )
}

fn failed_preflight_report(
    cfg: &ResolvedVerifyConfig,
    inputs: InputDigests,
    doctor: DoctorReport,
    baseline_audit: Option<BaselineAudit>,
) -> VerifyReport {
    let errors: Vec<String> = doctor
        .tools
        .iter()
        .filter_map(|t| t.error.clone())
        .collect();
    build_error_report(
        cfg,
        cfg.package.as_deref().unwrap_or("unknown"),
        inputs,
        doctor,
        baseline_audit,
        None,
        None,
        cfg.required_theorems.len(),
        None,
        None,
        errors,
        "preflight tool check failed; run `gateprobes-rust-lean doctor`".to_string(),
    )
}

fn build_lightweight_report(
    cfg: &ResolvedVerifyConfig,
    crate_name: &str,
    inputs: InputDigests,
    doctor: DoctorReport,
    baseline_audit: Option<BaselineAudit>,
    required_theorems: &[String],
    result: crate::extract::ExtractionResult,
) -> VerifyReport {
    let extract_code = Some(result.extract_output.exit_code);
    if result.extract_output.timed_out || result.extract_output.exit_code != 0 {
        return build_error_report(
            cfg,
            crate_name,
            inputs,
            doctor,
            baseline_audit,
            None,
            None,
            required_theorems.len(),
            extract_code,
            None,
            vec![format_extract_failure(&result.extract_output)],
            tail_chars(&result.extract_output.combined(), DIAGNOSTICS_TAIL_BYTES),
        );
    }

    if let Some(err) = result.assembly_error {
        return build_error_report(
            cfg,
            crate_name,
            inputs,
            doctor,
            baseline_audit,
            None,
            None,
            required_theorems.len(),
            extract_code,
            None,
            vec![err],
            tail_chars(&result.extract_output.combined(), DIAGNOSTICS_TAIL_BYTES),
        );
    }

    let Some(lean_out) = result.lean_output else {
        return build_error_report(
            cfg,
            crate_name,
            inputs,
            doctor,
            baseline_audit,
            None,
            None,
            required_theorems.len(),
            extract_code,
            None,
            vec!["lean process did not run".to_string()],
            String::new(),
        );
    };

    let combined = lean_out.combined();
    let lean_code = if lean_out.timed_out {
        -1
    } else {
        lean_out.exit_code
    };
    let mut audit = verify_axioms(&combined, lean_code, required_theorems, &cfg.allowed_axioms);
    if lean_out.timed_out {
        audit.errors.push("lean verification timed out".to_string());
    }
    let counterexamples = extract_counterexamples(&combined);
    let passed = audit.errors.is_empty()
        && !audit.theorems.is_empty()
        && audit.theorems.iter().all(|t| t.verified);
    let verified_count = if passed {
        audit.theorems.iter().filter(|t| t.verified).count()
    } else {
        0
    };

    VerifyReport {
        schema: "gateprobes-rust-lean/v1".to_string(),
        mode: cfg.mode,
        passed,
        crate_name: crate_name.to_string(),
        allowed_kernel_axioms: cfg.allowed_axioms.iter().cloned().collect(),
        inputs,
        summary: VerifySummary {
            required_theorems: required_theorems.len(),
            verified_theorems: verified_count,
            counterexample_count: counterexamples.len(),
            error_count: audit.errors.len(),
            pending_obligation_count: 0,
        },
        theorems: audit.theorems,
        counterexamples,
        errors: audit.errors,
        extract_exit_code: extract_code,
        lean_exit_code: Some(lean_out.exit_code),
        diagnostics: tail_chars(&combined, DIAGNOSTICS_TAIL_BYTES),
        doctor,
        baseline_audit,
        comparator: None,
        coverage: None,
        pending_obligations: Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_error_report(
    cfg: &ResolvedVerifyConfig,
    crate_name: &str,
    inputs: InputDigests,
    doctor: DoctorReport,
    baseline_audit: Option<BaselineAudit>,
    comparator: Option<ComparatorReport>,
    coverage: Option<CoverageReport>,
    required_count: usize,
    extract_code: Option<i32>,
    lean_code: Option<i32>,
    errors: Vec<String>,
    diagnostics: String,
) -> VerifyReport {
    VerifyReport {
        schema: "gateprobes-rust-lean/v1".to_string(),
        mode: cfg.mode,
        passed: false,
        crate_name: crate_name.to_string(),
        allowed_kernel_axioms: cfg.allowed_axioms.iter().cloned().collect(),
        inputs,
        summary: VerifySummary {
            required_theorems: required_count,
            verified_theorems: 0,
            counterexample_count: 0,
            error_count: errors.len(),
            pending_obligation_count: 0,
        },
        theorems: Vec::new(),
        counterexamples: Vec::new(),
        errors,
        extract_exit_code: extract_code,
        lean_exit_code: lean_code,
        diagnostics,
        doctor,
        baseline_audit,
        comparator,
        coverage,
        pending_obligations: Vec::new(),
    }
}

fn sha256_file(path: &Path) -> Result<String> {
    let bytes =
        fs::read(path).with_context(|| format!("failed to read {} for hashing", path.display()))?;
    Ok(sha256_bytes(&bytes))
}

fn sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}
