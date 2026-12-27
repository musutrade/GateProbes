use crate::axioms::{
    discover_printed_theorems, extract_counterexamples, verify_axioms, TheoremReport,
};
use crate::cli::{ToolchainArgs, VerifyArgs};
use crate::config::{resolve_verify_config, ResolvedVerifyConfig};
use crate::extract::{prepare_isolated_crate, run_extraction_and_lean, DEFAULT_PRELUDE};
use crate::process::tail_chars;
use crate::toolchain::{discover_toolchain, run_doctor, DoctorReport};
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
}

#[derive(Debug, Clone, Serialize)]
pub struct InputDigests {
    pub manifest_sha256: String,
    pub prelude_sha256: Option<String>,
    pub specs_sha256: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifySummary {
    pub required_theorems: usize,
    pub verified_theorems: usize,
    pub counterexample_count: usize,
    pub error_count: usize,
}

pub fn run_verify(args: &VerifyArgs, toolchain_args: &ToolchainArgs) -> Result<VerifyReport> {
    let cwd = env::current_dir().context("resolve current directory")?;
    let cfg = resolve_verify_config(args, &cwd)?;
    let toolchain = discover_toolchain(toolchain_args);
    let doctor = run_doctor(&toolchain);

    let (prelude_text, prelude_sha) = load_prelude(&cfg)?;
    let (spec_texts, specs_sha) = load_specs(&cfg)?;
    let manifest_sha = sha256_file(&cfg.manifest)?;
    let inputs = InputDigests {
        manifest_sha256: manifest_sha,
        prelude_sha256: prelude_sha,
        specs_sha256: specs_sha,
    };

    if !doctor.healthy {
        return Ok(failed_preflight_report(&cfg, inputs, doctor));
    }

    let required_theorems = resolve_theorems(&cfg, &spec_texts);
    let isolated = prepare_isolated_crate(&cfg.manifest, cfg.package.as_deref())?;
    let crate_name = isolated.crate_name.clone();
    let result = run_extraction_and_lean(&isolated, &cfg, &toolchain, &prelude_text, &spec_texts)?;

    Ok(build_final_report(
        &cfg,
        &crate_name,
        inputs,
        doctor,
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

fn load_specs(cfg: &ResolvedVerifyConfig) -> Result<(Vec<String>, BTreeMap<String, String>)> {
    let mut texts = Vec::new();
    let mut digests = BTreeMap::new();
    for path in &cfg.specs {
        let text = fs::read_to_string(path)
            .with_context(|| format!("failed to read Lean spec {}", path.display()))?;
        let key = path
            .strip_prefix(&cfg.base_dir)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        digests.insert(key, sha256_bytes(text.as_bytes()));
        texts.push(text);
    }
    Ok((texts, digests))
}

fn resolve_theorems(cfg: &ResolvedVerifyConfig, spec_texts: &[String]) -> Vec<String> {
    if !cfg.required_theorems.is_empty() {
        return cfg.required_theorems.clone();
    }
    let refs: Vec<&str> = spec_texts.iter().map(String::as_str).collect();
    discover_printed_theorems(&refs)
}

fn failed_preflight_report(
    cfg: &ResolvedVerifyConfig,
    inputs: InputDigests,
    doctor: DoctorReport,
) -> VerifyReport {
    let errors: Vec<String> = doctor
        .tools
        .iter()
        .filter_map(|t| t.error.clone())
        .collect();
    VerifyReport {
        schema: "gateprobes-rust-lean/v1".to_string(),
        passed: false,
        crate_name: cfg.package.clone().unwrap_or_else(|| "unknown".to_string()),
        allowed_kernel_axioms: cfg.allowed_axioms.iter().cloned().collect(),
        inputs,
        summary: VerifySummary {
            required_theorems: cfg.required_theorems.len(),
            verified_theorems: 0,
            counterexample_count: 0,
            error_count: errors.len(),
        },
        theorems: Vec::new(),
        counterexamples: Vec::new(),
        errors,
        extract_exit_code: None,
        lean_exit_code: None,
        diagnostics: "preflight tool check failed; run `gateprobes-rust-lean doctor`".to_string(),
        doctor,
    }
}

fn build_final_report(
    cfg: &ResolvedVerifyConfig,
    crate_name: &str,
    inputs: InputDigests,
    doctor: DoctorReport,
    required_theorems: &[String],
    result: crate::extract::ExtractionResult,
) -> VerifyReport {
    let extract_code = Some(result.extract_output.exit_code);
    if result.extract_output.timed_out || result.extract_output.exit_code != 0 {
        let msg = if result.extract_output.timed_out {
            "cargo-hax extraction timed out".to_string()
        } else {
            format!(
                "cargo-hax extraction failed (exit {})",
                result.extract_output.exit_code
            )
        };
        return build_error_report(
            cfg,
            crate_name,
            inputs,
            doctor,
            required_theorems.len(),
            extract_code,
            None,
            vec![msg],
            tail_chars(&result.extract_output.combined(), DIAGNOSTICS_TAIL_BYTES),
        );
    }

    if let Some(err) = result.assembly_error {
        return build_error_report(
            cfg,
            crate_name,
            inputs,
            doctor,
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
            required_theorems.len(),
            extract_code,
            None,
            vec!["lean verification did not run".to_string()],
            String::new(),
        );
    };

    finalize_lean_audit(
        cfg,
        crate_name,
        inputs,
        doctor,
        required_theorems,
        extract_code,
        lean_out,
    )
}

fn finalize_lean_audit(
    cfg: &ResolvedVerifyConfig,
    crate_name: &str,
    inputs: InputDigests,
    doctor: DoctorReport,
    required_theorems: &[String],
    extract_code: Option<i32>,
    lean_out: crate::process::CommandOutput,
) -> VerifyReport {
    let combined = lean_out.combined();
    let lean_code = if lean_out.timed_out {
        -1
    } else {
        lean_out.exit_code
    };
    let mut audit = verify_axioms(&combined, lean_code, required_theorems, &cfg.allowed_axioms);
    if lean_out.timed_out {
        audit
            .errors
            .insert(0, "lean verification timed out".to_string());
    }
    let counterexamples = extract_counterexamples(&combined);
    let passed = !lean_out.timed_out
        && audit.errors.is_empty()
        && !audit.theorems.is_empty()
        && audit.theorems.iter().all(|t| t.verified);
    let verified_theorems = if passed {
        audit.theorems.iter().filter(|t| t.verified).count()
    } else {
        0
    };

    VerifyReport {
        schema: "gateprobes-rust-lean/v1".to_string(),
        passed,
        crate_name: crate_name.to_string(),
        allowed_kernel_axioms: cfg.allowed_axioms.iter().cloned().collect(),
        inputs,
        summary: VerifySummary {
            required_theorems: required_theorems.len(),
            verified_theorems,
            counterexample_count: counterexamples.len(),
            error_count: audit.errors.len(),
        },
        theorems: audit.theorems,
        counterexamples,
        errors: audit.errors,
        extract_exit_code: extract_code,
        lean_exit_code: Some(lean_code),
        diagnostics: tail_chars(&combined, DIAGNOSTICS_TAIL_BYTES),
        doctor,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_error_report(
    cfg: &ResolvedVerifyConfig,
    crate_name: &str,
    inputs: InputDigests,
    doctor: DoctorReport,
    required_count: usize,
    extract_exit_code: Option<i32>,
    lean_exit_code: Option<i32>,
    errors: Vec<String>,
    diagnostics: String,
) -> VerifyReport {
    VerifyReport {
        schema: "gateprobes-rust-lean/v1".to_string(),
        passed: false,
        crate_name: crate_name.to_string(),
        allowed_kernel_axioms: cfg.allowed_axioms.iter().cloned().collect(),
        inputs,
        summary: VerifySummary {
            required_theorems: required_count,
            verified_theorems: 0,
            counterexample_count: 0,
            error_count: errors.len(),
        },
        theorems: Vec::new(),
        counterexamples: Vec::new(),
        errors,
        extract_exit_code,
        lean_exit_code,
        diagnostics,
        doctor,
    }
}

fn sha256_file(path: &Path) -> Result<String> {
    let bytes =
        fs::read(path).with_context(|| format!("failed to read file {}", path.display()))?;
    Ok(sha256_bytes(&bytes))
}

fn sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}
