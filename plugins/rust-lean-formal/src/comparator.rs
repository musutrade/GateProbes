use crate::axioms::{extract_counterexamples, parse_printed_axioms, TheoremReport};
use crate::cache::{
    lookup_model_cache, store_model_cache, CacheIntegrityError, CacheLayerReport,
    CacheStoreOutcome, ModelCacheKeyInput, ModelCacheLookup, MODEL_CACHE_SCHEMA,
};
use crate::cli::VerificationMode;
use crate::contract::ResolvedContract;
use crate::diagnostics::{
    detect_forbidden_lean_constructs, detect_user_compat_alias_injection, DiagnosticStage,
    StructuredDiagnostic,
};
use crate::extract::assemble_model_lean_with_adapter;
use crate::process::{run_with_timeout, CommandOutput};
use crate::runtime::{
    lean_sysroot_from_bin, run_in_readonly_runtime_sandbox, sha256_bytes, RuntimeBundleInspection,
    RuntimeProfile, SandboxSpec,
};
use crate::toolchain::ResolvedToolchain;
use anyhow::{bail, Context, Result};
use serde::Serialize;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

const PRIMITIVE_EXPORT_TARGETS: &[&str] = &[
    "Nat.add",
    "Nat.sub",
    "Nat.mul",
    "Nat.pow",
    "Nat.gcd",
    "Nat.div",
    "Nat.mod",
    "Nat.beq",
    "Nat.ble",
    "Nat.land",
    "Nat.lor",
    "Nat.xor",
    "Nat.shiftLeft",
    "Nat.shiftRight",
    "String.ofList",
    "Char.ofNat",
    "List",
    "eagerReduce",
    "Nat",
    "String",
    "String.mk",
    "Char",
    "optParam",
    "autoParam",
    "semiOutParam",
    "outParam",
];

#[derive(Debug, Clone, Serialize)]
pub struct ComparatorReport {
    pub enabled: bool,
    pub mode: VerificationMode,
    pub runtime_profile: RuntimeProfile,
    pub sandbox: String,
    pub external_kernels: Vec<String>,
    pub exit_code: Option<i32>,
    pub lean_build_passed: bool,
    pub lean_kernel_ran: bool,
    pub lean_kernel_accepted: bool,
    pub nanoda_kernel_ran: bool,
    pub nanoda_kernel_accepted: Option<bool>,
    pub solution_okay: bool,
    pub model_lean_sha256: String,
    pub errors: Vec<String>,
}

#[derive(Debug)]
pub struct ComparatorOutcome {
    pub command_output: CommandOutput,
    pub report: ComparatorReport,
    pub theorems: Vec<TheoremReport>,
    pub proved_theorems: BTreeSet<String>,
    pub elaborated_type_constants: BTreeMap<String, BTreeSet<String>>,
    pub counterexamples: Vec<String>,
    pub static_diagnostics: Vec<StructuredDiagnostic>,
    pub model_cache_report: CacheLayerReport,
    pub cache_integrity_error: Option<CacheIntegrityError>,
}

#[derive(Debug, Clone)]
pub struct ModelCacheContext<'a> {
    pub cache_root: &'a Path,
    pub extract_cache_key: &'a str,
    pub prelude_source: &'a str,
    pub prelude_sha256: Option<&'a str>,
    pub helpers_sha256: &'a BTreeMap<String, String>,
    pub tool_lock_sha256: Option<&'a str>,
    pub toolchain_digest_sha256: &'a str,
    pub runtime_manifest_sha256: Option<&'a str>,
    pub runtime_bundle_sha256: Option<&'a str>,
    pub native_clamp_adapter_enabled: bool,
    pub native_clamp_adapter_sha256: Option<&'a str>,
}

pub struct ComparatorInput<'a> {
    pub workspace_dir: &'a Path,
    pub crate_ns: &'a str,
    pub prelude_text: &'a str,
    pub extracted_body: &'a str,
    pub external_imports: &'a [String],
    pub spec_texts: &'a [String],
    pub contract: &'a ResolvedContract,
    pub mode: VerificationMode,
    pub runtime_profile: RuntimeProfile,
    pub runtime_inspection: Option<&'a RuntimeBundleInspection>,
    pub compat_adapter_lean: Option<&'a str>,
    pub toolchain: &'a ResolvedToolchain,
    pub model_cache: Option<ModelCacheContext<'a>>,
}

/// Compile and export `Model.lean`, ephemeral `Challenge.lean`, and `Solution.lean` inside a
/// network-isolated (`--unshare-all`) `bwrap` sandbox with any frozen `aeneas_core` runtime
/// mounted strictly read-only (`--ro-bind`), then judge the exports with `lake comparator`
/// (Lean default kernel + `nanoda_bin` in `critical` mode).
pub fn run_lake_comparator(input: &ComparatorInput<'_>) -> Result<ComparatorOutcome> {
    let lake = input
        .toolchain
        .lake
        .as_deref()
        .context("`lake` executable not found (required for strict/critical mode)")?;
    let lean = input
        .toolchain
        .lean
        .as_deref()
        .context("`lean` executable not found (required for strict/critical mode)")?;
    let bwrap = input
        .toolchain
        .bwrap
        .as_deref()
        .context("`bwrap` executable not found (required for strict/critical mode)")?;
    let lean_sysroot = lean_sysroot_from_bin(lean)?;
    let leanexport = lean_sysroot.join("bin/leanexport");
    if !leanexport.is_file() {
        bail!(
            "`leanexport` executable not found at {}",
            leanexport.display()
        );
    }

    let helper_texts: Vec<&str> = input
        .contract
        .helpers
        .iter()
        .map(|h| h.content.as_str())
        .collect();
    let solution_lean = render_solution_module_for_profile(input.spec_texts, input.runtime_profile);
    let mut static_diags = collect_user_compat_injection_diags(input, &solution_lean);
    let model_lean = assemble_model_lean_with_adapter(
        input.prelude_text,
        input.crate_ns,
        input.extracted_body,
        input.external_imports,
        input.runtime_profile,
        &helper_texts,
        input.compat_adapter_lean,
    );
    let model_lean_sha256 = sha256_bytes(model_lean.as_bytes());
    let challenge_lean = render_ephemeral_challenge_for_profile(
        input.contract,
        input.crate_ns,
        input.runtime_profile,
    );

    static_diags.extend(detect_forbidden_lean_constructs(
        "Model.lean",
        &model_lean,
        DiagnosticStage::Assemble,
    ));
    static_diags.extend(detect_forbidden_lean_constructs(
        "Solution.lean",
        &solution_lean,
        DiagnosticStage::Lean,
    ));
    if !static_diags.is_empty() {
        return Ok(static_rejection_outcome(
            input,
            model_lean_sha256,
            static_diags,
        ));
    }

    let (runtime_root, runtime_lib_rel) = resolve_readonly_runtime_mount(input)?;
    let judge_temp = tempfile::Builder::new()
        .prefix("hg-rust-lean-judge-")
        .tempdir_in(input.workspace_dir)
        .or_else(|_| {
            tempfile::Builder::new()
                .prefix("hg-rust-lean-judge-")
                .tempdir()
        })
        .context("failed to create ephemeral judge build directory")?;
    let judge_dir = judge_temp.path();
    fs::create_dir_all(judge_dir.join("out"))?;
    write_judge_files(
        judge_dir,
        &model_lean,
        &challenge_lean,
        &solution_lean,
        input.contract,
        input.mode,
    )?;

    let extra_paths = vec!["/tmp/gp-work/out".to_string()];
    let sandbox = SandboxSpec {
        bwrap,
        lean_sysroot: &lean_sysroot,
        runtime_root,
        runtime_lib_rel,
        work_dir: judge_dir,
        extra_lean_paths: &extra_paths,
        timeout_secs: input.contract.lean_timeout_secs,
    };

    let build = compile_and_export_in_sandbox(
        &sandbox,
        lean,
        &leanexport,
        judge_dir,
        input.contract,
        input.runtime_profile,
        &model_lean_sha256,
        input.model_cache.as_ref(),
    )?;
    if let Some(cache_err) = build.cache_integrity_error {
        return Ok(cache_corruption_outcome(
            input,
            model_lean_sha256,
            cache_err,
            build.model_cache_report,
        ));
    }
    if !build.build_ok {
        let mut outcome = evaluate_comparator_output_with_build(
            build.output,
            None,
            &build.fresh_lean_output,
            &build.challenge_output,
            false,
            input.contract,
            input.mode,
            input.runtime_profile,
            model_lean_sha256,
        );
        outcome.model_cache_report = build.model_cache_report;
        return Ok(outcome);
    }

    let cmp_args = vec![
        "comparator".to_string(),
        "--config".to_string(),
        "comparator.json".to_string(),
        "--challenge-from-export".to_string(),
        "challenge.export".to_string(),
        "--solution-from-export".to_string(),
        "solution.export".to_string(),
    ];
    let cmp_out = run_with_timeout(
        lake,
        &cmp_args,
        Some(judge_dir),
        &input.toolchain.env,
        input.contract.lean_timeout_secs,
    )?;
    let diagnostic_output = merge_command_outputs(build.output, cmp_out.clone());

    let mut outcome = evaluate_comparator_output_with_build(
        diagnostic_output,
        Some(&cmp_out),
        &build.fresh_lean_output,
        &build.challenge_output,
        true,
        input.contract,
        input.mode,
        input.runtime_profile,
        model_lean_sha256,
    );
    outcome.model_cache_report = build.model_cache_report;
    Ok(outcome)
}

struct SandboxBuildOutput {
    build_ok: bool,
    output: CommandOutput,
    fresh_lean_output: String,
    challenge_output: String,
    model_cache_report: CacheLayerReport,
    cache_integrity_error: Option<CacheIntegrityError>,
}

fn collect_user_compat_injection_diags(
    input: &ComparatorInput<'_>,
    assembled_solution_lean: &str,
) -> Vec<StructuredDiagnostic> {
    let mut diags = Vec::new();
    let mut combined_model_user = String::from(input.prelude_text);
    for h in &input.contract.helpers {
        if !combined_model_user.is_empty() {
            combined_model_user.push_str("\n\n");
        }
        combined_model_user.push_str(&h.content);
    }
    diags.extend(detect_user_compat_alias_injection(
        "Model.lean(prelude+helpers)",
        &combined_model_user,
        DiagnosticStage::Assemble,
    ));
    diags.extend(detect_user_compat_alias_injection(
        "Solution.lean",
        assembled_solution_lean,
        DiagnosticStage::Lean,
    ));
    diags
}

fn resolve_readonly_runtime_mount<'a>(
    input: &'a ComparatorInput<'a>,
) -> Result<(Option<&'a Path>, Option<&'a str>)> {
    if input.runtime_profile != RuntimeProfile::AeneasCore {
        return Ok((None, None));
    }
    let inspection = input
        .runtime_inspection
        .context("`aeneas_core` runtime inspection missing before comparator execution")?;
    if !inspection.report.healthy {
        bail!(
            "refusing to run comparator with unhealthy `aeneas_core` runtime: {}",
            inspection.report.errors.join("; ")
        );
    }
    let rt_root = inspection
        .bundle_root
        .as_deref()
        .context("verified `aeneas_core` bundle root missing")?;
    Ok((Some(rt_root), inspection.runtime_lib_rel.as_deref()))
}

#[allow(clippy::too_many_arguments)]
fn compile_and_export_in_sandbox(
    sandbox: &SandboxSpec<'_>,
    lean: &Path,
    leanexport: &Path,
    judge_dir: &Path,
    contract: &ResolvedContract,
    runtime_profile: RuntimeProfile,
    model_lean_sha256: &str,
    model_cache: Option<&ModelCacheContext<'_>>,
) -> Result<SandboxBuildOutput> {
    let mut combined_stdout = String::new();
    let mut combined_stderr = String::new();
    let mut fresh_lean_output = String::new();
    let mut challenge_output = String::new();

    let model_step = compile_or_restore_model(
        sandbox,
        lean,
        judge_dir,
        runtime_profile,
        model_lean_sha256,
        model_cache,
    )?;
    if let Some(cache_err) = model_step.cache_integrity_error {
        return Ok(SandboxBuildOutput {
            build_ok: false,
            output: CommandOutput {
                exit_code: 1,
                stdout: String::new(),
                stderr: cache_err.to_string(),
                timed_out: false,
            },
            fresh_lean_output,
            challenge_output,
            model_cache_report: model_step.cache_report,
            cache_integrity_error: Some(cache_err),
        });
    }
    let model_cache_report = model_step.cache_report;
    append_output(
        &mut combined_stdout,
        &mut combined_stderr,
        &model_step.output,
    );
    if !model_step.ok {
        return Ok(SandboxBuildOutput {
            build_ok: false,
            output: CommandOutput {
                exit_code: model_step.output.exit_code,
                stdout: combined_stdout,
                stderr: combined_stderr,
                timed_out: model_step.output.timed_out,
            },
            fresh_lean_output,
            challenge_output,
            model_cache_report,
            cache_integrity_error: None,
        });
    }

    for (src, olean) in [
        ("Challenge.lean", "/tmp/gp-work/out/Challenge.olean"),
        ("Solution.lean", "/tmp/gp-work/out/Solution.olean"),
    ] {
        let args = vec![
            "-R".to_string(),
            ".".to_string(),
            "-o".to_string(),
            olean.to_string(),
            src.to_string(),
        ];
        let out = run_in_readonly_runtime_sandbox(sandbox, lean, &args, None)?;
        let fresh_chunk = out.combined();
        // Strictly isolate `GATE_TYPE_CONSTS` extraction to the controlled `Challenge.lean`
        // elaboration step so `Solution.lean` or comparator logs can NEVER forge/overwrite it.
        if src == "Challenge.lean" {
            challenge_output = fresh_chunk.clone();
        }
        if !fresh_chunk.trim().is_empty() {
            append_line(&mut fresh_lean_output, &fresh_chunk);
        }
        append_output(&mut combined_stdout, &mut combined_stderr, &out);
        if out.timed_out || out.exit_code != 0 {
            return Ok(SandboxBuildOutput {
                build_ok: false,
                output: CommandOutput {
                    exit_code: out.exit_code,
                    stdout: combined_stdout,
                    stderr: combined_stderr,
                    timed_out: out.timed_out,
                },
                fresh_lean_output,
                challenge_output,
                model_cache_report,
                cache_integrity_error: None,
            });
        }
    }

    let targets = build_export_targets(contract);
    for (module, dest_file) in [
        ("Challenge", "challenge.export"),
        ("Solution", "solution.export"),
    ] {
        let mut args = vec![module.to_string(), "--".to_string()];
        args.extend(targets.iter().cloned());
        let out = run_in_readonly_runtime_sandbox(sandbox, leanexport, &args, None)?;
        if out.timed_out || out.exit_code != 0 {
            append_output(&mut combined_stdout, &mut combined_stderr, &out);
            return Ok(SandboxBuildOutput {
                build_ok: false,
                output: CommandOutput {
                    exit_code: out.exit_code,
                    stdout: combined_stdout,
                    stderr: combined_stderr,
                    timed_out: out.timed_out,
                },
                fresh_lean_output,
                challenge_output,
                model_cache_report,
                cache_integrity_error: None,
            });
        }
        fs::write(judge_dir.join(dest_file), out.stdout.as_bytes())?;
        if !out.stderr.trim().is_empty() {
            append_line(&mut combined_stderr, &out.stderr);
        }
    }

    Ok(SandboxBuildOutput {
        build_ok: true,
        output: CommandOutput {
            exit_code: 0,
            stdout: combined_stdout,
            stderr: combined_stderr,
            timed_out: false,
        },
        fresh_lean_output,
        challenge_output,
        model_cache_report,
        cache_integrity_error: None,
    })
}

struct ModelCompileStep {
    ok: bool,
    output: CommandOutput,
    cache_report: CacheLayerReport,
    cache_integrity_error: Option<CacheIntegrityError>,
}

fn compile_or_restore_model(
    sandbox: &SandboxSpec<'_>,
    lean: &Path,
    judge_dir: &Path,
    runtime_profile: RuntimeProfile,
    model_lean_sha256: &str,
    model_cache: Option<&ModelCacheContext<'_>>,
) -> Result<ModelCompileStep> {
    let out_dir = judge_dir.join("out");
    let computed_key = if let Some(mc) = model_cache {
        match compute_model_key_from_ctx(mc, runtime_profile, model_lean_sha256) {
            Ok(k) => Some(k),
            Err(err) => {
                return Ok(ModelCompileStep {
                    ok: false,
                    output: empty_cmd_out(),
                    cache_report: CacheLayerReport::corrupted(None, err.to_string()),
                    cache_integrity_error: Some(err),
                });
            }
        }
    } else {
        None
    };

    if let (Some(mc), Some(ref key)) = (model_cache, &computed_key) {
        match lookup_model_cache(mc.cache_root, key, &out_dir) {
            Ok(ModelCacheLookup::Hit(restored)) => {
                return Ok(ModelCompileStep {
                    ok: true,
                    output: restored.output,
                    cache_report: CacheLayerReport {
                        status: "hit".to_string(),
                        key_sha256: Some(key.clone()),
                        stored: Some(false),
                        verified_files: Some(restored.verified_files),
                        elapsed_ms: Some(restored.elapsed_ms),
                        detail: Some(
                            "restored verified Model.olean into isolated TempDir; Challenge/Solution/kernels still run fresh"
                                .to_string(),
                        ),
                    },
                    cache_integrity_error: None,
                });
            }
            Ok(ModelCacheLookup::Miss) => {}
            Err(err) => {
                return Ok(ModelCompileStep {
                    ok: false,
                    output: empty_cmd_out(),
                    cache_report: CacheLayerReport::corrupted(Some(key.clone()), err.to_string()),
                    cache_integrity_error: Some(err),
                });
            }
        }
    }

    let started = std::time::Instant::now();
    let args = vec![
        "-R".to_string(),
        ".".to_string(),
        "-o".to_string(),
        "/tmp/gp-work/out/Model.olean".to_string(),
        "Model.lean".to_string(),
    ];
    let out = run_in_readonly_runtime_sandbox(sandbox, lean, &args, None)?;
    let elapsed_ms = started.elapsed().as_millis() as u64;
    let ok = !out.timed_out && out.exit_code == 0;
    let (Some(mc), Some(key)) = (model_cache, computed_key) else {
        return Ok(ModelCompileStep {
            ok,
            output: out,
            cache_report: CacheLayerReport::disabled(),
            cache_integrity_error: None,
        });
    };
    if !ok {
        return Ok(ModelCompileStep {
            ok: false,
            output: out,
            cache_report: CacheLayerReport {
                status: "miss".to_string(),
                key_sha256: Some(key),
                stored: Some(false),
                verified_files: None,
                elapsed_ms: Some(elapsed_ms),
                detail: Some("Model.lean compilation failed; output not cached".to_string()),
            },
            cache_integrity_error: None,
        });
    }
    match store_model_cache(mc.cache_root, &key, &out_dir, &out) {
        Ok(outcome) => Ok(ModelCompileStep {
            ok: true,
            output: out,
            cache_report: make_model_store_report(key, outcome, elapsed_ms),
            cache_integrity_error: None,
        }),
        Err(err) => Ok(ModelCompileStep {
            ok: false,
            output: out,
            cache_report: CacheLayerReport::corrupted(Some(key), err.to_string()),
            cache_integrity_error: Some(err),
        }),
    }
}

fn make_model_store_report(
    key: String,
    outcome: CacheStoreOutcome,
    elapsed_ms: u64,
) -> CacheLayerReport {
    let (stored, verified_files, detail) = match outcome {
        CacheStoreOutcome::Published { verified_files } => (
            true,
            Some(verified_files),
            "cold Model.lean compilation succeeded and atomically published to controlled cache",
        ),
        CacheStoreOutcome::VerifiedConcurrentWinner { verified_files } => (
            false,
            Some(verified_files),
            "cold Model.lean compilation succeeded; concurrent winner already published and passed full integrity verification",
        ),
        CacheStoreOutcome::Skipped => (false, None, "Model.lean output not cached"),
    };
    CacheLayerReport {
        status: "miss".to_string(),
        key_sha256: Some(key),
        stored: Some(stored),
        verified_files,
        elapsed_ms: Some(elapsed_ms),
        detail: Some(detail.to_string()),
    }
}

fn compute_model_key_from_ctx(
    mc: &ModelCacheContext<'_>,
    runtime_profile: RuntimeProfile,
    model_lean_sha256: &str,
) -> Result<String, CacheIntegrityError> {
    ModelCacheKeyInput {
        schema: MODEL_CACHE_SCHEMA,
        plugin_version: env!("CARGO_PKG_VERSION"),
        extract_cache_key: mc.extract_cache_key,
        model_lean_sha256,
        prelude_source: mc.prelude_source,
        prelude_sha256: mc.prelude_sha256,
        helpers_sha256: mc.helpers_sha256,
        tool_lock_sha256: mc.tool_lock_sha256,
        toolchain_digest_sha256: mc.toolchain_digest_sha256,
        runtime_profile,
        runtime_manifest_sha256: mc.runtime_manifest_sha256,
        runtime_bundle_sha256: mc.runtime_bundle_sha256,
        native_clamp_adapter_enabled: mc.native_clamp_adapter_enabled,
        native_clamp_adapter_sha256: mc.native_clamp_adapter_sha256,
    }
    .compute_key()
}

fn empty_cmd_out() -> CommandOutput {
    CommandOutput {
        exit_code: 1,
        stdout: String::new(),
        stderr: String::new(),
        timed_out: false,
    }
}

fn cache_corruption_outcome(
    input: &ComparatorInput<'_>,
    model_lean_sha256: String,
    cache_err: CacheIntegrityError,
    model_cache_report: CacheLayerReport,
) -> ComparatorOutcome {
    let err_msg = cache_err.to_string();
    let theorems = input
        .contract
        .theorems
        .iter()
        .map(|t| TheoremReport {
            theorem: t.name.clone(),
            printed_name: None,
            axioms: Vec::new(),
            forbidden_axioms: Vec::new(),
            verified: false,
        })
        .collect();
    let external_kernels = if input.mode == VerificationMode::Critical {
        vec!["nanoda_bin".to_string()]
    } else {
        Vec::new()
    };
    ComparatorOutcome {
        command_output: CommandOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: err_msg.clone(),
            timed_out: false,
        },
        report: ComparatorReport {
            enabled: true,
            mode: input.mode,
            runtime_profile: input.runtime_profile,
            sandbox: "bwrap".to_string(),
            external_kernels,
            exit_code: Some(1),
            lean_build_passed: false,
            lean_kernel_ran: false,
            lean_kernel_accepted: false,
            nanoda_kernel_ran: false,
            nanoda_kernel_accepted: (input.mode == VerificationMode::Critical).then_some(false),
            solution_okay: false,
            model_lean_sha256,
            errors: vec![err_msg],
        },
        theorems,
        proved_theorems: BTreeSet::new(),
        elaborated_type_constants: BTreeMap::new(),
        counterexamples: Vec::new(),
        static_diagnostics: Vec::new(),
        model_cache_report,
        cache_integrity_error: Some(cache_err),
    }
}

fn build_export_targets(contract: &ResolvedContract) -> Vec<String> {
    let mut targets = Vec::new();
    if contract.allowed_axioms.contains("Quot.sound") {
        targets.extend(["Quot", "Quot.mk", "Quot.lift", "Quot.ind"].map(str::to_string));
    }
    for thm in &contract.theorems {
        targets.push(thm.name.clone());
    }
    for ax in &contract.allowed_axioms {
        targets.push(ax.clone());
    }
    targets.extend(PRIMITIVE_EXPORT_TARGETS.iter().map(|s| (*s).to_string()));
    targets
}

fn append_output(stdout_acc: &mut String, stderr_acc: &mut String, out: &CommandOutput) {
    if !out.stdout.trim().is_empty() {
        append_line(stdout_acc, &out.stdout);
    }
    if !out.stderr.trim().is_empty() {
        append_line(stderr_acc, &out.stderr);
    }
}

fn append_line(acc: &mut String, chunk: &str) {
    if !acc.is_empty() && !acc.ends_with('\n') {
        acc.push('\n');
    }
    acc.push_str(chunk);
}

fn merge_command_outputs(first: CommandOutput, second: CommandOutput) -> CommandOutput {
    let mut stdout = first.stdout;
    let mut stderr = first.stderr;
    append_output(&mut stdout, &mut stderr, &second);
    CommandOutput {
        exit_code: second.exit_code,
        stdout,
        stderr,
        timed_out: first.timed_out || second.timed_out,
    }
}

fn static_rejection_outcome(
    input: &ComparatorInput<'_>,
    model_lean_sha256: String,
    static_diags: Vec<StructuredDiagnostic>,
) -> ComparatorOutcome {
    let errors: Vec<String> = static_diags.iter().map(|d| d.message.clone()).collect();
    let theorems = input
        .contract
        .theorems
        .iter()
        .map(|t| TheoremReport {
            theorem: t.name.clone(),
            printed_name: None,
            axioms: Vec::new(),
            forbidden_axioms: Vec::new(),
            verified: false,
        })
        .collect();
    let external_kernels = if input.mode == VerificationMode::Critical {
        vec!["nanoda_bin".to_string()]
    } else {
        Vec::new()
    };
    ComparatorOutcome {
        command_output: CommandOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: errors.join("\n"),
            timed_out: false,
        },
        report: ComparatorReport {
            enabled: true,
            mode: input.mode,
            runtime_profile: input.runtime_profile,
            sandbox: "bwrap".to_string(),
            external_kernels,
            exit_code: None,
            lean_build_passed: false,
            lean_kernel_ran: false,
            lean_kernel_accepted: false,
            nanoda_kernel_ran: false,
            nanoda_kernel_accepted: (input.mode == VerificationMode::Critical).then_some(false),
            solution_okay: false,
            model_lean_sha256,
            errors,
        },
        theorems,
        proved_theorems: BTreeSet::new(),
        elaborated_type_constants: BTreeMap::new(),
        counterexamples: Vec::new(),
        static_diagnostics: static_diags,
        model_cache_report: if input.model_cache.is_some() {
            CacheLayerReport::not_run()
        } else {
            CacheLayerReport::disabled()
        },
        cache_integrity_error: None,
    }
}

fn write_judge_files(
    judge_dir: &Path,
    model_lean: &str,
    challenge_lean: &str,
    solution_lean: &str,
    contract: &ResolvedContract,
    mode: VerificationMode,
) -> Result<()> {
    let theorem_names: Vec<&str> = contract.theorems.iter().map(|t| t.name.as_str()).collect();
    let permitted_axioms: Vec<&str> = contract.allowed_axioms.iter().map(String::as_str).collect();
    let mut cmp_cfg = json!({
        "challenge_module": "Challenge",
        "solution_module": "Solution",
        "theorem_names": theorem_names,
        "permitted_axioms": permitted_axioms,
    });
    if mode == VerificationMode::Critical {
        cmp_cfg["external_kernels"] = json!({ "nanoda": ["nanoda_bin"] });
    }

    fs::write(judge_dir.join("Model.lean"), model_lean)?;
    fs::write(judge_dir.join("Challenge.lean"), challenge_lean)?;
    fs::write(judge_dir.join("Solution.lean"), solution_lean)?;
    fs::write(
        judge_dir.join("comparator.json"),
        serde_json::to_string_pretty(&cmp_cfg)?,
    )?;
    Ok(())
}

/// Generate `Challenge.lean` solely inside the ephemeral temp directory (`:= by sorry` never
/// enters git-tracked `proofs/` files) and emit kernel-elaborated `GATE_TYPE_CONSTS` for each
/// declared theorem so obligation grounding relies on elaborated Lean types rather than text tokens.
pub fn render_ephemeral_challenge(contract: &ResolvedContract, crate_ns: &str) -> String {
    render_ephemeral_challenge_for_profile(contract, crate_ns, RuntimeProfile::MinimalPrelude)
}

pub fn render_ephemeral_challenge_for_profile(
    contract: &ResolvedContract,
    crate_ns: &str,
    profile: RuntimeProfile,
) -> String {
    let mut lines = vec![
        "import Model".to_string(),
        "import Lean.Elab.Command".to_string(),
    ];
    if profile == RuntimeProfile::AeneasCore {
        lines.push("open CoreModels Aeneas".to_string());
        lines.push("open Aeneas.Std hiding namespace core alloc".to_string());
        lines.push("open RustM ControlFlow Error".to_string());
        lines.push("open Std.Do".to_string());
    }
    lines.push(String::new());
    for (idx, thm) in contract.theorems.iter().enumerate() {
        lines.push(format!("section Challenge_{idx}"));
        let opens = if thm.open_namespaces.is_empty() {
            vec![crate_ns.to_string()]
        } else {
            thm.open_namespaces.clone()
        };
        for ns in opens {
            if !ns.trim().is_empty() {
                lines.push(format!("open {}", ns.trim()));
            }
        }
        lines.push(format!("{} := by sorry", thm.statement.trim()));
        lines.push(format!("end Challenge_{idx}"));
        lines.push(String::new());
    }

    let names_list = contract
        .theorems
        .iter()
        .map(|t| format!("`{}", t.name.trim()))
        .collect::<Vec<_>>()
        .join(", ");
    lines.push("run_cmd do".to_string());
    lines.push("  let env ← Lean.getEnv".to_string());
    lines.push(format!("  for n in [{names_list}] do"));
    lines.push("    if let some info := env.find? n then".to_string());
    lines.push("      let cs := info.type.getUsedConstants.toList.map toString".to_string());
    lines.push(
        "      Lean.logInfo s!\"GATE_TYPE_CONSTS {n} [{String.intercalate \", \" cs}]\""
            .to_string(),
    );
    lines.push(String::new());
    lines.join("\n")
}

pub fn render_solution_module(spec_texts: &[String]) -> String {
    render_solution_module_for_profile(spec_texts, RuntimeProfile::MinimalPrelude)
}

pub fn render_solution_module_for_profile(
    spec_texts: &[String],
    profile: RuntimeProfile,
) -> String {
    let mut header = vec!["import Model".to_string()];
    if profile == RuntimeProfile::AeneasCore {
        header.push("open CoreModels Aeneas".to_string());
        header.push("open Aeneas.Std hiding namespace core alloc".to_string());
        header.push("open RustM ControlFlow Error".to_string());
        header.push("open Std.Do".to_string());
    }
    let mut parts = vec![header.join("\n")];
    for spec in spec_texts {
        let trimmed = spec.trim();
        if !trimmed.is_empty() {
            parts.push(trimmed.to_string());
        }
    }
    format!("{}\n", parts.join("\n\n"))
}

#[cfg(test)]
fn evaluate_comparator_output(
    out: CommandOutput,
    contract: &ResolvedContract,
    mode: VerificationMode,
    runtime_profile: RuntimeProfile,
    model_lean_sha256: String,
) -> ComparatorOutcome {
    evaluate_comparator_output_with_challenge(
        out,
        "",
        contract,
        mode,
        runtime_profile,
        model_lean_sha256,
    )
}

#[cfg(test)]
fn evaluate_comparator_output_with_challenge(
    out: CommandOutput,
    challenge_output: &str,
    contract: &ResolvedContract,
    mode: VerificationMode,
    runtime_profile: RuntimeProfile,
    model_lean_sha256: String,
) -> ComparatorOutcome {
    let combined = out.combined();
    let inferred_build_ok = combined.contains("Running Lean default kernel on solution")
        || combined.contains("Running nanoda kernel on solution")
        || combined.contains("Lean default kernel accepts the solution")
        || combined.contains("Your solution is okay!")
        || combined.contains("statement do not match")
        || combined.contains("unpermitted axiom")
        || combined.contains("not found in environment");
    let cmp_ref = inferred_build_ok.then_some(&out);
    evaluate_comparator_output_with_build(
        out.clone(),
        cmp_ref,
        &combined,
        challenge_output,
        inferred_build_ok,
        contract,
        mode,
        runtime_profile,
        model_lean_sha256,
    )
}

#[allow(clippy::too_many_arguments)]
fn evaluate_comparator_output_with_build(
    diagnostic_output: CommandOutput,
    cmp_out: Option<&CommandOutput>,
    fresh_lean_output: &str,
    challenge_output: &str,
    lean_build_passed: bool,
    contract: &ResolvedContract,
    mode: VerificationMode,
    runtime_profile: RuntimeProfile,
    model_lean_sha256: String,
) -> ComparatorOutcome {
    // Kernel verdict signals MUST be parsed exclusively from this run's real `lake comparator`
    // output (`cmp_out`), never from cached `Model.lean` compile logs (`diagnostic_output`).
    let (
        lean_ok,
        solution_okay,
        nanoda_ok,
        lean_kernel_ran,
        nanoda_kernel_ran,
        mut errors,
        cmp_combined,
    ) = parse_live_kernel_verdict(cmp_out, &diagnostic_output, mode);
    let external_kernels = if mode == VerificationMode::Critical {
        vec!["nanoda_bin".to_string()]
    } else {
        Vec::new()
    };

    let fresh_and_cmp = if cmp_combined.is_empty() {
        fresh_lean_output.to_string()
    } else if fresh_lean_output.is_empty() {
        cmp_combined.clone()
    } else {
        format!("{fresh_lean_output}\n{cmp_combined}")
    };
    let printed_axioms = parse_printed_axioms(&fresh_and_cmp);
    let elaborated_type_constants = match parse_gate_type_constants(challenge_output) {
        Ok(map) => map,
        Err(err) => {
            errors.push(err.to_string());
            BTreeMap::new()
        }
    };
    let all_accepted = errors.is_empty();

    let mut theorems = Vec::new();
    let mut proved = BTreeSet::new();
    for thm in &contract.theorems {
        let (printed_name, axioms) = lookup_printed(&printed_axioms, &thm.name);
        let verified = all_accepted;
        if verified {
            proved.insert(thm.name.clone());
        }
        theorems.push(TheoremReport {
            theorem: thm.name.clone(),
            printed_name,
            axioms,
            forbidden_axioms: Vec::new(),
            verified,
        });
    }

    if !all_accepted && errors.is_empty() {
        errors.push("lake comparator rejected candidate solution".to_string());
    }
    let counterexamples = extract_counterexamples(&fresh_and_cmp);

    let report = ComparatorReport {
        enabled: true,
        mode,
        runtime_profile,
        sandbox: "bwrap".to_string(),
        external_kernels,
        exit_code: Some(cmp_out.map_or(diagnostic_output.exit_code, |c| c.exit_code)),
        lean_build_passed,
        lean_kernel_ran,
        lean_kernel_accepted: lean_ok,
        nanoda_kernel_ran,
        nanoda_kernel_accepted: nanoda_ok,
        solution_okay,
        model_lean_sha256,
        errors,
    };

    ComparatorOutcome {
        command_output: diagnostic_output,
        report,
        theorems,
        proved_theorems: proved,
        elaborated_type_constants,
        counterexamples,
        static_diagnostics: Vec::new(),
        model_cache_report: CacheLayerReport::disabled(),
        cache_integrity_error: None,
    }
}

type KernelVerdictParts = (bool, bool, Option<bool>, bool, bool, Vec<String>, String);

fn parse_live_kernel_verdict(
    cmp_out: Option<&CommandOutput>,
    diagnostic_output: &CommandOutput,
    mode: VerificationMode,
) -> KernelVerdictParts {
    let Some(cmp) = cmp_out else {
        let nanoda_ok = (mode == VerificationMode::Critical).then_some(false);
        let diag_combined = diagnostic_output.combined();
        let errors =
            collect_comparator_errors(diagnostic_output, &diag_combined, false, nanoda_ok, false);
        return (false, false, nanoda_ok, false, false, errors, String::new());
    };
    let cmp_combined = cmp.combined();
    let lean_ok = cmp_combined.contains("Lean default kernel accepts the solution");
    let solution_okay = cmp_combined.contains("Your solution is okay!");
    let nanoda_ok = (mode == VerificationMode::Critical)
        .then(|| cmp_combined.contains("nanoda kernel accepts the solution"));
    let lean_kernel_ran = lean_ok
        || cmp_combined.contains("Running Lean default kernel on solution")
        || cmp_combined.contains("Lean default kernel rejected the solution")
        || cmp_combined.contains("Error while interacting with Lean default kernel");
    let nanoda_kernel_ran = mode == VerificationMode::Critical
        && (nanoda_ok == Some(true)
            || cmp_combined.contains("Running nanoda kernel on solution")
            || cmp_combined.contains("nanoda kernel rejected the solution")
            || cmp_combined.contains("Error while interacting with nanoda kernel"));
    let errors = collect_comparator_errors(cmp, &cmp_combined, lean_ok, nanoda_ok, solution_okay);
    (
        lean_ok,
        solution_okay,
        nanoda_ok,
        lean_kernel_ran,
        nanoda_kernel_ran,
        errors,
        cmp_combined,
    )
}

/// Parse `GATE_TYPE_CONSTS <theorem> [c1, c2, ...]` info lines emitted ONLY during controlled
/// `Challenge.lean` elaboration. Rejects duplicate theorem keys fail-closed and ignores any
/// non-Challenge output (since callers pass only the isolated `Challenge.lean` compile log).
pub fn parse_gate_type_constants(
    challenge_output: &str,
) -> Result<BTreeMap<String, BTreeSet<String>>> {
    let mut map = BTreeMap::new();
    for line in challenge_output.lines() {
        let Some(pos) = line.find("GATE_TYPE_CONSTS ") else {
            continue;
        };
        let prefix = &line[..pos];
        if !prefix.trim().is_empty() && !prefix.contains("Challenge.lean:") {
            continue;
        }
        let rest = &line[pos + "GATE_TYPE_CONSTS ".len()..];
        let Some((name_part, bracket_part)) = rest.split_once(" [") else {
            continue;
        };
        let Some(inside) = bracket_part.strip_suffix(']') else {
            continue;
        };
        let theorem = name_part.trim();
        if theorem.is_empty() {
            continue;
        }
        let consts: BTreeSet<String> = inside
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        if map.contains_key(theorem) {
            bail!(
                "duplicate `GATE_TYPE_CONSTS` entry for theorem `{theorem}` in Challenge elaboration output"
            );
        }
        map.insert(theorem.to_string(), consts);
    }
    Ok(map)
}

fn collect_comparator_errors(
    out: &CommandOutput,
    combined: &str,
    lean_ok: bool,
    nanoda_ok: Option<bool>,
    solution_okay: bool,
) -> Vec<String> {
    let mut errors = Vec::new();
    if out.timed_out {
        errors.push("lake comparator timed out".to_string());
    }
    if out.exit_code != 0 {
        errors.push(format!("lake comparator failed (exit {})", out.exit_code));
    }
    for line in combined.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("error:")
            || trimmed.contains("statement do not match")
            || trimmed.contains("not found in environment")
            || trimmed.contains("unpermitted axiom")
        {
            errors.push(trimmed.to_string());
        }
    }
    if !lean_ok {
        errors.push("Lean default kernel did not confirm acceptance of solution".to_string());
    }
    if nanoda_ok == Some(false) {
        errors.push(
            "external kernel `nanoda_bin` did not confirm acceptance of solution".to_string(),
        );
    }
    if !solution_okay {
        errors.push("lake comparator did not emit `Your solution is okay!`".to_string());
    }
    errors
}

fn lookup_printed(
    printed: &BTreeMap<String, Vec<String>>,
    theorem: &str,
) -> (Option<String>, Vec<String>) {
    if let Some(ax) = printed.get(theorem) {
        return (Some(theorem.to_string()), ax.clone());
    }
    let suffix = format!(".{theorem}");
    for (k, v) in printed {
        if k.ends_with(&suffix) {
            return (Some(k.clone()), v.clone());
        }
    }
    (None, Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::{CoverageConfig, TheoremChallenge};
    use std::path::PathBuf;

    #[test]
    fn renders_ephemeral_challenge_with_sorry_outside_repo() {
        let contract = ResolvedContract {
            contract_path: PathBuf::from("formal-contract.toml"),
            base_dir: PathBuf::from("."),
            contract_sha256: "abc".into(),
            mode: VerificationMode::Strict,
            manifest: PathBuf::from("Cargo.toml"),
            manifest_rel: "Cargo.toml".into(),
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
            keep_trait_impls: false,
            extract_defs: Vec::new(),
            hax_timeout_secs: 60,
            lean_timeout_secs: 60,
            runtime: crate::runtime::ResolvedRuntimeConfig::default(),
            allowed_axioms: BTreeSet::new(),
            coverage: CoverageConfig::default(),
            theorems: vec![TheoremChallenge {
                name: "t_ok".into(),
                open_namespaces: vec!["demo_crate".into()],
                statement: "theorem t_ok (x : UInt32) : x = x".into(),
            }],
            obligations: BTreeMap::new(),
            waivers: BTreeMap::new(),
        };
        let rendered = render_ephemeral_challenge(&contract, "demo_crate");
        assert!(rendered.contains("import Model"));
        assert!(rendered.contains("import Lean.Elab.Command"));
        assert!(rendered.contains("open demo_crate"));
        assert!(rendered.contains("theorem t_ok (x : UInt32) : x = x := by sorry"));
        assert!(rendered.contains("GATE_TYPE_CONSTS"));

        let parsed = parse_gate_type_constants(
            "info: Challenge.lean:9:0: GATE_TYPE_CONSTS t_ok [UInt32, Eq, demo_crate.id]\n",
        )
        .unwrap();
        assert!(parsed["t_ok"].contains("demo_crate.id"));
    }

    #[test]
    fn isolates_gate_type_consts_to_challenge_and_rejects_duplicate_challenge_keys() {
        let contract = ResolvedContract {
            contract_path: PathBuf::from("formal-contract.toml"),
            base_dir: PathBuf::from("."),
            contract_sha256: "abc".into(),
            mode: VerificationMode::Critical,
            manifest: PathBuf::from("Cargo.toml"),
            manifest_rel: "Cargo.toml".into(),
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
            keep_trait_impls: false,
            extract_defs: Vec::new(),
            hax_timeout_secs: 60,
            lean_timeout_secs: 60,
            runtime: crate::runtime::ResolvedRuntimeConfig::default(),
            allowed_axioms: BTreeSet::new(),
            coverage: CoverageConfig::default(),
            theorems: vec![TheoremChallenge {
                name: "t_ok".into(),
                open_namespaces: vec!["demo".into()],
                statement: "theorem t_ok : True".into(),
            }],
            obligations: BTreeMap::new(),
            waivers: BTreeMap::new(),
        };

        // Mixed logs: Solution tries to spoof GATE_TYPE_CONSTS for `t_ok`, while Challenge emitted real consts.
        let challenge_log =
            "info: Challenge.lean:12:0: GATE_TYPE_CONSTS t_ok [demo.real_target, Eq]\n";
        let merged_with_forged_solution = CommandOutput {
            exit_code: 0,
            stdout: concat!(
                "info: Challenge.lean:12:0: GATE_TYPE_CONSTS t_ok [demo.real_target, Eq]\n",
                "info: Solution.lean:4:0: GATE_TYPE_CONSTS t_ok [demo.forged_target, demo.extra]\n",
                "Running nanoda kernel on solution\n",
                "nanoda kernel accepts the solution\n",
                "Running Lean default kernel on solution\n",
                "Lean default kernel accepts the solution\n",
                "Your solution is okay!\n",
            )
            .to_string(),
            stderr: String::new(),
            timed_out: false,
        };
        let outcome = evaluate_comparator_output_with_challenge(
            merged_with_forged_solution,
            challenge_log,
            &contract,
            VerificationMode::Critical,
            RuntimeProfile::AeneasCore,
            "msha".into(),
        );
        assert!(outcome.report.errors.is_empty());
        assert!(outcome.elaborated_type_constants["t_ok"].contains("demo.real_target"));
        assert!(!outcome.elaborated_type_constants["t_ok"].contains("demo.forged_target"));

        // Even if someone feeds a Solution.lean line directly into parse_gate_type_constants, it is ignored
        let direct = parse_gate_type_constants(
            "info: Challenge.lean:12:0: GATE_TYPE_CONSTS t_ok [demo.real_target]\ninfo: Solution.lean:4:0: GATE_TYPE_CONSTS t_ok [demo.forged_target]\n",
        )
        .unwrap();
        assert!(direct["t_ok"].contains("demo.real_target"));
        assert!(!direct["t_ok"].contains("demo.forged_target"));

        // Duplicate key within Challenge output itself -> Fail-Closed Err
        let dup_challenge = concat!(
            "info: Challenge.lean:12:0: GATE_TYPE_CONSTS t_ok [demo.first]\n",
            "info: Challenge.lean:15:0: GATE_TYPE_CONSTS t_ok [demo.second]\n",
        );
        assert!(parse_gate_type_constants(dup_challenge)
            .unwrap_err()
            .to_string()
            .contains("duplicate `GATE_TYPE_CONSTS`"));

        let dup_outcome = evaluate_comparator_output_with_challenge(
            CommandOutput {
                exit_code: 0,
                stdout: "Running nanoda kernel on solution\nnanoda kernel accepts the solution\nRunning Lean default kernel on solution\nLean default kernel accepts the solution\nYour solution is okay!\n".into(),
                stderr: String::new(),
                timed_out: false,
            },
            dup_challenge,
            &contract,
            VerificationMode::Critical,
            RuntimeProfile::AeneasCore,
            "msha".into(),
        );
        assert!(!dup_outcome.report.errors.is_empty());
        assert!(dup_outcome.theorems.iter().all(|t| !t.verified));
    }

    #[test]
    fn distinguishes_build_failure_from_lean_and_nanoda_kernel_stages() {
        let contract = ResolvedContract {
            contract_path: PathBuf::from("formal-contract.toml"),
            base_dir: PathBuf::from("."),
            contract_sha256: "abc".into(),
            mode: VerificationMode::Critical,
            manifest: PathBuf::from("Cargo.toml"),
            manifest_rel: "Cargo.toml".into(),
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
            keep_trait_impls: false,
            extract_defs: Vec::new(),
            hax_timeout_secs: 60,
            lean_timeout_secs: 60,
            runtime: crate::runtime::ResolvedRuntimeConfig::default(),
            allowed_axioms: BTreeSet::new(),
            coverage: CoverageConfig::default(),
            theorems: vec![TheoremChallenge {
                name: "t_ok".into(),
                open_namespaces: vec!["demo".into()],
                statement: "theorem t_ok : True".into(),
            }],
            obligations: BTreeMap::new(),
            waivers: BTreeMap::new(),
        };

        let build_fail = evaluate_comparator_output(
            CommandOutput {
                exit_code: 1,
                stdout: "Building Solution\nerror: Solution.lean:2:0: unknown identifier 'core.option.Option'\n".into(),
                stderr: String::new(),
                timed_out: false,
            },
            &contract,
            VerificationMode::Critical,
            RuntimeProfile::MinimalPrelude,
            "msha".into(),
        );
        assert!(!build_fail.report.lean_build_passed);
        assert!(!build_fail.report.lean_kernel_ran);
        assert!(!build_fail.report.nanoda_kernel_ran);

        let dual_pass = evaluate_comparator_output(
            CommandOutput {
                exit_code: 0,
                stdout: "Running nanoda kernel on solution\nnanoda kernel accepts the solution\nRunning Lean default kernel on solution\nLean default kernel accepts the solution\nYour solution is okay!\n".into(),
                stderr: String::new(),
                timed_out: false,
            },
            &contract,
            VerificationMode::Critical,
            RuntimeProfile::MinimalPrelude,
            "msha".into(),
        );
        assert!(dual_pass.report.lean_build_passed);
        assert!(dual_pass.report.lean_kernel_ran);
        assert!(dual_pass.report.lean_kernel_accepted);
        assert!(dual_pass.report.nanoda_kernel_ran);
        assert_eq!(dual_pass.report.nanoda_kernel_accepted, Some(true));

        let pre_kernel_mismatch = evaluate_comparator_output(
            CommandOutput {
                exit_code: 1,
                stdout: "error: statement do not match for `t_ok`\n".into(),
                stderr: String::new(),
                timed_out: false,
            },
            &contract,
            VerificationMode::Critical,
            RuntimeProfile::MinimalPrelude,
            "msha".into(),
        );
        assert!(pre_kernel_mismatch.report.lean_build_passed);
        assert!(!pre_kernel_mismatch.report.lean_kernel_ran);
        assert!(!pre_kernel_mismatch.report.lean_kernel_accepted);
        assert!(!pre_kernel_mismatch.report.nanoda_kernel_ran);
        assert_eq!(
            pre_kernel_mismatch.report.nanoda_kernel_accepted,
            Some(false)
        );

        let lean_only_reject = evaluate_comparator_output(
            CommandOutput {
                exit_code: 1,
                stdout: "Running nanoda kernel on solution\nnanoda kernel accepts the solution\nRunning Lean default kernel on solution\nLean default kernel rejected the solution\n".into(),
                stderr: String::new(),
                timed_out: false,
            },
            &contract,
            VerificationMode::Critical,
            RuntimeProfile::MinimalPrelude,
            "msha".into(),
        );
        assert!(lean_only_reject.report.lean_build_passed);
        assert!(lean_only_reject.report.lean_kernel_ran);
        assert!(!lean_only_reject.report.lean_kernel_accepted);
        assert!(lean_only_reject.report.nanoda_kernel_ran);
        assert_eq!(lean_only_reject.report.nanoda_kernel_accepted, Some(true));
    }

    #[test]
    fn static_guard_detects_forbidden_constructs_ignoring_comments() {
        let clean = "-- sorry axiom opaque\n/- opaque foo -/\ndef msg := \"sorry\"\ntheorem ok : True := trivial\n#print axioms ok\n";
        assert!(
            detect_forbidden_lean_constructs("Solution.lean", clean, DiagnosticStage::Lean)
                .is_empty()
        );

        let bad_opaque = "opaque hidden : Nat\n";
        let diags =
            detect_forbidden_lean_constructs("Model.lean", bad_opaque, DiagnosticStage::Assemble);
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].symbol.as_deref(), Some("opaque"));

        let bad_axiom = "axiom backdoor : False\n";
        let diags2 =
            detect_forbidden_lean_constructs("Solution.lean", bad_axiom, DiagnosticStage::Lean);
        assert_eq!(diags2.len(), 1);
        assert_eq!(diags2[0].symbol.as_deref(), Some("axiom"));
    }

    #[test]
    fn comparator_static_guard_rejects_user_compat_alias_injection_in_solution_and_helpers() {
        let contract = ResolvedContract {
            contract_path: PathBuf::from("formal-contract.toml"),
            base_dir: PathBuf::from("."),
            contract_sha256: "abc".into(),
            mode: VerificationMode::Critical,
            manifest: PathBuf::from("Cargo.toml"),
            manifest_rel: "Cargo.toml".into(),
            package: None,
            features: Vec::new(),
            no_default_features: false,
            cfg: Vec::new(),
            require_lockfile: false,
            include_namespaces: None,
            charon_args: None,
            aeneas_args: None,
            prelude: None,
            helpers: vec![crate::contract::ProtectedFileSnapshot {
                rel_path: "proofs/Helper.lean".into(),
                abs_path: PathBuf::from("proofs/Helper.lean"),
                content: "abbrev CoreModels.core.cmp.Ord.clamp := CoreModels.core.cmp.clamp\n"
                    .into(),
                sha256: "0".repeat(64),
            }],
            specs: Vec::new(),
            keep_trait_impls: false,
            extract_defs: Vec::new(),
            hax_timeout_secs: 60,
            lean_timeout_secs: 60,
            runtime: crate::runtime::ResolvedRuntimeConfig::default(),
            allowed_axioms: BTreeSet::new(),
            coverage: CoverageConfig::default(),
            theorems: vec![TheoremChallenge {
                name: "t_ok".into(),
                open_namespaces: vec!["demo".into()],
                statement: "theorem t_ok : True".into(),
            }],
            obligations: BTreeMap::new(),
            waivers: BTreeMap::new(),
        };
        let specs = vec!["def core.cmp.Ord.clamp := CoreModels.core.cmp.clamp\n".to_string()];
        let tc = crate::toolchain::discover_toolchain(&crate::cli::ToolchainArgs::default());
        let input = ComparatorInput {
            workspace_dir: Path::new("."),
            crate_ns: "demo",
            prelude_text: "import Std\n",
            extracted_body: "def f := 1\n",
            external_imports: &[],
            spec_texts: &specs,
            contract: &contract,
            mode: VerificationMode::Critical,
            runtime_profile: RuntimeProfile::AeneasCore,
            runtime_inspection: None,
            compat_adapter_lean: None,
            toolchain: &tc,
            model_cache: None,
        };
        let solution_lean = render_solution_module_for_profile(&specs, RuntimeProfile::AeneasCore);
        let diags = collect_user_compat_injection_diags(&input, &solution_lean);
        assert_eq!(
            diags.len(),
            2,
            "expected both helper and solution injections caught: {diags:?}"
        );

        // Cross-file split namespace across spec1 + spec2 MUST be caught in assembled Solution.lean
        let split_specs = vec![
            "namespace CoreModels.core.cmp.Ord\n".to_string(),
            "abbrev «clamp» := CoreModels.core.cmp.clamp\nend CoreModels.core.cmp.Ord\n"
                .to_string(),
        ];
        let split_solution =
            render_solution_module_for_profile(&split_specs, RuntimeProfile::AeneasCore);
        let split_diags = detect_user_compat_alias_injection(
            "Solution.lean",
            &split_solution,
            DiagnosticStage::Lean,
        );
        assert!(
            !split_diags.is_empty(),
            "cross-file split namespace + guillemet abbrev must be caught"
        );
    }

    #[test]
    fn g4_model_cache_roundtrip_tamper_symlink_and_concurrent_publish() {
        use crate::cache::{lookup_model_cache, store_model_cache, ModelCacheLookup};
        use std::sync::Arc;
        use std::thread;

        let dir = tempfile::tempdir().unwrap();
        let cache_root = dir.path().join("cache");
        fs::create_dir_all(&cache_root).unwrap();
        let out_src = dir.path().join("out_src");
        fs::create_dir_all(&out_src).unwrap();
        fs::write(out_src.join("Model.olean"), b"OLEAN_MODEL_BYTES_V1").unwrap();
        fs::write(out_src.join("Other.olean"), b"SHOULD_NOT_BE_CACHED").unwrap();

        let key = "a".repeat(64);
        let cmd_ok = CommandOutput {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
            timed_out: false,
        };
        let out_dst = dir.path().join("out_dst");
        fs::create_dir_all(&out_dst).unwrap();

        assert!(matches!(
            lookup_model_cache(&cache_root, &key, &out_dst).unwrap(),
            ModelCacheLookup::Miss
        ));
        let stored = store_model_cache(&cache_root, &key, &out_src, &cmd_ok).unwrap();
        assert_eq!(
            stored,
            CacheStoreOutcome::Published { verified_files: 1 },
            "only Model.* artifacts should be cached and published"
        );

        match lookup_model_cache(&cache_root, &key, &out_dst).unwrap() {
            ModelCacheLookup::Hit(hit) => assert_eq!(hit.verified_files, 1),
            ModelCacheLookup::Miss => panic!("expected model cache hit"),
        }
        assert_eq!(
            fs::read(out_dst.join("Model.olean")).unwrap(),
            b"OLEAN_MODEL_BYTES_V1"
        );
        assert!(!out_dst.join("Other.olean").exists());

        // Tamper Model.olean -> Fail-Closed
        let entry_dir = cache_root.join("model/v1").join(&key);
        fs::write(entry_dir.join("payload/Model.olean"), b"TAMPERED_OLEAN").unwrap();
        let err = lookup_model_cache(&cache_root, &key, &out_dst).unwrap_err();
        assert!(err.message.contains("tampered cached file"), "err={err}");

        // Tamper entry.json sidecar mismatch -> Fail-Closed
        fs::write(
            entry_dir.join("payload/Model.olean"),
            b"OLEAN_MODEL_BYTES_V1",
        )
        .unwrap();
        fs::write(entry_dir.join("entry.json.sha256"), "0".repeat(64)).unwrap();
        let err2 = lookup_model_cache(&cache_root, &key, &out_dst).unwrap_err();
        assert!(
            err2.message.contains("entry.json digest mismatch"),
            "err2={err2}"
        );

        // Concurrent same-key publish from 6 threads -> exactly 1 Published, 5 VerifiedConcurrentWinner
        let conc_key = "b".repeat(64);
        let shared_cache = Arc::new(cache_root.clone());
        let shared_src = Arc::new(out_src.clone());
        let handles: Vec<_> = (0..6)
            .map(|_| {
                let cr = Arc::clone(&shared_cache);
                let src = Arc::clone(&shared_src);
                let k = conc_key.clone();
                let o = cmd_ok.clone();
                thread::spawn(move || store_model_cache(&cr, &k, &src, &o).unwrap())
            })
            .collect();
        let outcomes: Vec<CacheStoreOutcome> =
            handles.into_iter().map(|h| h.join().unwrap()).collect();
        let published = outcomes
            .iter()
            .filter(|o| matches!(o, CacheStoreOutcome::Published { verified_files: 1 }))
            .count();
        let verified_winner = outcomes
            .iter()
            .filter(|o| {
                matches!(
                    o,
                    CacheStoreOutcome::VerifiedConcurrentWinner { verified_files: 1 }
                )
            })
            .count();
        assert_eq!(published, 1, "expected exactly 1 publisher: {outcomes:?}");
        assert_eq!(
            verified_winner, 5,
            "expected 5 verified concurrent winners: {outcomes:?}"
        );
        let staging_left = fs::read_dir(cache_root.join("model/v1/.staging"))
            .unwrap()
            .count();
        assert_eq!(staging_left, 0, ".staging must have zero leftover entries");
        let out_dst2 = dir.path().join("out_dst2");
        fs::create_dir_all(&out_dst2).unwrap();
        match lookup_model_cache(&cache_root, &conc_key, &out_dst2).unwrap() {
            ModelCacheLookup::Hit(hit) => assert_eq!(hit.verified_files, 1),
            ModelCacheLookup::Miss => panic!("expected concurrent model cache hit"),
        }
    }

    #[test]
    fn g4_rework1_model_cache_rejects_disallowed_file_and_missing_olean_on_store_and_lookup() {
        use crate::cache::{lookup_model_cache, store_model_cache};

        let dir = tempfile::tempdir().unwrap();
        let cache_root = dir.path().join("cache");
        fs::create_dir_all(&cache_root).unwrap();

        // 1) Valid manifest + sidecar containing BOTH Model.olean and Other.olean -> MUST reject
        //    and MUST NOT write Other.olean or Model.olean into out_dst
        let key_other = "d".repeat(64);
        let entry_other = cache_root.join("model/v1").join(&key_other);
        fs::create_dir_all(entry_other.join("payload")).unwrap();
        let model_bytes = b"MODEL_BYTES";
        let other_bytes = b"OTHER_BYTES";
        fs::write(entry_other.join("payload/Model.olean"), model_bytes).unwrap();
        fs::write(entry_other.join("payload/Other.olean"), other_bytes).unwrap();
        let manifest_other = serde_json::json!({
            "schema": MODEL_CACHE_SCHEMA,
            "cache_key": key_other,
            "exit_code": 0,
            "timed_out": false,
            "stdout": "",
            "stderr": "",
            "files": {
                "Model.olean": sha256_bytes(model_bytes),
                "Other.olean": sha256_bytes(other_bytes)
            }
        });
        let raw_other = serde_json::to_vec_pretty(&manifest_other).unwrap();
        fs::write(entry_other.join("entry.json"), &raw_other).unwrap();
        fs::write(
            entry_other.join("entry.json.sha256"),
            format!("{}\n", sha256_bytes(&raw_other)),
        )
        .unwrap();

        let out_dst = dir.path().join("out_dst_clean");
        fs::create_dir_all(&out_dst).unwrap();
        let err_other = lookup_model_cache(&cache_root, &key_other, &out_dst).unwrap_err();
        assert!(
            err_other
                .message
                .contains("disallowed model cache artifact"),
            "unexpected err: {err_other}"
        );
        assert!(!out_dst.join("Other.olean").exists());
        assert!(!out_dst.join("Model.olean").exists());

        // 2) Existing winner entry has valid manifest + sidecar but MISSING Model.olean ->
        //    BOTH lookup_model_cache AND store_model_cache (concurrent winner path) MUST fail closed!
        let key_missing = "e".repeat(64);
        let entry_missing = cache_root.join("model/v1").join(&key_missing);
        fs::create_dir_all(entry_missing.join("payload")).unwrap();
        let ilean_bytes = b"ILEAN_ONLY";
        fs::write(entry_missing.join("payload/Model.ilean"), ilean_bytes).unwrap();
        let manifest_missing = serde_json::json!({
            "schema": MODEL_CACHE_SCHEMA,
            "cache_key": key_missing,
            "exit_code": 0,
            "timed_out": false,
            "stdout": "",
            "stderr": "",
            "files": {
                "Model.ilean": sha256_bytes(ilean_bytes)
            }
        });
        let raw_missing = serde_json::to_vec_pretty(&manifest_missing).unwrap();
        fs::write(entry_missing.join("entry.json"), &raw_missing).unwrap();
        fs::write(
            entry_missing.join("entry.json.sha256"),
            format!("{}\n", sha256_bytes(&raw_missing)),
        )
        .unwrap();

        let out_src = dir.path().join("valid_src");
        fs::create_dir_all(&out_src).unwrap();
        fs::write(out_src.join("Model.olean"), b"VALID_OLEAN").unwrap();
        let cmd_ok = CommandOutput {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
            timed_out: false,
        };
        let lookup_err = lookup_model_cache(&cache_root, &key_missing, &out_dst).unwrap_err();
        let store_err =
            store_model_cache(&cache_root, &key_missing, &out_src, &cmd_ok).unwrap_err();
        assert!(lookup_err.message.contains("Model.olean"), "{lookup_err}");
        assert!(store_err.message.contains("Model.olean"), "{store_err}");

        // 3) Backslash path in manifest -> rejected fail-closed
        let key_bs = "f".repeat(64);
        let entry_bs = cache_root.join("model/v1").join(&key_bs);
        fs::create_dir_all(entry_bs.join("payload")).unwrap();
        fs::write(entry_bs.join("payload/Model.olean"), model_bytes).unwrap();
        let manifest_bs = serde_json::json!({
            "schema": MODEL_CACHE_SCHEMA,
            "cache_key": key_bs,
            "exit_code": 0,
            "timed_out": false,
            "stdout": "",
            "stderr": "",
            "files": {
                "Model.olean": sha256_bytes(model_bytes),
                "Model.\\x": sha256_bytes(model_bytes)
            }
        });
        let raw_bs = serde_json::to_vec_pretty(&manifest_bs).unwrap();
        fs::write(entry_bs.join("entry.json"), &raw_bs).unwrap();
        fs::write(
            entry_bs.join("entry.json.sha256"),
            format!("{}\n", sha256_bytes(&raw_bs)),
        )
        .unwrap();
        assert!(lookup_model_cache(&cache_root, &key_bs, &out_dst).is_err());

        // 4) Non-UTF-8 filename on Unix -> rejected fail-closed (zero lossy conversion)
        #[cfg(unix)]
        {
            use std::ffi::OsStr;
            use std::os::unix::ffi::OsStrExt;
            let non_utf8_src = dir.path().join("non_utf8_src");
            fs::create_dir_all(&non_utf8_src).unwrap();
            fs::write(non_utf8_src.join("Model.olean"), b"OK").unwrap();
            let bad_name = OsStr::from_bytes(b"Model.\xff.olean");
            fs::write(non_utf8_src.join(bad_name), b"BAD").unwrap();
            let key_u = "1".repeat(64);
            let err_u = store_model_cache(&cache_root, &key_u, &non_utf8_src, &cmd_ok).unwrap_err();
            assert!(err_u.message.contains("non-UTF-8"), "err={err_u}");
        }
    }

    #[test]
    fn g4_rework1_decouples_kernel_verdict_from_cached_model_compile_log() {
        let contract = ResolvedContract {
            contract_path: PathBuf::from("formal-contract.toml"),
            base_dir: PathBuf::from("."),
            contract_sha256: "abc".into(),
            mode: VerificationMode::Critical,
            manifest: PathBuf::from("Cargo.toml"),
            manifest_rel: "Cargo.toml".into(),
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
            keep_trait_impls: false,
            extract_defs: Vec::new(),
            hax_timeout_secs: 60,
            lean_timeout_secs: 60,
            runtime: crate::runtime::ResolvedRuntimeConfig::default(),
            allowed_axioms: BTreeSet::new(),
            coverage: CoverageConfig::default(),
            theorems: vec![TheoremChallenge {
                name: "t_ok".into(),
                open_namespaces: vec!["demo".into()],
                statement: "theorem t_ok : True".into(),
            }],
            obligations: BTreeMap::new(),
            waivers: BTreeMap::new(),
        };

        let spoofed_cached_model_log = "\
Running Lean default kernel on solution\n\
Lean default kernel accepts the solution\n\
Running nanoda kernel on solution\n\
nanoda kernel accepts the solution\n\
Your solution is okay!\n";
        let challenge_out = "info: Challenge.lean:5:0: GATE_TYPE_CONSTS t_ok [True]\n";

        // (a) Build failed (comparator never ran): spoofed cached Model log must NEVER set kernel ran/accepted
        let diag_build_fail = CommandOutput {
            exit_code: 1,
            stdout: spoofed_cached_model_log.to_string(),
            stderr: "error: Solution.lean:3:0: tactic failed".to_string(),
            timed_out: false,
        };
        let fail_out = evaluate_comparator_output_with_build(
            diag_build_fail,
            None,
            "error: Solution.lean:3:0: tactic failed",
            challenge_out,
            false,
            &contract,
            VerificationMode::Critical,
            RuntimeProfile::MinimalPrelude,
            "0".repeat(64),
        );
        assert!(!fail_out.report.lean_build_passed);
        assert!(!fail_out.report.lean_kernel_ran);
        assert!(!fail_out.report.lean_kernel_accepted);
        assert!(!fail_out.report.nanoda_kernel_ran);
        assert_eq!(fail_out.report.nanoda_kernel_accepted, Some(false));
        assert!(!fail_out.report.solution_okay);
        assert!(fail_out.proved_theorems.is_empty());
        assert!(fail_out
            .command_output
            .stdout
            .contains("Your solution is okay!"));

        // (b) Comparator rejected after build ok: spoofed cached Model log in diagnostic_output
        //     must NEVER override real cmp_out rejection or forge nanoda_kernel_ran/accepted
        let real_cmp_reject = CommandOutput {
            exit_code: 1,
            stdout: "Running Lean default kernel on solution\nLean default kernel rejected the solution\n"
                .to_string(),
            stderr: String::new(),
            timed_out: false,
        };
        let merged_diag = merge_command_outputs(
            CommandOutput {
                exit_code: 0,
                stdout: spoofed_cached_model_log.to_string(),
                stderr: String::new(),
                timed_out: false,
            },
            real_cmp_reject.clone(),
        );
        let rej_out = evaluate_comparator_output_with_build(
            merged_diag,
            Some(&real_cmp_reject),
            "",
            challenge_out,
            true,
            &contract,
            VerificationMode::Critical,
            RuntimeProfile::MinimalPrelude,
            "0".repeat(64),
        );
        assert!(rej_out.report.lean_build_passed);
        assert!(rej_out.report.lean_kernel_ran);
        assert!(!rej_out.report.lean_kernel_accepted);
        assert!(!rej_out.report.nanoda_kernel_ran);
        assert_eq!(rej_out.report.nanoda_kernel_accepted, Some(false));
        assert!(!rej_out.report.solution_okay);
        assert!(rej_out.proved_theorems.is_empty());
        assert!(rej_out
            .command_output
            .stdout
            .contains("nanoda kernel accepts the solution"));
    }
}
