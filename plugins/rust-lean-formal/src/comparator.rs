use crate::axioms::{extract_counterexamples, parse_printed_axioms, TheoremReport};
use crate::cli::VerificationMode;
use crate::contract::ResolvedContract;
use crate::extract::assemble_model_lean;
use crate::process::{run_with_timeout, CommandOutput};
use crate::toolchain::ResolvedToolchain;
use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize)]
pub struct ComparatorReport {
    pub enabled: bool,
    pub mode: VerificationMode,
    pub sandbox: String,
    pub external_kernels: Vec<String>,
    pub exit_code: Option<i32>,
    pub lean_kernel_accepted: bool,
    pub nanoda_kernel_accepted: Option<bool>,
    pub solution_okay: bool,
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
}

pub struct ComparatorInput<'a> {
    pub workspace_dir: &'a Path,
    pub crate_ns: &'a str,
    pub prelude_text: &'a str,
    pub extracted_body: &'a str,
    pub spec_texts: &'a [String],
    pub contract: &'a ResolvedContract,
    pub mode: VerificationMode,
    pub toolchain: &'a ResolvedToolchain,
}

/// Assemble an isolated offline Lake workspace (`Model.lean`, ephemeral `Challenge.lean`,
/// `Solution.lean`, `lake-manifest.json`, `comparator.json`) and execute `lake comparator`
/// with its default `bwrap` sandbox (and `nanoda_bin` in `critical` mode).
pub fn run_lake_comparator(input: &ComparatorInput<'_>) -> Result<ComparatorOutcome> {
    let lake = input
        .toolchain
        .lake
        .as_deref()
        .context("`lake` executable not found (required for strict/critical mode)")?;
    let judge_dir = input.workspace_dir.join("lake-judge");
    fs::create_dir_all(&judge_dir)?;

    let helper_texts: Vec<&str> = input
        .contract
        .helpers
        .iter()
        .map(|h| h.content.as_str())
        .collect();
    let model_lean = assemble_model_lean(
        input.prelude_text,
        input.crate_ns,
        input.extracted_body,
        &helper_texts,
    );
    let challenge_lean = render_ephemeral_challenge(input.contract, input.crate_ns);
    let solution_lean = render_solution_module(input.spec_texts);

    write_judge_files(
        &judge_dir,
        &model_lean,
        &challenge_lean,
        &solution_lean,
        input.contract,
        input.mode,
    )?;

    let args = vec![
        "comparator".to_string(),
        "--config".to_string(),
        "comparator.json".to_string(),
    ];
    let out = run_with_timeout(
        lake,
        &args,
        Some(&judge_dir),
        &input.toolchain.env,
        input.contract.lean_timeout_secs,
    )?;

    Ok(evaluate_comparator_output(out, input.contract, input.mode))
}

fn write_judge_files(
    judge_dir: &Path,
    model_lean: &str,
    challenge_lean: &str,
    solution_lean: &str,
    contract: &ResolvedContract,
    mode: VerificationMode,
) -> Result<()> {
    let lakefile = "\
name = \"judge\"
version = \"0.1.0\"
defaultTargets = [\"Solution\"]

[[lean_lib]]
name = \"Model\"

[[lean_lib]]
name = \"Challenge\"

[[lean_lib]]
name = \"Solution\"
";
    let manifest = json!({
        "version": "1.3.0",
        "packagesDir": ".lake/packages",
        "packages": [],
        "name": "judge",
        "lakeDir": ".lake",
        "fixedToolchain": false
    });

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

    fs::write(judge_dir.join("lakefile.toml"), lakefile)?;
    fs::write(
        judge_dir.join("lake-manifest.json"),
        serde_json::to_string_pretty(&manifest)?,
    )?;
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
    let mut lines = vec![
        "import Model".to_string(),
        "import Lean.Elab.Command".to_string(),
        String::new(),
    ];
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
    let mut parts = vec!["import Model".to_string()];
    for spec in spec_texts {
        let trimmed = spec.trim();
        if !trimmed.is_empty() {
            parts.push(trimmed.to_string());
        }
    }
    format!("{}\n", parts.join("\n\n"))
}

fn evaluate_comparator_output(
    out: CommandOutput,
    contract: &ResolvedContract,
    mode: VerificationMode,
) -> ComparatorOutcome {
    let combined = out.combined();
    let lean_ok = combined.contains("Lean default kernel accepts the solution");
    let solution_okay = combined.contains("Your solution is okay!");
    let nanoda_ok = (mode == VerificationMode::Critical)
        .then(|| combined.contains("nanoda kernel accepts the solution"));
    let external_kernels = if mode == VerificationMode::Critical {
        vec!["nanoda_bin".to_string()]
    } else {
        Vec::new()
    };

    let mut errors = collect_comparator_errors(&out, &combined, lean_ok, nanoda_ok, solution_okay);
    let printed_axioms = parse_printed_axioms(&combined);
    let elaborated_type_constants = parse_gate_type_constants(&combined);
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
    let counterexamples = extract_counterexamples(&combined);

    let report = ComparatorReport {
        enabled: true,
        mode,
        sandbox: "bwrap".to_string(),
        external_kernels,
        exit_code: Some(out.exit_code),
        lean_kernel_accepted: lean_ok,
        nanoda_kernel_accepted: nanoda_ok,
        solution_okay,
        errors,
    };

    ComparatorOutcome {
        command_output: out,
        report,
        theorems,
        proved_theorems: proved,
        elaborated_type_constants,
        counterexamples,
    }
}

/// Parse `GATE_TYPE_CONSTS <theorem> [c1, c2, ...]` info lines emitted during Challenge elaboration.
pub fn parse_gate_type_constants(output: &str) -> BTreeMap<String, BTreeSet<String>> {
    let mut map = BTreeMap::new();
    for line in output.lines() {
        let Some(pos) = line.find("GATE_TYPE_CONSTS ") else {
            continue;
        };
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
        map.insert(theorem.to_string(), consts);
    }
    map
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
        );
        assert!(parsed["t_ok"].contains("demo_crate.id"));
    }
}
