#![forbid(unsafe_code)]

#[path = "common/corpus.rs"]
mod corpus;

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::tempdir;

fn bin_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_gateprobes-rust-lean"))
}

/// Resolve the live formal-verification toolchain directory for live-tool integration tests.
///
/// Live-tool tests require an explicit environment variable (`GATEPROBES_RUST_LEAN_LIVE_TOOLS_DIR`
/// or `RUST_LEAN_TOOLS_DIR`) pointing to a directory that contains `cargo-hax`. When neither
/// variable is set (or valid), live-tool tests skip cleanly instead of probing host-specific paths.
fn live_tools_dir() -> Option<PathBuf> {
    for var in ["GATEPROBES_RUST_LEAN_LIVE_TOOLS_DIR", "RUST_LEAN_TOOLS_DIR"] {
        if let Ok(env_dir) = std::env::var(var) {
            let p = PathBuf::from(env_dir);
            if p.join("cargo-hax").is_file() {
                return Some(p);
            }
        }
    }
    None
}

#[test]
fn builtin_corpus_covers_all_required_g0_g1_categories() {
    let corpus = corpus::builtin_corpus();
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
        let case = corpus::find_corpus_case(pair_id).unwrap();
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

fn write_strict_probe_project(root: &Path, mode: &str, rust_src: &str, spec_src: &str) {
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("proofs")).unwrap();
    fs::create_dir_all(root.join(".harness-gate")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"strict_probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(root.join("src/lib.rs"), rust_src).unwrap();
    fs::write(
        root.join("proofs/Prelude.lean"),
        "import Std\nabbrev Std.U32 := UInt32\nabbrev RustM := Except Unit\ndef ok {α : Type} (x : α) : RustM α := .ok x\n",
    )
    .unwrap();
    fs::write(
        root.join("proofs/Helpers.lean"),
        "def expectedReady (target daily minute : UInt32) (needsMinute : Bool) : Bool :=\n  decide (¬(daily < target ∨ (needsMinute = true ∧ minute < target)))\n",
    )
    .unwrap();
    fs::write(root.join("proofs/Spec.lean"), spec_src).unwrap();
    fs::write(
        root.join("proofs/formal-contract.toml"),
        format!(
            r#"version = 1
mode = "{mode}"

[crate]
manifest = "Cargo.toml"

[lean]
prelude = "proofs/Prelude.lean"
helpers = ["proofs/Helpers.lean"]
specs = ["proofs/Spec.lean"]

[axioms]
allowed = ["propext", "Classical.choice", "Quot.sound"]

[coverage]
enabled = true
visibility = "all"

[[theorems]]
name = "ready_matches_spec"
open_namespaces = ["strict_probe"]
statement = """
theorem ready_matches_spec (target daily minute : UInt32) (needsMinute : Bool) :
    strict_probe.ready target daily minute needsMinute =
      ok (expectedReady target daily minute needsMinute)
"""

[[obligations]]
function = "strict_probe::ready"
theorems = ["ready_matches_spec"]
"#
        ),
    )
    .unwrap();
    fs::write(
        root.join(".harness-gate/lean-formal.toml"),
        format!("version = 1\nmode = \"{mode}\"\ncontract = \"proofs/formal-contract.toml\"\n"),
    )
    .unwrap();
}

const GOOD_PROBE_RS: &str = "\
pub fn ready(target: u32, daily: u32, minute: u32, needs_minute: bool) -> bool {
    daily >= target && (!needs_minute || minute >= target)
}
";

const GOOD_PROBE_SPEC: &str = "\
open strict_probe
theorem ready_matches_spec (target daily minute : UInt32) (needsMinute : Bool) :
    strict_probe.ready target daily minute needsMinute =
      ok (expectedReady target daily minute needsMinute) := by
  cases needsMinute <;> simp [strict_probe.ready, expectedReady, ok] <;> split <;> simp_all <;> bv_decide
#print axioms ready_matches_spec
";

#[test]
fn doctor_fails_closed_when_tools_are_missing() {
    let output = Command::new(bin_path())
        .env("PATH", "/nonexistent-empty-path")
        .env_remove("RUST_LEAN_TOOLS_DIR")
        .env_remove("HAX_CACHE_DIR")
        .args(["doctor", "--format", "json"])
        .output()
        .expect("run gateprobes-rust-lean doctor");

    assert!(
        !output.status.success(),
        "doctor must fail closed when tools are missing"
    );
    let report: Value = serde_json::from_slice(&output.stdout).expect("valid JSON doctor output");
    assert_eq!(report["schema"], "gateprobes-rust-lean-doctor/v1");
    assert_eq!(report["healthy"], false);
    assert_eq!(report["tools"].as_array().unwrap().len(), 6);
}

#[test]
fn doctor_critical_mode_checks_lake_bwrap_and_nanoda() {
    let output = Command::new(bin_path())
        .env("PATH", "/nonexistent-empty-path")
        .env_remove("RUST_LEAN_TOOLS_DIR")
        .env_remove("HAX_CACHE_DIR")
        .args(["doctor", "--mode", "critical", "--format", "json"])
        .output()
        .expect("run doctor critical");

    assert!(!output.status.success());
    let report: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    assert_eq!(report["mode"], "critical");
    assert_eq!(report["healthy"], false);
    let names: Vec<&str> = report["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        vec![
            "cargo",
            "rustc",
            "cargo-hax",
            "charon",
            "aeneas",
            "lean",
            "lake",
            "bwrap",
            "nanoda_bin"
        ]
    );
}

#[test]
fn scaffold_generates_valid_config_proofs_and_audit_rules() {
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname = \"demo-verified\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();

    let output = Command::new(bin_path())
        .args(["scaffold", "--project-root", dir.path().to_str().unwrap()])
        .output()
        .expect("run scaffold");

    assert!(
        output.status.success(),
        "scaffold failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).expect("valid JSON scaffold output");
    assert_eq!(report["schema"], "gateprobes-rust-lean-scaffold/v1");
    assert_eq!(report["crate_namespace"], "demo_verified");

    assert!(dir.path().join("proofs/Prelude.lean").is_file());
    assert!(dir.path().join("proofs/Spec.lean").is_file());
    assert!(dir.path().join(".harness-gate/lean-formal.toml").is_file());
    assert!(dir.path().join(".harness-gate/audit.toml").is_file());

    let audit = fs::read_to_string(dir.path().join(".harness-gate/audit.toml")).unwrap();
    assert!(audit.contains("[engine.comment_syntax.lean]"));
    assert!(audit.contains("native_decide"));
}

#[test]
fn verify_fails_closed_when_tools_missing_and_emits_zero_verified_theorems() {
    let dir = tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::create_dir_all(dir.path().join("proofs")).unwrap();
    fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("src/lib.rs"),
        "pub fn id(x: u32) -> u32 { x }\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("proofs/Spec.lean"),
        "theorem t : True := trivial\n#print axioms t\n",
    )
    .unwrap();

    let output = Command::new(bin_path())
        .current_dir(dir.path())
        .env("PATH", "/nonexistent-empty-path")
        .env_remove("RUST_LEAN_TOOLS_DIR")
        .env_remove("HAX_CACHE_DIR")
        .args([
            "verify",
            "--manifest",
            "Cargo.toml",
            "--spec",
            "proofs/Spec.lean",
        ])
        .output()
        .expect("run verify");

    assert!(!output.status.success());
    let report: Value = serde_json::from_slice(&output.stdout).expect("valid JSON verify output");
    assert_eq!(report["schema"], "gateprobes-rust-lean/v1");
    assert_eq!(report["passed"], false);
    assert_eq!(report["diagnostic_only"], true);
    assert_eq!(report["summary"]["verified_theorems"], 0);
    assert_eq!(report["stages"]["lean_kernel"]["status"], "not_applicable");
    assert_eq!(
        report["stages"]["nanoda_kernel"]["status"],
        "not_applicable"
    );
}

#[test]
fn verify_rejects_sorry_ax_in_allow_axiom_flag() {
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname=\"x\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
    )
    .unwrap();
    fs::create_dir_all(dir.path().join("proofs")).unwrap();
    fs::write(
        dir.path().join("proofs/Spec.lean"),
        "theorem t : True := trivial\n#print axioms t\n",
    )
    .unwrap();

    let output = Command::new(bin_path())
        .current_dir(dir.path())
        .args([
            "verify",
            "--manifest",
            "Cargo.toml",
            "--spec",
            "proofs/Spec.lean",
            "--allow-axiom",
            "sorryAx",
        ])
        .output()
        .expect("run verify");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("sorryAx"), "stderr was: {stderr}");
}

#[test]
fn baseline_blocks_switching_to_lightweight_or_deleting_config() {
    let base = tempdir().unwrap();
    let cand = tempdir().unwrap();
    write_strict_probe_project(base.path(), "critical", GOOD_PROBE_RS, GOOD_PROBE_SPEC);
    write_strict_probe_project(cand.path(), "critical", GOOD_PROBE_RS, GOOD_PROBE_SPEC);

    // Case 1: PR switches lean-formal.toml back to lightweight and drops contract
    fs::write(
        cand.path().join(".harness-gate/lean-formal.toml"),
        "version = 1\nmode = \"lightweight\"\n[lean]\nspecs = [\"proofs/Spec.lean\"]\n",
    )
    .unwrap();
    let out1 = Command::new(bin_path())
        .current_dir(cand.path())
        .args([
            "verify",
            "--config",
            ".harness-gate/lean-formal.toml",
            "--baseline-contract",
            base.path()
                .join("proofs/formal-contract.toml")
                .to_str()
                .unwrap(),
            "--require-baseline",
        ])
        .output()
        .expect("run downgrade check");
    assert!(!out1.status.success());
    let rep1: Value = serde_json::from_slice(&out1.stdout).unwrap();
    assert_eq!(rep1["passed"], false);
    assert_eq!(rep1["baseline_audit"]["passed"], false);

    // Case 2: PR deletes .harness-gate/lean-formal.toml altogether
    fs::remove_file(cand.path().join(".harness-gate/lean-formal.toml")).unwrap();
    let out2 = Command::new(bin_path())
        .current_dir(cand.path())
        .args([
            "verify",
            "--config",
            ".harness-gate/lean-formal.toml",
            "--baseline-contract",
            base.path()
                .join("proofs/formal-contract.toml")
                .to_str()
                .unwrap(),
            "--require-baseline",
        ])
        .output()
        .expect("run deleted config check");
    assert!(!out2.status.success());
    let rep2: Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(rep2["passed"], false);
    assert_eq!(rep2["baseline_audit"]["passed"], false);
}

#[test]
fn live_critical_mode_end_to_end_covers_weakening_missing_drift_cfg_and_downgrade() {
    let Some(tools) = live_tools_dir() else {
        return;
    };

    let base = tempdir().unwrap();
    write_strict_probe_project(base.path(), "critical", GOOD_PROBE_RS, GOOD_PROBE_SPEC);
    let baseline_contract = base.path().join("proofs/formal-contract.toml");

    // 1. Valid critical mode (Lean default + nanoda_bin + bwrap + syn/llbc coverage)
    let pass_dir = tempdir().unwrap();
    write_strict_probe_project(pass_dir.path(), "critical", GOOD_PROBE_RS, GOOD_PROBE_SPEC);
    let out = Command::new(bin_path())
        .current_dir(pass_dir.path())
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "verify",
            "--config",
            ".harness-gate/lean-formal.toml",
            "--baseline-contract",
            baseline_contract.to_str().unwrap(),
            "--require-baseline",
        ])
        .output()
        .expect("run live critical verify");
    assert!(
        out.status.success(),
        "expected critical PASS, got stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let rep: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(rep["passed"], true);
    assert_eq!(rep["mode"], "critical");
    assert_eq!(rep["summary"]["verified_theorems"], 1);
    assert_eq!(rep["comparator"]["lean_kernel_accepted"], true);
    assert_eq!(rep["comparator"]["nanoda_kernel_accepted"], true);
    assert_eq!(rep["coverage"]["passed"], true);
    assert_eq!(rep["baseline_audit"]["passed"], true);

    // 2. Same-name weakened theorem -> rejected by lake comparator
    let weak_dir = tempdir().unwrap();
    write_strict_probe_project(
        weak_dir.path(),
        "critical",
        GOOD_PROBE_RS,
        "theorem ready_matches_spec (_t _d _m : UInt32) (_n : Bool) : True := trivial\n",
    );
    let out_weak = Command::new(bin_path())
        .current_dir(weak_dir.path())
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "verify",
            "--config",
            ".harness-gate/lean-formal.toml",
        ])
        .output()
        .expect("run weakened check");
    assert!(!out_weak.status.success());
    let rep_weak: Value = serde_json::from_slice(&out_weak.stdout).unwrap();
    assert_eq!(rep_weak["passed"], false);
    assert_eq!(rep_weak["summary"]["verified_theorems"], 0);
    assert_eq!(rep_weak["summary"]["mapped_unproved_functions"], 1);
    assert_eq!(rep_weak["summary"]["pending_obligation_count"], 1);
    assert_eq!(rep_weak["comparator"]["lean_kernel_ran"], false);
    assert_eq!(rep_weak["comparator"]["nanoda_kernel_ran"], false);
    assert_eq!(rep_weak["stages"]["lean_kernel"]["status"], "not_run");
    assert_eq!(rep_weak["stages"]["nanoda_kernel"]["status"], "not_run");
    assert_eq!(rep_weak["stages"]["unmapped"]["status"], "passed");
    assert!(rep_weak["diagnostics"]
        .as_str()
        .unwrap()
        .contains("statement do not match"));

    // 3. Added uncovered function (`weekly_ready`) -> rejected with pending_obligations
    let drift_dir = tempdir().unwrap();
    let drift_rs = format!(
        "{GOOD_PROBE_RS}\npub fn weekly_ready(target: u32, weekly: u32) -> bool {{ weekly >= target }}\n"
    );
    write_strict_probe_project(drift_dir.path(), "critical", &drift_rs, GOOD_PROBE_SPEC);
    let out_drift = Command::new(bin_path())
        .current_dir(drift_dir.path())
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "verify",
            "--config",
            ".harness-gate/lean-formal.toml",
        ])
        .output()
        .expect("run drift check");
    assert!(!out_drift.status.success());
    let rep_drift: Value = serde_json::from_slice(&out_drift.stdout).unwrap();
    assert_eq!(rep_drift["passed"], false);
    assert_eq!(rep_drift["coverage"]["passed"], false);
    assert!(rep_drift["pending_obligations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["function"] == "strict_probe::weekly_ready"));

    // 4. Function hidden by #[cfg(not(hax))] -> syn_only_unextracted, never silently proven
    let cfg_dir = tempdir().unwrap();
    let cfg_rs =
        format!("{GOOD_PROBE_RS}\n#[cfg(not(hax))]\npub fn sneaky_hidden(x: u32) -> u32 {{ x }}\n");
    write_strict_probe_project(cfg_dir.path(), "critical", &cfg_rs, GOOD_PROBE_SPEC);
    let out_cfg = Command::new(bin_path())
        .current_dir(cfg_dir.path())
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "verify",
            "--config",
            ".harness-gate/lean-formal.toml",
        ])
        .output()
        .expect("run cfg divergence check");
    assert!(!out_cfg.status.success());
    let rep_cfg: Value = serde_json::from_slice(&out_cfg.stdout).unwrap();
    assert_eq!(rep_cfg["passed"], false);
    assert_eq!(
        rep_cfg["coverage"]["summary"]["syn_only_unextracted_functions"],
        1
    );

    // 5. Missing theorem in Solution -> rejected by lake comparator
    let missing_dir = tempdir().unwrap();
    write_strict_probe_project(
        missing_dir.path(),
        "critical",
        GOOD_PROBE_RS,
        "theorem unrelated : True := trivial\n",
    );
    let out_missing = Command::new(bin_path())
        .current_dir(missing_dir.path())
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "verify",
            "--config",
            ".harness-gate/lean-formal.toml",
        ])
        .output()
        .expect("run missing theorem check");
    assert!(!out_missing.status.success());
    let rep_missing: Value = serde_json::from_slice(&out_missing.stdout).unwrap();
    assert_eq!(rep_missing["passed"], false);
    assert_eq!(rep_missing["summary"]["verified_theorems"], 0);

    // 6. starter_identity-only spec -> explicitly rejected in strict/critical mode
    let starter_dir = tempdir().unwrap();
    write_strict_probe_project(
        starter_dir.path(),
        "critical",
        GOOD_PROBE_RS,
        "theorem starter_identity (x : UInt32) : x = x := rfl\n#print axioms starter_identity\n",
    );
    let out_starter = Command::new(bin_path())
        .current_dir(starter_dir.path())
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "verify",
            "--config",
            ".harness-gate/lean-formal.toml",
        ])
        .output()
        .expect("run starter_identity check");
    assert!(!out_starter.status.success());
    let rep_starter: Value = serde_json::from_slice(&out_starter.stdout).unwrap();
    assert_eq!(rep_starter["passed"], false);
    assert!(rep_starter["errors"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e.as_str().unwrap_or("").contains("starter_identity")));

    // 7. New function mapped to an unrelated existing theorem -> blocked as ungrounded_pending_arbitration
    let fake_map_dir = tempdir().unwrap();
    let fake_rs = format!(
        "{GOOD_PROBE_RS}\npub fn weekly_ready(target: u32, weekly: u32) -> bool {{ weekly >= target }}\n"
    );
    write_strict_probe_project(fake_map_dir.path(), "critical", &fake_rs, GOOD_PROBE_SPEC);
    let cpath = fake_map_dir.path().join("proofs/formal-contract.toml");
    let mut ctext = fs::read_to_string(&cpath).unwrap();
    ctext.push_str(
        "\n[[obligations]]\nfunction = \"strict_probe::weekly_ready\"\ntheorems = [\"ready_matches_spec\"]\n",
    );
    fs::write(&cpath, ctext).unwrap();
    let out_fake = Command::new(bin_path())
        .current_dir(fake_map_dir.path())
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "verify",
            "--config",
            ".harness-gate/lean-formal.toml",
        ])
        .output()
        .expect("run ungrounded mapping check");
    assert!(!out_fake.status.success());
    let rep_fake: Value = serde_json::from_slice(&out_fake.stdout).unwrap();
    assert_eq!(rep_fake["passed"], false);
    assert_eq!(rep_fake["coverage"]["summary"]["ungrounded_mappings"], 1);
    assert!(rep_fake["pending_obligations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["function"] == "strict_probe::weekly_ready"));

    // 8. Comment and local binder spoof (`-- strict_probe.weekly_ready`, `(weekly_ready : UInt32)`)
    //    must NOT fool Lean-elaborated type-constant grounding.
    let spoof_dir = tempdir().unwrap();
    let spoof_spec = "\
open strict_probe
-- strict_probe.weekly_ready (comment decoy must be ignored)
theorem ready_matches_spec (target daily minute weekly_ready : UInt32) (needsMinute : Bool) :
    strict_probe.ready target daily minute needsMinute =
      ok (expectedReady target daily minute needsMinute) := by
  let _ := weekly_ready
  cases needsMinute <;> simp [strict_probe.ready, expectedReady, ok] <;> split <;> simp_all <;> bv_decide
#print axioms ready_matches_spec
";
    write_strict_probe_project(spoof_dir.path(), "critical", &fake_rs, spoof_spec);
    fs::write(
        spoof_dir.path().join("proofs/formal-contract.toml"),
        r#"version = 1
mode = "critical"

[crate]
manifest = "Cargo.toml"

[lean]
prelude = "proofs/Prelude.lean"
helpers = ["proofs/Helpers.lean"]
specs = ["proofs/Spec.lean"]

[axioms]
allowed = ["propext", "Classical.choice", "Quot.sound"]

[coverage]
enabled = true
visibility = "all"

[[theorems]]
name = "ready_matches_spec"
open_namespaces = ["strict_probe"]
statement = """
-- strict_probe.weekly_ready
theorem ready_matches_spec (target daily minute weekly_ready : UInt32) (needsMinute : Bool) :
    strict_probe.ready target daily minute needsMinute =
      ok (expectedReady target daily minute needsMinute)
"""

[[obligations]]
function = "strict_probe::ready"
theorems = ["ready_matches_spec"]

[[obligations]]
function = "strict_probe::weekly_ready"
theorems = ["ready_matches_spec"]
"#,
    )
    .unwrap();
    let out_spoof = Command::new(bin_path())
        .current_dir(spoof_dir.path())
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "verify",
            "--config",
            ".harness-gate/lean-formal.toml",
        ])
        .output()
        .expect("run comment/binder spoof check");
    assert!(!out_spoof.status.success());
    let rep_spoof: Value = serde_json::from_slice(&out_spoof.stdout).unwrap();
    assert_eq!(rep_spoof["passed"], false, "rep_spoof={rep_spoof}");
    assert_eq!(
        rep_spoof["coverage"]["summary"]["ungrounded_mappings"], 1,
        "rep_spoof={rep_spoof}"
    );
    assert!(rep_spoof["pending_obligations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["function"] == "strict_probe::weekly_ready"));
}

#[test]
fn live_inherent_impl_same_method_name_across_types_disambiguated() {
    let Some(tools) = live_tools_dir() else {
        return;
    };
    let dir = tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::create_dir_all(dir.path().join("proofs")).unwrap();
    fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname = \"my_probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("src/lib.rs"),
        r#"pub struct ByDay;
pub struct ByMonth;
impl ByDay {
    pub fn ready(target: u32, actual: u32) -> bool { actual >= target }
}
impl ByMonth {
    pub fn ready(target: u32, actual: u32) -> bool { actual == target }
}
pub fn day_ready(target: u32, actual: u32) -> bool { ByDay::ready(target, actual) }
"#,
    )
    .unwrap();
    fs::write(
        dir.path().join("proofs/Prelude.lean"),
        "import Std\nabbrev Std.U32 := UInt32\nabbrev RustM := Except Unit\ndef ok {α : Type} (x : α) : RustM α := .ok x\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("proofs/Spec.lean"),
        r#"open my_probe

theorem day_ready_exact (target actual : UInt32) :
    my_probe.day_ready target actual = ok (decide (target ≤ actual)) := by
  unfold my_probe.day_ready my_probe.ByDay.ready
  simp [ok]

theorem month_ready_exact (target actual : UInt32) :
    my_probe.ByMonth.ready target actual = ok (decide (actual = target)) := by
  unfold my_probe.ByMonth.ready
  simp [ok]

#print axioms day_ready_exact
#print axioms month_ready_exact
"#,
    )
    .unwrap();
    fs::write(
        dir.path().join("proofs/formal-contract.toml"),
        r#"version = 1
mode = "critical"

[crate]
manifest = "Cargo.toml"

[lean]
prelude = "proofs/Prelude.lean"
specs = ["proofs/Spec.lean"]

[axioms]
allowed = ["propext", "Classical.choice", "Quot.sound"]

[coverage]
enabled = true
visibility = "all"

[[theorems]]
name = "day_ready_exact"
open_namespaces = ["my_probe"]
statement = """
theorem day_ready_exact (target actual : UInt32) :
    my_probe.day_ready target actual = ok (decide (target ≤ actual))
"""

[[theorems]]
name = "month_ready_exact"
open_namespaces = ["my_probe"]
statement = """
theorem month_ready_exact (target actual : UInt32) :
    my_probe.ByMonth.ready target actual = ok (decide (actual = target))
"""

[[obligations]]
function = "my_probe::day_ready"
theorems = ["day_ready_exact"]

[[obligations]]
function = "my_probe::ByDay::ready"
theorems = ["day_ready_exact"]

[[obligations]]
function = "my_probe::ByMonth::ready"
theorems = ["month_ready_exact"]
"#,
    )
    .unwrap();

    let out = Command::new(bin_path())
        .current_dir(dir.path())
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "verify",
            "--contract",
            "proofs/formal-contract.toml",
        ])
        .output()
        .expect("run inherent impl live test");
    assert!(
        out.status.success(),
        "expected inherent impl PASS, stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let rep: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(rep["passed"], true);
    assert_eq!(rep["coverage"]["passed"], true);
    assert_eq!(rep["coverage"]["summary"]["discovered_syn_functions"], 3);
    assert_eq!(rep["coverage"]["summary"]["discovered_llbc_functions"], 3);
    assert_eq!(
        rep["coverage"]["summary"]["contract_covered_theorems_verified_functions"],
        3
    );
    let by_day = rep["coverage"]["functions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["function"] == "my_probe::ByDay::ready")
        .unwrap();
    assert_eq!(by_day["mapping_grounding"], "transitive_llbc_call");
}

#[test]
fn doctor_and_verify_aeneas_core_fail_closed_on_incomplete_bundle_and_refuse_fallback() {
    let Some(tools) = live_tools_dir() else {
        return;
    };

    // 1. doctor --mode critical --runtime-profile aeneas_core against synthetic incomplete bundle
    let bundle = tempdir().unwrap();
    fs::write(
        bundle.path().join("lake-manifest.json"),
        r#"{"version":"1.3.0","packagesDir":".lake/packages","packages":[{"name":"mathlib","rev":"deadbeef"}],"name":"aeneas","lakeDir":".lake","fixedToolchain":false}"#,
    )
    .unwrap();
    let doc_out = Command::new(bin_path())
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "--runtime-bundle",
            bundle.path().to_str().unwrap(),
            "doctor",
            "--mode",
            "critical",
            "--runtime-profile",
            "aeneas_core",
            "--format",
            "json",
        ])
        .output()
        .expect("run doctor aeneas_core");
    assert!(
        !doc_out.status.success(),
        "incomplete aeneas_core bundle must fail closed"
    );
    let doc_rep: Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    assert_eq!(doc_rep["healthy"], false);
    assert_eq!(doc_rep["runtime_profile"], "aeneas_core");
    assert_eq!(doc_rep["runtime"]["healthy"], false);
    assert!(doc_rep["runtime"]["missing_packages"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p == "mathlib"));
    assert!(doc_rep["runtime"]["missing_modules"]
        .as_array()
        .unwrap()
        .iter()
        .any(|m| m == "CoreModels"));
    assert_ne!(doc_rep["runtime"]["import_probe_exit_code"], 0);

    // 2. verify with aeneas_core contract fails closed, does NOT fall back to minimal_prelude
    let case = corpus::find_corpus_case("option_exact").unwrap();
    let proj = tempdir().unwrap();
    corpus::materialize_corpus_case(
        &case,
        proj.path(),
        false,
        gateprobes_rust_lean::runtime::RuntimeProfile::AeneasCore,
        gateprobes_rust_lean::cli::VerificationMode::Critical,
    )
    .unwrap();
    let ver_out = Command::new(bin_path())
        .current_dir(proj.path())
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "--runtime-bundle",
            bundle.path().to_str().unwrap(),
            "verify",
            "--contract",
            "proofs/formal-contract.toml",
        ])
        .output()
        .expect("run verify aeneas_core");
    assert!(!ver_out.status.success());
    let ver_rep: Value = serde_json::from_slice(&ver_out.stdout).unwrap();
    assert_eq!(ver_rep["passed"], false);
    assert_eq!(ver_rep["runtime_profile"], "aeneas_core");
    assert_eq!(ver_rep["summary"]["verified_theorems"], 0);
    assert_eq!(ver_rep["stages"]["extract"]["status"], "not_run");
    assert_eq!(ver_rep["stages"]["lean_kernel"]["status"], "not_run");
    assert_eq!(ver_rep["stages"]["nanoda_kernel"]["status"], "not_run");
    assert_eq!(ver_rep["runtime"]["healthy"], false);
}

#[test]
fn verify_critical_rejects_missing_nanoda_or_bwrap_without_fallback() {
    let Some(tools) = live_tools_dir() else {
        return;
    };
    let dir = tempdir().unwrap();
    write_strict_probe_project(dir.path(), "critical", GOOD_PROBE_RS, GOOD_PROBE_SPEC);
    let out = Command::new(bin_path())
        .current_dir(dir.path())
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "--nanoda",
            "/nonexistent/nanoda_bin",
            "verify",
            "--contract",
            "proofs/formal-contract.toml",
        ])
        .output()
        .expect("run verify with missing nanoda");
    assert!(!out.status.success());
    let rep: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(rep["passed"], false);
    assert_eq!(rep["summary"]["verified_theorems"], 0);
    assert_eq!(rep["stages"]["nanoda_kernel"]["status"], "not_run");
    assert!(rep["structured_diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["category"] == "missing_tool" && d["symbol"] == "nanoda_bin"));

    // Distinct test: missing ONLY bwrap while nanoda_bin is present
    let out_bwrap = Command::new(bin_path())
        .current_dir(dir.path())
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "--bwrap",
            "/nonexistent/bwrap",
            "verify",
            "--contract",
            "proofs/formal-contract.toml",
        ])
        .output()
        .expect("run verify with missing bwrap");
    assert!(!out_bwrap.status.success());
    let rep_bwrap: Value = serde_json::from_slice(&out_bwrap.stdout).unwrap();
    assert_eq!(rep_bwrap["passed"], false);
    assert_eq!(rep_bwrap["summary"]["verified_theorems"], 0);
    assert_eq!(rep_bwrap["stages"]["lean"]["status"], "not_run");
    assert!(rep_bwrap["structured_diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["category"] == "missing_tool" && d["symbol"] == "bwrap"));
    assert!(rep_bwrap["doctor"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .any(|t| t["name"] == "nanoda_bin" && t["found"] == true));
}

#[test]
fn verify_rejects_unreviewed_opaque_and_axiom_in_solution() {
    let Some(tools) = live_tools_dir() else {
        return;
    };
    for (kw, spec_body) in [
        ("opaque", format!("{GOOD_PROBE_SPEC}\nopaque hidden_hole : UInt32\n")),
        (
            "sorry",
            "open strict_probe\ntheorem ready_matches_spec (target daily minute : UInt32) (needsMinute : Bool) : strict_probe.ready target daily minute needsMinute = ok (expectedReady target daily minute needsMinute) := by sorry\n"
                .to_string(),
        ),
        (
            "admit",
            "open strict_probe\ntheorem ready_matches_spec (target daily minute : UInt32) (needsMinute : Bool) : strict_probe.ready target daily minute needsMinute = ok (expectedReady target daily minute needsMinute) := by admit\n"
                .to_string(),
        ),
    ] {
        let dir = tempdir().unwrap();
        write_strict_probe_project(dir.path(), "critical", GOOD_PROBE_RS, &spec_body);
        let out = Command::new(bin_path())
            .current_dir(dir.path())
            .args([
                "--tools-dir",
                tools.to_str().unwrap(),
                "verify",
                "--contract",
                "proofs/formal-contract.toml",
            ])
            .output()
            .expect("run static rejection test");
        assert!(!out.status.success(), "expected static rejection for `{kw}`");
        let rep: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(rep["passed"], false);
        assert_eq!(rep["summary"]["verified_theorems"], 0);
        assert_eq!(rep["stages"]["assemble"]["status"], "failed");
        assert_eq!(rep["stages"]["lean"]["status"], "not_run");
        assert_eq!(rep["stages"]["lean_kernel"]["status"], "not_run");
        assert_eq!(rep["stages"]["nanoda_kernel"]["status"], "not_run");
        assert!(rep["structured_diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["category"] == "forbidden_construct" && d["symbol"] == kw));
    }

    // Also test `sorry` and `admit` injected inside Model.lean via helper file
    for kw in ["sorry", "admit"] {
        let dir = tempdir().unwrap();
        write_strict_probe_project(dir.path(), "critical", GOOD_PROBE_RS, GOOD_PROBE_SPEC);
        let mut helper = fs::read_to_string(dir.path().join("proofs/Helpers.lean")).unwrap();
        helper.push_str(&format!("\ntheorem helper_hole : True := by {kw}\n"));
        fs::write(dir.path().join("proofs/Helpers.lean"), helper).unwrap();
        let out = Command::new(bin_path())
            .current_dir(dir.path())
            .args([
                "--tools-dir",
                tools.to_str().unwrap(),
                "verify",
                "--contract",
                "proofs/formal-contract.toml",
            ])
            .output()
            .expect("run model static rejection test");
        assert!(!out.status.success(), "expected model rejection for `{kw}`");
        let rep: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(rep["passed"], false);
        assert_eq!(rep["stages"]["assemble"]["status"], "failed");
        assert_eq!(rep["stages"]["lean"]["status"], "not_run");
        assert!(rep["structured_diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["category"] == "forbidden_construct" && d["symbol"] == kw));
    }
}

#[test]
fn live_strict_and_critical_share_identical_model_and_distinct_stage_breakdown() {
    let Some(tools) = live_tools_dir() else {
        return;
    };
    let strict_dir = tempdir().unwrap();
    let crit_dir = tempdir().unwrap();
    write_strict_probe_project(strict_dir.path(), "strict", GOOD_PROBE_RS, GOOD_PROBE_SPEC);
    write_strict_probe_project(crit_dir.path(), "critical", GOOD_PROBE_RS, GOOD_PROBE_SPEC);

    let s_out = Command::new(bin_path())
        .current_dir(strict_dir.path())
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "verify",
            "--contract",
            "proofs/formal-contract.toml",
        ])
        .output()
        .expect("run strict");
    assert!(s_out.status.success());
    let s_rep: Value = serde_json::from_slice(&s_out.stdout).unwrap();

    let c_out = Command::new(bin_path())
        .current_dir(crit_dir.path())
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "verify",
            "--contract",
            "proofs/formal-contract.toml",
        ])
        .output()
        .expect("run critical");
    assert!(c_out.status.success());
    let c_rep: Value = serde_json::from_slice(&c_out.stdout).unwrap();

    assert_eq!(
        s_rep["inputs"]["model_lean_sha256"],
        c_rep["inputs"]["model_lean_sha256"]
    );
    assert!(s_rep["inputs"]["prelude_sha256"].is_string());
    assert!(s_rep["inputs"]["rust_sources_closure_sha256"].is_string());
    assert!(s_rep["inputs"]["extracted_lean_sha256"].is_string());
    assert!(s_rep["inputs"]["toolchain_digest_sha256"].is_string());
    assert_eq!(s_rep["stages"]["lean_kernel"]["status"], "passed");
    assert_eq!(s_rep["stages"]["nanoda_kernel"]["status"], "not_applicable");
    assert_eq!(c_rep["stages"]["lean_kernel"]["status"], "passed");
    assert_eq!(c_rep["stages"]["nanoda_kernel"]["status"], "passed");
    assert_eq!(c_rep["stages"]["unmapped"]["status"], "passed");
}

#[test]
fn live_g0_corpus_scalar_positive_negative_float_control_and_minimal_symbol_gap() {
    let Some(tools) = live_tools_dir() else {
        return;
    };

    // 1. Scalar in_mmdd_window positive PASS and mutated negative FAIL in critical mode
    let mmdd = corpus::find_corpus_case("scalar_in_mmdd_window").unwrap();
    let pos_dir = tempdir().unwrap();
    corpus::materialize_corpus_case(
        &mmdd,
        pos_dir.path(),
        false,
        gateprobes_rust_lean::runtime::RuntimeProfile::MinimalPrelude,
        gateprobes_rust_lean::cli::VerificationMode::Critical,
    )
    .unwrap();
    let pos_out = Command::new(bin_path())
        .current_dir(pos_dir.path())
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "verify",
            "--contract",
            "proofs/formal-contract.toml",
        ])
        .output()
        .expect("run mmdd positive");
    assert!(
        pos_out.status.success(),
        "mmdd positive failed: stdout={} stderr={}",
        String::from_utf8_lossy(&pos_out.stdout),
        String::from_utf8_lossy(&pos_out.stderr)
    );
    let pos_rep: Value = serde_json::from_slice(&pos_out.stdout).unwrap();
    assert_eq!(pos_rep["passed"], true);
    assert_eq!(pos_rep["summary"]["verified_theorems"], 1);
    assert!(pos_rep["inputs"]["prelude_sha256"].is_string());
    assert_eq!(
        pos_rep["inputs"]["prelude_source"],
        "builtin_minimal_prelude"
    );

    let neg_dir = tempdir().unwrap();
    corpus::materialize_corpus_case(
        &mmdd,
        neg_dir.path(),
        true,
        gateprobes_rust_lean::runtime::RuntimeProfile::MinimalPrelude,
        gateprobes_rust_lean::cli::VerificationMode::Critical,
    )
    .unwrap();
    let neg_out = Command::new(bin_path())
        .current_dir(neg_dir.path())
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "verify",
            "--contract",
            "proofs/formal-contract.toml",
        ])
        .output()
        .expect("run mmdd negative");
    assert!(!neg_out.status.success());
    let neg_rep: Value = serde_json::from_slice(&neg_out.stdout).unwrap();
    assert_eq!(neg_rep["passed"], false);
    assert_eq!(neg_rep["summary"]["verified_theorems"], 0);

    // 2. Float control sample (`valid_quote` / `observed_trading` `> 0.`) fails at extract with Rust span
    let float_case = corpus::find_corpus_case("float_valid_quote_observed_trading").unwrap();
    let flt_dir = tempdir().unwrap();
    corpus::materialize_corpus_case(
        &float_case,
        flt_dir.path(),
        false,
        gateprobes_rust_lean::runtime::RuntimeProfile::MinimalPrelude,
        gateprobes_rust_lean::cli::VerificationMode::Lightweight,
    )
    .unwrap();
    let flt_out = Command::new(bin_path())
        .current_dir(flt_dir.path())
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "verify",
            "--manifest",
            "Cargo.toml",
            "--spec",
            "proofs/Spec.lean",
        ])
        .output()
        .expect("run float control");
    assert!(!flt_out.status.success());
    let flt_rep: Value = serde_json::from_slice(&flt_out.stdout).unwrap();
    assert_eq!(flt_rep["passed"], false);
    assert_eq!(flt_rep["diagnostic_only"], true);
    assert_eq!(flt_rep["summary"]["verified_theorems"], 0);
    assert_eq!(flt_rep["stages"]["extract"]["status"], "failed");
    assert_eq!(flt_rep["stages"]["assemble"]["status"], "not_run");
    assert_eq!(flt_rep["stages"]["lean"]["status"], "not_run");
    assert_eq!(flt_rep["stages"]["lean_kernel"]["status"], "not_applicable");
    assert_eq!(
        flt_rep["stages"]["nanoda_kernel"]["status"],
        "not_applicable"
    );
    assert!(flt_rep["structured_diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| {
            d["stage"] == "extract"
                && d["category"] == "unsupported_float_expr"
                && d["span"]["file"] == "src/lib.rs"
                && d["span"]["line"].is_number()
        }));

    // 3. Option sample under minimal_prelude -> extract passes, Lean fails with missing_runtime_symbol
    let opt_case = corpus::find_corpus_case("option_exact").unwrap();
    let opt_dir = tempdir().unwrap();
    corpus::materialize_corpus_case(
        &opt_case,
        opt_dir.path(),
        false,
        gateprobes_rust_lean::runtime::RuntimeProfile::MinimalPrelude,
        gateprobes_rust_lean::cli::VerificationMode::Lightweight,
    )
    .unwrap();
    let opt_out = Command::new(bin_path())
        .current_dir(opt_dir.path())
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "verify",
            "--manifest",
            "Cargo.toml",
            "--spec",
            "proofs/Spec.lean",
        ])
        .output()
        .expect("run option minimal control");
    assert!(!opt_out.status.success());
    let opt_rep: Value = serde_json::from_slice(&opt_out.stdout).unwrap();
    assert_eq!(opt_rep["passed"], false);
    assert_eq!(opt_rep["stages"]["extract"]["status"], "passed");
    assert_eq!(opt_rep["stages"]["lean"]["status"], "failed");
    assert!(opt_rep["structured_diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["category"] == "missing_runtime_symbol"));
}

#[test]
fn frozen_runtime_v1_manifest_verifies_files_index_rejects_tampering_and_stages_readonly() {
    use gateprobes_rust_lean::cli::{ToolchainArgs, VerificationMode};
    use gateprobes_rust_lean::runtime::{
        inspect_and_probe_runtime, sha256_bytes, HostToolVersions, ResolvedRuntimeConfig,
        RuntimeProfile,
    };
    use gateprobes_rust_lean::toolchain::discover_toolchain;

    let Some(tools) = live_tools_dir() else {
        return;
    };
    let tc = discover_toolchain(&ToolchainArgs {
        tools_dir: Some(tools.clone()),
        ..ToolchainArgs::default()
    });
    let lean = tc.lean.as_deref().expect("lean binary");

    // Compile a tiny test module into a synthetic `gateprobes-lean-runtime/v1` bundle
    // to verify B3(a) (a single-module test_pkg CANNOT be reported AeneasCore healthy)
    // as well as tamper, extra-file, symlink, pin-mismatch, and version-mismatch checks.
    let work = tempdir().unwrap();
    let src_dir = work.path().join("srcmod");
    let bundle_dir = work.path().join("bundle");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(bundle_dir.join("lib/lean")).unwrap();
    fs::create_dir_all(bundle_dir.join("manifests")).unwrap();
    fs::write(
        src_dir.join("TestFrozenMod.lean"),
        "def testFrozenConst : Nat := 123\n",
    )
    .unwrap();
    let compile = Command::new(lean)
        .current_dir(&src_dir)
        .args([
            "-R",
            ".",
            "-o",
            bundle_dir
                .join("lib/lean/TestFrozenMod.olean")
                .to_str()
                .unwrap(),
            "TestFrozenMod.lean",
        ])
        .output()
        .expect("compile TestFrozenMod");
    assert!(compile.status.success());

    let olean_bytes = fs::read(bundle_dir.join("lib/lean/TestFrozenMod.olean")).unwrap();
    let man_bytes = b"{\"packages\":[]}\n";
    fs::write(bundle_dir.join("manifests/lake-manifest.json"), man_bytes).unwrap();

    let files_index = format!(
        "{}  lib/lean/TestFrozenMod.olean\n{}  manifests/lake-manifest.json\n",
        sha256_bytes(&olean_bytes),
        sha256_bytes(man_bytes),
    );
    fs::write(bundle_dir.join("files.sha256"), &files_index).unwrap();
    let bundle_sha = sha256_bytes(files_index.as_bytes());

    let manifest_json = serde_json::json!({
        "schema": "gateprobes-lean-runtime/v1",
        "profile": "aeneas_core",
        "lib_dir": "lib/lean",
        "lean": { "version": "4.36.0", "commit": "611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9" },
        "lake": { "version": "5.0.0", "commit": "611c117" },
        "packages": {
            "test_pkg": { "url": "https://example.invalid", "rev": "abc123", "version": "0.1.0" }
        },
        "files_sha256": "files.sha256",
        "bundle_sha256": bundle_sha
    });
    let manifest_text = serde_json::to_string_pretty(&manifest_json).unwrap();
    fs::write(bundle_dir.join("runtime-manifest.json"), &manifest_text).unwrap();
    let manifest_sha = sha256_bytes(manifest_text.as_bytes());

    let host_versions = HostToolVersions {
        lean_version: Some("Lean (version 4.36.0, x86_64-unknown-linux-gnu, commit 611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9, Release)"),
        lake_version: Some("Lake version 5.0.0-src+611c117 (Lean version 4.36.0)"),
    };

    let mut cfg = ResolvedRuntimeConfig::for_profile(RuntimeProfile::AeneasCore);
    cfg.bundle_dir = Some(bundle_dir.clone());
    cfg.pinned_manifest_sha256 = Some(manifest_sha.clone());
    cfg.pinned_bundle_sha256 = Some(bundle_sha.clone());
    cfg.required_modules = vec!["TestFrozenMod".to_string()];
    cfg.required_symbols = vec!["testFrozenConst".to_string()];

    // 1. Even if caller attempts to replace required_modules with TestFrozenMod only,
    //    B3(a) MUST refuse to report AeneasCore healthy when Aeneas/CoreModels/mathlib are missing.
    let single_mod_insp = inspect_and_probe_runtime(
        &cfg,
        tc.lean.as_deref(),
        tc.bwrap.as_deref(),
        &tc.env,
        Some(&tools),
        &host_versions,
        VerificationMode::Critical,
        &[],
    );
    assert!(
        !single_mod_insp.report.healthy,
        "single-module test_pkg MUST NOT be reported AeneasCore healthy"
    );
    assert_eq!(single_mod_insp.report.verified_file_count, Some(2));
    assert!(single_mod_insp
        .report
        .missing_modules
        .contains(&"Aeneas".to_string()));
    assert!(single_mod_insp
        .report
        .missing_modules
        .contains(&"CoreModels".to_string()));
    assert!(single_mod_insp
        .report
        .missing_packages
        .contains(&"mathlib".to_string()));

    // 2. Unregistered extra file rejected
    fs::write(bundle_dir.join("lib/lean/Unregistered.olean"), b"evil").unwrap();
    let extra_insp = inspect_and_probe_runtime(
        &cfg,
        tc.lean.as_deref(),
        tc.bwrap.as_deref(),
        &tc.env,
        Some(&tools),
        &host_versions,
        VerificationMode::Critical,
        &[],
    );
    assert!(!extra_insp.report.healthy);
    assert!(extra_insp
        .report
        .errors
        .iter()
        .any(|e| e.contains("unregistered extra file")));
    fs::remove_file(bundle_dir.join("lib/lean/Unregistered.olean")).unwrap();

    // 3. Symlink inside lib/lean rejected
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(
            "/etc/hostname",
            bundle_dir.join("lib/lean/EscapeLink.olean"),
        )
        .unwrap();
        let sym_insp = inspect_and_probe_runtime(
            &cfg,
            tc.lean.as_deref(),
            tc.bwrap.as_deref(),
            &tc.env,
            Some(&tools),
            &host_versions,
            VerificationMode::Critical,
            &[],
        );
        assert!(!sym_insp.report.healthy);
        assert!(sym_insp.report.errors.iter().any(|e| e.contains("symlink")));
        fs::remove_file(bundle_dir.join("lib/lean/EscapeLink.olean")).unwrap();
    }

    // 4. Tampered file content rejected
    fs::write(
        bundle_dir.join("manifests/lake-manifest.json"),
        b"{\"packages\":[1]}\n",
    )
    .unwrap();
    let tamper_insp = inspect_and_probe_runtime(
        &cfg,
        tc.lean.as_deref(),
        tc.bwrap.as_deref(),
        &tc.env,
        Some(&tools),
        &host_versions,
        VerificationMode::Critical,
        &[],
    );
    assert!(!tamper_insp.report.healthy);
    assert!(tamper_insp
        .report
        .errors
        .iter()
        .any(|e| e.contains("tampered runtime file")));
    fs::write(bundle_dir.join("manifests/lake-manifest.json"), man_bytes).unwrap();

    // 5. Pinned manifest_sha256 mismatch rejected
    let mut bad_pin = cfg.clone();
    bad_pin.pinned_manifest_sha256 = Some("0".repeat(64));
    let pin_fail = inspect_and_probe_runtime(
        &bad_pin,
        tc.lean.as_deref(),
        tc.bwrap.as_deref(),
        &tc.env,
        Some(&tools),
        &host_versions,
        VerificationMode::Critical,
        &[],
    );
    assert!(!pin_fail.report.healthy);
    assert!(pin_fail
        .report
        .errors
        .iter()
        .any(|e| e.contains("manifest_sha256 mismatch")));

    // 6. Host lean version mismatch rejected
    let bad_host = HostToolVersions {
        lean_version: Some("Lean (version 4.99.0)"),
        lake_version: host_versions.lake_version,
    };
    let ver_fail = inspect_and_probe_runtime(
        &cfg,
        tc.lean.as_deref(),
        tc.bwrap.as_deref(),
        &tc.env,
        Some(&tools),
        &bad_host,
        VerificationMode::Critical,
        &[],
    );
    assert!(!ver_fail.report.healthy);
    assert!(ver_fail
        .report
        .errors
        .iter()
        .any(|e| e.contains("requires `lean` version")));
}

fn live_runtime_bundle_dir() -> Option<PathBuf> {
    if let Ok(env_dir) = std::env::var("RUST_LEAN_RUNTIME_DIR") {
        let p = PathBuf::from(env_dir);
        if p.join("runtime-manifest.json").is_file() {
            return Some(p);
        }
    }
    None
}

#[test]
fn live_lightweight_diagnostic_only_and_aeneas_core_frozen_lean_path() {
    let Some(tools) = live_tools_dir() else {
        return;
    };

    // 1. Minimal lightweight diagnostic success: diagnostic_only=true, verified_theorems=0, lean_kernel=not_applicable
    let mmdd = corpus::find_corpus_case("scalar_in_mmdd_window").unwrap();
    let min_dir = tempdir().unwrap();
    corpus::materialize_corpus_case(
        &mmdd,
        min_dir.path(),
        false,
        gateprobes_rust_lean::runtime::RuntimeProfile::MinimalPrelude,
        gateprobes_rust_lean::cli::VerificationMode::Lightweight,
    )
    .unwrap();
    let min_out = Command::new(bin_path())
        .current_dir(min_dir.path())
        .env_remove("LEAN_PATH")
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "verify",
            "--mode",
            "lightweight",
            "--manifest",
            "Cargo.toml",
            "--spec",
            "proofs/Spec.lean",
        ])
        .output()
        .expect("run lightweight minimal");
    assert!(
        min_out.status.success(),
        "lightweight minimal failed: stdout={} stderr={}",
        String::from_utf8_lossy(&min_out.stdout),
        String::from_utf8_lossy(&min_out.stderr)
    );
    let min_rep: Value = serde_json::from_slice(&min_out.stdout).unwrap();
    assert_eq!(min_rep["passed"], true);
    assert_eq!(min_rep["diagnostic_only"], true);
    assert_eq!(min_rep["summary"]["verified_theorems"], 0);
    assert_eq!(min_rep["summary"]["diagnostic_passed_theorems"], 1);
    assert_eq!(min_rep["stages"]["lean"]["status"], "passed");
    assert_eq!(min_rep["stages"]["lean_kernel"]["status"], "not_applicable");
    assert_eq!(
        min_rep["stages"]["nanoda_kernel"]["status"],
        "not_applicable"
    );

    // 2. lightweight + aeneas_core without external LEAN_PATH: diagnostic success AND missing symbol
    let Some(rt_dir) = live_runtime_bundle_dir() else {
        return;
    };
    let sat = corpus::find_corpus_case("saturating_sub_exact").unwrap();
    let sat_dir = tempdir().unwrap();
    corpus::materialize_corpus_case(
        &sat,
        sat_dir.path(),
        false,
        gateprobes_rust_lean::runtime::RuntimeProfile::AeneasCore,
        gateprobes_rust_lean::cli::VerificationMode::Lightweight,
    )
    .unwrap();
    let sat_out = Command::new(bin_path())
        .current_dir(sat_dir.path())
        .env_remove("LEAN_PATH")
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "--runtime-bundle",
            rt_dir.to_str().unwrap(),
            "verify",
            "--mode",
            "lightweight",
            "--runtime-profile",
            "aeneas_core",
            "--manifest",
            "Cargo.toml",
            "--spec",
            "proofs/Spec.lean",
        ])
        .output()
        .expect("run lightweight aeneas_core positive");
    assert!(
        sat_out.status.success(),
        "lightweight aeneas_core positive failed: stdout={} stderr={}",
        String::from_utf8_lossy(&sat_out.stdout),
        String::from_utf8_lossy(&sat_out.stderr)
    );
    let sat_rep: Value = serde_json::from_slice(&sat_out.stdout).unwrap();
    assert_eq!(sat_rep["passed"], true);
    assert_eq!(sat_rep["diagnostic_only"], true);
    assert_eq!(sat_rep["runtime_profile"], "aeneas_core");
    assert_eq!(sat_rep["summary"]["verified_theorems"], 0);
    assert_eq!(sat_rep["summary"]["diagnostic_passed_theorems"], 1);
    assert_eq!(sat_rep["stages"]["lean"]["status"], "passed");
    assert_eq!(sat_rep["stages"]["lean_kernel"]["status"], "not_applicable");

    let emb = corpus::find_corpus_case("closure_slice_embargo_gap").unwrap();
    let emb_dir = tempdir().unwrap();
    corpus::materialize_corpus_case(
        &emb,
        emb_dir.path(),
        false,
        gateprobes_rust_lean::runtime::RuntimeProfile::AeneasCore,
        gateprobes_rust_lean::cli::VerificationMode::Lightweight,
    )
    .unwrap();
    let emb_out = Command::new(bin_path())
        .current_dir(emb_dir.path())
        .env_remove("LEAN_PATH")
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "--runtime-bundle",
            rt_dir.to_str().unwrap(),
            "verify",
            "--mode",
            "lightweight",
            "--runtime-profile",
            "aeneas_core",
            "--manifest",
            "Cargo.toml",
            "--spec",
            "proofs/Spec.lean",
        ])
        .output()
        .expect("run lightweight aeneas_core missing symbol");
    assert!(!emb_out.status.success());
    let emb_rep: Value = serde_json::from_slice(&emb_out.stdout).unwrap();
    assert_eq!(emb_rep["passed"], false);
    assert_eq!(emb_rep["diagnostic_only"], true);
    assert_eq!(emb_rep["summary"]["verified_theorems"], 0);
    assert_eq!(emb_rep["stages"]["extract"]["status"], "passed");
    assert_eq!(emb_rep["stages"]["lean"]["status"], "failed");
    assert!(emb_rep["structured_diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["category"] == "missing_runtime_symbol"));
}

#[test]
fn live_aeneas_core_strict_critical_model_equivalence_tool_lock_and_baseline_tamper() {
    let Some(tools) = live_tools_dir() else {
        return;
    };
    let Some(rt_dir) = live_runtime_bundle_dir() else {
        return;
    };

    // 1. Discover live tools via doctor to build a real gateprobes-tool-lock/v1 file
    let doc_out = Command::new(bin_path())
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "--runtime-bundle",
            rt_dir.to_str().unwrap(),
            "doctor",
            "--mode",
            "critical",
            "--runtime-profile",
            "aeneas_core",
            "--format",
            "json",
        ])
        .output()
        .expect("run doctor for tool lock");
    assert!(doc_out.status.success(), "doctor failed");
    let doc_rep: Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    let manifest_sha = doc_rep["runtime"]["manifest_sha256"].as_str().unwrap();
    let bundle_sha = doc_rep["runtime"]["bundle_sha256"].as_str().unwrap();

    let mut lock_tools = serde_json::Map::new();
    for t in doc_rep["tools"].as_array().unwrap() {
        let name = t["name"].as_str().unwrap();
        if matches!(
            name,
            "cargo-hax" | "charon" | "aeneas" | "lean" | "lake" | "nanoda_bin"
        ) {
            lock_tools.insert(
                name.to_string(),
                serde_json::json!({
                    "version": t["version"].as_str().unwrap(),
                    "sha256": t["sha256"].as_str().unwrap()
                }),
            );
        }
    }
    let lock_json = serde_json::json!({
        "schema": "gateprobes-tool-lock/v1",
        "tools": lock_tools
    });

    let sat = corpus::find_corpus_case("saturating_sub_exact").unwrap();
    let strict_dir = tempdir().unwrap();
    let crit_dir = tempdir().unwrap();
    let lock_text = serde_json::to_string_pretty(&lock_json).unwrap();
    fs::create_dir_all(strict_dir.path().join("proofs")).unwrap();
    fs::create_dir_all(crit_dir.path().join("proofs")).unwrap();
    fs::write(strict_dir.path().join("proofs/tool-lock.json"), &lock_text).unwrap();
    fs::write(crit_dir.path().join("proofs/tool-lock.json"), &lock_text).unwrap();

    let pins = corpus::CorpusRuntimePins {
        manifest_sha256: Some(manifest_sha),
        bundle_sha256: Some(bundle_sha),
        tool_lock: Some("proofs/tool-lock.json"),
    };
    corpus::materialize_corpus_case_with_pins(
        &sat,
        strict_dir.path(),
        false,
        gateprobes_rust_lean::runtime::RuntimeProfile::AeneasCore,
        gateprobes_rust_lean::cli::VerificationMode::Strict,
        &pins,
    )
    .unwrap();
    corpus::materialize_corpus_case_with_pins(
        &sat,
        crit_dir.path(),
        false,
        gateprobes_rust_lean::runtime::RuntimeProfile::AeneasCore,
        gateprobes_rust_lean::cli::VerificationMode::Critical,
        &pins,
    )
    .unwrap();

    let s_out = Command::new(bin_path())
        .current_dir(strict_dir.path())
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "--runtime-bundle",
            rt_dir.to_str().unwrap(),
            "verify",
            "--contract",
            "proofs/formal-contract.toml",
        ])
        .output()
        .expect("run strict aeneas_core");
    assert!(
        s_out.status.success(),
        "strict aeneas_core failed: stdout={} stderr={}",
        String::from_utf8_lossy(&s_out.stdout),
        String::from_utf8_lossy(&s_out.stderr)
    );
    let s_rep: Value = serde_json::from_slice(&s_out.stdout).unwrap();

    let c_out = Command::new(bin_path())
        .current_dir(crit_dir.path())
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "--runtime-bundle",
            rt_dir.to_str().unwrap(),
            "verify",
            "--contract",
            "proofs/formal-contract.toml",
            "--baseline-contract",
            crit_dir
                .path()
                .join("proofs/formal-contract.toml")
                .to_str()
                .unwrap(),
            "--require-baseline",
        ])
        .output()
        .expect("run critical aeneas_core");
    assert!(
        c_out.status.success(),
        "critical aeneas_core failed: stdout={} stderr={}",
        String::from_utf8_lossy(&c_out.stdout),
        String::from_utf8_lossy(&c_out.stderr)
    );
    let c_rep: Value = serde_json::from_slice(&c_out.stdout).unwrap();

    assert_eq!(
        s_rep["inputs"]["model_lean_sha256"],
        c_rep["inputs"]["model_lean_sha256"]
    );
    assert_eq!(
        s_rep["inputs"]["extracted_lean_sha256"],
        c_rep["inputs"]["extracted_lean_sha256"]
    );
    assert_eq!(
        s_rep["inputs"]["rust_sources_closure_sha256"],
        c_rep["inputs"]["rust_sources_closure_sha256"]
    );
    assert_eq!(
        s_rep["inputs"]["runtime_manifest_sha256"],
        c_rep["inputs"]["runtime_manifest_sha256"]
    );
    assert_eq!(
        s_rep["inputs"]["runtime_bundle_sha256"],
        c_rep["inputs"]["runtime_bundle_sha256"]
    );
    assert_eq!(
        s_rep["inputs"]["tool_lock_sha256"],
        c_rep["inputs"]["tool_lock_sha256"]
    );
    assert!(c_rep["inputs"]["tool_lock_sha256"].is_string());
    assert_eq!(s_rep["stages"]["lean_kernel"]["status"], "passed");
    assert_eq!(s_rep["stages"]["nanoda_kernel"]["status"], "not_applicable");
    assert_eq!(c_rep["stages"]["lean_kernel"]["status"], "passed");
    assert_eq!(c_rep["stages"]["nanoda_kernel"]["status"], "passed");
    assert_eq!(c_rep["baseline_audit"]["baseline_attested"], true);
    assert_eq!(c_rep["baseline_audit"]["passed"], true);

    // 2. Real --baseline-contract + --require-baseline (baseline_attested=true) runtime digest tamper negative
    let tamper_dir = tempdir().unwrap();
    fs::create_dir_all(tamper_dir.path().join("proofs")).unwrap();
    fs::write(tamper_dir.path().join("proofs/tool-lock.json"), &lock_text).unwrap();
    let bad_sha = "0".repeat(64);
    let bad_pins = corpus::CorpusRuntimePins {
        manifest_sha256: Some(manifest_sha),
        bundle_sha256: Some(&bad_sha),
        tool_lock: Some("proofs/tool-lock.json"),
    };
    corpus::materialize_corpus_case_with_pins(
        &sat,
        tamper_dir.path(),
        false,
        gateprobes_rust_lean::runtime::RuntimeProfile::AeneasCore,
        gateprobes_rust_lean::cli::VerificationMode::Critical,
        &bad_pins,
    )
    .unwrap();
    let t_out = Command::new(bin_path())
        .current_dir(tamper_dir.path())
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "--runtime-bundle",
            rt_dir.to_str().unwrap(),
            "verify",
            "--contract",
            "proofs/formal-contract.toml",
            "--baseline-contract",
            crit_dir
                .path()
                .join("proofs/formal-contract.toml")
                .to_str()
                .unwrap(),
            "--require-baseline",
        ])
        .output()
        .expect("run baseline attested tamper test");
    assert!(!t_out.status.success());
    let t_rep: Value = serde_json::from_slice(&t_out.stdout).unwrap();
    assert_eq!(t_rep["passed"], false);
    assert_eq!(t_rep["summary"]["verified_theorems"], 0);
    assert_eq!(t_rep["baseline_audit"]["baseline_attested"], true);
    assert_eq!(t_rep["baseline_audit"]["passed"], false);
    assert!(t_rep["structured_diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["category"] == "baseline_violation"));

    // 3. Tampered tool_lock sha256 fails closed at runtime preflight
    let bad_lock_dir = tempdir().unwrap();
    let mut bad_lock = lock_json.clone();
    bad_lock["tools"]["aeneas"]["sha256"] = serde_json::json!("f".repeat(64));
    fs::create_dir_all(bad_lock_dir.path().join("proofs")).unwrap();
    fs::write(
        bad_lock_dir.path().join("proofs/tool-lock.json"),
        serde_json::to_string_pretty(&bad_lock).unwrap(),
    )
    .unwrap();
    corpus::materialize_corpus_case_with_pins(
        &sat,
        bad_lock_dir.path(),
        false,
        gateprobes_rust_lean::runtime::RuntimeProfile::AeneasCore,
        gateprobes_rust_lean::cli::VerificationMode::Critical,
        &pins,
    )
    .unwrap();
    let bl_out = Command::new(bin_path())
        .current_dir(bad_lock_dir.path())
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "--runtime-bundle",
            rt_dir.to_str().unwrap(),
            "verify",
            "--contract",
            "proofs/formal-contract.toml",
        ])
        .output()
        .expect("run bad tool_lock test");
    assert!(!bl_out.status.success());
    let bl_rep: Value = serde_json::from_slice(&bl_out.stdout).unwrap();
    assert_eq!(bl_rep["passed"], false);
    assert_eq!(bl_rep["summary"]["verified_theorems"], 0);
    assert!(bl_rep["structured_diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["category"] == "runtime_digest_mismatch"
            && d["message"].as_str().unwrap_or("").contains("aeneas")));

    // 4. Offline cargo hax enforcement: uncached crates.io dep fails offline without network
    let offline_dir = tempdir().unwrap();
    fs::create_dir_all(offline_dir.path().join("src")).unwrap();
    fs::create_dir_all(offline_dir.path().join("proofs")).unwrap();
    fs::write(
        offline_dir.path().join("Cargo.toml"),
        "[package]\nname = \"offline_probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nnonexistent_offline_crate_xyz = \"99.99.99\"\n",
    )
    .unwrap();
    fs::write(
        offline_dir.path().join("src/lib.rs"),
        "pub fn f(x: u32) -> u32 { x }\n",
    )
    .unwrap();
    fs::write(
        offline_dir.path().join("proofs/Spec.lean"),
        "theorem t : True := trivial\n#print axioms t\n",
    )
    .unwrap();
    let off_out = Command::new(bin_path())
        .current_dir(offline_dir.path())
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "verify",
            "--mode",
            "lightweight",
            "--manifest",
            "Cargo.toml",
            "--spec",
            "proofs/Spec.lean",
        ])
        .output()
        .expect("run offline cargo hax check");
    assert!(!off_out.status.success());
    let off_rep: Value = serde_json::from_slice(&off_out.stdout).unwrap();
    assert_eq!(off_rep["passed"], false);
    assert_eq!(off_rep["stages"]["extract"]["status"], "failed");
    assert!(off_rep["diagnostics"]
        .as_str()
        .unwrap_or("")
        .to_ascii_lowercase()
        .contains("offline"));
}

#[test]
fn live_g2_business_trait_impl_coverage_negatives_and_derive_separation() {
    let Some(tools) = live_tools_dir() else {
        return;
    };

    // Fast minimal_prelude business trait impl crate covering same-name cross-type/cross-trait
    // methods + derived helper impls, verifying positive PASS and all coverage negatives end-to-end.
    let base_rs = r#"#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PolicyA { pub floor: u32 }
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PolicyB { pub cap: u32 }
pub trait Evaluator { fn evaluate(&self, x: u32) -> u32; }
pub trait Scorer { fn evaluate(&self, x: u32) -> u32; }
impl Evaluator for PolicyA {
    fn evaluate(&self, x: u32) -> u32 { if x >= self.floor { x } else { self.floor } }
}
impl Scorer for PolicyA {
    fn evaluate(&self, x: u32) -> u32 { if x <= self.floor { x } else { self.floor } }
}
impl Evaluator for PolicyB {
    fn evaluate(&self, x: u32) -> u32 { if x <= self.cap { x } else { self.cap } }
}
"#;
    let base_spec = r#"open g2_min_traits

theorem eval_a_exact (p : g2_min_traits.PolicyA) (x : Std.U32) :
    g2_min_traits.PolicyA.Insts.G2_min_traitsEvaluator.evaluate p x =
      ok (if p.floor ≤ x then x else p.floor) := by
  unfold g2_min_traits.PolicyA.Insts.G2_min_traitsEvaluator.evaluate
  by_cases h : p.floor ≤ x <;> simp [h, ok]

theorem scorer_a_exact (p : g2_min_traits.PolicyA) (x : Std.U32) :
    g2_min_traits.PolicyA.Insts.G2_min_traitsScorer.evaluate p x =
      ok (if x ≤ p.floor then x else p.floor) := by
  unfold g2_min_traits.PolicyA.Insts.G2_min_traitsScorer.evaluate
  by_cases h : x ≤ p.floor <;> simp [h, ok]

theorem eval_b_exact (p : g2_min_traits.PolicyB) (x : Std.U32) :
    g2_min_traits.PolicyB.Insts.G2_min_traitsEvaluator.evaluate p x =
      ok (if x ≤ p.cap then x else p.cap) := by
  unfold g2_min_traits.PolicyB.Insts.G2_min_traitsEvaluator.evaluate
  by_cases h : x ≤ p.cap <;> simp [h, ok]

#print axioms eval_a_exact
#print axioms scorer_a_exact
#print axioms eval_b_exact
"#;
    let prelude = "import Std\nabbrev Std.U32 := UInt32\nabbrev RustM := Except Unit\ndef ok {α : Type} (x : α) : RustM α := .ok x\n";
    let base_contract = r#"version = 1
mode = "critical"

[crate]
manifest = "Cargo.toml"

[lean]
prelude = "proofs/Prelude.lean"
specs = ["proofs/Spec.lean"]

[axioms]
allowed = ["propext", "Classical.choice", "Quot.sound"]

[coverage]
enabled = true
visibility = "all"

[[theorems]]
name = "eval_a_exact"
open_namespaces = ["g2_min_traits"]
statement = """
theorem eval_a_exact (p : g2_min_traits.PolicyA) (x : Std.U32) :
    g2_min_traits.PolicyA.Insts.G2_min_traitsEvaluator.evaluate p x =
      ok (if p.floor ≤ x then x else p.floor)
"""

[[theorems]]
name = "scorer_a_exact"
open_namespaces = ["g2_min_traits"]
statement = """
theorem scorer_a_exact (p : g2_min_traits.PolicyA) (x : Std.U32) :
    g2_min_traits.PolicyA.Insts.G2_min_traitsScorer.evaluate p x =
      ok (if x ≤ p.floor then x else p.floor)
"""

[[theorems]]
name = "eval_b_exact"
open_namespaces = ["g2_min_traits"]
statement = """
theorem eval_b_exact (p : g2_min_traits.PolicyB) (x : Std.U32) :
    g2_min_traits.PolicyB.Insts.G2_min_traitsEvaluator.evaluate p x =
      ok (if x ≤ p.cap then x else p.cap)
"""

[[obligations]]
function = "g2_min_traits::<PolicyA as Evaluator>::evaluate"
theorems = ["eval_a_exact"]

[[obligations]]
function = "g2_min_traits::<PolicyA as Scorer>::evaluate"
theorems = ["scorer_a_exact"]

[[obligations]]
function = "g2_min_traits::<PolicyB as Evaluator>::evaluate"
theorems = ["eval_b_exact"]
"#;

    let setup = |dir: &Path, rs: &str, contract: &str| {
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::create_dir_all(dir.join("proofs")).unwrap();
        fs::write(
            dir.join("Cargo.toml"),
            "[package]\nname = \"g2_min_traits\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(dir.join("src/lib.rs"), rs).unwrap();
        fs::write(dir.join("proofs/Prelude.lean"), prelude).unwrap();
        fs::write(dir.join("proofs/Spec.lean"), base_spec).unwrap();
        fs::write(dir.join("proofs/formal-contract.toml"), contract).unwrap();
    };

    // 1. Positive PASS: all 3 business trait impls verified by dual kernels; derives skipped cleanly
    let pos_dir = tempdir().unwrap();
    setup(pos_dir.path(), base_rs, base_contract);
    let pos_out = Command::new(bin_path())
        .current_dir(pos_dir.path())
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "verify",
            "--contract",
            "proofs/formal-contract.toml",
        ])
        .output()
        .expect("run trait positive");
    assert!(
        pos_out.status.success(),
        "trait positive failed: stdout={} stderr={}",
        String::from_utf8_lossy(&pos_out.stdout),
        String::from_utf8_lossy(&pos_out.stderr)
    );
    let pos_rep: Value = serde_json::from_slice(&pos_out.stdout).unwrap();
    assert_eq!(pos_rep["passed"], true);
    assert_eq!(pos_rep["summary"]["verified_theorems"], 3);
    assert!(
        pos_rep["coverage"]["summary"]["skipped_derived_helper_impls"]
            .as_u64()
            .unwrap()
            >= 4
    );
    let skipped_list = pos_rep["coverage"]["skipped_derived_helper_impls"]
        .as_array()
        .expect("itemized skipped_derived_helper_impls array");
    assert_eq!(
        skipped_list.len() as u64,
        pos_rep["coverage"]["summary"]["skipped_derived_helper_impls"]
            .as_u64()
            .unwrap()
    );
    assert!(skipped_list
        .iter()
        .all(|item| item["reason"] == "derive_macro" && item["trait_path"].is_string()));

    // 2. Missing trait impl obligation -> REJECT (unmapped_functions = 1)
    let miss_dir = tempdir().unwrap();
    let miss_contract = base_contract.replace(
        "[[obligations]]\nfunction = \"g2_min_traits::<PolicyB as Evaluator>::evaluate\"\ntheorems = [\"eval_b_exact\"]\n",
        "",
    );
    setup(miss_dir.path(), base_rs, &miss_contract);
    let miss_out = Command::new(bin_path())
        .current_dir(miss_dir.path())
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "verify",
            "--contract",
            "proofs/formal-contract.toml",
        ])
        .output()
        .expect("run missing trait impl");
    assert!(!miss_out.status.success());
    let miss_rep: Value = serde_json::from_slice(&miss_out.stdout).unwrap();
    assert_eq!(miss_rep["passed"], false);
    assert_eq!(miss_rep["summary"]["verified_theorems"], 0);
    assert_eq!(miss_rep["summary"]["unmapped_functions"], 1);

    // 3. Wrong mapping (Scorer mapped to Evaluator's theorem) -> REJECT (ungrounded_mappings = 1)
    let wrong_dir = tempdir().unwrap();
    let wrong_contract = base_contract.replace(
        "function = \"g2_min_traits::<PolicyA as Scorer>::evaluate\"\ntheorems = [\"scorer_a_exact\"]",
        "function = \"g2_min_traits::<PolicyA as Scorer>::evaluate\"\ntheorems = [\"eval_a_exact\"]",
    );
    setup(wrong_dir.path(), base_rs, &wrong_contract);
    let wrong_out = Command::new(bin_path())
        .current_dir(wrong_dir.path())
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "verify",
            "--contract",
            "proofs/formal-contract.toml",
        ])
        .output()
        .expect("run wrong trait mapping");
    assert!(!wrong_out.status.success());
    let wrong_rep: Value = serde_json::from_slice(&wrong_out.stdout).unwrap();
    assert_eq!(wrong_rep["passed"], false);
    assert_eq!(wrong_rep["summary"]["verified_theorems"], 0);
    assert_eq!(wrong_rep["summary"]["ungrounded_mappings"], 1);
    assert_eq!(wrong_rep["summary"]["mapped_unproved_functions"], 0);

    // 4. #[cfg(not(hax))] hidden trait impl -> REJECT (syn_only_unextracted_functions = 1)
    let cfg_dir = tempdir().unwrap();
    let cfg_rs = format!(
        "{base_rs}\n#[cfg(not(hax))]\nimpl Scorer for PolicyB {{ fn evaluate(&self, x: u32) -> u32 {{ x }} }}\n"
    );
    setup(cfg_dir.path(), &cfg_rs, base_contract);
    let cfg_out = Command::new(bin_path())
        .current_dir(cfg_dir.path())
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "verify",
            "--contract",
            "proofs/formal-contract.toml",
        ])
        .output()
        .expect("run cfg hidden trait impl");
    assert!(!cfg_out.status.success());
    let cfg_rep: Value = serde_json::from_slice(&cfg_out.stdout).unwrap();
    assert_eq!(cfg_rep["passed"], false, "cfg_rep={cfg_rep}");
    assert_eq!(
        cfg_rep["summary"]["unextracted_functions"], 1,
        "cfg_rep={cfg_rep}"
    );

    // 5. Real business logic (`PolicyB as Evaluator`) moved into an `exclude_paths` file -> REJECT (llbc_only + unmapped)
    let moved_dir = tempdir().unwrap();
    let moved_rs = format!(
        "pub mod moved;\n{}",
        base_rs.replace(
            "fn evaluate(&self, x: u32) -> u32 { if x <= self.cap { x } else { self.cap } }",
            "fn evaluate(&self, x: u32) -> u32 { moved::cap_eval(self.cap, x) }",
        )
    );
    let moved_contract = base_contract.replace(
        "visibility = \"all\"",
        "visibility = \"all\"\nexclude_paths = [\"src/moved.rs\"]",
    );
    setup(moved_dir.path(), &moved_rs, &moved_contract);
    fs::write(
        moved_dir.path().join("src/moved.rs"),
        "pub fn cap_eval(cap: u32, x: u32) -> u32 { if x <= cap { x } else { cap } }\n",
    )
    .unwrap();
    let moved_out = Command::new(bin_path())
        .current_dir(moved_dir.path())
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "verify",
            "--contract",
            "proofs/formal-contract.toml",
        ])
        .output()
        .expect("run moved out of scope");
    assert!(!moved_out.status.success());
    let moved_rep: Value = serde_json::from_slice(&moved_out.stdout).unwrap();
    assert_eq!(moved_rep["passed"], false);
    assert_eq!(moved_rep["coverage"]["summary"]["llbc_only_functions"], 1);
    assert_eq!(moved_rep["summary"]["unmapped_functions"], 1);
}

#[test]
fn live_g2_aeneas_core_multimodule_and_traits_dual_kernel() {
    let Some(tools) = live_tools_dir() else {
        return;
    };
    let Some(rt_dir) = live_runtime_bundle_dir() else {
        return;
    };

    for (case_id, expected_theorems) in [("module_result_exact", 3), ("trait_result_exact", 4)] {
        let case = corpus::find_corpus_case(case_id).unwrap();
        let dir = tempdir().unwrap();
        corpus::materialize_corpus_case(
            &case,
            dir.path(),
            false,
            gateprobes_rust_lean::runtime::RuntimeProfile::AeneasCore,
            gateprobes_rust_lean::cli::VerificationMode::Critical,
        )
        .unwrap();
        let out = Command::new(bin_path())
            .current_dir(dir.path())
            .args([
                "--tools-dir",
                tools.to_str().unwrap(),
                "--runtime-bundle",
                rt_dir.to_str().unwrap(),
                "verify",
                "--contract",
                "proofs/formal-contract.toml",
            ])
            .output()
            .expect("run live g2 aeneas_core case");
        assert!(
            out.status.success(),
            "G2 case {case_id} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let rep: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(rep["passed"], true);
        assert_eq!(rep["summary"]["verified_theorems"], expected_theorems);
        assert_eq!(rep["stages"]["lean_kernel"]["status"], "passed");
        assert_eq!(rep["stages"]["nanoda_kernel"]["status"], "passed");
        assert_eq!(rep["stages"]["unmapped"]["status"], "passed");
    }
}

#[test]
fn live_g3_workspace_consumer_sibling_and_security_boundaries() {
    let Some(tools) = live_tools_dir() else {
        return;
    };

    let case = corpus::find_corpus_case("workspace_two_crate_consumer_sibling").unwrap();
    let ws_dir = tempdir().unwrap();
    corpus::materialize_corpus_case(
        &case,
        ws_dir.path(),
        false,
        gateprobes_rust_lean::runtime::RuntimeProfile::MinimalPrelude,
        gateprobes_rust_lean::cli::VerificationMode::Critical,
    )
    .unwrap();
    // Generate offline Cargo.lock
    let lock_out = Command::new("cargo")
        .args(["generate-lockfile", "--offline"])
        .current_dir(ws_dir.path())
        .output()
        .expect("generate lockfile");
    assert!(lock_out.status.success());

    // 1. Positive dual-kernel critical pass on consumer + sibling workspace
    let pos_out = Command::new(bin_path())
        .current_dir(ws_dir.path().join("consumer"))
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "verify",
            "--contract",
            "proofs/formal-contract.toml",
            "--baseline-contract",
            "proofs/formal-contract.toml",
            "--require-baseline",
        ])
        .output()
        .expect("run G3 consumer+sibling positive");
    assert!(
        pos_out.status.success(),
        "G3 consumer+sibling positive failed: stdout={} stderr={}",
        String::from_utf8_lossy(&pos_out.stdout),
        String::from_utf8_lossy(&pos_out.stderr)
    );
    let pos_rep: Value = serde_json::from_slice(&pos_out.stdout).unwrap();
    assert_eq!(pos_rep["passed"], true);
    assert_eq!(pos_rep["summary"]["verified_theorems"], 1);
    assert_eq!(pos_rep["stages"]["lean_kernel"]["status"], "passed");
    assert_eq!(pos_rep["stages"]["nanoda_kernel"]["status"], "passed");
    assert_eq!(pos_rep["stages"]["unmapped"]["status"], "passed");
    assert!(pos_rep["inputs"]["cargo_lock_sha256"].is_string());
    assert!(pos_rep["inputs"]["rust_sources_sha256"]["sibling/src/lib.rs"].is_string());
    assert!(pos_rep["inputs"]["rust_sources_sha256"]["consumer/src/lib.rs"].is_string());

    // 2. Sibling logic mutation -> REJECT (verified_theorems = 0)
    let mut_dir = tempdir().unwrap();
    corpus::materialize_corpus_case(
        &case,
        mut_dir.path(),
        true,
        gateprobes_rust_lean::runtime::RuntimeProfile::MinimalPrelude,
        gateprobes_rust_lean::cli::VerificationMode::Critical,
    )
    .unwrap();
    let _ = Command::new("cargo")
        .args(["generate-lockfile", "--offline"])
        .current_dir(mut_dir.path())
        .output()
        .unwrap();
    let mut_out = Command::new(bin_path())
        .current_dir(mut_dir.path().join("consumer"))
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "verify",
            "--contract",
            "proofs/formal-contract.toml",
        ])
        .output()
        .expect("run G3 sibling mutated");
    assert_eq!(mut_out.status.code(), Some(1));
    let mut_rep: Value = serde_json::from_slice(&mut_out.stdout).unwrap();
    assert_eq!(mut_rep["passed"], false);
    assert_eq!(mut_rep["summary"]["verified_theorems"], 0);

    // 3. Parent-path escape (`../../outside`) -> Fail-Closed exit=1 with workspace_boundary_escape
    let esc_dir = tempdir().unwrap();
    let esc_ws = esc_dir.path().join("ws");
    corpus::materialize_corpus_case(
        &case,
        &esc_ws,
        false,
        gateprobes_rust_lean::runtime::RuntimeProfile::MinimalPrelude,
        gateprobes_rust_lean::cli::VerificationMode::Critical,
    )
    .unwrap();
    fs::write(
        esc_ws.join("consumer/Cargo.toml"),
        "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\noutside = { path = \"../../outside\" }\n",
    )
    .unwrap();
    let esc_out = Command::new(bin_path())
        .current_dir(esc_ws.join("consumer"))
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "verify",
            "--contract",
            "proofs/formal-contract.toml",
        ])
        .output()
        .expect("run G3 escape negative");
    assert_eq!(esc_out.status.code(), Some(1));
    let esc_rep: Value = serde_json::from_slice(&esc_out.stdout).unwrap();
    assert_eq!(esc_rep["passed"], false);
    assert_eq!(esc_rep["summary"]["verified_theorems"], 0);
    assert_eq!(esc_rep["stages"]["extract"]["status"], "failed");
    assert_eq!(
        esc_rep["structured_diagnostics"][0]["category"],
        "workspace_boundary_escape"
    );

    // 4. #[path = "../../outside.rs"] blocked BEFORE extraction even when coverage is disabled (lightweight)
    let mp_dir = tempdir().unwrap();
    let mp_ws = mp_dir.path().join("mp_crate");
    fs::create_dir_all(mp_ws.join("src")).unwrap();
    fs::create_dir_all(mp_ws.join("proofs")).unwrap();
    fs::write(
        mp_dir.path().join("outside.rs"),
        "pub fn secret() -> u32 { 7 }\n",
    )
    .unwrap();
    fs::write(
        mp_ws.join("Cargo.toml"),
        "[package]\nname = \"mp_crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        mp_ws.join("src/lib.rs"),
        "#[path = \"../../outside.rs\"]\nmod leak;\npub fn f() -> u32 { leak::secret() }\n",
    )
    .unwrap();
    fs::write(
        mp_ws.join("proofs/spec.lean"),
        "theorem t : True := trivial\n#print axioms t\n",
    )
    .unwrap();
    let mp_out = Command::new(bin_path())
        .current_dir(&mp_ws)
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "verify",
            "--mode",
            "lightweight",
            "--manifest",
            "Cargo.toml",
            "--spec",
            "proofs/spec.lean",
            "--theorem",
            "t",
        ])
        .output()
        .expect("run lightweight #[path] escape negative");
    assert_eq!(mp_out.status.code(), Some(1));
    let mp_rep: Value = serde_json::from_slice(&mp_out.stdout).unwrap();
    assert_eq!(mp_rep["passed"], false);
    assert_eq!(mp_rep["summary"]["verified_theorems"], 0);
    assert_eq!(mp_rep["stages"]["extract"]["status"], "failed");
    assert_eq!(
        mp_rep["structured_diagnostics"][0]["category"],
        "workspace_boundary_escape"
    );

    // 5. Cyclic A -> B -> A path dependency terminates immediately with workspace_resolution_error
    let cyc_dir = tempdir().unwrap();
    fs::create_dir_all(cyc_dir.path().join("a/src")).unwrap();
    fs::create_dir_all(cyc_dir.path().join("a/proofs")).unwrap();
    fs::create_dir_all(cyc_dir.path().join("b/src")).unwrap();
    fs::write(
        cyc_dir.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\"a\", \"b\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    fs::write(
        cyc_dir.path().join("a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nb = { path = \"../b\" }\n",
    )
    .unwrap();
    fs::write(
        cyc_dir.path().join("a/src/lib.rs"),
        "pub fn fa() -> u32 { b::fb() }\n",
    )
    .unwrap();
    fs::write(
        cyc_dir.path().join("a/proofs/spec.lean"),
        "theorem t : True := trivial\n#print axioms t\n",
    )
    .unwrap();
    fs::write(
        cyc_dir.path().join("b/Cargo.toml"),
        "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\na = { path = \"../a\" }\n",
    )
    .unwrap();
    fs::write(
        cyc_dir.path().join("b/src/lib.rs"),
        "pub fn fb() -> u32 { a::fa() }\n",
    )
    .unwrap();
    let cyc_out = Command::new(bin_path())
        .current_dir(cyc_dir.path().join("a"))
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "verify",
            "--mode",
            "lightweight",
            "--manifest",
            "Cargo.toml",
            "--spec",
            "proofs/spec.lean",
            "--theorem",
            "t",
        ])
        .output()
        .expect("run cyclic workspace negative");
    assert_eq!(cyc_out.status.code(), Some(1));
    let cyc_rep: Value = serde_json::from_slice(&cyc_out.stdout).unwrap();
    assert_eq!(cyc_rep["passed"], false);
    assert_eq!(cyc_rep["stages"]["extract"]["status"], "failed");
    assert_eq!(
        cyc_rep["structured_diagnostics"][0]["category"],
        "workspace_resolution_error"
    );

    // 6. Nested cfg_attr escape in proofs/build.rs blocked with coverage.enabled = false
    let ncfg_dir = tempdir().unwrap();
    let ncfg_ws = ncfg_dir.path().join("ncfg_crate");
    fs::create_dir_all(ncfg_ws.join("src")).unwrap();
    fs::create_dir_all(ncfg_ws.join("proofs")).unwrap();
    fs::write(ncfg_dir.path().join("outside.inc"), "pub fn emit() {}\n").unwrap();
    fs::write(
        ncfg_ws.join("Cargo.toml"),
        "[package]\nname = \"ncfg_crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\nbuild = \"proofs/build.rs\"\n",
    )
    .unwrap();
    fs::write(ncfg_ws.join("src/lib.rs"), "pub fn f() -> u32 { 1 }\n").unwrap();
    fs::write(
        ncfg_ws.join("proofs/build.rs"),
        "#[cfg_attr(all(), cfg_attr(all(), path = \"../../outside.inc\"))]\nmod settings;\nfn main() { settings::emit(); }\n",
    )
    .unwrap();
    fs::write(
        ncfg_ws.join("proofs/spec.lean"),
        "theorem t : True := trivial\n#print axioms t\n",
    )
    .unwrap();
    fs::write(
        ncfg_ws.join("proofs/formal-contract.toml"),
        "version = 1\nmode = \"critical\"\n[crate]\nmanifest = \"Cargo.toml\"\n[lean]\nruntime_profile = \"minimal_prelude\"\nspecs = [\"proofs/spec.lean\"]\n[coverage]\nenabled = false\n[[theorems]]\nname = \"t\"\nstatement = \"theorem t : True\"\n",
    )
    .unwrap();
    let ncfg_out = Command::new(bin_path())
        .current_dir(&ncfg_ws)
        .args([
            "--tools-dir",
            tools.to_str().unwrap(),
            "verify",
            "--contract",
            "proofs/formal-contract.toml",
        ])
        .output()
        .expect("run nested cfg_attr escape negative");
    assert_eq!(ncfg_out.status.code(), Some(1));
    let ncfg_rep: Value = serde_json::from_slice(&ncfg_out.stdout).unwrap();
    assert_eq!(ncfg_rep["passed"], false);
    assert_eq!(ncfg_rep["stages"]["extract"]["status"], "failed");
    assert_eq!(
        ncfg_rep["structured_diagnostics"][0]["category"],
        "workspace_boundary_escape"
    );
}

#[test]
fn live_g4_controlled_cache_equivalence_invalidation_tamper_and_concurrency() {
    let Some(tools) = live_tools_dir() else {
        return;
    };
    let tmp = tempdir().unwrap();
    let cache_dir = tmp.path().join("g4_cache");
    let ws = tmp.path().join("g4_ws");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(ws.join("proofs")).unwrap();
    fs::write(
        ws.join("Cargo.toml"),
        "[package]\nname = \"g4_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        ws.join("src/lib.rs"),
        "pub fn ready(x: u32, cutoff: u32) -> bool { x >= cutoff }\n",
    )
    .unwrap();
    let good_spec = "open g4_demo\n\ntheorem ready_exact (x cutoff : UInt32) : g4_demo.ready x cutoff = ok (decide (x >= cutoff)) := by\n  simp [g4_demo.ready]\n\n#print axioms ready_exact\n";
    fs::write(ws.join("proofs/Spec.lean"), good_spec).unwrap();
    fs::write(
        ws.join("proofs/formal-contract.toml"),
        "version = 1\nmode = \"critical\"\n\
         [crate]\nmanifest = \"Cargo.toml\"\n\
         [lean]\nruntime_profile = \"minimal_prelude\"\nspecs = [\"proofs/Spec.lean\"]\n\
         [axioms]\nallowed = [\"propext\", \"Classical.choice\", \"Quot.sound\"]\n\
         [coverage]\nenabled = true\nvisibility = \"all\"\n\
         [[theorems]]\nname = \"ready_exact\"\nopen_namespaces = [\"g4_demo\"]\n\
         statement = \"theorem ready_exact (x cutoff : UInt32) : g4_demo.ready x cutoff = ok (decide (x >= cutoff))\"\n\
         [[obligations]]\nfunction = \"g4_demo::ready\"\ntheorems = [\"ready_exact\"]\n",
    )
    .unwrap();

    let run_verify = |cwd: &Path, cdir: &Path| {
        Command::new(bin_path())
            .current_dir(cwd)
            .args([
                "--tools-dir",
                tools.to_str().unwrap(),
                "--cache-dir",
                cdir.to_str().unwrap(),
                "verify",
                "--contract",
                "proofs/formal-contract.toml",
            ])
            .output()
            .expect("run g4 verify")
    };

    // 1. Cold PASS -> Warm PASS exact equivalence
    let cold_out = run_verify(&ws, &cache_dir);
    assert!(
        cold_out.status.success(),
        "cold stderr: {}",
        String::from_utf8_lossy(&cold_out.stderr)
    );
    let cold: Value = serde_json::from_slice(&cold_out.stdout).unwrap();
    assert_eq!(cold["passed"], true);
    assert_eq!(cold["cache"]["enabled"], true);
    assert_eq!(cold["cache"]["verdicts_cached"], false);
    assert_eq!(cold["cache"]["extract"]["status"], "miss");
    assert_eq!(cold["cache"]["extract"]["stored"], true);
    assert_eq!(cold["cache"]["model"]["status"], "miss");
    assert_eq!(cold["cache"]["model"]["stored"], true);

    let warm_out = run_verify(&ws, &cache_dir);
    assert!(
        warm_out.status.success(),
        "warm stderr: {}",
        String::from_utf8_lossy(&warm_out.stderr)
    );
    let warm: Value = serde_json::from_slice(&warm_out.stdout).unwrap();
    assert_eq!(warm["passed"], true);
    assert_eq!(warm["cache"]["extract"]["status"], "hit");
    assert_eq!(warm["cache"]["model"]["status"], "hit");
    assert_eq!(warm["cache"]["verdicts_cached"], false);
    assert_eq!(cold["summary"], warm["summary"]);
    assert_eq!(cold["stages"], warm["stages"]);
    assert_eq!(
        cold["inputs"]["model_lean_sha256"],
        warm["inputs"]["model_lean_sha256"]
    );
    assert_eq!(
        cold["inputs"]["rust_sources_closure_sha256"],
        warm["inputs"]["rust_sources_closure_sha256"]
    );
    assert_eq!(cold["coverage"]["summary"], warm["coverage"]["summary"]);
    assert_eq!(warm["stages"]["lean_kernel"]["status"], "passed");
    assert_eq!(warm["stages"]["nanoda_kernel"]["status"], "passed");

    // 2. Negative equivalence (broken proof): warm run still hits extract+model cache,
    //    NEVER reuses prior PASS verdict, and fails identically on Lean elaboration
    fs::write(
        ws.join("proofs/Spec.lean"),
        "open g4_demo\n\ntheorem ready_exact (x cutoff : UInt32) : g4_demo.ready x cutoff = ok (decide (x >= cutoff)) := by\n  exact False.elim (by simp)\n\n#print axioms ready_exact\n",
    )
    .unwrap();
    let neg_out = run_verify(&ws, &cache_dir);
    assert_eq!(neg_out.status.code(), Some(1));
    let neg: Value = serde_json::from_slice(&neg_out.stdout).unwrap();
    assert_eq!(neg["passed"], false);
    assert_eq!(neg["summary"]["verified_theorems"], 0);
    assert_eq!(neg["cache"]["extract"]["status"], "hit");
    assert_eq!(neg["cache"]["model"]["status"], "hit");
    assert_ne!(
        cold["cache"]["verification_scope_sha256"],
        neg["cache"]["verification_scope_sha256"]
    );
    fs::write(ws.join("proofs/Spec.lean"), good_spec).unwrap();

    // 3. Source change invalidates extract + model cache keys and rejects mutated implementation
    fs::write(
        ws.join("src/lib.rs"),
        "pub fn ready(x: u32, cutoff: u32) -> bool { x > cutoff }\n",
    )
    .unwrap();
    let mut_out = run_verify(&ws, &cache_dir);
    assert_eq!(mut_out.status.code(), Some(1));
    let mut_rep: Value = serde_json::from_slice(&mut_out.stdout).unwrap();
    assert_eq!(mut_rep["passed"], false);
    assert_eq!(mut_rep["cache"]["extract"]["status"], "miss");
    assert_ne!(
        cold["cache"]["extract"]["key_sha256"],
        mut_rep["cache"]["extract"]["key_sha256"]
    );
    assert_ne!(
        cold["cache"]["model"]["key_sha256"],
        mut_rep["cache"]["model"]["key_sha256"]
    );
    fs::write(
        ws.join("src/lib.rs"),
        "pub fn ready(x: u32, cutoff: u32) -> bool { x >= cutoff }\n",
    )
    .unwrap();

    // 4. Tamper Model.olean in cache -> Fail-Closed cache_integrity_error (zero false pass)
    let model_key = cold["cache"]["model"]["key_sha256"].as_str().unwrap();
    let model_olean = cache_dir
        .join("model/v1")
        .join(model_key)
        .join("payload/Model.olean");
    let orig_olean = fs::read(&model_olean).unwrap();
    fs::write(&model_olean, b"CORRUPTED_OLEAN_PAYLOAD").unwrap();
    let tamp_out = run_verify(&ws, &cache_dir);
    assert_eq!(tamp_out.status.code(), Some(1));
    let tamp: Value = serde_json::from_slice(&tamp_out.stdout).unwrap();
    assert_eq!(tamp["passed"], false);
    assert_eq!(tamp["summary"]["verified_theorems"], 0);
    assert_eq!(tamp["cache"]["model"]["status"], "corrupted");
    assert!(tamp["structured_diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["category"] == "cache_integrity_error"));
    fs::write(&model_olean, orig_olean).unwrap();

    // 5. Same-key real multi-process concurrency on a fresh cache directory
    let conc_cache = tmp.path().join("g4_conc_cache");
    let mut children = Vec::new();
    for _ in 0..3 {
        let child = Command::new(bin_path())
            .current_dir(&ws)
            .args([
                "--tools-dir",
                tools.to_str().unwrap(),
                "--cache-dir",
                conc_cache.to_str().unwrap(),
                "verify",
                "--contract",
                "proofs/formal-contract.toml",
            ])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn concurrent verify");
        children.push(child);
    }
    let mut ext_stored_count = 0usize;
    let mut mod_stored_count = 0usize;
    for child in children {
        let out = child.wait_with_output().expect("wait concurrent verify");
        assert!(
            out.status.success(),
            "concurrent child failed (code={:?}):\nstdout={}\nstderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let rep: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(rep["passed"], true);
        assert_eq!(rep["summary"]["verified_theorems"], 1);
        assert_eq!(rep["stages"]["lean_kernel"]["status"], "passed");
        assert_eq!(rep["stages"]["nanoda_kernel"]["status"], "passed");
        if rep["cache"]["extract"]["stored"] == true {
            ext_stored_count += 1;
        }
        if rep["cache"]["model"]["stored"] == true {
            mod_stored_count += 1;
        }
    }
    assert_eq!(
        ext_stored_count, 1,
        "exactly one concurrent worker must publish extract cache"
    );
    assert_eq!(
        mod_stored_count, 1,
        "exactly one concurrent worker must publish model cache"
    );
    for layer in ["extract", "model"] {
        let staging_dir = conc_cache.join(layer).join("v1/.staging");
        if staging_dir.exists() {
            assert_eq!(
                fs::read_dir(&staging_dir).unwrap().count(),
                0,
                "{layer} .staging must have zero leftovers"
            );
        }
    }
    // Follow-up warm read after concurrency must hit BOTH layers
    let conc_warm_out = run_verify(&ws, &conc_cache);
    assert!(conc_warm_out.status.success());
    let conc_warm: Value = serde_json::from_slice(&conc_warm_out.stdout).unwrap();
    assert_eq!(conc_warm["passed"], true);
    assert_eq!(conc_warm["cache"]["extract"]["status"], "hit");
    assert_eq!(conc_warm["cache"]["model"]["status"], "hit");
    assert_eq!(conc_warm["cache"]["verdicts_cached"], false);

    // 6. In-package cache directory (.gp-cache and new/../.gp-cache) must Fail-Close before mkdir
    for rel_bad in [".gp-cache", "new/../.gp-cache"] {
        let bad_out = Command::new(bin_path())
            .current_dir(&ws)
            .args([
                "--tools-dir",
                tools.to_str().unwrap(),
                "--cache-dir",
                rel_bad,
                "verify",
                "--contract",
                "proofs/formal-contract.toml",
            ])
            .output()
            .expect("run in-package cache negative");
        assert_eq!(bad_out.status.code(), Some(1));
        let bad_rep: Value = serde_json::from_slice(&bad_out.stdout).unwrap();
        assert_eq!(bad_rep["passed"], false);
        assert_eq!(bad_rep["summary"]["verified_theorems"], 0);
        assert!(bad_rep["structured_diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["category"] == "cache_integrity_error"));
    }
    assert!(!ws.join(".gp-cache").exists());
    assert!(!ws.join("new").exists());

    // 7. minimal_prelude with explicit --runtime-bundle must reject parent/same/child overlap before mkdir
    let bundles_dir = tmp.path().join("bundles");
    let mock_rt = bundles_dir.join("frozen_rt");
    fs::create_dir_all(&mock_rt).unwrap();
    let mock_child = mock_rt.join("sub_cache");
    for overlap_dir in [&bundles_dir, &mock_rt, &mock_child] {
        let ov_out = Command::new(bin_path())
            .current_dir(&ws)
            .args([
                "--tools-dir",
                tools.to_str().unwrap(),
                "--runtime-bundle",
                mock_rt.to_str().unwrap(),
                "--cache-dir",
                overlap_dir.to_str().unwrap(),
                "verify",
                "--contract",
                "proofs/formal-contract.toml",
            ])
            .output()
            .expect("run minimal_prelude runtime bundle overlap negative");
        assert_eq!(ov_out.status.code(), Some(1));
        let ov_rep: Value = serde_json::from_slice(&ov_out.stdout).unwrap();
        assert_eq!(ov_rep["passed"], false);
        assert_eq!(ov_rep["summary"]["verified_theorems"], 0);
        assert!(ov_rep["structured_diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["category"] == "cache_integrity_error"
                && d["message"]
                    .as_str()
                    .unwrap_or("")
                    .contains("overlaps with")));
    }
    assert!(!mock_child.exists());
}
