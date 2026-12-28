#![forbid(unsafe_code)]

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::tempdir;

fn bin_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_gateprobes-rust-lean"))
}

fn live_tools_dir() -> Option<PathBuf> {
    if let Ok(env_dir) = std::env::var("RUST_LEAN_TOOLS_DIR") {
        let p = PathBuf::from(env_dir);
        if p.join("cargo-hax").is_file() {
            return Some(p);
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let candidate = PathBuf::from(home).join(".cache/rust-lean-probe-OVxI");
        if candidate.join("cargo-hax").is_file() {
            return Some(candidate);
        }
    }
    None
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
    assert_eq!(report["tools"].as_array().unwrap().len(), 4);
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
    assert_eq!(report["summary"]["verified_theorems"], 0);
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
    assert_eq!(rep_spoof["passed"], false);
    assert_eq!(rep_spoof["coverage"]["summary"]["ungrounded_mappings"], 1);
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
    let case = gateprobes_rust_lean::corpus::find_corpus_case("option_exact").unwrap();
    let proj = tempdir().unwrap();
    gateprobes_rust_lean::corpus::materialize_corpus_case(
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
}

#[test]
fn verify_rejects_unreviewed_opaque_and_axiom_in_solution() {
    let Some(tools) = live_tools_dir() else {
        return;
    };
    let dir = tempdir().unwrap();
    let bad_spec = format!("{GOOD_PROBE_SPEC}\nopaque hidden_hole : UInt32\n");
    write_strict_probe_project(dir.path(), "critical", GOOD_PROBE_RS, &bad_spec);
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
        .expect("run opaque rejection test");
    assert!(!out.status.success());
    let rep: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(rep["passed"], false);
    assert_eq!(rep["summary"]["verified_theorems"], 0);
    assert!(rep["structured_diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["category"] == "forbidden_construct" && d["symbol"] == "opaque"));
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
    let mmdd = gateprobes_rust_lean::corpus::find_corpus_case("scalar_in_mmdd_window").unwrap();
    let pos_dir = tempdir().unwrap();
    gateprobes_rust_lean::corpus::materialize_corpus_case(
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
    gateprobes_rust_lean::corpus::materialize_corpus_case(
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
    let float_case =
        gateprobes_rust_lean::corpus::find_corpus_case("float_valid_quote_observed_trading")
            .unwrap();
    let flt_dir = tempdir().unwrap();
    gateprobes_rust_lean::corpus::materialize_corpus_case(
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
    let opt_case = gateprobes_rust_lean::corpus::find_corpus_case("option_exact").unwrap();
    let opt_dir = tempdir().unwrap();
    gateprobes_rust_lean::corpus::materialize_corpus_case(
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
    use gateprobes_rust_lean::cli::ToolchainArgs;
    use gateprobes_rust_lean::runtime::{
        inspect_and_probe_runtime, sha256_bytes, stage_runtime_packages_for_comparator,
        HostToolVersions, ResolvedRuntimeConfig, RuntimeProfile,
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
    // (pure format/tamper/staging test; NOT a stand-in for Aeneas/CoreModels).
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

    // 1. Clean bundle passes verification, symbol probe, and read-only comparator staging
    let ok_insp = inspect_and_probe_runtime(
        &cfg,
        tc.lean.as_deref(),
        &tc.env,
        Some(&tools),
        &host_versions,
    );
    assert!(
        ok_insp.report.healthy,
        "expected healthy v1 bundle, errors={:?}",
        ok_insp.report.errors
    );
    assert_eq!(ok_insp.report.verified_file_count, Some(2));
    assert_eq!(
        ok_insp.report.probed_modules.get("TestFrozenMod"),
        Some(&true)
    );
    assert_eq!(
        ok_insp.report.probed_symbols.get("testFrozenConst"),
        Some(&true)
    );

    let judge_dir = work.path().join("judge_stage");
    let staged = stage_runtime_packages_for_comparator(&ok_insp, &judge_dir).unwrap();
    assert_eq!(staged.len(), 1);
    assert_eq!(staged[0].name, "frozen_runtime");
    assert!(judge_dir
        .join(".lake/packages/frozen_runtime/.lake/build/lib/lean/TestFrozenMod.olean")
        .is_file());

    // 2. Unregistered extra file rejected
    fs::write(bundle_dir.join("lib/lean/Unregistered.olean"), b"evil").unwrap();
    let extra_insp = inspect_and_probe_runtime(
        &cfg,
        tc.lean.as_deref(),
        &tc.env,
        Some(&tools),
        &host_versions,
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
            &tc.env,
            Some(&tools),
            &host_versions,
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
        &tc.env,
        Some(&tools),
        &host_versions,
    );
    assert!(!tamper_insp.report.healthy);
    assert!(tamper_insp
        .report
        .errors
        .iter()
        .any(|e| e.contains("tampered runtime file")));
    fs::write(bundle_dir.join("manifests/lake-manifest.json"), man_bytes).unwrap();

    // 5. Missing symbol rejected even when module loads
    let mut missing_sym_cfg = cfg.clone();
    missing_sym_cfg.required_symbols = vec!["nonexistentSymbolXYZ".to_string()];
    let sym_fail = inspect_and_probe_runtime(
        &missing_sym_cfg,
        tc.lean.as_deref(),
        &tc.env,
        Some(&tools),
        &host_versions,
    );
    assert!(!sym_fail.report.healthy);
    assert_ne!(sym_fail.report.import_probe_exit_code, Some(0));

    // 6. Pinned manifest_sha256 mismatch rejected
    let mut bad_pin = cfg.clone();
    bad_pin.pinned_manifest_sha256 = Some("0".repeat(64));
    let pin_fail = inspect_and_probe_runtime(
        &bad_pin,
        tc.lean.as_deref(),
        &tc.env,
        Some(&tools),
        &host_versions,
    );
    assert!(!pin_fail.report.healthy);
    assert!(pin_fail
        .report
        .errors
        .iter()
        .any(|e| e.contains("manifest_sha256 mismatch")));

    // 7. Host lean version mismatch rejected
    let bad_host = HostToolVersions {
        lean_version: Some("Lean (version 4.99.0)"),
        lake_version: host_versions.lake_version,
    };
    let ver_fail =
        inspect_and_probe_runtime(&cfg, tc.lean.as_deref(), &tc.env, Some(&tools), &bad_host);
    assert!(!ver_fail.report.healthy);
    assert!(ver_fail
        .report
        .errors
        .iter()
        .any(|e| e.contains("requires `lean` version")));
}
