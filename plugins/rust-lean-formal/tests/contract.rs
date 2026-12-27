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
