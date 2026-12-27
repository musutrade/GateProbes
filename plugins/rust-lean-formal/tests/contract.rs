#![forbid(unsafe_code)]

use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use tempfile::tempdir;

fn bin_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_gateprobes-rust-lean"))
}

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
