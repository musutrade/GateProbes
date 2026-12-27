use crate::cli::ScaffoldArgs;
use crate::extract::DEFAULT_PRELUDE;
use anyhow::{bail, Context, Result};
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};

pub const AUDIT_TOML_TEMPLATE: &str = r####"version = 2

[engine]
ignore_filename = ".auditignore"
json_report_filename = "review_context.json"
markdown_report_filename = "review_context.md"
markdown_max_bytes = 4096
markdown_occurrences_per_rule = 5

[engine.comment_syntax.rs]
line = ["//"]
block = [{ start = "/*", end = "*/", nested = true }]
strings = [
  { start = 'r###"', end = '"###' },
  { start = 'r##"', end = '"##' },
  { start = 'r#"', end = '"#' },
  { start = 'r"', end = '"' },
  { start = '"', end = '"', escape = '\' },
]

[engine.comment_syntax.lean]
line = ["--"]
block = [{ start = "/-", end = "-/", nested = true }]
strings = [
  { start = '"', end = '"', escape = '\' },
]

[paths]
exclude = ["target", ".git", ".harness-gate/reports"]

[[hard_rules]]
name = "Formally verified Rust core forbids unsafe blocks"
severity = "blocker"
paths = ["src"]
extensions = ["rs"]
patterns = ['\bunsafe\b']
allowlist = []
exclude_patterns = []

[[hard_rules]]
name = "Lean specifications forbid sorry, admit, custom axioms, and native_decide"
severity = "blocker"
paths = ["proofs"]
extensions = ["lean"]
patterns = ['\b(?:sorry|admit|axiom|native_decide)\b']
allowlist = []
exclude_patterns = []
"####;

#[derive(Debug, Clone, Serialize)]
pub struct ScaffoldReport {
    pub schema: String,
    pub project_root: String,
    pub crate_namespace: String,
    pub written: Vec<String>,
    pub skipped: Vec<String>,
}

pub fn run_scaffold(args: &ScaffoldArgs) -> Result<ScaffoldReport> {
    let root = fs::canonicalize(&args.project_root).unwrap_or_else(|_| args.project_root.clone());
    fs::create_dir_all(root.join("proofs"))?;
    fs::create_dir_all(root.join(".harness-gate"))?;

    let crate_ns = resolve_crate_namespace(&root, args.crate_name.as_deref())?;
    let mut written = Vec::new();
    let mut skipped = Vec::new();

    write_if_allowed(
        &root.join("proofs/Prelude.lean"),
        DEFAULT_PRELUDE,
        args.force,
        &root,
        &mut written,
        &mut skipped,
    )?;
    write_if_allowed(
        &root.join("proofs/Spec.lean"),
        &render_starter_spec(&crate_ns),
        args.force,
        &root,
        &mut written,
        &mut skipped,
    )?;
    write_if_allowed(
        &root.join(".harness-gate/lean-formal.toml"),
        &render_formal_config(),
        args.force,
        &root,
        &mut written,
        &mut skipped,
    )?;

    if !args.skip_audit {
        write_audit_if_applicable(&root, args.force, &mut written, &mut skipped)?;
    }

    Ok(ScaffoldReport {
        schema: "gateprobes-rust-lean-scaffold/v1".to_string(),
        project_root: root.display().to_string(),
        crate_namespace: crate_ns,
        written,
        skipped,
    })
}

fn resolve_crate_namespace(root: &Path, explicit: Option<&str>) -> Result<String> {
    if let Some(name) = explicit {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            bail!("--crate-name cannot be empty");
        }
        return Ok(trimmed.replace('-', "_"));
    }
    let manifest = root.join("Cargo.toml");
    if manifest.is_file() {
        let raw = fs::read_to_string(&manifest)?;
        let val: toml::Value = toml::from_str(&raw)?;
        if let Some(name) = val
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(toml::Value::as_str)
        {
            return Ok(name.replace('-', "_"));
        }
    }
    Ok("verified_crate".to_string())
}

fn render_starter_spec(crate_ns: &str) -> String {
    format!(
        "-- Starter Lean 4 specification for `{crate_ns}`.\n\
         -- Replace this example with theorems about your extracted `{crate_ns}.*` functions\n\
         -- and include `#print axioms <theorem_name>` for every theorem to be verified.\n\
         \n\
         theorem starter_identity (x : UInt32) : x = x := rfl\n\
         \n\
         #print axioms starter_identity\n"
    )
}

fn render_formal_config() -> String {
    r#"# Starter onboarding mode (`lightweight`) only.
# For production enforcement, create a sorry-free `proofs/formal-contract.toml`
# (`mode = "strict"` or `"critical"`) and replace `starter_identity` with real
# theorems and function obligations.
version = 1
mode = "lightweight"

[crate]
manifest = "Cargo.toml"

[lean]
prelude = "proofs/Prelude.lean"
specs = ["proofs/Spec.lean"]

[axioms]
allowed = ["propext", "Classical.choice", "Quot.sound"]

[theorems]
# Leave empty to auto-discover every `#print axioms <name>` in `lean.specs`,
# or pin an explicit list of required theorem names.
required = []
"#
    .to_string()
}

fn write_if_allowed(
    path: &Path,
    content: &str,
    force: bool,
    root: &Path,
    written: &mut Vec<String>,
    skipped: &mut Vec<String>,
) -> Result<()> {
    let rel = relative_display(path, root);
    if path.exists() && !force {
        skipped.push(rel);
        return Ok(());
    }
    fs::write(path, content).with_context(|| format!("failed to write {}", path.display()))?;
    written.push(rel);
    Ok(())
}

fn write_audit_if_applicable(
    root: &Path,
    force: bool,
    written: &mut Vec<String>,
    skipped: &mut Vec<String>,
) -> Result<()> {
    let audit_path = root.join(".harness-gate/audit.toml");
    let can_replace = force || !audit_path.exists() || is_empty_default_audit(&audit_path);
    write_if_allowed(
        &audit_path,
        AUDIT_TOML_TEMPLATE,
        can_replace,
        root,
        written,
        skipped,
    )
}

fn is_empty_default_audit(path: &Path) -> bool {
    fs::read_to_string(path)
        .map(|text| {
            !text.contains("[[hard_rules]]") && !text.contains("[engine.comment_syntax.lean]")
        })
        .unwrap_or(false)
}

fn relative_display(path: &Path, root: &Path) -> String {
    let rel: PathBuf = path.strip_prefix(root).unwrap_or(path).to_path_buf();
    rel.to_string_lossy().replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn scaffolds_files_and_upgrades_empty_audit_toml() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"my-kernel\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::create_dir_all(dir.path().join(".harness-gate")).unwrap();
        fs::write(
            dir.path().join(".harness-gate/audit.toml"),
            "version = 2\n[paths]\nexclude = [\"target\"]\n",
        )
        .unwrap();

        let report = run_scaffold(&ScaffoldArgs {
            project_root: dir.path().to_path_buf(),
            crate_name: None,
            force: false,
            skip_audit: false,
        })
        .unwrap();

        assert_eq!(report.crate_namespace, "my_kernel");
        assert!(report.written.contains(&"proofs/Prelude.lean".to_string()));
        assert!(report.written.contains(&"proofs/Spec.lean".to_string()));
        assert!(report
            .written
            .contains(&".harness-gate/lean-formal.toml".to_string()));
        assert!(report
            .written
            .contains(&".harness-gate/audit.toml".to_string()));

        let audit = fs::read_to_string(dir.path().join(".harness-gate/audit.toml")).unwrap();
        assert!(audit.contains("[engine.comment_syntax.lean]"));
        assert!(audit.contains("native_decide"));
    }
}
