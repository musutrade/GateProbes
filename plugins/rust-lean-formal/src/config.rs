use crate::axioms::{validate_allowlist, DEFAULT_ALLOWED_AXIOMS};
use crate::cli::VerifyArgs;
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

pub const DEFAULT_CONFIG_REL: &str = ".harness-gate/lean-formal.toml";
pub const DEFAULT_HAX_TIMEOUT_SECS: u64 = 180;
pub const DEFAULT_LEAN_TIMEOUT_SECS: u64 = 120;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default, rename = "crate")]
    pub crate_cfg: CrateConfig,
    #[serde(default)]
    pub lean: LeanConfig,
    #[serde(default)]
    pub axioms: AxiomsConfig,
    #[serde(default)]
    pub theorems: TheoremsConfig,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrateConfig {
    pub manifest: Option<PathBuf>,
    pub package: Option<String>,
    pub include_namespaces: Option<String>,
    pub charon_args: Option<String>,
    pub aeneas_args: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeanConfig {
    pub prelude: Option<PathBuf>,
    pub spec: Option<PathBuf>,
    #[serde(default)]
    pub specs: Vec<PathBuf>,
    #[serde(default)]
    pub keep_trait_impls: bool,
    #[serde(default)]
    pub extract_defs: Vec<String>,
    pub hax_timeout_secs: Option<u64>,
    pub lean_timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AxiomsConfig {
    pub allowed: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TheoremsConfig {
    #[serde(default)]
    pub required: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ResolvedVerifyConfig {
    pub base_dir: PathBuf,
    pub manifest: PathBuf,
    pub package: Option<String>,
    pub include_namespaces: Option<String>,
    pub charon_args: Option<String>,
    pub aeneas_args: Option<String>,
    pub prelude: Option<PathBuf>,
    pub specs: Vec<PathBuf>,
    pub required_theorems: Vec<String>,
    pub allowed_axioms: BTreeSet<String>,
    pub keep_trait_impls: bool,
    pub extract_defs: Vec<String>,
    pub hax_timeout_secs: u64,
    pub lean_timeout_secs: u64,
}

fn default_version() -> u32 {
    1
}

pub fn resolve_verify_config(args: &VerifyArgs, cwd: &Path) -> Result<ResolvedVerifyConfig> {
    let (file_cfg, base_dir) = load_optional_config(args, cwd)?;
    let manifest = resolve_manifest(&args.manifest, &file_cfg.crate_cfg.manifest, &base_dir, cwd);
    let prelude = resolve_optional_path(&args.prelude, &file_cfg.lean.prelude, &base_dir, cwd);
    let specs = resolve_specs(&args.specs, &file_cfg.lean, &base_dir, cwd)?;
    let allowed_axioms = resolve_allowed_axioms(&args.allow_axioms, &file_cfg.axioms.allowed)?;
    let required_theorems = resolve_required_theorems(&args.theorems, &file_cfg.theorems.required);
    let extract_defs = if args.extract_defs.is_empty() {
        file_cfg.lean.extract_defs
    } else {
        args.extract_defs.clone()
    };

    Ok(ResolvedVerifyConfig {
        base_dir,
        manifest,
        package: args.package.clone().or(file_cfg.crate_cfg.package),
        include_namespaces: args
            .include_namespaces
            .clone()
            .or(file_cfg.crate_cfg.include_namespaces),
        charon_args: args.charon_args.clone().or(file_cfg.crate_cfg.charon_args),
        aeneas_args: args.aeneas_args.clone().or(file_cfg.crate_cfg.aeneas_args),
        prelude,
        specs,
        required_theorems,
        allowed_axioms,
        keep_trait_impls: args.keep_trait_impls || file_cfg.lean.keep_trait_impls,
        extract_defs,
        hax_timeout_secs: args
            .hax_timeout_secs
            .or(file_cfg.lean.hax_timeout_secs)
            .unwrap_or(DEFAULT_HAX_TIMEOUT_SECS),
        lean_timeout_secs: args
            .lean_timeout_secs
            .or(file_cfg.lean.lean_timeout_secs)
            .unwrap_or(DEFAULT_LEAN_TIMEOUT_SECS),
    })
}

fn load_optional_config(args: &VerifyArgs, cwd: &Path) -> Result<(FileConfig, PathBuf)> {
    let config_path = match &args.config {
        Some(path) => Some(resolve_relative(cwd, path)),
        None => {
            let candidate = cwd.join(DEFAULT_CONFIG_REL);
            if candidate.is_file() && args.specs.is_empty() && args.manifest.is_none() {
                Some(candidate)
            } else {
                None
            }
        }
    };
    let Some(path) = config_path else {
        return Ok((FileConfig::default(), cwd.to_path_buf()));
    };
    let raw = fs::read_to_string(&path)
        .with_context(|| format!("failed to read config file {}", path.display()))?;
    let parsed: FileConfig = toml::from_str(&raw)
        .with_context(|| format!("failed to parse TOML config {}", path.display()))?;
    if parsed.version != 1 {
        bail!(
            "unsupported lean-formal config version {} in {} (expected 1)",
            parsed.version,
            path.display()
        );
    }
    let base_dir = infer_project_root(&path);
    Ok((parsed, base_dir))
}

fn infer_project_root(config_path: &Path) -> PathBuf {
    let parent = config_path.parent().unwrap_or_else(|| Path::new("."));
    if parent.file_name().and_then(|n| n.to_str()) == Some(".harness-gate") {
        parent.parent().unwrap_or(parent).to_path_buf()
    } else {
        parent.to_path_buf()
    }
}

fn resolve_relative(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

fn resolve_manifest(
    cli: &Option<PathBuf>,
    cfg: &Option<PathBuf>,
    base_dir: &Path,
    cwd: &Path,
) -> PathBuf {
    if let Some(path) = cli {
        resolve_relative(cwd, path)
    } else if let Some(path) = cfg {
        resolve_relative(base_dir, path)
    } else {
        base_dir.join("Cargo.toml")
    }
}

fn resolve_optional_path(
    cli: &Option<PathBuf>,
    cfg: &Option<PathBuf>,
    base_dir: &Path,
    cwd: &Path,
) -> Option<PathBuf> {
    if let Some(path) = cli {
        Some(resolve_relative(cwd, path))
    } else {
        cfg.as_ref().map(|path| resolve_relative(base_dir, path))
    }
}

fn resolve_specs(
    cli_specs: &[PathBuf],
    lean_cfg: &LeanConfig,
    base_dir: &Path,
    cwd: &Path,
) -> Result<Vec<PathBuf>> {
    if !cli_specs.is_empty() {
        return Ok(cli_specs.iter().map(|p| resolve_relative(cwd, p)).collect());
    }
    let mut specs = Vec::new();
    if let Some(single) = &lean_cfg.spec {
        specs.push(resolve_relative(base_dir, single));
    }
    for path in &lean_cfg.specs {
        specs.push(resolve_relative(base_dir, path));
    }
    if specs.is_empty() {
        bail!("no Lean specification files configured (pass --spec or set lean.specs in config)");
    }
    Ok(specs)
}

fn resolve_allowed_axioms(cli: &[String], cfg: &Option<Vec<String>>) -> Result<BTreeSet<String>> {
    let raw: Vec<String> = if !cli.is_empty() {
        cli.to_vec()
    } else if let Some(list) = cfg {
        list.clone()
    } else {
        DEFAULT_ALLOWED_AXIOMS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    };
    validate_allowlist(&raw)
}

fn resolve_required_theorems(cli: &[String], cfg: &[String]) -> Vec<String> {
    if !cli.is_empty() {
        cli.to_vec()
    } else {
        cfg.to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn empty_args() -> VerifyArgs {
        VerifyArgs {
            config: None,
            manifest: None,
            package: None,
            include_namespaces: None,
            charon_args: None,
            aeneas_args: None,
            prelude: None,
            specs: Vec::new(),
            theorems: Vec::new(),
            allow_axioms: Vec::new(),
            keep_trait_impls: false,
            extract_defs: Vec::new(),
            hax_timeout_secs: None,
            lean_timeout_secs: None,
        }
    }

    #[test]
    fn loads_toml_config_and_infers_project_root() {
        let dir = tempdir().unwrap();
        let hg = dir.path().join(".harness-gate");
        fs::create_dir_all(&hg).unwrap();
        fs::write(
            hg.join("lean-formal.toml"),
            r#"
version = 1

[crate]
manifest = "crates/kernel/Cargo.toml"
package = "kernel"

[lean]
prelude = "proofs/Prelude.lean"
specs = ["proofs/Spec.lean"]

[theorems]
required = ["thm_a"]
"#,
        )
        .unwrap();

        let resolved = resolve_verify_config(&empty_args(), dir.path()).unwrap();
        assert_eq!(
            resolved.manifest,
            dir.path().join("crates/kernel/Cargo.toml")
        );
        assert_eq!(resolved.package.as_deref(), Some("kernel"));
        assert_eq!(
            resolved.prelude,
            Some(dir.path().join("proofs/Prelude.lean"))
        );
        assert_eq!(resolved.specs, vec![dir.path().join("proofs/Spec.lean")]);
        assert_eq!(resolved.required_theorems, vec!["thm_a"]);
        assert!(resolved.allowed_axioms.contains("propext"));
    }

    #[test]
    fn rejects_forbidden_axiom_in_config_allowlist() {
        let dir = tempdir().unwrap();
        let cfg = dir.path().join("lean-formal.toml");
        fs::write(
            &cfg,
            r#"
version = 1
[lean]
specs = ["proofs/Spec.lean"]
[axioms]
allowed = ["propext", "sorryAx"]
"#,
        )
        .unwrap();

        let mut args = empty_args();
        args.config = Some(cfg);
        let err = resolve_verify_config(&args, dir.path()).unwrap_err();
        assert!(err.to_string().contains("sorryAx"));
    }

    #[test]
    fn rejects_missing_specs() {
        let dir = tempdir().unwrap();
        let err = resolve_verify_config(&empty_args(), dir.path()).unwrap_err();
        assert!(err.to_string().contains("no Lean specification files"));
    }
}
