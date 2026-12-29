use crate::axioms::{validate_allowlist, DEFAULT_ALLOWED_AXIOMS};
use crate::cli::{VerificationMode, VerifyArgs};
use crate::contract::{load_formal_contract, ResolvedContract};
use crate::runtime::{
    resolve_runtime_config, ResolvedRuntimeConfig, RuntimeConfig, RuntimeProfile,
};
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
    pub mode: Option<VerificationMode>,
    pub contract: Option<PathBuf>,
    #[serde(default, rename = "crate")]
    pub crate_cfg: CrateConfig,
    #[serde(default)]
    pub lean: LeanConfig,
    #[serde(default)]
    pub runtime: RuntimeConfig,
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
    #[serde(default)]
    pub features: Vec<String>,
    #[serde(default)]
    pub no_default_features: bool,
    #[serde(default)]
    pub cfg: Vec<String>,
    #[serde(default)]
    pub require_lockfile: bool,
    pub include_namespaces: Option<String>,
    pub charon_args: Option<String>,
    pub aeneas_args: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeanConfig {
    pub runtime_profile: Option<RuntimeProfile>,
    pub prelude: Option<PathBuf>,
    #[serde(default)]
    pub helpers: Vec<PathBuf>,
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
    pub mode: VerificationMode,
    pub base_dir: PathBuf,
    pub manifest: PathBuf,
    pub package: Option<String>,
    pub features: Vec<String>,
    pub no_default_features: bool,
    pub cfg: Vec<String>,
    pub require_lockfile: bool,
    pub include_namespaces: Option<String>,
    pub charon_args: Option<String>,
    pub aeneas_args: Option<String>,
    pub prelude: Option<PathBuf>,
    pub helpers: Vec<PathBuf>,
    pub specs: Vec<PathBuf>,
    pub required_theorems: Vec<String>,
    pub allowed_axioms: BTreeSet<String>,
    pub keep_trait_impls: bool,
    pub extract_defs: Vec<String>,
    pub hax_timeout_secs: u64,
    pub lean_timeout_secs: u64,
    pub runtime: ResolvedRuntimeConfig,
    pub contract: Option<ResolvedContract>,
    pub baseline_contract: Option<ResolvedContract>,
    pub require_baseline: bool,
    pub candidate_config_error: Option<String>,
}

fn default_version() -> u32 {
    1
}

pub fn resolve_verify_config(args: &VerifyArgs, cwd: &Path) -> Result<ResolvedVerifyConfig> {
    let baseline_contract = match &args.baseline_contract {
        Some(path) => Some(load_formal_contract(&resolve_relative(cwd, path))?),
        None => None,
    };

    let (file_cfg, base_dir, missing_config_err) =
        load_optional_config(args, cwd, baseline_contract.is_some())?;
    let contract_path = resolve_contract_path(args, &file_cfg, &base_dir, cwd);

    if let Some(c_path) = contract_path {
        if !c_path.is_file() && baseline_contract.is_some() {
            return Ok(missing_candidate_for_baseline(
                args,
                &base_dir,
                baseline_contract,
                format!(
                    "candidate formal contract not found at {}",
                    c_path.display()
                ),
            ));
        }
        let contract = load_formal_contract(&c_path)?;
        return build_config_from_contract(args, contract, baseline_contract);
    }

    if let Some(err_msg) = missing_config_err {
        return Ok(missing_candidate_for_baseline(
            args,
            &base_dir,
            baseline_contract,
            err_msg,
        ));
    }

    let mode = args
        .mode
        .or(file_cfg.mode)
        .unwrap_or(VerificationMode::Lightweight);
    if mode.is_strict_or_higher() {
        bail!(
            "`--mode {mode}` requires a protected formal contract (`--contract <path>` or `contract = \"...\"` in lean-formal.toml)"
        );
    }

    build_lightweight_config(args, file_cfg, base_dir, mode, baseline_contract)
}

fn build_config_from_contract(
    args: &VerifyArgs,
    contract: ResolvedContract,
    baseline_contract: Option<ResolvedContract>,
) -> Result<ResolvedVerifyConfig> {
    let mode = args.mode.unwrap_or(contract.mode);
    let specs = if args.specs.is_empty() {
        contract.specs.clone()
    } else {
        args.specs
            .iter()
            .map(|p| resolve_relative(&contract.base_dir, p))
            .collect()
    };
    let required_theorems = contract.theorems.iter().map(|t| t.name.clone()).collect();
    let helpers = contract
        .helpers
        .iter()
        .map(|h| h.abs_path.clone())
        .collect();
    let prelude = contract.prelude.as_ref().map(|p| p.abs_path.clone());
    let mut runtime = contract.runtime.clone();
    if let Some(cli_prof) = args.runtime_profile {
        runtime.profile = cli_prof;
    }
    let features = if args.features.is_empty() {
        contract.features.clone()
    } else {
        args.features.clone()
    };
    let no_default_features = args.no_default_features || contract.no_default_features;
    let cfg = if args.cfgs.is_empty() {
        contract.cfg.clone()
    } else {
        args.cfgs.clone()
    };
    let require_lockfile = args.require_lockfile || contract.require_lockfile;

    Ok(ResolvedVerifyConfig {
        mode,
        base_dir: contract.base_dir.clone(),
        manifest: contract.manifest.clone(),
        package: contract.package.clone(),
        features,
        no_default_features,
        cfg,
        require_lockfile,
        include_namespaces: contract.include_namespaces.clone(),
        charon_args: contract.charon_args.clone(),
        aeneas_args: contract.aeneas_args.clone(),
        prelude,
        helpers,
        specs,
        required_theorems,
        allowed_axioms: contract.allowed_axioms.clone(),
        keep_trait_impls: contract.keep_trait_impls,
        extract_defs: contract.extract_defs.clone(),
        hax_timeout_secs: args.hax_timeout_secs.unwrap_or(contract.hax_timeout_secs),
        lean_timeout_secs: args.lean_timeout_secs.unwrap_or(contract.lean_timeout_secs),
        runtime,
        contract: Some(contract),
        baseline_contract,
        require_baseline: args.require_baseline,
        candidate_config_error: None,
    })
}

fn build_lightweight_config(
    args: &VerifyArgs,
    file_cfg: FileConfig,
    base_dir: PathBuf,
    mode: VerificationMode,
    baseline_contract: Option<ResolvedContract>,
) -> Result<ResolvedVerifyConfig> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| base_dir.clone());
    let manifest = resolve_manifest(
        &args.manifest,
        &file_cfg.crate_cfg.manifest,
        &base_dir,
        &cwd,
    );
    let prelude = resolve_optional_path(&args.prelude, &file_cfg.lean.prelude, &base_dir, &cwd);
    let helpers = resolve_helpers(&args.helpers, &file_cfg.lean.helpers, &base_dir, &cwd);
    let specs = resolve_specs(&args.specs, &file_cfg.lean, &base_dir, &cwd)?;
    let allowed_axioms = resolve_allowed_axioms(&args.allow_axioms, &file_cfg.axioms.allowed)?;
    let required_theorems = resolve_required_theorems(&args.theorems, &file_cfg.theorems.required);
    let extract_defs = if args.extract_defs.is_empty() {
        file_cfg.lean.extract_defs
    } else {
        args.extract_defs.clone()
    };

    let runtime = resolve_runtime_config(
        &base_dir,
        file_cfg.lean.runtime_profile,
        &file_cfg.runtime,
        args.runtime_profile,
        None,
    )?;

    let features = if args.features.is_empty() {
        file_cfg.crate_cfg.features
    } else {
        args.features.clone()
    };
    let no_default_features = args.no_default_features || file_cfg.crate_cfg.no_default_features;
    let cfg = if args.cfgs.is_empty() {
        file_cfg.crate_cfg.cfg
    } else {
        args.cfgs.clone()
    };
    let require_lockfile = args.require_lockfile || file_cfg.crate_cfg.require_lockfile;

    Ok(ResolvedVerifyConfig {
        mode,
        base_dir,
        manifest,
        package: args.package.clone().or(file_cfg.crate_cfg.package),
        features,
        no_default_features,
        cfg,
        require_lockfile,
        include_namespaces: args
            .include_namespaces
            .clone()
            .or(file_cfg.crate_cfg.include_namespaces),
        charon_args: args.charon_args.clone().or(file_cfg.crate_cfg.charon_args),
        aeneas_args: args.aeneas_args.clone().or(file_cfg.crate_cfg.aeneas_args),
        prelude,
        helpers,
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
        runtime,
        contract: None,
        baseline_contract,
        require_baseline: args.require_baseline,
        candidate_config_error: None,
    })
}

fn missing_candidate_for_baseline(
    args: &VerifyArgs,
    base_dir: &Path,
    baseline_contract: Option<ResolvedContract>,
    reason: String,
) -> ResolvedVerifyConfig {
    let manifest = baseline_contract
        .as_ref()
        .map(|b| b.manifest.clone())
        .unwrap_or_else(|| base_dir.join("Cargo.toml"));
    let allowed_axioms = baseline_contract
        .as_ref()
        .map(|b| b.allowed_axioms.clone())
        .unwrap_or_default();
    ResolvedVerifyConfig {
        mode: args.mode.unwrap_or(VerificationMode::Lightweight),
        base_dir: base_dir.to_path_buf(),
        manifest,
        package: args.package.clone(),
        features: args.features.clone(),
        no_default_features: args.no_default_features,
        cfg: args.cfgs.clone(),
        require_lockfile: args.require_lockfile,
        include_namespaces: None,
        charon_args: None,
        aeneas_args: None,
        prelude: None,
        helpers: Vec::new(),
        specs: Vec::new(),
        required_theorems: Vec::new(),
        allowed_axioms,
        keep_trait_impls: false,
        extract_defs: Vec::new(),
        hax_timeout_secs: DEFAULT_HAX_TIMEOUT_SECS,
        lean_timeout_secs: DEFAULT_LEAN_TIMEOUT_SECS,
        runtime: ResolvedRuntimeConfig::for_profile(args.runtime_profile.unwrap_or_default()),
        contract: None,
        baseline_contract,
        require_baseline: args.require_baseline,
        candidate_config_error: Some(reason),
    }
}

fn resolve_contract_path(
    args: &VerifyArgs,
    file_cfg: &FileConfig,
    base_dir: &Path,
    cwd: &Path,
) -> Option<PathBuf> {
    if let Some(cli_path) = &args.contract {
        Some(resolve_relative(cwd, cli_path))
    } else {
        file_cfg
            .contract
            .as_ref()
            .map(|p| resolve_relative(base_dir, p))
    }
}

fn load_optional_config(
    args: &VerifyArgs,
    cwd: &Path,
    has_baseline: bool,
) -> Result<(FileConfig, PathBuf, Option<String>)> {
    let config_path = match &args.config {
        Some(path) => Some(resolve_relative(cwd, path)),
        None => {
            let candidate = cwd.join(DEFAULT_CONFIG_REL);
            if candidate.is_file()
                && args.specs.is_empty()
                && args.manifest.is_none()
                && args.contract.is_none()
            {
                Some(candidate)
            } else {
                None
            }
        }
    };
    let Some(path) = config_path else {
        return Ok((FileConfig::default(), cwd.to_path_buf(), None));
    };
    if !path.is_file() && has_baseline {
        return Ok((
            FileConfig::default(),
            cwd.to_path_buf(),
            Some(format!(
                "candidate lean-formal config deleted or missing at {}",
                path.display()
            )),
        ));
    }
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
    Ok((parsed, base_dir, None))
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

fn resolve_helpers(cli: &[PathBuf], cfg: &[PathBuf], base_dir: &Path, cwd: &Path) -> Vec<PathBuf> {
    if !cli.is_empty() {
        return cli.iter().map(|p| resolve_relative(cwd, p)).collect();
    }
    cfg.iter().map(|p| resolve_relative(base_dir, p)).collect()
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
    let mut resolved = Vec::new();
    if let Some(single) = &lean_cfg.spec {
        resolved.push(resolve_relative(base_dir, single));
    }
    for path in &lean_cfg.specs {
        resolved.push(resolve_relative(base_dir, path));
    }
    if resolved.is_empty() {
        bail!("no Lean specification file provided; pass `--spec <path>` or set `[lean].specs`");
    }
    Ok(resolved)
}

fn resolve_allowed_axioms(cli: &[String], cfg: &Option<Vec<String>>) -> Result<BTreeSet<String>> {
    let raw: Vec<String> = if !cli.is_empty() {
        cli.to_vec()
    } else if let Some(from_cfg) = cfg {
        from_cfg.clone()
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

    fn empty_verify_args() -> VerifyArgs {
        VerifyArgs {
            config: None,
            mode: None,
            runtime_profile: None,
            contract: None,
            baseline_contract: None,
            require_baseline: false,
            manifest: None,
            package: None,
            features: Vec::new(),
            no_default_features: false,
            cfgs: Vec::new(),
            require_lockfile: false,
            include_namespaces: None,
            charon_args: None,
            aeneas_args: None,
            prelude: None,
            helpers: Vec::new(),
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
    fn loads_toml_config_with_multiple_specs_and_defaults() {
        let dir = tempdir().unwrap();
        let hg_dir = dir.path().join(".harness-gate");
        fs::create_dir_all(&hg_dir).unwrap();
        fs::write(
            hg_dir.join("lean-formal.toml"),
            r#"
version = 1

[crate]
manifest = "Cargo.toml"

[lean]
prelude = "proofs/Prelude.lean"
specs = ["proofs/A.lean", "proofs/B.lean"]

[theorems]
required = ["thm_a", "thm_b"]
"#,
        )
        .unwrap();

        let cfg = resolve_verify_config(&empty_verify_args(), dir.path()).unwrap();
        assert_eq!(cfg.mode, VerificationMode::Lightweight);
        assert_eq!(cfg.manifest, dir.path().join("Cargo.toml"));
        assert_eq!(cfg.prelude, Some(dir.path().join("proofs/Prelude.lean")));
        assert_eq!(
            cfg.specs,
            vec![
                dir.path().join("proofs/A.lean"),
                dir.path().join("proofs/B.lean")
            ]
        );
        assert_eq!(cfg.required_theorems, vec!["thm_a", "thm_b"]);
        assert!(cfg.allowed_axioms.contains("propext"));
    }

    #[test]
    fn rejects_unknown_fields_and_forbidden_axioms_in_config() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("bad.toml");
        fs::write(&cfg_path, "version = 1\nunknown_key = true\n").unwrap();
        let mut args = empty_verify_args();
        args.config = Some(cfg_path);
        assert!(resolve_verify_config(&args, dir.path()).is_err());

        let sorry_cfg = dir.path().join("sorry.toml");
        fs::write(
            &sorry_cfg,
            "version = 1\n[lean]\nspecs = [\"proofs/Spec.lean\"]\n[axioms]\nallowed = [\"sorryAx\"]\n",
        )
        .unwrap();
        let mut args2 = empty_verify_args();
        args2.config = Some(sorry_cfg);
        assert!(resolve_verify_config(&args2, dir.path()).is_err());
    }
}
