use crate::axioms::{validate_allowlist, DEFAULT_ALLOWED_AXIOMS};
use crate::cli::VerificationMode;
use crate::config::{
    AxiomsConfig, CrateConfig, LeanConfig, DEFAULT_HAX_TIMEOUT_SECS, DEFAULT_LEAN_TIMEOUT_SECS,
};
use crate::diagnostics::{
    detect_forbidden_lean_constructs, detect_user_compat_alias_injection, DiagnosticStage,
};
use crate::runtime::{
    resolve_runtime_config, ResolvedRuntimeConfig, RuntimeConfig, RuntimeProfile,
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const STARTER_THEOREM_NAME: &str = "starter_identity";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CoverageVisibility {
    #[default]
    All,
    Public,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoverageConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub visibility: CoverageVisibility,
    #[serde(default)]
    pub include_paths: Vec<String>,
    #[serde(default)]
    pub exclude_paths: Vec<String>,
}

impl Default for CoverageConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            visibility: CoverageVisibility::All,
            include_paths: Vec::new(),
            exclude_paths: Vec::new(),
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_version() -> u32 {
    1
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TheoremChallenge {
    pub name: String,
    #[serde(default)]
    pub open_namespaces: Vec<String>,
    pub statement: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionObligation {
    pub function: String,
    pub theorems: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionWaiver {
    pub function: String,
    pub owner: String,
    pub approved_by: String,
    pub reason: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormalContractFile {
    #[serde(default = "default_version")]
    pub version: u32,
    pub mode: VerificationMode,
    #[serde(default, rename = "crate")]
    pub crate_cfg: CrateConfig,
    #[serde(default)]
    pub lean: LeanConfig,
    #[serde(default)]
    pub runtime: RuntimeConfig,
    #[serde(default)]
    pub axioms: AxiomsConfig,
    #[serde(default)]
    pub coverage: CoverageConfig,
    #[serde(default)]
    pub theorems: Vec<TheoremChallenge>,
    #[serde(default)]
    pub obligations: Vec<FunctionObligation>,
    #[serde(default)]
    pub waivers: Vec<FunctionWaiver>,
}

#[derive(Debug, Clone)]
pub struct ProtectedFileSnapshot {
    pub rel_path: String,
    pub abs_path: PathBuf,
    pub content: String,
    pub sha256: String,
}

#[derive(Debug, Clone)]
pub struct ResolvedContract {
    pub contract_path: PathBuf,
    pub base_dir: PathBuf,
    pub contract_sha256: String,
    pub mode: VerificationMode,
    pub manifest: PathBuf,
    pub manifest_rel: String,
    pub package: Option<String>,
    pub features: Vec<String>,
    pub no_default_features: bool,
    pub cfg: Vec<String>,
    pub require_lockfile: bool,
    pub include_namespaces: Option<String>,
    pub charon_args: Option<String>,
    pub aeneas_args: Option<String>,
    pub prelude: Option<ProtectedFileSnapshot>,
    pub helpers: Vec<ProtectedFileSnapshot>,
    pub specs: Vec<PathBuf>,
    pub keep_trait_impls: bool,
    pub extract_defs: Vec<String>,
    pub hax_timeout_secs: u64,
    pub lean_timeout_secs: u64,
    pub runtime: ResolvedRuntimeConfig,
    pub allowed_axioms: BTreeSet<String>,
    pub coverage: CoverageConfig,
    pub theorems: Vec<TheoremChallenge>,
    pub obligations: BTreeMap<String, Vec<String>>,
    pub waivers: BTreeMap<String, FunctionWaiver>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BaselineAudit {
    pub baseline_attested: bool,
    pub baseline_contract_sha256: Option<String>,
    pub candidate_contract_sha256: Option<String>,
    pub passed: bool,
    pub violations: Vec<String>,
}

pub fn load_formal_contract(path: &Path) -> Result<ResolvedContract> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read formal contract {}", path.display()))?;
    let parsed: FormalContractFile = toml::from_str(&raw)
        .with_context(|| format!("failed to parse formal contract TOML {}", path.display()))?;
    if parsed.version != 1 {
        bail!(
            "unsupported formal contract version {} in {} (expected 1)",
            parsed.version,
            path.display()
        );
    }
    if !parsed.mode.is_strict_or_higher() {
        bail!(
            "formal contract {} must declare mode = \"strict\" or \"critical\" (found `{}`)",
            path.display(),
            parsed.mode
        );
    }

    let base_dir = infer_contract_base_dir(path);
    let allowed_axioms = resolve_contract_axioms(&parsed.axioms.allowed)?;
    validate_theorems(&parsed.theorems)?;
    let obligations = validate_obligations(&parsed.obligations, &parsed.theorems)?;
    let waivers = validate_waivers(&parsed.waivers, &obligations)?;

    let (manifest, manifest_rel) = resolve_manifest_paths(&base_dir, &parsed.crate_cfg.manifest);
    let prelude = load_optional_snapshot(&base_dir, parsed.lean.prelude.as_deref())?;
    let helpers = load_snapshots(&base_dir, &parsed.lean.helpers)?;
    let specs = resolve_contract_specs(&base_dir, &parsed.lean)?;
    let runtime = resolve_runtime_config(
        &base_dir,
        parsed.lean.runtime_profile,
        &parsed.runtime,
        None,
        None,
    )?;

    Ok(ResolvedContract {
        contract_path: path.to_path_buf(),
        base_dir,
        contract_sha256: sha256_bytes(raw.as_bytes()),
        mode: parsed.mode,
        manifest,
        manifest_rel,
        package: parsed.crate_cfg.package,
        features: parsed.crate_cfg.features,
        no_default_features: parsed.crate_cfg.no_default_features,
        cfg: parsed.crate_cfg.cfg,
        require_lockfile: parsed.crate_cfg.require_lockfile,
        include_namespaces: parsed.crate_cfg.include_namespaces,
        charon_args: parsed.crate_cfg.charon_args,
        aeneas_args: parsed.crate_cfg.aeneas_args,
        prelude,
        helpers,
        specs,
        keep_trait_impls: parsed.lean.keep_trait_impls,
        extract_defs: parsed.lean.extract_defs,
        hax_timeout_secs: parsed
            .lean
            .hax_timeout_secs
            .unwrap_or(DEFAULT_HAX_TIMEOUT_SECS),
        lean_timeout_secs: parsed
            .lean
            .lean_timeout_secs
            .unwrap_or(DEFAULT_LEAN_TIMEOUT_SECS),
        runtime,
        allowed_axioms,
        coverage: parsed.coverage,
        theorems: parsed.theorems,
        obligations,
        waivers,
    })
}

fn infer_contract_base_dir(path: &Path) -> PathBuf {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let name = parent.file_name().and_then(|n| n.to_str());
    if matches!(name, Some(".harness-gate") | Some("proofs")) {
        parent.parent().unwrap_or(parent).to_path_buf()
    } else {
        parent.to_path_buf()
    }
}

fn resolve_contract_axioms(raw: &Option<Vec<String>>) -> Result<BTreeSet<String>> {
    let defaults: Vec<String> = DEFAULT_ALLOWED_AXIOMS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let list = raw.as_ref().unwrap_or(&defaults);
    validate_allowlist(list)
}

fn validate_theorems(theorems: &[TheoremChallenge]) -> Result<()> {
    if theorems.is_empty() {
        bail!("formal contract must declare at least one `[[theorems]]` entry");
    }
    let mut seen = BTreeSet::new();
    for thm in theorems {
        let name = thm.name.trim();
        if name.is_empty() {
            bail!("formal contract contains a theorem with an empty name");
        }
        if name == STARTER_THEOREM_NAME {
            bail!(
                "`{STARTER_THEOREM_NAME}` is forbidden in strict/critical formal contracts; replace it with real specification theorems"
            );
        }
        if !seen.insert(name.to_string()) {
            bail!("duplicate theorem `{name}` in formal contract");
        }
        validate_sorry_free_statement(name, &thm.statement)?;
    }
    Ok(())
}

pub fn validate_sorry_free_statement(name: &str, statement: &str) -> Result<()> {
    let trimmed = statement.trim();
    if trimmed.is_empty() {
        bail!("theorem `{name}` has an empty statement");
    }
    if trimmed.contains(":= by") || trimmed.contains(":=") {
        bail!(
            "theorem `{name}` statement in contract must contain only signature/proposition without `:=` proof body"
        );
    }
    for token in [
        "sorry",
        "sorryAx",
        "admit",
        "axiom",
        "opaque",
        "native_decide",
    ] {
        if contains_word(trimmed, token) {
            bail!("theorem `{name}` statement must not contain `{token}`");
        }
    }
    Ok(())
}

fn contains_word(text: &str, word: &str) -> bool {
    text.split(|c: char| !c.is_alphanumeric() && c != '_')
        .any(|tok| tok == word)
}

fn validate_obligations(
    obligations: &[FunctionObligation],
    theorems: &[TheoremChallenge],
) -> Result<BTreeMap<String, Vec<String>>> {
    let known: BTreeSet<&str> = theorems.iter().map(|t| t.name.as_str()).collect();
    let mut map = BTreeMap::new();
    for entry in obligations {
        let func = entry.function.trim();
        if func.is_empty() || !func.contains("::") {
            bail!(
                "obligation function `{func}` must be a module-qualified Rust path (e.g. `crate_name::mod::fn`)"
            );
        }
        if entry.theorems.is_empty() {
            bail!("obligation for `{func}` must list at least one theorem");
        }
        for thm in &entry.theorems {
            if !known.contains(thm.as_str()) {
                bail!("obligation for `{func}` references unknown theorem `{thm}`");
            }
        }
        if map
            .insert(func.to_string(), entry.theorems.clone())
            .is_some()
        {
            bail!("duplicate obligation entry for function `{func}`");
        }
    }
    Ok(map)
}

fn validate_waivers(
    waivers: &[FunctionWaiver],
    obligations: &BTreeMap<String, Vec<String>>,
) -> Result<BTreeMap<String, FunctionWaiver>> {
    let mut map = BTreeMap::new();
    for waiver in waivers {
        let func = waiver.function.trim();
        if func.is_empty() || !func.contains("::") {
            bail!("waiver function `{func}` must be a module-qualified Rust path");
        }
        if obligations.contains_key(func) {
            bail!("function `{func}` cannot be declared in both `obligations` and `waivers`");
        }
        if map.insert(func.to_string(), waiver.clone()).is_some() {
            bail!("duplicate waiver entry for function `{func}`");
        }
    }
    Ok(map)
}

pub fn validate_waiver_runtime(waiver: &FunctionWaiver, now_unix_secs: i64) -> Option<String> {
    if waiver.owner.trim().is_empty()
        || waiver.approved_by.trim().is_empty()
        || waiver.reason.trim().is_empty()
    {
        return Some(format!(
            "waiver for `{}` is missing required owner, approved_by, or reason",
            waiver.function
        ));
    }
    if waiver.owner.trim() == waiver.approved_by.trim() {
        return Some(format!(
            "waiver for `{}` is self-approved (`owner == approved_by == {}`)",
            waiver.function,
            waiver.owner.trim()
        ));
    }
    let expires = match parse_rfc3339_unix_secs(&waiver.expires_at) {
        Ok(ts) => ts,
        Err(err) => {
            return Some(format!(
                "waiver for `{}` has invalid RFC3339 expires_at `{}`: {err}",
                waiver.function, waiver.expires_at
            ));
        }
    };
    if now_unix_secs >= expires {
        return Some(format!(
            "waiver for `{}` expired at `{}`",
            waiver.function, waiver.expires_at
        ));
    }
    None
}

pub fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Parse strict RFC3339 timestamps (`YYYY-MM-DDTHH:MM:SSZ` or `±HH:MM`) into UTC Unix seconds.
pub fn parse_rfc3339_unix_secs(input: &str) -> Result<i64> {
    let s = input.trim();
    if s.len() < 20 {
        bail!("timestamp too short");
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        bail!("expected YYYY-MM-DDTHH:MM:SS(Z|±HH:MM)");
    }
    let year: i64 = s[0..4].parse()?;
    let month: u32 = s[5..7].parse()?;
    let day: u32 = s[8..10].parse()?;
    let hour: u32 = s[11..13].parse()?;
    let minute: u32 = s[14..16].parse()?;
    let second: u32 = s[17..19].parse()?;
    validate_calendar_time(year, month, day, hour, minute, second)?;

    let tz_part = strip_fractional_seconds(&s[19..])?;
    let tz_offset_secs = parse_tz_offset(tz_part)?;
    let days = days_from_civil(year, month, day);
    let local_secs =
        days * 86_400 + i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second);
    Ok(local_secs - tz_offset_secs)
}

fn validate_calendar_time(
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Result<()> {
    if !(1..=12).contains(&month) {
        bail!("month out of range");
    }
    let max_day = days_in_month(year, month);
    if !(1..=max_day).contains(&day) {
        bail!("day out of range");
    }
    if hour > 23 || minute > 59 || second > 59 {
        bail!("time of day out of range");
    }
    Ok(())
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn strip_fractional_seconds(tail: &str) -> Result<&str> {
    if let Some(rest) = tail.strip_prefix('.') {
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            bail!("empty fractional seconds");
        }
        Ok(&rest[digits..])
    } else {
        Ok(tail)
    }
}

fn parse_tz_offset(tz: &str) -> Result<i64> {
    if tz == "Z" || tz == "z" {
        return Ok(0);
    }
    if tz.len() != 6 || tz.as_bytes()[3] != b':' {
        bail!("invalid timezone offset `{tz}`");
    }
    let sign = match tz.as_bytes()[0] {
        b'+' => 1i64,
        b'-' => -1i64,
        _ => bail!("invalid timezone sign"),
    };
    let h: i64 = tz[1..3].parse()?;
    let m: i64 = tz[4..6].parse()?;
    if h > 23 || m > 59 {
        bail!("timezone offset out of range");
    }
    Ok(sign * (h * 3_600 + m * 60))
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn resolve_manifest_paths(base_dir: &Path, configured: &Option<PathBuf>) -> (PathBuf, String) {
    let rel = configured
        .clone()
        .unwrap_or_else(|| PathBuf::from("Cargo.toml"));
    let abs = if rel.is_absolute() {
        rel.clone()
    } else {
        base_dir.join(&rel)
    };
    let rel_str = rel.to_string_lossy().replace('\\', "/");
    (abs, rel_str)
}

fn load_optional_snapshot(
    base_dir: &Path,
    path: Option<&Path>,
) -> Result<Option<ProtectedFileSnapshot>> {
    let Some(p) = path else {
        return Ok(None);
    };
    Ok(Some(load_snapshot(base_dir, p)?))
}

fn load_snapshots(base_dir: &Path, paths: &[PathBuf]) -> Result<Vec<ProtectedFileSnapshot>> {
    paths.iter().map(|p| load_snapshot(base_dir, p)).collect()
}

fn load_snapshot(base_dir: &Path, path: &Path) -> Result<ProtectedFileSnapshot> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        base_dir.join(path)
    };
    let content = fs::read_to_string(&abs)
        .with_context(|| format!("failed to read protected Lean file {}", abs.display()))?;
    let rel = abs
        .strip_prefix(base_dir)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/");
    Ok(ProtectedFileSnapshot {
        rel_path: rel,
        abs_path: abs,
        sha256: sha256_bytes(content.as_bytes()),
        content,
    })
}

fn resolve_contract_specs(base_dir: &Path, lean: &LeanConfig) -> Result<Vec<PathBuf>> {
    let mut specs = Vec::new();
    if let Some(single) = &lean.spec {
        specs.push(resolve_rel(base_dir, single));
    }
    for path in &lean.specs {
        specs.push(resolve_rel(base_dir, path));
    }
    if specs.is_empty() {
        bail!("formal contract must declare at least one Lean spec file under `[lean].specs`");
    }
    Ok(specs)
}

fn resolve_rel(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

/// Enforce monotonic anti-downgrade rules comparing candidate contract against a host-pinned
/// trusted baseline contract. Rejects mode downgrade, runtime profile downgrade/tampering,
/// Prelude/helper tampering, scope narrowing, axiom widening, theorem removal/weakening,
/// obligation removal, and PR self-approved new waivers.
pub fn verify_against_baseline(
    baseline: &ResolvedContract,
    candidate_mode: VerificationMode,
    candidate: Option<&ResolvedContract>,
) -> BaselineAudit {
    let effective_profile = candidate
        .map(|c| c.runtime.profile)
        .unwrap_or(RuntimeProfile::MinimalPrelude);
    verify_against_baseline_with_profile(baseline, candidate_mode, effective_profile, candidate)
}

#[derive(Debug, Clone, Default)]
pub struct EffectiveBuildFlags<'a> {
    pub features: &'a [String],
    pub no_default_features: bool,
    pub cfg: &'a [String],
    pub require_lockfile: bool,
}

pub fn verify_against_baseline_with_profile(
    baseline: &ResolvedContract,
    candidate_mode: VerificationMode,
    effective_profile: RuntimeProfile,
    candidate: Option<&ResolvedContract>,
) -> BaselineAudit {
    let empty_build = EffectiveBuildFlags::default();
    let eff = candidate
        .map(|c| EffectiveBuildFlags {
            features: &c.features,
            no_default_features: c.no_default_features,
            cfg: &c.cfg,
            require_lockfile: c.require_lockfile,
        })
        .unwrap_or(empty_build);
    verify_against_baseline_with_build(baseline, candidate_mode, effective_profile, &eff, candidate)
}

pub fn verify_against_baseline_with_build(
    baseline: &ResolvedContract,
    candidate_mode: VerificationMode,
    effective_profile: RuntimeProfile,
    effective_build: &EffectiveBuildFlags<'_>,
    candidate: Option<&ResolvedContract>,
) -> BaselineAudit {
    let mut violations = Vec::new();

    if candidate_mode < baseline.mode {
        violations.push(format!(
            "verification mode downgraded from trusted baseline `{}` to `{}`",
            baseline.mode, candidate_mode
        ));
    }
    if effective_profile < baseline.runtime.profile {
        violations.push(format!(
            "runtime profile downgraded from trusted baseline `{}` to `{}`",
            baseline.runtime.profile, effective_profile
        ));
    }

    let Some(cand) = candidate else {
        violations.push(
            "candidate is missing a strict/critical formal contract required by trusted baseline"
                .to_string(),
        );
        return BaselineAudit {
            baseline_attested: true,
            baseline_contract_sha256: Some(baseline.contract_sha256.clone()),
            candidate_contract_sha256: None,
            passed: false,
            violations,
        };
    };

    if cand.mode < baseline.mode {
        violations.push(format!(
            "candidate formal contract mode `{}` is weaker than trusted baseline `{}`",
            cand.mode, baseline.mode
        ));
    }

    check_runtime_against_baseline(baseline, cand, &mut violations);
    check_axioms_and_scope(baseline, cand, effective_build, &mut violations);
    check_prelude_and_helpers(baseline, cand, &mut violations);
    check_theorems_and_obligations(baseline, cand, &mut violations);
    check_waivers_against_baseline(baseline, cand, &mut violations);

    BaselineAudit {
        baseline_attested: true,
        baseline_contract_sha256: Some(baseline.contract_sha256.clone()),
        candidate_contract_sha256: Some(cand.contract_sha256.clone()),
        passed: violations.is_empty(),
        violations,
    }
}

fn check_runtime_against_baseline(
    baseline: &ResolvedContract,
    cand: &ResolvedContract,
    violations: &mut Vec<String>,
) {
    let base_rt = &baseline.runtime;
    let cand_rt = &cand.runtime;
    if cand_rt.profile < base_rt.profile {
        violations.push(format!(
            "candidate contract runtime_profile `{}` downgraded from trusted baseline `{}`",
            cand_rt.profile, base_rt.profile
        ));
    }
    check_pinned_opt(
        "runtime manifest_sha256",
        base_rt.pinned_manifest_sha256.as_deref(),
        cand_rt.pinned_manifest_sha256.as_deref(),
        violations,
    );
    check_pinned_opt(
        "runtime bundle_sha256",
        base_rt.pinned_bundle_sha256.as_deref(),
        cand_rt.pinned_bundle_sha256.as_deref(),
        violations,
    );
    check_pinned_opt(
        "runtime lean_version",
        base_rt.pinned_lean_version.as_deref(),
        cand_rt.pinned_lean_version.as_deref(),
        violations,
    );
    check_pinned_opt(
        "runtime aeneas_version",
        base_rt.pinned_aeneas_version.as_deref(),
        cand_rt.pinned_aeneas_version.as_deref(),
        violations,
    );
    check_pinned_opt(
        "runtime hax_lean_version",
        base_rt.pinned_hax_lean_version.as_deref(),
        cand_rt.pinned_hax_lean_version.as_deref(),
        violations,
    );
    check_pinned_opt(
        "runtime tool_lock sha256",
        base_rt.tool_lock_sha256.as_deref(),
        cand_rt.tool_lock_sha256.as_deref(),
        violations,
    );
    if cand_rt.native_clamp_adapter != base_rt.native_clamp_adapter {
        if base_rt.native_clamp_adapter {
            violations.push(
                "runtime `native_clamp_adapter` disabled relative to trusted baseline".to_string(),
            );
        } else {
            violations.push(
                "runtime `native_clamp_adapter` enabled without approval in trusted baseline"
                    .to_string(),
            );
        }
    }
    check_pinned_opt(
        "runtime native_clamp_adapter_sha256",
        base_rt.native_clamp_adapter_sha256.as_deref(),
        cand_rt.native_clamp_adapter_sha256.as_deref(),
        violations,
    );
    check_monotonic_list(
        "runtime required_modules",
        &base_rt.required_modules,
        &cand_rt.required_modules,
        violations,
    );
    check_monotonic_list(
        "runtime required_packages",
        &base_rt.required_packages,
        &cand_rt.required_packages,
        violations,
    );
    check_monotonic_list(
        "runtime required_symbols",
        &base_rt.required_symbols,
        &cand_rt.required_symbols,
        violations,
    );
}

fn check_pinned_opt(
    label: &str,
    base_val: Option<&str>,
    cand_val: Option<&str>,
    violations: &mut Vec<String>,
) {
    if let Some(expected) = base_val {
        if cand_val != Some(expected) {
            violations.push(format!(
                "{label} modified or removed relative to trusted baseline (expected `{expected}`, got `{}`)",
                cand_val.unwrap_or("<none>")
            ));
        }
    }
}

fn check_monotonic_list(
    label: &str,
    base_items: &[String],
    cand_items: &[String],
    violations: &mut Vec<String>,
) {
    for item in base_items {
        if !cand_items.contains(item) {
            violations.push(format!(
                "{label} dropped baseline requirement `{item}` in candidate contract"
            ));
        }
    }
}

fn check_axioms_and_scope(
    baseline: &ResolvedContract,
    cand: &ResolvedContract,
    effective_build: &EffectiveBuildFlags<'_>,
    violations: &mut Vec<String>,
) {
    for ax in &cand.allowed_axioms {
        if !baseline.allowed_axioms.contains(ax) {
            violations.push(format!(
                "axiom allowlist widened with `{ax}` not permitted in trusted baseline"
            ));
        }
    }
    if cand.manifest_rel != baseline.manifest_rel
        || cand.package != baseline.package
        || cand.include_namespaces != baseline.include_namespaces
        || cand.charon_args != baseline.charon_args
        || cand.aeneas_args != baseline.aeneas_args
        || cand.keep_trait_impls != baseline.keep_trait_impls
        || cand.extract_defs != baseline.extract_defs
    {
        violations.push(
            "extraction scope (`manifest`, `package`, `include_namespaces`, `charon_args`, `aeneas_args`, `keep_trait_impls`, or `extract_defs`) differs from trusted baseline"
                .to_string(),
        );
    }
    check_build_flags_against_baseline(baseline, cand, effective_build, violations);
    check_coverage_scope(baseline, cand, violations);
}

fn check_build_flags_against_baseline(
    baseline: &ResolvedContract,
    cand: &ResolvedContract,
    effective_build: &EffectiveBuildFlags<'_>,
    violations: &mut Vec<String>,
) {
    let base_feats: BTreeSet<&str> = baseline.features.iter().map(String::as_str).collect();
    let cand_feats: BTreeSet<&str> = cand.features.iter().map(String::as_str).collect();
    let eff_feats: BTreeSet<&str> = effective_build
        .features
        .iter()
        .map(String::as_str)
        .collect();
    if cand_feats != base_feats || eff_feats != base_feats {
        violations.push(format!(
            "extraction `features` modified relative to trusted baseline (expected {:?}, contract {:?}, effective {:?})",
            baseline.features, cand.features, effective_build.features
        ));
    }
    if cand.no_default_features != baseline.no_default_features
        || effective_build.no_default_features != baseline.no_default_features
    {
        violations.push(format!(
            "extraction `no_default_features` modified relative to trusted baseline (expected {}, contract {}, effective {})",
            baseline.no_default_features,
            cand.no_default_features,
            effective_build.no_default_features
        ));
    }
    let base_cfgs: BTreeSet<&str> = baseline.cfg.iter().map(String::as_str).collect();
    let cand_cfgs: BTreeSet<&str> = cand.cfg.iter().map(String::as_str).collect();
    let eff_cfgs: BTreeSet<&str> = effective_build.cfg.iter().map(String::as_str).collect();
    if cand_cfgs != base_cfgs || eff_cfgs != base_cfgs {
        violations.push(format!(
            "extraction `cfg` flags modified relative to trusted baseline (expected {:?}, contract {:?}, effective {:?})",
            baseline.cfg, cand.cfg, effective_build.cfg
        ));
    }
    if baseline.require_lockfile && (!cand.require_lockfile || !effective_build.require_lockfile) {
        violations.push(
            "extraction `require_lockfile` disabled relative to trusted baseline".to_string(),
        );
    }
}

fn check_coverage_scope(
    baseline: &ResolvedContract,
    cand: &ResolvedContract,
    violations: &mut Vec<String>,
) {
    if baseline.coverage.enabled && !cand.coverage.enabled {
        violations.push("obligation coverage disabled relative to trusted baseline".to_string());
    }
    if baseline.coverage.visibility == CoverageVisibility::All
        && cand.coverage.visibility == CoverageVisibility::Public
    {
        violations.push(
            "obligation coverage visibility narrowed from `all` to `public` relative to trusted baseline"
                .to_string(),
        );
    }
    if cand.coverage.include_paths != baseline.coverage.include_paths {
        violations
            .push("coverage `include_paths` modified relative to trusted baseline".to_string());
    }
    for ex in &cand.coverage.exclude_paths {
        if !baseline.coverage.exclude_paths.contains(ex) {
            violations.push(format!(
                "coverage `exclude_paths` added `{ex}` not present in trusted baseline"
            ));
        }
    }
}

fn check_prelude_and_helpers(
    baseline: &ResolvedContract,
    cand: &ResolvedContract,
    violations: &mut Vec<String>,
) {
    let base_prelude = baseline.prelude.as_ref().map(|p| p.sha256.as_str());
    let cand_prelude = cand.prelude.as_ref().map(|p| p.sha256.as_str());
    if base_prelude != cand_prelude {
        violations.push(
            "Lean `Prelude` content modified or removed relative to trusted baseline".to_string(),
        );
    }

    if cand.helpers.len() < baseline.helpers.len() {
        violations.push(
            "shared Lean specification `helpers` removed relative to trusted baseline".to_string(),
        );
        return;
    }
    for (idx, base_helper) in baseline.helpers.iter().enumerate() {
        let cand_helper = &cand.helpers[idx];
        if normalize_lean_text(&base_helper.content) != normalize_lean_text(&cand_helper.content) {
            violations.push(format!(
                "shared Lean specification helper `{}` modified relative to trusted baseline",
                base_helper.rel_path
            ));
        }
    }
    let mut combined_helpers = cand
        .prelude
        .as_ref()
        .map(|p| p.content.clone())
        .unwrap_or_default();
    for h in &cand.helpers {
        if !combined_helpers.is_empty() {
            combined_helpers.push_str("\n\n");
        }
        combined_helpers.push_str(&h.content);
    }
    for diag in detect_user_compat_alias_injection(
        "prelude+helpers",
        &combined_helpers,
        DiagnosticStage::Baseline,
    ) {
        violations.push(format!(
            "candidate prelude/helpers attempt compat alias injection: {}",
            diag.message
        ));
    }
    for extra_helper in &cand.helpers[baseline.helpers.len()..] {
        for diag in detect_forbidden_lean_constructs(
            &extra_helper.rel_path,
            &extra_helper.content,
            DiagnosticStage::Baseline,
        ) {
            violations.push(format!(
                "unreviewed candidate helper introduces forbidden construct: {}",
                diag.message
            ));
        }
    }
}

fn check_theorems_and_obligations(
    baseline: &ResolvedContract,
    cand: &ResolvedContract,
    violations: &mut Vec<String>,
) {
    let cand_theorems: BTreeMap<&str, &TheoremChallenge> =
        cand.theorems.iter().map(|t| (t.name.as_str(), t)).collect();

    for base_thm in &baseline.theorems {
        let Some(cand_thm) = cand_theorems.get(base_thm.name.as_str()) else {
            violations.push(format!(
                "baseline theorem `{}` deleted from candidate contract",
                base_thm.name
            ));
            continue;
        };
        if cand_thm.open_namespaces != base_thm.open_namespaces
            || normalize_lean_text(&cand_thm.statement) != normalize_lean_text(&base_thm.statement)
        {
            violations.push(format!(
                "baseline theorem `{}` statement or open_namespaces modified in candidate contract",
                base_thm.name
            ));
        }
    }

    for (func, base_thms) in &baseline.obligations {
        let Some(cand_thms) = cand.obligations.get(func) else {
            violations.push(format!(
                "baseline obligation for function `{func}` removed from candidate contract"
            ));
            continue;
        };
        let cand_set: BTreeSet<&str> = cand_thms.iter().map(String::as_str).collect();
        for thm in base_thms {
            if !cand_set.contains(thm.as_str()) {
                violations.push(format!(
                    "baseline theorem mapping `{func}` -> `{thm}` removed from candidate contract"
                ));
            }
        }
    }
}

fn check_waivers_against_baseline(
    baseline: &ResolvedContract,
    cand: &ResolvedContract,
    violations: &mut Vec<String>,
) {
    let now = current_unix_secs();
    for (func, cand_waiver) in &cand.waivers {
        let Some(base_waiver) = baseline.waivers.get(func) else {
            violations.push(format!(
                "new waiver for `{func}` cannot be self-approved in the same PR; waivers must exist in trusted baseline"
            ));
            continue;
        };
        if cand_waiver != base_waiver {
            violations.push(format!(
                "waiver for `{func}` was modified relative to trusted baseline"
            ));
            continue;
        }
        if let Some(err) = validate_waiver_runtime(cand_waiver, now) {
            violations.push(err);
        }
    }
}

pub fn normalize_lean_text(raw: &str) -> String {
    raw.lines()
        .map(str::trim_end)
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_string()
}

fn sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn write_sample_contract(root: &Path, mode: &str, extra_toml: &str) -> PathBuf {
        fs::create_dir_all(root.join("proofs")).unwrap();
        fs::write(root.join("proofs/Prelude.lean"), "import Std\n").unwrap();
        fs::write(
            root.join("proofs/Helpers.lean"),
            "def myHelper (x : Nat) : Nat := x\n",
        )
        .unwrap();
        fs::write(
            root.join("proofs/Spec.lean"),
            "theorem t_ok (x : Nat) : myHelper x = x := rfl\n",
        )
        .unwrap();
        let path = root.join("proofs/formal-contract.toml");
        let content = format!(
            r#"version = 1
mode = "{mode}"

[crate]
manifest = "Cargo.toml"

[lean]
prelude = "proofs/Prelude.lean"
helpers = ["proofs/Helpers.lean"]
specs = ["proofs/Spec.lean"]

[axioms]
allowed = ["propext", "Quot.sound"]

[[theorems]]
name = "t_ok"
statement = "theorem t_ok (x : Nat) : myHelper x = x"

[[obligations]]
function = "demo::id"
theorems = ["t_ok"]
{extra_toml}
"#
        );
        fs::write(&path, content).unwrap();
        path
    }

    #[test]
    fn rejects_starter_identity_and_sorry_in_contract_statement() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("proofs")).unwrap();
        fs::write(dir.path().join("proofs/Spec.lean"), "").unwrap();
        let p = dir.path().join("proofs/formal-contract.toml");
        fs::write(
            &p,
            r#"version = 1
mode = "strict"
[lean]
specs = ["proofs/Spec.lean"]
[[theorems]]
name = "starter_identity"
statement = "theorem starter_identity (x : UInt32) : x = x"
"#,
        )
        .unwrap();
        assert!(load_formal_contract(&p)
            .unwrap_err()
            .to_string()
            .contains("starter_identity"));

        assert!(validate_sorry_free_statement("t", "theorem t : True := by sorry").is_err());
    }

    #[test]
    fn baseline_blocks_mode_downgrade_helper_edit_and_new_waiver() {
        let base_dir = tempdir().unwrap();
        let cand_dir = tempdir().unwrap();
        let base_path = write_sample_contract(base_dir.path(), "critical", "");
        let cand_path = write_sample_contract(
            cand_dir.path(),
            "strict",
            r#"
[[waivers]]
function = "demo::extra"
owner = "alice"
approved_by = "bob"
reason = "self added in PR"
expires_at = "2099-01-01T00:00:00Z"
"#,
        );
        fs::write(
            cand_dir.path().join("proofs/Helpers.lean"),
            "def myHelper (_x : Nat) : Nat := 0\n",
        )
        .unwrap();

        let base = load_formal_contract(&base_path).unwrap();
        let cand = load_formal_contract(&cand_path).unwrap();
        let audit = verify_against_baseline(&base, cand.mode, Some(&cand));
        assert!(!audit.passed);
        let joined = audit.violations.join("\n");
        assert!(joined.contains("mode downgraded"));
        assert!(joined.contains("helper"));
        assert!(joined.contains("new waiver"));
    }

    #[test]
    fn rfc3339_parser_handles_utc_and_offsets() {
        let z = parse_rfc3339_unix_secs("2026-12-27T10:00:00Z").unwrap();
        let plus = parse_rfc3339_unix_secs("2026-12-27T18:00:00+08:00").unwrap();
        assert_eq!(z, plus);
        assert!(parse_rfc3339_unix_secs("not-a-date").is_err());
    }

    #[test]
    fn rejects_opaque_in_statement_and_blocks_runtime_downgrade_or_pin_tampering() {
        assert!(validate_sorry_free_statement("t", "opaque foo : Nat").is_err());

        let base_dir = tempdir().unwrap();
        let cand_dir = tempdir().unwrap();
        let base_path = write_sample_contract(
            base_dir.path(),
            "critical",
            r#"
[runtime]
profile = "aeneas_core"
manifest_sha256 = "aaaa"
bundle_sha256 = "bbbb"
lean_version = "4.36.0"
aeneas_version = "build-cfd79c8"
hax_lean_version = "v0.3.46"
required_modules = ["Aeneas", "CoreModels"]
required_symbols = ["core.option.Option"]
"#,
        );
        let cand_path = write_sample_contract(
            cand_dir.path(),
            "critical",
            r#"
[runtime]
profile = "minimal_prelude"
manifest_sha256 = "tampered"
bundle_sha256 = "tampered"
lean_version = "4.0.0"
required_modules = ["Std"]
required_symbols = []
"#,
        );

        let base = load_formal_contract(&base_path).unwrap();
        let cand = load_formal_contract(&cand_path).unwrap();
        let audit = verify_against_baseline_with_profile(
            &base,
            cand.mode,
            cand.runtime.profile,
            Some(&cand),
        );
        assert!(!audit.passed);
        let joined = audit.violations.join("\n");
        assert!(joined.contains("runtime profile downgraded"));
        assert!(joined.contains("manifest_sha256"));
        assert!(joined.contains("bundle_sha256"));
        assert!(joined.contains("lean_version"));
        assert!(joined.contains("aeneas_version"));
        assert!(joined.contains("hax_lean_version"));
        assert!(joined.contains("required_modules"));
        assert!(joined.contains("required_symbols"));
    }

    #[test]
    fn rejects_conflicting_lean_and_runtime_profiles_and_unreviewed_opaque_helper() {
        let dir = tempdir().unwrap();
        let path = write_sample_contract(
            dir.path(),
            "strict",
            r#"
[runtime]
profile = "aeneas_core"
"#,
        );
        let raw = fs::read_to_string(&path).unwrap().replace(
            "[lean]\n",
            "[lean]\nruntime_profile = \"minimal_prelude\"\n",
        );
        fs::write(&path, raw).unwrap();
        assert!(load_formal_contract(&path)
            .unwrap_err()
            .to_string()
            .contains("conflicting runtime profiles"));

        let base_dir = tempdir().unwrap();
        let cand_dir = tempdir().unwrap();
        let base_p = write_sample_contract(base_dir.path(), "strict", "");
        let cand_p = write_sample_contract(cand_dir.path(), "strict", "");
        fs::write(
            cand_dir.path().join("proofs/Extra.lean"),
            "opaque backdoor : Nat\n",
        )
        .unwrap();
        let cand_raw = fs::read_to_string(&cand_p).unwrap().replace(
            "helpers = [\"proofs/Helpers.lean\"]",
            "helpers = [\"proofs/Helpers.lean\", \"proofs/Extra.lean\"]",
        );
        fs::write(&cand_p, cand_raw).unwrap();
        let base = load_formal_contract(&base_p).unwrap();
        let cand = load_formal_contract(&cand_p).unwrap();
        let audit = verify_against_baseline(&base, cand.mode, Some(&cand));
        assert!(!audit.passed);
        assert!(audit.violations.iter().any(|v| v.contains("opaque")));
    }

    #[test]
    fn baseline_blocks_coverage_scope_narrowing() {
        let base_dir = tempdir().unwrap();
        let base_p = write_sample_contract(
            base_dir.path(),
            "critical",
            "[coverage]\nenabled = true\nvisibility = \"all\"\n",
        );
        let base = load_formal_contract(&base_p).unwrap();

        let cases = [
            (
                "[coverage]\nenabled = false\nvisibility = \"all\"\n",
                "coverage disabled",
            ),
            (
                "[coverage]\nenabled = true\nvisibility = \"public\"\n",
                "visibility narrowed",
            ),
            (
                "[coverage]\nenabled = true\nvisibility = \"all\"\nexclude_paths = [\"src/skip.rs\"]\n",
                "exclude_paths",
            ),
            (
                "[coverage]\nenabled = true\nvisibility = \"all\"\ninclude_paths = [\"src/only.rs\"]\n",
                "include_paths",
            ),
        ];
        for (cov_toml, expected_substr) in cases {
            let cand_dir = tempdir().unwrap();
            let cand_p = write_sample_contract(cand_dir.path(), "critical", cov_toml);
            let cand = load_formal_contract(&cand_p).unwrap();
            let audit = verify_against_baseline(&base, cand.mode, Some(&cand));
            assert!(
                !audit.passed,
                "expected narrowing `{cov_toml}` to be rejected"
            );
            assert!(
                audit.violations.iter().any(|v| v.contains(expected_substr)),
                "violations for `{cov_toml}` were {:?}",
                audit.violations
            );
        }
    }

    #[test]
    fn baseline_blocks_native_clamp_adapter_toggle_and_sha_tampering() {
        let adapter_sha = crate::runtime::NATIVE_CLAMP_ADAPTER_SHA256;
        let manifest_sha = crate::runtime::TRUSTED_NATIVE_CLAMP_RUNTIME_MANIFEST_SHA256;
        let bundle_sha = crate::runtime::TRUSTED_NATIVE_CLAMP_RUNTIME_BUNDLE_SHA256;

        let base_on_dir = tempdir().unwrap();
        let base_on_p = write_sample_contract(
            base_on_dir.path(),
            "critical",
            &format!(
                r#"
[runtime]
profile = "aeneas_core"
manifest_sha256 = "{manifest_sha}"
bundle_sha256 = "{bundle_sha}"
native_clamp_adapter = true
native_clamp_adapter_sha256 = "{adapter_sha}"
"#
            ),
        );
        let base_on = load_formal_contract(&base_on_p).unwrap();

        // Candidate silently disables adapter -> rejected
        let cand_off_dir = tempdir().unwrap();
        let cand_off_p = write_sample_contract(
            cand_off_dir.path(),
            "critical",
            &format!(
                r#"
[runtime]
profile = "aeneas_core"
manifest_sha256 = "{manifest_sha}"
bundle_sha256 = "{bundle_sha}"
"#
            ),
        );
        let cand_off = load_formal_contract(&cand_off_p).unwrap();
        let audit_off = verify_against_baseline(&base_on, cand_off.mode, Some(&cand_off));
        assert!(!audit_off.passed);
        assert!(audit_off
            .violations
            .iter()
            .any(|v| v.contains("native_clamp_adapter") && v.contains("disabled")));

        // Candidate tampers adapter SHA -> rejected
        let cand_bad_sha_dir = tempdir().unwrap();
        let cand_bad_sha_p = write_sample_contract(
            cand_bad_sha_dir.path(),
            "critical",
            &format!(
                r#"
[runtime]
profile = "aeneas_core"
manifest_sha256 = "{manifest_sha}"
bundle_sha256 = "{bundle_sha}"
native_clamp_adapter = true
native_clamp_adapter_sha256 = "{}"
"#,
                "f".repeat(64)
            ),
        );
        let cand_bad_sha = load_formal_contract(&cand_bad_sha_p).unwrap();
        let audit_bad = verify_against_baseline(&base_on, cand_bad_sha.mode, Some(&cand_bad_sha));
        assert!(!audit_bad.passed);
        assert!(audit_bad
            .violations
            .iter()
            .any(|v| v.contains("native_clamp_adapter_sha256")));

        // Baseline has adapter OFF, candidate turns adapter ON without baseline approval -> rejected
        let audit_unapproved = verify_against_baseline(&cand_off, base_on.mode, Some(&base_on));
        assert!(!audit_unapproved.passed);
        assert!(audit_unapproved
            .violations
            .iter()
            .any(|v| v.contains("native_clamp_adapter") && v.contains("without approval")));
    }

    #[test]
    fn baseline_blocks_features_no_default_features_cfg_and_require_lockfile_tampering() {
        let base_dir = tempdir().unwrap();
        let base_p = write_sample_contract(base_dir.path(), "critical", "");
        let base_raw = fs::read_to_string(&base_p).unwrap().replace(
            "manifest = \"Cargo.toml\"",
            "manifest = \"Cargo.toml\"\nfeatures = [\"enable_bonus\"]\nno_default_features = true\ncfg = [\"my_mode\"]\nrequire_lockfile = true",
        );
        fs::write(&base_p, base_raw).unwrap();
        let base = load_formal_contract(&base_p).unwrap();

        // Identical candidate + effective flags passes
        let eff_ok = EffectiveBuildFlags {
            features: &base.features,
            no_default_features: base.no_default_features,
            cfg: &base.cfg,
            require_lockfile: base.require_lockfile,
        };
        let ok_audit = verify_against_baseline_with_build(
            &base,
            base.mode,
            base.runtime.profile,
            &eff_ok,
            Some(&base),
        );
        assert!(
            ok_audit.passed,
            "expected pass, got {:?}",
            ok_audit.violations
        );

        // Tamper features via contract
        let cand_dir = tempdir().unwrap();
        let cand_p = write_sample_contract(cand_dir.path(), "critical", "");
        let cand_raw = fs::read_to_string(&cand_p).unwrap().replace(
            "manifest = \"Cargo.toml\"",
            "manifest = \"Cargo.toml\"\nfeatures = []\nno_default_features = false\ncfg = []\nrequire_lockfile = false",
        );
        fs::write(&cand_p, cand_raw).unwrap();
        let cand = load_formal_contract(&cand_p).unwrap();
        let audit = verify_against_baseline(&base, cand.mode, Some(&cand));
        assert!(!audit.passed);
        let joined = audit.violations.join("\n");
        assert!(joined.contains("`features`"), "violations: {joined}");
        assert!(
            joined.contains("`no_default_features`"),
            "violations: {joined}"
        );
        assert!(joined.contains("`cfg`"), "violations: {joined}");
        assert!(
            joined.contains("`require_lockfile`"),
            "violations: {joined}"
        );

        // Tamper via CLI override even when candidate contract matches baseline
        let eff_cli_tamper = EffectiveBuildFlags {
            features: &["other_feat".to_string()],
            no_default_features: false,
            cfg: &["wrong_cfg".to_string()],
            require_lockfile: false,
        };
        let cli_audit = verify_against_baseline_with_build(
            &base,
            base.mode,
            base.runtime.profile,
            &eff_cli_tamper,
            Some(&base),
        );
        assert!(!cli_audit.passed);
        assert!(cli_audit
            .violations
            .iter()
            .any(|v| v.contains("`features`")));
        assert!(cli_audit
            .violations
            .iter()
            .any(|v| v.contains("`no_default_features`")));
        assert!(cli_audit.violations.iter().any(|v| v.contains("`cfg`")));
    }
}
