use crate::contract::{
    current_unix_secs, validate_waiver_runtime, CoverageConfig, CoverageVisibility,
    ResolvedContract,
};
use anyhow::{bail, Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use syn::{Attribute, ImplItem, Item, ItemFn, ItemMod, Type, Visibility};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SynFunctionInfo {
    pub path: String,
    pub rel_file: String,
    pub is_public: bool,
    pub cfg_attrs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlbcFunctionInfo {
    pub path: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FunctionCoverageRecord {
    pub function: String,
    pub source: String,
    pub file: Option<String>,
    pub is_public: Option<bool>,
    pub cfg_attrs: Vec<String>,
    pub mapped_theorems: Vec<String>,
    pub registration_status: String,
    pub semantic_status: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PendingObligation {
    pub function: String,
    pub file: Option<String>,
    pub source: String,
    pub reason: String,
    pub cfg_attrs: Vec<String>,
    pub mapped_theorems: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CoverageSummary {
    pub discovered_syn_functions: usize,
    pub discovered_llbc_functions: usize,
    pub registered_mapped_functions: usize,
    pub waived_functions: usize,
    pub semantically_proved_functions: usize,
    pub unmapped_functions: usize,
    pub syn_only_unextracted_functions: usize,
    pub llbc_only_functions: usize,
    pub stale_obligations: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct CoverageReport {
    pub enabled: bool,
    pub passed: bool,
    pub llbc_path: Option<String>,
    pub summary: CoverageSummary,
    pub functions: Vec<FunctionCoverageRecord>,
    pub pending_obligations: Vec<PendingObligation>,
    pub errors: Vec<String>,
}

/// Scan a Rust crate's non-test functions using `syn`, tracking canonical module-qualified paths
/// (`crate_ident::mod::fn`) and non-test `#[cfg(...)]` attributes.
pub fn scan_rust_crate_functions(
    crate_root: &Path,
    crate_ident: &str,
    coverage_cfg: &CoverageConfig,
) -> Result<BTreeMap<String, SynFunctionInfo>> {
    let entry_files = resolve_crate_entry_files(crate_root)?;
    let mut found = BTreeMap::new();
    for entry in entry_files {
        let mod_prefix = vec![crate_ident.to_string()];
        scan_rust_file(crate_root, &entry, &mod_prefix, &[], &mut found)?;
    }
    Ok(filter_syn_functions(found, coverage_cfg))
}

fn resolve_crate_entry_files(crate_root: &Path) -> Result<Vec<PathBuf>> {
    let manifest_path = crate_root.join("Cargo.toml");
    let raw = fs::read_to_string(&manifest_path)
        .with_context(|| format!("failed to read {}", manifest_path.display()))?;
    let parsed: toml::Value = toml::from_str(&raw)
        .with_context(|| format!("invalid TOML at {}", manifest_path.display()))?;

    let mut entries = Vec::new();
    if let Some(lib_rel) = parsed
        .get("lib")
        .and_then(|l| l.get("path"))
        .and_then(toml::Value::as_str)
    {
        entries.push(crate_root.join(lib_rel));
    } else if crate_root.join("src/lib.rs").is_file() {
        entries.push(crate_root.join("src/lib.rs"));
    }

    if crate_root.join("src/main.rs").is_file() && entries.is_empty() {
        entries.push(crate_root.join("src/main.rs"));
    }

    if entries.is_empty() {
        bail!(
            "no crate root source (`src/lib.rs`, `[lib].path`, or `src/main.rs`) found under {}",
            crate_root.display()
        );
    }
    Ok(entries)
}

fn scan_rust_file(
    crate_root: &Path,
    file_path: &Path,
    mod_prefix: &[String],
    inherited_cfgs: &[String],
    out: &mut BTreeMap<String, SynFunctionInfo>,
) -> Result<()> {
    let src = fs::read_to_string(file_path)
        .with_context(|| format!("failed to read Rust source {}", file_path.display()))?;
    let parsed = syn::parse_file(&src)
        .with_context(|| format!("syn failed to parse Rust source {}", file_path.display()))?;
    let rel_file = file_path
        .strip_prefix(crate_root)
        .unwrap_or(file_path)
        .to_string_lossy()
        .replace('\\', "/");

    scan_items(
        crate_root,
        file_path,
        &rel_file,
        &parsed.items,
        mod_prefix,
        inherited_cfgs,
        out,
    )
}

fn scan_items(
    crate_root: &Path,
    current_file: &Path,
    rel_file: &str,
    items: &[Item],
    mod_prefix: &[String],
    inherited_cfgs: &[String],
    out: &mut BTreeMap<String, SynFunctionInfo>,
) -> Result<()> {
    for item in items {
        match item {
            Item::Fn(func) => {
                record_free_fn(func, rel_file, mod_prefix, inherited_cfgs, out);
            }
            Item::Impl(item_impl) => {
                record_impl_fns(item_impl, rel_file, mod_prefix, inherited_cfgs, out);
            }
            Item::Mod(item_mod) => {
                scan_mod_item(
                    crate_root,
                    current_file,
                    rel_file,
                    item_mod,
                    mod_prefix,
                    inherited_cfgs,
                    out,
                )?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn record_free_fn(
    func: &ItemFn,
    rel_file: &str,
    mod_prefix: &[String],
    inherited_cfgs: &[String],
    out: &mut BTreeMap<String, SynFunctionInfo>,
) {
    if has_cfg_test(&func.attrs) {
        return;
    }
    let cfgs = merge_cfgs(inherited_cfgs, &func.attrs);
    let path = format!("{}::{}", mod_prefix.join("::"), func.sig.ident);
    out.insert(
        path.clone(),
        SynFunctionInfo {
            path,
            rel_file: rel_file.to_string(),
            is_public: matches!(func.vis, Visibility::Public(_)),
            cfg_attrs: cfgs,
        },
    );
}

fn record_impl_fns(
    item_impl: &syn::ItemImpl,
    rel_file: &str,
    mod_prefix: &[String],
    inherited_cfgs: &[String],
    out: &mut BTreeMap<String, SynFunctionInfo>,
) {
    if has_cfg_test(&item_impl.attrs) || item_impl.trait_.is_some() {
        return;
    }
    let Some(ty_name) = extract_impl_type_name(&item_impl.self_ty) else {
        return;
    };
    let impl_cfgs = merge_cfgs(inherited_cfgs, &item_impl.attrs);
    for member in &item_impl.items {
        let ImplItem::Fn(method) = member else {
            continue;
        };
        if has_cfg_test(&method.attrs) {
            continue;
        }
        let cfgs = merge_cfgs(&impl_cfgs, &method.attrs);
        let path = format!(
            "{}::{}::{}",
            mod_prefix.join("::"),
            ty_name,
            method.sig.ident
        );
        out.insert(
            path.clone(),
            SynFunctionInfo {
                path,
                rel_file: rel_file.to_string(),
                is_public: matches!(method.vis, Visibility::Public(_)),
                cfg_attrs: cfgs,
            },
        );
    }
}

fn extract_impl_type_name(ty: &Type) -> Option<String> {
    if let Type::Path(tp) = ty {
        return tp.path.segments.last().map(|s| s.ident.to_string());
    }
    None
}

fn scan_mod_item(
    crate_root: &Path,
    current_file: &Path,
    rel_file: &str,
    item_mod: &ItemMod,
    mod_prefix: &[String],
    inherited_cfgs: &[String],
    out: &mut BTreeMap<String, SynFunctionInfo>,
) -> Result<()> {
    if has_cfg_test(&item_mod.attrs) {
        return Ok(());
    }
    let mut next_prefix = mod_prefix.to_vec();
    next_prefix.push(item_mod.ident.to_string());
    let next_cfgs = merge_cfgs(inherited_cfgs, &item_mod.attrs);

    if let Some((_, inline_items)) = &item_mod.content {
        return scan_items(
            crate_root,
            current_file,
            rel_file,
            inline_items,
            &next_prefix,
            &next_cfgs,
            out,
        );
    }

    let child_file =
        resolve_submodule_file(current_file, &item_mod.ident.to_string(), &item_mod.attrs)?;
    scan_rust_file(crate_root, &child_file, &next_prefix, &next_cfgs, out)
}

fn resolve_submodule_file(
    parent_file: &Path,
    mod_name: &str,
    attrs: &[Attribute],
) -> Result<PathBuf> {
    let parent_dir = parent_file.parent().unwrap_or_else(|| Path::new("."));
    if let Some(custom_rel) = extract_path_attr(attrs) {
        let candidate = parent_dir.join(custom_rel);
        if candidate.is_file() {
            return Ok(candidate);
        }
        bail!(
            "module `{mod_name}` declared `#[path = ...]` pointing to missing file {}",
            candidate.display()
        );
    }

    let stem = parent_file
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let search_dir = if matches!(stem, "lib" | "main" | "mod") {
        parent_dir.to_path_buf()
    } else {
        parent_dir.join(stem)
    };

    let direct = search_dir.join(format!("{mod_name}.rs"));
    if direct.is_file() {
        return Ok(direct);
    }
    let nested = search_dir.join(mod_name).join("mod.rs");
    if nested.is_file() {
        return Ok(nested);
    }
    bail!(
        "could not locate module `{mod_name}` from {} (tried {} and {})",
        parent_file.display(),
        direct.display(),
        nested.display()
    )
}

fn extract_path_attr(attrs: &[Attribute]) -> Option<String> {
    for attr in attrs {
        if !attr.path().is_ident("path") {
            continue;
        }
        if let syn::Meta::NameValue(nv) = &attr.meta {
            if let syn::Expr::Lit(expr_lit) = &nv.value {
                if let syn::Lit::Str(lit_str) = &expr_lit.lit {
                    return Some(lit_str.value());
                }
            }
        }
    }
    None
}

fn has_cfg_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("cfg") {
            return false;
        }
        let tokens = attr_tokens_compact(attr);
        tokens == "test"
            || tokens.contains("all(test,")
            || tokens.contains(",test)")
            || tokens.contains(",test,")
    })
}

fn merge_cfgs(inherited: &[String], attrs: &[Attribute]) -> Vec<String> {
    let mut out = inherited.to_vec();
    for attr in attrs {
        if attr.path().is_ident("cfg") || attr.path().is_ident("cfg_attr") {
            let text = attr_tokens_compact(attr);
            if !text.is_empty() && text != "test" {
                let formatted = format!(
                    "#[{}({})]",
                    attr.path()
                        .get_ident()
                        .map(|i| i.to_string())
                        .unwrap_or_else(|| "cfg".to_string()),
                    text
                );
                if !out.contains(&formatted) {
                    out.push(formatted);
                }
            }
        }
    }
    out
}

fn attr_tokens_compact(attr: &Attribute) -> String {
    match &attr.meta {
        syn::Meta::List(list) => list
            .tokens
            .to_string()
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect(),
        _ => String::new(),
    }
}

fn filter_syn_functions(
    all: BTreeMap<String, SynFunctionInfo>,
    cfg: &CoverageConfig,
) -> BTreeMap<String, SynFunctionInfo> {
    all.into_iter()
        .filter(|(_, info)| matches_coverage_filters(info, cfg))
        .collect()
}

fn matches_coverage_filters(info: &SynFunctionInfo, cfg: &CoverageConfig) -> bool {
    if cfg.visibility == CoverageVisibility::Public && !info.is_public {
        return false;
    }
    if !cfg.include_paths.is_empty()
        && !cfg
            .include_paths
            .iter()
            .any(|pat| simple_glob_match(pat, &info.rel_file))
    {
        return false;
    }
    if cfg
        .exclude_paths
        .iter()
        .any(|pat| simple_glob_match(pat, &info.rel_file))
    {
        return false;
    }
    true
}

fn simple_glob_match(pattern: &str, path: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix("/**") {
        return path == prefix || path.starts_with(&format!("{prefix}/"));
    }
    if let Some(prefix) = pattern.strip_suffix("/*") {
        if let Some(rest) = path.strip_prefix(&format!("{prefix}/")) {
            return !rest.contains('/');
        }
        return false;
    }
    pattern == path
}

/// Parse Charon's `.llbc` JSON output under `proofs/lean/llbc/` and extract all local function
/// declarations fail-closed. Missing, malformed, or unsupported schemas return an error.
pub fn parse_charon_llbc_functions(
    isolated_crate_dir: &Path,
    crate_ident: &str,
) -> Result<(PathBuf, BTreeMap<String, LlbcFunctionInfo>)> {
    let llbc_path = find_llbc_file(isolated_crate_dir, crate_ident)?;
    let raw = fs::read_to_string(&llbc_path)
        .with_context(|| format!("failed to read Charon LLBC {}", llbc_path.display()))?;
    let parsed: Value = serde_json::from_str(&raw)
        .with_context(|| format!("malformed Charon LLBC JSON at {}", llbc_path.display()))?;

    let fun_decls = parsed
        .get("translated")
        .and_then(|t| t.get("fun_decls"))
        .and_then(Value::as_array)
        .with_context(|| {
            format!(
                "unsupported Charon LLBC schema in {}: missing `translated.fun_decls` array",
                llbc_path.display()
            )
        })?;

    let mut local_fns = BTreeMap::new();
    for (idx, decl) in fun_decls.iter().enumerate() {
        if decl.is_null() {
            continue;
        }
        if let Some(info) = parse_local_fun_decl(decl, idx)? {
            local_fns.insert(info.path.clone(), info);
        }
    }
    Ok((llbc_path, local_fns))
}

fn find_llbc_file(crate_dir: &Path, crate_ident: &str) -> Result<PathBuf> {
    let llbc_dir = crate_dir.join("proofs").join("lean").join("llbc");
    let preferred = llbc_dir.join(format!("{crate_ident}.llbc"));
    if preferred.is_file() {
        return Ok(preferred);
    }
    if !llbc_dir.is_dir() {
        bail!(
            "Charon LLBC directory not found at {} (cannot verify obligation coverage)",
            llbc_dir.display()
        );
    }
    let mut found = Vec::new();
    for entry in fs::read_dir(&llbc_dir)? {
        let path = entry?.path();
        if path.extension().and_then(|e| e.to_str()) == Some("llbc") && path.is_file() {
            found.push(path);
        }
    }
    found.sort();
    match found.len() {
        1 => Ok(found.remove(0)),
        0 => bail!("no `.llbc` file generated under {}", llbc_dir.display()),
        n => bail!(
            "ambiguous Charon LLBC output: found {n} `.llbc` files under {} and none matched `{crate_ident}.llbc`",
            llbc_dir.display()
        ),
    }
}

fn parse_local_fun_decl(decl: &Value, idx: usize) -> Result<Option<LlbcFunctionInfo>> {
    let item_meta = decl
        .get("item_meta")
        .with_context(|| format!("LLBC fun_decl[{idx}] missing `item_meta`"))?;
    let is_local = item_meta
        .get("is_local")
        .and_then(Value::as_bool)
        .with_context(|| format!("LLBC fun_decl[{idx}] missing boolean `item_meta.is_local`"))?;
    if !is_local {
        return Ok(None);
    }
    let name_elems = item_meta
        .get("name")
        .and_then(Value::as_array)
        .with_context(|| format!("LLBC fun_decl[{idx}] missing `item_meta.name` array"))?;
    let Some(path) = format_llbc_item_path(name_elems, idx)? else {
        return Ok(None);
    };
    Ok(Some(LlbcFunctionInfo { path }))
}

fn format_llbc_item_path(elems: &[Value], idx: usize) -> Result<Option<String>> {
    let mut parts = Vec::new();
    for elem in elems {
        if let Some(ident_arr) = elem.get("Ident").and_then(Value::as_array) {
            let ident = ident_arr
                .first()
                .and_then(Value::as_str)
                .with_context(|| format!("LLBC fun_decl[{idx}] malformed `Ident` element"))?;
            parts.push(ident.to_string());
        } else if let Some(impl_obj) = elem.get("Impl") {
            if impl_obj.get("Trait").is_some() {
                return Ok(None);
            }
            parts.push("<impl>".to_string());
        } else {
            bail!(
                "LLBC fun_decl[{idx}] contains unsupported path element in `item_meta.name`: {elem}"
            );
        }
    }
    if parts.is_empty() {
        bail!("LLBC fun_decl[{idx}] resolved to an empty function path");
    }
    Ok(Some(parts.join("::")))
}

/// Cross-check `syn` functions, Charon `.llbc` functions, contract obligations/waivers,
/// and semantic theorem proof outcomes.
pub fn evaluate_obligation_coverage(
    contract: &ResolvedContract,
    syn_fns: &BTreeMap<String, SynFunctionInfo>,
    llbc_fns: &BTreeMap<String, LlbcFunctionInfo>,
    llbc_path: Option<&Path>,
    proved_theorems: &BTreeSet<String>,
) -> CoverageReport {
    let now = current_unix_secs();
    let all_names: BTreeSet<String> = syn_fns.keys().chain(llbc_fns.keys()).cloned().collect();

    let mut summary = CoverageSummary {
        discovered_syn_functions: syn_fns.len(),
        discovered_llbc_functions: llbc_fns.len(),
        ..CoverageSummary::default()
    };
    let mut records = Vec::new();
    let mut pending = Vec::new();
    let mut errors = Vec::new();

    for name in &all_names {
        let syn_info = syn_fns.get(name);
        let in_llbc = llbc_fns.contains_key(name);
        let record = classify_function(
            name,
            syn_info,
            in_llbc,
            contract,
            proved_theorems,
            now,
            &mut summary,
            &mut pending,
            &mut errors,
        );
        records.push(record);
    }

    check_stale_obligations(
        contract,
        &all_names,
        &mut summary,
        &mut pending,
        &mut errors,
    );

    CoverageReport {
        enabled: true,
        passed: pending.is_empty() && errors.is_empty(),
        llbc_path: llbc_path.map(|p| p.display().to_string()),
        summary,
        functions: records,
        pending_obligations: pending,
        errors,
    }
}

#[allow(clippy::too_many_arguments)]
fn classify_function(
    name: &str,
    syn_info: Option<&SynFunctionInfo>,
    in_llbc: bool,
    contract: &ResolvedContract,
    proved_theorems: &BTreeSet<String>,
    now: i64,
    summary: &mut CoverageSummary,
    pending: &mut Vec<PendingObligation>,
    errors: &mut Vec<String>,
) -> FunctionCoverageRecord {
    let source = match (syn_info.is_some(), in_llbc) {
        (true, true) => "both",
        (true, false) => "syn_only",
        (false, true) => "llbc_only",
        (false, false) => "none",
    };
    let file = syn_info.map(|s| s.rel_file.clone());
    let is_public = syn_info.map(|s| s.is_public);
    let cfg_attrs = syn_info.map(|s| s.cfg_attrs.clone()).unwrap_or_default();

    if source == "syn_only" {
        return handle_syn_only(
            name, file, is_public, cfg_attrs, contract, now, summary, pending, errors,
        );
    }
    if source == "llbc_only" {
        summary.llbc_only_functions += 1;
    }

    if let Some(waiver) = contract.waivers.get(name) {
        return handle_waived_fn(
            name, source, file, is_public, cfg_attrs, waiver, now, summary, pending, errors,
        );
    }

    if let Some(mapped) = contract.obligations.get(name) {
        summary.registered_mapped_functions += 1;
        let all_proved = !mapped.is_empty() && mapped.iter().all(|t| proved_theorems.contains(t));
        let semantic_status = if all_proved {
            summary.semantically_proved_functions += 1;
            "proved"
        } else {
            pending.push(PendingObligation {
                function: name.to_string(),
                file: file.clone(),
                source: source.to_string(),
                reason: "mapped theorem(s) failed semantic comparator/kernel verification"
                    .to_string(),
                cfg_attrs: cfg_attrs.clone(),
                mapped_theorems: mapped.clone(),
            });
            "unproved"
        };
        return FunctionCoverageRecord {
            function: name.to_string(),
            source: source.to_string(),
            file,
            is_public,
            cfg_attrs,
            mapped_theorems: mapped.clone(),
            registration_status: "mapped".to_string(),
            semantic_status: semantic_status.to_string(),
        };
    }

    summary.unmapped_functions += 1;
    let reason = format!(
        "discovered function `{name}` ({source}) has no theorem obligation mapping or approved waiver"
    );
    errors.push(reason.clone());
    pending.push(PendingObligation {
        function: name.to_string(),
        file: file.clone(),
        source: source.to_string(),
        reason,
        cfg_attrs: cfg_attrs.clone(),
        mapped_theorems: Vec::new(),
    });
    FunctionCoverageRecord {
        function: name.to_string(),
        source: source.to_string(),
        file,
        is_public,
        cfg_attrs,
        mapped_theorems: Vec::new(),
        registration_status: "unmapped".to_string(),
        semantic_status: "unproved".to_string(),
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_syn_only(
    name: &str,
    file: Option<String>,
    is_public: Option<bool>,
    cfg_attrs: Vec<String>,
    contract: &ResolvedContract,
    now: i64,
    summary: &mut CoverageSummary,
    pending: &mut Vec<PendingObligation>,
    errors: &mut Vec<String>,
) -> FunctionCoverageRecord {
    summary.syn_only_unextracted_functions += 1;
    if let Some(waiver) = contract.waivers.get(name) {
        if validate_waiver_runtime(waiver, now).is_none() {
            summary.waived_functions += 1;
            return FunctionCoverageRecord {
                function: name.to_string(),
                source: "syn_only".to_string(),
                file,
                is_public,
                cfg_attrs,
                mapped_theorems: Vec::new(),
                registration_status: "waived".to_string(),
                semantic_status: "waived".to_string(),
            };
        }
    }
    let mapped = contract.obligations.get(name).cloned().unwrap_or_default();
    let reason = format!(
        "function `{name}` exists in Rust source (`syn`) but was NOT extracted into Charon `.llbc` (possible cfg/namespace exclusion); cannot be silently counted as proven"
    );
    errors.push(reason.clone());
    pending.push(PendingObligation {
        function: name.to_string(),
        file: file.clone(),
        source: "syn_only".to_string(),
        reason,
        cfg_attrs: cfg_attrs.clone(),
        mapped_theorems: mapped.clone(),
    });
    FunctionCoverageRecord {
        function: name.to_string(),
        source: "syn_only".to_string(),
        file,
        is_public,
        cfg_attrs,
        mapped_theorems: mapped,
        registration_status: "syn_only_unextracted".to_string(),
        semantic_status: "blocked_unextracted".to_string(),
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_waived_fn(
    name: &str,
    source: &str,
    file: Option<String>,
    is_public: Option<bool>,
    cfg_attrs: Vec<String>,
    waiver: &crate::contract::FunctionWaiver,
    now: i64,
    summary: &mut CoverageSummary,
    pending: &mut Vec<PendingObligation>,
    errors: &mut Vec<String>,
) -> FunctionCoverageRecord {
    if let Some(err) = validate_waiver_runtime(waiver, now) {
        errors.push(err.clone());
        pending.push(PendingObligation {
            function: name.to_string(),
            file: file.clone(),
            source: source.to_string(),
            reason: err,
            cfg_attrs: cfg_attrs.clone(),
            mapped_theorems: Vec::new(),
        });
        return FunctionCoverageRecord {
            function: name.to_string(),
            source: source.to_string(),
            file,
            is_public,
            cfg_attrs,
            mapped_theorems: Vec::new(),
            registration_status: "waiver_rejected".to_string(),
            semantic_status: "unproved".to_string(),
        };
    }
    summary.waived_functions += 1;
    FunctionCoverageRecord {
        function: name.to_string(),
        source: source.to_string(),
        file,
        is_public,
        cfg_attrs,
        mapped_theorems: Vec::new(),
        registration_status: "waived".to_string(),
        semantic_status: "waived".to_string(),
    }
}

fn check_stale_obligations(
    contract: &ResolvedContract,
    discovered: &BTreeSet<String>,
    summary: &mut CoverageSummary,
    pending: &mut Vec<PendingObligation>,
    errors: &mut Vec<String>,
) {
    for (func, thms) in &contract.obligations {
        if !discovered.contains(func) {
            summary.stale_obligations += 1;
            let reason = format!(
                "contract obligation `{func}` was not found in either Rust `syn` scan or Charon `.llbc`"
            );
            errors.push(reason.clone());
            pending.push(PendingObligation {
                function: func.clone(),
                file: None,
                source: "contract_only".to_string(),
                reason,
                cfg_attrs: Vec::new(),
                mapped_theorems: thms.clone(),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn syn_scanner_disambiguates_same_name_across_modules_and_tracks_cfg() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"demo-crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("src/lib.rs"),
            "pub mod a;\npub mod b;\n#[cfg(test)]\nmod tests { fn helper() {} }\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("src/a.rs"),
            "pub fn eval(x: u32) -> u32 { x }\n#[cfg(not(hax))]\npub fn hidden(x: u32) -> u32 { x }\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("src/b.rs"),
            "pub fn eval(x: u32) -> u32 { x }\n",
        )
        .unwrap();

        let scanned =
            scan_rust_crate_functions(dir.path(), "demo_crate", &CoverageConfig::default())
                .unwrap();
        assert!(scanned.contains_key("demo_crate::a::eval"));
        assert!(scanned.contains_key("demo_crate::b::eval"));
        assert!(scanned.contains_key("demo_crate::a::hidden"));
        assert!(!scanned.contains_key("demo_crate::tests::helper"));
        assert_eq!(
            scanned["demo_crate::a::hidden"].cfg_attrs,
            vec!["#[cfg(not(hax))]"]
        );
    }

    #[test]
    fn llbc_parser_rejects_missing_or_malformed_files() {
        let dir = tempdir().unwrap();
        assert!(parse_charon_llbc_functions(dir.path(), "demo").is_err());

        let llbc_dir = dir.path().join("proofs/lean/llbc");
        fs::create_dir_all(&llbc_dir).unwrap();
        fs::write(llbc_dir.join("demo.llbc"), "{ not valid json").unwrap();
        assert!(parse_charon_llbc_functions(dir.path(), "demo").is_err());

        fs::write(llbc_dir.join("demo.llbc"), r#"{"translated":{}}"#).unwrap();
        assert!(parse_charon_llbc_functions(dir.path(), "demo")
            .unwrap_err()
            .to_string()
            .contains("fun_decls"));
    }

    #[test]
    fn coverage_disambiguates_same_name_functions_across_modules() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("proofs")).unwrap();
        fs::write(dir.path().join("proofs/Spec.lean"), "").unwrap();
        let contract_path = dir.path().join("proofs/formal-contract.toml");
        fs::write(
            &contract_path,
            r#"version = 1
mode = "strict"
[lean]
specs = ["proofs/Spec.lean"]
[[theorems]]
name = "a_eval_ok"
statement = "theorem a_eval_ok : True"
[[obligations]]
function = "demo::a::eval"
theorems = ["a_eval_ok"]
"#,
        )
        .unwrap();
        let contract = crate::contract::load_formal_contract(&contract_path).unwrap();

        let mut syn_fns = BTreeMap::new();
        syn_fns.insert(
            "demo::a::eval".into(),
            SynFunctionInfo {
                path: "demo::a::eval".into(),
                rel_file: "src/a.rs".into(),
                is_public: true,
                cfg_attrs: Vec::new(),
            },
        );
        syn_fns.insert(
            "demo::b::eval".into(),
            SynFunctionInfo {
                path: "demo::b::eval".into(),
                rel_file: "src/b.rs".into(),
                is_public: true,
                cfg_attrs: Vec::new(),
            },
        );
        let mut llbc_fns = BTreeMap::new();
        llbc_fns.insert(
            "demo::a::eval".into(),
            LlbcFunctionInfo {
                path: "demo::a::eval".into(),
            },
        );
        llbc_fns.insert(
            "demo::b::eval".into(),
            LlbcFunctionInfo {
                path: "demo::b::eval".into(),
            },
        );
        let proved = BTreeSet::from(["a_eval_ok".to_string()]);
        let report = evaluate_obligation_coverage(&contract, &syn_fns, &llbc_fns, None, &proved);
        assert!(!report.passed);
        assert_eq!(report.summary.registered_mapped_functions, 1);
        assert_eq!(report.summary.semantically_proved_functions, 1);
        assert_eq!(report.summary.unmapped_functions, 1);
        assert!(report
            .pending_obligations
            .iter()
            .any(|p| p.function == "demo::b::eval"));
    }
}
