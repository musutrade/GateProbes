use crate::contract::{
    current_unix_secs, validate_waiver_runtime, CoverageConfig, CoverageVisibility,
    ResolvedContract,
};
use crate::extract::ExtractedLeanDecl;
use anyhow::{bail, Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use syn::spanned::Spanned;
use syn::{Attribute, ImplItem, Item, ItemFn, ItemMod, Type, Visibility};

const STANDARD_DERIVE_TRAITS: &[&str] = &[
    "core::clone::Clone",
    "core::marker::Copy",
    "core::fmt::Debug",
    "core::default::Default",
    "core::cmp::PartialEq",
    "core::cmp::Eq",
    "core::marker::StructuralPartialEq",
    "core::cmp::PartialOrd",
    "core::cmp::Ord",
    "core::hash::Hash",
    "serde::ser::Serialize",
    "serde::de::Deserialize",
    "serde_core::ser::Serialize",
    "serde_core::de::Deserialize",
];

const COMPILER_CLOSURE_TRAITS: &[&str] = &[
    "core::ops::function::FnOnce",
    "core::ops::function::FnMut",
    "core::ops::function::Fn",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SynFunctionInfo {
    pub path: String,
    pub rel_file: String,
    pub fn_name: String,
    pub is_inherent_impl: bool,
    pub is_trait_impl: bool,
    pub self_type: Option<String>,
    pub trait_path: Option<String>,
    pub line: usize,
    pub col: usize,
    pub is_public: bool,
    pub cfg_attrs: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct SynCrateScan {
    pub filtered_fns: BTreeMap<String, SynFunctionInfo>,
    pub all_fns: BTreeMap<String, SynFunctionInfo>,
    pub derive_spans: BTreeSet<(String, usize)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlbcFunctionInfo {
    pub path: String,
    pub rel_file: Option<String>,
    pub line: Option<usize>,
    pub col: Option<usize>,
    pub direct_callees: BTreeSet<String>,
}

#[derive(Debug, Clone, Default)]
pub struct LlbcParseResult {
    pub llbc_path: PathBuf,
    pub functions: BTreeMap<String, LlbcFunctionInfo>,
    pub skipped_derived_helper_impls: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct FunctionCoverageRecord {
    pub function: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lean_const: Option<String>,
    pub source: String,
    pub file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub col: Option<usize>,
    pub is_public: Option<bool>,
    pub cfg_attrs: Vec<String>,
    pub mapped_theorems: Vec<String>,
    pub registration_status: String,
    pub mapping_grounding: String,
    pub theorem_verification_status: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PendingObligation {
    pub function: String,
    pub file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub col: Option<usize>,
    pub source: String,
    pub reason: String,
    pub cfg_attrs: Vec<String>,
    pub mapped_theorems: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CoverageSummary {
    pub discovered_syn_functions: usize,
    pub discovered_llbc_functions: usize,
    pub skipped_derived_helper_impls: usize,
    pub registered_mapped_functions: usize,
    pub waived_functions: usize,
    pub contract_covered_theorems_verified_functions: usize,
    pub mapped_theorem_failed_functions: usize,
    pub ungrounded_mappings: usize,
    pub unmapped_functions: usize,
    pub syn_only_unextracted_functions: usize,
    pub llbc_only_functions: usize,
    pub stale_obligations: usize,
    pub invalid_waivers: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct CoverageReport {
    pub enabled: bool,
    pub passed: bool,
    pub scope_note: String,
    pub llbc_path: Option<String>,
    pub summary: CoverageSummary,
    pub functions: Vec<FunctionCoverageRecord>,
    pub pending_obligations: Vec<PendingObligation>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LlbcImplKind {
    Free,
    Inherent,
    Trait(usize),
}

#[derive(Debug)]
struct LlbcTraitImplMeta {
    trait_decl_id: usize,
    method_fun_ids: Vec<Option<usize>>,
}

#[derive(Debug)]
struct RawLlbcDecl {
    decl_index: usize,
    path_parts: Vec<String>,
    impl_kind: LlbcImplKind,
    has_closure_segment: bool,
    method_name: String,
    rel_file: Option<String>,
    line: Option<usize>,
    col: Option<usize>,
    callee_indices: BTreeSet<usize>,
}

/// Scan a Rust crate's non-test functions (free functions, inherent impl methods, AND explicit
/// business trait impl methods) using `syn`, tracking canonical module-qualified paths
/// (`crate::mod::fn`, `crate::mod::Type::method`, `crate::mod::<Type as Trait>::method`),
/// source line/col, non-test `#[cfg(...)]` attributes, and `#[derive(...)]` spans.
pub fn scan_rust_crate_functions(
    crate_root: &Path,
    crate_ident: &str,
    coverage_cfg: &CoverageConfig,
) -> Result<BTreeMap<String, SynFunctionInfo>> {
    Ok(scan_rust_crate_full(crate_root, crate_ident, coverage_cfg)?.filtered_fns)
}

pub fn scan_rust_crate_full(
    crate_root: &Path,
    crate_ident: &str,
    coverage_cfg: &CoverageConfig,
) -> Result<SynCrateScan> {
    let entry_files = resolve_crate_entry_files(crate_root)?;
    let mut all_fns = BTreeMap::new();
    let mut derive_spans = BTreeSet::new();
    for entry in entry_files {
        let mod_prefix = vec![crate_ident.to_string()];
        scan_rust_file(
            crate_root,
            &entry,
            &mod_prefix,
            &[],
            &mut all_fns,
            &mut derive_spans,
        )?;
    }
    let filtered_fns = filter_syn_functions(all_fns.clone(), coverage_cfg);
    Ok(SynCrateScan {
        filtered_fns,
        all_fns,
        derive_spans,
    })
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
    derive_spans: &mut BTreeSet<(String, usize)>,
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
        derive_spans,
    )
}

#[allow(clippy::too_many_arguments)]
fn scan_items(
    crate_root: &Path,
    current_file: &Path,
    rel_file: &str,
    items: &[Item],
    mod_prefix: &[String],
    inherited_cfgs: &[String],
    out: &mut BTreeMap<String, SynFunctionInfo>,
    derive_spans: &mut BTreeSet<(String, usize)>,
) -> Result<()> {
    for item in items {
        match item {
            Item::Fn(func) => {
                record_free_fn(func, rel_file, mod_prefix, inherited_cfgs, out);
            }
            Item::Impl(item_impl) => {
                record_impl_fns(item_impl, rel_file, mod_prefix, inherited_cfgs, out);
            }
            Item::Struct(s) => {
                if !has_cfg_test(&s.attrs) {
                    collect_derive_attr_spans(&s.attrs, rel_file, derive_spans);
                }
            }
            Item::Enum(e) => {
                if !has_cfg_test(&e.attrs) {
                    collect_derive_attr_spans(&e.attrs, rel_file, derive_spans);
                }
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
                    derive_spans,
                )?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn collect_derive_attr_spans(
    attrs: &[Attribute],
    rel_file: &str,
    derive_spans: &mut BTreeSet<(String, usize)>,
) {
    for attr in attrs {
        if attr.path().is_ident("derive") {
            let start = attr.span().start().line;
            let end = attr.span().end().line;
            for line in start..=end {
                derive_spans.insert((rel_file.to_string(), line));
            }
        }
    }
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
    let fn_name = func.sig.ident.to_string();
    let path = format!("{}::{fn_name}", mod_prefix.join("::"));
    let start = func.sig.fn_token.span().start();
    out.insert(
        path.clone(),
        SynFunctionInfo {
            path,
            rel_file: rel_file.to_string(),
            fn_name,
            is_inherent_impl: false,
            is_trait_impl: false,
            self_type: None,
            trait_path: None,
            line: start.line,
            col: start.column,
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
    if has_cfg_test(&item_impl.attrs) {
        return;
    }
    let Some(ty_name) = extract_impl_type_name(&item_impl.self_ty) else {
        return;
    };
    let trait_path = item_impl
        .trait_
        .as_ref()
        .map(|(_, path, _)| format_syn_trait_path(path));
    let is_trait_impl = trait_path.is_some();
    let impl_cfgs = merge_cfgs(inherited_cfgs, &item_impl.attrs);

    for member in &item_impl.items {
        let ImplItem::Fn(method) = member else {
            continue;
        };
        if has_cfg_test(&method.attrs) {
            continue;
        }
        let cfgs = merge_cfgs(&impl_cfgs, &method.attrs);
        let fn_name = method.sig.ident.to_string();
        let path = match &trait_path {
            Some(tr) => format!(
                "{}::<{} as {tr}>::{fn_name}",
                mod_prefix.join("::"),
                ty_name
            ),
            None => format!("{}::{}::{fn_name}", mod_prefix.join("::"), ty_name),
        };
        let start = method.sig.fn_token.span().start();
        let is_public = if is_trait_impl {
            true
        } else {
            matches!(method.vis, Visibility::Public(_))
        };
        out.insert(
            path.clone(),
            SynFunctionInfo {
                path,
                rel_file: rel_file.to_string(),
                fn_name,
                is_inherent_impl: !is_trait_impl,
                is_trait_impl,
                self_type: Some(ty_name.clone()),
                trait_path: trait_path.clone(),
                line: start.line,
                col: start.column,
                is_public,
                cfg_attrs: cfgs,
            },
        );
    }
}

fn format_syn_trait_path(path: &syn::Path) -> String {
    let segs: Vec<String> = path
        .segments
        .iter()
        .map(|s| s.ident.to_string())
        .filter(|s| !matches!(s.as_str(), "self" | "super" | "crate"))
        .collect();
    if segs.is_empty() {
        path.segments
            .last()
            .map(|s| s.ident.to_string())
            .unwrap_or_default()
    } else {
        segs.join("::")
    }
}

fn extract_impl_type_name(ty: &Type) -> Option<String> {
    if let Type::Path(tp) = ty {
        return tp.path.segments.last().map(|s| s.ident.to_string());
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn scan_mod_item(
    crate_root: &Path,
    current_file: &Path,
    rel_file: &str,
    item_mod: &ItemMod,
    mod_prefix: &[String],
    inherited_cfgs: &[String],
    out: &mut BTreeMap<String, SynFunctionInfo>,
    derive_spans: &mut BTreeSet<(String, usize)>,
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
            derive_spans,
        );
    }

    let child_file =
        resolve_submodule_file(current_file, &item_mod.ident.to_string(), &item_mod.attrs)?;
    scan_rust_file(
        crate_root,
        &child_file,
        &next_prefix,
        &next_cfgs,
        out,
        derive_spans,
    )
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

/// Parse Charon's `.llbc` JSON output fail-closed:
/// - Rejects `has_errors != false`, missing `charon_version`, mismatched `translated.crate_name`,
///   and malformed/unsupported schemas.
/// - Disambiguates inherent `impl` methods (e.g. `ByDay::ready` vs `ByMonth::ready`) using
///   `item_meta.span` file + line + column + method name matched uniquely against `syn`, failing
///   closed on any ambiguity or duplicate resolved path.
/// - Extracts local-to-local call-graph edges (`Regular.kind.Fun`) for dependency grounding.
pub fn parse_charon_llbc_functions(
    isolated_crate_dir: &Path,
    crate_ident: &str,
    syn_fns: &BTreeMap<String, SynFunctionInfo>,
) -> Result<(PathBuf, BTreeMap<String, LlbcFunctionInfo>)> {
    let empty_derives = BTreeSet::new();
    let parsed =
        parse_charon_llbc_with_context(isolated_crate_dir, crate_ident, syn_fns, &empty_derives)?;
    Ok((parsed.llbc_path, parsed.functions))
}

pub fn parse_charon_llbc_with_context(
    isolated_crate_dir: &Path,
    crate_ident: &str,
    all_syn_fns: &BTreeMap<String, SynFunctionInfo>,
    derive_spans: &BTreeSet<(String, usize)>,
) -> Result<LlbcParseResult> {
    let llbc_path = find_llbc_file(isolated_crate_dir, crate_ident)?;
    let raw = fs::read_to_string(&llbc_path)
        .with_context(|| format!("failed to read Charon LLBC {}", llbc_path.display()))?;
    let parsed: Value = serde_json::from_str(&raw)
        .with_context(|| format!("malformed Charon LLBC JSON at {}", llbc_path.display()))?;

    validate_llbc_envelope(&parsed, crate_ident, &llbc_path)?;
    let translated = parsed
        .get("translated")
        .context("LLBC missing `translated` object")?;
    let file_table = parse_llbc_file_table(translated)?;
    let trait_decls = parse_llbc_trait_decls(translated);
    let trait_impls = parse_llbc_trait_impls(translated);
    let fun_decls = translated
        .get("fun_decls")
        .and_then(Value::as_array)
        .with_context(|| {
            format!(
                "unsupported Charon LLBC schema in {}: missing `translated.fun_decls` array",
                llbc_path.display()
            )
        })?;

    let raw_decls = collect_raw_local_decls(fun_decls, &file_table, &trait_impls)?;
    let (functions, skipped_derived_helper_impls) = resolve_and_link_llbc_decls(
        &raw_decls,
        all_syn_fns,
        derive_spans,
        &trait_decls,
        &trait_impls,
    )?;
    Ok(LlbcParseResult {
        llbc_path,
        functions,
        skipped_derived_helper_impls,
    })
}

fn parse_llbc_trait_decls(translated: &Value) -> BTreeMap<usize, String> {
    let mut map = BTreeMap::new();
    let Some(decls) = translated.get("trait_decls").and_then(Value::as_array) else {
        return map;
    };
    for (idx, td) in decls.iter().enumerate() {
        let Some(name_elems) = td
            .get("item_meta")
            .and_then(|m| m.get("name"))
            .and_then(Value::as_array)
        else {
            continue;
        };
        let parts: Vec<String> = name_elems
            .iter()
            .filter_map(|e| {
                e.get("Ident")
                    .and_then(Value::as_array)
                    .and_then(|arr| arr.first())
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .collect();
        if !parts.is_empty() {
            map.insert(idx, parts.join("::"));
        }
    }
    map
}

fn parse_llbc_trait_impls(translated: &Value) -> BTreeMap<usize, LlbcTraitImplMeta> {
    let mut map = BTreeMap::new();
    let Some(impls) = translated.get("trait_impls").and_then(Value::as_array) else {
        return map;
    };
    for (idx, ti) in impls.iter().enumerate() {
        let Some(td_id) = ti
            .get("impl_trait")
            .and_then(|t| t.get("id"))
            .and_then(Value::as_u64)
        else {
            continue;
        };
        let method_fun_ids = ti
            .get("methods")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .map(|m| {
                        m.get("skip_binder")
                            .and_then(|sb| sb.get("id"))
                            .and_then(Value::as_u64)
                            .map(|v| v as usize)
                    })
                    .collect()
            })
            .unwrap_or_default();
        map.insert(
            idx,
            LlbcTraitImplMeta {
                trait_decl_id: td_id as usize,
                method_fun_ids,
            },
        );
    }
    map
}

fn validate_llbc_envelope(parsed: &Value, crate_ident: &str, llbc_path: &Path) -> Result<()> {
    let version = parsed
        .get("charon_version")
        .and_then(Value::as_str)
        .unwrap_or("");
    if version.is_empty() {
        bail!(
            "unsupported Charon LLBC schema in {}: missing non-empty `charon_version`",
            llbc_path.display()
        );
    }
    match parsed.get("has_errors").and_then(Value::as_bool) {
        Some(false) => {}
        Some(true) => bail!(
            "Charon LLBC {} reported translation errors (`has_errors = true`); refusing partial coverage",
            llbc_path.display()
        ),
        None => bail!(
            "unsupported Charon LLBC schema in {}: missing boolean `has_errors`",
            llbc_path.display()
        ),
    }
    let llbc_crate = parsed
        .get("translated")
        .and_then(|t| t.get("crate_name"))
        .and_then(Value::as_str)
        .with_context(|| {
            format!(
                "unsupported Charon LLBC schema in {}: missing `translated.crate_name`",
                llbc_path.display()
            )
        })?;
    if llbc_crate != crate_ident {
        bail!(
            "Charon LLBC crate_name `{llbc_crate}` contradicts target crate `{crate_ident}` in {}",
            llbc_path.display()
        );
    }
    Ok(())
}

fn parse_llbc_file_table(translated: &Value) -> Result<BTreeMap<u64, String>> {
    let mut map = BTreeMap::new();
    let Some(files) = translated.get("files").and_then(Value::as_array) else {
        return Ok(map);
    };
    for file in files {
        let Some(id) = file.get("id").and_then(Value::as_u64) else {
            continue;
        };
        let local_name = file
            .get("name")
            .and_then(|n| n.get("Local"))
            .and_then(Value::as_str);
        if let Some(rel) = local_name {
            map.insert(id, rel.replace('\\', "/"));
        }
    }
    Ok(map)
}

fn collect_raw_local_decls(
    fun_decls: &[Value],
    file_table: &BTreeMap<u64, String>,
    trait_impls: &BTreeMap<usize, LlbcTraitImplMeta>,
) -> Result<Vec<RawLlbcDecl>> {
    let mut out = Vec::new();
    for (idx, decl) in fun_decls.iter().enumerate() {
        if decl.is_null() {
            continue;
        }
        if let Some(raw) = parse_raw_local_decl(decl, idx, file_table, trait_impls)? {
            out.push(raw);
        }
    }
    Ok(out)
}

fn parse_raw_local_decl(
    decl: &Value,
    idx: usize,
    file_table: &BTreeMap<u64, String>,
    trait_impls: &BTreeMap<usize, LlbcTraitImplMeta>,
) -> Result<Option<RawLlbcDecl>> {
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
    let (path_parts, impl_kind, has_closure_segment) = extract_llbc_name_parts(name_elems, idx)?;
    let method_name = path_parts
        .last()
        .cloned()
        .with_context(|| format!("LLBC fun_decl[{idx}] empty name"))?;
    let (rel_file, line, col) = extract_llbc_span(item_meta.get("span"), file_table);
    let mut callee_indices = BTreeSet::new();
    if let Some(body) = decl.get("body") {
        collect_regular_fun_callees(body, trait_impls, &mut callee_indices);
    }

    Ok(Some(RawLlbcDecl {
        decl_index: idx,
        path_parts,
        impl_kind,
        has_closure_segment,
        method_name,
        rel_file,
        line,
        col,
        callee_indices,
    }))
}

fn extract_llbc_name_parts(
    elems: &[Value],
    idx: usize,
) -> Result<(Vec<String>, LlbcImplKind, bool)> {
    let mut parts = Vec::new();
    let mut impl_kind = LlbcImplKind::Free;
    let mut has_closure_segment = false;
    for elem in elems {
        if let Some(ident_arr) = elem.get("Ident").and_then(Value::as_array) {
            let ident = ident_arr
                .first()
                .and_then(Value::as_str)
                .with_context(|| format!("LLBC fun_decl[{idx}] malformed `Ident` element"))?;
            if ident.contains("closure") || ident == "{closure}" {
                has_closure_segment = true;
            }
            parts.push(ident.to_string());
        } else if let Some(impl_obj) = elem.get("Impl") {
            if let Some(trait_impl_id) = impl_obj.get("Trait").and_then(Value::as_u64) {
                impl_kind = LlbcImplKind::Trait(trait_impl_id as usize);
            } else if impl_obj.get("Ty").is_some() {
                impl_kind = LlbcImplKind::Inherent;
            } else {
                bail!("LLBC fun_decl[{idx}] contains unsupported `Impl` variant: {impl_obj}");
            }
        } else {
            bail!(
                "LLBC fun_decl[{idx}] contains unsupported path element in `item_meta.name`: {elem}"
            );
        }
    }
    if parts.is_empty() {
        bail!("LLBC fun_decl[{idx}] resolved to an empty function path");
    }
    Ok((parts, impl_kind, has_closure_segment))
}

fn extract_llbc_span(
    span: Option<&Value>,
    file_table: &BTreeMap<u64, String>,
) -> (Option<String>, Option<usize>, Option<usize>) {
    let Some(span_val) = span else {
        return (None, None, None);
    };
    let data = span_val
        .get("Untagged")
        .and_then(|u| u.get("data"))
        .or_else(|| {
            span_val
                .get("Value")
                .and_then(Value::as_array)
                .and_then(|arr| arr.get(1))
                .and_then(|v| v.get("data"))
        })
        .or_else(|| span_val.get("data"));
    let Some(data) = data else {
        return (None, None, None);
    };
    let file_id = data.get("file_id").and_then(Value::as_u64);
    let rel_file = file_id.and_then(|id| file_table.get(&id).cloned());
    let line = data
        .get("beg")
        .and_then(|b| b.get("line"))
        .and_then(Value::as_u64)
        .map(|v| v as usize);
    let col = data
        .get("beg")
        .and_then(|b| b.get("col"))
        .and_then(Value::as_u64)
        .map(|v| v as usize);
    (rel_file, line, col)
}

fn collect_regular_fun_callees(
    val: &Value,
    trait_impls: &BTreeMap<usize, LlbcTraitImplMeta>,
    out: &mut BTreeSet<usize>,
) {
    match val {
        Value::Object(map) => {
            if let Some(regular) = map.get("Regular") {
                extract_callee_from_regular(regular, trait_impls, out);
            }
            for child in map.values() {
                collect_regular_fun_callees(child, trait_impls, out);
            }
        }
        Value::Array(items) => {
            for child in items {
                collect_regular_fun_callees(child, trait_impls, out);
            }
        }
        _ => {}
    }
}

fn extract_callee_from_regular(
    regular: &Value,
    trait_impls: &BTreeMap<usize, LlbcTraitImplMeta>,
    out: &mut BTreeSet<usize>,
) {
    let Some(kind) = regular.get("kind") else {
        return;
    };
    if let Some(fun_id) = kind.get("Fun").and_then(Value::as_u64) {
        out.insert(fun_id as usize);
        return;
    }
    let Some(tm) = kind.get("TraitMethod").and_then(Value::as_array) else {
        return;
    };
    if let Some(fun_id) = tm.get(2).and_then(Value::as_u64) {
        out.insert(fun_id as usize);
    }
    let ti_id = tm
        .first()
        .and_then(|r| r.get("kind"))
        .and_then(|k| k.get("TraitImpl"))
        .and_then(|ti| ti.get("id"))
        .and_then(Value::as_u64);
    if let Some(id) = ti_id {
        if let Some(meta) = trait_impls.get(&(id as usize)) {
            for fun_id in meta.method_fun_ids.iter().flatten() {
                out.insert(*fun_id);
            }
        }
    }
}

fn resolve_and_link_llbc_decls(
    raw_decls: &[RawLlbcDecl],
    all_syn_fns: &BTreeMap<String, SynFunctionInfo>,
    derive_spans: &BTreeSet<(String, usize)>,
    trait_decls: &BTreeMap<usize, String>,
    trait_impls: &BTreeMap<usize, LlbcTraitImplMeta>,
) -> Result<(BTreeMap<String, LlbcFunctionInfo>, usize)> {
    let mut index_to_path: BTreeMap<usize, String> = BTreeMap::new();
    let mut seen_paths = BTreeSet::new();
    let mut skipped_derived = 0usize;

    for raw in raw_decls {
        let Some(resolved_path) =
            resolve_single_llbc_path(raw, all_syn_fns, derive_spans, trait_decls, trait_impls)?
        else {
            skipped_derived += 1;
            continue;
        };
        if !seen_paths.insert(resolved_path.clone()) {
            bail!(
                "duplicate resolved Charon LLBC function path `{resolved_path}` (ambiguous inherent/trait impl or overload)"
            );
        }
        index_to_path.insert(raw.decl_index, resolved_path);
    }

    let mut out = BTreeMap::new();
    for raw in raw_decls {
        let Some(path) = index_to_path.get(&raw.decl_index).cloned() else {
            continue;
        };
        let direct_callees: BTreeSet<String> = raw
            .callee_indices
            .iter()
            .filter_map(|callee_idx| index_to_path.get(callee_idx).cloned())
            .filter(|callee| callee != &path)
            .collect();
        out.insert(
            path.clone(),
            LlbcFunctionInfo {
                path,
                rel_file: raw.rel_file.clone(),
                line: raw.line,
                col: raw.col,
                direct_callees,
            },
        );
    }
    Ok((out, skipped_derived))
}

fn resolve_single_llbc_path(
    raw: &RawLlbcDecl,
    all_syn_fns: &BTreeMap<String, SynFunctionInfo>,
    derive_spans: &BTreeSet<(String, usize)>,
    trait_decls: &BTreeMap<usize, String>,
    trait_impls: &BTreeMap<usize, LlbcTraitImplMeta>,
) -> Result<Option<String>> {
    match raw.impl_kind {
        LlbcImplKind::Free => Ok(Some(raw.path_parts.join("::"))),
        LlbcImplKind::Inherent => resolve_inherent_llbc_path(raw, all_syn_fns).map(Some),
        LlbcImplKind::Trait(ti_id) => resolve_trait_llbc_path(
            raw,
            ti_id,
            all_syn_fns,
            derive_spans,
            trait_decls,
            trait_impls,
        ),
    }
}

fn resolve_inherent_llbc_path(
    raw: &RawLlbcDecl,
    all_syn_fns: &BTreeMap<String, SynFunctionInfo>,
) -> Result<String> {
    let Some(rel_file) = raw.rel_file.as_deref() else {
        bail!(
            "LLBC inherent impl method `{}` (fun_decl[{}]) lacks source file span; cannot disambiguate safely",
            raw.method_name,
            raw.decl_index
        );
    };
    let Some(line) = raw.line else {
        bail!(
            "LLBC inherent impl method `{}` in `{rel_file}` lacks line span; cannot disambiguate safely",
            raw.method_name
        );
    };

    let mut line_matches: Vec<&SynFunctionInfo> = all_syn_fns
        .values()
        .filter(|s| {
            s.is_inherent_impl
                && s.fn_name == raw.method_name
                && s.rel_file == rel_file
                && s.line == line
        })
        .collect();

    if line_matches.len() > 1 {
        if let Some(col) = raw.col {
            line_matches.retain(|s| s.col >= col && s.col <= col.saturating_add(16));
        }
    }

    match line_matches.len() {
        1 => Ok(line_matches[0].path.clone()),
        0 => bail!(
            "LLBC inherent impl method `{}` at `{rel_file}:{line}` could not be uniquely matched to any `syn` inherent impl method",
            raw.method_name
        ),
        n => bail!(
            "ambiguous LLBC inherent impl method `{}` at `{rel_file}:{line}` matched {n} `syn` methods",
            raw.method_name
        ),
    }
}

fn resolve_trait_llbc_path(
    raw: &RawLlbcDecl,
    ti_id: usize,
    all_syn_fns: &BTreeMap<String, SynFunctionInfo>,
    derive_spans: &BTreeSet<(String, usize)>,
    trait_decls: &BTreeMap<usize, String>,
    trait_impls: &BTreeMap<usize, LlbcTraitImplMeta>,
) -> Result<Option<String>> {
    let trait_full_path = trait_impls
        .get(&ti_id)
        .and_then(|meta| trait_decls.get(&meta.trait_decl_id))
        .map(String::as_str);

    if let (Some(rel_file), Some(line)) = (raw.rel_file.as_deref(), raw.line) {
        let mut matches: Vec<&SynFunctionInfo> = all_syn_fns
            .values()
            .filter(|s| {
                s.is_trait_impl
                    && s.fn_name == raw.method_name
                    && s.rel_file == rel_file
                    && s.line == line
                    && trait_paths_compatible(s.trait_path.as_deref(), trait_full_path)
            })
            .collect();
        if matches.len() > 1 {
            if let Some(col) = raw.col {
                matches.retain(|s| s.col >= col && s.col <= col.saturating_add(16));
            }
        }
        match matches.len() {
            1 => return Ok(Some(matches[0].path.clone())),
            n if n > 1 => bail!(
                "ambiguous LLBC trait impl method `{}` at `{rel_file}:{line}` matched {n} `syn` trait impl methods",
                raw.method_name
            ),
            _ => {}
        }
    }

    if is_compiler_or_derive_helper_impl(raw, trait_full_path, derive_spans) {
        return Ok(None);
    }

    // Fail-closed: any unmatched local non-derive trait impl MUST remain visible as an unmapped
    // `llbc_only` function instead of being silently skipped.
    let prefix = if raw.path_parts.len() > 1 {
        raw.path_parts[..raw.path_parts.len() - 1].join("::")
    } else {
        raw.path_parts.join("::")
    };
    let trait_label = trait_full_path.unwrap_or("UnknownTrait");
    Ok(Some(format!(
        "{prefix}::<impl#{ti_id} as {trait_label}>::{}",
        raw.method_name
    )))
}

fn trait_paths_compatible(syn_trait: Option<&str>, llbc_trait: Option<&str>) -> bool {
    let (Some(syn_tr), Some(llbc_tr)) = (syn_trait, llbc_trait) else {
        return true;
    };
    if syn_tr == llbc_tr {
        return true;
    }
    let syn_segs: Vec<&str> = syn_tr.split("::").collect();
    let llbc_segs: Vec<&str> = llbc_tr.split("::").collect();
    if syn_segs.len() > llbc_segs.len() {
        return false;
    }
    llbc_segs[llbc_segs.len() - syn_segs.len()..] == syn_segs[..]
}

fn is_compiler_or_derive_helper_impl(
    raw: &RawLlbcDecl,
    trait_full_path: Option<&str>,
    derive_spans: &BTreeSet<(String, usize)>,
) -> bool {
    let Some(tr) = trait_full_path else {
        return false;
    };
    if COMPILER_CLOSURE_TRAITS.contains(&tr) {
        return raw.has_closure_segment
            || matches!(raw.method_name.as_str(), "call_once" | "call_mut" | "call");
    }
    if !STANDARD_DERIVE_TRAITS.contains(&tr) {
        return false;
    }
    if let (Some(file), Some(line)) = (raw.rel_file.as_deref(), raw.line) {
        if derive_spans.contains(&(file.to_string(), line)) {
            return true;
        }
    }
    derive_spans.is_empty() && raw.method_name == "assert_fields_are_eq"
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

pub struct CoverageEvalInput<'a> {
    pub contract: &'a ResolvedContract,
    pub baseline_contract: Option<&'a ResolvedContract>,
    pub syn_fns: &'a BTreeMap<String, SynFunctionInfo>,
    pub llbc_fns: &'a BTreeMap<String, LlbcFunctionInfo>,
    pub llbc_path: Option<&'a Path>,
    pub skipped_derived_helper_impls: usize,
    pub lean_const_by_function: &'a BTreeMap<String, String>,
    pub proved_theorems: &'a BTreeSet<String>,
    pub elaborated_type_constants: &'a BTreeMap<String, BTreeSet<String>>,
}

/// Align every discovered Charon LLBC function/impl strictly 1-to-1 to its exact Lean
/// fully-qualified constant name extracted from the assembled Lean modules.
/// Never fuzzy-matches by short method name: trait impls MUST match uniquely by source span,
/// method suffix, and self/trait identity (`SelfType`, `Trait`, `method`).
pub fn build_lean_const_map(
    llbc_fns: &BTreeMap<String, LlbcFunctionInfo>,
    all_syn_fns: &BTreeMap<String, SynFunctionInfo>,
    extracted_decls: &[ExtractedLeanDecl],
) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (func_path, llbc) in llbc_fns {
        let syn_info = all_syn_fns.get(func_path);
        let is_trait_impl =
            syn_info.map(|s| s.is_trait_impl).unwrap_or(false) || func_path.contains(" as ");
        if is_trait_impl {
            if let Some(fqn) =
                match_trait_impl_lean_const(func_path, llbc, syn_info, extracted_decls)
            {
                map.insert(func_path.clone(), fqn);
            }
            continue;
        }
        let expected = func_path.replace("::", ".");
        if extracted_decls.is_empty() || extracted_decls.iter().any(|d| d.lean_fqn == expected) {
            map.insert(func_path.clone(), expected);
        } else if let Some(fqn) = match_by_exact_span(llbc, func_path, extracted_decls) {
            map.insert(func_path.clone(), fqn);
        }
    }
    map
}

fn match_trait_impl_lean_const(
    func_path: &str,
    llbc: &LlbcFunctionInfo,
    syn_info: Option<&SynFunctionInfo>,
    decls: &[ExtractedLeanDecl],
) -> Option<String> {
    let method_name = func_path.rsplit("::").next()?;
    let method_suffix = format!(".{method_name}");
    let (file, line) = (llbc.rel_file.as_deref()?, llbc.line?);
    let self_ty = syn_info.and_then(|s| s.self_type.as_deref());
    let trait_short = syn_info
        .and_then(|s| s.trait_path.as_deref())
        .and_then(|p| p.rsplit("::").next());

    let mut matches: Vec<&ExtractedLeanDecl> = decls
        .iter()
        .filter(|d| {
            d.lean_fqn.ends_with(&method_suffix)
                && d.lean_fqn.contains(".Insts.")
                && d.source_file.as_deref() == Some(file)
                && d.source_line == Some(line)
                && doc_matches_trait_identity(d.rust_doc_path.as_deref(), self_ty, trait_short)
        })
        .collect();
    if matches.len() > 1 {
        if let Some(col) = llbc.col {
            matches.retain(|d| d.source_col == Some(col));
        }
    }
    (matches.len() == 1).then(|| matches[0].lean_fqn.clone())
}

fn doc_matches_trait_identity(
    rust_doc_path: Option<&str>,
    self_ty: Option<&str>,
    trait_short: Option<&str>,
) -> bool {
    let Some(doc) = rust_doc_path else {
        return true;
    };
    if let Some(ty) = self_ty {
        let has_for_ty = doc.contains(&format!("for {ty}"))
            || doc.contains(&format!("::{ty}}}"))
            || doc.contains(&format!("::{ty}<"));
        if !has_for_ty {
            return false;
        }
    }
    if let Some(tr) = trait_short {
        let has_trait = doc.contains(&format!("impl {tr} "))
            || doc.contains(&format!("::{tr} "))
            || doc.contains(&format!("::{tr}<"));
        if !has_trait {
            return false;
        }
    }
    true
}

fn match_by_exact_span(
    llbc: &LlbcFunctionInfo,
    func_path: &str,
    decls: &[ExtractedLeanDecl],
) -> Option<String> {
    let method_name = func_path.rsplit("::").next()?;
    let method_suffix = format!(".{method_name}");
    let (file, line) = (llbc.rel_file.as_deref()?, llbc.line?);
    let matches: Vec<&ExtractedLeanDecl> = decls
        .iter()
        .filter(|d| {
            (d.lean_fqn == method_name || d.lean_fqn.ends_with(&method_suffix))
                && d.source_file.as_deref() == Some(file)
                && d.source_line == Some(line)
        })
        .collect();
    (matches.len() == 1).then(|| matches[0].lean_fqn.clone())
}

/// Cross-check `syn` functions, Charon `.llbc` functions & call graph, contract obligations/waivers,
/// baseline-approved mappings, and Lean-elaborated theorem-type constants.
///
/// Clearly distinguishes:
/// - **contract registration**: function mapped in contract and present in both `syn` and `.llbc`;
/// - **structural grounding**: `baseline_approved` (registered in host-pinned baseline AND directly
///   bound to the target function/impl's Lean-elaborated type constant) or `direct_elaborated_type_reference`
///   / `transitive_llbc_call` evidenced by exact Lean-elaborated constant references in `Challenge`
///   theorem types and Charon `.llbc` call-graph edges (never text tokens, comments, strings, or
///   short method-name fuzzy matches);
/// - **theorem verification**: mapped contract theorems accepted by `lake comparator` (+ `nanoda_bin`).
///
/// Mappings without verified elaborated-constant grounding are NEVER auto-passed and are emitted
/// in `pending_obligations` for independent arbitration.
pub fn evaluate_obligation_coverage(input: &CoverageEvalInput<'_>) -> CoverageReport {
    let now = current_unix_secs();
    let all_names: BTreeSet<String> = input
        .syn_fns
        .keys()
        .chain(input.llbc_fns.keys())
        .cloned()
        .collect();

    let mut summary = CoverageSummary {
        discovered_syn_functions: input.syn_fns.len(),
        discovered_llbc_functions: input.llbc_fns.len(),
        skipped_derived_helper_impls: input.skipped_derived_helper_impls,
        ..CoverageSummary::default()
    };
    let mut records = Vec::new();
    let mut pending = Vec::new();
    let mut errors = Vec::new();

    for name in &all_names {
        let syn_info = input.syn_fns.get(name);
        let in_llbc = input.llbc_fns.contains_key(name);
        let record = classify_function(
            name,
            syn_info,
            in_llbc,
            input,
            now,
            &mut summary,
            &mut pending,
            &mut errors,
        );
        records.push(record);
    }

    check_stale_obligations(
        input.contract,
        &all_names,
        &mut summary,
        &mut pending,
        &mut errors,
    );

    CoverageReport {
        enabled: true,
        passed: pending.is_empty() && errors.is_empty(),
        scope_note: "Structural obligation coverage only: verifies contract registration and exact Lean-elaborated theorem-type / Charon LLBC call-graph linkage across free functions, inherent impls, and business trait impls; Lean/nanoda kernels verify declared theorem statements, not unstated business semantics.".to_string(),
        llbc_path: input.llbc_path.map(|p| p.display().to_string()),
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
    input: &CoverageEvalInput<'_>,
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
    let lean_const = input.lean_const_by_function.get(name).cloned();
    let file = syn_info
        .map(|s| s.rel_file.clone())
        .or_else(|| input.llbc_fns.get(name).and_then(|l| l.rel_file.clone()));
    let line = syn_info
        .map(|s| s.line)
        .or_else(|| input.llbc_fns.get(name).and_then(|l| l.line));
    let col = syn_info
        .map(|s| s.col)
        .or_else(|| input.llbc_fns.get(name).and_then(|l| l.col));
    let is_public = syn_info.map(|s| s.is_public);
    let cfg_attrs = syn_info.map(|s| s.cfg_attrs.clone()).unwrap_or_default();

    if source == "syn_only" {
        return handle_syn_only(
            name,
            lean_const,
            (file, line, col),
            is_public,
            cfg_attrs,
            input.contract,
            now,
            summary,
            pending,
            errors,
        );
    }
    if source == "llbc_only" {
        summary.llbc_only_functions += 1;
    }

    if let Some(waiver) = input.contract.waivers.get(name) {
        return handle_waived_fn(
            name,
            lean_const,
            source,
            (file, line, col),
            is_public,
            cfg_attrs,
            waiver,
            now,
            summary,
            pending,
            errors,
        );
    }

    if let Some(mapped) = input.contract.obligations.get(name) {
        return handle_mapped_fn(
            name,
            lean_const,
            source,
            (file, line, col),
            is_public,
            cfg_attrs,
            mapped,
            input,
            summary,
            pending,
            errors,
        );
    }

    summary.unmapped_functions += 1;
    let reason = format!(
        "discovered function `{name}` ({source}) has no theorem obligation mapping or approved waiver"
    );
    errors.push(reason.clone());
    pending.push(PendingObligation {
        function: name.to_string(),
        file: file.clone(),
        line,
        col,
        source: source.to_string(),
        reason,
        cfg_attrs: cfg_attrs.clone(),
        mapped_theorems: Vec::new(),
    });
    FunctionCoverageRecord {
        function: name.to_string(),
        lean_const,
        source: source.to_string(),
        file,
        line,
        col,
        is_public,
        cfg_attrs,
        mapped_theorems: Vec::new(),
        registration_status: "unmapped".to_string(),
        mapping_grounding: "none".to_string(),
        theorem_verification_status: "unverified".to_string(),
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_mapped_fn(
    name: &str,
    lean_const: Option<String>,
    source: &str,
    loc: (Option<String>, Option<usize>, Option<usize>),
    is_public: Option<bool>,
    cfg_attrs: Vec<String>,
    mapped: &[String],
    input: &CoverageEvalInput<'_>,
    summary: &mut CoverageSummary,
    pending: &mut Vec<PendingObligation>,
    errors: &mut Vec<String>,
) -> FunctionCoverageRecord {
    let (file, line, col) = loc;
    summary.registered_mapped_functions += 1;
    let all_theorems_ok =
        !mapped.is_empty() && mapped.iter().all(|t| input.proved_theorems.contains(t));
    let grounding = evaluate_mapping_grounding(name, mapped, input);

    if grounding == "ungrounded_pending_arbitration" {
        summary.ungrounded_mappings += 1;
        let reason = if all_theorems_ok {
            format!(
                "mapping for `{name}` -> {mapped:?} has no verified Lean-elaborated theorem-type constant binding to this exact function/impl; requires independent arbitration"
            )
        } else {
            format!(
                "mapping for `{name}` -> {mapped:?} could not establish Lean-elaborated theorem-type or LLBC call-graph grounding (e.g. Model/Challenge failed before elaboration) and mapped theorem(s) failed verification"
            )
        };
        errors.push(reason.clone());
        pending.push(PendingObligation {
            function: name.to_string(),
            file: file.clone(),
            line,
            col,
            source: source.to_string(),
            reason,
            cfg_attrs: cfg_attrs.clone(),
            mapped_theorems: mapped.to_vec(),
        });
        return FunctionCoverageRecord {
            function: name.to_string(),
            lean_const,
            source: source.to_string(),
            file,
            line,
            col,
            is_public,
            cfg_attrs,
            mapped_theorems: mapped.to_vec(),
            registration_status: "mapped_ungrounded".to_string(),
            mapping_grounding: grounding,
            theorem_verification_status: if all_theorems_ok {
                "pending_arbitration"
            } else {
                "failed"
            }
            .to_string(),
        };
    }

    if !all_theorems_ok {
        summary.mapped_theorem_failed_functions += 1;
        pending.push(PendingObligation {
            function: name.to_string(),
            file: file.clone(),
            line,
            col,
            source: source.to_string(),
            reason: "mapped contract theorem(s) failed comparator/kernel verification".to_string(),
            cfg_attrs: cfg_attrs.clone(),
            mapped_theorems: mapped.to_vec(),
        });
        return FunctionCoverageRecord {
            function: name.to_string(),
            lean_const,
            source: source.to_string(),
            file,
            line,
            col,
            is_public,
            cfg_attrs,
            mapped_theorems: mapped.to_vec(),
            registration_status: "mapped".to_string(),
            mapping_grounding: grounding,
            theorem_verification_status: "failed".to_string(),
        };
    }

    summary.contract_covered_theorems_verified_functions += 1;
    FunctionCoverageRecord {
        function: name.to_string(),
        lean_const,
        source: source.to_string(),
        file,
        line,
        col,
        is_public,
        cfg_attrs,
        mapped_theorems: mapped.to_vec(),
        registration_status: "mapped".to_string(),
        mapping_grounding: grounding,
        theorem_verification_status: "contract_theorems_verified".to_string(),
    }
}

fn evaluate_mapping_grounding(
    func_path: &str,
    mapped_theorems: &[String],
    input: &CoverageEvalInput<'_>,
) -> String {
    let mut has_direct = false;
    let mut has_transitive = false;

    for thm_name in mapped_theorems {
        let Some(elaborated_consts) = input.elaborated_type_constants.get(thm_name.as_str()) else {
            continue;
        };
        let referenced_fns = find_elaborated_local_fns(
            elaborated_consts,
            input.llbc_fns,
            input.lean_const_by_function,
        );
        if referenced_fns.contains(func_path) {
            has_direct = true;
            break;
        }
        if any_fn_reaches_target(&referenced_fns, func_path, input.llbc_fns) {
            has_transitive = true;
        }
    }

    // Hardened baseline path: baseline registration alone (or mere call reachability without
    // direct elaborated type constant binding) NEVER bypasses elaborated-constant grounding.
    if is_baseline_approved_mapping(func_path, mapped_theorems, input.baseline_contract) {
        return if has_direct {
            "baseline_approved".to_string()
        } else {
            "ungrounded_pending_arbitration".to_string()
        };
    }

    if has_direct {
        "direct_elaborated_type_reference".to_string()
    } else if has_transitive {
        "transitive_llbc_call".to_string()
    } else {
        "ungrounded_pending_arbitration".to_string()
    }
}

fn is_baseline_approved_mapping(
    func_path: &str,
    mapped_theorems: &[String],
    baseline: Option<&ResolvedContract>,
) -> bool {
    let Some(base) = baseline else {
        return false;
    };
    let Some(base_thms) = base.obligations.get(func_path) else {
        return false;
    };
    let base_set: BTreeSet<&str> = base_thms.iter().map(String::as_str).collect();
    !mapped_theorems.is_empty()
        && mapped_theorems
            .iter()
            .all(|t| base_set.contains(t.as_str()))
}

fn find_elaborated_local_fns(
    elaborated_consts: &BTreeSet<String>,
    llbc_fns: &BTreeMap<String, LlbcFunctionInfo>,
    lean_const_by_function: &BTreeMap<String, String>,
) -> BTreeSet<String> {
    let mut matched = BTreeSet::new();
    for fn_path in llbc_fns.keys() {
        let lean_const = if let Some(explicit) = lean_const_by_function.get(fn_path) {
            explicit.clone()
        } else if fn_path.contains(" as ") {
            // Trait impls MUST have an exact aligned Lean constant; never guess by short name.
            continue;
        } else {
            fn_path.replace("::", ".")
        };
        if elaborated_consts.contains(&lean_const) {
            matched.insert(fn_path.clone());
        }
    }
    matched
}

fn any_fn_reaches_target(
    starts: &BTreeSet<String>,
    target: &str,
    llbc_fns: &BTreeMap<String, LlbcFunctionInfo>,
) -> bool {
    let mut visited = BTreeSet::new();
    let mut queue: VecDeque<String> = starts.iter().cloned().collect();
    while let Some(curr) = queue.pop_front() {
        if !visited.insert(curr.clone()) {
            continue;
        }
        if curr == target {
            return true;
        }
        if let Some(info) = llbc_fns.get(&curr) {
            for callee in &info.direct_callees {
                if !visited.contains(callee) {
                    queue.push_back(callee.clone());
                }
            }
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn handle_syn_only(
    name: &str,
    lean_const: Option<String>,
    loc: (Option<String>, Option<usize>, Option<usize>),
    is_public: Option<bool>,
    cfg_attrs: Vec<String>,
    contract: &ResolvedContract,
    now: i64,
    summary: &mut CoverageSummary,
    pending: &mut Vec<PendingObligation>,
    errors: &mut Vec<String>,
) -> FunctionCoverageRecord {
    let (file, line, col) = loc;
    if let Some(waiver) = contract.waivers.get(name) {
        if validate_waiver_runtime(waiver, now).is_none() {
            summary.waived_functions += 1;
            return FunctionCoverageRecord {
                function: name.to_string(),
                lean_const,
                source: "syn_only".to_string(),
                file,
                line,
                col,
                is_public,
                cfg_attrs,
                mapped_theorems: Vec::new(),
                registration_status: "waived".to_string(),
                mapping_grounding: "baseline_waiver".to_string(),
                theorem_verification_status: "waived".to_string(),
            };
        }
        summary.invalid_waivers += 1;
    }
    summary.syn_only_unextracted_functions += 1;
    let mapped = contract.obligations.get(name).cloned().unwrap_or_default();
    let reason = format!(
        "function `{name}` exists in Rust source (`syn`) but was NOT extracted into Charon `.llbc` (possible cfg/namespace exclusion); cannot be silently counted as proven"
    );
    errors.push(reason.clone());
    pending.push(PendingObligation {
        function: name.to_string(),
        file: file.clone(),
        line,
        col,
        source: "syn_only".to_string(),
        reason,
        cfg_attrs: cfg_attrs.clone(),
        mapped_theorems: mapped.clone(),
    });
    FunctionCoverageRecord {
        function: name.to_string(),
        lean_const,
        source: "syn_only".to_string(),
        file,
        line,
        col,
        is_public,
        cfg_attrs,
        mapped_theorems: mapped,
        registration_status: "syn_only_unextracted".to_string(),
        mapping_grounding: "none".to_string(),
        theorem_verification_status: "blocked_unextracted".to_string(),
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_waived_fn(
    name: &str,
    lean_const: Option<String>,
    source: &str,
    loc: (Option<String>, Option<usize>, Option<usize>),
    is_public: Option<bool>,
    cfg_attrs: Vec<String>,
    waiver: &crate::contract::FunctionWaiver,
    now: i64,
    summary: &mut CoverageSummary,
    pending: &mut Vec<PendingObligation>,
    errors: &mut Vec<String>,
) -> FunctionCoverageRecord {
    let (file, line, col) = loc;
    if let Some(err) = validate_waiver_runtime(waiver, now) {
        summary.invalid_waivers += 1;
        errors.push(err.clone());
        pending.push(PendingObligation {
            function: name.to_string(),
            file: file.clone(),
            line,
            col,
            source: source.to_string(),
            reason: err,
            cfg_attrs: cfg_attrs.clone(),
            mapped_theorems: Vec::new(),
        });
        return FunctionCoverageRecord {
            function: name.to_string(),
            lean_const,
            source: source.to_string(),
            file,
            line,
            col,
            is_public,
            cfg_attrs,
            mapped_theorems: Vec::new(),
            registration_status: "waiver_rejected".to_string(),
            mapping_grounding: "none".to_string(),
            theorem_verification_status: "unverified".to_string(),
        };
    }
    summary.waived_functions += 1;
    FunctionCoverageRecord {
        function: name.to_string(),
        lean_const,
        source: source.to_string(),
        file,
        line,
        col,
        is_public,
        cfg_attrs,
        mapped_theorems: Vec::new(),
        registration_status: "waived".to_string(),
        mapping_grounding: "baseline_waiver".to_string(),
        theorem_verification_status: "waived".to_string(),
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
                line: None,
                col: None,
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
    fn llbc_parser_rejects_missing_malformed_has_errors_and_crate_mismatch() {
        let dir = tempdir().unwrap();
        let empty = BTreeMap::new();
        assert!(parse_charon_llbc_functions(dir.path(), "demo", &empty).is_err());

        let llbc_dir = dir.path().join("proofs/lean/llbc");
        fs::create_dir_all(&llbc_dir).unwrap();
        fs::write(llbc_dir.join("demo.llbc"), "{ not valid json").unwrap();
        assert!(parse_charon_llbc_functions(dir.path(), "demo", &empty).is_err());

        fs::write(
            llbc_dir.join("demo.llbc"),
            r#"{"charon_version":"0.1.333","has_errors":true,"translated":{"crate_name":"demo","fun_decls":[]}}"#,
        )
        .unwrap();
        assert!(parse_charon_llbc_functions(dir.path(), "demo", &empty)
            .unwrap_err()
            .to_string()
            .contains("has_errors = true"));

        fs::write(
            llbc_dir.join("demo.llbc"),
            r#"{"charon_version":"0.1.333","has_errors":false,"translated":{"crate_name":"other","fun_decls":[]}}"#,
        )
        .unwrap();
        assert!(parse_charon_llbc_functions(dir.path(), "demo", &empty)
            .unwrap_err()
            .to_string()
            .contains("contradicts target crate"));
    }

    #[test]
    fn coverage_blocks_ungrounded_new_mapping_and_accepts_transitive_llbc_dependency() {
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
name = "outer_ok"
open_namespaces = ["demo"]
statement = "theorem outer_ok (x : UInt32) : demo.outer x = ok true"
[[obligations]]
function = "demo::outer"
theorems = ["outer_ok"]
[[obligations]]
function = "demo::inner"
theorems = ["outer_ok"]
[[obligations]]
function = "demo::unrelated"
theorems = ["outer_ok"]
"#,
        )
        .unwrap();
        let contract = crate::contract::load_formal_contract(&contract_path).unwrap();

        let mut syn_fns = BTreeMap::new();
        for (name, line) in [
            ("demo::outer", 1),
            ("demo::inner", 2),
            ("demo::unrelated", 3),
        ] {
            syn_fns.insert(
                name.into(),
                SynFunctionInfo {
                    path: name.into(),
                    rel_file: "src/lib.rs".into(),
                    fn_name: name.rsplit("::").next().unwrap().into(),
                    is_inherent_impl: false,
                    is_trait_impl: false,
                    self_type: None,
                    trait_path: None,
                    line,
                    col: 0,
                    is_public: true,
                    cfg_attrs: Vec::new(),
                },
            );
        }
        let mut llbc_fns = BTreeMap::new();
        llbc_fns.insert(
            "demo::outer".into(),
            LlbcFunctionInfo {
                path: "demo::outer".into(),
                rel_file: Some("src/lib.rs".into()),
                line: Some(1),
                col: Some(0),
                direct_callees: BTreeSet::from(["demo::inner".to_string()]),
            },
        );
        llbc_fns.insert(
            "demo::inner".into(),
            LlbcFunctionInfo {
                path: "demo::inner".into(),
                rel_file: Some("src/lib.rs".into()),
                line: Some(2),
                col: Some(0),
                direct_callees: BTreeSet::new(),
            },
        );
        llbc_fns.insert(
            "demo::unrelated".into(),
            LlbcFunctionInfo {
                path: "demo::unrelated".into(),
                rel_file: Some("src/lib.rs".into()),
                line: Some(3),
                col: Some(0),
                direct_callees: BTreeSet::new(),
            },
        );

        let proved = BTreeSet::from(["outer_ok".to_string()]);
        let elaborated = BTreeMap::from([(
            "outer_ok".to_string(),
            BTreeSet::from(["demo.outer".to_string(), "Eq".to_string()]),
        )]);
        let lean_consts = BTreeMap::new();
        let report = evaluate_obligation_coverage(&CoverageEvalInput {
            contract: &contract,
            baseline_contract: None,
            syn_fns: &syn_fns,
            llbc_fns: &llbc_fns,
            llbc_path: None,
            skipped_derived_helper_impls: 0,
            lean_const_by_function: &lean_consts,
            proved_theorems: &proved,
            elaborated_type_constants: &elaborated,
        });
        assert!(!report.passed);
        assert_eq!(
            report.summary.contract_covered_theorems_verified_functions,
            2
        );
        assert_eq!(report.summary.ungrounded_mappings, 1);
        assert!(report
            .pending_obligations
            .iter()
            .any(|p| p.function == "demo::unrelated"));
        let inner = report
            .functions
            .iter()
            .find(|f| f.function == "demo::inner")
            .unwrap();
        assert_eq!(inner.mapping_grounding, "transitive_llbc_call");
        assert_eq!(inner.line, Some(2));
        assert_eq!(inner.col, Some(0));
        let pend = report
            .pending_obligations
            .iter()
            .find(|p| p.function == "demo::unrelated")
            .unwrap();
        assert_eq!(pend.file.as_deref(), Some("src/lib.rs"));
        assert_eq!(pend.line, Some(3));
        assert_eq!(pend.col, Some(0));
    }

    #[test]
    fn separates_mapped_unproved_from_unmapped_gaps() {
        let dir = tempdir().unwrap();
        let contract_path = dir.path().join("formal-contract.toml");
        fs::create_dir_all(dir.path().join("proofs")).unwrap();
        fs::write(dir.path().join("proofs/Spec.lean"), "").unwrap();
        fs::write(
            &contract_path,
            r#"
version = 1
mode = "critical"
[lean]
specs = ["proofs/Spec.lean"]
[[theorems]]
name = "outer_ok"
statement = "theorem outer_ok : True"
[[obligations]]
function = "demo::outer"
theorems = ["outer_ok"]
"#,
        )
        .unwrap();
        let contract = crate::contract::load_formal_contract(&contract_path).unwrap();
        let mut syn_fns = BTreeMap::new();
        syn_fns.insert(
            "demo::outer".into(),
            SynFunctionInfo {
                path: "demo::outer".into(),
                rel_file: "src/lib.rs".into(),
                fn_name: "outer".into(),
                is_inherent_impl: false,
                is_trait_impl: false,
                self_type: None,
                trait_path: None,
                line: 1,
                col: 0,
                is_public: true,
                cfg_attrs: Vec::new(),
            },
        );
        let mut llbc_fns = BTreeMap::new();
        llbc_fns.insert(
            "demo::outer".into(),
            LlbcFunctionInfo {
                path: "demo::outer".into(),
                rel_file: Some("src/lib.rs".into()),
                line: Some(1),
                col: Some(0),
                direct_callees: BTreeSet::new(),
            },
        );
        let proved = BTreeSet::new();
        let elaborated = BTreeMap::from([(
            "outer_ok".to_string(),
            BTreeSet::from(["demo.outer".to_string()]),
        )]);
        let lean_consts = BTreeMap::new();
        let report = evaluate_obligation_coverage(&CoverageEvalInput {
            contract: &contract,
            baseline_contract: None,
            syn_fns: &syn_fns,
            llbc_fns: &llbc_fns,
            llbc_path: None,
            skipped_derived_helper_impls: 0,
            lean_const_by_function: &lean_consts,
            proved_theorems: &proved,
            elaborated_type_constants: &elaborated,
        });
        assert!(!report.passed);
        assert!(report.errors.is_empty());
        assert_eq!(report.summary.mapped_theorem_failed_functions, 1);
        assert_eq!(report.summary.ungrounded_mappings, 0);
        assert_eq!(report.summary.unmapped_functions, 0);
        assert_eq!(report.summary.syn_only_unextracted_functions, 0);
        assert_eq!(report.pending_obligations.len(), 1);

        // Contrast: Model build failed before Challenge elaborated (empty elaborated_type_constants,
        // no baseline) -> ungrounded_mappings=1 and mapped_theorem_failed_functions=0 (no double count).
        let ungrounded_report = evaluate_obligation_coverage(&CoverageEvalInput {
            contract: &contract,
            baseline_contract: None,
            syn_fns: &syn_fns,
            llbc_fns: &llbc_fns,
            llbc_path: None,
            skipped_derived_helper_impls: 0,
            lean_const_by_function: &lean_consts,
            proved_theorems: &proved,
            elaborated_type_constants: &BTreeMap::new(),
        });
        assert!(!ungrounded_report.passed);
        assert!(!ungrounded_report.errors.is_empty());
        assert_eq!(ungrounded_report.summary.ungrounded_mappings, 1);
        assert_eq!(ungrounded_report.summary.mapped_theorem_failed_functions, 0);
        assert_eq!(ungrounded_report.summary.unmapped_functions, 0);
        assert_eq!(ungrounded_report.pending_obligations.len(), 1);
        assert_eq!(
            ungrounded_report.functions[0].registration_status,
            "mapped_ungrounded"
        );
        assert_eq!(
            ungrounded_report.functions[0].mapping_grounding,
            "ungrounded_pending_arbitration"
        );
        assert_eq!(
            ungrounded_report.functions[0].theorem_verification_status,
            "failed"
        );
    }

    #[test]
    fn trait_impl_alignment_distinguishes_derives_same_name_methods_and_hardens_baseline() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::create_dir_all(dir.path().join("proofs/lean/llbc")).unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"tr_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("src/lib.rs"),
            r#"#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PolicyA { pub floor: u32 }
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PolicyB { pub cap: u32 }
pub trait Evaluator { fn evaluate(&self, x: u32) -> u32; }
pub trait Scorer { fn evaluate(&self, x: u32) -> u32; }
impl Evaluator for PolicyA {
    fn evaluate(&self, x: u32) -> u32 { x }
}
impl Scorer for PolicyA {
    fn evaluate(&self, x: u32) -> u32 { x }
}
impl Evaluator for PolicyB {
    fn evaluate(&self, x: u32) -> u32 { x }
}
#[cfg(not(hax))]
impl Scorer for PolicyB {
    fn evaluate(&self, x: u32) -> u32 { x }
}
"#,
        )
        .unwrap();

        let syn_scan =
            scan_rust_crate_full(dir.path(), "tr_demo", &CoverageConfig::default()).unwrap();
        assert!(syn_scan.derive_spans.contains(&("src/lib.rs".into(), 1)));
        assert!(syn_scan.derive_spans.contains(&("src/lib.rs".into(), 3)));
        assert!(syn_scan
            .filtered_fns
            .contains_key("tr_demo::<PolicyA as Evaluator>::evaluate"));
        assert!(syn_scan
            .filtered_fns
            .contains_key("tr_demo::<PolicyA as Scorer>::evaluate"));
        assert!(syn_scan
            .filtered_fns
            .contains_key("tr_demo::<PolicyB as Evaluator>::evaluate"));
        assert!(syn_scan
            .filtered_fns
            .contains_key("tr_demo::<PolicyB as Scorer>::evaluate"));

        // Synthetic Charon LLBC with derived Clone (line 1) + 3 extracted business trait impls
        // (PolicyB as Scorer on line 18 is omitted because of #[cfg(not(hax))]).
        fs::write(
            dir.path().join("proofs/lean/llbc/tr_demo.llbc"),
            r#"{
  "charon_version": "0.1.333",
  "has_errors": false,
  "translated": {
    "crate_name": "tr_demo",
    "files": [{"id": 0, "name": {"Local": "src/lib.rs"}}],
    "trait_decls": [
      {"item_meta": {"is_local": false, "name": [{"Ident": ["core", 0]}, {"Ident": ["clone", 0]}, {"Ident": ["Clone", 0]}]}},
      {"item_meta": {"is_local": true, "name": [{"Ident": ["tr_demo", 0]}, {"Ident": ["Evaluator", 0]}]}},
      {"item_meta": {"is_local": true, "name": [{"Ident": ["tr_demo", 0]}, {"Ident": ["Scorer", 0]}]}}
    ],
    "trait_impls": [
      {"impl_trait": {"id": 0}, "methods": []},
      {"impl_trait": {"id": 1}, "methods": []},
      {"impl_trait": {"id": 2}, "methods": []},
      {"impl_trait": {"id": 1}, "methods": []}
    ],
    "fun_decls": [
      {"item_meta": {"is_local": true, "name": [{"Ident": ["tr_demo", 0]}, {"Impl": {"Trait": 0}}, {"Ident": ["clone", 0]}], "span": {"Untagged": {"data": {"file_id": 0, "beg": {"line": 1, "col": 9}}}}}},
      {"item_meta": {"is_local": true, "name": [{"Ident": ["tr_demo", 0]}, {"Impl": {"Trait": 1}}, {"Ident": ["evaluate", 0]}], "span": {"Untagged": {"data": {"file_id": 0, "beg": {"line": 8, "col": 4}}}}}},
      {"item_meta": {"is_local": true, "name": [{"Ident": ["tr_demo", 0]}, {"Impl": {"Trait": 2}}, {"Ident": ["evaluate", 0]}], "span": {"Untagged": {"data": {"file_id": 0, "beg": {"line": 11, "col": 4}}}}}},
      {"item_meta": {"is_local": true, "name": [{"Ident": ["tr_demo", 0]}, {"Impl": {"Trait": 3}}, {"Ident": ["evaluate", 0]}], "span": {"Untagged": {"data": {"file_id": 0, "beg": {"line": 14, "col": 4}}}}}}
    ]
  }
}"#,
        )
        .unwrap();

        let llbc = parse_charon_llbc_with_context(
            dir.path(),
            "tr_demo",
            &syn_scan.all_fns,
            &syn_scan.derive_spans,
        )
        .unwrap();
        assert_eq!(llbc.skipped_derived_helper_impls, 1);
        assert_eq!(llbc.functions.len(), 3);
        assert!(llbc
            .functions
            .contains_key("tr_demo::<PolicyA as Evaluator>::evaluate"));
        assert!(llbc
            .functions
            .contains_key("tr_demo::<PolicyA as Scorer>::evaluate"));
        assert!(llbc
            .functions
            .contains_key("tr_demo::<PolicyB as Evaluator>::evaluate"));

        let extracted_decls = vec![
            ExtractedLeanDecl {
                lean_fqn: "tr_demo.PolicyA.Insts.Tr_demoEvaluator.evaluate".into(),
                module_name: "TrDemo.Extraction.Funs".into(),
                rust_doc_path: Some(
                    "tr_demo::{impl tr_demo::Evaluator for tr_demo::PolicyA}::evaluate".into(),
                ),
                source_file: Some("src/lib.rs".into()),
                source_line: Some(8),
                source_col: Some(4),
            },
            ExtractedLeanDecl {
                lean_fqn: "tr_demo.PolicyA.Insts.Tr_demoScorer.evaluate".into(),
                module_name: "TrDemo.Extraction.Funs".into(),
                rust_doc_path: Some(
                    "tr_demo::{impl tr_demo::Scorer for tr_demo::PolicyA}::evaluate".into(),
                ),
                source_file: Some("src/lib.rs".into()),
                source_line: Some(11),
                source_col: Some(4),
            },
            ExtractedLeanDecl {
                lean_fqn: "tr_demo.PolicyB.Insts.Tr_demoEvaluator.evaluate".into(),
                module_name: "TrDemo.Extraction.Funs".into(),
                rust_doc_path: Some(
                    "tr_demo::{impl tr_demo::Evaluator for tr_demo::PolicyB}::evaluate".into(),
                ),
                source_file: Some("src/lib.rs".into()),
                source_line: Some(14),
                source_col: Some(4),
            },
        ];
        let lean_consts =
            build_lean_const_map(&llbc.functions, &syn_scan.all_fns, &extracted_decls);
        assert_eq!(
            lean_consts["tr_demo::<PolicyA as Evaluator>::evaluate"],
            "tr_demo.PolicyA.Insts.Tr_demoEvaluator.evaluate"
        );
        assert_eq!(
            lean_consts["tr_demo::<PolicyA as Scorer>::evaluate"],
            "tr_demo.PolicyA.Insts.Tr_demoScorer.evaluate"
        );
        assert_eq!(
            lean_consts["tr_demo::<PolicyB as Evaluator>::evaluate"],
            "tr_demo.PolicyB.Insts.Tr_demoEvaluator.evaluate"
        );

        // Wrong mapping: PolicyA as Scorer mapped to PolicyA as Evaluator's theorem + PolicyB as Evaluator unmapped + cfg hidden PolicyB as Scorer!
        fs::write(dir.path().join("proofs/Spec.lean"), "").unwrap();
        let contract_path = dir.path().join("proofs/formal-contract.toml");
        fs::write(
            &contract_path,
            r#"version = 1
mode = "critical"
[lean]
specs = ["proofs/Spec.lean"]
[[theorems]]
name = "thm_eval_a"
statement = "theorem thm_eval_a : True"
[[obligations]]
function = "tr_demo::<PolicyA as Evaluator>::evaluate"
theorems = ["thm_eval_a"]
[[obligations]]
function = "tr_demo::<PolicyA as Scorer>::evaluate"
theorems = ["thm_eval_a"]
"#,
        )
        .unwrap();
        let contract = crate::contract::load_formal_contract(&contract_path).unwrap();
        let proved = BTreeSet::from(["thm_eval_a".to_string()]);
        let elaborated = BTreeMap::from([(
            "thm_eval_a".to_string(),
            BTreeSet::from(["tr_demo.PolicyA.Insts.Tr_demoEvaluator.evaluate".to_string()]),
        )]);
        let rep = evaluate_obligation_coverage(&CoverageEvalInput {
            contract: &contract,
            baseline_contract: Some(&contract),
            syn_fns: &syn_scan.filtered_fns,
            llbc_fns: &llbc.functions,
            llbc_path: Some(&llbc.llbc_path),
            skipped_derived_helper_impls: llbc.skipped_derived_helper_impls,
            lean_const_by_function: &lean_consts,
            proved_theorems: &proved,
            elaborated_type_constants: &elaborated,
        });
        assert!(!rep.passed);
        assert_eq!(rep.summary.skipped_derived_helper_impls, 1);
        // PolicyA as Evaluator -> baseline_approved (direct elaborated match!)
        let eval_a = rep
            .functions
            .iter()
            .find(|f| f.function == "tr_demo::<PolicyA as Evaluator>::evaluate")
            .unwrap();
        assert_eq!(eval_a.mapping_grounding, "baseline_approved");
        // PolicyA as Scorer -> even though registered in baseline, elaborated const does NOT match Scorer -> ungrounded!
        let scor_a = rep
            .functions
            .iter()
            .find(|f| f.function == "tr_demo::<PolicyA as Scorer>::evaluate")
            .unwrap();
        assert_eq!(scor_a.mapping_grounding, "ungrounded_pending_arbitration");
        assert_eq!(rep.summary.ungrounded_mappings, 1);
        // PolicyB as Evaluator -> unmapped!
        assert_eq!(rep.summary.unmapped_functions, 1);
        // PolicyB as Scorer -> #[cfg(not(hax))] syn_only_unextracted!
        assert_eq!(rep.summary.syn_only_unextracted_functions, 1);
    }

    #[test]
    fn hardened_baseline_rejects_transitive_only_and_moved_out_of_scope_business_logic() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("proofs")).unwrap();
        fs::write(dir.path().join("proofs/Spec.lean"), "").unwrap();
        let contract_path = dir.path().join("proofs/formal-contract.toml");
        fs::write(
            &contract_path,
            r#"version = 1
mode = "critical"
[lean]
specs = ["proofs/Spec.lean"]
[[theorems]]
name = "outer_ok"
statement = "theorem outer_ok : True"
[[obligations]]
function = "demo::outer"
theorems = ["outer_ok"]
[[obligations]]
function = "demo::helper"
theorems = ["outer_ok"]
"#,
        )
        .unwrap();
        let contract = crate::contract::load_formal_contract(&contract_path).unwrap();

        let mut syn_fns = BTreeMap::new();
        for (name, line) in [("demo::outer", 1), ("demo::helper", 2)] {
            syn_fns.insert(
                name.into(),
                SynFunctionInfo {
                    path: name.into(),
                    rel_file: "src/lib.rs".into(),
                    fn_name: name.rsplit("::").next().unwrap().into(),
                    is_inherent_impl: false,
                    is_trait_impl: false,
                    self_type: None,
                    trait_path: None,
                    line,
                    col: 0,
                    is_public: true,
                    cfg_attrs: Vec::new(),
                },
            );
        }
        let mut llbc_fns = BTreeMap::new();
        llbc_fns.insert(
            "demo::outer".into(),
            LlbcFunctionInfo {
                path: "demo::outer".into(),
                rel_file: Some("src/lib.rs".into()),
                line: Some(1),
                col: Some(0),
                direct_callees: BTreeSet::from(["demo::helper".to_string()]),
            },
        );
        llbc_fns.insert(
            "demo::helper".into(),
            LlbcFunctionInfo {
                path: "demo::helper".into(),
                rel_file: Some("src/lib.rs".into()),
                line: Some(2),
                col: Some(0),
                direct_callees: BTreeSet::new(),
            },
        );
        // Moved business logic in an excluded file still present in LLBC -> llbc_only unmapped!
        llbc_fns.insert(
            "demo::moved::secret_logic".into(),
            LlbcFunctionInfo {
                path: "demo::moved::secret_logic".into(),
                rel_file: Some("src/moved.rs".into()),
                line: Some(1),
                col: Some(0),
                direct_callees: BTreeSet::new(),
            },
        );

        let proved = BTreeSet::from(["outer_ok".to_string()]);
        let elaborated = BTreeMap::from([(
            "outer_ok".to_string(),
            BTreeSet::from(["demo.outer".to_string()]),
        )]);
        let lean_consts = BTreeMap::new();

        // With baseline_contract: `demo::outer` has direct elaborated constant -> baseline_approved;
        // `demo::helper` ONLY has transitive call reachability (no direct elaborated constant) ->
        // MUST be rejected as ungrounded_pending_arbitration on baseline path!
        // `demo::moved::secret_logic` -> llbc_only + unmapped!
        let rep = evaluate_obligation_coverage(&CoverageEvalInput {
            contract: &contract,
            baseline_contract: Some(&contract),
            syn_fns: &syn_fns,
            llbc_fns: &llbc_fns,
            llbc_path: None,
            skipped_derived_helper_impls: 0,
            lean_const_by_function: &lean_consts,
            proved_theorems: &proved,
            elaborated_type_constants: &elaborated,
        });
        assert!(!rep.passed);
        let outer = rep
            .functions
            .iter()
            .find(|f| f.function == "demo::outer")
            .unwrap();
        assert_eq!(outer.mapping_grounding, "baseline_approved");
        let helper = rep
            .functions
            .iter()
            .find(|f| f.function == "demo::helper")
            .unwrap();
        assert_eq!(helper.mapping_grounding, "ungrounded_pending_arbitration");
        assert_eq!(rep.summary.ungrounded_mappings, 1);
        assert_eq!(rep.summary.llbc_only_functions, 1);
        assert_eq!(rep.summary.unmapped_functions, 1);
    }
}
