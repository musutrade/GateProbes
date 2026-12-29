use crate::contract::{
    current_unix_secs, validate_waiver_runtime, CoverageConfig, CoverageVisibility,
    ResolvedContract,
};
use crate::extract::ExtractedLeanDecl;
use crate::runtime::{native_clamp_adapter_sha256, NATIVE_CLAMP_ADAPTER_ID};
use crate::workspace::{
    classify_mod_path_attr, ident_unraw, path_is_unraw_ident, path_single_unraw_ident,
    ModPathAttrKind,
};
use anyhow::{bail, Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::{
    Attribute, GenericArgument, ImplItem, Item, ItemFn, ItemMod, PathArguments, Token, Type,
    Visibility,
};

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeriveSite {
    pub rel_file: String,
    pub start_line: usize,
    pub start_col: usize,
    pub end_line: usize,
    pub end_col: usize,
    pub target_type_path: String,
    pub target_type_short: String,
    pub derived_traits: BTreeSet<String>,
}

impl DeriveSite {
    pub fn matches_span(&self, file: &str, line: usize, col: Option<usize>) -> bool {
        if self.rel_file != file || line < self.start_line || line > self.end_line {
            return false;
        }
        if let Some(c) = col {
            if line == self.start_line && c < self.start_col {
                return false;
            }
            if line == self.end_line && c > self.end_col {
                return false;
            }
        }
        true
    }

    pub fn matches_target_type(&self, candidate_ty: &str) -> bool {
        let trimmed = candidate_ty.trim();
        if trimmed.starts_with('&')
            || trimmed.starts_with('*')
            || trimmed.starts_with('[')
            || trimmed.starts_with('(')
        {
            return false;
        }
        let base = split_top_level_generics(trimmed).0.trim();
        if base.is_empty() {
            return false;
        }
        if base.contains("::") {
            let target_segs: Vec<&str> = self.target_type_path.split("::").collect();
            let cand_segs: Vec<&str> = base.split("::").collect();
            return cand_segs.len() <= target_segs.len()
                && target_segs[target_segs.len() - cand_segs.len()..] == cand_segs[..];
        }
        self.target_type_path.matches("::").count() <= 1 && base == self.target_type_short
    }

    pub fn matches_derived_trait(&self, trait_full_path: &str) -> bool {
        let (trait_base, trait_args) = split_top_level_generics(trait_full_path.trim());
        let trait_base = trait_base.trim();
        if !STANDARD_DERIVE_TRAITS.contains(&trait_base) {
            return false;
        }
        // `#[derive(PartialEq)]` / `#[derive(PartialOrd)]` emit `PartialEq<Self>` in Aeneas docs;
        // if a type argument is present, it MUST match this derived target type itself.
        if !trait_args.is_empty()
            && !(trait_args.len() == 1 && self.matches_target_type(trait_args[0]))
        {
            return false;
        }
        let short = trait_base.rsplit("::").next().unwrap_or(trait_base);
        if self.derived_traits.contains(short) || self.derived_traits.contains(trait_base) {
            return true;
        }
        // rustc synthesizes `core::marker::StructuralPartialEq` alongside `#[derive(PartialEq)]`
        if short == "StructuralPartialEq" && self.derived_traits.contains("PartialEq") {
            return true;
        }
        self.derived_traits
            .iter()
            .any(|dt| dt.rsplit("::").next() == Some(short))
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SkippedDerivedHelperImpl {
    pub reason: String,
    pub trait_path: String,
    pub method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub self_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub col: Option<usize>,
}

#[derive(Debug, Clone, Default)]
pub struct SynCrateScan {
    pub filtered_fns: BTreeMap<String, SynFunctionInfo>,
    pub all_fns: BTreeMap<String, SynFunctionInfo>,
    pub derive_sites: Vec<DeriveSite>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlbcFunctionInfo {
    pub path: String,
    pub rel_file: Option<String>,
    pub line: Option<usize>,
    pub col: Option<usize>,
    pub trait_path: Option<String>,
    pub self_type_path: Option<String>,
    pub synthetic_trait_impl: bool,
    pub direct_callees: BTreeSet<String>,
}

#[derive(Debug, Clone, Default)]
pub struct LlbcParseResult {
    pub llbc_path: PathBuf,
    pub functions: BTreeMap<String, LlbcFunctionInfo>,
    pub skipped_derived_helper_impls: Vec<SkippedDerivedHelperImpl>,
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_derived_helper_impls: Vec<SkippedDerivedHelperImpl>,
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
struct LlbcTraitDeclMeta {
    full_path: String,
    method_names_by_index: BTreeMap<usize, String>,
}

#[derive(Debug)]
struct LlbcTraitImplMeta {
    trait_decl_id: usize,
    self_type_path: Option<String>,
    methods_by_index: BTreeMap<usize, usize>,
    methods_by_name: BTreeMap<String, usize>,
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

pub fn scan_crate_derive_sites(crate_root: &Path, crate_ident: &str) -> Result<Vec<DeriveSite>> {
    scan_crate_derive_sites_with_cfg(crate_root, crate_ident, &ActiveCfgFilter::default())
}

pub fn scan_crate_derive_sites_with_cfg(
    crate_root: &Path,
    crate_ident: &str,
    cfg_filter: &ActiveCfgFilter,
) -> Result<Vec<DeriveSite>> {
    Ok(scan_rust_crate_full_with_cfg(
        crate_root,
        crate_ident,
        &CoverageConfig::default(),
        cfg_filter,
    )?
    .derive_sites)
}

pub fn derive_site_matches_doc(
    sites: &[DeriveSite],
    file: &str,
    line: usize,
    col: Option<usize>,
    rust_doc_path: &str,
) -> bool {
    let Some((trait_path, target_ty)) = parse_impl_doc_trait_and_target(rust_doc_path) else {
        return false;
    };
    sites.iter().any(|site| {
        site.matches_span(file, line, col)
            && site.matches_target_type(target_ty)
            && site.matches_derived_trait(trait_path)
    })
}

fn parse_impl_doc_trait_and_target(doc: &str) -> Option<(&str, &str)> {
    let start = doc.find("{impl ")?;
    let rest = &doc[start + "{impl ".len()..];
    let end = rest.find('}')?;
    let inside = &rest[..end];
    let (trait_part, target_part) = inside.split_once(" for ")?;
    let trait_path = trait_part.trim();
    let target_ty = target_part.trim();
    (!trait_path.is_empty() && !target_ty.is_empty()).then_some((trait_path, target_ty))
}

#[derive(Debug, Clone, Default)]
pub struct ActiveCfgFilter {
    pub features_known: bool,
    pub active_features: BTreeSet<String>,
    pub configured_cfg_keys: BTreeSet<String>,
    pub active_bare_cfgs: BTreeSet<String>,
    pub active_kv_cfgs: BTreeMap<String, BTreeSet<String>>,
}

impl ActiveCfgFilter {
    pub fn from_resolved(features: &[String], cfgs: &[String]) -> Self {
        let mut out = Self {
            features_known: true,
            active_features: features.iter().cloned().collect(),
            configured_cfg_keys: BTreeSet::new(),
            active_bare_cfgs: BTreeSet::new(),
            active_kv_cfgs: BTreeMap::new(),
        };
        for raw in cfgs {
            if let Some((k, v)) = raw.split_once('=') {
                let key = k.trim().to_string();
                let val = v.trim().trim_matches('"').to_string();
                out.configured_cfg_keys.insert(key.clone());
                out.active_kv_cfgs.entry(key).or_default().insert(val);
            } else {
                let key = raw.trim().to_string();
                if !key.is_empty() {
                    out.configured_cfg_keys.insert(key.clone());
                    out.active_bare_cfgs.insert(key);
                }
            }
        }
        out
    }
}

pub fn scan_rust_crate_full(
    crate_root: &Path,
    crate_ident: &str,
    coverage_cfg: &CoverageConfig,
) -> Result<SynCrateScan> {
    scan_rust_crate_full_with_cfg(
        crate_root,
        crate_ident,
        coverage_cfg,
        &ActiveCfgFilter::default(),
    )
}

pub fn scan_rust_crate_full_with_cfg(
    crate_root: &Path,
    crate_ident: &str,
    coverage_cfg: &CoverageConfig,
    cfg_filter: &ActiveCfgFilter,
) -> Result<SynCrateScan> {
    let entry_files = resolve_crate_entry_files(crate_root)?;
    let mut all_fns = BTreeMap::new();
    let mut derive_sites = Vec::new();
    for entry in entry_files {
        let mod_prefix = vec![crate_ident.to_string()];
        scan_rust_file(
            crate_root,
            &entry,
            true,
            &mod_prefix,
            &[],
            cfg_filter,
            &mut all_fns,
            &mut derive_sites,
        )?;
    }
    let filtered_fns = filter_syn_functions(all_fns.clone(), coverage_cfg);
    Ok(SynCrateScan {
        filtered_fns,
        all_fns,
        derive_sites,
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

#[derive(Clone, Copy)]
struct SynModDirScope<'a> {
    attr_base: &'a Path,
    inline_child_base: &'a Path,
}

#[allow(clippy::too_many_arguments)]
fn scan_rust_file(
    crate_root: &Path,
    file_path: &Path,
    is_mod_rs: bool,
    mod_prefix: &[String],
    inherited_cfgs: &[String],
    cfg_filter: &ActiveCfgFilter,
    out: &mut BTreeMap<String, SynFunctionInfo>,
    derive_sites: &mut Vec<DeriveSite>,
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
    let attr_base = file_path.parent().unwrap_or_else(|| Path::new("."));
    let inline_child_base = if is_mod_rs {
        attr_base.to_path_buf()
    } else {
        match file_path.file_stem() {
            Some(stem) => attr_base.join(stem),
            None => attr_base.to_path_buf(),
        }
    };
    let scope = SynModDirScope {
        attr_base,
        inline_child_base: &inline_child_base,
    };

    scan_items(
        crate_root,
        file_path,
        &rel_file,
        scope,
        &parsed.items,
        mod_prefix,
        inherited_cfgs,
        cfg_filter,
        out,
        derive_sites,
    )
}

#[allow(clippy::too_many_arguments)]
fn scan_items(
    crate_root: &Path,
    current_file: &Path,
    rel_file: &str,
    scope: SynModDirScope<'_>,
    items: &[Item],
    mod_prefix: &[String],
    inherited_cfgs: &[String],
    cfg_filter: &ActiveCfgFilter,
    out: &mut BTreeMap<String, SynFunctionInfo>,
    derive_sites: &mut Vec<DeriveSite>,
) -> Result<()> {
    for item in items {
        match item {
            Item::Fn(func) => {
                record_free_fn(func, rel_file, mod_prefix, inherited_cfgs, cfg_filter, out)?;
            }
            Item::Impl(item_impl) => {
                record_impl_fns(
                    item_impl,
                    rel_file,
                    mod_prefix,
                    inherited_cfgs,
                    cfg_filter,
                    out,
                )?;
            }
            Item::Struct(s) => {
                if !is_excluded_by_active_cfg(&s.attrs, cfg_filter) {
                    collect_derive_sites(
                        &s.attrs,
                        rel_file,
                        mod_prefix,
                        &ident_unraw(&s.ident),
                        derive_sites,
                    );
                }
            }
            Item::Enum(e) => {
                if !is_excluded_by_active_cfg(&e.attrs, cfg_filter) {
                    collect_derive_sites(
                        &e.attrs,
                        rel_file,
                        mod_prefix,
                        &ident_unraw(&e.ident),
                        derive_sites,
                    );
                }
            }
            Item::Mod(item_mod) => {
                scan_mod_item(
                    crate_root,
                    current_file,
                    rel_file,
                    scope,
                    item_mod,
                    mod_prefix,
                    inherited_cfgs,
                    cfg_filter,
                    out,
                    derive_sites,
                )?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn collect_derive_sites(
    attrs: &[Attribute],
    rel_file: &str,
    mod_prefix: &[String],
    type_ident: &str,
    derive_sites: &mut Vec<DeriveSite>,
) {
    let target_type_path = format!("{}::{type_ident}", mod_prefix.join("::"));
    for attr in attrs {
        if !path_is_unraw_ident(attr.path(), "derive") {
            continue;
        }
        let derived_traits = parse_derived_trait_names(attr);
        if derived_traits.is_empty() {
            continue;
        }
        let start = attr.span().start();
        let end = attr.span().end();
        derive_sites.push(DeriveSite {
            rel_file: rel_file.to_string(),
            start_line: start.line,
            start_col: start.column,
            end_line: end.line,
            end_col: end.column,
            target_type_path: target_type_path.clone(),
            target_type_short: type_ident.to_string(),
            derived_traits,
        });
    }
}

fn parse_derived_trait_names(attr: &Attribute) -> BTreeSet<String> {
    let mut traits = BTreeSet::new();
    let Ok(parsed) = attr.parse_args_with(Punctuated::<syn::Path, Token![,]>::parse_terminated)
    else {
        return traits;
    };
    for path in parsed {
        let full = path
            .segments
            .iter()
            .map(|s| ident_unraw(&s.ident))
            .collect::<Vec<_>>()
            .join("::");
        if let Some(last) = path.segments.last() {
            traits.insert(ident_unraw(&last.ident));
        }
        if !full.is_empty() {
            traits.insert(full);
        }
    }
    traits
}

fn insert_unique_syn_fn(
    out: &mut BTreeMap<String, SynFunctionInfo>,
    info: SynFunctionInfo,
) -> Result<()> {
    if let Some(prev) = out.get(&info.path) {
        bail!(
            "ambiguous duplicate Rust syn function/impl key `{}` at `{}:{}` (previously defined at `{}:{}`)",
            info.path,
            info.rel_file,
            info.line,
            prev.rel_file,
            prev.line
        );
    }
    out.insert(info.path.clone(), info);
    Ok(())
}

fn record_free_fn(
    func: &ItemFn,
    rel_file: &str,
    mod_prefix: &[String],
    inherited_cfgs: &[String],
    cfg_filter: &ActiveCfgFilter,
    out: &mut BTreeMap<String, SynFunctionInfo>,
) -> Result<()> {
    if is_excluded_by_active_cfg(&func.attrs, cfg_filter) {
        return Ok(());
    }
    let cfgs = merge_cfgs(inherited_cfgs, &func.attrs);
    let fn_name = ident_unraw(&func.sig.ident);
    let path = format!("{}::{fn_name}", mod_prefix.join("::"));
    let start = func.sig.fn_token.span().start();
    insert_unique_syn_fn(
        out,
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
    )
}

fn record_impl_fns(
    item_impl: &syn::ItemImpl,
    rel_file: &str,
    mod_prefix: &[String],
    inherited_cfgs: &[String],
    cfg_filter: &ActiveCfgFilter,
    out: &mut BTreeMap<String, SynFunctionInfo>,
) -> Result<()> {
    if is_excluded_by_active_cfg(&item_impl.attrs, cfg_filter) {
        return Ok(());
    }
    let ty_name = format_syn_type(&item_impl.self_ty);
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
        if is_excluded_by_active_cfg(&method.attrs, cfg_filter) {
            continue;
        }
        let cfgs = merge_cfgs(&impl_cfgs, &method.attrs);
        let fn_name = ident_unraw(&method.sig.ident);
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
        insert_unique_syn_fn(
            out,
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
        )?;
    }
    Ok(())
}

fn format_syn_trait_path(path: &syn::Path) -> String {
    let segs: Vec<String> = path
        .segments
        .iter()
        .filter(|s| !matches!(s.ident.to_string().as_str(), "self" | "super" | "crate"))
        .map(format_syn_path_segment)
        .collect();
    if segs.is_empty() {
        path.segments
            .last()
            .map(format_syn_path_segment)
            .unwrap_or_default()
    } else {
        segs.join("::")
    }
}

fn format_syn_path_segment(seg: &syn::PathSegment) -> String {
    let ident = ident_unraw(&seg.ident);
    match &seg.arguments {
        PathArguments::None => ident,
        PathArguments::AngleBracketed(ab) => {
            let args: Vec<String> = ab.args.iter().filter_map(format_generic_arg).collect();
            if args.is_empty() {
                ident
            } else {
                format!("{ident}<{}>", args.join(", "))
            }
        }
        PathArguments::Parenthesized(p) => {
            let ins: Vec<String> = p.inputs.iter().map(format_syn_type).collect();
            format!("{ident}({})", ins.join(", "))
        }
    }
}

fn format_generic_arg(arg: &GenericArgument) -> Option<String> {
    match arg {
        GenericArgument::Type(t) => Some(format_syn_type(t)),
        GenericArgument::Const(_) => Some("_".to_string()),
        GenericArgument::AssocType(a) => Some(format!(
            "{}={}",
            ident_unraw(&a.ident),
            format_syn_type(&a.ty)
        )),
        _ => None,
    }
}

fn format_syn_type(ty: &Type) -> String {
    match ty {
        Type::Path(tp) => format_syn_type_path(tp),
        Type::Reference(r) => {
            if r.mutability.is_some() {
                format!("&mut {}", format_syn_type(&r.elem))
            } else {
                format!("&{}", format_syn_type(&r.elem))
            }
        }
        Type::Slice(s) => format!("[{}]", format_syn_type(&s.elem)),
        Type::Array(a) => format!("[{}; _]", format_syn_type(&a.elem)),
        Type::Tuple(t) => {
            let elems: Vec<String> = t.elems.iter().map(format_syn_type).collect();
            format!("({})", elems.join(", "))
        }
        Type::Ptr(p) => {
            let kw = if p.mutability.is_some() {
                "mut"
            } else {
                "const"
            };
            format!("*{kw} {}", format_syn_type(&p.elem))
        }
        Type::Paren(p) => format_syn_type(&p.elem),
        Type::Group(g) => format_syn_type(&g.elem),
        _ => "<unsupported_self_ty>".to_string(),
    }
}

fn format_syn_type_path(tp: &syn::TypePath) -> String {
    let segs: Vec<String> = tp
        .path
        .segments
        .iter()
        .map(format_syn_path_segment)
        .collect();
    let joined = segs.join("::");
    match &tp.qself {
        Some(qs) => format!("<{} as {joined}>", format_syn_type(&qs.ty)),
        None => joined,
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_mod_item(
    crate_root: &Path,
    current_file: &Path,
    rel_file: &str,
    scope: SynModDirScope<'_>,
    item_mod: &ItemMod,
    mod_prefix: &[String],
    inherited_cfgs: &[String],
    cfg_filter: &ActiveCfgFilter,
    out: &mut BTreeMap<String, SynFunctionInfo>,
    derive_sites: &mut Vec<DeriveSite>,
) -> Result<()> {
    if is_excluded_by_active_cfg(&item_mod.attrs, cfg_filter) {
        return Ok(());
    }
    let mod_name = ident_unraw(&item_mod.ident);
    let mut next_prefix = mod_prefix.to_vec();
    next_prefix.push(mod_name.clone());
    let next_cfgs = merge_cfgs(inherited_cfgs, &item_mod.attrs);

    if let Some((_, inline_items)) = &item_mod.content {
        let next_dir = match extract_active_path_attr(&item_mod.attrs, cfg_filter, &mod_name)? {
            Some(custom_rel) => {
                resolve_custom_mod_dir(crate_root, scope.attr_base, &mod_name, &custom_rel)?
            }
            None => scope.inline_child_base.join(&mod_name),
        };
        let child_scope = SynModDirScope {
            attr_base: &next_dir,
            inline_child_base: &next_dir,
        };
        return scan_items(
            crate_root,
            current_file,
            rel_file,
            child_scope,
            inline_items,
            &next_prefix,
            &next_cfgs,
            cfg_filter,
            out,
            derive_sites,
        );
    }

    let (child_file, child_is_mod_rs) = resolve_submodule_file(
        crate_root,
        current_file,
        scope,
        &mod_name,
        &item_mod.attrs,
        cfg_filter,
    )?;
    scan_rust_file(
        crate_root,
        &child_file,
        child_is_mod_rs,
        &next_prefix,
        &next_cfgs,
        cfg_filter,
        out,
        derive_sites,
    )
}

fn resolve_custom_mod_dir(
    crate_root: &Path,
    attr_base: &Path,
    mod_name: &str,
    custom_rel: &str,
) -> Result<PathBuf> {
    if Path::new(custom_rel).is_absolute() {
        bail!(
            "module `{mod_name}` declared absolute `#[path = \"{custom_rel}\"]` outside crate root"
        );
    }
    let candidate = attr_base.join(custom_rel);
    let canon_root = fs::canonicalize(crate_root)
        .with_context(|| format!("canonicalize crate root {}", crate_root.display()))?;
    if let Ok(canon_cand) = fs::canonicalize(&candidate) {
        if !canon_cand.starts_with(&canon_root) {
            bail!(
                "module `{mod_name}` declared `#[path = \"{custom_rel}\"]` escaping crate root {}",
                canon_root.display()
            );
        }
        return Ok(canon_cand);
    }
    Ok(candidate)
}

fn resolve_submodule_file(
    crate_root: &Path,
    parent_file: &Path,
    scope: SynModDirScope<'_>,
    mod_name: &str,
    attrs: &[Attribute],
    cfg_filter: &ActiveCfgFilter,
) -> Result<(PathBuf, bool)> {
    if let Some(custom_rel) = extract_active_path_attr(attrs, cfg_filter, mod_name)? {
        if Path::new(&custom_rel).is_absolute() {
            bail!(
                "module `{mod_name}` declared absolute `#[path = \"{custom_rel}\"]` outside crate root"
            );
        }
        let candidate = scope.attr_base.join(&custom_rel);
        let canon_root = fs::canonicalize(crate_root)
            .with_context(|| format!("canonicalize crate root {}", crate_root.display()))?;
        if let Ok(canon_cand) = fs::canonicalize(&candidate) {
            if !canon_cand.starts_with(&canon_root) {
                bail!(
                    "module `{mod_name}` declared `#[path = \"{custom_rel}\"]` escaping crate root {}",
                    canon_root.display()
                );
            }
            if canon_cand.is_file() {
                return Ok((canon_cand, true));
            }
        }
        bail!(
            "module `{mod_name}` declared `#[path = ...]` pointing to missing file {}",
            candidate.display()
        );
    }

    let direct = scope.inline_child_base.join(format!("{mod_name}.rs"));
    if direct.is_file() {
        return Ok((direct, false));
    }
    let nested = scope.inline_child_base.join(mod_name).join("mod.rs");
    if nested.is_file() {
        return Ok((nested, true));
    }
    bail!(
        "could not locate module `{mod_name}` from {} (tried {} and {})",
        parent_file.display(),
        direct.display(),
        nested.display()
    )
}

fn extract_active_path_attr(
    attrs: &[Attribute],
    filter: &ActiveCfgFilter,
    mod_name: &str,
) -> Result<Option<String>> {
    let mut found = None;
    for attr in attrs {
        match classify_mod_path_attr(attr.path()) {
            ModPathAttrKind::Path => {
                found = Some(parse_syn_path_str(&attr.meta, mod_name)?);
            }
            ModPathAttrKind::CfgAttr => {
                if let Some(s) = extract_active_cfg_attr_path(&attr.meta, filter, mod_name, 0)? {
                    found = Some(s);
                }
            }
            ModPathAttrKind::Ambiguous(path_str) => {
                bail!(
                    "unsupported multi-segment or qualified path/cfg_attr attribute `#[{path_str}]` on module `{mod_name}`"
                );
            }
            ModPathAttrKind::Other => {}
        }
    }
    Ok(found)
}

fn extract_active_cfg_attr_path(
    meta: &syn::Meta,
    filter: &ActiveCfgFilter,
    mod_name: &str,
    depth: usize,
) -> Result<Option<String>> {
    let items = parse_cfg_attr_meta_items(meta, mod_name, depth)?;
    let inner_items: Vec<&syn::Meta> = items.iter().skip(1).collect();
    if !metas_may_contain_path(&inner_items, filter, mod_name, depth + 1)? {
        return Ok(None);
    }
    match eval_cfg_meta(&items[0], filter) {
        Some(false) => Ok(None),
        None => bail!(
            "module `{mod_name}` uses `#[cfg_attr(..., path = ...)]` with an unevaluable cfg predicate; refusing to guess module source file"
        ),
        Some(true) => extract_path_from_inner_metas(&inner_items, filter, mod_name, depth + 1),
    }
}

fn extract_path_from_inner_metas(
    inner_items: &[&syn::Meta],
    filter: &ActiveCfgFilter,
    mod_name: &str,
    next_depth: usize,
) -> Result<Option<String>> {
    let mut found = None;
    for inner in inner_items {
        match classify_mod_path_attr(inner.path()) {
            ModPathAttrKind::Path => {
                found = Some(parse_syn_path_str(inner, mod_name)?);
            }
            ModPathAttrKind::CfgAttr => {
                if let Some(s) = extract_active_cfg_attr_path(inner, filter, mod_name, next_depth)?
                {
                    found = Some(s);
                }
            }
            ModPathAttrKind::Ambiguous(path_str) => {
                bail!(
                    "unsupported multi-segment or qualified path/cfg_attr attribute `{path_str}` inside `#[cfg_attr]` on module `{mod_name}`"
                );
            }
            ModPathAttrKind::Other => {}
        }
    }
    Ok(found)
}

fn parse_cfg_attr_meta_items(
    meta: &syn::Meta,
    mod_name: &str,
    depth: usize,
) -> Result<Vec<syn::Meta>> {
    if depth >= 16 {
        bail!("nested `#[cfg_attr]` depth limit exceeded on module `{mod_name}`");
    }
    let syn::Meta::List(list) = meta else {
        bail!("malformed `#[cfg_attr]` attribute on module `{mod_name}`");
    };
    let parsed = list
        .parse_args_with(Punctuated::<syn::Meta, Token![,]>::parse_terminated)
        .map_err(|e| {
            anyhow::anyhow!("cannot statically parse `#[cfg_attr]` on module `{mod_name}`: {e}")
        })?;
    if parsed.is_empty() {
        bail!("empty `#[cfg_attr()]` attribute on module `{mod_name}`");
    }
    Ok(parsed.into_iter().collect())
}

fn metas_may_contain_path(
    items: &[&syn::Meta],
    filter: &ActiveCfgFilter,
    mod_name: &str,
    depth: usize,
) -> Result<bool> {
    for inner in items {
        match classify_mod_path_attr(inner.path()) {
            ModPathAttrKind::Path => return Ok(true),
            ModPathAttrKind::CfgAttr => {
                let nested = parse_cfg_attr_meta_items(inner, mod_name, depth)?;
                if eval_cfg_meta(&nested[0], filter) == Some(false) {
                    continue;
                }
                let nested_inner: Vec<&syn::Meta> = nested.iter().skip(1).collect();
                if metas_may_contain_path(&nested_inner, filter, mod_name, depth + 1)? {
                    return Ok(true);
                }
            }
            ModPathAttrKind::Ambiguous(path_str) => {
                bail!(
                    "unsupported multi-segment or qualified path/cfg_attr attribute `{path_str}` inside `#[cfg_attr]` on module `{mod_name}`"
                );
            }
            ModPathAttrKind::Other => {}
        }
    }
    Ok(false)
}

fn parse_syn_path_str(meta: &syn::Meta, mod_name: &str) -> Result<String> {
    if let syn::Meta::NameValue(nv) = meta {
        if let syn::Expr::Lit(expr_lit) = &nv.value {
            if let syn::Lit::Str(lit_str) = &expr_lit.lit {
                return Ok(lit_str.value());
            }
        }
    }
    bail!("unsupported non-literal `#[path]` attribute on module `{mod_name}`")
}

fn is_excluded_by_active_cfg(attrs: &[Attribute], filter: &ActiveCfgFilter) -> bool {
    for attr in attrs {
        if !path_is_unraw_ident(attr.path(), "cfg") {
            continue;
        }
        if let Ok(meta) = attr.parse_args::<syn::Meta>() {
            if eval_cfg_meta(&meta, filter) == Some(false) {
                return true;
            }
        }
    }
    false
}

fn eval_cfg_meta(meta: &syn::Meta, filter: &ActiveCfgFilter) -> Option<bool> {
    match meta {
        syn::Meta::Path(path) => {
            let ident = path_single_unraw_ident(path)?;
            if ident == "test" {
                Some(false)
            } else if filter.configured_cfg_keys.contains(&ident) {
                Some(filter.active_bare_cfgs.contains(&ident))
            } else {
                None
            }
        }
        syn::Meta::NameValue(nv) => eval_cfg_name_value(nv, filter),
        syn::Meta::List(list) => eval_cfg_list(list, filter),
    }
}

fn eval_cfg_name_value(nv: &syn::MetaNameValue, filter: &ActiveCfgFilter) -> Option<bool> {
    let key = path_single_unraw_ident(&nv.path)?;
    let syn::Expr::Lit(expr_lit) = &nv.value else {
        return None;
    };
    let syn::Lit::Str(lit) = &expr_lit.lit else {
        return None;
    };
    let val = lit.value();
    if key == "feature" {
        return filter
            .features_known
            .then(|| filter.active_features.contains(&val));
    }
    if filter.configured_cfg_keys.contains(&key) {
        return Some(
            filter
                .active_kv_cfgs
                .get(&key)
                .is_some_and(|set| set.contains(&val)),
        );
    }
    None
}

fn eval_cfg_list(list: &syn::MetaList, filter: &ActiveCfgFilter) -> Option<bool> {
    let op = path_single_unraw_ident(&list.path)?;
    let nested = list
        .parse_args_with(Punctuated::<syn::Meta, Token![,]>::parse_terminated)
        .ok()?;
    match op.as_str() {
        "not" if nested.len() == 1 => eval_cfg_meta(&nested[0], filter).map(|b| !b),
        "all" => eval_cfg_all(&nested, filter),
        "any" => eval_cfg_any(&nested, filter),
        _ => None,
    }
}

fn eval_cfg_all(
    items: &Punctuated<syn::Meta, Token![,]>,
    filter: &ActiveCfgFilter,
) -> Option<bool> {
    let mut all_true = true;
    for item in items {
        match eval_cfg_meta(item, filter) {
            Some(false) => return Some(false),
            Some(true) => {}
            None => all_true = false,
        }
    }
    all_true.then_some(true)
}

fn eval_cfg_any(
    items: &Punctuated<syn::Meta, Token![,]>,
    filter: &ActiveCfgFilter,
) -> Option<bool> {
    let mut all_false = true;
    for item in items {
        match eval_cfg_meta(item, filter) {
            Some(true) => return Some(true),
            Some(false) => {}
            None => all_false = false,
        }
    }
    all_false.then_some(false)
}

fn merge_cfgs(inherited: &[String], attrs: &[Attribute]) -> Vec<String> {
    let mut out = inherited.to_vec();
    for attr in attrs {
        let Some(name) = path_single_unraw_ident(attr.path()) else {
            continue;
        };
        if !matches!(name.as_str(), "cfg" | "cfg_attr") {
            continue;
        }
        let text = attr_tokens_compact(attr);
        if text.is_empty() || matches!(text.as_str(), "test" | "r#test") {
            continue;
        }
        let formatted = format!("#[{name}({text})]");
        if !out.contains(&formatted) {
            out.push(formatted);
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
    let parsed = parse_charon_llbc_with_context(isolated_crate_dir, crate_ident, syn_fns, &[])?;
    Ok((parsed.llbc_path, parsed.functions))
}

pub fn parse_charon_llbc_with_context(
    isolated_crate_dir: &Path,
    crate_ident: &str,
    all_syn_fns: &BTreeMap<String, SynFunctionInfo>,
    derive_sites: &[DeriveSite],
) -> Result<LlbcParseResult> {
    parse_charon_llbc_with_workspace_context(
        isolated_crate_dir,
        crate_ident,
        "",
        all_syn_fns,
        derive_sites,
    )
}

pub fn parse_charon_llbc_with_workspace_context(
    isolated_crate_dir: &Path,
    crate_ident: &str,
    crate_rel_dir: &str,
    all_syn_fns: &BTreeMap<String, SynFunctionInfo>,
    derive_sites: &[DeriveSite],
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
    let file_table = parse_llbc_file_table_for_crate(translated, crate_rel_dir)?;
    let mut ty_dedup_table = BTreeMap::new();
    collect_llbc_type_dedup_values(translated, &mut ty_dedup_table);
    let type_decls = parse_llbc_type_decls(translated);
    let trait_decls = parse_llbc_trait_decls(translated);
    let fun_decls = translated
        .get("fun_decls")
        .and_then(Value::as_array)
        .with_context(|| {
            format!(
                "unsupported Charon LLBC schema in {}: missing `translated.fun_decls` array",
                llbc_path.display()
            )
        })?;
    let fun_method_names = parse_llbc_fun_method_names(fun_decls);
    let trait_impls = parse_llbc_trait_impls(
        translated,
        &ty_dedup_table,
        &type_decls,
        &trait_decls,
        &fun_method_names,
    );

    let raw_decls = collect_raw_local_decls(fun_decls, &file_table, &trait_impls)?;
    let (functions, skipped_derived_helper_impls) = resolve_and_link_llbc_decls(
        &raw_decls,
        all_syn_fns,
        derive_sites,
        &trait_decls,
        &trait_impls,
    )?;
    Ok(LlbcParseResult {
        llbc_path,
        functions,
        skipped_derived_helper_impls,
    })
}

fn collect_llbc_type_dedup_values<'a>(val: &'a Value, out: &mut BTreeMap<u64, &'a Value>) {
    match val {
        Value::Object(map) => {
            if let Some(arr) = map.get("Value").and_then(Value::as_array) {
                if arr.len() == 2 {
                    if let Some(id) = arr[0].as_u64() {
                        if is_llbc_type_json(&arr[1]) {
                            out.insert(id, &arr[1]);
                        }
                    }
                }
            }
            for child in map.values() {
                collect_llbc_type_dedup_values(child, out);
            }
        }
        Value::Array(items) => {
            for child in items {
                collect_llbc_type_dedup_values(child, out);
            }
        }
        _ => {}
    }
}

fn is_llbc_type_json(val: &Value) -> bool {
    let Some(obj) = val.as_object() else {
        return false;
    };
    const TY_KEYS: &[&str] = &[
        "Adt",
        "Scalar",
        "Literal",
        "Ref",
        "RawPtr",
        "TypeVar",
        "Never",
        "Tuple",
        "Slice",
        "Array",
        "DynTrait",
        "FnPtr",
        "FnDef",
        "TraitType",
        "PtrMetadata",
        "Error",
    ];
    obj.keys().any(|k| TY_KEYS.contains(&k.as_str()))
}

fn parse_llbc_fun_method_names(fun_decls: &[Value]) -> BTreeMap<usize, String> {
    let mut map = BTreeMap::new();
    for (idx, decl) in fun_decls.iter().enumerate() {
        let Some(name_elems) = decl
            .get("item_meta")
            .and_then(|m| m.get("name"))
            .and_then(Value::as_array)
        else {
            continue;
        };
        if let Some(last) = collect_llbc_ident_parts(name_elems).pop() {
            map.insert(idx, last);
        }
    }
    map
}

fn parse_llbc_type_decls(translated: &Value) -> BTreeMap<usize, String> {
    let mut map = BTreeMap::new();
    let Some(decls) = translated.get("type_decls").and_then(Value::as_array) else {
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
        let parts = collect_llbc_ident_parts(name_elems);
        if !parts.is_empty() {
            map.insert(idx, parts.join("::"));
        }
    }
    map
}

fn collect_llbc_ident_parts(name_elems: &[Value]) -> Vec<String> {
    name_elems
        .iter()
        .filter_map(|e| {
            e.get("Ident")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .collect()
}

fn parse_llbc_trait_decls(translated: &Value) -> BTreeMap<usize, LlbcTraitDeclMeta> {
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
        let parts = collect_llbc_ident_parts(name_elems);
        if parts.is_empty() {
            continue;
        }
        let method_names_by_index = parse_trait_decl_method_names(td);
        map.insert(
            idx,
            LlbcTraitDeclMeta {
                full_path: parts.join("::"),
                method_names_by_index,
            },
        );
    }
    map
}

fn parse_trait_decl_method_names(td: &Value) -> BTreeMap<usize, String> {
    let mut out = BTreeMap::new();
    let Some(methods) = td.get("methods").and_then(Value::as_array) else {
        return out;
    };
    for (pos, m) in methods.iter().enumerate() {
        let m_idx = m
            .get("kind")
            .and_then(|k| k.get("TraitMethod"))
            .and_then(Value::as_array)
            .and_then(|arr| arr.get(1))
            .and_then(Value::as_u64)
            .map(|v| v as usize)
            .unwrap_or(pos);
        if let Some(name) = m
            .get("skip_binder")
            .and_then(|sb| sb.get("name"))
            .and_then(Value::as_str)
        {
            out.insert(m_idx, name.to_string());
        }
    }
    out
}

fn parse_llbc_trait_impls(
    translated: &Value,
    dedup_table: &BTreeMap<u64, &Value>,
    type_decls: &BTreeMap<usize, String>,
    trait_decls: &BTreeMap<usize, LlbcTraitDeclMeta>,
    fun_method_names: &BTreeMap<usize, String>,
) -> BTreeMap<usize, LlbcTraitImplMeta> {
    let mut map = BTreeMap::new();
    let Some(impls) = translated.get("trait_impls").and_then(Value::as_array) else {
        return map;
    };
    for (idx, ti) in impls.iter().enumerate() {
        let Some(impl_trait) = ti.get("impl_trait") else {
            continue;
        };
        let Some(td_id) = impl_trait.get("id").and_then(Value::as_u64) else {
            continue;
        };
        let td_id = td_id as usize;
        let self_type_path = impl_trait
            .get("generics")
            .and_then(|g| g.get("types"))
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|ty_val| format_llbc_type_value(ty_val, dedup_table, type_decls, 0));
        let (methods_by_index, methods_by_name) =
            extract_trait_impl_methods(ti, trait_decls.get(&td_id), fun_method_names);
        map.insert(
            idx,
            LlbcTraitImplMeta {
                trait_decl_id: td_id,
                self_type_path,
                methods_by_index,
                methods_by_name,
            },
        );
    }
    map
}

fn extract_trait_impl_methods(
    ti: &Value,
    trait_decl: Option<&LlbcTraitDeclMeta>,
    fun_method_names: &BTreeMap<usize, String>,
) -> (BTreeMap<usize, usize>, BTreeMap<String, usize>) {
    let mut by_index = BTreeMap::new();
    let mut by_name = BTreeMap::new();
    let Some(arr) = ti.get("methods").and_then(Value::as_array) else {
        return (by_index, by_name);
    };
    for (pos, m) in arr.iter().enumerate() {
        let Some(fun_id) = m
            .get("skip_binder")
            .and_then(|sb| sb.get("id"))
            .and_then(Value::as_u64)
            .map(|v| v as usize)
        else {
            continue;
        };
        let m_idx = m
            .get("kind")
            .and_then(|k| k.get("TraitMethod"))
            .and_then(Value::as_array)
            .and_then(|a| a.get(1))
            .and_then(Value::as_u64)
            .map(|v| v as usize)
            .unwrap_or(pos);
        by_index.insert(m_idx, fun_id);
        if let Some(name) = trait_decl
            .and_then(|td| td.method_names_by_index.get(&m_idx))
            .or_else(|| fun_method_names.get(&fun_id))
        {
            by_name.insert(name.clone(), fun_id);
        }
    }
    (by_index, by_name)
}

fn resolve_dedup_value<'a>(val: &'a Value, dedup_table: &'a BTreeMap<u64, &'a Value>) -> &'a Value {
    if let Some(id) = val.get("Deduplicated").and_then(Value::as_u64) {
        if let Some(target) = dedup_table.get(&id) {
            return target;
        }
    }
    if let Some(arr) = val.get("Value").and_then(Value::as_array) {
        if arr.len() == 2 {
            return &arr[1];
        }
    }
    val
}

fn format_llbc_type_value(
    raw: &Value,
    dedup_table: &BTreeMap<u64, &Value>,
    type_decls: &BTreeMap<usize, String>,
    depth: usize,
) -> Option<String> {
    if depth > 8 {
        return None;
    }
    let val = resolve_dedup_value(raw, dedup_table);
    if let Some(adt) = val.get("Adt") {
        return format_llbc_adt_type(adt, dedup_table, type_decls, depth);
    }
    if let Some(r) = val.get("Ref").and_then(Value::as_array) {
        return format_llbc_ref_type(r, dedup_table, type_decls, depth);
    }
    if let Some(scalar) = val.get("Scalar") {
        return format_llbc_scalar_type(scalar);
    }
    if let Some(lit) = val.get("Literal").and_then(Value::as_str) {
        return Some(lit.to_ascii_lowercase());
    }
    None
}

fn format_llbc_adt_type(
    adt: &Value,
    dedup_table: &BTreeMap<u64, &Value>,
    type_decls: &BTreeMap<usize, String>,
    depth: usize,
) -> Option<String> {
    let id = adt.get("id").and_then(Value::as_u64)? as usize;
    let base = type_decls.get(&id)?.clone();
    let ty_args = adt
        .get("generics")
        .and_then(|g| g.get("types"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|t| format_llbc_type_value(t, dedup_table, type_decls, depth + 1))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if ty_args.is_empty() {
        Some(base)
    } else {
        Some(format!("{base}<{}>", ty_args.join(", ")))
    }
}

fn format_llbc_ref_type(
    r: &[Value],
    dedup_table: &BTreeMap<u64, &Value>,
    type_decls: &BTreeMap<usize, String>,
    depth: usize,
) -> Option<String> {
    let inner = r
        .get(1)
        .and_then(|t| format_llbc_type_value(t, dedup_table, type_decls, depth + 1))?;
    let is_mut = r.get(2).and_then(Value::as_str) == Some("Mut");
    Some(if is_mut {
        format!("&mut {inner}")
    } else {
        format!("&{inner}")
    })
}

fn format_llbc_scalar_type(scalar: &Value) -> Option<String> {
    if let Some(s) = scalar.as_str() {
        return Some(s.to_ascii_lowercase());
    }
    if let Some(int_obj) = scalar.get("Integer") {
        if let Some(u) = int_obj.get("Unsigned").and_then(Value::as_str) {
            return Some(u.to_ascii_lowercase());
        }
        if let Some(i) = int_obj.get("Signed").and_then(Value::as_str) {
            return Some(i.to_ascii_lowercase());
        }
    }
    if let Some(f) = scalar.get("Float").and_then(Value::as_str) {
        return Some(f.to_ascii_lowercase());
    }
    None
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
    parse_llbc_file_table_for_crate(translated, "")
}

fn parse_llbc_file_table_for_crate(
    translated: &Value,
    crate_rel_dir: &str,
) -> Result<BTreeMap<u64, String>> {
    let mut map = BTreeMap::new();
    let Some(files) = translated.get("files").and_then(Value::as_array) else {
        return Ok(map);
    };
    let strip_prefix = if crate_rel_dir.is_empty() {
        None
    } else {
        Some(format!("{}/", crate_rel_dir.trim_end_matches('/')))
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
            let norm = rel.replace('\\', "/");
            let final_rel = match &strip_prefix {
                Some(pfx) => norm.strip_prefix(pfx).unwrap_or(&norm).to_string(),
                None => norm,
            };
            map.insert(id, final_rel);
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
        collect_regular_fun_callees(body, trait_impls, &mut callee_indices)?;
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
) -> Result<()> {
    match val {
        Value::Object(map) => {
            if let Some(regular) = map.get("Regular") {
                extract_callee_from_regular(regular, trait_impls, out)?;
            }
            for child in map.values() {
                collect_regular_fun_callees(child, trait_impls, out)?;
            }
        }
        Value::Array(items) => {
            for child in items {
                collect_regular_fun_callees(child, trait_impls, out)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn extract_callee_from_regular(
    regular: &Value,
    trait_impls: &BTreeMap<usize, LlbcTraitImplMeta>,
    out: &mut BTreeSet<usize>,
) -> Result<()> {
    let Some(kind) = regular.get("kind") else {
        return Ok(());
    };
    if let Some(fun_id) = kind.get("Fun").and_then(Value::as_u64) {
        out.insert(fun_id as usize);
        return Ok(());
    }
    if let Some(tm) = kind.get("TraitMethod").and_then(Value::as_array) {
        return resolve_trait_method_callee(tm, trait_impls, out);
    }
    if let Some(tr) = kind.get("Trait").and_then(Value::as_array) {
        resolve_trait_ref_method_callee(tr, trait_impls, out);
    }
    Ok(())
}

fn resolve_trait_method_callee(
    tm: &[Value],
    trait_impls: &BTreeMap<usize, LlbcTraitImplMeta>,
    out: &mut BTreeSet<usize>,
) -> Result<()> {
    // Verify BOTH explicit fun_id (`tm[2]`) AND method selector (`tm[1]` under `TraitImpl`).
    // If both resolve and disagree, fail closed rather than emitting a fabricated call edge.
    let explicit_fun_id = tm.get(2).and_then(Value::as_u64).map(|v| v as usize);
    let selector_fun_id = extract_trait_impl_id_from_ref(tm.first())
        .and_then(|ti_id| trait_impls.get(&ti_id))
        .and_then(|meta| lookup_impl_method_exact(meta, tm.get(1)));

    match (explicit_fun_id, selector_fun_id) {
        (Some(explicit_id), Some(sel_id)) if explicit_id != sel_id => {
            bail!(
                "contradictory LLBC `TraitMethod` callee identities: explicit fun_id `{explicit_id}` disagrees with selector-resolved fun_id `{sel_id}`"
            );
        }
        (Some(id), _) | (None, Some(id)) => {
            out.insert(id);
            Ok(())
        }
        (None, None) => Ok(()),
    }
}

fn resolve_trait_ref_method_callee(
    tr: &[Value],
    trait_impls: &BTreeMap<usize, LlbcTraitImplMeta>,
    out: &mut BTreeSet<usize>,
) {
    let Some(ti_id) = extract_trait_impl_id_from_ref(tr.first()) else {
        return;
    };
    let Some(meta) = trait_impls.get(&ti_id) else {
        return;
    };
    if let Some(fun_id) = lookup_impl_method_exact(meta, tr.get(1)) {
        out.insert(fun_id);
    }
}

fn extract_trait_impl_id_from_ref(tr_ref: Option<&Value>) -> Option<usize> {
    let raw = tr_ref?;
    let val = raw
        .get("Value")
        .and_then(Value::as_array)
        .and_then(|arr| arr.get(1))
        .unwrap_or(raw);
    val.get("kind")
        .and_then(|k| k.get("TraitImpl"))
        .and_then(|ti| ti.get("id"))
        .and_then(Value::as_u64)
        .map(|v| v as usize)
}

fn lookup_impl_method_exact(meta: &LlbcTraitImplMeta, selector: Option<&Value>) -> Option<usize> {
    let sel = selector?;
    if let Some(name) = sel.as_str() {
        return meta.methods_by_name.get(name).copied();
    }
    if let Some(idx) = sel.as_u64() {
        return meta.methods_by_index.get(&(idx as usize)).copied();
    }
    None
}

enum ResolvedLlbcOutcome {
    Keep {
        path: String,
        synthetic_trait_impl: bool,
    },
    SkipDerived(SkippedDerivedHelperImpl),
}

fn resolve_and_link_llbc_decls(
    raw_decls: &[RawLlbcDecl],
    all_syn_fns: &BTreeMap<String, SynFunctionInfo>,
    derive_sites: &[DeriveSite],
    trait_decls: &BTreeMap<usize, LlbcTraitDeclMeta>,
    trait_impls: &BTreeMap<usize, LlbcTraitImplMeta>,
) -> Result<(
    BTreeMap<String, LlbcFunctionInfo>,
    Vec<SkippedDerivedHelperImpl>,
)> {
    let mut index_to_path: BTreeMap<usize, (String, bool)> = BTreeMap::new();
    let mut seen_paths = BTreeSet::new();
    let mut skipped_derived = Vec::new();

    for raw in raw_decls {
        match resolve_single_llbc_path(raw, all_syn_fns, derive_sites, trait_decls, trait_impls)? {
            ResolvedLlbcOutcome::SkipDerived(item) => {
                skipped_derived.push(item);
            }
            ResolvedLlbcOutcome::Keep {
                path: resolved_path,
                synthetic_trait_impl,
            } => {
                if !seen_paths.insert(resolved_path.clone()) {
                    bail!(
                        "duplicate resolved Charon LLBC function path `{resolved_path}` (ambiguous inherent/trait impl or overload)"
                    );
                }
                index_to_path.insert(raw.decl_index, (resolved_path, synthetic_trait_impl));
            }
        }
    }

    let mut out = BTreeMap::new();
    for raw in raw_decls {
        let Some((path, synthetic_trait_impl)) = index_to_path.get(&raw.decl_index).cloned() else {
            continue;
        };
        let direct_callees: BTreeSet<String> = raw
            .callee_indices
            .iter()
            .filter_map(|callee_idx| index_to_path.get(callee_idx).map(|(p, _)| p.clone()))
            .filter(|callee| callee != &path)
            .collect();
        let (trait_path, self_type_path) =
            extract_llbc_trait_identity(raw, trait_decls, trait_impls);
        out.insert(
            path.clone(),
            LlbcFunctionInfo {
                path,
                rel_file: raw.rel_file.clone(),
                line: raw.line,
                col: raw.col,
                trait_path,
                self_type_path,
                synthetic_trait_impl,
                direct_callees,
            },
        );
    }
    Ok((out, skipped_derived))
}

fn extract_llbc_trait_identity(
    raw: &RawLlbcDecl,
    trait_decls: &BTreeMap<usize, LlbcTraitDeclMeta>,
    trait_impls: &BTreeMap<usize, LlbcTraitImplMeta>,
) -> (Option<String>, Option<String>) {
    let LlbcImplKind::Trait(ti_id) = raw.impl_kind else {
        return (None, None);
    };
    let Some(impl_meta) = trait_impls.get(&ti_id) else {
        return (None, None);
    };
    let trait_path = trait_decls
        .get(&impl_meta.trait_decl_id)
        .map(|td| td.full_path.clone());
    (trait_path, impl_meta.self_type_path.clone())
}

fn resolve_single_llbc_path(
    raw: &RawLlbcDecl,
    all_syn_fns: &BTreeMap<String, SynFunctionInfo>,
    derive_sites: &[DeriveSite],
    trait_decls: &BTreeMap<usize, LlbcTraitDeclMeta>,
    trait_impls: &BTreeMap<usize, LlbcTraitImplMeta>,
) -> Result<ResolvedLlbcOutcome> {
    match raw.impl_kind {
        LlbcImplKind::Free => Ok(ResolvedLlbcOutcome::Keep {
            path: raw.path_parts.join("::"),
            synthetic_trait_impl: false,
        }),
        LlbcImplKind::Inherent => {
            resolve_inherent_llbc_path(raw, all_syn_fns).map(|path| ResolvedLlbcOutcome::Keep {
                path,
                synthetic_trait_impl: false,
            })
        }
        LlbcImplKind::Trait(ti_id) => resolve_trait_llbc_path(
            raw,
            ti_id,
            all_syn_fns,
            derive_sites,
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
    derive_sites: &[DeriveSite],
    trait_decls: &BTreeMap<usize, LlbcTraitDeclMeta>,
    trait_impls: &BTreeMap<usize, LlbcTraitImplMeta>,
) -> Result<ResolvedLlbcOutcome> {
    let impl_meta = trait_impls.get(&ti_id);
    let trait_full_path = impl_meta
        .and_then(|meta| trait_decls.get(&meta.trait_decl_id))
        .map(|td| td.full_path.as_str());
    let impl_self_type = impl_meta.and_then(|meta| meta.self_type_path.as_deref());

    if let Some(matched) =
        match_syn_trait_method(raw, trait_full_path, impl_self_type, all_syn_fns)?
    {
        return Ok(ResolvedLlbcOutcome::Keep {
            path: matched,
            synthetic_trait_impl: false,
        });
    }

    if let Some(skipped) =
        classify_compiler_or_derive_helper_impl(raw, trait_full_path, impl_self_type, derive_sites)
    {
        return Ok(ResolvedLlbcOutcome::SkipDerived(skipped));
    }

    // Fail-closed: any unmatched local non-derive trait impl MUST remain visible as an unmapped
    // `llbc_only` function instead of being silently skipped, AND is marked `synthetic_trait_impl`
    // so it can NEVER be bound as 3-way verified or marked covered without a real `syn` record.
    let prefix = if raw.path_parts.len() > 1 {
        raw.path_parts[..raw.path_parts.len() - 1].join("::")
    } else {
        raw.path_parts.join("::")
    };
    let trait_label = trait_full_path.unwrap_or("UnknownTrait");
    let self_label = impl_self_type.unwrap_or("impl");
    Ok(ResolvedLlbcOutcome::Keep {
        path: format!(
            "{prefix}::<{self_label}#{ti_id} as {trait_label}>::{}",
            raw.method_name
        ),
        synthetic_trait_impl: true,
    })
}

fn match_syn_trait_method(
    raw: &RawLlbcDecl,
    trait_full_path: Option<&str>,
    impl_self_type: Option<&str>,
    all_syn_fns: &BTreeMap<String, SynFunctionInfo>,
) -> Result<Option<String>> {
    // Fail-closed: require verified file, line, column, LLBC `trait_full_path`, and LLBC
    // `impl_self_type` before binding a business trait impl to a `syn` entry; NEVER presume
    // compatibility via `unwrap_or(true)` when any key identity piece is missing.
    let (Some(rel_file), Some(line), Some(col), Some(trait_fp), Some(self_ty)) = (
        raw.rel_file.as_deref(),
        raw.line,
        raw.col,
        trait_full_path,
        impl_self_type,
    ) else {
        return Ok(None);
    };
    let matches: Vec<&SynFunctionInfo> = all_syn_fns
        .values()
        .filter(|s| {
            s.is_trait_impl
                && s.fn_name == raw.method_name
                && s.rel_file == rel_file
                && s.line == line
                && trait_paths_compatible(s.trait_path.as_deref(), Some(trait_fp))
                && syn_self_type_compatible(s.self_type.as_deref(), self_ty)
                && s.col >= col
                && s.col <= col.saturating_add(16)
        })
        .collect();
    match matches.len() {
        0 => Ok(None),
        1 => Ok(Some(matches[0].path.clone())),
        n => bail!(
            "ambiguous LLBC trait impl method `{}` at `{rel_file}:{line}` matched {n} `syn` trait impl methods",
            raw.method_name
        ),
    }
}

fn syn_self_type_compatible(syn_self: Option<&str>, canonical_self: &str) -> bool {
    let Some(ss) = syn_self else {
        return false;
    };
    rust_types_compatible(ss, canonical_self)
}

fn rust_types_compatible(syn_ty: &str, canonical_ty: &str) -> bool {
    let s = syn_ty.trim();
    let c = canonical_ty.trim();
    if s == c {
        return true;
    }
    if let Some((s_mut, s_inner)) = strip_ref_prefix(s) {
        return match strip_ref_prefix(c) {
            Some((c_mut, c_inner)) if s_mut == c_mut => rust_types_compatible(s_inner, c_inner),
            _ => false,
        };
    }
    if strip_ref_prefix(c).is_some() {
        return false;
    }
    if let (Some(s_elem), Some(c_elem)) = (strip_bracket_slice(s), strip_bracket_slice(c)) {
        return rust_types_compatible(s_elem, c_elem);
    }
    if let (Some(s_elems), Some(c_elems)) = (strip_tuple_elems(s), strip_tuple_elems(c)) {
        return s_elems.len() == c_elems.len()
            && s_elems
                .iter()
                .zip(c_elems.iter())
                .all(|(a, b)| rust_types_compatible(a, b));
    }
    compare_generic_paths(s, c)
}

fn strip_ref_prefix(ty: &str) -> Option<(bool, &str)> {
    let rest = ty.trim().strip_prefix('&')?.trim_start();
    let after_lt = if rest.starts_with('\'') {
        rest.split_once(char::is_whitespace)
            .map(|(_, r)| r.trim_start())
            .unwrap_or("")
    } else {
        rest
    };
    if let Some(m) = after_lt.strip_prefix("mut ") {
        Some((true, m.trim_start()))
    } else {
        Some((false, after_lt))
    }
}

fn strip_bracket_slice(ty: &str) -> Option<&str> {
    let inner = ty.strip_prefix('[')?.strip_suffix(']')?;
    (!inner.contains(';')).then_some(inner.trim())
}

fn strip_tuple_elems(ty: &str) -> Option<Vec<&str>> {
    let inner = ty.strip_prefix('(')?.strip_suffix(')')?;
    Some(split_top_level_commas(inner))
}

fn compare_generic_paths(syn_ty: &str, canonical_ty: &str) -> bool {
    let (s_base, s_args) = split_top_level_generics(syn_ty);
    let (c_base, c_args) = split_top_level_generics(canonical_ty);
    if !path_segments_compatible(s_base.trim(), c_base.trim()) {
        return false;
    }
    let s_ty_args: Vec<&str> = s_args
        .into_iter()
        .filter(|a| !a.trim().starts_with('\''))
        .collect();
    let c_ty_args: Vec<&str> = c_args
        .into_iter()
        .filter(|a| !a.trim().starts_with('\''))
        .collect();
    if s_ty_args.len() != c_ty_args.len() {
        return false;
    }
    s_ty_args
        .iter()
        .zip(c_ty_args.iter())
        .all(|(a, b)| rust_types_compatible(a, b))
}

fn path_segments_compatible(syn_base: &str, canonical_base: &str) -> bool {
    if syn_base == canonical_base {
        return true;
    }
    let syn_segs: Vec<&str> = syn_base.split("::").filter(|s| !s.is_empty()).collect();
    let can_segs: Vec<&str> = canonical_base
        .split("::")
        .filter(|s| !s.is_empty())
        .collect();
    if syn_segs.is_empty() || syn_segs.len() > can_segs.len() {
        return false;
    }
    can_segs[can_segs.len() - syn_segs.len()..] == syn_segs[..]
}

fn split_top_level_generics(ty: &str) -> (&str, Vec<&str>) {
    let Some(lt) = ty.find('<') else {
        return (ty, Vec::new());
    };
    let Some(gt) = ty.rfind('>') else {
        return (ty, Vec::new());
    };
    if gt <= lt {
        return (ty, Vec::new());
    }
    (&ty[..lt], split_top_level_commas(&ty[lt + 1..gt]))
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '<' | '(' | '[' => depth += 1,
            '>' | ')' | ']' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                let piece = s[start..idx].trim();
                if !piece.is_empty() {
                    parts.push(piece);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = s[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn trait_paths_compatible(syn_trait: Option<&str>, llbc_trait: Option<&str>) -> bool {
    let (Some(syn_tr), Some(llbc_tr)) = (syn_trait, llbc_trait) else {
        return false;
    };
    compare_generic_paths(syn_tr.trim(), llbc_tr.trim())
}

fn classify_compiler_or_derive_helper_impl(
    raw: &RawLlbcDecl,
    trait_full_path: Option<&str>,
    impl_self_type: Option<&str>,
    derive_sites: &[DeriveSite],
) -> Option<SkippedDerivedHelperImpl> {
    let tr = trait_full_path?;
    if COMPILER_CLOSURE_TRAITS.contains(&tr)
        && (raw.has_closure_segment
            || matches!(raw.method_name.as_str(), "call_once" | "call_mut" | "call"))
    {
        return Some(SkippedDerivedHelperImpl {
            reason: "compiler_closure".to_string(),
            trait_path: tr.to_string(),
            method: raw.method_name.clone(),
            self_type: impl_self_type.map(str::to_string),
            file: raw.rel_file.clone(),
            line: raw.line,
            col: raw.col,
        });
    }
    if !STANDARD_DERIVE_TRAITS.contains(&tr) {
        return None;
    }
    // Fail-closed: require verified LLBC `Self` type; NEVER assume `unwrap_or(true)` or fabricate
    // a target type when LLBC `self_type_path` is missing.
    let self_ty = impl_self_type?;
    let (file, line) = (raw.rel_file.as_deref()?, raw.line?);
    let _matched_site = derive_sites.iter().find(|site| {
        site.matches_span(file, line, raw.col)
            && site.matches_derived_trait(tr)
            && site.matches_target_type(self_ty)
    })?;
    Some(SkippedDerivedHelperImpl {
        reason: "derive_macro".to_string(),
        trait_path: tr.to_string(),
        method: raw.method_name.clone(),
        self_type: Some(self_ty.to_string()),
        file: Some(file.to_string()),
        line: Some(line),
        col: raw.col,
    })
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
    pub skipped_derived_helper_impls: &'a [SkippedDerivedHelperImpl],
    pub lean_const_by_function: &'a BTreeMap<String, String>,
    pub proved_theorems: &'a BTreeSet<String>,
    pub elaborated_type_constants: &'a BTreeMap<String, BTreeSet<String>>,
}

/// Align every discovered Charon LLBC function/impl strictly 1-to-1 to its exact Lean
/// fully-qualified constant name extracted from the assembled Lean modules.
/// Never fuzzy-matches by short method name, never blindly accepts missing Rust doc identity,
/// and enforces strict reverse uniqueness (rejecting any many-to-one or ambiguous binding).
pub fn build_lean_const_map(
    llbc_fns: &BTreeMap<String, LlbcFunctionInfo>,
    all_syn_fns: &BTreeMap<String, SynFunctionInfo>,
    extracted_decls: &[ExtractedLeanDecl],
) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    let mut reverse_seen: BTreeMap<String, String> = BTreeMap::new();
    for (func_path, llbc) in llbc_fns {
        let syn_info = all_syn_fns.get(func_path);
        let is_trait_impl =
            syn_info.map(|s| s.is_trait_impl).unwrap_or(false) || func_path.contains(" as ");
        let resolved = if is_trait_impl {
            match_trait_impl_lean_const(func_path, llbc, syn_info, extracted_decls)?
        } else {
            match_non_trait_lean_const(func_path, llbc, extracted_decls)?
        };
        if let Some(fqn) = resolved {
            if let Some(prev_fn) = reverse_seen.insert(fqn.clone(), func_path.clone()) {
                bail!(
                    "ambiguous many-to-one Lean constant binding: `{prev_fn}` and `{func_path}` both resolved to `{fqn}`"
                );
            }
            map.insert(func_path.clone(), fqn);
        }
    }
    Ok(map)
}

fn match_non_trait_lean_const(
    func_path: &str,
    llbc: &LlbcFunctionInfo,
    extracted_decls: &[ExtractedLeanDecl],
) -> Result<Option<String>> {
    let expected = func_path.replace("::", ".");
    if extracted_decls.is_empty() || extracted_decls.iter().any(|d| d.lean_fqn == expected) {
        return Ok(Some(expected));
    }
    match_by_exact_span(llbc, func_path, extracted_decls)
}

struct VerifiedTraitIdentity<'a> {
    file: &'a str,
    line: usize,
    col: usize,
    llbc_self: &'a str,
    llbc_trait: &'a str,
    syn_self: &'a str,
    syn_trait: &'a str,
}

fn require_verified_trait_identity<'a>(
    func_path: &str,
    llbc: &'a LlbcFunctionInfo,
    syn_info: Option<&'a SynFunctionInfo>,
) -> Result<Option<VerifiedTraitIdentity<'a>>> {
    let (Some(file), Some(line), Some(col)) = (llbc.rel_file.as_deref(), llbc.line, llbc.col)
    else {
        bail!(
            "business trait impl `{func_path}` lacks complete source span (file/line/col); refusing unverified Lean constant binding"
        );
    };
    let Some(llbc_self) = llbc.self_type_path.as_deref() else {
        bail!(
            "business trait impl `{func_path}` lacks verified LLBC Self type identity; refusing unverified Lean constant binding"
        );
    };
    let Some(llbc_trait) = llbc.trait_path.as_deref() else {
        bail!(
            "business trait impl `{func_path}` lacks verified LLBC trait path identity; refusing unverified Lean constant binding"
        );
    };
    // If `all_syn_fns` has no real `syn` record (synthetic key / missing syn identity), NEVER bind
    // a Lean constant as 3-way verified; return `Ok(None)` so coverage retains visibility of the
    // `llbc_only` gap while guaranteeing it can never pass grounding or verification.
    if llbc.synthetic_trait_impl {
        return Ok(None);
    }
    let Some(syn) = syn_info else {
        return Ok(None);
    };
    let (Some(syn_self), Some(syn_trait)) = (syn.self_type.as_deref(), syn.trait_path.as_deref())
    else {
        bail!(
            "business trait impl `{func_path}` lacks syn Self/trait identity; refusing unverified Lean constant binding"
        );
    };
    Ok(Some(VerifiedTraitIdentity {
        file,
        line,
        col,
        llbc_self,
        llbc_trait,
        syn_self,
        syn_trait,
    }))
}

fn match_trait_impl_lean_const(
    func_path: &str,
    llbc: &LlbcFunctionInfo,
    syn_info: Option<&SynFunctionInfo>,
    decls: &[ExtractedLeanDecl],
) -> Result<Option<String>> {
    if decls.is_empty() {
        return Ok(None);
    }
    let Some(method_name) = func_path.rsplit("::").next() else {
        bail!("malformed trait impl function path `{func_path}`");
    };
    let method_suffix = format!(".{method_name}");
    let Some(id) = require_verified_trait_identity(func_path, llbc, syn_info)? else {
        return Ok(None);
    };

    let line_candidates: Vec<&ExtractedLeanDecl> = decls
        .iter()
        .filter(|d| {
            d.lean_fqn.ends_with(&method_suffix)
                && d.lean_fqn.contains(".Insts.")
                && d.source_file.as_deref() == Some(id.file)
                && d.source_line == Some(id.line)
        })
        .collect();

    if let Some(missing) = line_candidates.iter().find(|d| d.rust_doc_path.is_none()) {
        bail!(
            "extracted Lean trait impl `{}` matching `{func_path}` at `{}:{}` lacks Rust doc identity; refusing unverified binding",
            missing.lean_fqn,
            id.file,
            id.line
        );
    }

    let matches: Vec<&ExtractedLeanDecl> = line_candidates
        .into_iter()
        .filter(|d| {
            d.source_col == Some(id.col)
                && d.rust_doc_path
                    .as_deref()
                    .map(|doc| doc_matches_trait_identity(doc, &id))
                    .unwrap_or(false)
        })
        .collect();

    match matches.len() {
        1 => Ok(Some(matches[0].lean_fqn.clone())),
        0 => bail!(
            "business trait impl `{func_path}` at `{}:{}:{}` failed exact column/doc identity match against extracted Lean declarations; refusing unverified binding",
            id.file,
            id.line,
            id.col
        ),
        n => bail!(
            "ambiguous Lean constant mapping for trait impl `{func_path}` at `{}:{}:{}`: matched {n} declarations",
            id.file,
            id.line,
            id.col
        ),
    }
}

fn col_compatible(llbc_col: Option<usize>, lean_col: Option<usize>) -> bool {
    match (llbc_col, lean_col) {
        (Some(a), Some(b)) => a == b,
        _ => true,
    }
}

fn doc_matches_trait_identity(doc: &str, id: &VerifiedTraitIdentity<'_>) -> bool {
    let Some((doc_trait, doc_self)) = parse_impl_doc_trait_and_target(doc) else {
        return false;
    };
    // Cross-check LLBC's full qualified Self and Trait identity against Lean doc (so a short
    // `syn` name like `use b::Policy; impl Evaluator for Policy` NEVER loses `qual_demo::b::Policy`
    // and cannot bind to `qual_demo::a::Policy`).
    if !rust_types_compatible(id.llbc_self, doc_self)
        || !rust_types_compatible(doc_self, id.llbc_self)
    {
        return false;
    }
    if !llbc_trait_matches_doc(id.llbc_trait, doc_trait) {
        return false;
    }
    if !rust_types_compatible(id.syn_self, doc_self) {
        return false;
    }
    if !trait_paths_compatible(Some(id.syn_trait), Some(doc_trait)) {
        return false;
    }
    true
}

fn llbc_trait_matches_doc(llbc_trait: &str, doc_trait: &str) -> bool {
    let (llbc_base, llbc_args) = split_top_level_generics(llbc_trait.trim());
    let (doc_base, _doc_args) = split_top_level_generics(doc_trait.trim());
    if llbc_args.is_empty() {
        llbc_base.trim() == doc_base.trim()
    } else {
        compare_generic_paths(llbc_trait.trim(), doc_trait.trim())
            && compare_generic_paths(doc_trait.trim(), llbc_trait.trim())
    }
}

fn match_by_exact_span(
    llbc: &LlbcFunctionInfo,
    func_path: &str,
    decls: &[ExtractedLeanDecl],
) -> Result<Option<String>> {
    let Some(method_name) = func_path.rsplit("::").next() else {
        return Ok(None);
    };
    let method_suffix = format!(".{method_name}");
    let (Some(file), Some(line)) = (llbc.rel_file.as_deref(), llbc.line) else {
        return Ok(None);
    };
    let matches: Vec<&ExtractedLeanDecl> = decls
        .iter()
        .filter(|d| {
            (d.lean_fqn == method_name || d.lean_fqn.ends_with(&method_suffix))
                && d.source_file.as_deref() == Some(file)
                && d.source_line == Some(line)
                && col_compatible(llbc.col, d.source_col)
        })
        .collect();
    match matches.len() {
        0 => Ok(None),
        1 => Ok(Some(matches[0].lean_fqn.clone())),
        n => bail!(
            "ambiguous Lean constant span mapping for `{func_path}` at `{file}:{line}`: matched {n} declarations"
        ),
    }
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
        skipped_derived_helper_impls: input.skipped_derived_helper_impls.len(),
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
        skipped_derived_helper_impls: input.skipped_derived_helper_impls.to_vec(),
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
    // Fail-closed: a synthetic trait impl key (lacking a real Rust `syn` match in `all_fns`)
    // MUST NEVER be accepted as baseline_approved, direct, or transitive coverage, even if a
    // contract explicitly maps the synthetic key to a proved theorem.
    if input
        .llbc_fns
        .get(func_path)
        .map(|l| l.synthetic_trait_impl)
        .unwrap_or(false)
    {
        return "ungrounded_pending_arbitration".to_string();
    }

    // Hardened baseline path: for ANY function registered in `baseline.obligations`, EVERY
    // baseline-registered theorem and every mapped theorem MUST directly bind to this target
    // function/impl's real Lean elaborated type constant. Appending extra theorems in the
    // candidate NEVER relaxes a baseline function to fall back to `transitive_llbc_call`.
    if let Some(base_thms) = input
        .baseline_contract
        .and_then(|base| base.obligations.get(func_path))
    {
        let base_all_direct = !base_thms.is_empty()
            && base_thms
                .iter()
                .all(|thm| theorem_directly_references_fn(thm, func_path, input));
        let cand_all_direct = !mapped_theorems.is_empty()
            && mapped_theorems
                .iter()
                .all(|thm| theorem_directly_references_fn(thm, func_path, input));
        return if base_all_direct && cand_all_direct {
            "baseline_approved".to_string()
        } else {
            "ungrounded_pending_arbitration".to_string()
        };
    }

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

    if has_direct {
        "direct_elaborated_type_reference".to_string()
    } else if has_transitive {
        "transitive_llbc_call".to_string()
    } else {
        "ungrounded_pending_arbitration".to_string()
    }
}

fn theorem_directly_references_fn(
    thm_name: &str,
    func_path: &str,
    input: &CoverageEvalInput<'_>,
) -> bool {
    let Some(elaborated_consts) = input.elaborated_type_constants.get(thm_name) else {
        return false;
    };
    let referenced_fns = find_elaborated_local_fns(
        elaborated_consts,
        input.llbc_fns,
        input.lean_const_by_function,
    );
    referenced_fns.contains(func_path)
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

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct NativeClampCallSite {
    pub caller: String,
    pub scalar_type: String,
    pub target_fun_path: String,
    pub trait_path: String,
    pub arity: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub col: Option<usize>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct NativeClampAuditReport {
    pub enabled: bool,
    pub adapter_id: String,
    pub adapter_sha256: String,
    pub llbc_verified: bool,
    pub verified_scalars: Vec<String>,
    pub verified_calls: Vec<NativeClampCallSite>,
    #[serde(default)]
    pub rejected_calls: Vec<String>,
}

struct ClampLlbcCtx<'a> {
    file_table: BTreeMap<u64, String>,
    ty_dedup: BTreeMap<u64, &'a Value>,
    trait_ref_dedup: BTreeMap<u64, &'a Value>,
    type_decls: BTreeMap<usize, String>,
    trait_decls_meta: BTreeMap<usize, LlbcTraitDeclMeta>,
    trait_impls_meta: BTreeMap<usize, LlbcTraitImplMeta>,
    fun_decls: &'a [Value],
    global_decls: &'a [Value],
    trait_decls: &'a [Value],
    trait_impls: &'a [Value],
}

/// Strictly inspect Charon `.llbc` to verify that every `clamp` / `core::cmp::Ord::clamp` call in
/// local crate functions is a direct static call to built-in `i64` or `u32` `core::cmp::Ord::clamp`
/// with exact 3-argument `(Self, Self, Self) -> Self` signature and zero generics/shadowing/custom
/// `Ord` impls. Fails closed if any disallowed clamp call exists or zero verified calls exist.
pub fn verify_llbc_native_clamp_calls(
    isolated_crate_dir: &Path,
    crate_ident: &str,
) -> Result<NativeClampAuditReport> {
    let llbc_path = find_llbc_file(isolated_crate_dir, crate_ident)?;
    let raw = fs::read_to_string(&llbc_path)
        .with_context(|| format!("failed to read Charon LLBC {}", llbc_path.display()))?;
    let parsed: Value = serde_json::from_str(&raw)
        .with_context(|| format!("malformed Charon LLBC JSON at {}", llbc_path.display()))?;
    verify_llbc_native_clamp_json(&parsed, crate_ident, &llbc_path)
}

/// Strictly inspect Charon `.llbc` across ALL crates merged into the same `Model.lean` (workspace
/// normal path dependencies + target crate) and aggregate verified call sites & rejections
/// fail-closed. Any crate with a disallowed clamp call or unreadable LLBC fails the entire model.
pub fn verify_llbc_native_clamp_calls_for_crates(
    crates: &[(&str, &Path, &str)],
) -> Result<NativeClampAuditReport> {
    let multi = crates.len() > 1;
    let mut all_verified = Vec::new();
    let mut all_rejected = Vec::new();
    for &(pkg_name, dir, crate_ident) in crates {
        let rep = verify_llbc_native_clamp_calls(dir, crate_ident).with_context(|| {
            format!("native_clamp_adapter LLBC audit failed for crate `{pkg_name}`")
        })?;
        all_verified.extend(rep.verified_calls);
        for rej in rep.rejected_calls {
            if multi {
                all_rejected.push(format!("[crate {pkg_name}] {rej}"));
            } else {
                all_rejected.push(rej);
            }
        }
    }
    let scalars: BTreeSet<String> = all_verified.iter().map(|c| c.scalar_type.clone()).collect();
    let verified_scalars: Vec<String> = scalars.into_iter().collect();
    let llbc_verified = all_rejected.is_empty() && !all_verified.is_empty();
    Ok(NativeClampAuditReport {
        enabled: true,
        adapter_id: NATIVE_CLAMP_ADAPTER_ID.to_string(),
        adapter_sha256: native_clamp_adapter_sha256(),
        llbc_verified,
        verified_scalars,
        verified_calls: all_verified,
        rejected_calls: all_rejected,
    })
}

pub fn verify_llbc_native_clamp_json(
    parsed: &Value,
    crate_ident: &str,
    llbc_path: &Path,
) -> Result<NativeClampAuditReport> {
    validate_llbc_envelope(parsed, crate_ident, llbc_path)?;
    let translated = parsed
        .get("translated")
        .context("LLBC missing `translated` object")?;
    let mut verified_calls = Vec::new();
    let mut rejected_calls = Vec::new();
    let ctx = build_clamp_llbc_ctx(translated, llbc_path, &mut rejected_calls)?;
    let mut visited_funs = BTreeSet::new();

    for (idx, decl) in ctx.fun_decls.iter().enumerate() {
        if !classify_llbc_decl_locality(decl, "fun_decls", idx, &mut rejected_calls) {
            continue;
        }
        visited_funs.insert(idx);
        audit_fun_decl_body(decl, &ctx, &mut verified_calls, &mut rejected_calls);
    }
    audit_local_global_decls(
        &ctx,
        &mut visited_funs,
        &mut verified_calls,
        &mut rejected_calls,
    );

    let mut scalars: BTreeSet<String> = verified_calls
        .iter()
        .map(|c| c.scalar_type.clone())
        .collect();
    let verified_scalars: Vec<String> = std::mem::take(&mut scalars).into_iter().collect();
    let llbc_verified = rejected_calls.is_empty() && !verified_calls.is_empty();

    Ok(NativeClampAuditReport {
        enabled: true,
        adapter_id: NATIVE_CLAMP_ADAPTER_ID.to_string(),
        adapter_sha256: native_clamp_adapter_sha256(),
        llbc_verified,
        verified_scalars,
        verified_calls,
        rejected_calls,
    })
}

fn audit_fun_decl_body(
    decl: &Value,
    ctx: &ClampLlbcCtx<'_>,
    verified: &mut Vec<NativeClampCallSite>,
    rejected: &mut Vec<String>,
) {
    let caller = format_llbc_fun_display_name(decl);
    if let Some(body) = decl.get("body") {
        let fallback_span = decl.get("item_meta").and_then(|m| m.get("span"));
        walk_body_for_clamp_calls(body, &caller, fallback_span, ctx, verified, rejected);
    }
}

fn audit_local_global_decls(
    ctx: &ClampLlbcCtx<'_>,
    visited_funs: &mut BTreeSet<usize>,
    verified: &mut Vec<NativeClampCallSite>,
    rejected: &mut Vec<String>,
) {
    for (idx, gd) in ctx.global_decls.iter().enumerate() {
        if !classify_llbc_decl_locality(gd, "global_decls", idx, rejected) {
            continue;
        }
        let gname = format_llbc_fun_display_name(gd);
        let fallback_span = gd.get("item_meta").and_then(|m| m.get("span"));
        if let Some(val) = gd.get("value") {
            walk_body_for_clamp_calls(val, &gname, fallback_span, ctx, verified, rejected);
        }
        if let Some(body) = gd.get("body") {
            walk_body_for_clamp_calls(body, &gname, fallback_span, ctx, verified, rejected);
        }
        audit_global_init_fun(gd, &gname, ctx, visited_funs, verified, rejected);
    }
}

fn audit_global_init_fun(
    gd: &Value,
    gname: &str,
    ctx: &ClampLlbcCtx<'_>,
    visited_funs: &mut BTreeSet<usize>,
    verified: &mut Vec<NativeClampCallSite>,
    rejected: &mut Vec<String>,
) {
    let Some(init_val) = gd.get("init").filter(|v| !v.is_null()) else {
        return;
    };
    let Some(fid) = init_val.as_u64().map(|v| v as usize) else {
        rejected.push(format!(
            "local global `{gname}` has malformed non-integer `init` field"
        ));
        return;
    };
    let Some(fdecl) = ctx.fun_decls.get(fid).filter(|d| !d.is_null()) else {
        rejected.push(format!(
            "local global `{gname}` references unresolved init fun_decl[{fid}]"
        ));
        return;
    };
    if visited_funs.insert(fid) {
        audit_fun_decl_body(fdecl, ctx, verified, rejected);
    }
}

fn build_clamp_llbc_ctx<'a>(
    translated: &'a Value,
    llbc_path: &Path,
    rejected: &mut Vec<String>,
) -> Result<ClampLlbcCtx<'a>> {
    let file_table = parse_llbc_file_table(translated)?;
    let mut ty_dedup = BTreeMap::new();
    collect_llbc_type_dedup_values(translated, &mut ty_dedup);
    let mut trait_ref_dedup = BTreeMap::new();
    collect_llbc_trait_ref_dedup_values(translated, &mut trait_ref_dedup);
    let _ = optional_llbc_table_slice(translated, "type_decls", rejected);
    let type_decls = parse_llbc_type_decls(translated);
    let trait_decls_meta = parse_llbc_trait_decls(translated);
    let fun_decls = translated
        .get("fun_decls")
        .and_then(Value::as_array)
        .with_context(|| {
            format!(
                "LLBC {} missing `translated.fun_decls`",
                llbc_path.display()
            )
        })?;
    let fun_method_names = parse_llbc_fun_method_names(fun_decls);
    let trait_impls_meta = parse_llbc_trait_impls(
        translated,
        &ty_dedup,
        &type_decls,
        &trait_decls_meta,
        &fun_method_names,
    );
    let global_decls = optional_llbc_table_slice(translated, "global_decls", rejected);
    let trait_decls = optional_llbc_table_slice(translated, "trait_decls", rejected);
    let trait_impls = optional_llbc_table_slice(translated, "trait_impls", rejected);
    Ok(ClampLlbcCtx {
        file_table,
        ty_dedup,
        trait_ref_dedup,
        type_decls,
        trait_decls_meta,
        trait_impls_meta,
        fun_decls,
        global_decls,
        trait_decls,
        trait_impls,
    })
}

fn optional_llbc_table_slice<'a>(
    translated: &'a Value,
    key: &str,
    rejected: &mut Vec<String>,
) -> &'a [Value] {
    match translated.get(key) {
        None => &[],
        Some(val) => match val.as_array() {
            Some(arr) => arr.as_slice(),
            None => {
                rejected.push(format!(
                    "LLBC `translated.{key}` is present but not a JSON array (failing closed under native_clamp_adapter)"
                ));
                &[]
            }
        },
    }
}

fn collect_llbc_trait_ref_dedup_values<'a>(val: &'a Value, out: &mut BTreeMap<u64, &'a Value>) {
    match val {
        Value::Object(map) => {
            if let Some(arr) = map.get("Value").and_then(Value::as_array) {
                if arr.len() == 2 {
                    if let Some(id) = arr[0].as_u64() {
                        if arr[1].get("kind").is_some() && arr[1].get("trait_decl_ref").is_some() {
                            out.insert(id, &arr[1]);
                        }
                    }
                }
            }
            for child in map.values() {
                collect_llbc_trait_ref_dedup_values(child, out);
            }
        }
        Value::Array(items) => {
            for child in items {
                collect_llbc_trait_ref_dedup_values(child, out);
            }
        }
        _ => {}
    }
}

fn classify_llbc_decl_locality(
    decl: &Value,
    table: &str,
    idx: usize,
    rejected: &mut Vec<String>,
) -> bool {
    if decl.is_null() {
        return false;
    }
    if !decl.is_object() {
        rejected.push(format!(
            "LLBC `{table}[{idx}]` is malformed non-object entry (failing closed under native_clamp_adapter)"
        ));
        return false;
    }
    let Some(item_meta) = decl.get("item_meta").and_then(Value::as_object) else {
        rejected.push(format!(
            "LLBC `{table}[{idx}]` is missing object `item_meta` (failing closed under native_clamp_adapter)"
        ));
        return false;
    };
    match item_meta.get("is_local").and_then(Value::as_bool) {
        Some(true) => true,
        Some(false) => false,
        None => {
            rejected.push(format!(
                "LLBC `{table}[{idx}]` is missing boolean `item_meta.is_local` (failing closed under native_clamp_adapter)"
            ));
            false
        }
    }
}

fn format_llbc_fun_display_name(decl: &Value) -> String {
    let Some(elems) = decl
        .get("item_meta")
        .and_then(|m| m.get("name"))
        .and_then(Value::as_array)
    else {
        return "<unknown>".to_string();
    };
    let parts = collect_llbc_ident_parts(elems);
    if parts.is_empty() {
        "<unknown>".to_string()
    } else {
        parts.join("::")
    }
}

fn walk_body_for_clamp_calls(
    val: &Value,
    caller: &str,
    enclosing_span: Option<&Value>,
    ctx: &ClampLlbcCtx<'_>,
    verified: &mut Vec<NativeClampCallSite>,
    rejected: &mut Vec<String>,
) {
    match val {
        Value::Object(map) => {
            let active_span = map.get("span").or(enclosing_span);
            if let Some(call_wrap) = map.get("Call") {
                audit_llbc_call_node(call_wrap, caller, active_span, ctx, verified, rejected);
                recurse_call_children_without_func(
                    call_wrap,
                    caller,
                    active_span,
                    ctx,
                    verified,
                    rejected,
                );
                return;
            }
            if let Some(regular) = map.get("Regular") {
                audit_non_call_clamp_ref(regular, caller, ctx, rejected);
            }
            if let Some(fn_def) = map.get("FnDef") {
                audit_fn_def_clamp_ref(fn_def, caller, ctx, rejected);
            }
            for child in map.values() {
                walk_body_for_clamp_calls(child, caller, active_span, ctx, verified, rejected);
            }
        }
        Value::Array(items) => {
            for child in items {
                walk_body_for_clamp_calls(child, caller, enclosing_span, ctx, verified, rejected);
            }
        }
        _ => {}
    }
}

fn recurse_call_children_without_func(
    call_wrap: &Value,
    caller: &str,
    active_span: Option<&Value>,
    ctx: &ClampLlbcCtx<'_>,
    verified: &mut Vec<NativeClampCallSite>,
    rejected: &mut Vec<String>,
) {
    if let Some(arr) = call_wrap.as_array() {
        for item in arr.iter().skip(1) {
            walk_body_for_clamp_calls(item, caller, active_span, ctx, verified, rejected);
        }
        return;
    }
    if let Some(args) = call_wrap.get("call").and_then(|c| c.get("args")) {
        walk_body_for_clamp_calls(args, caller, active_span, ctx, verified, rejected);
    }
    if let Some(dest) = call_wrap.get("dest") {
        walk_body_for_clamp_calls(dest, caller, active_span, ctx, verified, rejected);
    }
    if let Some(on_unwind) = call_wrap.get("on_unwind") {
        walk_body_for_clamp_calls(on_unwind, caller, active_span, ctx, verified, rejected);
    }
}

fn audit_llbc_call_node(
    call_wrap: &Value,
    caller: &str,
    span: Option<&Value>,
    ctx: &ClampLlbcCtx<'_>,
    verified: &mut Vec<NativeClampCallSite>,
    rejected: &mut Vec<String>,
) {
    if let Some(arr) = call_wrap.as_array() {
        audit_const_expr_call_node(arr, caller, ctx, rejected);
        return;
    }
    let Some(call_obj) = call_wrap.get("call") else {
        rejected.push(format!(
            "caller `{caller}` contains malformed `Call` node missing `call`"
        ));
        return;
    };
    let Some(func) = call_obj.get("func") else {
        rejected.push(format!(
            "caller `{caller}` contains malformed `Call` node missing `func`"
        ));
        return;
    };
    if func.get("Dynamic").is_some() {
        rejected.push(format!(
            "caller `{caller}` performs dynamic/function-pointer call (forbidden under native_clamp_adapter)"
        ));
        return;
    }
    let Some(regular) = func.get("Regular") else {
        rejected.push(format!(
            "caller `{caller}` invokes unsupported non-`Regular` call form `{func}` (failing closed under native_clamp_adapter)"
        ));
        return;
    };
    audit_regular_call_kind(
        call_wrap, call_obj, regular, caller, span, ctx, verified, rejected,
    );
}

#[allow(clippy::too_many_arguments)]
fn audit_regular_call_kind(
    call_wrap: &Value,
    call_obj: &Value,
    regular: &Value,
    caller: &str,
    span: Option<&Value>,
    ctx: &ClampLlbcCtx<'_>,
    verified: &mut Vec<NativeClampCallSite>,
    rejected: &mut Vec<String>,
) {
    let Some(kind) = regular.get("kind") else {
        rejected.push(format!(
            "caller `{caller}` `Regular` call is missing `kind`"
        ));
        return;
    };
    if let Some(fun_val) = kind.get("Fun") {
        match fun_val.as_u64() {
            Some(tid) => audit_regular_fun_clamp_call(
                call_wrap,
                call_obj,
                regular,
                tid as usize,
                caller,
                span,
                ctx,
                verified,
                rejected,
            ),
            None => rejected.push(format!(
                "caller `{caller}` `Regular.kind.Fun` has non-integer target `{fun_val}`"
            )),
        }
        return;
    }
    if let Some(tr) = kind.get("Trait").and_then(Value::as_array) {
        audit_trait_dispatch_clamp_call(tr, caller, ctx, rejected);
        return;
    }
    if let Some(tm) = kind.get("TraitMethod").and_then(Value::as_array) {
        audit_trait_dispatch_clamp_call(tm, caller, ctx, rejected);
        return;
    }
    if kind.get("Builtin").is_none() {
        rejected.push(format!(
            "caller `{caller}` invokes unsupported `Regular.kind` `{kind}` (failing closed under native_clamp_adapter)"
        ));
    }
}

fn audit_const_expr_call_node(
    arr: &[Value],
    caller: &str,
    ctx: &ClampLlbcCtx<'_>,
    rejected: &mut Vec<String>,
) {
    let Some(callee) = arr.first() else {
        rejected.push(format!("caller `{caller}` has empty constant `Call` node"));
        return;
    };
    let Some(kind) = callee.get("kind") else {
        rejected.push(format!(
            "caller `{caller}` constant expression `Call` callee is missing `kind` (failing closed under native_clamp_adapter)"
        ));
        return;
    };
    audit_non_call_kind(kind, caller, "constant expression call", ctx, rejected);
}

fn audit_non_call_clamp_ref(
    regular: &Value,
    caller: &str,
    ctx: &ClampLlbcCtx<'_>,
    rejected: &mut Vec<String>,
) {
    let Some(kind) = regular.get("kind") else {
        rejected.push(format!(
            "caller `{caller}` indirect/non-call `Regular` reference is missing `kind` (failing closed under native_clamp_adapter)"
        ));
        return;
    };
    audit_non_call_kind(kind, caller, "indirect/non-call reference", ctx, rejected);
}

fn audit_fn_def_clamp_ref(
    fn_def: &Value,
    caller: &str,
    ctx: &ClampLlbcCtx<'_>,
    rejected: &mut Vec<String>,
) {
    let mut inspected = false;
    if let Some(kind) = fn_def.get("kind") {
        inspected = true;
        audit_non_call_kind(
            kind,
            caller,
            "FnDef/function-pointer reference",
            ctx,
            rejected,
        );
    }
    if let Some(skip_binder) = fn_def.get("skip_binder") {
        inspected = true;
        match skip_binder.get("kind") {
            Some(kind) => audit_non_call_kind(
                kind,
                caller,
                "FnDef/function-pointer reference",
                ctx,
                rejected,
            ),
            None => rejected.push(format!(
                "caller `{caller}` `FnDef.skip_binder` is missing `kind` (failing closed under native_clamp_adapter)"
            )),
        }
    }
    if !inspected {
        rejected.push(format!(
            "caller `{caller}` `FnDef` node is missing both `kind` and `skip_binder.kind` (failing closed under native_clamp_adapter)"
        ));
    }
}

fn audit_non_call_kind(
    kind: &Value,
    caller: &str,
    label: &str,
    ctx: &ClampLlbcCtx<'_>,
    rejected: &mut Vec<String>,
) {
    if let Some(fun_val) = kind.get("Fun") {
        audit_non_call_fun_target(fun_val, caller, label, ctx, rejected);
        return;
    }
    if let Some(tr_val) = kind.get("Trait") {
        match tr_val.as_array() {
            Some(tr) => audit_trait_dispatch_clamp_call(tr, caller, ctx, rejected),
            None => rejected.push(format!(
                "caller `{caller}` {label} has malformed non-array `Trait` payload `{tr_val}`"
            )),
        }
        return;
    }
    if let Some(tm_val) = kind.get("TraitMethod") {
        match tm_val.as_array() {
            Some(tm) => audit_trait_dispatch_clamp_call(tm, caller, ctx, rejected),
            None => rejected.push(format!(
                "caller `{caller}` {label} has malformed non-array `TraitMethod` payload `{tm_val}`"
            )),
        }
        return;
    }
    if kind.get("Builtin").is_none() {
        rejected.push(format!(
            "caller `{caller}` {label} has unsupported/unknown `kind` `{kind}` (failing closed under native_clamp_adapter)"
        ));
    }
}

fn audit_non_call_fun_target(
    fun_val: &Value,
    caller: &str,
    label: &str,
    ctx: &ClampLlbcCtx<'_>,
    rejected: &mut Vec<String>,
) {
    let Some(tid) = fun_val.as_u64().map(|v| v as usize) else {
        rejected.push(format!(
            "caller `{caller}` {label} has non-integer `Fun` target `{fun_val}`"
        ));
        return;
    };
    let Some(target) = ctx.fun_decls.get(tid).filter(|d| !d.is_null()) else {
        rejected.push(format!(
            "caller `{caller}` {label} targets unresolved/null fun_decl[{tid}]"
        ));
        return;
    };
    if is_clamp_fun_decl(target, ctx) {
        rejected.push(format!(
            "caller `{caller}` has {label} to `{}` (only direct static i64/u32 core::cmp::Ord::clamp calls are permitted)",
            format_llbc_fun_display_name(target)
        ));
    }
}

#[allow(clippy::too_many_arguments)]
fn audit_regular_fun_clamp_call(
    call_wrap: &Value,
    call_obj: &Value,
    regular: &Value,
    tid: usize,
    caller: &str,
    span: Option<&Value>,
    ctx: &ClampLlbcCtx<'_>,
    verified: &mut Vec<NativeClampCallSite>,
    rejected: &mut Vec<String>,
) {
    let Some(target) = ctx.fun_decls.get(tid).filter(|d| !d.is_null()) else {
        rejected.push(format!(
            "caller `{caller}` invokes unresolved/null fun_decl[{tid}] (failing closed under native_clamp_adapter)"
        ));
        return;
    };
    if !is_clamp_fun_decl(target, ctx) {
        return;
    }
    match verify_static_builtin_ord_clamp_call(
        call_wrap, call_obj, regular, target, tid, caller, span, ctx,
    ) {
        Ok(site) => verified.push(site),
        Err(reason) => rejected.push(reason),
    }
}

fn is_clamp_fun_decl(target: &Value, ctx: &ClampLlbcCtx<'_>) -> bool {
    let last_ident = target
        .get("item_meta")
        .and_then(|m| m.get("name"))
        .and_then(Value::as_array)
        .and_then(|elems| collect_llbc_ident_parts(elems).pop());
    if last_ident.as_deref() == Some("clamp") {
        return true;
    }
    let Some(src) = target.get("src") else {
        return false;
    };
    let (td_id, item_id) = if let Some(ti) = src.get("TraitImpl") {
        (
            ti.get("trait_ref")
                .and_then(|r| r.get("id"))
                .and_then(Value::as_u64),
            ti.get("item_id").and_then(Value::as_u64),
        )
    } else if let Some(td) = src.get("TraitDefault") {
        (
            td.get("trait_ref")
                .and_then(|r| r.get("id"))
                .and_then(Value::as_u64),
            td.get("item_id").and_then(Value::as_u64),
        )
    } else {
        (None, None)
    };
    let (Some(td_id), Some(item_id)) = (td_id, item_id) else {
        return false;
    };
    ctx.trait_decls_meta
        .get(&(td_id as usize))
        .and_then(|td| td.method_names_by_index.get(&(item_id as usize)))
        .map(String::as_str)
        == Some("clamp")
}

#[allow(clippy::too_many_arguments)]
fn verify_static_builtin_ord_clamp_call(
    call_wrap: &Value,
    call_obj: &Value,
    regular: &Value,
    target: &Value,
    tid: usize,
    caller: &str,
    span: Option<&Value>,
    ctx: &ClampLlbcCtx<'_>,
) -> std::result::Result<NativeClampCallSite, String> {
    let target_name = format_llbc_fun_display_name(target);
    let is_local = target
        .get("item_meta")
        .and_then(|m| m.get("is_local"))
        .and_then(Value::as_bool)
        .unwrap_or(true);
    if is_local {
        return Err(format!(
            "caller `{caller}` invokes local/shadowed clamp `{target_name}` (only built-in i64/u32 core::cmp::Ord::clamp is permitted)"
        ));
    }
    require_empty_generic_params(
        target.get("generics"),
        &format!("caller `{caller}` clamp `{target_name}` target.generics"),
    )?;
    require_empty_generic_args(
        regular.get("generics"),
        &format!("caller `{caller}` clamp `{target_name}` Regular.generics"),
    )?;
    let scalar = verify_clamp_fun_signature(target, caller, &target_name, ctx)?;
    let (impl_id, trait_id, item_id) =
        verify_clamp_fun_src(target, &scalar, caller, &target_name, ctx)?;
    verify_clamp_target_name_shape(target, impl_id, caller, &target_name)?;
    verify_clamp_trait_decl(trait_id, item_id, caller, ctx)?;
    verify_clamp_trait_impl(impl_id, trait_id, item_id, tid, &scalar, caller, ctx)?;
    verify_clamp_call_operands(call_wrap, call_obj, &scalar, caller, ctx)?;

    let (file, line, col) = extract_llbc_span(span, &ctx.file_table);
    Ok(NativeClampCallSite {
        caller: caller.to_string(),
        scalar_type: scalar,
        target_fun_path: target_name,
        trait_path: "core::cmp::Ord".to_string(),
        arity: 3,
        file,
        line,
        col,
    })
}

fn verify_clamp_fun_signature(
    target: &Value,
    caller: &str,
    target_name: &str,
    ctx: &ClampLlbcCtx<'_>,
) -> std::result::Result<String, String> {
    let sig = target
        .get("signature")
        .ok_or_else(|| format!("caller `{caller}` clamp `{target_name}` missing LLBC signature"))?;
    require_bool_false(
        sig,
        "is_unsafe",
        &format!("caller `{caller}` clamp `{target_name}` signature"),
    )?;
    require_bool_false(
        sig,
        "is_variadic",
        &format!("caller `{caller}` clamp `{target_name}` signature"),
    )?;
    let inputs = sig.get("inputs").and_then(Value::as_array).ok_or_else(|| {
        format!("caller `{caller}` clamp `{target_name}` missing signature inputs")
    })?;
    if inputs.len() != 3 {
        return Err(format!(
            "caller `{caller}` clamp `{target_name}` has arity {} (expected 3)",
            inputs.len()
        ));
    }
    let scalar =
        format_llbc_type_value(&inputs[0], &ctx.ty_dedup, &ctx.type_decls, 0).ok_or_else(|| {
            format!("caller `{caller}` clamp `{target_name}` has unresolvable receiver type")
        })?;
    if scalar != "i64" && scalar != "u32" {
        return Err(format!(
            "caller `{caller}` clamp `{target_name}` targets unsupported type `{scalar}` (only static i64 and u32 allowed)"
        ));
    }
    for (idx, inp) in inputs.iter().enumerate() {
        let ty = format_llbc_type_value(inp, &ctx.ty_dedup, &ctx.type_decls, 0);
        if ty.as_deref() != Some(scalar.as_str()) {
            return Err(format!(
                "caller `{caller}` clamp `{target_name}` input[{idx}] type `{}` does not match `{scalar}`",
                ty.as_deref().unwrap_or("<unknown>")
            ));
        }
    }
    let out_ty = sig
        .get("output")
        .and_then(|o| format_llbc_type_value(o, &ctx.ty_dedup, &ctx.type_decls, 0));
    if out_ty.as_deref() != Some(scalar.as_str()) {
        return Err(format!(
            "caller `{caller}` clamp `{target_name}` output type `{}` does not match `{scalar}`",
            out_ty.as_deref().unwrap_or("<unknown>")
        ));
    }
    Ok(scalar)
}

fn verify_clamp_fun_src(
    target: &Value,
    scalar: &str,
    caller: &str,
    target_name: &str,
    ctx: &ClampLlbcCtx<'_>,
) -> std::result::Result<(usize, usize, usize), String> {
    let src = target
        .get("src")
        .ok_or_else(|| format!("caller `{caller}` clamp `{target_name}` missing LLBC `src`"))?;
    if src.get("TraitDefault").is_some() {
        return Err(format!(
            "caller `{caller}` invokes default/custom Ord::clamp `{target_name}` (`TraitDefault` forbidden)"
        ));
    }
    let ti = src.get("TraitImpl").ok_or_else(|| {
        format!("caller `{caller}` clamp `{target_name}` is not a static `TraitImpl`")
    })?;
    if ti.get("reuses_default").and_then(Value::as_bool) != Some(false) {
        return Err(format!(
            "caller `{caller}` clamp `{target_name}` reuses trait default (only built-in i64/u32 impl permitted)"
        ));
    }
    let impl_ref = ti.get("impl_ref").ok_or_else(|| {
        format!("caller `{caller}` clamp `{target_name}` missing `src.TraitImpl.impl_ref`")
    })?;
    require_empty_generic_args(
        impl_ref.get("generics"),
        &format!("caller `{caller}` clamp `{target_name}` src.TraitImpl.impl_ref.generics"),
    )?;
    let impl_id =
        impl_ref.get("id").and_then(Value::as_u64).ok_or_else(|| {
            format!("caller `{caller}` clamp `{target_name}` missing `impl_ref.id`")
        })? as usize;
    let trait_ref = ti.get("trait_ref").ok_or_else(|| {
        format!("caller `{caller}` clamp `{target_name}` missing `src.TraitImpl.trait_ref`")
    })?;
    let trait_id =
        trait_ref.get("id").and_then(Value::as_u64).ok_or_else(|| {
            format!("caller `{caller}` clamp `{target_name}` missing `trait_ref.id`")
        })? as usize;
    require_single_scalar_generic_args(
        trait_ref.get("generics"),
        scalar,
        &format!("caller `{caller}` clamp `{target_name}` src.TraitImpl.trait_ref.generics"),
        ctx,
    )?;
    let item_id = ti
        .get("item_id")
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("caller `{caller}` clamp `{target_name}` missing `item_id`"))?
        as usize;
    Ok((impl_id, trait_id, item_id))
}

fn verify_clamp_target_name_shape(
    target: &Value,
    impl_id: usize,
    caller: &str,
    target_name: &str,
) -> std::result::Result<(), String> {
    let elems = target
        .get("item_meta")
        .and_then(|m| m.get("name"))
        .and_then(Value::as_array)
        .ok_or_else(|| {
            format!("caller `{caller}` clamp `{target_name}` missing `item_meta.name`")
        })?;
    let idents = collect_llbc_ident_parts(elems);
    let expected = ["core", "cmp", "impls", "clamp"];
    let idents_ok =
        idents.len() == expected.len() && idents.iter().zip(expected).all(|(a, b)| a == b);
    let has_impl_seg = elems.iter().any(|e| {
        e.get("Impl")
            .and_then(|i| i.get("Trait"))
            .and_then(Value::as_u64)
            == Some(impl_id as u64)
    });
    if !idents_ok || !has_impl_seg {
        return Err(format!(
            "caller `{caller}` clamp `{target_name}` does not match `core::cmp::impls::{{impl Trait({impl_id})}}::clamp`"
        ));
    }
    Ok(())
}

fn verify_clamp_trait_decl(
    trait_id: usize,
    item_id: usize,
    caller: &str,
    ctx: &ClampLlbcCtx<'_>,
) -> std::result::Result<(), String> {
    let td_meta = ctx.trait_decls_meta.get(&trait_id).ok_or_else(|| {
        format!("caller `{caller}` references unknown trait_decl[{trait_id}] for clamp")
    })?;
    if td_meta.full_path != "core::cmp::Ord" {
        return Err(format!(
            "caller `{caller}` clamp belongs to trait `{}` (expected `core::cmp::Ord`)",
            td_meta.full_path
        ));
    }
    let td_raw = ctx
        .trait_decls
        .get(trait_id)
        .ok_or_else(|| format!("caller `{caller}` missing raw trait_decl[{trait_id}]"))?;
    if td_raw
        .get("item_meta")
        .and_then(|m| m.get("is_local"))
        .and_then(Value::as_bool)
        != Some(false)
    {
        return Err(format!(
            "caller `{caller}` trait `core::cmp::Ord` is marked local (shadowed trait forbidden)"
        ));
    }
    if td_meta
        .method_names_by_index
        .get(&item_id)
        .map(String::as_str)
        != Some("clamp")
    {
        return Err(format!(
            "caller `{caller}` trait_decl[{trait_id}] method[{item_id}] is not `clamp`"
        ));
    }
    verify_trait_decl_clamp_arity(td_raw, trait_id, item_id, caller)
}

fn verify_trait_decl_clamp_arity(
    td_raw: &Value,
    trait_id: usize,
    item_id: usize,
    caller: &str,
) -> std::result::Result<(), String> {
    let methods = td_raw
        .get("methods")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("caller `{caller}` trait_decl[{trait_id}] missing methods"))?;
    let method = methods.iter().find(|m| {
        m.get("kind")
            .and_then(|k| k.get("TraitMethod"))
            .and_then(Value::as_array)
            .and_then(|a| a.get(1))
            .and_then(Value::as_u64)
            == Some(item_id as u64)
    });
    let sb = method.and_then(|m| m.get("skip_binder")).ok_or_else(|| {
        format!("caller `{caller}` trait_decl[{trait_id}] missing clamp method[{item_id}]")
    })?;
    let inputs_len = sb
        .get("signature")
        .and_then(|s| s.get("inputs"))
        .and_then(Value::as_array)
        .map(Vec::len);
    if inputs_len != Some(3) {
        return Err(format!(
            "caller `{caller}` trait `core::cmp::Ord::clamp` signature has unexpected arity {inputs_len:?}"
        ));
    }
    Ok(())
}

fn verify_clamp_trait_impl(
    impl_id: usize,
    trait_id: usize,
    item_id: usize,
    tid: usize,
    scalar: &str,
    caller: &str,
    ctx: &ClampLlbcCtx<'_>,
) -> std::result::Result<(), String> {
    let ti_raw = ctx.trait_impls.get(impl_id).ok_or_else(|| {
        format!("caller `{caller}` references unknown trait_impl[{impl_id}] for clamp")
    })?;
    if ti_raw
        .get("item_meta")
        .and_then(|m| m.get("is_local"))
        .and_then(Value::as_bool)
        != Some(false)
    {
        return Err(format!(
            "caller `{caller}` trait_impl[{impl_id}] for Ord::clamp is local (custom impl forbidden)"
        ));
    }
    let ti_idents = ti_raw
        .get("item_meta")
        .and_then(|m| m.get("name"))
        .and_then(Value::as_array)
        .map(|e| collect_llbc_ident_parts(e))
        .unwrap_or_default();
    if ti_idents.as_slice() != ["core", "cmp", "impls"] {
        return Err(format!(
            "caller `{caller}` trait_impl[{impl_id}] name `{}` is not `core::cmp::impls`",
            ti_idents.join("::")
        ));
    }
    require_bool_false(
        ti_raw,
        "is_negative",
        &format!("caller `{caller}` trait_impl[{impl_id}]"),
    )?;
    require_bool_false(
        ti_raw,
        "is_unsafe",
        &format!("caller `{caller}` trait_impl[{impl_id}]"),
    )?;
    require_empty_generic_params(
        ti_raw.get("generics"),
        &format!("caller `{caller}` trait_impl[{impl_id}].generics"),
    )?;
    let impl_trait = ti_raw
        .get("impl_trait")
        .ok_or_else(|| format!("caller `{caller}` trait_impl[{impl_id}] missing `impl_trait`"))?;
    if impl_trait.get("id").and_then(Value::as_u64) != Some(trait_id as u64) {
        return Err(format!(
            "caller `{caller}` trait_impl[{impl_id}] `impl_trait.id` does not match `core::cmp::Ord` ({trait_id})"
        ));
    }
    require_single_scalar_generic_args(
        impl_trait.get("generics"),
        scalar,
        &format!("caller `{caller}` trait_impl[{impl_id}].impl_trait.generics"),
        ctx,
    )?;
    let ti_meta = ctx.trait_impls_meta.get(&impl_id).ok_or_else(|| {
        format!("caller `{caller}` missing parsed metadata for trait_impl[{impl_id}]")
    })?;
    if ti_meta.methods_by_index.get(&item_id).copied() != Some(tid) {
        return Err(format!(
            "caller `{caller}` trait_impl[{impl_id}] method[{item_id}] does not bind fun_decl[{tid}]"
        ));
    }
    Ok(())
}

fn verify_clamp_call_operands(
    call_wrap: &Value,
    call_obj: &Value,
    scalar: &str,
    caller: &str,
    ctx: &ClampLlbcCtx<'_>,
) -> std::result::Result<(), String> {
    let args = call_obj
        .get("args")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("caller `{caller}` clamp call missing `args`"))?;
    if args.len() != 3 {
        return Err(format!(
            "caller `{caller}` clamp call has {} argument(s) (expected 3)",
            args.len()
        ));
    }
    for (idx, arg) in args.iter().enumerate() {
        let ty = operand_resolved_type(arg, ctx);
        if ty.as_deref() != Some(scalar) {
            return Err(format!(
                "caller `{caller}` clamp call arg[{idx}] has type `{}` (expected `{scalar}`)",
                ty.as_deref().unwrap_or("<unknown>")
            ));
        }
    }
    let dest_ty = call_wrap
        .get("dest")
        .and_then(|d| d.get("ty"))
        .and_then(|t| format_llbc_type_value(t, &ctx.ty_dedup, &ctx.type_decls, 0));
    if dest_ty.as_deref() != Some(scalar) {
        return Err(format!(
            "caller `{caller}` clamp call destination has type `{}` (expected `{scalar}`)",
            dest_ty.as_deref().unwrap_or("<unknown>")
        ));
    }
    Ok(())
}

fn audit_trait_dispatch_clamp_call(
    arr: &[Value],
    caller: &str,
    ctx: &ClampLlbcCtx<'_>,
    rejected: &mut Vec<String>,
) {
    let tr_ref = arr
        .first()
        .map(|v| resolve_dedup_value(v, &ctx.trait_ref_dedup));
    audit_trait_method_explicit_fun_id(arr, tr_ref, caller, ctx, rejected);

    let Some(td_id) = tr_ref
        .and_then(|r| r.get("trait_decl_ref"))
        .and_then(|d| d.get("id"))
        .and_then(Value::as_u64)
        .map(|v| v as usize)
    else {
        rejected.push(format!(
            "caller `{caller}` invokes trait/TraitMethod dispatch missing `trait_decl_ref.id` (failing closed under native_clamp_adapter)"
        ));
        return;
    };
    let Some(td_meta) = ctx.trait_decls_meta.get(&td_id) else {
        rejected.push(format!(
            "caller `{caller}` invokes trait/TraitMethod dispatch targeting unresolved trait_decl[{td_id}]"
        ));
        return;
    };
    match resolve_selector_method_name(arr.get(1), td_meta) {
        Some(ref name) if name == "clamp" => {
            rejected.push(format!(
                "caller `{caller}` invokes generic/dynamic or ambiguous trait dispatch `{}::clamp` (only static built-in i64/u32 core::cmp::Ord::clamp is permitted)",
                td_meta.full_path
            ));
        }
        None => {
            rejected.push(format!(
                "caller `{caller}` invokes unresolvable method selector on trait `{}` (failing closed under native_clamp_adapter)",
                td_meta.full_path
            ));
        }
        Some(_) => {}
    }
}

fn audit_trait_method_explicit_fun_id(
    arr: &[Value],
    tr_ref: Option<&Value>,
    caller: &str,
    ctx: &ClampLlbcCtx<'_>,
    rejected: &mut Vec<String>,
) {
    let Some(explicit_val) = arr.get(2) else {
        return;
    };
    let Some(explicit_fid) = explicit_val.as_u64().map(|v| v as usize) else {
        rejected.push(format!(
            "caller `{caller}` `TraitMethod` has malformed non-integer explicit fun_id `{explicit_val}`"
        ));
        return;
    };
    let Some(target) = ctx.fun_decls.get(explicit_fid).filter(|d| !d.is_null()) else {
        rejected.push(format!(
            "caller `{caller}` `TraitMethod` explicit fun_id[{explicit_fid}] is unresolved/null"
        ));
        return;
    };
    if is_clamp_fun_decl(target, ctx) {
        rejected.push(format!(
            "caller `{caller}` `TraitMethod` explicit fun_id[{explicit_fid}] targets clamp `{}` (only direct static i64/u32 core::cmp::Ord::clamp calls are permitted)",
            format_llbc_fun_display_name(target)
        ));
    }
    let selector_fid = tr_ref
        .and_then(|r| extract_trait_impl_id_from_ref(Some(r)))
        .and_then(|ti_id| ctx.trait_impls_meta.get(&ti_id))
        .and_then(|meta| lookup_impl_method_exact(meta, arr.get(1)));
    if let Some(sel_fid) = selector_fid {
        if sel_fid != explicit_fid {
            rejected.push(format!(
                "caller `{caller}` has contradictory `TraitMethod` identities: explicit fun_id[{explicit_fid}] disagrees with selector fun_id[{sel_fid}]"
            ));
        }
    }
}

fn resolve_selector_method_name(
    sel: Option<&Value>,
    td_meta: &LlbcTraitDeclMeta,
) -> Option<String> {
    let sel = sel?;
    if let Some(name) = sel.as_str() {
        return td_meta
            .method_names_by_index
            .values()
            .any(|declared| declared == name)
            .then(|| name.to_string());
    }
    let idx = sel.as_u64()? as usize;
    td_meta.method_names_by_index.get(&idx).cloned()
}

fn operand_resolved_type(op: &Value, ctx: &ClampLlbcCtx<'_>) -> Option<String> {
    let ty_val = op
        .get("Move")
        .and_then(|m| m.get("ty"))
        .or_else(|| {
            op.get("Copy").and_then(|c| {
                c.as_array()
                    .and_then(|a| a.first())
                    .and_then(|p| p.get("ty"))
                    .or_else(|| c.get("ty"))
            })
        })
        .or_else(|| op.get("Constant").and_then(|c| c.get("ty")))?;
    format_llbc_type_value(ty_val, &ctx.ty_dedup, &ctx.type_decls, 0)
}

fn require_bool_false(obj: &Value, key: &str, label: &str) -> std::result::Result<(), String> {
    match obj.get(key).and_then(Value::as_bool) {
        Some(false) => Ok(()),
        Some(true) => Err(format!("{label} has forbidden `{key} = true`")),
        None => Err(format!(
            "{label} is missing boolean field `{key}` (failing closed)"
        )),
    }
}

fn require_empty_array_keys(
    generics: Option<&Value>,
    required_keys: &[&str],
    optional_keys: &[&str],
    label: &str,
) -> std::result::Result<(), String> {
    let g = generics
        .and_then(Value::as_object)
        .ok_or_else(|| format!("{label} is missing or not a JSON object (failing closed)"))?;
    for key in required_keys {
        let arr = g
            .get(*key)
            .and_then(Value::as_array)
            .ok_or_else(|| format!("{label} is missing required array field `{key}`"))?;
        if !arr.is_empty() {
            return Err(format!(
                "{label} has non-empty `{key}` (non-empty generics forbidden)"
            ));
        }
    }
    for key in optional_keys {
        if let Some(val) = g.get(*key) {
            let arr = val
                .as_array()
                .ok_or_else(|| format!("{label} field `{key}` is not an array"))?;
            if !arr.is_empty() {
                return Err(format!(
                    "{label} has non-empty `{key}` (non-empty generics forbidden)"
                ));
            }
        }
    }
    Ok(())
}

fn require_empty_generic_args(
    generics: Option<&Value>,
    label: &str,
) -> std::result::Result<(), String> {
    require_empty_array_keys(
        generics,
        &["regions", "types", "const_generics", "trait_refs"],
        &[],
        label,
    )
}

fn require_empty_generic_params(
    generics: Option<&Value>,
    label: &str,
) -> std::result::Result<(), String> {
    require_empty_array_keys(
        generics,
        &[
            "regions",
            "types",
            "const_generics",
            "trait_clauses",
            "trait_type_constraints",
        ],
        &["outlives"],
        label,
    )
}

fn require_single_scalar_generic_args(
    generics: Option<&Value>,
    expected_scalar: &str,
    label: &str,
    ctx: &ClampLlbcCtx<'_>,
) -> std::result::Result<(), String> {
    require_empty_array_keys(
        generics,
        &["regions", "const_generics", "trait_refs"],
        &[],
        label,
    )?;
    let types = generics
        .and_then(|g| g.get("types"))
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{label} is missing required array field `types`"))?;
    if types.len() != 1 {
        return Err(format!(
            "{label} has {} type argument(s) (expected 1 for `{expected_scalar}`)",
            types.len()
        ));
    }
    let resolved = format_llbc_type_value(&types[0], &ctx.ty_dedup, &ctx.type_decls, 0);
    if resolved.as_deref() != Some(expected_scalar) {
        return Err(format!(
            "{label} type argument `{}` does not match `{expected_scalar}`",
            resolved.as_deref().unwrap_or("<unknown>")
        ));
    }
    Ok(())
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
                trait_path: None,
                self_type_path: None,
                synthetic_trait_impl: false,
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
                trait_path: None,
                self_type_path: None,
                synthetic_trait_impl: false,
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
                trait_path: None,
                self_type_path: None,
                synthetic_trait_impl: false,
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
            skipped_derived_helper_impls: &[],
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
                trait_path: None,
                self_type_path: None,
                synthetic_trait_impl: false,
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
            skipped_derived_helper_impls: &[],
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
            skipped_derived_helper_impls: &[],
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
        assert!(syn_scan
            .derive_sites
            .iter()
            .any(|s| s.rel_file == "src/lib.rs"
                && s.start_line == 1
                && s.target_type_short == "PolicyA"
                && s.derived_traits.contains("Clone")));
        assert!(syn_scan
            .derive_sites
            .iter()
            .any(|s| s.rel_file == "src/lib.rs"
                && s.start_line == 3
                && s.target_type_short == "PolicyB"
                && s.derived_traits.contains("Clone")));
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
    "type_decls": [
      {"item_meta": {"is_local": true, "name": [{"Ident": ["tr_demo", 0]}, {"Ident": ["PolicyA", 0]}]}},
      {"item_meta": {"is_local": true, "name": [{"Ident": ["tr_demo", 0]}, {"Ident": ["PolicyB", 0]}]}}
    ],
    "trait_decls": [
      {"item_meta": {"is_local": false, "name": [{"Ident": ["core", 0]}, {"Ident": ["clone", 0]}, {"Ident": ["Clone", 0]}]}},
      {"item_meta": {"is_local": true, "name": [{"Ident": ["tr_demo", 0]}, {"Ident": ["Evaluator", 0]}]}},
      {"item_meta": {"is_local": true, "name": [{"Ident": ["tr_demo", 0]}, {"Ident": ["Scorer", 0]}]}}
    ],
    "trait_impls": [
      {"impl_trait": {"id": 0, "generics": {"types": [{"Adt": {"id": 0}}]}}, "methods": []},
      {"impl_trait": {"id": 1, "generics": {"types": [{"Adt": {"id": 0}}]}}, "methods": []},
      {"impl_trait": {"id": 2, "generics": {"types": [{"Adt": {"id": 0}}]}}, "methods": []},
      {"impl_trait": {"id": 1, "generics": {"types": [{"Adt": {"id": 1}}]}}, "methods": []}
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
            &syn_scan.derive_sites,
        )
        .unwrap();
        assert_eq!(llbc.skipped_derived_helper_impls.len(), 1);
        assert_eq!(
            llbc.skipped_derived_helper_impls[0].trait_path,
            "core::clone::Clone"
        );
        assert_eq!(
            llbc.skipped_derived_helper_impls[0].self_type.as_deref(),
            Some("tr_demo::PolicyA")
        );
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
            build_lean_const_map(&llbc.functions, &syn_scan.all_fns, &extracted_decls).unwrap();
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
            skipped_derived_helper_impls: &llbc.skipped_derived_helper_impls,
            lean_const_by_function: &lean_consts,
            proved_theorems: &proved,
            elaborated_type_constants: &elaborated,
        });
        assert!(!rep.passed);
        assert_eq!(rep.summary.skipped_derived_helper_impls, 1);
        assert_eq!(rep.skipped_derived_helper_impls.len(), 1);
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
                trait_path: None,
                self_type_path: None,
                synthetic_trait_impl: false,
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
                trait_path: None,
                self_type_path: None,
                synthetic_trait_impl: false,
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
                trait_path: None,
                self_type_path: None,
                synthetic_trait_impl: false,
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
            skipped_derived_helper_impls: &[],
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

        // Defect E regression: candidate appends a SECOND proved theorem `outer_ok_2` (which ALSO
        // only references `demo::outer`) to baseline function `demo::helper` -> MUST NOT relax to
        // `transitive_llbc_call`, MUST remain `ungrounded_pending_arbitration`!
        let cand_path = dir.path().join("proofs/candidate-contract.toml");
        fs::write(
            &cand_path,
            r#"version = 1
mode = "critical"
[lean]
specs = ["proofs/Spec.lean"]
[[theorems]]
name = "outer_ok"
statement = "theorem outer_ok : True"
[[theorems]]
name = "outer_ok_2"
statement = "theorem outer_ok_2 : True"
[[obligations]]
function = "demo::outer"
theorems = ["outer_ok"]
[[obligations]]
function = "demo::helper"
theorems = ["outer_ok", "outer_ok_2"]
"#,
        )
        .unwrap();
        let cand = crate::contract::load_formal_contract(&cand_path).unwrap();
        let proved2 = BTreeSet::from(["outer_ok".to_string(), "outer_ok_2".to_string()]);
        let elaborated2 = BTreeMap::from([
            (
                "outer_ok".to_string(),
                BTreeSet::from(["demo.outer".to_string()]),
            ),
            (
                "outer_ok_2".to_string(),
                BTreeSet::from(["demo.outer".to_string()]),
            ),
        ]);
        let mut llbc_only_two = llbc_fns.clone();
        llbc_only_two.remove("demo::moved::secret_logic");
        let rep_append = evaluate_obligation_coverage(&CoverageEvalInput {
            contract: &cand,
            baseline_contract: Some(&contract),
            syn_fns: &syn_fns,
            llbc_fns: &llbc_only_two,
            llbc_path: None,
            skipped_derived_helper_impls: &[],
            lean_const_by_function: &lean_consts,
            proved_theorems: &proved2,
            elaborated_type_constants: &elaborated2,
        });
        assert!(!rep_append.passed);
        let helper_app = rep_append
            .functions
            .iter()
            .find(|f| f.function == "demo::helper")
            .unwrap();
        assert_eq!(
            helper_app.mapping_grounding,
            "ungrounded_pending_arbitration"
        );
        assert_eq!(rep_append.summary.ungrounded_mappings, 1);
    }

    #[test]
    fn syn_preserves_qualified_self_and_rejects_missing_doc_or_many_to_one_lean_const() {
        // 1. Same module: `#[cfg(not(hax))] impl Evaluator for a::Policy` + `impl Evaluator for b::Policy`
        //    MUST NOT collide in `syn` and MUST report `a::Policy` as `syn_only_unextracted`.
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::create_dir_all(dir.path().join("proofs/lean/llbc")).unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"qual_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("src/lib.rs"),
            r#"pub mod a { pub struct Policy; }
pub mod b { pub struct Policy; }
pub trait Evaluator { fn evaluate(&self, x: u32) -> u32; }
#[cfg(not(hax))]
impl Evaluator for a::Policy {
    fn evaluate(&self, x: u32) -> u32 { x }
}
impl Evaluator for b::Policy {
    fn evaluate(&self, x: u32) -> u32 { x + 1 }
}
"#,
        )
        .unwrap();

        let scan =
            scan_rust_crate_full(dir.path(), "qual_demo", &CoverageConfig::default()).unwrap();
        assert!(scan
            .filtered_fns
            .contains_key("qual_demo::<a::Policy as Evaluator>::evaluate"));
        assert!(scan
            .filtered_fns
            .contains_key("qual_demo::<b::Policy as Evaluator>::evaluate"));

        // LLBC contains only `b::Policy` (line 9) -> `a::Policy` MUST be `syn_only_unextracted`
        fs::write(
            dir.path().join("proofs/lean/llbc/qual_demo.llbc"),
            r#"{
  "charon_version": "0.1.333",
  "has_errors": false,
  "translated": {
    "crate_name": "qual_demo",
    "files": [{"id": 0, "name": {"Local": "src/lib.rs"}}],
    "type_decls": [
      {"item_meta": {"is_local": true, "name": [{"Ident": ["qual_demo", 0]}, {"Ident": ["b", 0]}, {"Ident": ["Policy", 0]}]}}
    ],
    "trait_decls": [
      {"item_meta": {"is_local": true, "name": [{"Ident": ["qual_demo", 0]}, {"Ident": ["Evaluator", 0]}]}}
    ],
    "trait_impls": [
      {"impl_trait": {"id": 0, "generics": {"types": [{"Adt": {"id": 0}}]}}, "methods": []}
    ],
    "fun_decls": [
      {"item_meta": {"is_local": true, "name": [{"Ident": ["qual_demo", 0]}, {"Impl": {"Trait": 0}}, {"Ident": ["evaluate", 0]}], "span": {"Untagged": {"data": {"file_id": 0, "beg": {"line": 9, "col": 4}}}}}}
    ]
  }
}"#,
        )
        .unwrap();
        let llbc = parse_charon_llbc_with_context(
            dir.path(),
            "qual_demo",
            &scan.all_fns,
            &scan.derive_sites,
        )
        .unwrap();
        assert_eq!(llbc.functions.len(), 1);
        assert!(llbc
            .functions
            .contains_key("qual_demo::<b::Policy as Evaluator>::evaluate"));

        fs::write(dir.path().join("proofs/Spec.lean"), "").unwrap();
        let cp = dir.path().join("proofs/formal-contract.toml");
        fs::write(
            &cp,
            r#"version = 1
mode = "critical"
[lean]
specs = ["proofs/Spec.lean"]
[[theorems]]
name = "b_ok"
statement = "theorem b_ok : True"
[[obligations]]
function = "qual_demo::<b::Policy as Evaluator>::evaluate"
theorems = ["b_ok"]
"#,
        )
        .unwrap();
        let contract = crate::contract::load_formal_contract(&cp).unwrap();
        let rep = evaluate_obligation_coverage(&CoverageEvalInput {
            contract: &contract,
            baseline_contract: None,
            syn_fns: &scan.filtered_fns,
            llbc_fns: &llbc.functions,
            llbc_path: Some(&llbc.llbc_path),
            skipped_derived_helper_impls: &llbc.skipped_derived_helper_impls,
            lean_const_by_function: &BTreeMap::from([(
                "qual_demo::<b::Policy as Evaluator>::evaluate".into(),
                "qual_demo.b.Policy.Insts.Qual_demoEvaluator.evaluate".into(),
            )]),
            proved_theorems: &BTreeSet::from(["b_ok".into()]),
            elaborated_type_constants: &BTreeMap::from([(
                "b_ok".into(),
                BTreeSet::from(["qual_demo.b.Policy.Insts.Qual_demoEvaluator.evaluate".into()]),
            )]),
        });
        assert!(!rep.passed);
        assert_eq!(rep.summary.syn_only_unextracted_functions, 1);
        assert!(rep.functions.iter().any(|f| {
            f.function == "qual_demo::<a::Policy as Evaluator>::evaluate"
                && f.registration_status == "syn_only_unextracted"
        }));

        // 2. Same-line two same-name trait methods with ONE doc-less Lean decl -> Fail-Closed Err!
        let mut two_syn = BTreeMap::new();
        for key in ["demo::<A as Tr>::run", "demo::<B as Tr>::run"] {
            two_syn.insert(
                key.into(),
                SynFunctionInfo {
                    path: key.into(),
                    rel_file: "src/lib.rs".into(),
                    fn_name: "run".into(),
                    is_inherent_impl: false,
                    is_trait_impl: true,
                    self_type: Some("A".into()),
                    trait_path: Some("Tr".into()),
                    line: 10,
                    col: 4,
                    is_public: true,
                    cfg_attrs: Vec::new(),
                },
            );
        }
        let mut two_llbc = BTreeMap::new();
        two_llbc.insert(
            "demo::<A as Tr>::run".into(),
            LlbcFunctionInfo {
                path: "demo::<A as Tr>::run".into(),
                rel_file: Some("src/lib.rs".into()),
                line: Some(10),
                col: Some(4),
                trait_path: Some("demo::Tr".into()),
                self_type_path: Some("demo::A".into()),
                synthetic_trait_impl: false,
                direct_callees: BTreeSet::new(),
            },
        );
        two_llbc.insert(
            "demo::<B as Tr>::run".into(),
            LlbcFunctionInfo {
                path: "demo::<B as Tr>::run".into(),
                rel_file: Some("src/lib.rs".into()),
                line: Some(10),
                col: Some(4),
                trait_path: Some("demo::Tr".into()),
                self_type_path: Some("demo::A".into()),
                synthetic_trait_impl: false,
                direct_callees: BTreeSet::new(),
            },
        );
        let docless_decl = vec![ExtractedLeanDecl {
            lean_fqn: "demo.A.Insts.DemoTr.run".into(),
            module_name: "Demo.Extraction.Funs".into(),
            rust_doc_path: None,
            source_file: Some("src/lib.rs".into()),
            source_line: Some(10),
            source_col: Some(4),
        }];
        let err_docless = build_lean_const_map(&two_llbc, &two_syn, &docless_decl)
            .unwrap_err()
            .to_string();
        assert!(
            err_docless.contains("lacks Rust doc identity"),
            "expected missing-doc rejection, got: {err_docless}"
        );

        // 3. Many-to-one attempt (two distinct functions matching the same Lean constant) -> Err!
        let shared_decl = vec![ExtractedLeanDecl {
            lean_fqn: "demo.A.Insts.DemoTr.run".into(),
            module_name: "Demo.Extraction.Funs".into(),
            rust_doc_path: Some("demo::{impl demo::Tr for demo::A}::run".into()),
            source_file: Some("src/lib.rs".into()),
            source_line: Some(10),
            source_col: Some(4),
        }];
        let err_m2o = build_lean_const_map(&two_llbc, &two_syn, &shared_decl)
            .unwrap_err()
            .to_string();
        assert!(
            err_m2o.contains("ambiguous many-to-one Lean constant binding"),
            "expected many-to-one rejection, got: {err_m2o}"
        );

        // 4. Duplicate syn normalized key in the same module -> Fail-Closed Err (never silently overwrite)
        let dup_dir = tempdir().unwrap();
        fs::create_dir_all(dup_dir.path().join("src")).unwrap();
        fs::write(
            dup_dir.path().join("Cargo.toml"),
            "[package]\nname = \"dup_syn\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            dup_dir.path().join("src/lib.rs"),
            r#"pub struct P;
pub trait Ev { fn eval(&self, x: u32) -> u32; }
#[cfg(feature = "a")]
impl Ev for P { fn eval(&self, x: u32) -> u32 { x } }
#[cfg(not(feature = "a"))]
impl Ev for P { fn eval(&self, x: u32) -> u32 { x + 1 } }
"#,
        )
        .unwrap();
        let dup_err = scan_rust_crate_full(dup_dir.path(), "dup_syn", &CoverageConfig::default())
            .unwrap_err()
            .to_string();
        assert!(
            dup_err.contains("ambiguous duplicate Rust syn function/impl key"),
            "expected duplicate syn key rejection, got: {dup_err}"
        );
    }

    #[test]
    fn handwritten_standard_trait_and_same_line_ref_impl_never_skipped_as_derive() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::create_dir_all(dir.path().join("proofs/lean/llbc")).unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"derive_guard\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        // Line 1 combines `#[derive(Clone)] pub struct A;` with `pub struct B;` and
        // `impl Default for &B { fn default() -> Self { ... } }` on the SAME line!
        // Line 3 is a handwritten `impl Default for Policy`.
        fs::write(
            dir.path().join("src/lib.rs"),
            concat!(
                "#[derive(Clone)] pub struct A; pub struct B; impl Default for &B { fn default() -> Self { loop {} } }\n",
                "pub struct Policy { pub x: u32 }\n",
                "impl Default for Policy { fn default() -> Self { Policy { x: 7 } } }\n",
            ),
        )
        .unwrap();

        let scan =
            scan_rust_crate_full(dir.path(), "derive_guard", &CoverageConfig::default()).unwrap();
        // `syn` MUST record BOTH `impl Default for &B` AND handwritten `impl Default for Policy`!
        assert!(
            scan.filtered_fns
                .contains_key("derive_guard::<&B as Default>::default"),
            "non-path &B trait impl must be captured by syn: {:?}",
            scan.filtered_fns.keys().collect::<Vec<_>>()
        );
        assert!(scan
            .filtered_fns
            .contains_key("derive_guard::<Policy as Default>::default"));
        assert_eq!(scan.derive_sites.len(), 1);
        assert_eq!(scan.derive_sites[0].target_type_short, "A");
        assert!(scan.derive_sites[0].derived_traits.contains("Clone"));
        assert!(!scan.derive_sites[0].derived_traits.contains("Default"));

        // LLBC reports:
        // - derived `Clone` on A at line 1 col 9 -> skipped (derive_macro)
        // - handwritten `Default` on `&B` at line 1 col 67 -> MUST NOT be skipped!
        // - handwritten `Default` on `Policy` at line 3 col 26 -> MUST NOT be skipped!
        fs::write(
            dir.path().join("proofs/lean/llbc/derive_guard.llbc"),
            r#"{
  "charon_version": "0.1.333",
  "has_errors": false,
  "translated": {
    "crate_name": "derive_guard",
    "files": [{"id": 0, "name": {"Local": "src/lib.rs"}}],
    "type_decls": [
      {"item_meta": {"is_local": true, "name": [{"Ident": ["derive_guard", 0]}, {"Ident": ["A", 0]}]}},
      {"item_meta": {"is_local": true, "name": [{"Ident": ["derive_guard", 0]}, {"Ident": ["B", 0]}]}},
      {"item_meta": {"is_local": true, "name": [{"Ident": ["derive_guard", 0]}, {"Ident": ["Policy", 0]}]}}
    ],
    "trait_decls": [
      {"item_meta": {"is_local": false, "name": [{"Ident": ["core", 0]}, {"Ident": ["clone", 0]}, {"Ident": ["Clone", 0]}]}},
      {"item_meta": {"is_local": false, "name": [{"Ident": ["core", 0]}, {"Ident": ["default", 0]}, {"Ident": ["Default", 0]}]}}
    ],
    "trait_impls": [
      {"impl_trait": {"id": 0, "generics": {"types": [{"Adt": {"id": 0}}]}}, "methods": []},
      {"impl_trait": {"id": 1, "generics": {"types": [{"Ref": [0, {"Adt": {"id": 1}}, "Shared"]}]}}, "methods": []},
      {"impl_trait": {"id": 1, "generics": {"types": [{"Adt": {"id": 2}}]}}, "methods": []}
    ],
    "fun_decls": [
      {"item_meta": {"is_local": true, "name": [{"Ident": ["derive_guard", 0]}, {"Impl": {"Trait": 0}}, {"Ident": ["clone", 0]}], "span": {"Untagged": {"data": {"file_id": 0, "beg": {"line": 1, "col": 9}}}}}},
      {"item_meta": {"is_local": true, "name": [{"Ident": ["derive_guard", 0]}, {"Impl": {"Trait": 1}}, {"Ident": ["default", 0]}], "span": {"Untagged": {"data": {"file_id": 0, "beg": {"line": 1, "col": 67}}}}}},
      {"item_meta": {"is_local": true, "name": [{"Ident": ["derive_guard", 0]}, {"Impl": {"Trait": 2}}, {"Ident": ["default", 0]}], "span": {"Untagged": {"data": {"file_id": 0, "beg": {"line": 3, "col": 26}}}}}}
    ]
  }
}"#,
        )
        .unwrap();

        let llbc = parse_charon_llbc_with_context(
            dir.path(),
            "derive_guard",
            &scan.all_fns,
            &scan.derive_sites,
        )
        .unwrap();
        assert_eq!(llbc.skipped_derived_helper_impls.len(), 1);
        assert_eq!(
            llbc.skipped_derived_helper_impls[0].trait_path,
            "core::clone::Clone"
        );
        assert!(llbc
            .functions
            .contains_key("derive_guard::<&B as Default>::default"));
        assert!(llbc
            .functions
            .contains_key("derive_guard::<Policy as Default>::default"));

        // Even if syn did NOT contain `&B` (simulating unmatched LLBC), `#[derive(Clone)]` on A
        // on line 1 STILL must NOT cause `core::default::Default` on `&B` to be skipped!
        let llbc_no_syn = parse_charon_llbc_with_context(
            dir.path(),
            "derive_guard",
            &BTreeMap::new(),
            &scan.derive_sites,
        )
        .unwrap();
        assert_eq!(llbc_no_syn.skipped_derived_helper_impls.len(), 1);
        assert_eq!(llbc_no_syn.functions.len(), 2);
    }

    #[test]
    fn trait_method_callee_does_not_broadcast_sibling_methods_in_same_impl() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::create_dir_all(dir.path().join("proofs/lean/llbc")).unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"tm_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("src/lib.rs"),
            r#"pub struct P { pub x: u32 }
pub trait Dual {
    fn a(&self, v: u32) -> u32;
    fn b(&self, v: u32) -> u32;
}
impl Dual for P {
    fn a(&self, v: u32) -> u32 { self.x + v }
    fn b(&self, v: u32) -> u32 { v }
}
pub fn outer(p: &P, v: u32) -> u32 {
    <P as Dual>::a(p, v)
}
"#,
        )
        .unwrap();

        let scan = scan_rust_crate_full(dir.path(), "tm_demo", &CoverageConfig::default()).unwrap();

        // LLBC where `outer` calls ONLY `a` (fun_id=3) via `TraitMethod`, while same impl also
        // defines `b` (fun_id=4). Both `[TraitImpl, "a", 3]` and `[TraitImpl, "a", null]` forms
        // must ONLY add `a` to `outer.direct_callees` and NEVER broadcast `b`.
        for tm_call in [
            r#"{"Regular":{"kind":{"TraitMethod":[{"kind":{"TraitImpl":{"id":0}}},"a",3]}}}"#,
            r#"{"Regular":{"kind":{"TraitMethod":[{"kind":{"TraitImpl":{"id":0}}},"a",null]}}}"#,
            r#"{"Regular":{"kind":{"Trait":[{"kind":{"TraitImpl":{"id":0}}},0]}}}"#,
        ] {
            let llbc_json = format!(
                r#"{{
  "charon_version": "0.1.333",
  "has_errors": false,
  "translated": {{
    "crate_name": "tm_demo",
    "files": [{{"id": 0, "name": {{"Local": "src/lib.rs"}}}}],
    "type_decls": [
      {{"item_meta": {{"is_local": true, "name": [{{"Ident": ["tm_demo", 0]}}, {{"Ident": ["P", 0]}}]}}}}
    ],
    "trait_decls": [
      {{
        "item_meta": {{"is_local": true, "name": [{{"Ident": ["tm_demo", 0]}}, {{"Ident": ["Dual", 0]}}]}},
        "methods": [
          {{"skip_binder": {{"name": "a"}}, "kind": {{"TraitMethod": [0, 0]}}}},
          {{"skip_binder": {{"name": "b"}}, "kind": {{"TraitMethod": [0, 1]}}}}
        ]
      }}
    ],
    "trait_impls": [
      {{
        "impl_trait": {{"id": 0, "generics": {{"types": [{{"Adt": {{"id": 0}}}}]}}}},
        "methods": [
          {{"skip_binder": {{"id": 3}}, "kind": {{"TraitMethod": [0, 0]}}}},
          {{"skip_binder": {{"id": 4}}, "kind": {{"TraitMethod": [0, 1]}}}}
        ]
      }}
    ],
    "fun_decls": [
      null,
      null,
      {{
        "item_meta": {{"is_local": true, "name": [{{"Ident": ["tm_demo", 0]}}, {{"Ident": ["outer", 0]}}], "span": {{"Untagged": {{"data": {{"file_id": 0, "beg": {{"line": 10, "col": 0}}}}}}}}}},
        "body": {tm_call}
      }},
      {{
        "item_meta": {{"is_local": true, "name": [{{"Ident": ["tm_demo", 0]}}, {{"Impl": {{"Trait": 0}}}}, {{"Ident": ["a", 0]}}], "span": {{"Untagged": {{"data": {{"file_id": 0, "beg": {{"line": 7, "col": 4}}}}}}}}}}
      }},
      {{
        "item_meta": {{"is_local": true, "name": [{{"Ident": ["tm_demo", 0]}}, {{"Impl": {{"Trait": 0}}}}, {{"Ident": ["b", 0]}}], "span": {{"Untagged": {{"data": {{"file_id": 0, "beg": {{"line": 8, "col": 4}}}}}}}}}}
      }}
    ]
  }}
}}"#
            );
            fs::write(dir.path().join("proofs/lean/llbc/tm_demo.llbc"), llbc_json).unwrap();
            let llbc = parse_charon_llbc_with_context(
                dir.path(),
                "tm_demo",
                &scan.all_fns,
                &scan.derive_sites,
            )
            .unwrap();
            let outer_callees = &llbc.functions["tm_demo::outer"].direct_callees;
            assert!(
                outer_callees.contains("tm_demo::<P as Dual>::a"),
                "expected `a` in direct_callees for {tm_call}: {outer_callees:?}"
            );
            assert!(
                !outer_callees.contains("tm_demo::<P as Dual>::b"),
                "sibling method `b` MUST NOT be broadcast into direct_callees for {tm_call}: {outer_callees:?}"
            );

            // Coverage: unbaselined `a` -> `transitive_llbc_call` PASS; unbaselined `b` -> REJECTED!
            fs::write(dir.path().join("proofs/Spec.lean"), "").unwrap();
            let cp = dir.path().join("proofs/formal-contract.toml");
            fs::write(
                &cp,
                r#"version = 1
mode = "critical"
[lean]
specs = ["proofs/Spec.lean"]
[[theorems]]
name = "outer_ok"
statement = "theorem outer_ok : True"
[[obligations]]
function = "tm_demo::outer"
theorems = ["outer_ok"]
[[obligations]]
function = "tm_demo::<P as Dual>::a"
theorems = ["outer_ok"]
[[obligations]]
function = "tm_demo::<P as Dual>::b"
theorems = ["outer_ok"]
"#,
            )
            .unwrap();
            let contract = crate::contract::load_formal_contract(&cp).unwrap();
            let rep = evaluate_obligation_coverage(&CoverageEvalInput {
                contract: &contract,
                baseline_contract: None,
                syn_fns: &scan.filtered_fns,
                llbc_fns: &llbc.functions,
                llbc_path: Some(&llbc.llbc_path),
                skipped_derived_helper_impls: &llbc.skipped_derived_helper_impls,
                lean_const_by_function: &BTreeMap::from([
                    ("tm_demo::outer".into(), "tm_demo.outer".into()),
                    (
                        "tm_demo::<P as Dual>::a".into(),
                        "tm_demo.P.Insts.Tm_demoDual.a".into(),
                    ),
                    (
                        "tm_demo::<P as Dual>::b".into(),
                        "tm_demo.P.Insts.Tm_demoDual.b".into(),
                    ),
                ]),
                proved_theorems: &BTreeSet::from(["outer_ok".into()]),
                elaborated_type_constants: &BTreeMap::from([(
                    "outer_ok".into(),
                    BTreeSet::from(["tm_demo.outer".into()]),
                )]),
            });
            assert!(!rep.passed);
            let rec_a = rep
                .functions
                .iter()
                .find(|f| f.function == "tm_demo::<P as Dual>::a")
                .unwrap();
            assert_eq!(rec_a.mapping_grounding, "transitive_llbc_call");
            let rec_b = rep
                .functions
                .iter()
                .find(|f| f.function == "tm_demo::<P as Dual>::b")
                .unwrap();
            assert_eq!(rec_b.mapping_grounding, "ungrounded_pending_arbitration");
            assert_eq!(rep.summary.ungrounded_mappings, 1);
        }

        // Contradictory dual-identity `TraitMethod`: selector resolves `a=3`, explicit fun_id=`4` (`b`)!
        // MUST fail closed so `b` NEVER receives a fabricated call edge or `transitive_llbc_call`.
        for conflict_call in [
            r#"{"Regular":{"kind":{"TraitMethod":[{"kind":{"TraitImpl":{"id":0}}},"a",4]}}}"#,
            r#"{"Regular":{"kind":{"TraitMethod":[{"kind":{"TraitImpl":{"id":0}}},0,4]}}}"#,
        ] {
            let conflict_llbc = format!(
                r#"{{
  "charon_version": "0.1.333",
  "has_errors": false,
  "translated": {{
    "crate_name": "tm_demo",
    "files": [{{"id": 0, "name": {{"Local": "src/lib.rs"}}}}],
    "type_decls": [
      {{"item_meta": {{"is_local": true, "name": [{{"Ident": ["tm_demo", 0]}}, {{"Ident": ["P", 0]}}]}}}}
    ],
    "trait_decls": [
      {{
        "item_meta": {{"is_local": true, "name": [{{"Ident": ["tm_demo", 0]}}, {{"Ident": ["Dual", 0]}}]}},
        "methods": [
          {{"skip_binder": {{"name": "a"}}, "kind": {{"TraitMethod": [0, 0]}}}},
          {{"skip_binder": {{"name": "b"}}, "kind": {{"TraitMethod": [0, 1]}}}}
        ]
      }}
    ],
    "trait_impls": [
      {{
        "impl_trait": {{"id": 0, "generics": {{"types": [{{"Adt": {{"id": 0}}}}]}}}},
        "methods": [
          {{"skip_binder": {{"id": 3}}, "kind": {{"TraitMethod": [0, 0]}}}},
          {{"skip_binder": {{"id": 4}}, "kind": {{"TraitMethod": [0, 1]}}}}
        ]
      }}
    ],
    "fun_decls": [
      null,
      null,
      {{
        "item_meta": {{"is_local": true, "name": [{{"Ident": ["tm_demo", 0]}}, {{"Ident": ["outer", 0]}}], "span": {{"Untagged": {{"data": {{"file_id": 0, "beg": {{"line": 10, "col": 0}}}}}}}}}},
        "body": {conflict_call}
      }},
      {{
        "item_meta": {{"is_local": true, "name": [{{"Ident": ["tm_demo", 0]}}, {{"Impl": {{"Trait": 0}}}}, {{"Ident": ["a", 0]}}], "span": {{"Untagged": {{"data": {{"file_id": 0, "beg": {{"line": 7, "col": 4}}}}}}}}}}
      }},
      {{
        "item_meta": {{"is_local": true, "name": [{{"Ident": ["tm_demo", 0]}}, {{"Impl": {{"Trait": 0}}}}, {{"Ident": ["b", 0]}}], "span": {{"Untagged": {{"data": {{"file_id": 0, "beg": {{"line": 8, "col": 4}}}}}}}}}}
      }}
    ]
  }}
}}"#
            );
            fs::write(
                dir.path().join("proofs/lean/llbc/tm_demo.llbc"),
                conflict_llbc,
            )
            .unwrap();
            let err = parse_charon_llbc_with_context(
                dir.path(),
                "tm_demo",
                &scan.all_fns,
                &scan.derive_sites,
            )
            .unwrap_err()
            .to_string();
            assert!(
                err.contains("contradictory LLBC `TraitMethod` callee identities"),
                "expected contradictory TraitMethod rejection for {conflict_call}, got: {err}"
            );
        }
    }

    #[test]
    fn same_line_derive_default_and_handwritten_default_missing_self_and_cross_mod_names() {
        // 1. Same line: `#[derive(Default)] pub struct A; pub struct B; impl Default for B { fn default() -> Self { B } }`
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::create_dir_all(dir.path().join("proofs/lean/llbc")).unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"sl_def\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let line1 = "#[derive(Default)] pub struct A; pub struct B; impl Default for B { fn default() -> Self { B } }\n";
        let b_fn_col = line1.find("fn default").unwrap();
        fs::write(dir.path().join("src/lib.rs"), line1).unwrap();

        let scan = scan_rust_crate_full(dir.path(), "sl_def", &CoverageConfig::default()).unwrap();
        assert!(scan
            .filtered_fns
            .contains_key("sl_def::<B as Default>::default"));
        assert_eq!(scan.derive_sites.len(), 1);
        assert_eq!(scan.derive_sites[0].target_type_path, "sl_def::A");

        let llbc_json = format!(
            r#"{{
  "charon_version": "0.1.333",
  "has_errors": false,
  "translated": {{
    "crate_name": "sl_def",
    "files": [{{"id": 0, "name": {{"Local": "src/lib.rs"}}}}],
    "type_decls": [
      {{"item_meta": {{"is_local": true, "name": [{{"Ident": ["sl_def", 0]}}, {{"Ident": ["A", 0]}}]}}}},
      {{"item_meta": {{"is_local": true, "name": [{{"Ident": ["sl_def", 0]}}, {{"Ident": ["B", 0]}}]}}}}
    ],
    "trait_decls": [
      {{"item_meta": {{"is_local": false, "name": [{{"Ident": ["core", 0]}}, {{"Ident": ["default", 0]}}, {{"Ident": ["Default", 0]}}]}}}}
    ],
    "trait_impls": [
      {{"impl_trait": {{"id": 0, "generics": {{"types": [{{"Adt": {{"id": 0}}}}]}}}}, "methods": []}},
      {{"impl_trait": {{"id": 0, "generics": {{"types": [{{"Adt": {{"id": 1}}}}]}}}}, "methods": []}}
    ],
    "fun_decls": [
      {{"item_meta": {{"is_local": true, "name": [{{"Ident": ["sl_def", 0]}}, {{"Impl": {{"Trait": 0}}}}, {{"Ident": ["default", 0]}}], "span": {{"Untagged": {{"data": {{"file_id": 0, "beg": {{"line": 1, "col": 9}}}}}}}}}}}},
      {{"item_meta": {{"is_local": true, "name": [{{"Ident": ["sl_def", 0]}}, {{"Impl": {{"Trait": 1}}}}, {{"Ident": ["default", 0]}}], "span": {{"Untagged": {{"data": {{"file_id": 0, "beg": {{"line": 1, "col": {b_fn_col}}}}}}}}}}}}}
    ]
  }}
}}"#
        );
        fs::write(dir.path().join("proofs/lean/llbc/sl_def.llbc"), llbc_json).unwrap();
        let llbc =
            parse_charon_llbc_with_context(dir.path(), "sl_def", &scan.all_fns, &scan.derive_sites)
                .unwrap();
        // A's derived Default -> skipped with verified self_type `sl_def::A`;
        // B's handwritten Default -> kept as mandatory business impl!
        assert_eq!(llbc.skipped_derived_helper_impls.len(), 1);
        assert_eq!(
            llbc.skipped_derived_helper_impls[0].self_type.as_deref(),
            Some("sl_def::A")
        );
        assert_eq!(llbc.functions.len(), 1);
        assert!(llbc
            .functions
            .contains_key("sl_def::<B as Default>::default"));

        // 2. Missing LLBC Self type MUST NOT be assumed derived (`unwrap_or(true)` removed!)
        let missing_self_llbc = r#"{
  "charon_version": "0.1.333",
  "has_errors": false,
  "translated": {
    "crate_name": "sl_def",
    "files": [{"id": 0, "name": {"Local": "src/lib.rs"}}],
    "trait_decls": [
      {"item_meta": {"is_local": false, "name": [{"Ident": ["core", 0]}, {"Ident": ["default", 0]}, {"Ident": ["Default", 0]}]}}
    ],
    "trait_impls": [
      {"impl_trait": {"id": 0, "generics": {"types": []}}, "methods": []}
    ],
    "fun_decls": [
      {"item_meta": {"is_local": true, "name": [{"Ident": ["sl_def", 0]}, {"Impl": {"Trait": 0}}, {"Ident": ["default", 0]}], "span": {"Untagged": {"data": {"file_id": 0, "beg": {"line": 1, "col": 9}}}}}}
    ]
  }
}"#;
        fs::write(
            dir.path().join("proofs/lean/llbc/sl_def.llbc"),
            missing_self_llbc,
        )
        .unwrap();
        let llbc_ms =
            parse_charon_llbc_with_context(dir.path(), "sl_def", &scan.all_fns, &scan.derive_sites)
                .unwrap();
        assert!(
            llbc_ms.skipped_derived_helper_impls.is_empty(),
            "missing LLBC Self must NOT be skipped as verified derive"
        );
        assert_eq!(llbc_ms.functions.len(), 1);

        // 3. Cross-module same short name (`demo::a::Policy` derived != `demo::b::Policy`)
        let site_a = DeriveSite {
            rel_file: "src/lib.rs".into(),
            start_line: 1,
            start_col: 0,
            end_line: 1,
            end_col: 20,
            target_type_path: "demo::a::Policy".into(),
            target_type_short: "Policy".into(),
            derived_traits: BTreeSet::from(["Default".into(), "PartialEq".into()]),
        };
        assert!(site_a.matches_target_type("demo::a::Policy"));
        assert!(site_a.matches_target_type("a::Policy"));
        assert!(!site_a.matches_target_type("demo::b::Policy"));
        assert!(!site_a.matches_target_type("b::Policy"));
        assert!(!site_a.matches_target_type("Policy"));
        assert!(site_a.matches_derived_trait("core::cmp::PartialEq<demo::a::Policy>"));
        assert!(!site_a.matches_derived_trait("core::cmp::PartialEq<demo::b::Policy>"));

        // 4. Handwritten B missing key identity (empty `types`, missing `beg.col`, or missing
        //    `trait_path`) MUST NOT bind to `syn` `B` via `unwrap_or(true)` AND MUST fail closed in
        //    `build_lean_const_map`!
        let b_lean_decl = vec![ExtractedLeanDecl {
            lean_fqn: "sl_def.B.Insts.CoreDefaultDefault.default".into(),
            module_name: "SlDef.Extraction.Funs".into(),
            rust_doc_path: Some(
                "sl_def::{impl core::default::Default for sl_def::B}::default".into(),
            ),
            source_file: Some("src/lib.rs".into()),
            source_line: Some(1),
            source_col: Some(b_fn_col),
        }];

        // (a) Empty `generics.types` on handwritten B
        let b_empty_types = format!(
            r#"{{
  "charon_version": "0.1.333",
  "has_errors": false,
  "translated": {{
    "crate_name": "sl_def",
    "files": [{{"id": 0, "name": {{"Local": "src/lib.rs"}}}}],
    "type_decls": [
      {{"item_meta": {{"is_local": true, "name": [{{"Ident": ["sl_def", 0]}}, {{"Ident": ["A", 0]}}]}}}},
      {{"item_meta": {{"is_local": true, "name": [{{"Ident": ["sl_def", 0]}}, {{"Ident": ["B", 0]}}]}}}}
    ],
    "trait_decls": [
      {{"item_meta": {{"is_local": false, "name": [{{"Ident": ["core", 0]}}, {{"Ident": ["default", 0]}}, {{"Ident": ["Default", 0]}}]}}}}
    ],
    "trait_impls": [
      {{"impl_trait": {{"id": 0, "generics": {{"types": []}}}}, "methods": []}}
    ],
    "fun_decls": [
      {{"item_meta": {{"is_local": true, "name": [{{"Ident": ["sl_def", 0]}}, {{"Impl": {{"Trait": 0}}}}, {{"Ident": ["default", 0]}}], "span": {{"Untagged": {{"data": {{"file_id": 0, "beg": {{"line": 1, "col": {b_fn_col}}}}}}}}}}}}}
    ]
  }}
}}"#
        );
        fs::write(
            dir.path().join("proofs/lean/llbc/sl_def.llbc"),
            b_empty_types,
        )
        .unwrap();
        let llbc_no_ty =
            parse_charon_llbc_with_context(dir.path(), "sl_def", &scan.all_fns, &scan.derive_sites)
                .unwrap();
        assert!(
            !llbc_no_ty
                .functions
                .contains_key("sl_def::<B as Default>::default"),
            "missing LLBC Self type must NOT bind to handwritten B: {:?}",
            llbc_no_ty.functions.keys().collect::<Vec<_>>()
        );
        let err_no_ty = build_lean_const_map(&llbc_no_ty.functions, &scan.all_fns, &b_lean_decl)
            .unwrap_err()
            .to_string();
        assert!(
            err_no_ty.contains("lacks verified LLBC Self type identity"),
            "expected missing Self identity error, got: {err_no_ty}"
        );

        // (b) Missing `beg.col` on handwritten B
        let b_no_col = r#"{
  "charon_version": "0.1.333",
  "has_errors": false,
  "translated": {
    "crate_name": "sl_def",
    "files": [{"id": 0, "name": {"Local": "src/lib.rs"}}],
    "type_decls": [
      {"item_meta": {"is_local": true, "name": [{"Ident": ["sl_def", 0]}, {"Ident": ["A", 0]}]}},
      {"item_meta": {"is_local": true, "name": [{"Ident": ["sl_def", 0]}, {"Ident": ["B", 0]}]}}
    ],
    "trait_decls": [
      {"item_meta": {"is_local": false, "name": [{"Ident": ["core", 0]}, {"Ident": ["default", 0]}, {"Ident": ["Default", 0]}]}}
    ],
    "trait_impls": [
      {"impl_trait": {"id": 0, "generics": {"types": [{"Adt": {"id": 1}}]}}, "methods": []}
    ],
    "fun_decls": [
      {"item_meta": {"is_local": true, "name": [{"Ident": ["sl_def", 0]}, {"Impl": {"Trait": 0}}, {"Ident": ["default", 0]}], "span": {"Untagged": {"data": {"file_id": 0, "beg": {"line": 1}}}}}}
    ]
  }
}"#;
        fs::write(dir.path().join("proofs/lean/llbc/sl_def.llbc"), b_no_col).unwrap();
        let llbc_no_col =
            parse_charon_llbc_with_context(dir.path(), "sl_def", &scan.all_fns, &scan.derive_sites)
                .unwrap();
        assert!(
            !llbc_no_col
                .functions
                .contains_key("sl_def::<B as Default>::default"),
            "missing beg.col must NOT bind to handwritten B: {:?}",
            llbc_no_col.functions.keys().collect::<Vec<_>>()
        );
        let err_no_col = build_lean_const_map(&llbc_no_col.functions, &scan.all_fns, &b_lean_decl)
            .unwrap_err()
            .to_string();
        assert!(
            err_no_col.contains("lacks complete source span (file/line/col)"),
            "expected missing column span error, got: {err_no_col}"
        );

        // (c) Missing `trait_path` (unknown trait_decl id) on handwritten B
        let b_no_trait = format!(
            r#"{{
  "charon_version": "0.1.333",
  "has_errors": false,
  "translated": {{
    "crate_name": "sl_def",
    "files": [{{"id": 0, "name": {{"Local": "src/lib.rs"}}}}],
    "type_decls": [
      {{"item_meta": {{"is_local": true, "name": [{{"Ident": ["sl_def", 0]}}, {{"Ident": ["A", 0]}}]}}}},
      {{"item_meta": {{"is_local": true, "name": [{{"Ident": ["sl_def", 0]}}, {{"Ident": ["B", 0]}}]}}}}
    ],
    "trait_decls": [],
    "trait_impls": [
      {{"impl_trait": {{"id": 0, "generics": {{"types": [{{"Adt": {{"id": 1}}}}]}}}}, "methods": []}}
    ],
    "fun_decls": [
      {{"item_meta": {{"is_local": true, "name": [{{"Ident": ["sl_def", 0]}}, {{"Impl": {{"Trait": 0}}}}, {{"Ident": ["default", 0]}}], "span": {{"Untagged": {{"data": {{"file_id": 0, "beg": {{"line": 1, "col": {b_fn_col}}}}}}}}}}}}}
    ]
  }}
}}"#
        );
        fs::write(dir.path().join("proofs/lean/llbc/sl_def.llbc"), b_no_trait).unwrap();
        let llbc_no_tr =
            parse_charon_llbc_with_context(dir.path(), "sl_def", &scan.all_fns, &scan.derive_sites)
                .unwrap();
        assert!(
            !llbc_no_tr
                .functions
                .contains_key("sl_def::<B as Default>::default"),
            "missing trait_path must NOT bind to handwritten B: {:?}",
            llbc_no_tr.functions.keys().collect::<Vec<_>>()
        );
        let err_no_tr = build_lean_const_map(&llbc_no_tr.functions, &scan.all_fns, &b_lean_decl)
            .unwrap_err()
            .to_string();
        assert!(
            err_no_tr.contains("lacks verified LLBC trait path identity"),
            "expected missing trait_path error, got: {err_no_tr}"
        );
    }

    #[test]
    fn distinguishes_generics_and_ref_mutability_and_fails_closed_on_doc_or_col_conflict() {
        assert!(rust_types_compatible("Policy<u32>", "demo::Policy<u32>"));
        assert!(!rust_types_compatible("Policy<u32>", "demo::Policy<u64>"));
        assert!(rust_types_compatible("&mut B", "&'a mut demo::B"));
        assert!(rust_types_compatible("&B", "&'a demo::B"));
        assert!(!rust_types_compatible("&mut B", "&demo::B"));
        assert!(!rust_types_compatible("&B", "&mut demo::B"));

        // 1. Generic Self mismatch in `build_lean_const_map` (`Policy<u32>` vs Lean doc `Policy<u64>`) -> Fail-Closed Err!
        let mut syn_map = BTreeMap::new();
        syn_map.insert(
            "demo::<Policy<u32> as Tr>::run".into(),
            SynFunctionInfo {
                path: "demo::<Policy<u32> as Tr>::run".into(),
                rel_file: "src/lib.rs".into(),
                fn_name: "run".into(),
                is_inherent_impl: false,
                is_trait_impl: true,
                self_type: Some("Policy<u32>".into()),
                trait_path: Some("Tr".into()),
                line: 5,
                col: 4,
                is_public: true,
                cfg_attrs: Vec::new(),
            },
        );
        let mut llbc_map = BTreeMap::new();
        llbc_map.insert(
            "demo::<Policy<u32> as Tr>::run".into(),
            LlbcFunctionInfo {
                path: "demo::<Policy<u32> as Tr>::run".into(),
                rel_file: Some("src/lib.rs".into()),
                line: Some(5),
                col: Some(4),
                trait_path: Some("demo::Tr".into()),
                self_type_path: Some("demo::Policy<u32>".into()),
                synthetic_trait_impl: false,
                direct_callees: BTreeSet::new(),
            },
        );
        let wrong_gen_decl = vec![ExtractedLeanDecl {
            lean_fqn: "demo.Policy.Insts.DemoTr.run".into(),
            module_name: "Demo.Extraction.Funs".into(),
            rust_doc_path: Some("demo::{impl demo::Tr for demo::Policy<u64>}::run".into()),
            source_file: Some("src/lib.rs".into()),
            source_line: Some(5),
            source_col: Some(4),
        }];
        let err_gen = build_lean_const_map(&llbc_map, &syn_map, &wrong_gen_decl)
            .unwrap_err()
            .to_string();
        assert!(
            err_gen.contains("failed exact column/doc identity match"),
            "expected generic doc mismatch Err, got: {err_gen}"
        );

        // 2. Column mismatch in `build_lean_const_map` (col 4 vs col 24) -> Fail-Closed Err (cannot fall through to Ok(None) / transitive call!)
        let wrong_col_decl = vec![ExtractedLeanDecl {
            lean_fqn: "demo.Policy.Insts.DemoTr.run".into(),
            module_name: "Demo.Extraction.Funs".into(),
            rust_doc_path: Some("demo::{impl demo::Tr for demo::Policy<u32>}::run".into()),
            source_file: Some("src/lib.rs".into()),
            source_line: Some(5),
            source_col: Some(24),
        }];
        let err_col = build_lean_const_map(&llbc_map, &syn_map, &wrong_col_decl)
            .unwrap_err()
            .to_string();
        assert!(
            err_col.contains("failed exact column/doc identity match"),
            "expected column mismatch Err, got: {err_col}"
        );

        // 3. Ref mutability mismatch (`&mut B` vs `&demo::B`) -> Fail-Closed Err!
        let mut syn_ref = BTreeMap::new();
        syn_ref.insert(
            "demo::<&mut B as Tr>::run".into(),
            SynFunctionInfo {
                path: "demo::<&mut B as Tr>::run".into(),
                rel_file: "src/lib.rs".into(),
                fn_name: "run".into(),
                is_inherent_impl: false,
                is_trait_impl: true,
                self_type: Some("&mut B".into()),
                trait_path: Some("Tr".into()),
                line: 8,
                col: 4,
                is_public: true,
                cfg_attrs: Vec::new(),
            },
        );
        let mut llbc_ref = BTreeMap::new();
        llbc_ref.insert(
            "demo::<&mut B as Tr>::run".into(),
            LlbcFunctionInfo {
                path: "demo::<&mut B as Tr>::run".into(),
                rel_file: Some("src/lib.rs".into()),
                line: Some(8),
                col: Some(4),
                trait_path: Some("demo::Tr".into()),
                self_type_path: Some("&mut demo::B".into()),
                synthetic_trait_impl: false,
                direct_callees: BTreeSet::new(),
            },
        );
        let wrong_ref_decl = vec![ExtractedLeanDecl {
            lean_fqn: "demo.B.Insts.DemoTr.run".into(),
            module_name: "Demo.Extraction.Funs".into(),
            rust_doc_path: Some("demo::{impl demo::Tr for &demo::B}::run".into()),
            source_file: Some("src/lib.rs".into()),
            source_line: Some(8),
            source_col: Some(4),
        }];
        assert!(build_lean_const_map(&llbc_ref, &syn_ref, &wrong_ref_decl).is_err());
    }

    #[test]
    fn preserves_llbc_qualified_self_and_rejects_short_syn_doc_mismatch() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::create_dir_all(dir.path().join("proofs/lean/llbc")).unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"qual_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("src/lib.rs"),
            r#"pub mod a { pub struct Policy; }
pub mod b { pub struct Policy; }
pub trait Evaluator { fn evaluate(&self, x: u32) -> u32; }
use b::Policy;
impl Evaluator for Policy {
    fn evaluate(&self, x: u32) -> u32 { x + 1 }
}
"#,
        )
        .unwrap();

        let scan =
            scan_rust_crate_full(dir.path(), "qual_demo", &CoverageConfig::default()).unwrap();
        assert!(scan
            .all_fns
            .contains_key("qual_demo::<Policy as Evaluator>::evaluate"));
        assert_eq!(
            scan.all_fns["qual_demo::<Policy as Evaluator>::evaluate"]
                .self_type
                .as_deref(),
            Some("Policy")
        );

        // LLBC resolves `Self` to `qual_demo::b::Policy` on line 6 col 4
        fs::write(
            dir.path().join("proofs/lean/llbc/qual_demo.llbc"),
            r#"{
  "charon_version": "0.1.333",
  "has_errors": false,
  "translated": {
    "crate_name": "qual_demo",
    "files": [{"id": 0, "name": {"Local": "src/lib.rs"}}],
    "type_decls": [
      {"item_meta": {"is_local": true, "name": [{"Ident": ["qual_demo", 0]}, {"Ident": ["a", 0]}, {"Ident": ["Policy", 0]}]}},
      {"item_meta": {"is_local": true, "name": [{"Ident": ["qual_demo", 0]}, {"Ident": ["b", 0]}, {"Ident": ["Policy", 0]}]}}
    ],
    "trait_decls": [
      {"item_meta": {"is_local": true, "name": [{"Ident": ["qual_demo", 0]}, {"Ident": ["Evaluator", 0]}]}}
    ],
    "trait_impls": [
      {"impl_trait": {"id": 0, "generics": {"types": [{"Adt": {"id": 1}}]}}, "methods": []}
    ],
    "fun_decls": [
      {"item_meta": {"is_local": true, "name": [{"Ident": ["qual_demo", 0]}, {"Impl": {"Trait": 0}}, {"Ident": ["evaluate", 0]}], "span": {"Untagged": {"data": {"file_id": 0, "beg": {"line": 6, "col": 4}}}}}}
    ]
  }
}"#,
        )
        .unwrap();

        let llbc = parse_charon_llbc_with_context(
            dir.path(),
            "qual_demo",
            &scan.all_fns,
            &scan.derive_sites,
        )
        .unwrap();
        let info = &llbc.functions["qual_demo::<Policy as Evaluator>::evaluate"];
        assert_eq!(info.self_type_path.as_deref(), Some("qual_demo::b::Policy"));
        assert_eq!(info.trait_path.as_deref(), Some("qual_demo::Evaluator"));

        // Mismatched Lean doc pointing to `qual_demo::a::Policy` MUST be rejected Fail-Closed!
        let wrong_doc = vec![ExtractedLeanDecl {
            lean_fqn: "qual_demo.a.Policy.Insts.Qual_demoEvaluator.evaluate".into(),
            module_name: "QualDemo.Extraction.Funs".into(),
            rust_doc_path: Some(
                "qual_demo::{impl qual_demo::Evaluator for qual_demo::a::Policy}::evaluate".into(),
            ),
            source_file: Some("src/lib.rs".into()),
            source_line: Some(6),
            source_col: Some(4),
        }];
        let err = build_lean_const_map(&llbc.functions, &scan.all_fns, &wrong_doc)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("failed exact column/doc identity match"),
            "expected qualified Self mismatch rejection (b::Policy vs a::Policy), got: {err}"
        );

        // Matching Lean doc pointing to `qual_demo::b::Policy` succeeds cleanly
        let ok_doc = vec![ExtractedLeanDecl {
            lean_fqn: "qual_demo.b.Policy.Insts.Qual_demoEvaluator.evaluate".into(),
            module_name: "QualDemo.Extraction.Funs".into(),
            rust_doc_path: Some(
                "qual_demo::{impl qual_demo::Evaluator for qual_demo::b::Policy}::evaluate".into(),
            ),
            source_file: Some("src/lib.rs".into()),
            source_line: Some(6),
            source_col: Some(4),
        }];
        let bound = build_lean_const_map(&llbc.functions, &scan.all_fns, &ok_doc).unwrap();
        assert_eq!(
            bound["qual_demo::<Policy as Evaluator>::evaluate"],
            "qual_demo.b.Policy.Insts.Qual_demoEvaluator.evaluate"
        );
    }

    #[test]
    fn missing_syn_synthetic_trait_key_cannot_pass_coverage_even_when_contract_maps_it() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("proofs/lean/llbc")).unwrap();
        fs::write(
            dir.path().join("proofs/lean/llbc/qual_demo.llbc"),
            r#"{
  "charon_version": "0.1.333",
  "has_errors": false,
  "translated": {
    "crate_name": "qual_demo",
    "files": [{"id": 0, "name": {"Local": "src/lib.rs"}}],
    "type_decls": [
      {"item_meta": {"is_local": true, "name": [{"Ident": ["qual_demo", 0]}, {"Ident": ["b", 0]}, {"Ident": ["Policy", 0]}]}}
    ],
    "trait_decls": [
      {"item_meta": {"is_local": true, "name": [{"Ident": ["qual_demo", 0]}, {"Ident": ["Evaluator", 0]}]}}
    ],
    "trait_impls": [
      {"impl_trait": {"id": 0, "generics": {"types": [{"Adt": {"id": 0}}]}}, "methods": []}
    ],
    "fun_decls": [
      {"item_meta": {"is_local": true, "name": [{"Ident": ["qual_demo", 0]}, {"Impl": {"Trait": 0}}, {"Ident": ["evaluate", 0]}], "span": {"Untagged": {"data": {"file_id": 0, "beg": {"line": 6, "col": 4}}}}}}
    ]
  }
}"#,
        )
        .unwrap();

        let empty_syn = BTreeMap::new();
        let llbc =
            parse_charon_llbc_with_context(dir.path(), "qual_demo", &empty_syn, &[]).unwrap();
        let synthetic_key = "qual_demo::<qual_demo::b::Policy#0 as qual_demo::Evaluator>::evaluate";
        assert!(llbc.functions.contains_key(synthetic_key));
        assert!(llbc.functions[synthetic_key].synthetic_trait_impl);

        let ok_doc = vec![ExtractedLeanDecl {
            lean_fqn: "qual_demo.b.Policy.Insts.Qual_demoEvaluator.evaluate".into(),
            module_name: "QualDemo.Extraction.Funs".into(),
            rust_doc_path: Some(
                "qual_demo::{impl qual_demo::Evaluator for qual_demo::b::Policy}::evaluate".into(),
            ),
            source_file: Some("src/lib.rs".into()),
            source_line: Some(6),
            source_col: Some(4),
        }];

        // With empty `all_fns`, `build_lean_const_map` MUST NOT bind a Lean constant to the
        // synthetic key, yet succeeds so `evaluate_obligation_coverage` keeps the gap visible.
        let lean_consts = build_lean_const_map(&llbc.functions, &empty_syn, &ok_doc).unwrap();
        assert!(
            !lean_consts.contains_key(synthetic_key),
            "synthetic key lacking syn record must not bind Lean constant: {lean_consts:?}"
        );

        fs::write(dir.path().join("proofs/Spec.lean"), "").unwrap();
        let cp = dir.path().join("proofs/formal-contract.toml");
        fs::write(
            &cp,
            format!(
                r#"version = 1
mode = "critical"
[lean]
specs = ["proofs/Spec.lean"]
[[theorems]]
name = "b_ok"
statement = "theorem b_ok : True"
[[obligations]]
function = "{synthetic_key}"
theorems = ["b_ok"]
"#
            ),
        )
        .unwrap();
        let contract = crate::contract::load_formal_contract(&cp).unwrap();
        let proved = BTreeSet::from(["b_ok".to_string()]);
        let elaborated = BTreeMap::from([(
            "b_ok".to_string(),
            BTreeSet::from(["qual_demo.b.Policy.Insts.Qual_demoEvaluator.evaluate".to_string()]),
        )]);

        let rep = evaluate_obligation_coverage(&CoverageEvalInput {
            contract: &contract,
            baseline_contract: None,
            syn_fns: &empty_syn,
            llbc_fns: &llbc.functions,
            llbc_path: Some(&llbc.llbc_path),
            skipped_derived_helper_impls: &llbc.skipped_derived_helper_impls,
            lean_const_by_function: &lean_consts,
            proved_theorems: &proved,
            elaborated_type_constants: &elaborated,
        });
        assert!(
            !rep.passed,
            "synthetic key without syn record must fail coverage"
        );
        assert_eq!(rep.summary.contract_covered_theorems_verified_functions, 0);
        assert_eq!(rep.summary.llbc_only_functions, 1);
        assert_eq!(rep.summary.ungrounded_mappings, 1);
        assert_eq!(rep.pending_obligations.len(), 1);
        assert_eq!(rep.pending_obligations[0].function, synthetic_key);
        let rec = rep
            .functions
            .iter()
            .find(|f| f.function == synthetic_key)
            .expect("unmatched business impl must remain visible in coverage.functions");
        assert_eq!(rec.source, "llbc_only");
        assert_eq!(rec.mapping_grounding, "ungrounded_pending_arbitration");
        assert_eq!(rec.theorem_verification_status, "pending_arbitration");

        // Even if `lean_const_by_function` and `baseline_contract` were manually supplied for the
        // synthetic key, `evaluate_obligation_coverage` MUST still reject it Fail-Closed!
        let forced_consts = BTreeMap::from([(
            synthetic_key.to_string(),
            "qual_demo.b.Policy.Insts.Qual_demoEvaluator.evaluate".to_string(),
        )]);
        let rep_forced = evaluate_obligation_coverage(&CoverageEvalInput {
            contract: &contract,
            baseline_contract: Some(&contract),
            syn_fns: &empty_syn,
            llbc_fns: &llbc.functions,
            llbc_path: Some(&llbc.llbc_path),
            skipped_derived_helper_impls: &llbc.skipped_derived_helper_impls,
            lean_const_by_function: &forced_consts,
            proved_theorems: &proved,
            elaborated_type_constants: &elaborated,
        });
        assert!(!rep_forced.passed);
        assert_eq!(
            rep_forced
                .summary
                .contract_covered_theorems_verified_functions,
            0
        );
        assert_eq!(rep_forced.summary.ungrounded_mappings, 1);
    }

    fn make_clamp_llbc_fixture(scalar_json: Value, extra_case: &str) -> Value {
        let empty_gen = serde_json::json!({
            "regions": [],
            "types": [],
            "const_generics": [],
            "trait_refs": []
        });
        let empty_params = serde_json::json!({
            "regions": [],
            "types": [],
            "const_generics": [],
            "trait_clauses": [],
            "outlives": [],
            "trait_type_constraints": []
        });
        let target_is_local = extra_case == "local_shadow";
        let trait_name = if extra_case == "local_shadow" {
            serde_json::json!([{"Ident": ["demo", 0]}, {"Ident": ["Ord", 0]}])
        } else {
            serde_json::json!([{"Ident": ["core", 0]}, {"Ident": ["cmp", 0]}, {"Ident": ["Ord", 0]}])
        };
        let target_src = if extra_case == "trait_default" {
            serde_json::json!({
                "TraitDefault": {
                    "trait_ref": { "id": 0, "generics": { "regions": [], "types": [scalar_json.clone()], "const_generics": [], "trait_refs": [] } },
                    "item_id": 3
                }
            })
        } else {
            serde_json::json!({
                "TraitImpl": {
                    "impl_ref": { "id": 0, "generics": empty_gen.clone() },
                    "trait_ref": { "id": 0, "generics": { "regions": [], "types": [scalar_json.clone()], "const_generics": [], "trait_refs": [] } },
                    "item_id": 3,
                    "reuses_default": false
                }
            })
        };
        let target_name = if extra_case == "local_shadow" {
            serde_json::json!([{"Ident": ["demo", 0]}, {"Impl": {"Trait": 0}}, {"Ident": ["clamp", 0]}])
        } else {
            serde_json::json!([{"Ident": ["core", 0]}, {"Ident": ["cmp", 0]}, {"Ident": ["impls", 0]}, {"Impl": {"Trait": 0}}, {"Ident": ["clamp", 0]}])
        };
        let call_func = if extra_case == "generic_trait_dispatch" {
            serde_json::json!({
                "Regular": {
                    "kind": {
                        "Trait": [
                            {
                                "Value": [3, {
                                    "kind": { "Clause": [{ "Free": 0 }, { "regions": [] }] },
                                    "trait_decl_ref": { "id": 0, "generics": { "regions": [], "types": [scalar_json.clone()], "const_generics": [], "trait_refs": [] } }
                                }]
                            },
                            3
                        ]
                    },
                    "generics": empty_gen.clone()
                }
            })
        } else {
            serde_json::json!({
                "Regular": {
                    "kind": { "Fun": 1 },
                    "generics": if extra_case == "non_empty_generics" {
                        serde_json::json!({ "regions": [], "types": [scalar_json.clone()], "const_generics": [], "trait_refs": [] })
                    } else {
                        empty_gen.clone()
                    }
                }
            })
        };
        let call_args = if extra_case == "wrong_arity" {
            serde_json::json!([
                { "Move": { "kind": { "Local": 1 }, "ty": scalar_json.clone() } },
                { "Move": { "kind": { "Local": 2 }, "ty": scalar_json.clone() } }
            ])
        } else {
            serde_json::json!([
                { "Move": { "kind": { "Local": 1 }, "ty": scalar_json.clone() } },
                { "Move": { "kind": { "Local": 2 }, "ty": scalar_json.clone() } },
                { "Move": { "kind": { "Local": 3 }, "ty": scalar_json.clone() } }
            ])
        };
        let local_body = if extra_case == "zero_calls" {
            serde_json::json!({ "Structured": { "body": { "statements": [] } } })
        } else if extra_case == "indirect_fn_ref" {
            serde_json::json!({
                "Structured": {
                    "body": {
                        "statements": [{
                            "kind": {
                                "Assign": [
                                    { "kind": { "Local": 4 }, "ty": scalar_json.clone() },
                                    { "FnPtr": call_func }
                                ]
                            }
                        }]
                    }
                }
            })
        } else {
            serde_json::json!({
                "Structured": {
                    "body": {
                        "statements": [{
                            "span": { "data": { "file_id": 0, "beg": { "line": 2, "col": 4 }, "end": { "line": 2, "col": 18 } } },
                            "kind": {
                                "Call": {
                                    "call": { "func": call_func, "args": call_args },
                                    "dest": { "kind": { "Local": 0 }, "ty": scalar_json.clone() }
                                }
                            }
                        }]
                    }
                }
            })
        };

        serde_json::json!({
            "charon_version": "0.1.333",
            "has_errors": false,
            "translated": {
                "crate_name": "demo",
                "files": [{ "id": 0, "name": { "Local": "src/lib.rs" } }],
                "type_decls": [],
                "trait_decls": [{
                    "item_meta": { "name": trait_name, "is_local": target_is_local },
                    "methods": [{
                        "kind": { "TraitMethod": [0, 3] },
                        "skip_binder": {
                            "name": "clamp",
                            "signature": {
                                "inputs": [{ "TypeVar": { "Free": 0 } }, { "TypeVar": { "Free": 0 } }, { "TypeVar": { "Free": 0 } }],
                                "output": { "TypeVar": { "Free": 0 } }
                            }
                        }
                    }]
                }],
                "trait_impls": [{
                    "item_meta": {
                        "name": if target_is_local {
                            serde_json::json!([{"Ident": ["demo", 0]}, {"Impl": {"Trait": 0}}])
                        } else {
                            serde_json::json!([{"Ident": ["core", 0]}, {"Ident": ["cmp", 0]}, {"Ident": ["impls", 0]}, {"Impl": {"Trait": 0}}])
                        },
                        "is_local": target_is_local
                    },
                    "is_negative": false,
                    "is_unsafe": false,
                    "generics": empty_params.clone(),
                    "impl_trait": {
                        "id": 0,
                        "generics": { "regions": [], "types": [scalar_json.clone()], "const_generics": [], "trait_refs": [] }
                    },
                    "methods": [{
                        "kind": { "TraitMethod": [0, 3] },
                        "skip_binder": { "id": 1 }
                    }]
                }],
                "fun_decls": [
                    {
                        "item_meta": {
                            "name": [{"Ident": ["demo", 0]}, {"Ident": ["clamp_fn", 0]}],
                            "is_local": true,
                            "span": { "data": { "file_id": 0, "beg": { "line": 1, "col": 0 }, "end": { "line": 3, "col": 1 } } }
                        },
                        "body": local_body
                    },
                    {
                        "item_meta": { "name": target_name, "is_local": target_is_local },
                        "generics": empty_params,
                        "signature": {
                            "is_unsafe": false,
                            "is_variadic": false,
                            "inputs": [scalar_json.clone(), scalar_json.clone(), scalar_json.clone()],
                            "output": scalar_json
                        },
                        "src": target_src,
                        "body": "Opaque"
                    }
                ]
            }
        })
    }

    #[test]
    fn llbc_native_clamp_verifier_accepts_static_i64_u32_and_rejects_all_disallowed_forms() {
        let i64_ty = serde_json::json!({ "Scalar": { "Integer": { "Signed": "I64" } } });
        let u32_ty = serde_json::json!({ "Scalar": { "Integer": { "Unsigned": "U32" } } });
        let i32_ty = serde_json::json!({ "Scalar": { "Integer": { "Signed": "I32" } } });
        let dummy_path = Path::new("demo.llbc");

        let ok_i64 = verify_llbc_native_clamp_json(
            &make_clamp_llbc_fixture(i64_ty.clone(), "ok"),
            "demo",
            dummy_path,
        )
        .unwrap();
        assert!(ok_i64.llbc_verified, "rejected={:?}", ok_i64.rejected_calls);
        assert_eq!(ok_i64.verified_scalars, vec!["i64".to_string()]);
        assert_eq!(ok_i64.verified_calls.len(), 1);
        assert_eq!(ok_i64.verified_calls[0].arity, 3);

        let ok_u32 = verify_llbc_native_clamp_json(
            &make_clamp_llbc_fixture(u32_ty, "ok"),
            "demo",
            dummy_path,
        )
        .unwrap();
        assert!(ok_u32.llbc_verified, "rejected={:?}", ok_u32.rejected_calls);
        assert_eq!(ok_u32.verified_scalars, vec!["u32".to_string()]);

        // Disallowed scalar i32
        let bad_i32 = verify_llbc_native_clamp_json(
            &make_clamp_llbc_fixture(i32_ty, "ok"),
            "demo",
            dummy_path,
        )
        .unwrap();
        assert!(!bad_i32.llbc_verified);
        assert!(bad_i32
            .rejected_calls
            .iter()
            .any(|r| r.contains("unsupported type `i32`")));

        // Custom Ord impl (TraitDefault), local shadowed trait, generic T: Ord, non-empty generics,
        // wrong arity, indirect fn ref, and zero clamp calls must all fail closed.
        for (kind, expected_substr) in [
            ("trait_default", "TraitDefault"),
            ("local_shadow", "local/shadowed"),
            ("generic_trait_dispatch", "generic/dynamic"),
            ("non_empty_generics", "non-empty generics"),
            ("wrong_arity", "expected 3"),
            ("indirect_fn_ref", "indirect/non-call"),
        ] {
            let rep = verify_llbc_native_clamp_json(
                &make_clamp_llbc_fixture(i64_ty.clone(), kind),
                "demo",
                dummy_path,
            )
            .unwrap();
            assert!(!rep.llbc_verified, "case `{kind}` must be rejected");
            assert!(
                rep.rejected_calls
                    .iter()
                    .any(|r| r.contains(expected_substr)),
                "case `{kind}` expected `{expected_substr}` in {:?}",
                rep.rejected_calls
            );
        }

        let zero = verify_llbc_native_clamp_json(
            &make_clamp_llbc_fixture(i64_ty.clone(), "zero_calls"),
            "demo",
            dummy_path,
        )
        .unwrap();
        assert!(!zero.llbc_verified);
        assert!(zero.verified_calls.is_empty());

        // Strict field/type validation: missing or malformed generics / booleans MUST fail closed
        let mut missing_reg_gen = make_clamp_llbc_fixture(i64_ty.clone(), "ok");
        missing_reg_gen["translated"]["fun_decls"][0]["body"]["Structured"]["body"]["statements"]
            [0]["kind"]["Call"]["call"]["func"]["Regular"]
            .as_object_mut()
            .unwrap()
            .remove("generics");
        let rep = verify_llbc_native_clamp_json(&missing_reg_gen, "demo", dummy_path).unwrap();
        assert!(
            !rep.llbc_verified,
            "missing Regular.generics must fail closed"
        );

        let mut non_array_types = make_clamp_llbc_fixture(i64_ty.clone(), "ok");
        non_array_types["translated"]["fun_decls"][0]["body"]["Structured"]["body"]["statements"]
            [0]["kind"]["Call"]["call"]["func"]["Regular"]["generics"]["types"] =
            serde_json::json!("not_an_array");
        let rep = verify_llbc_native_clamp_json(&non_array_types, "demo", dummy_path).unwrap();
        assert!(
            !rep.llbc_verified,
            "non-array generics.types must fail closed"
        );

        let mut missing_is_unsafe = make_clamp_llbc_fixture(i64_ty.clone(), "ok");
        missing_is_unsafe["translated"]["fun_decls"][1]["signature"]
            .as_object_mut()
            .unwrap()
            .remove("is_unsafe");
        let rep = verify_llbc_native_clamp_json(&missing_is_unsafe, "demo", dummy_path).unwrap();
        assert!(
            !rep.llbc_verified,
            "missing signature.is_unsafe must fail closed"
        );

        let mut bad_is_variadic = make_clamp_llbc_fixture(i64_ty.clone(), "ok");
        bad_is_variadic["translated"]["fun_decls"][1]["signature"]["is_variadic"] =
            serde_json::json!("false");
        let rep = verify_llbc_native_clamp_json(&bad_is_variadic, "demo", dummy_path).unwrap();
        assert!(
            !rep.llbc_verified,
            "non-bool signature.is_variadic must fail closed"
        );

        // Mixed 1 valid i64 clamp + 1 unresolved Fun(999) call -> MUST fail closed
        let mut mixed_unresolved = make_clamp_llbc_fixture(i64_ty.clone(), "ok");
        mixed_unresolved["translated"]["fun_decls"][0]["body"]["Structured"]["body"]["statements"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "kind": {
                    "Call": {
                        "call": {
                            "func": { "Regular": { "kind": { "Fun": 999 }, "generics": { "regions": [], "types": [], "const_generics": [], "trait_refs": [] } } },
                            "args": []
                        },
                        "dest": { "kind": { "Local": 0 }, "ty": i64_ty.clone() }
                    }
                }
            }));
        let rep = verify_llbc_native_clamp_json(&mixed_unresolved, "demo", dummy_path).unwrap();
        assert!(
            !rep.llbc_verified,
            "valid call + unresolved Fun(999) must fail closed"
        );
        assert!(rep
            .rejected_calls
            .iter()
            .any(|r| r.contains("unresolved/null fun_decl[999]")));

        // Mixed 1 valid i64 clamp + 1 TraitMethod missing trait_decl_ref with tm[2]=1 (clamp) -> MUST fail closed
        let mut mixed_tm = make_clamp_llbc_fixture(i64_ty.clone(), "ok");
        mixed_tm["translated"]["fun_decls"][0]["body"]["Structured"]["body"]["statements"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "kind": {
                    "Call": {
                        "call": {
                            "func": { "Regular": { "kind": { "TraitMethod": [{ "kind": { "TraitImpl": { "id": 0 } } }, 3, 1] }, "generics": { "regions": [], "types": [], "const_generics": [], "trait_refs": [] } } },
                            "args": []
                        },
                        "dest": { "kind": { "Local": 0 }, "ty": i64_ty.clone() }
                    }
                }
            }));
        let rep = verify_llbc_native_clamp_json(&mixed_tm, "demo", dummy_path).unwrap();
        assert!(
            !rep.llbc_verified,
            "valid call + TraitMethod missing trait_decl_ref targeting clamp must fail closed"
        );
        assert!(rep
            .rejected_calls
            .iter()
            .any(|r| r.contains("explicit fun_id[1] targets clamp")));

        // Mixed 1 valid i64 clamp + 1 contradictory TraitMethod (selector=3 -> fun 1, explicit tm[2]=0) -> MUST fail closed
        let mut mixed_contra = make_clamp_llbc_fixture(i64_ty.clone(), "ok");
        mixed_contra["translated"]["fun_decls"][0]["body"]["Structured"]["body"]["statements"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "kind": {
                    "Call": {
                        "call": {
                            "func": { "Regular": { "kind": { "TraitMethod": [{ "kind": { "TraitImpl": { "id": 0 } }, "trait_decl_ref": { "id": 0 } }, 3, 0] }, "generics": { "regions": [], "types": [], "const_generics": [], "trait_refs": [] } } },
                            "args": []
                        },
                        "dest": { "kind": { "Local": 0 }, "ty": i64_ty.clone() }
                    }
                }
            }));
        let rep = verify_llbc_native_clamp_json(&mixed_contra, "demo", dummy_path).unwrap();
        assert!(
            !rep.llbc_verified,
            "contradictory TraitMethod must fail closed"
        );
        assert!(rep
            .rejected_calls
            .iter()
            .any(|r| r.contains("contradictory `TraitMethod`")));

        // Mixed 1 valid i64 clamp + 1 FnDef reference to clamp OR global_decl referencing clamp -> MUST fail closed
        let mut mixed_fndef = make_clamp_llbc_fixture(i64_ty.clone(), "ok");
        mixed_fndef["translated"]["global_decls"] = serde_json::json!([
            {
                "item_meta": { "name": [{"Ident": ["demo", 0]}, {"Ident": ["CLAMP_PTR", 0]}], "is_local": true },
                "value": { "FnDef": { "kind": { "Fun": 1 }, "generics": { "regions": [], "types": [], "const_generics": [], "trait_refs": [] } } }
            }
        ]);
        let rep = verify_llbc_native_clamp_json(&mixed_fndef, "demo", dummy_path).unwrap();
        assert!(
            !rep.llbc_verified,
            "local global_decl holding FnDef to clamp must fail closed"
        );
        assert!(rep
            .rejected_calls
            .iter()
            .any(|r| r.contains("FnDef/function-pointer")));

        // Present but malformed non-array `global_decls` alongside valid direct call -> fail closed
        let mut bad_globals_table = make_clamp_llbc_fixture(i64_ty.clone(), "ok");
        bad_globals_table["translated"]["global_decls"] = serde_json::json!({"not": "an_array"});
        let rep = verify_llbc_native_clamp_json(&bad_globals_table, "demo", dummy_path).unwrap();
        assert!(
            !rep.llbc_verified,
            "non-array translated.global_decls must fail closed"
        );
        assert!(rep
            .rejected_calls
            .iter()
            .any(|r| r.contains("translated.global_decls")));

        // Mixed 1 valid direct call + FnDef with unknown `kind` variant -> fail closed
        let mut mixed_fndef_unknown = make_clamp_llbc_fixture(i64_ty.clone(), "ok");
        mixed_fndef_unknown["translated"]["global_decls"] = serde_json::json!([{
            "item_meta": { "name": [{"Ident": ["demo", 0]}, {"Ident": ["G1", 0]}], "is_local": true },
            "value": { "FnDef": { "kind": { "MysteryVariant": 42 } } }
        }]);
        let rep = verify_llbc_native_clamp_json(&mixed_fndef_unknown, "demo", dummy_path).unwrap();
        assert!(
            !rep.llbc_verified,
            "FnDef with unknown kind variant must fail closed"
        );
        assert!(rep
            .rejected_calls
            .iter()
            .any(|r| r.contains("unsupported/unknown `kind`")));

        // Mixed 1 valid direct call + FnDef.skip_binder missing `kind` -> fail closed
        let mut mixed_fndef_skip_no_kind = make_clamp_llbc_fixture(i64_ty.clone(), "ok");
        mixed_fndef_skip_no_kind["translated"]["global_decls"] = serde_json::json!([{
            "item_meta": { "name": [{"Ident": ["demo", 0]}, {"Ident": ["G2", 0]}], "is_local": true },
            "value": { "FnDef": { "regions": [], "skip_binder": { "generics": {} } } }
        }]);
        let rep =
            verify_llbc_native_clamp_json(&mixed_fndef_skip_no_kind, "demo", dummy_path).unwrap();
        assert!(
            !rep.llbc_verified,
            "FnDef.skip_binder missing kind must fail closed"
        );
        assert!(rep
            .rejected_calls
            .iter()
            .any(|r| r.contains("FnDef.skip_binder` is missing `kind`")));

        // Mixed 1 valid direct call + array-form const `Call` missing `callee.kind` -> fail closed
        let mut mixed_const_call_no_kind = make_clamp_llbc_fixture(i64_ty.clone(), "ok");
        mixed_const_call_no_kind["translated"]["global_decls"] = serde_json::json!([{
            "item_meta": { "name": [{"Ident": ["demo", 0]}, {"Ident": ["G3", 0]}], "is_local": true },
            "value": { "Call": [{ "generics": {} }, []] }
        }]);
        let rep =
            verify_llbc_native_clamp_json(&mixed_const_call_no_kind, "demo", dummy_path).unwrap();
        assert!(
            !rep.llbc_verified,
            "array-form const Call missing callee.kind must fail closed"
        );
        assert!(rep
            .rejected_calls
            .iter()
            .any(|r| r.contains("constant expression `Call` callee is missing `kind`")));

        // Mixed 1 valid direct call + Trait dispatch on trait 0 with nonexistent string selector -> fail closed
        let mut mixed_bad_str_sel = make_clamp_llbc_fixture(i64_ty.clone(), "ok");
        mixed_bad_str_sel["translated"]["fun_decls"][0]["body"]["Structured"]["body"]["statements"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "kind": {
                    "Call": {
                        "call": {
                            "func": {
                                "Regular": {
                                    "kind": {
                                        "Trait": [
                                            { "trait_decl_ref": { "id": 0 } },
                                            "nonexistent_method"
                                        ]
                                    },
                                    "generics": { "regions": [], "types": [], "const_generics": [], "trait_refs": [] }
                                }
                            },
                            "args": []
                        },
                        "dest": { "kind": { "Local": 0 }, "ty": i64_ty.clone() }
                    }
                }
            }));
        let rep = verify_llbc_native_clamp_json(&mixed_bad_str_sel, "demo", dummy_path).unwrap();
        assert!(
            !rep.llbc_verified,
            "Trait dispatch with undeclared string method selector must fail closed"
        );
        assert!(rep
            .rejected_calls
            .iter()
            .any(|r| r.contains("unresolvable method selector on trait")));

        // Three-state `item_meta.is_local` checks on `global_decls` and `fun_decls`:
        // 1) missing `is_local` on non-null global_decl -> fail closed
        let mut missing_gd_local = mixed_fndef.clone();
        missing_gd_local["translated"]["global_decls"][0]["item_meta"]
            .as_object_mut()
            .unwrap()
            .remove("is_local");
        let rep = verify_llbc_native_clamp_json(&missing_gd_local, "demo", dummy_path).unwrap();
        assert!(
            !rep.llbc_verified,
            "global_decl missing item_meta.is_local must fail closed"
        );
        assert!(rep
            .rejected_calls
            .iter()
            .any(|r| r.contains("global_decls[0]` is missing boolean `item_meta.is_local`")));

        // 2) non-bool `is_local: "true"` on non-null global_decl -> fail closed
        let mut str_gd_local = mixed_fndef.clone();
        str_gd_local["translated"]["global_decls"][0]["item_meta"]["is_local"] =
            serde_json::json!("true");
        let rep = verify_llbc_native_clamp_json(&str_gd_local, "demo", dummy_path).unwrap();
        assert!(
            !rep.llbc_verified,
            "global_decl with string item_meta.is_local must fail closed"
        );
        assert!(rep
            .rejected_calls
            .iter()
            .any(|r| r.contains("global_decls[0]` is missing boolean `item_meta.is_local`")));

        // 3) missing `is_local` on extra non-null fun_decl -> fail closed
        let mut missing_fd_local = make_clamp_llbc_fixture(i64_ty.clone(), "ok");
        missing_fd_local["translated"]["fun_decls"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "item_meta": { "name": [{"Ident": ["demo", 0]}, {"Ident": ["hidden_fn", 0]}] },
                "body": { "FnDef": { "kind": { "Fun": 1 } } }
            }));
        let rep = verify_llbc_native_clamp_json(&missing_fd_local, "demo", dummy_path).unwrap();
        assert!(
            !rep.llbc_verified,
            "fun_decl missing item_meta.is_local must fail closed"
        );
        assert!(rep
            .rejected_calls
            .iter()
            .any(|r| r.contains("fun_decls[2]` is missing boolean `item_meta.is_local`")));

        // 4) sparse `null` slots + explicit `is_local: false` external entries in both tables -> allowed
        let mut sparse_and_ext = make_clamp_llbc_fixture(i64_ty, "ok");
        sparse_and_ext["translated"]["fun_decls"]
            .as_array_mut()
            .unwrap()
            .push(Value::Null);
        sparse_and_ext["translated"]["global_decls"] = serde_json::json!([
            null,
            {
                "item_meta": { "name": [{"Ident": ["core", 0]}, {"Ident": ["EXT_CONST", 0]}], "is_local": false },
                "value": { "Constant": 0 }
            }
        ]);
        let rep = verify_llbc_native_clamp_json(&sparse_and_ext, "demo", dummy_path).unwrap();
        assert!(
            rep.llbc_verified,
            "sparse null slots and explicit is_local=false externals must not be falsely rejected: {:?}",
            rep.rejected_calls
        );
    }

    #[test]
    fn active_cfg_filter_evaluates_features_and_configured_cfgs_while_preserving_not_hax_detection()
    {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"cfg_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("src/lib.rs"),
            r#"
#[cfg(feature = "bonus")]
pub fn pick() -> u32 { 2 }

#[cfg(not(feature = "bonus"))]
pub fn pick() -> u32 { 1 }

#[cfg(my_mode)]
pub fn mode_only() -> u32 { 7 }

#[cfg(not(my_mode))]
pub fn mode_only() -> u32 { 0 }

#[cfg(not(hax))]
pub fn hidden_from_hax() -> u32 { 9 }
"#,
        )
        .unwrap();

        let filter =
            ActiveCfgFilter::from_resolved(&["bonus".to_string()], &["my_mode".to_string()]);
        let scan = scan_rust_crate_full_with_cfg(
            dir.path(),
            "cfg_demo",
            &CoverageConfig::default(),
            &filter,
        )
        .unwrap();
        assert_eq!(scan.all_fns["cfg_demo::pick"].line, 3);
        assert_eq!(scan.all_fns["cfg_demo::mode_only"].line, 9);
        // `#[cfg(not(hax))]` MUST remain visible so coverage catches `syn_only_unextracted`!
        assert!(scan.all_fns.contains_key("cfg_demo::hidden_from_hax"));
    }

    #[test]
    fn cfg_any_all_not_with_test_preserves_production_fn_and_unextracted_detection() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"cfg_combo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("src/lib.rs"),
            r#"
#[cfg(test)]
pub fn only_test() -> u32 { 0 }

#[cfg(all(feature = "bonus", test))]
pub fn bonus_and_test() -> u32 { 1 }

#[cfg(any(feature = "bonus", test))]
pub fn bonus_or_test() -> u32 { 2 }

#[cfg(any(feature = "bonus", test))]
#[cfg(not(hax))]
pub fn bonus_or_test_not_hax() -> u32 { 3 }

#[cfg(not(any(feature = "bonus", test)))]
pub fn neither_bonus_nor_test() -> u32 { 4 }

#[cfg(not(test))]
pub fn prod_only() -> u32 { 5 }
"#,
        )
        .unwrap();

        // When feature = "bonus" is active:
        let filter_on = ActiveCfgFilter::from_resolved(&["bonus".to_string()], &[]);
        let scan_on = scan_rust_crate_full_with_cfg(
            dir.path(),
            "cfg_combo",
            &CoverageConfig::default(),
            &filter_on,
        )
        .unwrap();
        assert!(!scan_on.all_fns.contains_key("cfg_combo::only_test"));
        assert!(!scan_on.all_fns.contains_key("cfg_combo::bonus_and_test"));
        assert!(scan_on.all_fns.contains_key("cfg_combo::bonus_or_test"));
        assert!(scan_on
            .all_fns
            .contains_key("cfg_combo::bonus_or_test_not_hax"));
        assert!(!scan_on
            .all_fns
            .contains_key("cfg_combo::neither_bonus_nor_test"));
        assert!(scan_on.all_fns.contains_key("cfg_combo::prod_only"));

        // Verify evaluate_obligation_coverage flags `bonus_or_test_not_hax` as syn_only_unextracted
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
name = "t_ok"
statement = "theorem t_ok : True"
[[obligations]]
function = "cfg_combo::bonus_or_test"
theorems = ["t_ok"]
[[obligations]]
function = "cfg_combo::prod_only"
theorems = ["t_ok"]
"#,
        )
        .unwrap();
        let contract = crate::contract::load_formal_contract(&contract_path).unwrap();
        let mut llbc_fns = BTreeMap::new();
        for name in ["cfg_combo::bonus_or_test", "cfg_combo::prod_only"] {
            llbc_fns.insert(
                name.to_string(),
                LlbcFunctionInfo {
                    path: name.to_string(),
                    rel_file: Some("src/lib.rs".to_string()),
                    line: Some(1),
                    col: Some(0),
                    direct_callees: BTreeSet::new(),
                    trait_path: None,
                    self_type_path: None,
                    synthetic_trait_impl: false,
                },
            );
        }
        let mut lean_consts = BTreeMap::new();
        lean_consts.insert(
            "cfg_combo::bonus_or_test".to_string(),
            "cfg_combo.bonus_or_test".to_string(),
        );
        lean_consts.insert(
            "cfg_combo::prod_only".to_string(),
            "cfg_combo.prod_only".to_string(),
        );
        let proved = BTreeSet::from(["t_ok".to_string()]);
        let elab = BTreeMap::from([(
            "t_ok".to_string(),
            BTreeSet::from([
                "cfg_combo.bonus_or_test".to_string(),
                "cfg_combo.prod_only".to_string(),
            ]),
        )]);
        let cov = evaluate_obligation_coverage(&CoverageEvalInput {
            contract: &contract,
            baseline_contract: None,
            syn_fns: &scan_on.filtered_fns,
            llbc_fns: &llbc_fns,
            llbc_path: None,
            skipped_derived_helper_impls: &[],
            lean_const_by_function: &lean_consts,
            proved_theorems: &proved,
            elaborated_type_constants: &elab,
        });
        assert!(!cov.passed);
        assert_eq!(cov.summary.syn_only_unextracted_functions, 1);
        assert!(cov
            .pending_obligations
            .iter()
            .any(|p| p.function == "cfg_combo::bonus_or_test_not_hax"));

        // When feature = "bonus" is NOT active:
        let filter_off = ActiveCfgFilter::from_resolved(&[], &[]);
        let scan_off = scan_rust_crate_full_with_cfg(
            dir.path(),
            "cfg_combo",
            &CoverageConfig::default(),
            &filter_off,
        )
        .unwrap();
        assert!(!scan_off.all_fns.contains_key("cfg_combo::bonus_or_test"));
        assert!(!scan_off
            .all_fns
            .contains_key("cfg_combo::bonus_or_test_not_hax"));
        assert!(scan_off
            .all_fns
            .contains_key("cfg_combo::neither_bonus_nor_test"));
        assert!(scan_off.all_fns.contains_key("cfg_combo::prod_only"));
    }

    #[test]
    fn multi_crate_native_clamp_audit_aggregates_deps_and_rejects_unauthorized_dep() {
        let dir = tempdir().unwrap();
        let i64_ty = serde_json::json!({ "Scalar": { "Integer": { "Signed": "I64" } } });
        let i32_ty = serde_json::json!({ "Scalar": { "Integer": { "Signed": "I32" } } });

        let write_llbc = |crate_dir: &Path, crate_ident: &str, mut val: Value| {
            val["translated"]["crate_name"] = serde_json::json!(crate_ident);
            let llbc_dir = crate_dir.join("proofs/lean/llbc");
            fs::create_dir_all(&llbc_dir).unwrap();
            fs::write(
                llbc_dir.join(format!("{crate_ident}.llbc")),
                serde_json::to_string(&val).unwrap(),
            )
            .unwrap();
        };

        // 1) Both sibling and consumer have valid static i64 clamp -> aggregated 2 verified calls
        let sib_ok = dir.path().join("sib_ok");
        let con_ok = dir.path().join("con_ok");
        write_llbc(
            &sib_ok,
            "sibling",
            make_clamp_llbc_fixture(i64_ty.clone(), "ok"),
        );
        write_llbc(
            &con_ok,
            "consumer",
            make_clamp_llbc_fixture(i64_ty.clone(), "ok"),
        );
        let merged = verify_llbc_native_clamp_calls_for_crates(&[
            ("sibling", sib_ok.as_path(), "sibling"),
            ("consumer", con_ok.as_path(), "consumer"),
        ])
        .unwrap();
        assert!(
            merged.llbc_verified,
            "multi-crate valid i64 clamps must pass: {:?}",
            merged.rejected_calls
        );
        assert_eq!(merged.verified_calls.len(), 2);
        assert_eq!(merged.verified_scalars, vec!["i64".to_string()]);

        // 2) Consumer has valid i64 clamp, but sibling has unauthorized i32 clamp -> rejected!
        let sib_bad = dir.path().join("sib_bad");
        write_llbc(&sib_bad, "sibling", make_clamp_llbc_fixture(i32_ty, "ok"));
        let bad_merged = verify_llbc_native_clamp_calls_for_crates(&[
            ("sibling", sib_bad.as_path(), "sibling"),
            ("consumer", con_ok.as_path(), "consumer"),
        ])
        .unwrap();
        assert!(
            !bad_merged.llbc_verified,
            "unauthorized clamp in workspace dep must fail closed even when consumer is valid"
        );
        assert!(bad_merged
            .rejected_calls
            .iter()
            .any(|r| r.contains("[crate sibling]")));
    }

    #[test]
    fn rejects_escaping_mod_path_attr_and_normalizes_workspace_llbc_file_table() {
        let dir = tempdir().unwrap();
        let outside = dir.path().join("outside.rs");
        fs::write(&outside, "pub fn leak() -> u32 { 1 }\n").unwrap();
        let crate_dir = dir.path().join("crate_a");
        fs::create_dir_all(crate_dir.join("src")).unwrap();
        fs::write(
            crate_dir.join("Cargo.toml"),
            "[package]\nname = \"crate_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            crate_dir.join("src/lib.rs"),
            "#[path = \"../../outside.rs\"]\nmod leak;\n",
        )
        .unwrap();
        let err = scan_rust_crate_full(&crate_dir, "crate_a", &CoverageConfig::default())
            .unwrap_err()
            .to_string();
        assert!(err.contains("escaping crate root"), "err={err}");

        let translated = serde_json::json!({
            "files": [
                { "id": 0, "name": { "Local": "crates/consumer/src/lib.rs" } },
                { "id": 1, "name": { "Local": "sibling/src/lib.rs" } }
            ]
        });
        let ft = parse_llbc_file_table_for_crate(&translated, "crates/consumer").unwrap();
        assert_eq!(ft.get(&0).map(String::as_str), Some("src/lib.rs"));
        assert_eq!(ft.get(&1).map(String::as_str), Some("sibling/src/lib.rs"));
    }

    #[test]
    fn resolves_non_mod_rs_inline_submodule_path_attr() {
        let dir = tempdir().unwrap();
        let crate_dir = dir.path().join("crate_non_modrs");
        fs::create_dir_all(crate_dir.join("src/b/inner")).unwrap();
        fs::write(
            crate_dir.join("Cargo.toml"),
            "[package]\nname = \"crate_non_modrs\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            crate_dir.join("src/lib.rs"),
            "pub mod b;\npub fn check() -> bool { b::inner::data::flag() }\n",
        )
        .unwrap();
        fs::write(
            crate_dir.join("src/b.rs"),
            "pub mod inner {\n    #[path = \"settings.inc\"]\n    pub mod data;\n}\n",
        )
        .unwrap();
        fs::write(
            crate_dir.join("src/b/inner/settings.inc"),
            "pub fn flag() -> bool { false }\n",
        )
        .unwrap();
        let scan = scan_rust_crate_full(&crate_dir, "crate_non_modrs", &CoverageConfig::default())
            .unwrap();
        assert!(
            scan.all_fns
                .contains_key("crate_non_modrs::b::inner::data::flag"),
            "missing non-mod.rs inline submodule function: {:?}",
            scan.all_fns.keys().collect::<Vec<_>>()
        );
    }

    #[test]
    fn cfg_attr_path_rejects_unknown_cfg_and_honors_known_false_or_true() {
        let dir = tempdir().unwrap();
        let crate_dir = dir.path().join("crate_cfg_attr_path");
        fs::create_dir_all(crate_dir.join("src")).unwrap();
        fs::write(
            crate_dir.join("Cargo.toml"),
            "[package]\nname = \"crate_cfg_attr_path\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            crate_dir.join("src/policy.rs"),
            "pub fn flag() -> bool { false }\n",
        )
        .unwrap();
        fs::write(
            crate_dir.join("src/real.rs"),
            "pub fn flag() -> bool { true }\n#[cfg(not(hax))]\npub fn hidden() -> u32 { 1 }\n",
        )
        .unwrap();

        // Unknown cfg `unix` on `#[cfg_attr(unix, path = "real.rs")]` must Fail-Close (never guess policy.rs)
        fs::write(
            crate_dir.join("src/lib.rs"),
            "#[cfg_attr(unix, path = \"real.rs\")]\npub mod policy;\n",
        )
        .unwrap();
        let err = scan_rust_crate_full_with_cfg(
            &crate_dir,
            "crate_cfg_attr_path",
            &CoverageConfig::default(),
            &ActiveCfgFilter::default(),
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("unevaluable cfg predicate"),
            "expected fail-closed unknown cfg_attr path error, got: {err}"
        );

        // Known False `any()` safely skips real.rs and reads default policy.rs
        fs::write(
            crate_dir.join("src/lib.rs"),
            "#[cfg_attr(any(), path = \"real.rs\")]\npub mod policy;\n",
        )
        .unwrap();
        let scan_false = scan_rust_crate_full_with_cfg(
            &crate_dir,
            "crate_cfg_attr_path",
            &CoverageConfig::default(),
            &ActiveCfgFilter::default(),
        )
        .unwrap();
        assert_eq!(
            scan_false.all_fns["crate_cfg_attr_path::policy::flag"].rel_file,
            "src/policy.rs"
        );
        assert!(!scan_false
            .all_fns
            .contains_key("crate_cfg_attr_path::policy::hidden"));

        // Known True `all()` reads real.rs and discovers both `flag` and `#[cfg(not(hax))] hidden`
        fs::write(
            crate_dir.join("src/lib.rs"),
            "#[cfg_attr(all(), path = \"real.rs\")]\npub mod policy;\n",
        )
        .unwrap();
        let scan_true = scan_rust_crate_full_with_cfg(
            &crate_dir,
            "crate_cfg_attr_path",
            &CoverageConfig::default(),
            &ActiveCfgFilter::default(),
        )
        .unwrap();
        assert_eq!(
            scan_true.all_fns["crate_cfg_attr_path::policy::flag"].rel_file,
            "src/real.rs"
        );
        assert!(scan_true
            .all_fns
            .contains_key("crate_cfg_attr_path::policy::hidden"));

        // Non-path cfg_attr under unknown cfg `unix` remains allowed
        fs::write(
            crate_dir.join("src/lib.rs"),
            "#[cfg_attr(unix, allow(dead_code))]\npub mod policy;\n",
        )
        .unwrap();
        let scan_non_path = scan_rust_crate_full_with_cfg(
            &crate_dir,
            "crate_cfg_attr_path",
            &CoverageConfig::default(),
            &ActiveCfgFilter::default(),
        )
        .unwrap();
        assert_eq!(
            scan_non_path.all_fns["crate_cfg_attr_path::policy::flag"].rel_file,
            "src/policy.rs"
        );
    }

    #[test]
    fn raw_ident_attrs_cfg_path_and_mod_names_are_normalized() {
        let dir = tempdir().unwrap();
        let crate_dir = dir.path().join("crate_raw_ident");
        fs::create_dir_all(crate_dir.join("src/mod")).unwrap();
        fs::write(
            crate_dir.join("Cargo.toml"),
            "[package]\nname = \"crate_raw_ident\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            crate_dir.join("src/policy.rs"),
            "pub fn flag() -> bool { false }\n",
        )
        .unwrap();
        fs::write(
            crate_dir.join("src/real.rs"),
            "pub fn flag() -> bool { true }\n#[r#cfg(r#not(r#hax))]\npub fn hidden() -> u32 { 1 }\n",
        )
        .unwrap();
        fs::write(
            crate_dir.join("src/type.rs"),
            "#[r#derive(r#Clone)]\npub struct r#struct;\npub fn r#match() -> u32 { 7 }\n\
             #[r#cfg(r#test)]\npub fn test_only() -> u32 { 0 }\n",
        )
        .unwrap();
        fs::write(
            crate_dir.join("src/mod/settings.inc"),
            "pub fn val() -> u32 { 1 }\n",
        )
        .unwrap();

        // 1) `#[cfg_attr(unix, r#path = "real.rs")]` must Fail-Close (unknown cfg)
        fs::write(
            crate_dir.join("src/lib.rs"),
            "#[cfg_attr(unix, r#path = \"real.rs\")]\npub mod policy;\n",
        )
        .unwrap();
        let err1 = scan_rust_crate_full_with_cfg(
            &crate_dir,
            "crate_raw_ident",
            &CoverageConfig::default(),
            &ActiveCfgFilter::default(),
        )
        .unwrap_err()
        .to_string();
        assert!(err1.contains("unevaluable cfg predicate"), "err1={err1}");

        // 2) `#[r#cfg_attr(unix, r#path = "real.rs")]` must Fail-Close (unknown cfg)
        fs::write(
            crate_dir.join("src/lib.rs"),
            "#[r#cfg_attr(unix, r#path = \"real.rs\")]\npub mod policy;\n",
        )
        .unwrap();
        let err2 = scan_rust_crate_full_with_cfg(
            &crate_dir,
            "crate_raw_ident",
            &CoverageConfig::default(),
            &ActiveCfgFilter::default(),
        )
        .unwrap_err()
        .to_string();
        assert!(err2.contains("unevaluable cfg predicate"), "err2={err2}");

        // 3) Multi-segment/qualified `#[foo::path = "real.rs"]` must Fail-Close
        fs::write(
            crate_dir.join("src/lib.rs"),
            "#[foo::path = \"real.rs\"]\npub mod policy;\n",
        )
        .unwrap();
        let err3 = scan_rust_crate_full_with_cfg(
            &crate_dir,
            "crate_raw_ident",
            &CoverageConfig::default(),
            &ActiveCfgFilter::default(),
        )
        .unwrap_err()
        .to_string();
        assert!(
            err3.contains("multi-segment or qualified path/cfg_attr"),
            "err3={err3}"
        );

        // 4) Known `r#any()` skips `real.rs` and reads default `policy.rs`, while `mod r#type;`
        //    and `mod r#mod { #[r#path = "settings.inc"] pub mod data; }` resolve cleanly without `r#`.
        fs::write(
            crate_dir.join("src/lib.rs"),
            "#[r#cfg_attr(r#any(), r#path = \"real.rs\")]\npub mod policy;\n\
             pub mod r#type;\n\
             pub mod r#mod {\n\
                 #[r#path = \"settings.inc\"]\n\
                 pub mod data;\n\
             }\n",
        )
        .unwrap();
        let scan_any = scan_rust_crate_full_with_cfg(
            &crate_dir,
            "crate_raw_ident",
            &CoverageConfig::default(),
            &ActiveCfgFilter::default(),
        )
        .unwrap();
        assert_eq!(
            scan_any.all_fns["crate_raw_ident::policy::flag"].rel_file,
            "src/policy.rs"
        );
        assert!(!scan_any
            .all_fns
            .contains_key("crate_raw_ident::policy::hidden"));
        assert!(scan_any
            .all_fns
            .contains_key("crate_raw_ident::type::match"));
        assert!(!scan_any
            .all_fns
            .contains_key("crate_raw_ident::type::test_only"));
        assert!(scan_any
            .all_fns
            .contains_key("crate_raw_ident::mod::data::val"));
        assert!(scan_any
            .derive_sites
            .iter()
            .any(|d| d.target_type_path == "crate_raw_ident::type::struct"
                && d.derived_traits.contains("Clone")));

        // 5) Known `r#all()` activates `r#path = "real.rs"` and discovers `hidden`
        fs::write(
            crate_dir.join("src/lib.rs"),
            "#[r#cfg_attr(r#all(), r#path = \"real.rs\")]\npub mod policy;\n",
        )
        .unwrap();
        let scan_all = scan_rust_crate_full_with_cfg(
            &crate_dir,
            "crate_raw_ident",
            &CoverageConfig::default(),
            &ActiveCfgFilter::default(),
        )
        .unwrap();
        assert_eq!(
            scan_all.all_fns["crate_raw_ident::policy::flag"].rel_file,
            "src/real.rs"
        );
        assert!(scan_all
            .all_fns
            .contains_key("crate_raw_ident::policy::hidden"));
    }
}
