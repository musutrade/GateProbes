use crate::config::ResolvedVerifyConfig;
use crate::diagnostics::{detect_external_template_axioms, StructuredDiagnostic};
use crate::process::{run_with_timeout, CommandOutput};
use crate::runtime::{
    lean_sysroot_from_bin, run_in_readonly_runtime_sandbox, sha256_bytes, RuntimeBundleInspection,
    RuntimeProfile, SandboxSpec,
};
use crate::toolchain::ResolvedToolchain;
use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

pub const DEFAULT_PRELUDE: &str = "\
import Std
abbrev Std.U8 := UInt8
abbrev Std.U16 := UInt16
abbrev Std.U32 := UInt32
abbrev Std.U64 := UInt64
abbrev Std.Usize := USize
abbrev Std.I8 := Int8
abbrev Std.I16 := Int16
abbrev Std.I32 := Int32
abbrev Std.I64 := Int64
abbrev Std.Isize := ISize
abbrev RustM := Except Unit
def ok {α : Type} (x : α) : RustM α := .ok x
";

const SKIP_DIRS: &[&str] = &["target", ".git", "node_modules"];

#[derive(Debug)]
pub struct IsolatedCrate {
    pub _temp: TempDir,
    pub crate_dir: PathBuf,
    pub crate_name: String,
    pub target_dir: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedLeanDecl {
    pub lean_fqn: String,
    pub module_name: String,
    pub rust_doc_path: Option<String>,
    pub source_file: Option<String>,
    pub source_line: Option<usize>,
    pub source_col: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct AssembledExtraction {
    pub modules: Vec<String>,
    pub external_imports: Vec<String>,
    pub body: String,
    pub declarations: Vec<ExtractedLeanDecl>,
}

#[derive(Debug)]
pub struct HaxExtractOnly {
    pub extract_output: CommandOutput,
    pub crate_namespace: String,
    pub extracted_lean: Option<String>,
    pub external_imports: Vec<String>,
    pub extracted_decls: Vec<ExtractedLeanDecl>,
    pub assembly_error: Option<String>,
    pub external_def_diagnostics: Vec<StructuredDiagnostic>,
    pub rust_sources_sha256: BTreeMap<String, String>,
}

#[derive(Debug)]
pub struct ExtractionResult {
    pub extract_output: CommandOutput,
    pub lean_output: Option<CommandOutput>,
    pub crate_namespace: String,
    pub extracted_lean: Option<String>,
    pub external_imports: Vec<String>,
    pub extracted_decls: Vec<ExtractedLeanDecl>,
    pub model_lean: Option<String>,
    pub assembly_error: Option<String>,
    pub external_def_diagnostics: Vec<StructuredDiagnostic>,
    pub rust_sources_sha256: BTreeMap<String, String>,
}

pub fn prepare_isolated_crate(
    manifest_path: &Path,
    package: Option<&str>,
) -> Result<IsolatedCrate> {
    let canonical_manifest = fs::canonicalize(manifest_path)
        .with_context(|| format!("manifest not found: {}", manifest_path.display()))?;
    let raw = fs::read_to_string(&canonical_manifest)
        .with_context(|| format!("failed to read {}", canonical_manifest.display()))?;
    let parsed: toml::Value = toml::from_str(&raw)
        .with_context(|| format!("invalid Cargo.toml at {}", canonical_manifest.display()))?;

    let (target_manifest, crate_name) =
        resolve_target_manifest(&canonical_manifest, &parsed, package)?;
    let target_raw = fs::read_to_string(&target_manifest)?;
    let target_dir_src = target_manifest
        .parent()
        .context("target manifest has no parent")?;

    let temp = tempfile::Builder::new()
        .prefix("hg-rust-lean-")
        .tempdir()
        .context("failed to create isolated temp directory")?;
    let target_dir = temp.path().join("target");

    let needs_ws = uses_workspace_inheritance(&target_raw) || has_parent_path_dep(&target_raw);
    let copied_crate_dir = if needs_ws {
        copy_minimal_workspace(target_dir_src, temp.path())?
    } else {
        copy_crate_dir(target_dir_src, temp.path())?;
        temp.path().to_path_buf()
    };

    Ok(IsolatedCrate {
        _temp: temp,
        crate_dir: copied_crate_dir,
        crate_name,
        target_dir,
    })
}

fn resolve_target_manifest(
    manifest_path: &Path,
    parsed: &toml::Value,
    package: Option<&str>,
) -> Result<(PathBuf, String)> {
    if let Some(name) = parsed
        .get("package")
        .and_then(|p| p.get("name"))
        .and_then(toml::Value::as_str)
    {
        if let Some(wanted) = package {
            if wanted != name {
                bail!("manifest package `{name}` does not match requested package `{wanted}`");
            }
        }
        return Ok((manifest_path.to_path_buf(), name.to_string()));
    }
    let Some(members) = parsed
        .get("workspace")
        .and_then(|w| w.get("members"))
        .and_then(toml::Value::as_array)
    else {
        bail!("Cargo.toml has neither [package] nor [workspace].members");
    };
    let wanted = package.context("workspace manifest requires --package / crate.package")?;
    let root = manifest_path.parent().context("manifest has no parent")?;
    find_workspace_member(root, members, wanted)
}

fn find_workspace_member(
    ws_root: &Path,
    members: &[toml::Value],
    wanted: &str,
) -> Result<(PathBuf, String)> {
    for member in members {
        let Some(rel) = member.as_str() else {
            continue;
        };
        let candidate = ws_root.join(rel).join("Cargo.toml");
        if !candidate.is_file() {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&candidate) else {
            continue;
        };
        let Ok(val) = toml::from_str::<toml::Value>(&raw) else {
            continue;
        };
        let pkg_name = val
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(toml::Value::as_str);
        if pkg_name == Some(wanted) {
            return Ok((candidate, wanted.to_string()));
        }
    }
    bail!("package `{wanted}` not found in workspace members")
}

fn uses_workspace_inheritance(manifest_raw: &str) -> bool {
    manifest_raw.contains(".workspace = true")
        || manifest_raw.contains(".workspace=true")
        || manifest_raw.contains("workspace = true")
}

fn has_parent_path_dep(manifest_raw: &str) -> bool {
    manifest_raw.contains("path = \"..") || manifest_raw.contains("path=\"..")
}

fn copy_minimal_workspace(crate_src: &Path, dest_root: &Path) -> Result<PathBuf> {
    let Some(ws_root) = find_enclosing_workspace(crate_src) else {
        copy_crate_dir(crate_src, dest_root)?;
        return Ok(dest_root.to_path_buf());
    };
    let rel_crate = crate_src
        .strip_prefix(&ws_root)
        .context("crate is not inside workspace root")?;
    let copied_crate = dest_root.join(rel_crate);
    copy_crate_dir(crate_src, &copied_crate)?;
    copy_workspace_root_files(&ws_root, dest_root, rel_crate)?;
    Ok(copied_crate)
}

fn find_enclosing_workspace(start: &Path) -> Option<PathBuf> {
    let mut cur = start.parent();
    while let Some(dir) = cur {
        let manifest = dir.join("Cargo.toml");
        if manifest.is_file() {
            if let Ok(raw) = fs::read_to_string(&manifest) {
                if raw.contains("[workspace]") {
                    return Some(dir.to_path_buf());
                }
            }
        }
        cur = dir.parent();
    }
    None
}

fn copy_workspace_root_files(ws_root: &Path, dest_root: &Path, rel_crate: &Path) -> Result<()> {
    let ws_toml = fs::read_to_string(ws_root.join("Cargo.toml"))?;
    let mut parsed: toml::Value = toml::from_str(&ws_toml)?;
    if let Some(ws) = parsed
        .get_mut("workspace")
        .and_then(toml::Value::as_table_mut)
    {
        let member = rel_crate.to_string_lossy().replace('\\', "/");
        ws.insert(
            "members".to_string(),
            toml::Value::Array(vec![toml::Value::String(member)]),
        );
        ws.remove("default-members");
        ws.remove("exclude");
    }
    fs::write(
        dest_root.join("Cargo.toml"),
        toml::to_string_pretty(&parsed)?,
    )?;
    for optional in ["Cargo.lock", "rust-toolchain.toml", "rust-toolchain"] {
        let src = ws_root.join(optional);
        if src.is_file() {
            fs::copy(&src, dest_root.join(optional))?;
        }
    }
    Ok(())
}

fn copy_crate_dir(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src).with_context(|| format!("read_dir {}", src.display()))? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let src_path = entry.path();
        let dst_path = dst.join(&name);

        if entry.file_type()?.is_dir() {
            if should_skip_dir(&name_str, &src_path) {
                continue;
            }
            copy_crate_dir(&src_path, &dst_path)?;
        } else if entry.file_type()?.is_file() {
            fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

fn should_skip_dir(name: &str, full_path: &Path) -> bool {
    if SKIP_DIRS.contains(&name) {
        return true;
    }
    if name == "reports"
        && full_path.parent().and_then(|p| p.file_name()) == Some(".harness-gate".as_ref())
    {
        return true;
    }
    name == "lean" && full_path.parent().and_then(|p| p.file_name()) == Some("proofs".as_ref())
}

pub fn run_hax_extraction(
    isolated: &IsolatedCrate,
    cfg: &ResolvedVerifyConfig,
    toolchain: &ResolvedToolchain,
) -> Result<HaxExtractOnly> {
    let cargo = toolchain
        .cargo
        .as_deref()
        .context("`cargo` executable not found")?;

    let mut run_env = toolchain.env.clone();
    run_env.insert(
        "CARGO_TARGET_DIR".to_string(),
        isolated.target_dir.to_string_lossy().into_owned(),
    );
    run_env.insert("CARGO_NET_OFFLINE".to_string(), "true".to_string());

    let hax_args = build_hax_args(cfg);
    let extract_output = run_with_timeout(
        cargo,
        &hax_args,
        Some(&isolated.crate_dir),
        &run_env,
        cfg.hax_timeout_secs,
    )?;

    let rust_sources_sha256 = collect_rust_sources_sha256(&isolated.crate_dir);
    let crate_ns = isolated.crate_name.replace('-', "_");
    if extract_output.timed_out || extract_output.exit_code != 0 {
        return Ok(HaxExtractOnly {
            extract_output,
            crate_namespace: crate_ns,
            extracted_lean: None,
            external_imports: Vec::new(),
            extracted_decls: Vec::new(),
            assembly_error: None,
            external_def_diagnostics: Vec::new(),
            rust_sources_sha256,
        });
    }

    match read_and_clean_extraction(&isolated.crate_dir, &crate_ns, cfg) {
        Ok((assembled, external_diags)) => {
            if !external_diags.is_empty() {
                let msg = external_diags
                    .iter()
                    .map(|d| d.message.as_str())
                    .collect::<Vec<_>>()
                    .join("; ");
                return Ok(HaxExtractOnly {
                    extract_output,
                    crate_namespace: crate_ns,
                    extracted_lean: None,
                    external_imports: Vec::new(),
                    extracted_decls: Vec::new(),
                    assembly_error: Some(msg),
                    external_def_diagnostics: external_diags,
                    rust_sources_sha256,
                });
            }
            Ok(HaxExtractOnly {
                extract_output,
                crate_namespace: crate_ns,
                extracted_lean: Some(assembled.body),
                external_imports: assembled.external_imports,
                extracted_decls: assembled.declarations,
                assembly_error: None,
                external_def_diagnostics: Vec::new(),
                rust_sources_sha256,
            })
        }
        Err(err) => Ok(HaxExtractOnly {
            extract_output,
            crate_namespace: crate_ns,
            extracted_lean: None,
            external_imports: Vec::new(),
            extracted_decls: Vec::new(),
            assembly_error: Some(err.to_string()),
            external_def_diagnostics: Vec::new(),
            rust_sources_sha256,
        }),
    }
}

pub fn collect_rust_sources_sha256(crate_dir: &Path) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    collect_rs_files_rec(crate_dir, crate_dir, &mut map);
    map
}

fn collect_rs_files_rec(root: &Path, cur: &Path, out: &mut BTreeMap<String, String>) {
    let Ok(entries) = fs::read_dir(cur) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if path.is_dir() {
            if SKIP_DIRS.contains(&name_str.as_ref()) || name_str == "proofs" {
                continue;
            }
            collect_rs_files_rec(root, &path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            if let Ok(bytes) = fs::read(&path) {
                let rel = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel, sha256_bytes(&bytes));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn run_extraction_and_lean(
    isolated: &IsolatedCrate,
    cfg: &ResolvedVerifyConfig,
    toolchain: &ResolvedToolchain,
    runtime_inspection: &RuntimeBundleInspection,
    prelude_text: &str,
    helper_texts: &[String],
    spec_texts: &[String],
) -> Result<ExtractionResult> {
    let lean = toolchain
        .lean
        .as_deref()
        .context("`lean` executable not found")?;
    let extracted = run_hax_extraction(isolated, cfg, toolchain)?;
    let Some(extracted_body) = extracted.extracted_lean else {
        return Ok(ExtractionResult {
            extract_output: extracted.extract_output,
            lean_output: None,
            crate_namespace: extracted.crate_namespace,
            extracted_lean: None,
            external_imports: Vec::new(),
            extracted_decls: Vec::new(),
            model_lean: None,
            assembly_error: extracted.assembly_error,
            external_def_diagnostics: extracted.external_def_diagnostics,
            rust_sources_sha256: extracted.rust_sources_sha256,
        });
    };

    let helper_refs: Vec<&str> = helper_texts.iter().map(String::as_str).collect();
    let model = assemble_model_lean_with_imports(
        prelude_text,
        &extracted.crate_namespace,
        &extracted_body,
        &extracted.external_imports,
        cfg.runtime.profile,
        &helper_refs,
    );
    let mut parts = vec![model.trim_end().to_string()];
    for spec in spec_texts {
        let trimmed = spec.trim();
        if !trimmed.is_empty() {
            parts.push(trimmed.to_string());
        }
    }
    let combined = format!("{}\n", parts.join("\n\n"));

    let verify_file = isolated.crate_dir.join("Verify.lean");
    fs::write(&verify_file, &combined)?;

    let lean_output = if cfg.runtime.profile == RuntimeProfile::AeneasCore {
        let bwrap = toolchain.bwrap.as_deref().context(
            "`bwrap` executable required to mount frozen `aeneas_core` runtime read-only",
        )?;
        let rt_root = runtime_inspection
            .bundle_root
            .as_deref()
            .context("verified `aeneas_core` runtime bundle root missing")?;
        let sysroot = lean_sysroot_from_bin(lean)?;
        let spec = SandboxSpec {
            bwrap,
            lean_sysroot: &sysroot,
            runtime_root: Some(rt_root),
            runtime_lib_rel: runtime_inspection.runtime_lib_rel.as_deref(),
            work_dir: &isolated.crate_dir,
            extra_lean_paths: &[],
            timeout_secs: cfg.lean_timeout_secs,
        };
        let lean_args = vec!["Verify.lean".to_string()];
        run_in_readonly_runtime_sandbox(&spec, lean, &lean_args, None)?
    } else {
        let mut run_env = toolchain.env.clone();
        run_env.insert(
            "CARGO_TARGET_DIR".to_string(),
            isolated.target_dir.to_string_lossy().into_owned(),
        );
        let lean_args = vec![verify_file.to_string_lossy().into_owned()];
        run_with_timeout(
            lean,
            &lean_args,
            Some(&isolated.crate_dir),
            &run_env,
            cfg.lean_timeout_secs,
        )?
    };

    Ok(ExtractionResult {
        extract_output: extracted.extract_output,
        lean_output: Some(lean_output),
        crate_namespace: extracted.crate_namespace,
        extracted_lean: Some(extracted_body),
        external_imports: extracted.external_imports,
        extracted_decls: extracted.extracted_decls,
        model_lean: Some(model),
        assembly_error: None,
        external_def_diagnostics: extracted.external_def_diagnostics,
        rust_sources_sha256: extracted.rust_sources_sha256,
    })
}

fn build_hax_args(cfg: &ResolvedVerifyConfig) -> Vec<String> {
    let mut args = vec![
        "--offline".to_string(),
        "hax".to_string(),
        "into".to_string(),
    ];
    if let Some(ns) = &cfg.include_namespaces {
        args.push("-i".to_string());
        args.push(ns.clone());
    }
    args.push("lean".to_string());
    if let Some(charon) = &cfg.charon_args {
        args.push(format!("--charon-args={charon}"));
    }
    if let Some(aeneas) = &cfg.aeneas_args {
        args.push(format!("--aeneas-args={aeneas}"));
    }
    args
}

const EXTERNAL_RUNTIME_ROOTS: &[&str] = &[
    "Std",
    "Init",
    "Lean",
    "Aeneas",
    "CoreModels",
    "Hax",
    "Mathlib",
    "Batteries",
    "Aesop",
    "Qq",
    "Plausible",
    "ImportGraph",
    "ProofWidgets",
    "Cli",
];

const AENEAS_PRELUDE_OPEN_LINES: &[&str] = &[
    "open CoreModels Aeneas",
    "open Aeneas.Std hiding namespace core alloc",
    "open RustM ControlFlow Error",
    "open Std.Do",
];

const STANDARD_CORE_DERIVE_INST_PREFIXES: &[&str] = &[
    "CoreCloneClone",
    "CoreMarkerCopy",
    "CoreCmpPartialEq",
    "CoreCmpEq",
    "CoreMarkerStructuralPartialEq",
    "CoreCmpPartialOrd",
    "CoreCmpOrd",
    "CoreDefaultDefault",
    "CoreFmtDebug",
    "CoreHashHash",
    "Serde",
    "Serde_core",
];

const MODULE_MARKER_PREFIX: &str = "-- [gp-module:";

fn read_and_clean_extraction(
    crate_dir: &Path,
    crate_ns: &str,
    cfg: &ResolvedVerifyConfig,
) -> Result<(AssembledExtraction, Vec<StructuredDiagnostic>)> {
    let lean_root = crate_dir.join("proofs").join("lean");
    assemble_extraction_from_lean_root(
        &lean_root,
        crate_ns,
        cfg.runtime.profile,
        cfg.keep_trait_impls,
        &cfg.extract_defs,
    )
}

/// Discover, validate, topologically order, and assemble all extracted Lean modules under
/// `lean_root` (`proofs/lean/`), preserving real `import`/`open`/`namespace` scopes and failing
/// closed on multiple candidate extraction dirs, missing dependency modules, cyclic imports,
/// unproved `FunsExternal*` templates, or ambiguous duplicate declarations.
pub fn assemble_extraction_from_lean_root(
    lean_root: &Path,
    _crate_ns: &str,
    profile: RuntimeProfile,
    keep_trait_impls: bool,
    only_defs: &[String],
) -> Result<(AssembledExtraction, Vec<StructuredDiagnostic>)> {
    let (_pkg_name, extraction_dir) = resolve_unique_extraction_dir(lean_root)?;
    let external_diags = detect_external_template_axioms(&extraction_dir);
    if !external_diags.is_empty() {
        return Ok((
            AssembledExtraction {
                modules: Vec::new(),
                external_imports: Vec::new(),
                body: String::new(),
                declarations: Vec::new(),
            },
            external_diags,
        ));
    }

    let raw_modules = discover_and_parse_modules(lean_root, &extraction_dir)?;
    let ordered_names = topo_sort_modules(&raw_modules)?;
    let assembled = render_ordered_modules(
        &ordered_names,
        &raw_modules,
        profile,
        keep_trait_impls,
        only_defs,
    )?;
    if assembled.declarations.is_empty() {
        bail!("extracted Lean modules produced zero usable declarations");
    }
    Ok((assembled, Vec::new()))
}

fn resolve_unique_extraction_dir(lean_root: &Path) -> Result<(String, PathBuf)> {
    let entries = fs::read_dir(lean_root)
        .with_context(|| format!("cargo-hax did not generate {}", lean_root.display()))?;
    let mut candidates: Vec<(String, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "Extraction" && dir_has_non_template_lean(&path) {
            candidates.push((String::new(), path));
            continue;
        }
        let ext = path.join("Extraction");
        if ext.is_dir() && dir_has_non_template_lean(&ext) {
            candidates.push((name, ext));
        }
    }
    candidates.sort_by(|a, b| a.1.cmp(&b.1));
    match candidates.len() {
        0 => bail!(
            "cargo-hax did not generate proofs/lean/<Crate>/Extraction/ under {}",
            lean_root.display()
        ),
        1 => Ok(candidates.remove(0)),
        n => {
            let dirs: Vec<String> = candidates
                .iter()
                .map(|(_, p)| p.display().to_string())
                .collect();
            bail!(
                "ambiguous cargo-hax extraction output: found {n} candidate Extraction/ directories ({}); refusing to pick one blindly",
                dirs.join(", ")
            )
        }
    }
}

fn dir_has_non_template_lean(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() && dir_has_non_template_lean(&path) {
            return true;
        }
        if is_non_template_lean_file(&path) {
            return true;
        }
    }
    false
}

fn is_non_template_lean_file(path: &Path) -> bool {
    if !path.is_file() || path.extension().and_then(|e| e.to_str()) != Some("lean") {
        return false;
    }
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    !stem.ends_with("_Template")
}

#[derive(Debug, Clone)]
struct ParsedLeanModule {
    name: String,
    external_imports: Vec<String>,
    local_imports: Vec<String>,
    noncomputable_section: bool,
    header_directives: Vec<String>,
    items: Vec<ModuleItem>,
}

#[derive(Debug, Clone)]
enum ModuleItem {
    Directive(String),
    ScopeLine(String),
    Decl {
        text: String,
        short_name: Option<String>,
        fqn: Option<String>,
        rust_doc_path: Option<String>,
        source_file: Option<String>,
        source_line: Option<usize>,
        source_col: Option<usize>,
        is_impl_def: bool,
    },
}

fn discover_and_parse_modules(
    lean_root: &Path,
    extraction_dir: &Path,
) -> Result<BTreeMap<String, ParsedLeanModule>> {
    let mut initial_files = Vec::new();
    collect_lean_files_rec(extraction_dir, &mut initial_files);
    initial_files.sort();
    if initial_files.is_empty() {
        bail!(
            "no `.lean` module files found in {}",
            extraction_dir.display()
        );
    }

    let mut queue: Vec<(String, PathBuf)> = initial_files
        .into_iter()
        .map(|p| (lean_module_name_from_path(lean_root, &p), p))
        .collect();
    let mut parsed_map: BTreeMap<String, ParsedLeanModule> = BTreeMap::new();

    while let Some((mod_name, path)) = queue.pop() {
        if parsed_map.contains_key(&mod_name) {
            continue;
        }
        let raw = fs::read_to_string(&path)
            .with_context(|| format!("failed to read extracted Lean module {}", path.display()))?;
        let parsed = parse_lean_module(&mod_name, &raw)?;
        for dep in &parsed.local_imports {
            if parsed_map.contains_key(dep) {
                continue;
            }
            let dep_path = lean_path_from_module_name(lean_root, dep);
            if !dep_path.is_file() {
                bail!(
                    "missing dependency module `{dep}` imported by `{mod_name}` (expected {})",
                    dep_path.display()
                );
            }
            queue.push((dep.clone(), dep_path));
        }
        parsed_map.insert(mod_name, parsed);
    }

    Ok(parsed_map)
}

fn collect_lean_files_rec(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_lean_files_rec(&path, out);
        } else if is_non_template_lean_file(&path) {
            out.push(path);
        }
    }
}

fn lean_module_name_from_path(lean_root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(lean_root).unwrap_or(path);
    let no_ext = rel.with_extension("");
    no_ext
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join(".")
}

fn lean_path_from_module_name(lean_root: &Path, mod_name: &str) -> PathBuf {
    let mut p = lean_root.to_path_buf();
    let parts: Vec<&str> = mod_name.split('.').collect();
    for (idx, seg) in parts.iter().enumerate() {
        if idx + 1 == parts.len() {
            p.push(format!("{seg}.lean"));
        } else {
            p.push(seg);
        }
    }
    p
}

fn is_external_runtime_import(mod_name: &str) -> bool {
    let root = mod_name.split('.').next().unwrap_or("");
    EXTERNAL_RUNTIME_ROOTS.contains(&root)
}

fn topo_sort_modules(modules: &BTreeMap<String, ParsedLeanModule>) -> Result<Vec<String>> {
    let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, m) in modules {
        in_degree.entry(name.clone()).or_insert(0);
        for dep in &m.local_imports {
            if modules.contains_key(dep) {
                *in_degree.entry(name.clone()).or_insert(0) += 1;
                dependents
                    .entry(dep.clone())
                    .or_default()
                    .push(name.clone());
            }
        }
    }

    let mut ready: BTreeSet<String> = in_degree
        .iter()
        .filter(|&(_, &deg)| deg == 0)
        .map(|(k, _)| k.clone())
        .collect();
    let mut ordered = Vec::with_capacity(modules.len());

    while let Some(next) = ready.pop_first() {
        ordered.push(next.clone());
        if let Some(children) = dependents.get(&next) {
            for child in children {
                if let Some(deg) = in_degree.get_mut(child) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        ready.insert(child.clone());
                    }
                }
            }
        }
    }

    if ordered.len() != modules.len() {
        let stuck: Vec<String> = in_degree
            .into_iter()
            .filter_map(|(k, deg)| (deg > 0).then_some(k))
            .collect();
        bail!(
            "cyclic Lean module dependency detected involving: {}",
            stuck.join(", ")
        );
    }
    Ok(ordered)
}

#[derive(Debug, Clone)]
enum ScopeFrame {
    Namespace(Vec<String>),
    Section(Option<String>),
}

struct ModuleParseState {
    module_name: String,
    external_imports: Vec<String>,
    local_imports: Vec<String>,
    noncomputable_section: bool,
    header_directives: Vec<String>,
    items: Vec<ModuleItem>,
    scope_stack: Vec<ScopeFrame>,
    in_mutual: bool,
    seen_body_item: bool,
    pending_prefix: Vec<String>,
    active_decl: Option<ActiveDecl>,
    block_comment_depth: usize,
}

struct ActiveDecl {
    lines: Vec<String>,
    ns_prefix: Vec<String>,
}

impl ModuleParseState {
    fn new(module_name: &str) -> Self {
        Self {
            module_name: module_name.to_string(),
            external_imports: Vec::new(),
            local_imports: Vec::new(),
            noncomputable_section: false,
            header_directives: Vec::new(),
            items: Vec::new(),
            scope_stack: Vec::new(),
            in_mutual: false,
            seen_body_item: false,
            pending_prefix: Vec::new(),
            active_decl: None,
            block_comment_depth: 0,
        }
    }

    fn active_ns_prefix(&self) -> Vec<String> {
        let mut out = Vec::new();
        for frame in &self.scope_stack {
            if let ScopeFrame::Namespace(parts) = frame {
                out.extend(parts.iter().cloned());
            }
        }
        out
    }

    fn flush_active_decl(&mut self) {
        let Some(mut decl) = self.active_decl.take() else {
            return;
        };
        while decl
            .lines
            .last()
            .map(|l| l.trim().is_empty())
            .unwrap_or(false)
        {
            decl.lines.pop();
        }
        let text = decl.lines.join("\n");
        if text.trim().is_empty() {
            return;
        }
        let item = build_decl_item(text, &decl.ns_prefix);
        self.items.push(item);
    }
}

fn parse_lean_module(module_name: &str, source: &str) -> Result<ParsedLeanModule> {
    let mut st = ModuleParseState::new(module_name);
    for line in source.lines() {
        process_lean_line(&mut st, line)?;
    }
    st.flush_active_decl();
    if st.block_comment_depth > 0 {
        bail!("unterminated block comment `/-` in module `{module_name}`");
    }
    if !st.scope_stack.is_empty() {
        bail!(
            "unclosed namespace/section scope in module `{module_name}` ({} open frame(s))",
            st.scope_stack.len()
        );
    }
    Ok(ParsedLeanModule {
        name: st.module_name,
        external_imports: st.external_imports,
        local_imports: st.local_imports,
        noncomputable_section: st.noncomputable_section,
        header_directives: st.header_directives,
        items: st.items,
    })
}

fn process_lean_line(st: &mut ModuleParseState, line: &str) -> Result<()> {
    let was_in_comment = st.block_comment_depth > 0;
    let delta_after = update_block_comment_depth(line, st.block_comment_depth);
    let trimmed = line.trim();

    if was_in_comment {
        append_comment_continuation(st, line);
        st.block_comment_depth = delta_after;
        return Ok(());
    }

    let col0 = !line.starts_with([' ', '\t']);
    if col0 && handle_col0_header_or_import(st, trimmed) {
        st.block_comment_depth = delta_after;
        return Ok(());
    }

    if col0 && is_doc_or_attr_start(trimmed) {
        if !st.in_mutual {
            st.flush_active_decl();
        }
        if st.in_mutual {
            append_to_active_or_pending(st, line);
        } else {
            st.pending_prefix.push(line.to_string());
        }
        st.block_comment_depth = delta_after;
        return Ok(());
    }

    if col0 && trimmed.starts_with("--") {
        handle_col0_line_comment(st, line);
        st.block_comment_depth = delta_after;
        return Ok(());
    }

    if col0 && !st.in_mutual {
        if let Some(handled) = try_handle_col0_scope_or_directive(st, line, trimmed)? {
            if handled {
                st.block_comment_depth = delta_after;
                return Ok(());
            }
        }
    }

    handle_decl_or_body_line(st, line, trimmed, col0);
    st.block_comment_depth = delta_after;
    Ok(())
}

fn append_comment_continuation(st: &mut ModuleParseState, line: &str) {
    if let Some(ref mut decl) = st.active_decl {
        decl.lines.push(line.to_string());
    } else if !st.pending_prefix.is_empty() {
        st.pending_prefix.push(line.to_string());
    }
}

fn append_to_active_or_pending(st: &mut ModuleParseState, line: &str) {
    if let Some(ref mut decl) = st.active_decl {
        decl.lines.push(line.to_string());
    } else {
        st.pending_prefix.push(line.to_string());
    }
}

fn handle_col0_header_or_import(st: &mut ModuleParseState, trimmed: &str) -> bool {
    if !st.seen_body_item
        && (trimmed == "module"
            || trimmed == "@[expose] public section"
            || trimmed == "public section")
    {
        return true;
    }
    if let Some(imp) = parse_import_line(trimmed) {
        if is_external_runtime_import(&imp) {
            if !st.external_imports.contains(&imp) {
                st.external_imports.push(imp);
            }
        } else if !st.local_imports.contains(&imp) {
            st.local_imports.push(imp);
        }
        return true;
    }
    if !st.seen_body_item && trimmed == "noncomputable section" {
        st.noncomputable_section = true;
        return true;
    }
    false
}

fn parse_import_line(trimmed: &str) -> Option<String> {
    let rest = trimmed
        .strip_prefix("public import ")
        .or_else(|| trimmed.strip_prefix("private import "))
        .or_else(|| trimmed.strip_prefix("import "))?;
    let mod_name = rest.split_whitespace().next()?;
    (!mod_name.is_empty()).then(|| mod_name.to_string())
}

fn is_doc_or_attr_start(trimmed: &str) -> bool {
    trimmed.starts_with("/--") || trimmed.starts_with("/-") || trimmed.starts_with("@[")
}

fn handle_col0_line_comment(st: &mut ModuleParseState, line: &str) {
    if let Some(ref mut decl) = st.active_decl {
        decl.lines.push(line.to_string());
    }
}

fn try_handle_col0_scope_or_directive(
    st: &mut ModuleParseState,
    line: &str,
    trimmed: &str,
) -> Result<Option<bool>> {
    if let Some(ns) = trimmed.strip_prefix("namespace ") {
        st.flush_active_decl();
        st.pending_prefix.clear();
        st.seen_body_item = true;
        let parts: Vec<String> = ns
            .trim()
            .split('.')
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        if parts.is_empty() {
            bail!(
                "empty `namespace` declaration in module `{}`",
                st.module_name
            );
        }
        st.scope_stack.push(ScopeFrame::Namespace(parts));
        st.items.push(ModuleItem::ScopeLine(line.to_string()));
        return Ok(Some(true));
    }
    if trimmed == "section" || trimmed.starts_with("section ") {
        st.flush_active_decl();
        st.pending_prefix.clear();
        st.seen_body_item = true;
        let sec_name = trimmed
            .strip_prefix("section ")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        st.scope_stack.push(ScopeFrame::Section(sec_name));
        st.items.push(ModuleItem::ScopeLine(line.to_string()));
        return Ok(Some(true));
    }
    if trimmed == "end" || trimmed.starts_with("end ") {
        st.flush_active_decl();
        st.pending_prefix.clear();
        pop_scope_frame(st, trimmed)?;
        st.items.push(ModuleItem::ScopeLine(line.to_string()));
        return Ok(Some(true));
    }
    if is_directive_line(trimmed) {
        st.flush_active_decl();
        st.pending_prefix.clear();
        if !st.seen_body_item && st.scope_stack.is_empty() {
            st.header_directives.push(trimmed.to_string());
        } else {
            st.items.push(ModuleItem::Directive(line.to_string()));
        }
        return Ok(Some(true));
    }
    Ok(None)
}

fn pop_scope_frame(st: &mut ModuleParseState, trimmed: &str) -> Result<()> {
    let Some(frame) = st.scope_stack.pop() else {
        bail!(
            "unbalanced `{trimmed}` with no matching namespace/section in module `{}`",
            st.module_name
        );
    };
    let end_name = trimmed.strip_prefix("end ").map(str::trim);
    match (&frame, end_name) {
        (ScopeFrame::Namespace(parts), Some(given)) => {
            let expected = parts.join(".");
            if given != expected {
                bail!(
                    "mismatched `end {given}` for `namespace {expected}` in module `{}`",
                    st.module_name
                );
            }
        }
        (ScopeFrame::Namespace(parts), None) => {
            bail!(
                "bare `end` cannot close `namespace {}` in module `{}`",
                parts.join("."),
                st.module_name
            );
        }
        (ScopeFrame::Section(Some(sec)), Some(given)) if sec != given => {
            bail!(
                "mismatched `end {given}` for `section {sec}` in module `{}`",
                st.module_name
            );
        }
        _ => {}
    }
    Ok(())
}

fn is_directive_line(trimmed: &str) -> bool {
    trimmed.starts_with("open ")
        || trimmed.starts_with("set_option ")
        || trimmed.starts_with("universe ")
        || trimmed.starts_with("variable ")
        || trimmed.starts_with("attribute ")
}

fn handle_decl_or_body_line(st: &mut ModuleParseState, line: &str, trimmed: &str, col0: bool) {
    if st.in_mutual {
        if let Some(ref mut decl) = st.active_decl {
            decl.lines.push(line.to_string());
        }
        if col0 && trimmed == "end" {
            st.in_mutual = false;
            st.flush_active_decl();
        }
        return;
    }

    if col0 && is_top_level_decl_start(trimmed) {
        st.flush_active_decl();
        st.seen_body_item = true;
        let mut lines = std::mem::take(&mut st.pending_prefix);
        lines.push(line.to_string());
        if trimmed == "mutual" {
            st.in_mutual = true;
        }
        st.active_decl = Some(ActiveDecl {
            lines,
            ns_prefix: st.active_ns_prefix(),
        });
        return;
    }

    if let Some(ref mut decl) = st.active_decl {
        decl.lines.push(line.to_string());
    } else if !trimmed.is_empty() {
        st.pending_prefix.push(line.to_string());
    }
}

fn is_top_level_decl_start(trimmed: &str) -> bool {
    if trimmed == "mutual" {
        return true;
    }
    let rest = strip_decl_modifiers(trimmed);
    for kw in [
        "def",
        "abbrev",
        "theorem",
        "lemma",
        "structure",
        "inductive",
        "class",
        "instance",
        "impl_def",
        "axiom",
        "opaque",
    ] {
        if rest == kw || rest.starts_with(&format!("{kw} ")) {
            return true;
        }
    }
    false
}

fn strip_decl_modifiers(mut s: &str) -> &str {
    loop {
        let mut changed = false;
        for modifier in [
            "private ",
            "protected ",
            "public ",
            "noncomputable ",
            "partial ",
            "unsafe ",
            "meta ",
            "local ",
            "scoped ",
        ] {
            if let Some(after) = s.strip_prefix(modifier) {
                s = after.trim_start();
                changed = true;
            }
        }
        if !changed {
            return s;
        }
    }
}

fn update_block_comment_depth(line: &str, mut depth: usize) -> usize {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut in_string = false;
    while i < bytes.len() {
        if depth == 0 {
            if !in_string && bytes[i] == b'-' && bytes.get(i + 1) == Some(&b'-') {
                break;
            }
            if bytes[i] == b'"' {
                in_string = !in_string;
                i += 1;
                continue;
            }
            if in_string && bytes[i] == b'\\' {
                i += 2;
                continue;
            }
        }
        if !in_string && bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'-') {
            depth += 1;
            i += 2;
            continue;
        }
        if !in_string && depth > 0 && bytes[i] == b'-' && bytes.get(i + 1) == Some(&b'/') {
            depth -= 1;
            i += 2;
            continue;
        }
        i += 1;
    }
    depth
}

fn build_decl_item(text: String, ns_prefix: &[String]) -> ModuleItem {
    let (rust_doc_path, source_file, source_line, source_col) = extract_doc_metadata(&text);
    let (is_impl_def, short_name) = extract_decl_kind_and_name(&text);
    let fqn = short_name.as_ref().map(|short| {
        if ns_prefix.is_empty() {
            short.clone()
        } else {
            format!("{}.{short}", ns_prefix.join("."))
        }
    });
    ModuleItem::Decl {
        text,
        short_name,
        fqn,
        rust_doc_path,
        source_file,
        source_line,
        source_col,
        is_impl_def,
    }
}

fn extract_doc_metadata(
    text: &str,
) -> (Option<String>, Option<String>, Option<usize>, Option<usize>) {
    let mut rust_doc_path = None;
    let mut source_file = None;
    let mut source_line = None;
    let mut source_col = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if rust_doc_path.is_none() {
            if let Some(bracket_start) = trimmed.find('[') {
                if trimmed.starts_with("/--") || trimmed.starts_with("Trait ") {
                    if let Some(bracket_end) = trimmed[bracket_start + 1..].find(']') {
                        let candidate =
                            &trimmed[bracket_start + 1..bracket_start + 1 + bracket_end];
                        if candidate.contains("::") {
                            rust_doc_path = Some(candidate.to_string());
                        }
                    }
                }
            }
        }
        if source_file.is_none() {
            if let Some(pos) = trimmed.find("Source:") {
                if let Some(span) = crate::diagnostics::parse_aeneas_source_span(&trimmed[pos..]) {
                    source_file = Some(span.file);
                    source_line = span.line;
                    source_col = span.col;
                }
            }
        }
    }
    (rust_doc_path, source_file, source_line, source_col)
}

fn extract_decl_kind_and_name(block: &str) -> (bool, Option<String>) {
    let lines: Vec<&str> = block.lines().collect();
    let Some(header_idx) = find_decl_header_index(&lines) else {
        return (false, None);
    };
    let rest = strip_decl_modifiers(lines[header_idx].trim());
    let is_impl_def = rest == "impl_def" || rest.starts_with("impl_def ");
    let mut tokens = Vec::new();
    for line in &lines[header_idx..] {
        let t = line.trim();
        if t.is_empty() || t.starts_with("--") {
            continue;
        }
        let s = if tokens.is_empty() {
            strip_decl_modifiers(t)
        } else {
            t
        };
        for tok in s.split(|c: char| c.is_whitespace() || c == '(' || c == '{' || c == ':') {
            if !tok.is_empty() {
                tokens.push(tok);
            }
        }
        if tokens.len() >= 2 {
            break;
        }
    }
    let name = match tokens.first().copied() {
        Some(
            "def" | "abbrev" | "theorem" | "lemma" | "structure" | "inductive" | "class"
            | "impl_def" | "axiom" | "opaque",
        ) => tokens.get(1).map(|s| (*s).to_string()),
        _ => None,
    };
    (is_impl_def, name)
}

fn find_decl_header_index(lines: &[&str]) -> Option<usize> {
    let mut depth = 0usize;
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if depth > 0 {
            depth = update_block_comment_depth(line, depth);
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with("--") {
            continue;
        }
        if trimmed.starts_with("/-") {
            depth = update_block_comment_depth(line, depth);
            continue;
        }
        if trimmed.starts_with("@[") {
            continue;
        }
        return Some(idx);
    }
    None
}

fn render_ordered_modules(
    ordered_names: &[String],
    modules: &BTreeMap<String, ParsedLeanModule>,
    profile: RuntimeProfile,
    keep_trait_impls: bool,
    only_defs: &[String],
) -> Result<AssembledExtraction> {
    let filter_set: BTreeSet<&str> = only_defs.iter().map(String::as_str).collect();
    let mut external_imports: Vec<String> = Vec::new();
    let mut seen_fqns: BTreeMap<String, String> = BTreeMap::new();
    let mut declarations: Vec<ExtractedLeanDecl> = Vec::new();
    let mut rendered_sections: Vec<String> = Vec::new();

    for mod_name in ordered_names {
        let parsed = &modules[mod_name];
        for imp in &parsed.external_imports {
            if !external_imports.contains(imp) {
                external_imports.push(imp.clone());
            }
        }
        let rendered = render_single_module(
            parsed,
            profile,
            keep_trait_impls,
            &filter_set,
            &mut seen_fqns,
            &mut declarations,
        )?;
        if !rendered.is_empty() {
            rendered_sections.push(rendered);
        }
    }

    Ok(AssembledExtraction {
        modules: ordered_names.to_vec(),
        external_imports,
        body: rendered_sections.join("\n\n"),
        declarations,
    })
}

fn render_single_module(
    parsed: &ParsedLeanModule,
    profile: RuntimeProfile,
    keep_trait_impls: bool,
    only_defs: &BTreeSet<&str>,
    seen_fqns: &mut BTreeMap<String, String>,
    declarations: &mut Vec<ExtractedLeanDecl>,
) -> Result<String> {
    let mut body_parts: Vec<String> = Vec::new();
    let mut kept_any_decl = false;

    for item in &parsed.items {
        if let Some(chunk) = render_module_item(
            item,
            &parsed.name,
            profile,
            keep_trait_impls,
            only_defs,
            seen_fqns,
            declarations,
            &mut kept_any_decl,
        )? {
            body_parts.push(chunk);
        }
    }

    if !kept_any_decl {
        return Ok(String::new());
    }

    Ok(wrap_module_section(parsed, profile, &body_parts))
}

#[allow(clippy::too_many_arguments)]
fn render_module_item(
    item: &ModuleItem,
    mod_name: &str,
    profile: RuntimeProfile,
    keep_trait_impls: bool,
    only_defs: &BTreeSet<&str>,
    seen_fqns: &mut BTreeMap<String, String>,
    declarations: &mut Vec<ExtractedLeanDecl>,
    kept_any_decl: &mut bool,
) -> Result<Option<String>> {
    match item {
        ModuleItem::Directive(line) => {
            Ok(directive_allowed_for_profile(line.trim(), profile).then(|| line.clone()))
        }
        ModuleItem::ScopeLine(line) => Ok(Some(line.clone())),
        ModuleItem::Decl {
            text,
            short_name,
            fqn,
            rust_doc_path,
            source_file,
            source_line,
            source_col,
            is_impl_def,
        } => {
            if !should_keep_decl(
                short_name.as_deref(),
                fqn.as_deref(),
                *is_impl_def,
                profile,
                keep_trait_impls,
                only_defs,
            ) {
                return Ok(None);
            }
            if let Some(ref full_name) = fqn {
                register_unique_decl(
                    full_name,
                    mod_name,
                    rust_doc_path,
                    source_file,
                    *source_line,
                    *source_col,
                    seen_fqns,
                    declarations,
                )?;
            }
            let cleaned = if profile == RuntimeProfile::MinimalPrelude {
                strip_minimal_aeneas_attributes(text)
            } else {
                text.clone()
            };
            if cleaned.trim().is_empty() {
                return Ok(None);
            }
            *kept_any_decl = true;
            Ok(Some(cleaned))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn register_unique_decl(
    full_name: &str,
    mod_name: &str,
    rust_doc_path: &Option<String>,
    source_file: &Option<String>,
    source_line: Option<usize>,
    source_col: Option<usize>,
    seen_fqns: &mut BTreeMap<String, String>,
    declarations: &mut Vec<ExtractedLeanDecl>,
) -> Result<()> {
    if let Some(prev_mod) = seen_fqns.insert(full_name.to_string(), mod_name.to_string()) {
        bail!(
            "ambiguous duplicate Lean declaration `{full_name}` defined in `{prev_mod}` and `{mod_name}`"
        );
    }
    declarations.push(ExtractedLeanDecl {
        lean_fqn: full_name.to_string(),
        module_name: mod_name.to_string(),
        rust_doc_path: rust_doc_path.clone(),
        source_file: source_file.clone(),
        source_line,
        source_col,
    });
    Ok(())
}

fn wrap_module_section(
    parsed: &ParsedLeanModule,
    profile: RuntimeProfile,
    body_parts: &[String],
) -> String {
    let sec_id = sanitize_section_ident(&parsed.name);
    let mut lines = Vec::new();
    lines.push(format!("{MODULE_MARKER_PREFIX} {}]", parsed.name));
    if parsed.noncomputable_section && profile == RuntimeProfile::AeneasCore {
        lines.push(format!("noncomputable section {sec_id}"));
    } else {
        lines.push(format!("section {sec_id}"));
    }
    for dir in &parsed.header_directives {
        if directive_allowed_for_profile(dir, profile) {
            lines.push(dir.clone());
        }
    }
    lines.push(String::new());
    lines.push(body_parts.join("\n\n"));
    lines.push(format!("end {sec_id}"));
    lines.join("\n")
}

fn sanitize_section_ident(mod_name: &str) -> String {
    let mut out = String::from("__gp_mod_");
    for ch in mod_name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    out
}

fn directive_allowed_for_profile(trimmed: &str, profile: RuntimeProfile) -> bool {
    if profile == RuntimeProfile::AeneasCore {
        return true;
    }
    if AENEAS_PRELUDE_OPEN_LINES.contains(&trimmed) {
        return false;
    }
    if trimmed.starts_with("set_option linter.") {
        return false;
    }
    true
}

fn should_keep_decl(
    short_name: Option<&str>,
    fqn: Option<&str>,
    is_impl_def: bool,
    profile: RuntimeProfile,
    keep_trait_impls: bool,
    only_defs: &BTreeSet<&str>,
) -> bool {
    // Under `aeneas_core`, NEVER filter trait impls or `impl_def`.
    // Under `minimal_prelude`, ONLY filter standard compiler/derive core trait impls when
    // `!keep_trait_impls`; business trait impls are NEVER blindly filtered.
    if profile == RuntimeProfile::MinimalPrelude
        && !keep_trait_impls
        && is_standard_core_derive_decl(short_name, is_impl_def)
    {
        return false;
    }
    if only_defs.is_empty() {
        return true;
    }
    match (short_name, fqn) {
        (Some(s), Some(f)) => only_defs.contains(s) || only_defs.contains(f),
        (Some(s), None) => only_defs.contains(s),
        _ => true,
    }
}

fn is_standard_core_derive_decl(short_name: Option<&str>, is_impl_def: bool) -> bool {
    let Some(name) = short_name else {
        return is_impl_def;
    };
    if let Some((_, after)) = name.split_once(".Insts.") {
        let trait_seg = after.split('.').next().unwrap_or(after);
        return STANDARD_CORE_DERIVE_INST_PREFIXES
            .iter()
            .any(|prefix| trait_seg.starts_with(prefix));
    }
    false
}

fn strip_minimal_aeneas_attributes(block: &str) -> String {
    block
        .lines()
        .filter(|line| !line.trim_start().starts_with("@[discriminant "))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Clean a single Lean module string using the blank-line-safe, scope-preserving parser.
/// Preserves real `open`/`namespace` scopes and internal blank lines inside declarations.
pub fn clean_extracted_module(
    source: &str,
    _crate_ns: &str,
    skip_core_derive_impls: bool,
    only_defs: &[String],
) -> String {
    let Ok(parsed) = parse_lean_module("Module", source) else {
        return String::new();
    };
    let filter_set: BTreeSet<&str> = only_defs.iter().map(String::as_str).collect();
    let mut seen = BTreeMap::new();
    let mut decls = Vec::new();
    render_single_module(
        &parsed,
        RuntimeProfile::MinimalPrelude,
        !skip_core_derive_impls,
        &filter_set,
        &mut seen,
        &mut decls,
    )
    .unwrap_or_default()
}

/// Assemble the shared trusted `Model.lean` containing Prelude, extracted crate definitions,
/// and any protected shared specification helper files.
pub fn assemble_model_lean(
    prelude: &str,
    crate_ns: &str,
    extracted_body: &str,
    helpers: &[&str],
) -> String {
    assemble_model_lean_with_imports(
        prelude,
        crate_ns,
        extracted_body,
        &[],
        RuntimeProfile::MinimalPrelude,
        helpers,
    )
}

/// Assemble `Model.lean` while hoisting all required `import` directives to the top of the file
/// and preserving module-scoped `open`/`set_option`/`namespace` sections from `extracted_body`.
pub fn assemble_model_lean_with_imports(
    prelude: &str,
    crate_ns: &str,
    extracted_body: &str,
    external_imports: &[String],
    profile: RuntimeProfile,
    helpers: &[&str],
) -> String {
    let (imports, prelude_rest) = merge_model_imports(prelude, external_imports, profile);
    let mut parts = Vec::new();
    if !imports.is_empty() {
        let import_block: Vec<String> = imports.iter().map(|m| format!("import {m}")).collect();
        parts.push(import_block.join("\n"));
    }

    let trimmed_prelude = prelude_rest.trim_end();
    if !trimmed_prelude.is_empty() {
        parts.push(trimmed_prelude.to_string());
    }
    push_assembled_body(&mut parts, trimmed_prelude, crate_ns, extracted_body.trim());
    for helper in helpers {
        let trimmed = helper.trim();
        if !trimmed.is_empty() {
            parts.push(trimmed.to_string());
        }
    }

    format!("{}\n", parts.join("\n\n"))
}

fn merge_model_imports(
    prelude: &str,
    external_imports: &[String],
    profile: RuntimeProfile,
) -> (Vec<String>, String) {
    let (mut imports, rest) = split_prelude_imports(prelude);
    if profile == RuntimeProfile::AeneasCore {
        for imp in external_imports {
            if !imports.contains(imp) {
                imports.push(imp.clone());
            }
        }
    }
    (imports, rest)
}

fn push_assembled_body(
    parts: &mut Vec<String>,
    trimmed_prelude: &str,
    crate_ns: &str,
    trimmed_body: &str,
) {
    let ns_open = prelude_leaves_namespace_open(trimmed_prelude, crate_ns);
    if trimmed_body.starts_with(MODULE_MARKER_PREFIX) {
        if ns_open {
            parts.push(format!("end {crate_ns}"));
        }
        parts.push(trimmed_body.to_string());
    } else if ns_open {
        parts.push(format!("{trimmed_body}\n\nend {crate_ns}"));
    } else {
        parts.push(format!(
            "namespace {crate_ns}\n\n{trimmed_body}\n\nend {crate_ns}"
        ));
    }
}

fn split_prelude_imports(prelude: &str) -> (Vec<String>, String) {
    let mut imports = Vec::new();
    let mut rest = Vec::new();
    for line in prelude.lines() {
        if let Some(imp) = parse_import_line(line.trim()) {
            if !imports.contains(&imp) {
                imports.push(imp);
            }
        } else {
            rest.push(line);
        }
    }
    (imports, rest.join("\n"))
}

pub fn assemble_verify_lean(
    prelude: &str,
    crate_ns: &str,
    extracted_body: &str,
    specs: &[String],
) -> String {
    let mut parts = vec![assemble_model_lean(prelude, crate_ns, extracted_body, &[])
        .trim_end()
        .to_string()];
    for spec in specs {
        let trimmed = spec.trim();
        if !trimmed.is_empty() {
            parts.push(trimmed.to_string());
        }
    }
    format!("{}\n", parts.join("\n\n"))
}

fn prelude_leaves_namespace_open(prelude: &str, crate_ns: &str) -> bool {
    let open_line = format!("namespace {crate_ns}");
    let close_line = format!("end {crate_ns}");
    let mut is_open = false;
    for line in prelude.lines() {
        let trimmed = line.trim();
        if trimmed == open_line {
            is_open = true;
        } else if trimmed == close_line {
            is_open = false;
        }
    }
    is_open
}

pub fn crate_env_summary(env: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut summary = BTreeMap::new();
    for key in ["XDG_CACHE_HOME", "XDG_DATA_HOME", "CARGO_BUILD_JOBS"] {
        if let Some(val) = env.get(key) {
            summary.insert(key.to_string(), val.clone());
        }
    }
    summary
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleans_aeneas_types_and_filters_coremodels_trait_impls() {
        let sample = r#"
-- THIS FILE WAS AUTOMATICALLY GENERATED BY AENEAS
module
public import Aeneas
namespace sample_kernel

/-- [sample_kernel::Verdict] -/
@[discriminant isize]
inductive Verdict where
| Pass : Verdict
| Fail : Verdict

/-- Trait impl -/
@[reducible]
impl_def Verdict.Insts.CoreCloneClone : core.clone.Clone Verdict := {
  clone := Verdict.Insts.CoreCloneClone.clone
}

/-- Trait impl copy -/
@[reducible]
def Verdict.Insts.CoreMarkerCopy : core.marker.Copy Verdict := {
  cloneCloneInst := Verdict.Insts.CoreCloneClone
}

/-- [sample_kernel::decide] -/
def decide (flag : Bool) : RustM Verdict := do
  if flag then ok Verdict.Pass else ok Verdict.Fail

end sample_kernel
"#;
        let cleaned = clean_extracted_module(sample, "sample_kernel", true, &[]);
        assert!(cleaned.contains("inductive Verdict where"));
        assert!(!cleaned.contains("@[discriminant"));
        assert!(!cleaned.contains("impl_def"));
        assert!(!cleaned.contains("CoreMarkerCopy"));
        assert!(cleaned.contains("def decide (flag : Bool)"));
    }

    #[test]
    fn assemble_respects_open_namespace_in_prelude() {
        let prelude_open = "import Std\nnamespace demo\n";
        let combined_open = assemble_verify_lean(
            prelude_open,
            "demo",
            "def f := 1",
            &["#print axioms t".into()],
        );
        assert_eq!(combined_open.matches("namespace demo").count(), 1);
        assert_eq!(combined_open.matches("end demo").count(), 1);

        let prelude_closed = "import Std\n";
        let combined_closed = assemble_verify_lean(
            prelude_closed,
            "demo",
            "def f := 1",
            &["#print axioms t".into()],
        );
        assert_eq!(combined_closed.matches("namespace demo").count(), 1);
        assert_eq!(combined_closed.matches("end demo").count(), 1);
    }

    #[test]
    fn detects_external_template_axioms_and_classifies_float_extract_spans() {
        use crate::diagnostics::{
            classify_extract_diagnostics, detect_external_template_axioms, RootCauseCategory,
        };
        let dir = tempfile::tempdir().unwrap();
        let ext_dir = dir.path().join("Extraction");
        fs::create_dir_all(&ext_dir).unwrap();
        fs::write(
            ext_dir.join("FunsExternal_Template.lean"),
            "module\npublic import Aeneas\n-- axiom commented_out : Nat\n",
        )
        .unwrap();
        assert!(detect_external_template_axioms(&ext_dir).is_empty());

        fs::write(
            ext_dir.join("FunsExternal_Template.lean"),
            "module\naxiom core.slice.Slice.partition_point : Nat → Nat\n",
        )
        .unwrap();
        let diags = detect_external_template_axioms(&ext_dir);
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].category, RootCauseCategory::MissingExternalDef);
        assert_eq!(
            diags[0].symbol.as_deref(),
            Some("core.slice.Slice.partition_point")
        );

        // Float extract span classification
        let crate_dir = dir.path().join("float_crate");
        fs::create_dir_all(crate_dir.join("src")).unwrap();
        fs::write(
            crate_dir.join("src/lib.rs"),
            "pub fn valid_quote(bid: f64) -> bool {\n    bid > 0.\n}\n",
        )
        .unwrap();
        let out = CommandOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: "aeneas > [Error] Improperly typed constant value\naeneas > Source: 'src/lib.rs', lines 2:4-2:12\naeneas > Name pattern: 'float_crate::valid_quote'\n".into(),
            timed_out: false,
        };
        let float_diags = classify_extract_diagnostics(&out, Some(&crate_dir));
        assert_eq!(float_diags.len(), 1);
        assert_eq!(
            float_diags[0].category,
            RootCauseCategory::UnsupportedFloatExpr
        );
        let span = float_diags[0].span.as_ref().unwrap();
        assert_eq!(span.file, "src/lib.rs");
        assert_eq!(span.line, Some(2));
        assert_eq!(span.col, Some(4));
        assert_eq!(span.end_line, Some(2));
        assert_eq!(span.end_col, Some(12));

        // Non-float Improperly typed constant value must NOT be misclassified as float
        let int_dir = dir.path().join("int_crate");
        fs::create_dir_all(int_dir.join("src")).unwrap();
        fs::write(
            int_dir.join("src/lib.rs"),
            "pub fn f(x: u32) -> bool {\n    x > 0\n}\n",
        )
        .unwrap();
        let int_diags = classify_extract_diagnostics(&out, Some(&int_dir));
        assert_eq!(int_diags[0].category, RootCauseCategory::AeneasExtractError);
    }

    #[test]
    fn builtin_corpus_covers_all_required_g0_g1_categories() {
        let corpus = crate::corpus::builtin_corpus();
        let ids: Vec<&str> = corpus.iter().map(|c| c.id).collect();
        for required in [
            "scalar_in_mmdd_window",
            "option_exact",
            "bounds_min_max_exact",
            "native_clamp_upstream_gap",
            "range_exact",
            "checked_add_exact",
            "saturating_sub_exact",
            "closure_slice_embargo_gap",
            "embargo_gap_scan_exact",
            "module_result_exact",
            "trait_result_exact",
            "workspace_two_crate_consumer_sibling",
            "float_valid_quote_observed_trading",
        ] {
            assert!(ids.contains(&required), "missing corpus case {required}");
        }
        for pair_id in [
            "scalar_in_mmdd_window",
            "option_exact",
            "bounds_min_max_exact",
            "range_exact",
            "checked_add_exact",
            "saturating_sub_exact",
            "embargo_gap_scan_exact",
            "module_result_exact",
            "trait_result_exact",
        ] {
            let case = crate::corpus::find_corpus_case(pair_id).unwrap();
            assert!(
                case.rust_negative.is_some(),
                "{pair_id} missing negative mutation"
            );
            assert!(
                case.contract_theorems_toml.is_some(),
                "{pair_id} missing contract theorem"
            );
            assert!(case.spec_lean.is_some(), "{pair_id} missing Lean spec");
        }
    }

    #[test]
    fn assembles_multi_module_graph_preserving_scopes_same_name_and_internal_blank_lines() {
        let dir = tempfile::tempdir().unwrap();
        let lean_root = dir.path().join("proofs/lean");
        let ext = lean_root.join("DemoPkg/Extraction");
        let assump = lean_root.join("DemoPkg/Assumptions");
        fs::create_dir_all(&ext).unwrap();
        fs::create_dir_all(&assump).unwrap();

        fs::write(
            assump.join("FunsExternal.lean"),
            "module\npublic import Aeneas\npublic import CoreModels\n",
        )
        .unwrap();
        fs::write(
            ext.join("FunsExternal.lean"),
            "module\npublic import DemoPkg.Assumptions.FunsExternal\n",
        )
        .unwrap();
        fs::write(
            ext.join("Alpha.lean"),
            r#"module
public import Aeneas
public import CoreModels
open CustomAlphaScope

namespace alpha

/-- [demo_pkg::alpha::eval]:
    Source: 'src/alpha.rs', lines 3:0-7:1 -/
def eval (x : Std.U32) : RustM Std.U32 := do
  let y := x

  ok y

end alpha
"#,
        )
        .unwrap();
        fs::write(
            ext.join("Beta.lean"),
            r#"module
public import Aeneas
public import CoreModels
open CustomBetaScope

namespace beta

/-- [demo_pkg::beta::eval]:
    Source: 'src/beta.rs', lines 3:0-7:1 -/
def eval (x : Std.U32) : RustM Std.U32 := do
  let z := x

  ok z

end beta
"#,
        )
        .unwrap();
        fs::write(
            ext.join("Funs.lean"),
            r#"module
public import Aeneas
public import CoreModels
public import DemoPkg.Extraction.Alpha
public import DemoPkg.Extraction.Beta
public import DemoPkg.Extraction.FunsExternal
noncomputable section
open alpha

namespace demo_pkg

/-- [demo_pkg::{impl demo_pkg::Evaluator for demo_pkg::PolicyA}::evaluate]:
    Source: 'src/lib.rs', lines 10:4-12:5 -/
def
  PolicyA.Insts.Demo_pkgEvaluator.evaluate (x : Std.U32) : RustM Std.U32 := do
  let r ← eval x

  ok r

end demo_pkg
"#,
        )
        .unwrap();

        let (assembled, ext_diags) = assemble_extraction_from_lean_root(
            &lean_root,
            "demo_pkg",
            RuntimeProfile::AeneasCore,
            false,
            &[],
        )
        .unwrap();
        assert!(ext_diags.is_empty());
        // Topological order: Alpha, Beta, Assumptions.FunsExternal -> FunsExternal -> Funs
        let pos_alpha = assembled
            .modules
            .iter()
            .position(|m| m == "DemoPkg.Extraction.Alpha")
            .unwrap();
        let pos_beta = assembled
            .modules
            .iter()
            .position(|m| m == "DemoPkg.Extraction.Beta")
            .unwrap();
        let pos_funs = assembled
            .modules
            .iter()
            .position(|m| m == "DemoPkg.Extraction.Funs")
            .unwrap();
        assert!(pos_alpha < pos_funs);
        assert!(pos_beta < pos_funs);

        // Real imports/opens/namespaces and internal blank lines preserved
        assert!(assembled.external_imports.contains(&"Aeneas".to_string()));
        assert!(assembled
            .external_imports
            .contains(&"CoreModels".to_string()));
        assert!(assembled.body.contains("open CustomAlphaScope"));
        assert!(assembled.body.contains("open CustomBetaScope"));
        assert!(assembled.body.contains("open alpha"));
        assert!(assembled.body.contains("namespace alpha"));
        assert!(assembled.body.contains("namespace beta"));
        assert!(assembled.body.contains("let y := x\n\n  ok y"));
        assert!(assembled.body.contains("let z := x\n\n  ok z"));

        // Same-name `eval` in `alpha` vs `beta` kept distinct; wrapped multi-line business trait impl kept!
        let fqns: Vec<&str> = assembled
            .declarations
            .iter()
            .map(|d| d.lean_fqn.as_str())
            .collect();
        assert!(fqns.contains(&"alpha.eval"));
        assert!(fqns.contains(&"beta.eval"));
        assert!(fqns.contains(&"demo_pkg.PolicyA.Insts.Demo_pkgEvaluator.evaluate"));

        // Model assembly hoists imports to top and preserves module sections
        let model = assemble_model_lean_with_imports(
            crate::runtime::AENEAS_CORE_PRELUDE,
            "demo_pkg",
            &assembled.body,
            &assembled.external_imports,
            RuntimeProfile::AeneasCore,
            &[],
        );
        assert!(model.starts_with("import Aeneas\nimport CoreModels"));
        assert!(model.contains("noncomputable section __gp_mod_DemoPkg_Extraction_Funs"));
    }

    #[test]
    fn assembly_fails_closed_on_ambiguous_dirs_missing_dep_duplicate_fqn_and_external_stubs() {
        // 1. Multiple candidate Extraction/ directories -> Fail-Closed
        let dir_multi = tempfile::tempdir().unwrap();
        let lr1 = dir_multi.path().join("proofs/lean");
        fs::create_dir_all(lr1.join("PkgA/Extraction")).unwrap();
        fs::create_dir_all(lr1.join("PkgB/Extraction")).unwrap();
        fs::write(lr1.join("PkgA/Extraction/Funs.lean"), "def a := 1\n").unwrap();
        fs::write(lr1.join("PkgB/Extraction/Funs.lean"), "def b := 2\n").unwrap();
        let err_multi = assemble_extraction_from_lean_root(
            &lr1,
            "pkg_a",
            RuntimeProfile::MinimalPrelude,
            false,
            &[],
        )
        .unwrap_err()
        .to_string();
        assert!(
            err_multi.contains("ambiguous cargo-hax extraction output"),
            "unexpected error: {err_multi}"
        );

        // 2. Missing dependency module -> Fail-Closed
        let dir_dep = tempfile::tempdir().unwrap();
        let lr2 = dir_dep.path().join("proofs/lean");
        fs::create_dir_all(lr2.join("Pkg/Extraction")).unwrap();
        fs::write(
            lr2.join("Pkg/Extraction/Funs.lean"),
            "import Pkg.Extraction.MissingTypes\nnamespace pkg\ndef f := 1\nend pkg\n",
        )
        .unwrap();
        let err_dep = assemble_extraction_from_lean_root(
            &lr2,
            "pkg",
            RuntimeProfile::MinimalPrelude,
            false,
            &[],
        )
        .unwrap_err()
        .to_string();
        assert!(
            err_dep.contains("missing dependency module"),
            "unexpected error: {err_dep}"
        );

        // 3. Ambiguous duplicate FQN across modules in same namespace -> Fail-Closed
        let dir_dup = tempfile::tempdir().unwrap();
        let lr3 = dir_dup.path().join("proofs/lean");
        fs::create_dir_all(lr3.join("Pkg/Extraction")).unwrap();
        fs::write(
            lr3.join("Pkg/Extraction/Types.lean"),
            "namespace pkg\ndef collide := 1\nend pkg\n",
        )
        .unwrap();
        fs::write(
            lr3.join("Pkg/Extraction/Funs.lean"),
            "import Pkg.Extraction.Types\nnamespace pkg\ndef collide := 2\nend pkg\n",
        )
        .unwrap();
        let err_dup = assemble_extraction_from_lean_root(
            &lr3,
            "pkg",
            RuntimeProfile::MinimalPrelude,
            false,
            &[],
        )
        .unwrap_err()
        .to_string();
        assert!(
            err_dup.contains("ambiguous duplicate Lean declaration `pkg.collide`"),
            "unexpected error: {err_dup}"
        );

        // 4. Multi-file with FunsExternal containing axiom or sorry -> MissingExternalDef rejected
        let dir_ext = tempfile::tempdir().unwrap();
        let lr4 = dir_ext.path().join("proofs/lean");
        fs::create_dir_all(lr4.join("Pkg/Extraction")).unwrap();
        fs::create_dir_all(lr4.join("Pkg/Assumptions")).unwrap();
        fs::write(
            lr4.join("Pkg/Assumptions/FunsExternal.lean"),
            "module\ndef ext_stub : Nat := by sorry\n",
        )
        .unwrap();
        fs::write(
            lr4.join("Pkg/Extraction/FunsExternal.lean"),
            "module\npublic import Pkg.Assumptions.FunsExternal\n",
        )
        .unwrap();
        fs::write(
            lr4.join("Pkg/Extraction/Funs.lean"),
            "import Pkg.Extraction.FunsExternal\nnamespace pkg\ndef f := 1\nend pkg\n",
        )
        .unwrap();
        let (_asm, diags) =
            assemble_extraction_from_lean_root(&lr4, "pkg", RuntimeProfile::AeneasCore, false, &[])
                .unwrap();
        assert!(!diags.is_empty());
        assert_eq!(
            diags[0].category,
            crate::diagnostics::RootCauseCategory::MissingExternalDef
        );

        // 5. Business trait impl is NOT blindly filtered even in minimal_prelude
        let business_sample = r#"
namespace demo
def Policy.Insts.DemoEvaluator.evaluate (x : Std.U32) : RustM Std.U32 := do
  ok x

impl_def Policy.Insts.CoreCloneClone : core.clone.Clone Policy := {
  clone := Policy.Insts.CoreCloneClone.clone
}
end demo
"#;
        let cleaned_min = clean_extracted_module(business_sample, "demo", true, &[]);
        assert!(cleaned_min.contains("Policy.Insts.DemoEvaluator.evaluate"));
        assert!(!cleaned_min.contains("CoreCloneClone"));
    }

    #[test]
    fn build_hax_args_enforces_offline_flag() {
        let cfg = ResolvedVerifyConfig {
            mode: crate::cli::VerificationMode::Critical,
            base_dir: PathBuf::from("."),
            manifest: PathBuf::from("Cargo.toml"),
            package: None,
            include_namespaces: None,
            charon_args: None,
            aeneas_args: None,
            prelude: None,
            helpers: Vec::new(),
            specs: Vec::new(),
            required_theorems: Vec::new(),
            allowed_axioms: BTreeSet::new(),
            keep_trait_impls: false,
            extract_defs: Vec::new(),
            hax_timeout_secs: 60,
            lean_timeout_secs: 60,
            runtime: crate::runtime::ResolvedRuntimeConfig::default(),
            contract: None,
            baseline_contract: None,
            require_baseline: false,
            candidate_config_error: None,
        };
        let args = build_hax_args(&cfg);
        assert_eq!(args.first().map(String::as_str), Some("--offline"));
        assert_eq!(args.get(1).map(String::as_str), Some("hax"));
    }
}
