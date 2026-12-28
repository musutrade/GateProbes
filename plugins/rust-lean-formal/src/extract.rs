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

#[derive(Debug)]
pub struct HaxExtractOnly {
    pub extract_output: CommandOutput,
    pub crate_namespace: String,
    pub extracted_lean: Option<String>,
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
            assembly_error: None,
            external_def_diagnostics: Vec::new(),
            rust_sources_sha256,
        });
    }

    match read_and_clean_extraction(&isolated.crate_dir, &crate_ns, cfg) {
        Ok((body, external_diags)) => {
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
                    assembly_error: Some(msg),
                    external_def_diagnostics: external_diags,
                    rust_sources_sha256,
                });
            }
            Ok(HaxExtractOnly {
                extract_output,
                crate_namespace: crate_ns,
                extracted_lean: Some(body),
                assembly_error: None,
                external_def_diagnostics: Vec::new(),
                rust_sources_sha256,
            })
        }
        Err(err) => Ok(HaxExtractOnly {
            extract_output,
            crate_namespace: crate_ns,
            extracted_lean: None,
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
            model_lean: None,
            assembly_error: extracted.assembly_error,
            external_def_diagnostics: extracted.external_def_diagnostics,
            rust_sources_sha256: extracted.rust_sources_sha256,
        });
    };

    let helper_refs: Vec<&str> = helper_texts.iter().map(String::as_str).collect();
    let model = assemble_model_lean(
        prelude_text,
        &extracted.crate_namespace,
        &extracted_body,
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

fn read_and_clean_extraction(
    crate_dir: &Path,
    crate_ns: &str,
    cfg: &ResolvedVerifyConfig,
) -> Result<(String, Vec<StructuredDiagnostic>)> {
    let extraction_dir = find_extraction_dir(&crate_dir.join("proofs").join("lean"))
        .context("cargo-hax did not generate proofs/lean/<Crate>/Extraction/")?;

    let external_diags = detect_external_template_axioms(&extraction_dir);
    let mut sections = Vec::new();
    let types_path = extraction_dir.join("Types.lean");
    if types_path.is_file() {
        let raw_types = fs::read_to_string(&types_path)?;
        let cleaned = clean_extracted_module(&raw_types, crate_ns, false, &[]);
        if !cleaned.is_empty() {
            sections.push(cleaned);
        }
    }

    let funs_path = extraction_dir.join("Funs.lean");
    if !funs_path.is_file() {
        bail!("missing extracted Funs.lean at {}", funs_path.display());
    }
    let raw_funs = fs::read_to_string(&funs_path)?;
    let skip_trait_impls =
        !cfg.keep_trait_impls && cfg.runtime.profile == RuntimeProfile::MinimalPrelude;
    let cleaned_funs =
        clean_extracted_module(&raw_funs, crate_ns, skip_trait_impls, &cfg.extract_defs);
    if cleaned_funs.is_empty() {
        bail!("extracted Funs.lean produced zero usable Lean declarations");
    }
    sections.push(cleaned_funs);
    Ok((sections.join("\n\n"), external_diags))
}

fn find_extraction_dir(lean_root: &Path) -> Option<PathBuf> {
    let entries = fs::read_dir(lean_root).ok()?;
    let mut candidates = Vec::new();
    for entry in entries.flatten() {
        let dir = entry.path().join("Extraction");
        if dir.join("Funs.lean").is_file() {
            candidates.push(dir);
        }
    }
    candidates.sort();
    candidates.into_iter().next()
}

pub fn clean_extracted_module(
    source: &str,
    crate_ns: &str,
    skip_trait_impls: bool,
    only_defs: &[String],
) -> String {
    let body = slice_namespace_body(source, crate_ns);
    let blocks = split_top_level_blocks(&body);
    let filter_set: BTreeSet<&str> = only_defs.iter().map(String::as_str).collect();

    let kept: Vec<String> = blocks
        .into_iter()
        .map(strip_aeneas_attributes)
        .filter(|block| !block.trim().is_empty())
        .filter(|block| keep_declaration(block, skip_trait_impls, &filter_set))
        .collect();

    kept.join("\n\n").trim().to_string()
}

fn slice_namespace_body(source: &str, crate_ns: &str) -> String {
    let lines: Vec<&str> = source.lines().collect();
    let ns_header = format!("namespace {crate_ns}");
    let ns_end = format!("end {crate_ns}");

    let start = lines
        .iter()
        .position(|l| l.trim() == ns_header)
        .map(|i| i + 1)
        .unwrap_or(0);
    let end = lines
        .iter()
        .rposition(|l| l.trim() == ns_end)
        .unwrap_or(lines.len());

    if start >= end {
        return String::new();
    }
    lines[start..end].join("\n")
}

fn split_top_level_blocks(body: &str) -> Vec<String> {
    let mut blocks = Vec::new();
    let mut current: Vec<&str> = Vec::new();

    for line in body.lines() {
        if line.trim().is_empty() {
            if !current.is_empty() {
                blocks.push(current.join("\n"));
                current.clear();
            }
        } else {
            current.push(line);
        }
    }
    if !current.is_empty() {
        blocks.push(current.join("\n"));
    }
    blocks
}

fn strip_aeneas_attributes(block: String) -> String {
    block
        .lines()
        .filter(|line| !line.trim_start().starts_with("@[discriminant "))
        .collect::<Vec<_>>()
        .join("\n")
}

fn keep_declaration(block: &str, skip_trait_impls: bool, only_defs: &BTreeSet<&str>) -> bool {
    let decl_line = find_decl_header_line(block);
    let Some(header) = decl_line else {
        return false;
    };
    if skip_trait_impls && is_trait_impl_declaration(header) {
        return false;
    }
    if only_defs.is_empty() {
        return true;
    }
    extract_def_name(header)
        .map(|name| only_defs.contains(name.as_str()))
        .unwrap_or(true)
}

fn find_decl_header_line(block: &str) -> Option<&str> {
    let mut in_doc_comment = false;
    for line in block.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("--") {
            continue;
        }
        if in_doc_comment {
            if trimmed.contains("-/") {
                in_doc_comment = false;
            }
            continue;
        }
        if trimmed.starts_with("/-") {
            if !trimmed.contains("-/") {
                in_doc_comment = true;
            }
            continue;
        }
        if trimmed.starts_with("@[") {
            continue;
        }
        return Some(trimmed);
    }
    None
}

fn is_trait_impl_declaration(header: &str) -> bool {
    if header.starts_with("impl_def ") {
        return true;
    }
    if let Some(name) = extract_def_name(header) {
        return name.contains(".Insts.");
    }
    false
}

fn extract_def_name(header: &str) -> Option<String> {
    let rest = header
        .strip_prefix("def ")
        .or_else(|| header.strip_prefix("partial def "))
        .or_else(|| header.strip_prefix("noncomputable def "))?;
    let name = rest
        .split(|c: char| c.is_whitespace() || c == '(' || c == '{' || c == ':')
        .next()?;
    (!name.is_empty()).then(|| name.to_string())
}

/// Assemble the shared trusted `Model.lean` containing Prelude, extracted crate definitions,
/// and any protected shared specification helper files.
pub fn assemble_model_lean(
    prelude: &str,
    crate_ns: &str,
    extracted_body: &str,
    helpers: &[&str],
) -> String {
    let mut parts = Vec::new();
    let trimmed_prelude = prelude.trim_end();
    if !trimmed_prelude.is_empty() {
        parts.push(trimmed_prelude.to_string());
    }

    if prelude_leaves_namespace_open(trimmed_prelude, crate_ns) {
        parts.push(format!("{}\n\nend {crate_ns}", extracted_body.trim()));
    } else {
        parts.push(format!(
            "namespace {crate_ns}\n\n{}\n\nend {crate_ns}",
            extracted_body.trim()
        ));
    }

    for helper in helpers {
        let trimmed = helper.trim();
        if !trimmed.is_empty() {
            parts.push(trimmed.to_string());
        }
    }

    format!("{}\n", parts.join("\n\n"))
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
