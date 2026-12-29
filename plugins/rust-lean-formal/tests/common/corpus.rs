use anyhow::Result;
use gateprobes_rust_lean::cli::VerificationMode;
use gateprobes_rust_lean::diagnostics::RootCauseCategory;
use gateprobes_rust_lean::runtime::RuntimeProfile;
use serde::Serialize;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize)]
pub struct CorpusCase {
    pub id: &'static str,
    pub crate_name: &'static str,
    pub group: &'static str,
    pub description: &'static str,
    pub target_profile: RuntimeProfile,
    pub expected_minimal_category: Option<RootCauseCategory>,
    pub rust_positive: &'static str,
    pub rust_negative: Option<&'static str>,
    pub extra_source_files: &'static [(&'static str, &'static str)],
    pub extra_negative_files: &'static [(&'static str, &'static str)],
    pub extra_sibling_crate: Option<(&'static str, &'static str)>,
    pub contract_theorems_toml: Option<&'static str>,
    pub contract_obligations_toml: Option<&'static str>,
    pub spec_lean: Option<&'static str>,
    pub required_symbols: &'static [&'static str],
}

/// Built-in G0/G1/G2 regression corpus covering scalar, Option, min/max/clamp, RangeInclusive,
/// checked/saturating arithmetic, closure/slice (`embargo_gap` native gap + supported scan),
/// multi-module assembly, business trait impls, two-package workspace, and float control sample.
pub fn builtin_corpus() -> Vec<CorpusCase> {
    vec![
        case_scalar_in_mmdd_window(),
        case_option_exact(),
        case_bounds_min_max_exact(),
        case_native_clamp_upstream_gap(),
        case_range_exact(),
        case_checked_add_exact(),
        case_saturating_sub_exact(),
        case_closure_slice_embargo_gap(),
        case_embargo_gap_scan_exact(),
        case_module_result_exact(),
        case_trait_result_exact(),
        case_two_crate_workspace(),
        case_float_valid_quote_control(),
    ]
}

pub fn find_corpus_case(id: &str) -> Option<CorpusCase> {
    builtin_corpus().into_iter().find(|c| c.id == id)
}

#[derive(Debug, Clone, Default)]
pub struct CorpusRuntimePins<'a> {
    pub manifest_sha256: Option<&'a str>,
    pub bundle_sha256: Option<&'a str>,
    pub tool_lock: Option<&'a str>,
}

/// Materialize a built-in corpus case (positive or deliberately mutated negative) into `dir`.
pub fn materialize_corpus_case(
    case: &CorpusCase,
    dir: &Path,
    mutated: bool,
    profile: RuntimeProfile,
    mode: VerificationMode,
) -> Result<()> {
    materialize_corpus_case_with_pins(
        case,
        dir,
        mutated,
        profile,
        mode,
        &CorpusRuntimePins::default(),
    )
}

/// Materialize a built-in corpus case into `dir` with optional pinned runtime/tool-lock digests
/// so live pinned trials use byte-for-byte identical sources, specs, and contracts.
pub fn materialize_corpus_case_with_pins(
    case: &CorpusCase,
    dir: &Path,
    mutated: bool,
    profile: RuntimeProfile,
    mode: VerificationMode,
    pins: &CorpusRuntimePins<'_>,
) -> Result<()> {
    if let Some((sib_name, sib_src)) = case.extra_sibling_crate {
        return materialize_two_crate_workspace(
            case, dir, sib_name, sib_src, mutated, profile, mode, pins,
        );
    }
    fs::create_dir_all(dir.join("src"))?;
    fs::create_dir_all(dir.join("proofs"))?;
    fs::write(
        dir.join("Cargo.toml"),
        format!(
            "[package]\nname = \"{}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            case.crate_name
        ),
    )?;
    let rust_src = if mutated {
        case.rust_negative.unwrap_or(case.rust_positive)
    } else {
        case.rust_positive
    };
    fs::write(dir.join("src/lib.rs"), rust_src)?;
    let extra_files = if mutated && !case.extra_negative_files.is_empty() {
        case.extra_negative_files
    } else {
        case.extra_source_files
    };
    for (rel, content) in extra_files {
        let dest = dir.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(dest, content)?;
    }

    let spec = case
        .spec_lean
        .unwrap_or("theorem placeholder : True := trivial\n#print axioms placeholder\n");
    fs::write(dir.join("proofs/Spec.lean"), spec)?;

    if mode.is_strict_or_higher() {
        let contract = render_case_contract(case, profile, mode, pins);
        fs::write(dir.join("proofs/formal-contract.toml"), contract)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn materialize_two_crate_workspace(
    case: &CorpusCase,
    dir: &Path,
    sib_name: &str,
    sib_src: &str,
    mutated: bool,
    profile: RuntimeProfile,
    mode: VerificationMode,
    pins: &CorpusRuntimePins<'_>,
) -> Result<()> {
    fs::create_dir_all(dir.join("consumer/src"))?;
    fs::create_dir_all(dir.join("consumer/proofs"))?;
    fs::create_dir_all(dir.join(format!("{sib_name}/src")))?;
    fs::write(
        dir.join("Cargo.toml"),
        format!("[workspace]\nresolver = \"2\"\nmembers = [\"consumer\", \"{sib_name}\"]\n"),
    )?;
    fs::write(
        dir.join(format!("{sib_name}/Cargo.toml")),
        format!("[package]\nname = \"{sib_name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
    )?;
    let effective_sib = if mutated {
        case.extra_negative_files
            .first()
            .map(|(_, s)| *s)
            .unwrap_or(sib_src)
    } else {
        sib_src
    };
    fs::write(dir.join(format!("{sib_name}/src/lib.rs")), effective_sib)?;
    fs::write(
        dir.join("consumer/Cargo.toml"),
        format!(
            "[package]\nname = \"{}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n{sib_name} = {{ path = \"../{sib_name}\" }}\n",
            case.crate_name
        ),
    )?;
    let effective_consumer = if mutated && case.extra_negative_files.is_empty() {
        case.rust_negative.unwrap_or(case.rust_positive)
    } else {
        case.rust_positive
    };
    fs::write(dir.join("consumer/src/lib.rs"), effective_consumer)?;
    fs::write(
        dir.join("consumer/proofs/Spec.lean"),
        case.spec_lean
            .unwrap_or("theorem placeholder : True := trivial\n#print axioms placeholder\n"),
    )?;
    if mode.is_strict_or_higher() {
        let contract = render_case_contract(case, profile, mode, pins);
        fs::write(dir.join("consumer/proofs/formal-contract.toml"), contract)?;
    }
    Ok(())
}

fn render_case_contract(
    case: &CorpusCase,
    profile: RuntimeProfile,
    mode: VerificationMode,
    pins: &CorpusRuntimePins<'_>,
) -> String {
    let syms = case
        .required_symbols
        .iter()
        .map(|s| format!("\"{s}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let mut runtime_block = if profile == RuntimeProfile::AeneasCore {
        let mut s =
            format!("\n[runtime]\nprofile = \"aeneas_core\"\nrequired_symbols = [{syms}]\n");
        if let Some(m) = pins.manifest_sha256 {
            s.push_str(&format!("manifest_sha256 = \"{m}\"\n"));
        }
        if let Some(b) = pins.bundle_sha256 {
            s.push_str(&format!("bundle_sha256 = \"{b}\"\n"));
        }
        if let Some(tl) = pins.tool_lock {
            s.push_str(&format!("tool_lock = \"{tl}\"\n"));
        }
        s
    } else if let Some(tl) = pins.tool_lock {
        format!("\n[runtime]\nprofile = \"minimal_prelude\"\ntool_lock = \"{tl}\"\n")
    } else {
        String::new()
    };
    if !runtime_block.is_empty() && !runtime_block.ends_with('\n') {
        runtime_block.push('\n');
    }
    let theorems = case.contract_theorems_toml.unwrap_or(
        "[[theorems]]\nname = \"probe_stub\"\nstatement = \"theorem probe_stub : True\"\n",
    );
    let obligations = case.contract_obligations_toml.unwrap_or("");
    format!(
        "version = 1\nmode = \"{mode}\"\n\n[crate]\nmanifest = \"Cargo.toml\"\n\n[lean]\nruntime_profile = \"{profile}\"\nspecs = [\"proofs/Spec.lean\"]\n{runtime_block}\n[axioms]\nallowed = [\"propext\", \"Classical.choice\", \"Quot.sound\"]\n\n[coverage]\nenabled = true\nvisibility = \"all\"\n\n{theorems}\n\n{obligations}\n"
    )
}

fn case_scalar_in_mmdd_window() -> CorpusCase {
    CorpusCase {
        id: "scalar_in_mmdd_window",
        crate_name: "corpus_mmdd",
        group: "scalar",
        description: "Cross-year MMDD routing window (minimal_prelude positive & mutated negative)",
        target_profile: RuntimeProfile::MinimalPrelude,
        expected_minimal_category: None,
        rust_positive: "\
pub fn in_mmdd_window(mmdd: u32, start: u32, end: u32) -> bool {
    if start <= end {
        mmdd >= start && mmdd <= end
    } else {
        mmdd >= start || mmdd <= end
    }
}
",
        rust_negative: Some(
            "\
pub fn in_mmdd_window(mmdd: u32, start: u32, end: u32) -> bool {
    if start <= end {
        mmdd > start && mmdd <= end
    } else {
        mmdd >= start || mmdd <= end
    }
}
",
        ),
        extra_source_files: &[],
        extra_negative_files: &[],
        extra_sibling_crate: None,
        contract_theorems_toml: Some(
            r#"[[theorems]]
name = "in_mmdd_window_exact"
open_namespaces = ["corpus_mmdd"]
statement = """
theorem in_mmdd_window_exact (mmdd start end_ : Std.U32) :
    corpus_mmdd.in_mmdd_window mmdd start end_ =
      ok (if start ≤ end_ then decide (start ≤ mmdd ∧ mmdd ≤ end_)
          else decide (start ≤ mmdd ∨ mmdd ≤ end_))
"""
"#,
        ),
        contract_obligations_toml: Some(
            "[[obligations]]\nfunction = \"corpus_mmdd::in_mmdd_window\"\ntheorems = [\"in_mmdd_window_exact\"]\n",
        ),
        spec_lean: Some(
            r#"open corpus_mmdd

theorem in_mmdd_window_exact (mmdd start end_ : Std.U32) :
    corpus_mmdd.in_mmdd_window mmdd start end_ =
      ok (if start ≤ end_ then decide (start ≤ mmdd ∧ mmdd ≤ end_)
          else decide (start ≤ mmdd ∨ mmdd ≤ end_)) := by
  by_cases h1 : start ≤ end_ <;>
    by_cases h2 : start ≤ mmdd <;>
    by_cases h3 : mmdd ≤ end_ <;>
    simp [corpus_mmdd.in_mmdd_window, h1, h2, h3, ok]

#print axioms in_mmdd_window_exact
"#,
        ),
        required_symbols: &[],
    }
}

fn case_option_exact() -> CorpusCase {
    CorpusCase {
        id: "option_exact",
        crate_name: "corpus_option",
        group: "option",
        description: "Option combinators (is_none, is_none_or, zip, map + core::cmp::min) positive & mutated negative",
        target_profile: RuntimeProfile::AeneasCore,
        expected_minimal_category: Some(RootCauseCategory::MissingRuntimeSymbol),
        rust_positive: "\
pub fn effective_watermark(a: Option<u32>, b: Option<u32>, cutoff: u32) -> Option<u32> {
    if a.is_none() || b.is_none_or(|x| x < cutoff) {
        None
    } else {
        a.zip(b).map(|(x, y)| core::cmp::min(x, y))
    }
}
",
        rust_negative: Some(
            "\
pub fn effective_watermark(a: Option<u32>, b: Option<u32>, cutoff: u32) -> Option<u32> {
    if a.is_none() || b.is_none_or(|x| x <= cutoff) {
        None
    } else {
        a.zip(b).map(|(x, y)| core::cmp::max(x, y))
    }
}
",
        ),
        extra_source_files: &[],
        extra_negative_files: &[],
        extra_sibling_crate: None,
        contract_theorems_toml: Some(
            r#"[[theorems]]
name = "option_exact"
open_namespaces = ["corpus_option"]
statement = """
theorem option_exact (a b : core.option.Option Std.U32) (cutoff : Std.U32) :
    corpus_option.effective_watermark a b cutoff =
      match a, b with
      | .some x, .some y =>
          if y.val < cutoff.val then ok .none
          else ok (.some (if x.val ≤ y.val then x else y))
      | _, _ => ok .none
"""
"#,
        ),
        contract_obligations_toml: Some(
            "[[obligations]]\nfunction = \"corpus_option::effective_watermark\"\ntheorems = [\"option_exact\"]\n",
        ),
        spec_lean: Some(
            r#"open corpus_option

theorem option_exact (a b : core.option.Option Std.U32) (cutoff : Std.U32) :
    corpus_option.effective_watermark a b cutoff =
      match a, b with
      | .some x, .some y =>
          if y.val < cutoff.val then ok .none
          else ok (.some (if x.val ≤ y.val then x else y))
      | _, _ => ok .none := by
  cases a with
  | none =>
    unfold corpus_option.effective_watermark core.option.Option.is_none core.option.Option.is_some
    simp [bind_ok, core.option.Option.None]
  | some x =>
    cases b with
    | none =>
      unfold corpus_option.effective_watermark core.option.Option.is_none core.option.Option.is_some
        core.option.Option.is_none_or
      simp [bind_ok, core.option.Option.None]
    | some y =>
      unfold corpus_option.effective_watermark core.option.Option.is_none core.option.Option.is_some
        core.option.Option.is_none_or
        corpus_option.effective_watermark.closure.Insts.CoreOpsFunctionFnOnceTupleU32Bool
        corpus_option.effective_watermark.closure.Insts.CoreOpsFunctionFnOnceTupleU32Bool.call_once
        core.option.Option.zip core.option.Option.map
        corpus_option.effective_watermark.closure_1.Insts.CoreOpsFunctionFnOnceTuplePairU32U32U32
        corpus_option.effective_watermark.closure_1.Insts.CoreOpsFunctionFnOnceTuplePairU32U32U32.call_once
        core.cmp.min core.U32.Insts.CoreCmpOrd core.mkUOrd
      simp only [bind_ok, core.option.Option.None, core.option.Option.Some,
        Ord.compare, compareOfLessAndEq, UScalar.lt_equiv,
        decide_eq_true_eq, Bool.true_eq_false, ↓reduceIte]
      by_cases hcut : y.val < cutoff.val
      · simp [hcut]
      · simp only [hcut, ↓reduceIte, bind_ok]
        by_cases hlt : x.val < y.val
        · have hle : x.val ≤ y.val := by omega
          simp [hlt, hle, bind_ok]
        · by_cases heq : x.val = y.val
          · have hle : x.val ≤ y.val := by omega
            simp [hlt, heq, hle, bind_ok]
          · have hle : ¬ x.val ≤ y.val := by omega
            simp [hlt, heq, hle, bind_ok]

#print axioms option_exact
"#,
        ),
        required_symbols: &[
            "core.option.Option",
            "core.option.Option.is_none",
            "core.option.Option.is_none_or",
            "core.option.Option.zip",
            "core.option.Option.map",
            "core.cmp.min core.U32.Insts.CoreCmpOrd",
        ],
    }
}

fn case_bounds_min_max_exact() -> CorpusCase {
    CorpusCase {
        id: "bounds_min_max_exact",
        crate_name: "corpus_bounds",
        group: "bounds",
        description: "i64/u32 core::cmp::{min,max} composition with explicit Option::None error branch on invalid bounds lo > hi (distinct from native Ord::clamp)",
        target_profile: RuntimeProfile::AeneasCore,
        expected_minimal_category: Some(RootCauseCategory::MissingRuntimeSymbol),
        rust_positive: "\
pub fn bounded_signed(qty: i64, lo: i64, hi: i64) -> Option<i64> {
    if lo > hi {
        None
    } else {
        Some(core::cmp::min(core::cmp::max(qty, lo), hi))
    }
}

pub fn cap_unsigned(a: u32, b: u32, floor: u32) -> u32 {
    core::cmp::max(core::cmp::min(a, b), floor)
}
",
        rust_negative: Some(
            "\
pub fn bounded_signed(qty: i64, lo: i64, hi: i64) -> Option<i64> {
    if lo > hi {
        Some(lo)
    } else {
        Some(core::cmp::min(core::cmp::max(qty, lo), hi))
    }
}

pub fn cap_unsigned(a: u32, b: u32, floor: u32) -> u32 {
    core::cmp::min(core::cmp::max(a, b), floor)
}
",
        ),
        extra_source_files: &[],
        extra_negative_files: &[],
        extra_sibling_crate: None,
        contract_theorems_toml: Some(
            r#"[[theorems]]
name = "bounds_min_max_exact"
open_namespaces = ["corpus_bounds"]
statement = """
theorem bounds_min_max_exact (qty lo hi : Std.I64) :
    corpus_bounds.bounded_signed qty lo hi =
      if lo.val > hi.val then ok core.option.Option.None
      else if qty.val < lo.val then ok (core.option.Option.Some lo)
      else if qty.val > hi.val then ok (core.option.Option.Some hi)
      else ok (core.option.Option.Some qty)
"""

[[theorems]]
name = "cap_unsigned_exact"
open_namespaces = ["corpus_bounds"]
statement = """
theorem cap_unsigned_exact (a b floor : Std.U32) :
    corpus_bounds.cap_unsigned a b floor =
      ok (if (if a.val ≤ b.val then a else b).val < floor.val then floor
          else if a.val ≤ b.val then a else b)
"""
"#,
        ),
        contract_obligations_toml: Some(
            "[[obligations]]\nfunction = \"corpus_bounds::bounded_signed\"\ntheorems = [\"bounds_min_max_exact\"]\n\n[[obligations]]\nfunction = \"corpus_bounds::cap_unsigned\"\ntheorems = [\"cap_unsigned_exact\"]\n",
        ),
        spec_lean: Some(
            r#"open corpus_bounds

theorem bounds_min_max_exact (qty lo hi : Std.I64) :
    corpus_bounds.bounded_signed qty lo hi =
      if lo.val > hi.val then ok core.option.Option.None
      else if qty.val < lo.val then ok (core.option.Option.Some lo)
      else if qty.val > hi.val then ok (core.option.Option.Some hi)
      else ok (core.option.Option.Some qty) := by
  unfold corpus_bounds.bounded_signed core.cmp.max core.cmp.min core.I64.Insts.CoreCmpOrd core.mkIOrd
  simp only [bind_ok, Ord.compare, compareOfLessAndEq, IScalar.lt_equiv]
  by_cases h0 : lo.val > hi.val
  · simp [h0]
  · simp only [h0, ↓reduceIte]
    by_cases h1 : qty.val < lo.val
    · simp only [h1, ↓reduceIte, bind_ok]
      split_ifs <;> simp only [bind_ok] <;> omega
    · by_cases h2 : qty.val = lo.val
      · have h_eq : lo = qty := by
          cases lo; cases qty; simp only [IScalar.val] at h2
          congr 1; exact BitVec.eq_of_toInt_eq h2.symm
        subst h_eq
        simp only [lt_irrefl, ↓reduceIte, bind_ok]
        split_ifs <;> simp only [bind_ok] <;> omega
      · simp only [h1, h2, ↓reduceIte, bind_ok]
        split_ifs <;> simp only [bind_ok] <;> omega

theorem cap_unsigned_exact (a b floor : Std.U32) :
    corpus_bounds.cap_unsigned a b floor =
      ok (if (if a.val ≤ b.val then a else b).val < floor.val then floor
          else if a.val ≤ b.val then a else b) := by
  unfold corpus_bounds.cap_unsigned core.cmp.max core.cmp.min core.U32.Insts.CoreCmpOrd core.mkUOrd
  simp only [bind_ok, Ord.compare, compareOfLessAndEq]
  by_cases h1 : a.val < b.val
  · have hle : a.val ≤ b.val := by omega
    simp only [h1, hle, ↓reduceIte, bind_ok]
    by_cases hf : a.val < floor.val
    · simp [hf]
    · by_cases hfe : a.val = floor.val
      · have heq : floor = a := by
          cases a; cases floor; simp only [UScalar.val] at hfe
          congr 1; exact BitVec.eq_of_toNat_eq hfe.symm
        simp [hfe, heq]
      · simp [hf, hfe]
  · by_cases h2 : a.val = b.val
    · have hle : a.val ≤ b.val := by omega
      simp only [h1, h2, hle, ↓reduceIte, bind_ok]
      by_cases hf : a.val < floor.val
      · simp [hf]
      · by_cases hfe : a.val = floor.val
        · have heq : floor = a := by
            cases a; cases floor; simp only [UScalar.val] at hfe
            congr 1; exact BitVec.eq_of_toNat_eq hfe.symm
          simp [hfe, heq]
        · simp [hf, hfe]
    · have hle : ¬ a.val ≤ b.val := by omega
      simp only [h1, h2, hle, ↓reduceIte, bind_ok]
      by_cases hf : b.val < floor.val
      · simp [hf]
      · by_cases hfe : b.val = floor.val
        · have heq : floor = b := by
            cases b; cases floor; simp only [UScalar.val] at hfe
            congr 1; exact BitVec.eq_of_toNat_eq hfe.symm
          simp [hfe, heq]
        · simp [hf, hfe]

#print axioms bounds_min_max_exact
#print axioms cap_unsigned_exact
"#,
        ),
        required_symbols: &[
            "core.cmp.max core.I64.Insts.CoreCmpOrd",
            "core.cmp.min core.I64.Insts.CoreCmpOrd",
            "core.cmp.max core.U32.Insts.CoreCmpOrd",
            "core.cmp.min core.U32.Insts.CoreCmpOrd",
            "core.option.Option",
        ],
    }
}

fn case_native_clamp_upstream_gap() -> CorpusCase {
    CorpusCase {
        id: "native_clamp_upstream_gap",
        crate_name: "corpus_native_clamp",
        group: "native_clamp_gap",
        description: "Native Ord::clamp (method & UFCS forms) extracts to invalid projection CoreCmpOrd.clamp under CoreModels v0.3.46; must fail closed as missing_runtime_symbol",
        target_profile: RuntimeProfile::AeneasCore,
        expected_minimal_category: Some(RootCauseCategory::MissingRuntimeSymbol),
        rust_positive: "\
pub fn clamp_i64_ufcs(x: i64, lo: i64, hi: i64) -> i64 {
    <i64 as core::cmp::Ord>::clamp(x, lo, hi)
}
",
        rust_negative: None,
        extra_source_files: &[],
        extra_negative_files: &[],
        extra_sibling_crate: None,
        contract_theorems_toml: Some(
            r#"[[theorems]]
name = "native_clamp_probe"
open_namespaces = ["corpus_native_clamp"]
statement = "theorem native_clamp_probe (x lo hi : Std.I64) : corpus_native_clamp.clamp_i64_ufcs x lo hi = corpus_native_clamp.clamp_i64_ufcs x lo hi"
"#,
        ),
        contract_obligations_toml: Some(
            "[[obligations]]\nfunction = \"corpus_native_clamp::clamp_i64_ufcs\"\ntheorems = [\"native_clamp_probe\"]\n",
        ),
        spec_lean: Some(
            "open corpus_native_clamp\ntheorem native_clamp_probe (x lo hi : Std.I64) : corpus_native_clamp.clamp_i64_ufcs x lo hi = corpus_native_clamp.clamp_i64_ufcs x lo hi := rfl\n#print axioms native_clamp_probe\n",
        ),
        required_symbols: &[],
    }
}

fn case_range_exact() -> CorpusCase {
    CorpusCase {
        id: "range_exact",
        crate_name: "corpus_range",
        group: "range_inclusive",
        description: "RangeInclusive::new/contains (single-point, reversed empty lo > hi, out-of-bounds)",
        target_profile: RuntimeProfile::AeneasCore,
        expected_minimal_category: Some(RootCauseCategory::MissingRuntimeSymbol),
        rust_positive: "\
pub fn in_inclusive(v: u64, lo: u64, hi: u64) -> bool {
    (lo..=hi).contains(&v)
}
",
        rust_negative: Some(
            "\
pub fn in_inclusive(v: u64, lo: u64, hi: u64) -> bool {
    v >= lo && v < hi
}
",
        ),
        extra_source_files: &[],
        extra_negative_files: &[],
        extra_sibling_crate: None,
        contract_theorems_toml: Some(
            r#"[[theorems]]
name = "range_exact"
open_namespaces = ["corpus_range"]
statement = """
theorem range_exact (v lo hi : Std.U64) :
    corpus_range.in_inclusive v lo hi = ok (decide (lo.val ≤ v.val ∧ v.val ≤ hi.val))
"""
"#,
        ),
        contract_obligations_toml: Some(
            "[[obligations]]\nfunction = \"corpus_range::in_inclusive\"\ntheorems = [\"range_exact\"]\n",
        ),
        spec_lean: Some(
            r#"open corpus_range

theorem range_exact (v lo hi : Std.U64) :
    corpus_range.in_inclusive v lo hi = ok (decide (lo.val ≤ v.val ∧ v.val ≤ hi.val)) := by
  unfold corpus_range.in_inclusive core.ops.range.RangeInclusive.new
    core.ops.range.RangeInclusive.contains
    core.ops.range.RangeInclusive.Insts.CoreOpsRangeRangeBounds.start_bound
    core.ops.range.RangeInclusive.Insts.CoreOpsRangeRangeBounds.end_bound
    core.ops.range.after_start core.ops.range.before_end
    core.ops.range.bound_le core.U64.Insts.CoreCmpPartialOrdU64
    core.mkUPartialOrd
  simp only [bind_ok, Ord.compare, compareOfLessAndEq]
  split_ifs <;> simp_all [bind_ok] <;> (try split_ifs) <;>
    (try simp_all [decide_eq_true_eq, decide_eq_false_iff_not]) <;>
    try omega

#print axioms range_exact
"#,
        ),
        required_symbols: &[
            "core.ops.range.RangeInclusive.new",
            "core.ops.range.RangeInclusive.contains",
        ],
    }
}

fn case_checked_add_exact() -> CorpusCase {
    CorpusCase {
        id: "checked_add_exact",
        crate_name: "corpus_checked_add",
        group: "checked_arith",
        description: "u32::checked_add normal and overflow branches",
        target_profile: RuntimeProfile::AeneasCore,
        expected_minimal_category: Some(RootCauseCategory::MissingRuntimeSymbol),
        rust_positive: "\
pub fn safe_add(a: u32, b: u32) -> Option<u32> {
    a.checked_add(b)
}
",
        rust_negative: Some(
            "\
pub fn safe_add(a: u32, b: u32) -> Option<u32> {
    Some(a.wrapping_add(b))
}
",
        ),
        extra_source_files: &[],
        extra_negative_files: &[],
        extra_sibling_crate: None,
        contract_theorems_toml: Some(
            r#"[[theorems]]
name = "checked_add_exact"
open_namespaces = ["corpus_checked_add"]
statement = """
theorem checked_add_exact (a b : Std.U32) :
    corpus_checked_add.safe_add a b =
      if a.val + b.val > U32.max then ok core.option.Option.None
      else ok (core.option.Option.Some (UScalar.wrapping_add a b))
"""
"#,
        ),
        contract_obligations_toml: Some(
            "[[obligations]]\nfunction = \"corpus_checked_add::safe_add\"\ntheorems = [\"checked_add_exact\"]\n",
        ),
        spec_lean: Some(
            r#"open corpus_checked_add

theorem checked_add_exact (a b : Std.U32) :
    corpus_checked_add.safe_add a b =
      if a.val + b.val > U32.max then ok core.option.Option.None
      else ok (core.option.Option.Some (UScalar.wrapping_add a b)) := by
  unfold corpus_checked_add.safe_add core.num.U32.checked_add core.num.U32.overflowing_add
    rust_primitives.arithmetic.overflowing_add_u32 UScalar.overflowing_add
  simp only [bind_ok]
  cases a; cases b
  rename_i a b
  simp only [UScalar.wrapping_add, UScalar.val, U32.max, UScalarTy.numBits, U32.numBits,
    BitVec.uaddOverflow]
  by_cases h : 4294967296 ≤ a.toNat + b.toNat
  · have h2 : 4294967295 < a.toNat + b.toNat := by omega
    simp [h, h2]
  · have h2 : ¬ 4294967295 < a.toNat + b.toNat := by omega
    simp [h, h2]

#print axioms checked_add_exact
"#,
        ),
        required_symbols: &["core.num.U32.checked_add", "core.option.Option"],
    }
}

fn case_saturating_sub_exact() -> CorpusCase {
    CorpusCase {
        id: "saturating_sub_exact",
        crate_name: "corpus_sat_sub",
        group: "saturating_arith",
        description: "u32::saturating_sub normal and underflow clamp-to-zero branches",
        target_profile: RuntimeProfile::AeneasCore,
        expected_minimal_category: Some(RootCauseCategory::MissingRuntimeSymbol),
        rust_positive: "\
pub fn safe_sub(a: u32, b: u32) -> u32 {
    a.saturating_sub(b)
}
",
        rust_negative: Some(
            "\
pub fn safe_sub(a: u32, b: u32) -> u32 {
    if a > b { a - b } else { 1 }
}
",
        ),
        extra_source_files: &[],
        extra_negative_files: &[],
        extra_sibling_crate: None,
        contract_theorems_toml: Some(
            r#"[[theorems]]
name = "saturating_sub_exact"
open_namespaces = ["corpus_sat_sub"]
statement = """
theorem saturating_sub_exact (a b : Std.U32) :
    ∃ r, corpus_sat_sub.safe_sub a b = ok r ∧ r.val = a.val - b.val
"""
"#,
        ),
        contract_obligations_toml: Some(
            "[[obligations]]\nfunction = \"corpus_sat_sub::safe_sub\"\ntheorems = [\"saturating_sub_exact\"]\n",
        ),
        spec_lean: Some(
            r#"open corpus_sat_sub

theorem saturating_sub_exact (a b : Std.U32) :
    ∃ r, corpus_sat_sub.safe_sub a b = ok r ∧ r.val = a.val - b.val := by
  refine ⟨UScalar.saturating_sub a b, rfl, ?_⟩
  unfold UScalar.saturating_sub
  cases a; cases b
  rename_i a b
  have ha : a.toNat < 2 ^ 32 := a.isLt
  simp only [UScalar.val, BitVec.toNat_ofNat]
  change (a.toNat - b.toNat) % 2 ^ 32 = a.toNat - b.toNat
  exact Nat.mod_eq_of_lt (by omega)

#print axioms saturating_sub_exact
"#,
        ),
        required_symbols: &["core.num.U32.saturating_sub"],
    }
}

fn case_closure_slice_embargo_gap() -> CorpusCase {
    CorpusCase {
        id: "closure_slice_embargo_gap",
        crate_name: "corpus_embargo",
        group: "closure_slice",
        description: "Native Slice::partition_point + FnMut closure + saturating_sub (Fail-Closed upstream CoreModels v0.3.46 symbol gap)",
        target_profile: RuntimeProfile::AeneasCore,
        expected_minimal_category: Some(RootCauseCategory::MissingRuntimeSymbol),
        rust_positive: "\
pub fn embargo_gap(dates: &[u32], cutoff: u32, embargo: usize) -> usize {
    let idx = dates.partition_point(|&d| d <= cutoff);
    idx.saturating_sub(embargo)
}
",
        rust_negative: None,
        extra_source_files: &[],
        extra_negative_files: &[],
        extra_sibling_crate: None,
        contract_theorems_toml: Some(
            r#"[[theorems]]
name = "embargo_gap_native_probe"
open_namespaces = ["corpus_embargo"]
statement = "theorem embargo_gap_native_probe (dates : Slice Std.U32) (cutoff : Std.U32) (embargo : Std.Usize) : corpus_embargo.embargo_gap dates cutoff embargo = corpus_embargo.embargo_gap dates cutoff embargo"
"#,
        ),
        contract_obligations_toml: Some(
            "[[obligations]]\nfunction = \"corpus_embargo::embargo_gap\"\ntheorems = [\"embargo_gap_native_probe\"]\n",
        ),
        spec_lean: Some(
            "open corpus_embargo\ntheorem embargo_gap_native_probe (dates : Slice Std.U32) (cutoff : Std.U32) (embargo : Std.Usize) : corpus_embargo.embargo_gap dates cutoff embargo = corpus_embargo.embargo_gap dates cutoff embargo := rfl\n#print axioms embargo_gap_native_probe\n",
        ),
        required_symbols: &["core.num.Usize.saturating_sub"],
    }
}

fn case_embargo_gap_scan_exact() -> CorpusCase {
    CorpusCase {
        id: "embargo_gap_scan_exact",
        crate_name: "corpus_embargo_scan",
        group: "closure_slice_supported",
        description: "Explicit slice prefix scan loop + saturating_sub covering empty, all-true, all-false, equal-boundary, underflow, and off-by-one negative (distinct from native partition_point gap)",
        target_profile: RuntimeProfile::AeneasCore,
        expected_minimal_category: Some(RootCauseCategory::MissingRuntimeSymbol),
        rust_positive: "\
pub fn embargo_gap_scan(dates: &[u32], cutoff: u32, embargo: usize) -> usize {
    let mut idx: usize = 0;
    while idx < dates.len() {
        if dates[idx] <= cutoff {
            idx += 1;
        } else {
            break;
        }
    }
    idx.saturating_sub(embargo)
}
",
        rust_negative: Some(
            "\
pub fn embargo_gap_scan(dates: &[u32], cutoff: u32, embargo: usize) -> usize {
    let mut idx: usize = 0;
    while idx < dates.len() {
        if dates[idx] < cutoff {
            idx += 1;
        } else {
            break;
        }
    }
    idx.saturating_sub(embargo)
}
",
        ),
        extra_source_files: &[],
        extra_negative_files: &[],
        extra_sibling_crate: None,
        contract_theorems_toml: Some(
            r#"[[theorems]]
name = "embargo_gap_scan_exact"
open_namespaces = ["corpus_embargo_scan"]
statement = """
theorem embargo_gap_scan_exact (dates : Slice Std.U32) (cutoff : Std.U32) (embargo : Std.Usize) :
    ∃ r, corpus_embargo_scan.embargo_gap_scan dates cutoff embargo = ok r ∧
      r.val = (dates.val.takeWhile (fun d => decide (d.val ≤ cutoff.val))).length - embargo.val
"""
"#,
        ),
        contract_obligations_toml: Some(
            "[[obligations]]\nfunction = \"corpus_embargo_scan::embargo_gap_scan\"\ntheorems = [\"embargo_gap_scan_exact\"]\n",
        ),
        spec_lean: Some(
            r#"open corpus_embargo_scan

private def prefixLeCount (l : List Std.U32) (cutoff : Std.U32) : Nat :=
  match l with
  | [] => 0
  | x :: xs => if x.val ≤ cutoff.val then 1 + prefixLeCount xs cutoff else 0

private lemma prefixLeCount_eq_takeWhile_length (l : List Std.U32) (cutoff : Std.U32) :
    prefixLeCount l cutoff = (l.takeWhile (fun d => decide (d.val ≤ cutoff.val))).length := by
  induction l with
  | nil => rfl
  | cons x xs ih =>
    unfold prefixLeCount
    by_cases h : x.val ≤ cutoff.val
    · simp [List.takeWhile, h, ih]; omega
    · simp [List.takeWhile, h]

private lemma prefixLeCount_drop_eq (l : List Std.U32) (cutoff : Std.U32) (i : Nat) (hi : i < l.length) :
    prefixLeCount (l.drop i) cutoff =
      if (l[i]'hi).val ≤ cutoff.val then 1 + prefixLeCount (l.drop (i + 1)) cutoff else 0 := by
  rw [List.drop_eq_getElem_cons hi]
  rfl

private lemma usize_add_one_ok (idx : Std.Usize) (h : idx.val + 1 ≤ Usize.max) :
    ∃ next, idx + 1#usize = ok next ∧ next.val = idx.val + 1 := by
  have h1 : (1#usize).val = 1 := by decide
  have hmax : Usize.max < 2 ^ UScalarTy.Usize.numBits := by
    have hnb := System.Platform.numBits_eq
    rcases hnb with h | h <;> simp [Usize.max, UScalarTy.numBits, Usize.numBits, h]
  have hlt : idx.val + 1 < 2 ^ UScalarTy.Usize.numBits := by omega
  have hcb : UScalar.check_bounds UScalarTy.Usize (idx.val + 1) = true := by
    unfold UScalar.check_bounds
    simp only [decide_eq_true_eq]
    exact hlt
  refine ⟨UScalar.ofNatCore (idx.val + 1) hlt, ?_, ?_⟩
  · change UScalar.add idx 1#usize = ok _
    unfold UScalar.add UScalar.tryMk UScalar.tryMkOpt RustM.ofOption
    simp only [h1, hcb, ↓reduceDIte]
  · rfl

private lemma embargo_loop_exact_aux (dates : Slice Std.U32) (cutoff : Std.U32) :
    ∀ k (idx : Std.Usize), dates.val.length - idx.val = k → idx.val ≤ dates.val.length →
      ∃ res, embargo_gap_scan_loop dates cutoff idx = ok res ∧
        res.val = idx.val + prefixLeCount (dates.val.drop idx.val) cutoff := by
  intro k
  induction k with
  | zero =>
    intro idx hk hle
    have heq : idx.val = dates.val.length := by omega
    refine ⟨idx, ?_, ?_⟩
    · rw [embargo_gap_scan_loop, loop.eq_1]
      have hbody : embargo_gap_scan_loop.body dates cutoff idx = ok (done idx) := by
        unfold embargo_gap_scan_loop.body core.slice.Slice.len rust_primitives.slice.slice_length
        have hnotlt : ¬ idx.val < dates.val.length := by omega
        simp [hnotlt, bind_ok]
      rw [hbody]
      simp [bind_ok]
    · simp [heq, prefixLeCount]
  | succ k' ih =>
    intro idx hk hle
    have hlt_nat : idx.val < dates.val.length := by omega
    have hlt_u : idx < dates.len := hlt_nat
    have hidx_ok : Slice.index_usize dates idx = ok (dates.val[idx.val]'hlt_nat) := by
      unfold Slice.index_usize
      have hget : dates[idx]? = some (dates.val[idx.val]'hlt_nat) := by
        change dates.val[idx.val]? = some (dates.val[idx.val]'hlt_nat)
        exact List.getElem?_eq_getElem hlt_nat
      rw [hget]
    rw [prefixLeCount_drop_eq dates.val cutoff idx.val hlt_nat]
    by_cases hle_c : (dates.val[idx.val]'hlt_nat).val ≤ cutoff.val
    · have hmax : dates.val.length ≤ Usize.max := dates.property
      obtain ⟨next, hadd_ok, hnext_val⟩ := usize_add_one_ok idx (by omega)
      obtain ⟨res, hres_eq, hres_val⟩ := ih next (by omega) (by omega)
      refine ⟨res, ?_, ?_⟩
      · rw [embargo_gap_scan_loop, loop.eq_1]
        have hbody : embargo_gap_scan_loop.body dates cutoff idx = ok (cont next) := by
          unfold embargo_gap_scan_loop.body core.slice.Slice.len rust_primitives.slice.slice_length
          simp only [bind_ok, hlt_u, ↓reduceIte, hidx_ok]
          have hle_u : (dates.val[idx.val]'hlt_nat) ≤ cutoff := hle_c
          simp only [hle_u, ↓reduceIte, hadd_ok, bind_ok]
        rw [hbody]
        simp only [bind_ok]
        exact hres_eq
      · simp only [hle_c, ↓reduceIte]
        rw [hnext_val] at hres_val
        omega
    · refine ⟨idx, ?_, ?_⟩
      · rw [embargo_gap_scan_loop, loop.eq_1]
        have hbody : embargo_gap_scan_loop.body dates cutoff idx = ok (done idx) := by
          unfold embargo_gap_scan_loop.body core.slice.Slice.len rust_primitives.slice.slice_length
          simp only [bind_ok, hlt_u, ↓reduceIte, hidx_ok]
          have hnot_u : ¬ (dates.val[idx.val]'hlt_nat) ≤ cutoff := hle_c
          simp [hnot_u]
        rw [hbody]
        simp [bind_ok]
      · simp [hle_c]

theorem embargo_gap_scan_exact (dates : Slice Std.U32) (cutoff : Std.U32) (embargo : Std.Usize) :
    ∃ r, corpus_embargo_scan.embargo_gap_scan dates cutoff embargo = ok r ∧
      r.val = (dates.val.takeWhile (fun d => decide (d.val ≤ cutoff.val))).length - embargo.val := by
  have h0 : (0#usize).val = 0 := by decide
  obtain ⟨idx, hloop, hidx_val⟩ :=
    embargo_loop_exact_aux dates cutoff dates.val.length 0#usize (by omega) (by omega)
  simp only [h0, Nat.zero_add, List.drop_zero] at hidx_val
  refine ⟨UScalar.saturating_sub idx embargo, ?_, ?_⟩
  · unfold corpus_embargo_scan.embargo_gap_scan
    rw [hloop]
    simp [bind_ok]
    rfl
  · unfold UScalar.saturating_sub
    cases idx; cases embargo
    rename_i a b
    have ha : a.toNat < 2 ^ System.Platform.numBits := a.isLt
    simp only [UScalar.val, BitVec.toNat_ofNat] at hidx_val ⊢
    change (a.toNat - b.toNat) % 2 ^ System.Platform.numBits = _
    rw [Nat.mod_eq_of_lt (by omega), hidx_val, prefixLeCount_eq_takeWhile_length]
    rfl

#print axioms embargo_gap_scan_exact
"#,
        ),
        required_symbols: &["core.slice.Slice.len", "core.num.Usize.saturating_sub"],
    }
}

fn case_module_result_exact() -> CorpusCase {
    CorpusCase {
        id: "module_result_exact",
        crate_name: "corpus_multimod",
        group: "multi_module",
        description: "Multi-module crate with same-name types/functions in separate modules and cross-module checked arithmetic error branches",
        target_profile: RuntimeProfile::AeneasCore,
        expected_minimal_category: Some(RootCauseCategory::MissingRuntimeSymbol),
        rust_positive: "\
pub mod alpha;
pub mod beta;

pub fn combine(x: u32, y: u32) -> Option<u32> {
    match (alpha::adjust(x), beta::adjust(y)) {
        (Some(a), Some(b)) => a.checked_add(b),
        _ => None,
    }
}
",
        rust_negative: Some(
            "\
pub mod alpha;
pub mod beta;

pub fn combine(x: u32, y: u32) -> Option<u32> {
    match (alpha::adjust(x), beta::adjust(y)) {
        (Some(a), Some(b)) => a.checked_add(b),
        _ => Some(0),
    }
}
",
        ),
        extra_source_files: &[
            (
                "src/alpha.rs",
                "\
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Score {
    pub raw: u32,
}

pub fn adjust(x: u32) -> Option<u32> {
    x.checked_add(10)
}
",
            ),
            (
                "src/beta.rs",
                "\
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Score {
    pub raw: u32,
}

pub fn adjust(x: u32) -> Option<u32> {
    x.checked_sub(2)
}
",
            ),
        ],
        extra_negative_files: &[
            (
                "src/alpha.rs",
                "\
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Score {
    pub raw: u32,
}

pub fn adjust(x: u32) -> Option<u32> {
    x.checked_add(10)
}
",
            ),
            (
                "src/beta.rs",
                "\
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Score {
    pub raw: u32,
}

pub fn adjust(x: u32) -> Option<u32> {
    x.checked_sub(1)
}
",
            ),
        ],
        extra_sibling_crate: None,
        contract_theorems_toml: Some(
            r#"[[theorems]]
name = "alpha_adjust_exact"
open_namespaces = ["corpus_multimod"]
statement = """
theorem alpha_adjust_exact (x : Std.U32) :
    corpus_multimod.alpha.adjust x =
      if x.val + 10 > U32.max then ok core.option.Option.None
      else ok (core.option.Option.Some (UScalar.wrapping_add x 10#u32))
"""

[[theorems]]
name = "beta_adjust_exact"
open_namespaces = ["corpus_multimod"]
statement = """
theorem beta_adjust_exact (y : Std.U32) :
    corpus_multimod.beta.adjust y =
      if y.val < 2 then ok core.option.Option.None
      else ok (core.option.Option.Some (UScalar.wrapping_sub y 2#u32))
"""

[[theorems]]
name = "module_result_exact"
open_namespaces = ["corpus_multimod"]
statement = """
theorem module_result_exact (x y : Std.U32) :
    corpus_multimod.combine x y =
      if x.val + 10 > U32.max ∨ y.val < 2 ∨ (x.val + 10) + (y.val - 2) > U32.max
      then ok core.option.Option.None
      else ok (core.option.Option.Some (UScalar.wrapping_add (UScalar.wrapping_add x 10#u32) (UScalar.wrapping_sub y 2#u32)))
"""
"#,
        ),
        contract_obligations_toml: Some(
            "[[obligations]]\nfunction = \"corpus_multimod::alpha::adjust\"\ntheorems = [\"alpha_adjust_exact\"]\n\n[[obligations]]\nfunction = \"corpus_multimod::beta::adjust\"\ntheorems = [\"beta_adjust_exact\"]\n\n[[obligations]]\nfunction = \"corpus_multimod::combine\"\ntheorems = [\"module_result_exact\"]\n",
        ),
        spec_lean: Some(
            r#"open corpus_multimod

theorem alpha_adjust_exact (x : Std.U32) :
    corpus_multimod.alpha.adjust x =
      if x.val + 10 > U32.max then ok core.option.Option.None
      else ok (core.option.Option.Some (UScalar.wrapping_add x 10#u32)) := by
  unfold corpus_multimod.alpha.adjust core.num.U32.checked_add core.num.U32.overflowing_add
    rust_primitives.arithmetic.overflowing_add_u32 UScalar.overflowing_add
  simp only [bind_ok]
  cases x
  rename_i a
  simp only [UScalar.wrapping_add, UScalar.val, U32.max, UScalarTy.numBits, U32.numBits,
    BitVec.uaddOverflow]
  have h10 : (10#u32).bv.toNat = 10 := by decide
  rw [h10]
  by_cases h : 4294967296 ≤ a.toNat + 10
  · have h2 : 4294967295 < a.toNat + 10 := by omega
    simp [h, h2]
  · have h2 : ¬ 4294967295 < a.toNat + 10 := by omega
    simp [h, h2]

theorem beta_adjust_exact (y : Std.U32) :
    corpus_multimod.beta.adjust y =
      if y.val < 2 then ok core.option.Option.None
      else ok (core.option.Option.Some (UScalar.wrapping_sub y 2#u32)) := by
  unfold corpus_multimod.beta.adjust core.num.U32.checked_sub core.num.U32.overflowing_sub
    rust_primitives.arithmetic.overflowing_sub_u32 uoverflowing_sub
  simp only [bind_ok]
  cases y
  rename_i b
  simp only [UScalar.wrapping_sub, UScalar.val]
  have h2 : (2#u32).bv.toNat = 2 := by decide
  simp only [h2]
  by_cases h : b.toNat < 2
  · simp [h]
  · simp [h]

theorem module_result_exact (x y : Std.U32) :
    corpus_multimod.combine x y =
      if x.val + 10 > U32.max ∨ y.val < 2 ∨ (x.val + 10) + (y.val - 2) > U32.max
      then ok core.option.Option.None
      else ok (core.option.Option.Some (UScalar.wrapping_add (UScalar.wrapping_add x 10#u32) (UScalar.wrapping_sub y 2#u32))) := by
  unfold corpus_multimod.combine
  rw [alpha_adjust_exact, beta_adjust_exact]
  by_cases hx : x.val + 10 > U32.max
  · simp only [hx, ↓reduceIte, true_or, bind_ok]
    split_ifs <;> simp [bind_ok]
  · by_cases hy : y.val < 2
    · simp [hx, hy, bind_ok]
    · simp only [hx, hy, ↓reduceIte, false_or, bind_ok]
      unfold core.num.U32.checked_add core.num.U32.overflowing_add
        rust_primitives.arithmetic.overflowing_add_u32 UScalar.overflowing_add
      simp only [bind_ok]
      have hxval : (UScalar.wrapping_add x 10#u32).val = x.val + 10 := by
        cases x; rename_i a
        simp only [UScalar.wrapping_add, UScalar.val, U32.max, UScalarTy.numBits, U32.numBits] at hx ⊢
        have h10 : (10#u32).bv.toNat = 10 := by decide
        change (a.toNat + (10#u32).bv.toNat) % 2 ^ 32 = a.toNat + 10
        rw [h10]
        exact Nat.mod_eq_of_lt (by omega)
      have hyval : (UScalar.wrapping_sub y 2#u32).val = y.val - 2 := by
        cases y; rename_i b
        simp only [UScalar.wrapping_sub, UScalar.val] at hy ⊢
        have h2 : (2#u32).bv.toNat = 2 := by decide
        have hb : b.toNat < 2 ^ 32 := b.isLt
        change (2 ^ 32 - (2#u32).bv.toNat + b.toNat) % 2 ^ 32 = b.toNat - 2
        rw [h2]
        have : 2 ^ 32 - 2 + b.toNat = 2 ^ 32 + (b.toNat - 2) := by omega
        rw [this, Nat.add_mod_left]
        exact Nat.mod_eq_of_lt (by omega)
      have hover : (BitVec.uaddOverflow (UScalar.wrapping_add x 10#u32).bv (UScalar.wrapping_sub y 2#u32).bv) =
          decide ((x.val + 10) + (y.val - 2) > U32.max) := by
        simp only [BitVec.uaddOverflow, U32.max, UScalarTy.numBits, U32.numBits]
        change decide (4294967296 ≤ (UScalar.wrapping_add x 10#u32).val + (UScalar.wrapping_sub y 2#u32).val) =
          decide (4294967295 < (x.val + 10) + (y.val - 2))
        rw [hxval, hyval]
        by_cases hc : 4294967296 ≤ (x.val + 10) + (y.val - 2)
        · have hc2 : 4294967295 < (x.val + 10) + (y.val - 2) := by omega
          simp [hc, hc2]
        · have hc2 : ¬ 4294967295 < (x.val + 10) + (y.val - 2) := by omega
          simp [hc, hc2]
      rw [hover]
      by_cases hsum : (x.val + 10) + (y.val - 2) > U32.max
      · simp [hsum]
      · simp only [hsum, ↓reduceIte, decide_false, Bool.false_eq_true]
        rfl

#print axioms alpha_adjust_exact
#print axioms beta_adjust_exact
#print axioms module_result_exact
"#,
        ),
        required_symbols: &[
            "core.num.U32.checked_add",
            "core.num.U32.checked_sub",
            "core.option.Option",
        ],
    }
}

fn case_trait_result_exact() -> CorpusCase {
    CorpusCase {
        id: "trait_result_exact",
        crate_name: "corpus_traits",
        group: "business_traits",
        description: "Business trait impls with cross-type and cross-trait same-name methods alongside #[derive(...)] helper impls",
        target_profile: RuntimeProfile::AeneasCore,
        expected_minimal_category: Some(RootCauseCategory::MissingRuntimeSymbol),
        rust_positive: "\
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct PolicyA {
    pub floor: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PolicyB {
    pub cap: u32,
}

pub trait Evaluator {
    fn evaluate(&self, x: u32) -> u32;
}

pub trait Scorer {
    fn evaluate(&self, x: u32) -> u32;
}

impl Evaluator for PolicyA {
    fn evaluate(&self, x: u32) -> u32 {
        core::cmp::max(x, self.floor)
    }
}

impl Scorer for PolicyA {
    fn evaluate(&self, x: u32) -> u32 {
        x.saturating_sub(self.floor)
    }
}

impl Evaluator for PolicyB {
    fn evaluate(&self, x: u32) -> u32 {
        core::cmp::min(x, self.cap)
    }
}

pub fn dispatch_eval(p: &PolicyA, x: u32) -> u32 {
    <PolicyA as Evaluator>::evaluate(p, x)
}
",
        rust_negative: Some(
            "\
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct PolicyA {
    pub floor: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PolicyB {
    pub cap: u32,
}

pub trait Evaluator {
    fn evaluate(&self, x: u32) -> u32;
}

pub trait Scorer {
    fn evaluate(&self, x: u32) -> u32;
}

impl Evaluator for PolicyA {
    fn evaluate(&self, x: u32) -> u32 {
        core::cmp::min(x, self.floor)
    }
}

impl Scorer for PolicyA {
    fn evaluate(&self, x: u32) -> u32 {
        x.saturating_sub(self.floor)
    }
}

impl Evaluator for PolicyB {
    fn evaluate(&self, x: u32) -> u32 {
        core::cmp::min(x, self.cap)
    }
}

pub fn dispatch_eval(p: &PolicyA, x: u32) -> u32 {
    <PolicyA as Evaluator>::evaluate(p, x)
}
",
        ),
        extra_source_files: &[],
        extra_negative_files: &[],
        extra_sibling_crate: None,
        contract_theorems_toml: Some(
            r#"[[theorems]]
name = "trait_result_exact"
open_namespaces = ["corpus_traits"]
statement = """
theorem trait_result_exact (p : corpus_traits.PolicyA) (x : Std.U32) :
    corpus_traits.PolicyA.Insts.Corpus_traitsEvaluator.evaluate p x =
      ok (if x.val < p.floor.val then p.floor else x)
"""

[[theorems]]
name = "policy_a_scorer_exact"
open_namespaces = ["corpus_traits"]
statement = """
theorem policy_a_scorer_exact (p : corpus_traits.PolicyA) (x : Std.U32) :
    ∃ r, corpus_traits.PolicyA.Insts.Corpus_traitsScorer.evaluate p x = ok r ∧
      r.val = x.val - p.floor.val
"""

[[theorems]]
name = "policy_b_evaluator_exact"
open_namespaces = ["corpus_traits"]
statement = """
theorem policy_b_evaluator_exact (p : corpus_traits.PolicyB) (x : Std.U32) :
    corpus_traits.PolicyB.Insts.Corpus_traitsEvaluator.evaluate p x =
      ok (if x.val ≤ p.cap.val then x else p.cap)
"""

[[theorems]]
name = "dispatch_eval_exact"
open_namespaces = ["corpus_traits"]
statement = """
theorem dispatch_eval_exact (p : corpus_traits.PolicyA) (x : Std.U32) :
    corpus_traits.dispatch_eval p x =
      ok (if x.val < p.floor.val then p.floor else x)
"""
"#,
        ),
        contract_obligations_toml: Some(
            "[[obligations]]\nfunction = \"corpus_traits::<PolicyA as Evaluator>::evaluate\"\ntheorems = [\"trait_result_exact\"]\n\n[[obligations]]\nfunction = \"corpus_traits::<PolicyA as Scorer>::evaluate\"\ntheorems = [\"policy_a_scorer_exact\"]\n\n[[obligations]]\nfunction = \"corpus_traits::<PolicyB as Evaluator>::evaluate\"\ntheorems = [\"policy_b_evaluator_exact\"]\n\n[[obligations]]\nfunction = \"corpus_traits::dispatch_eval\"\ntheorems = [\"dispatch_eval_exact\"]\n",
        ),
        spec_lean: Some(
            r#"open corpus_traits

theorem trait_result_exact (p : corpus_traits.PolicyA) (x : Std.U32) :
    corpus_traits.PolicyA.Insts.Corpus_traitsEvaluator.evaluate p x =
      ok (if x.val < p.floor.val then p.floor else x) := by
  unfold corpus_traits.PolicyA.Insts.Corpus_traitsEvaluator.evaluate
    core.cmp.max core.U32.Insts.CoreCmpOrd core.mkUOrd
  simp only [bind_ok, Ord.compare, compareOfLessAndEq]
  by_cases hlt : x.val < p.floor.val
  · simp [hlt]
  · by_cases heq : x.val = p.floor.val
    · have h : p.floor = x := by
        rcases p with ⟨⟨fv⟩⟩
        rcases x with ⟨xv⟩
        simp only [UScalar.val] at heq
        have hbv : fv = xv := BitVec.eq_of_toNat_eq heq.symm
        subst hbv
        rfl
      simp [heq, h]
    · simp [hlt, heq]

theorem policy_a_scorer_exact (p : corpus_traits.PolicyA) (x : Std.U32) :
    ∃ r, corpus_traits.PolicyA.Insts.Corpus_traitsScorer.evaluate p x = ok r ∧
      r.val = x.val - p.floor.val := by
  refine ⟨UScalar.saturating_sub x p.floor, rfl, ?_⟩
  unfold UScalar.saturating_sub
  cases x; cases p; rename_i a f; cases f; rename_i b
  have ha : a.toNat < 2 ^ 32 := a.isLt
  simp only [UScalar.val, BitVec.toNat_ofNat]
  change (a.toNat - b.toNat) % 2 ^ 32 = a.toNat - b.toNat
  exact Nat.mod_eq_of_lt (by omega)

theorem policy_b_evaluator_exact (p : corpus_traits.PolicyB) (x : Std.U32) :
    corpus_traits.PolicyB.Insts.Corpus_traitsEvaluator.evaluate p x =
      ok (if x.val ≤ p.cap.val then x else p.cap) := by
  unfold corpus_traits.PolicyB.Insts.Corpus_traitsEvaluator.evaluate
    core.cmp.min core.U32.Insts.CoreCmpOrd core.mkUOrd
  simp only [bind_ok, Ord.compare, compareOfLessAndEq]
  by_cases hlt : x.val < p.cap.val
  · have hle : x.val ≤ p.cap.val := by omega
    simp [hlt, hle]
  · by_cases heq : x.val = p.cap.val
    · have hle : x.val ≤ p.cap.val := by omega
      simp [hlt, heq, hle]
    · have hle : ¬ x.val ≤ p.cap.val := by omega
      simp [hlt, heq, hle]

theorem dispatch_eval_exact (p : corpus_traits.PolicyA) (x : Std.U32) :
    corpus_traits.dispatch_eval p x =
      ok (if x.val < p.floor.val then p.floor else x) := by
  unfold corpus_traits.dispatch_eval
  exact trait_result_exact p x

#print axioms trait_result_exact
#print axioms policy_a_scorer_exact
#print axioms policy_b_evaluator_exact
#print axioms dispatch_eval_exact
"#,
        ),
        required_symbols: &[
            "core.cmp.max core.U32.Insts.CoreCmpOrd",
            "core.cmp.min core.U32.Insts.CoreCmpOrd",
            "core.num.U32.saturating_sub",
        ],
    }
}

fn case_two_crate_workspace() -> CorpusCase {
    CorpusCase {
        id: "workspace_two_crate_consumer_sibling",
        crate_name: "consumer",
        group: "workspace_path_dep",
        description:
            "Two-package workspace consumer + sibling path dependency (G3 end-to-end verification)",
        target_profile: RuntimeProfile::MinimalPrelude,
        expected_minimal_category: None,
        rust_positive: "\
pub fn consumer_ready(x: u32, cutoff: u32) -> bool {
    sibling::is_ready(x, cutoff)
}
",
        rust_negative: Some(
            "\
pub fn consumer_ready(x: u32, cutoff: u32) -> bool {
    !sibling::is_ready(x, cutoff)
}
",
        ),
        extra_source_files: &[],
        extra_negative_files: &[(
            "sibling/src/lib.rs",
            "pub fn is_ready(x: u32, cutoff: u32) -> bool { x > cutoff }\n",
        )],
        extra_sibling_crate: Some((
            "sibling",
            "pub fn is_ready(x: u32, cutoff: u32) -> bool { x >= cutoff }\n",
        )),
        contract_theorems_toml: Some(
            "\
[[theorems]]
name = \"consumer_exact\"
open_namespaces = [\"consumer\", \"sibling\"]
statement = \"theorem consumer_exact (x cutoff : UInt32) : consumer.consumer_ready x cutoff = ok (decide (x >= cutoff))\"
",
        ),
        contract_obligations_toml: Some(
            "\
[[obligations]]
function = \"consumer::consumer_ready\"
theorems = [\"consumer_exact\"]
",
        ),
        spec_lean: Some(
            "\
open consumer sibling

theorem consumer_exact (x cutoff : UInt32) :
    consumer.consumer_ready x cutoff = ok (decide (x >= cutoff)) := by
  simp [consumer.consumer_ready, sibling.is_ready]

#print axioms consumer_exact
",
        ),
        required_symbols: &[],
    }
}

fn case_float_valid_quote_control() -> CorpusCase {
    CorpusCase {
        id: "float_valid_quote_observed_trading",
        crate_name: "corpus_float_control",
        group: "float_control",
        description: "Original float comparison (`> 0.`) control sample: fails at extract in Aeneas Interp.ml without generalizing to all float syntax",
        target_profile: RuntimeProfile::MinimalPrelude,
        expected_minimal_category: Some(RootCauseCategory::UnsupportedFloatExpr),
        rust_positive: "\
pub fn valid_quote(bid: f64, ask: f64) -> bool {
    bid > 0. && ask > 0. && bid <= ask
}

pub fn observed_trading(vol: f64) -> bool {
    vol > 0.
}
",
        rust_negative: None,
        extra_source_files: &[],
        extra_negative_files: &[],
        extra_sibling_crate: None,
        contract_theorems_toml: None,
        contract_obligations_toml: None,
        spec_lean: None,
        required_symbols: &[],
    }
}
