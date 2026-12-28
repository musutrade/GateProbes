use crate::cli::VerificationMode;
use crate::diagnostics::RootCauseCategory;
use crate::runtime::RuntimeProfile;
use anyhow::Result;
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
    pub extra_sibling_crate: Option<(&'static str, &'static str)>,
    pub contract_theorems_toml: Option<&'static str>,
    pub contract_obligations_toml: Option<&'static str>,
    pub spec_lean: Option<&'static str>,
    pub required_symbols: &'static [&'static str],
}

/// Built-in G0/G1 regression corpus covering scalar, Option, min/max/clamp, RangeInclusive,
/// checked/saturating arithmetic, closure/slice, two-package workspace, and the original float
/// comparison control sample (`valid_quote`/`observed_trading` `> 0.`).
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
        return materialize_two_crate_workspace(case, dir, sib_name, sib_src, profile, mode, pins);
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

fn materialize_two_crate_workspace(
    case: &CorpusCase,
    dir: &Path,
    sib_name: &str,
    sib_src: &str,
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
    fs::write(dir.join(format!("{sib_name}/src/lib.rs")), sib_src)?;
    fs::write(
        dir.join("consumer/Cargo.toml"),
        format!(
            "[package]\nname = \"{}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n{sib_name} = {{ path = \"../{sib_name}\" }}\n",
            case.crate_name
        ),
    )?;
    fs::write(dir.join("consumer/src/lib.rs"), case.rust_positive)?;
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
        description: "Slice partition_point + closure + saturating_sub (G2 diagnostic case)",
        target_profile: RuntimeProfile::AeneasCore,
        expected_minimal_category: Some(RootCauseCategory::MissingRuntimeSymbol),
        rust_positive: "\
pub fn embargo_gap(dates: &[u32], cutoff: u32, embargo: usize) -> usize {
    let idx = dates.partition_point(|&d| d <= cutoff);
    idx.saturating_sub(embargo)
}
",
        rust_negative: None,
        extra_sibling_crate: None,
        contract_theorems_toml: None,
        contract_obligations_toml: None,
        spec_lean: None,
        required_symbols: &[
            "core.slice.Slice.partition_point",
            "core.num.Usize.saturating_sub",
        ],
    }
}

fn case_two_crate_workspace() -> CorpusCase {
    CorpusCase {
        id: "workspace_two_crate_consumer_sibling",
        crate_name: "consumer",
        group: "workspace_path_dep",
        description:
            "Two-package workspace consumer + sibling path dependency (G3 diagnostic case)",
        target_profile: RuntimeProfile::MinimalPrelude,
        expected_minimal_category: Some(RootCauseCategory::CharonExtractError),
        rust_positive: "\
pub fn consumer_ready(x: u32, cutoff: u32) -> bool {
    sibling::is_ready(x, cutoff)
}
",
        rust_negative: None,
        extra_sibling_crate: Some((
            "sibling",
            "pub fn is_ready(x: u32, cutoff: u32) -> bool { x >= cutoff }\n",
        )),
        contract_theorems_toml: None,
        contract_obligations_toml: None,
        spec_lean: None,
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
        extra_sibling_crate: None,
        contract_theorems_toml: None,
        contract_obligations_toml: None,
        spec_lean: None,
        required_symbols: &[],
    }
}
