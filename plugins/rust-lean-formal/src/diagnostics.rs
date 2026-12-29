use crate::process::CommandOutput;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StageStatus {
    Passed,
    Failed,
    NotRun,
    NotApplicable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageOutcome {
    pub status: StageStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub count: usize,
    pub passed_count: usize,
    pub failed_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl StageOutcome {
    pub fn not_run() -> Self {
        Self {
            status: StageStatus::NotRun,
            exit_code: None,
            count: 0,
            passed_count: 0,
            failed_count: 0,
            detail: None,
        }
    }

    pub fn not_run_with_detail(detail: impl Into<String>) -> Self {
        Self {
            status: StageStatus::NotRun,
            exit_code: None,
            count: 0,
            passed_count: 0,
            failed_count: 0,
            detail: Some(detail.into()),
        }
    }

    pub fn not_applicable(detail: impl Into<String>) -> Self {
        Self {
            status: StageStatus::NotApplicable,
            exit_code: None,
            count: 0,
            passed_count: 0,
            failed_count: 0,
            detail: Some(detail.into()),
        }
    }

    pub fn passed(exit_code: Option<i32>, count: usize, detail: Option<String>) -> Self {
        Self {
            status: StageStatus::Passed,
            exit_code,
            count,
            passed_count: count,
            failed_count: 0,
            detail,
        }
    }

    pub fn failed(
        exit_code: Option<i32>,
        count: usize,
        passed_count: usize,
        failed_count: usize,
        detail: Option<String>,
    ) -> Self {
        Self {
            status: StageStatus::Failed,
            exit_code,
            count,
            passed_count,
            failed_count,
            detail,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageBreakdown {
    pub extract: StageOutcome,
    pub assemble: StageOutcome,
    pub lean: StageOutcome,
    pub lean_kernel: StageOutcome,
    pub nanoda_kernel: StageOutcome,
    pub unmapped: StageOutcome,
}

impl StageBreakdown {
    pub fn not_run_all(needs_lean_kernel: bool, needs_nanoda: bool, needs_coverage: bool) -> Self {
        Self {
            extract: StageOutcome::not_run(),
            assemble: StageOutcome::not_run(),
            lean: StageOutcome::not_run(),
            lean_kernel: if needs_lean_kernel {
                StageOutcome::not_run()
            } else {
                StageOutcome::not_applicable(
                    "lightweight mode is diagnostic-only and does not run comparator/kernel verification",
                )
            },
            nanoda_kernel: if needs_nanoda {
                StageOutcome::not_run()
            } else {
                StageOutcome::not_applicable("nanoda external kernel applies only to critical mode")
            },
            unmapped: if needs_coverage {
                StageOutcome::not_run()
            } else {
                StageOutcome::not_applicable(
                    "obligation coverage applies only when enabled in strict/critical mode",
                )
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticStage {
    Preflight,
    Baseline,
    RuntimeProfile,
    Extract,
    Assemble,
    Lean,
    LeanKernel,
    NanodaKernel,
    Coverage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RootCauseCategory {
    MissingTool,
    BaselineViolation,
    RuntimeBundleIncomplete,
    RuntimeDigestMismatch,
    RuntimeImportError,
    CacheIntegrityError,
    WorkspaceBoundaryEscape,
    MissingWorkspaceDependency,
    LockfileError,
    UnsupportedDependency,
    UnsupportedFeatureOrCfg,
    WorkspaceResolutionError,
    UnsupportedFloatExpr,
    AeneasExtractError,
    CharonExtractError,
    ExtractTimeout,
    MissingExternalDef,
    MissingRuntimeSymbol,
    AssemblyError,
    LeanElaborationError,
    StatementMismatch,
    ForbiddenAxiom,
    ForbiddenConstruct,
    KernelRejected,
    NanodaRejected,
    UnmappedFunction,
    UngroundedMapping,
    UnextractedFunction,
    StaleObligation,
    InvalidWaiver,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceSpan {
    pub file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub col: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_col: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuredDiagnostic {
    pub stage: DiagnosticStage,
    pub category: RootCauseCategory,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub span: Option<SourceSpan>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
}

/// Classify `cargo-hax` / Charon / Aeneas extraction errors while preserving Rust source spans
/// and distinguishing specific float translation failures (`> 0.` / float constants in Aeneas)
/// without generalizing to all float syntax.
pub fn classify_extract_diagnostics(
    out: &CommandOutput,
    crate_dir: Option<&Path>,
) -> Vec<StructuredDiagnostic> {
    if out.timed_out {
        return vec![StructuredDiagnostic {
            stage: DiagnosticStage::Extract,
            category: RootCauseCategory::ExtractTimeout,
            message: "cargo-hax extraction timed out".to_string(),
            span: None,
            exit_code: Some(out.exit_code),
            symbol: None,
        }];
    }
    if out.exit_code == 0 {
        return Vec::new();
    }

    let combined = out.combined();
    let mut diags = parse_aeneas_errors(&combined, out.exit_code, crate_dir);
    if diags.is_empty() {
        diags.push(fallback_extract_diagnostic(&combined, out.exit_code));
    }
    diags
}

fn parse_aeneas_errors(
    combined: &str,
    exit_code: i32,
    crate_dir: Option<&Path>,
) -> Vec<StructuredDiagnostic> {
    let lines: Vec<&str> = combined.lines().collect();
    let mut diags = Vec::new();
    let mut idx = 0;

    while idx < lines.len() {
        let trimmed = strip_aeneas_prefix(lines[idx]);
        if let Some(err_msg) = trimmed.strip_prefix("[Error]") {
            let msg = err_msg.trim();
            let span = lines
                .get(idx + 1)
                .map(|next| strip_aeneas_prefix(next))
                .and_then(|clean| parse_aeneas_source_span(&clean));
            let symbol = find_nearby_aeneas_pattern(&lines, idx);
            let category = classify_aeneas_error_category(msg, span.as_ref(), crate_dir);
            diags.push(StructuredDiagnostic {
                stage: DiagnosticStage::Extract,
                category,
                message: msg.to_string(),
                span,
                exit_code: Some(exit_code),
                symbol,
            });
        }
        idx += 1;
    }

    diags
}

fn strip_aeneas_prefix(line: &str) -> String {
    let no_ansi = strip_ansi_escapes(line);
    let trimmed = no_ansi.trim();
    if let Some(pos) = trimmed.find("aeneas > ") {
        trimmed[pos + "aeneas > ".len()..].trim().to_string()
    } else {
        trimmed.to_string()
    }
}

fn strip_ansi_escapes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for next in chars.by_ref() {
                if next.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Parse Aeneas span lines such as `Source: 'src/lib.rs', lines 5:4-5:12`.
pub fn parse_aeneas_source_span(line: &str) -> Option<SourceSpan> {
    let rest = line
        .strip_prefix("Source:")
        .or_else(|| line.strip_prefix("Definition span:"))?
        .trim();
    let after_open = rest.strip_prefix('\'')?;
    let end_quote = after_open.find('\'')?;
    let file = after_open[..end_quote].replace('\\', "/");
    let tail = after_open[end_quote + 1..].trim();
    let lines_part = tail
        .strip_prefix(',')
        .map(str::trim)
        .and_then(|s| s.strip_prefix("lines "))?;
    parse_line_range(&file, lines_part)
}

fn parse_line_range(file: &str, range: &str) -> Option<SourceSpan> {
    let range_tok = range.split_whitespace().next()?;
    let (start_s, end_s) = range_tok.split_once('-')?;
    let (line, col) = parse_line_col(start_s)?;
    let (end_line, end_col) = parse_line_col(end_s)?;
    Some(SourceSpan {
        file: file.to_string(),
        line: Some(line),
        col: Some(col),
        end_line: Some(end_line),
        end_col: Some(end_col),
    })
}

fn parse_line_col(s: &str) -> Option<(usize, usize)> {
    let (l, c) = s.trim().split_once(':')?;
    Some((l.parse().ok()?, c.parse().ok()?))
}

fn find_nearby_aeneas_pattern(lines: &[&str], err_idx: usize) -> Option<String> {
    let end = (err_idx + 8).min(lines.len());
    for line in &lines[err_idx..end] {
        let clean = strip_aeneas_prefix(line);
        if let Some(rest) = clean.strip_prefix("Name pattern:") {
            let trimmed = rest.trim().trim_matches('\'');
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn classify_aeneas_error_category(
    msg: &str,
    span: Option<&SourceSpan>,
    crate_dir: Option<&Path>,
) -> RootCauseCategory {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("float") {
        return RootCauseCategory::UnsupportedFloatExpr;
    }
    if lower.contains("improperly typed constant value")
        && span_looks_like_float_expr(span, crate_dir)
    {
        return RootCauseCategory::UnsupportedFloatExpr;
    }
    RootCauseCategory::AeneasExtractError
}

fn span_looks_like_float_expr(span: Option<&SourceSpan>, crate_dir: Option<&Path>) -> bool {
    let (Some(span), Some(root)) = (span, crate_dir) else {
        return false;
    };
    let Ok(src) = fs::read_to_string(root.join(&span.file)) else {
        return false;
    };
    let Some(snippet) = extract_span_text(&src, span) else {
        return false;
    };
    contains_float_literal_token(&snippet) || contains_float_type_token(&snippet)
}

fn extract_span_text(src: &str, span: &SourceSpan) -> Option<String> {
    let start_line = span.line?.checked_sub(1)?;
    let end_line = span.end_line.unwrap_or(span.line?).saturating_sub(1);
    let lines: Vec<&str> = src.lines().collect();
    if start_line >= lines.len() {
        return None;
    }
    let last = end_line.min(lines.len() - 1);
    if start_line == last {
        return Some(slice_single_line(lines[start_line], span.col, span.end_col));
    }
    let mut parts = Vec::new();
    for (idx, line) in lines.iter().enumerate().take(last + 1).skip(start_line) {
        if idx == start_line {
            parts.push(slice_from_col(line, span.col));
        } else if idx == last {
            parts.push(slice_to_col(line, span.end_col));
        } else {
            parts.push((*line).to_string());
        }
    }
    Some(parts.join("\n"))
}

fn slice_single_line(line: &str, col: Option<usize>, end_col: Option<usize>) -> String {
    let chars: Vec<char> = line.chars().collect();
    let s = col.unwrap_or(0).min(chars.len());
    let e = end_col.unwrap_or(chars.len()).min(chars.len());
    if s < e {
        chars[s..e].iter().collect()
    } else {
        line.to_string()
    }
}

fn slice_from_col(line: &str, col: Option<usize>) -> String {
    let chars: Vec<char> = line.chars().collect();
    let s = col.unwrap_or(0).min(chars.len());
    chars[s..].iter().collect()
}

fn slice_to_col(line: &str, end_col: Option<usize>) -> String {
    let chars: Vec<char> = line.chars().collect();
    let e = end_col.unwrap_or(chars.len()).min(chars.len());
    chars[..e].iter().collect()
}

fn contains_float_type_token(snippet: &str) -> bool {
    snippet
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .any(|tok| tok == "f32" || tok == "f64")
}

fn contains_float_literal_token(line: &str) -> bool {
    let bytes = line.as_bytes();
    for (idx, b) in bytes.iter().enumerate() {
        if *b == b'.' && is_float_dot_at(bytes, idx) {
            return true;
        }
        if matches!(*b, b'f' | b'F') && is_float_suffix_at(bytes, idx) {
            return true;
        }
    }
    false
}

fn is_float_dot_at(bytes: &[u8], idx: usize) -> bool {
    let prev_digit = idx > 0 && bytes[idx - 1].is_ascii_digit();
    let next_ok = idx + 1 >= bytes.len()
        || (!bytes[idx + 1].is_ascii_alphabetic()
            && bytes[idx + 1] != b'.'
            && bytes[idx + 1] != b'_');
    prev_digit && next_ok
}

fn is_float_suffix_at(bytes: &[u8], idx: usize) -> bool {
    let prev_ok = idx > 0 && (bytes[idx - 1].is_ascii_digit() || bytes[idx - 1] == b'_');
    let tail = &bytes[idx..];
    prev_ok && (tail.starts_with(b"f32") || tail.starts_with(b"f64"))
}

fn fallback_extract_diagnostic(combined: &str, exit_code: i32) -> StructuredDiagnostic {
    let lower = combined.to_ascii_lowercase();
    let category = if lower.contains("aeneas exited") {
        RootCauseCategory::AeneasExtractError
    } else if lower.contains("charon") || lower.contains("rustc") || lower.contains("error[e") {
        RootCauseCategory::CharonExtractError
    } else {
        RootCauseCategory::AeneasExtractError
    };
    let summary_line = combined
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("error:") || l.contains("[Error]"))
        .unwrap_or("cargo-hax extraction failed")
        .to_string();
    StructuredDiagnostic {
        stage: DiagnosticStage::Extract,
        category,
        message: summary_line,
        span: None,
        exit_code: Some(exit_code),
        symbol: None,
    }
}

/// Classify Lean / `lake comparator` diagnostics into structured root-cause categories,
/// distinguishing missing runtime modules, missing symbols, statement mismatches, and axioms.
pub fn classify_lean_diagnostics(
    output: &str,
    exit_code: Option<i32>,
    stage_hint: DiagnosticStage,
) -> Vec<StructuredDiagnostic> {
    let mut diags = Vec::new();
    for line in output.lines() {
        if let Some(diag) = classify_lean_line(line, exit_code, stage_hint) {
            diags.push(diag);
        }
    }
    diags
}

fn classify_lean_line(
    line: &str,
    exit_code: Option<i32>,
    stage_hint: DiagnosticStage,
) -> Option<StructuredDiagnostic> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let span = parse_lean_location_span(trimmed);
    if let Some(sym) = extract_quoted_after(trimmed, "unknown module prefix ") {
        return Some(StructuredDiagnostic {
            stage: DiagnosticStage::RuntimeProfile,
            category: RootCauseCategory::RuntimeImportError,
            message: trimmed.to_string(),
            span,
            exit_code,
            symbol: Some(sym),
        });
    }
    if let Some(sym) = extract_missing_symbol(trimmed) {
        return Some(StructuredDiagnostic {
            stage: stage_hint,
            category: RootCauseCategory::MissingRuntimeSymbol,
            message: trimmed.to_string(),
            span,
            exit_code,
            symbol: Some(sym),
        });
    }
    classify_lean_keyword_error(trimmed, span, exit_code, stage_hint)
}

fn classify_lean_keyword_error(
    trimmed: &str,
    span: Option<SourceSpan>,
    exit_code: Option<i32>,
    stage_hint: DiagnosticStage,
) -> Option<StructuredDiagnostic> {
    if trimmed.contains("statement do not match") {
        return Some(StructuredDiagnostic {
            stage: stage_hint,
            category: RootCauseCategory::StatementMismatch,
            message: trimmed.to_string(),
            span,
            exit_code,
            symbol: None,
        });
    }
    if trimmed.contains("unpermitted axiom")
        || (trimmed.contains("Axiom '") && trimmed.contains("is not permitted"))
    {
        return Some(StructuredDiagnostic {
            stage: stage_hint,
            category: RootCauseCategory::ForbiddenAxiom,
            message: trimmed.to_string(),
            span,
            exit_code,
            symbol: None,
        });
    }
    if trimmed.contains("sorryAx") {
        let is_print_axioms_info =
            trimmed.starts_with("info:") || trimmed.contains("depends on axioms:");
        return Some(StructuredDiagnostic {
            stage: stage_hint,
            category: if is_print_axioms_info {
                RootCauseCategory::LeanElaborationError
            } else {
                RootCauseCategory::ForbiddenAxiom
            },
            message: trimmed.to_string(),
            span,
            exit_code,
            symbol: Some("sorryAx".to_string()),
        });
    }
    if trimmed.contains(": error:") || trimmed.contains(": error(") || trimmed.starts_with("error:")
    {
        return Some(StructuredDiagnostic {
            stage: stage_hint,
            category: RootCauseCategory::LeanElaborationError,
            message: trimmed.to_string(),
            span,
            exit_code,
            symbol: None,
        });
    }
    None
}

fn extract_missing_symbol(line: &str) -> Option<String> {
    for prefix in [
        "unknown identifier ",
        "Unknown identifier ",
        "unknown constant ",
        "Unknown constant ",
        "unknown namespace ",
        "Unknown namespace ",
        "unknown tactic ",
        "Unknown tactic ",
        "unknown attribute ",
        "Unknown attribute ",
        "The environment does not contain ",
        "Invalid field ",
    ] {
        if let Some(sym) = extract_quoted_after(line, prefix) {
            return Some(sym);
        }
    }
    None
}

fn extract_quoted_after(line: &str, marker: &str) -> Option<String> {
    let pos = line.find(marker)?;
    let rest = &line[pos + marker.len()..];
    let quote = rest.chars().next()?;
    if !matches!(quote, '\'' | '`' | '"') {
        return None;
    }
    let after = &rest[quote.len_utf8()..];
    let end = after.find(quote)?;
    let sym = after[..end].trim();
    (!sym.is_empty()).then(|| sym.to_string())
}

fn parse_lean_location_span(line: &str) -> Option<SourceSpan> {
    let trimmed = line.strip_prefix("error: ").unwrap_or(line);
    let first_colon = trimmed.find(':')?;
    let file = trimmed[..first_colon].trim();
    if file.is_empty() || file.contains(' ') {
        return None;
    }
    let rest = &trimmed[first_colon + 1..];
    let mut parts = rest.splitn(3, ':');
    let line_num: usize = parts.next()?.parse().ok()?;
    let col_num: usize = parts.next()?.parse().ok()?;
    Some(SourceSpan {
        file: file.to_string(),
        line: Some(line_num),
        col: Some(col_num),
        end_line: None,
        end_col: None,
    })
}

/// Detect forbidden proof/soundness holes (`sorry`, `sorryAx`, `admit`, `axiom`, `opaque`,
/// `native_decide`) in Lean model or solution files, ignoring comments and string literals.
/// Note: NEVER run this on the ephemeral `Challenge.lean` file synthesized inside TempDir.
pub fn detect_forbidden_lean_constructs(
    file_label: &str,
    source: &str,
    stage: DiagnosticStage,
) -> Vec<StructuredDiagnostic> {
    let stripped = strip_lean_comments_and_strings_preserving_lines(source);
    let attr_stripped = strip_lean_attributes_preserving_lines(&stripped);
    let mut diags = Vec::new();
    for (idx, (raw_line, decl_line)) in stripped.lines().zip(attr_stripped.lines()).enumerate() {
        for kw in ["sorry", "sorryAx", "admit", "native_decide"] {
            if line_has_word_construct(raw_line, kw) {
                diags.push(forbidden_diag(file_label, idx + 1, stage, kw));
            }
        }
        for kw in ["axiom", "opaque"] {
            if line_has_decl_construct(decl_line, kw) {
                diags.push(forbidden_diag(file_label, idx + 1, stage, kw));
            }
        }
    }
    diags
}

const NAMED_DECL_KEYWORDS: &[&str] = &[
    "def",
    "abbrev",
    "theorem",
    "lemma",
    "inductive",
    "structure",
    "class",
    "axiom",
    "opaque",
];

const META_OR_INSTANCE_KEYWORDS: &[&str] = &[
    "instance",
    "attribute",
    "export",
    "macro",
    "macro_rules",
    "syntax",
    "elab",
    "elab_rules",
    "notation",
    "prefix",
    "infix",
    "infixl",
    "infixr",
    "postfix",
];

const NEUTRAL_CMD_PREFIXES: &[&str] = &[
    "import ",
    "open ",
    "variable ",
    "universe ",
    "set_option ",
    "#print ",
    "#check ",
    "#eval ",
    "mutual",
    "run_cmd",
];

enum UserScopeEntry {
    Namespace(Vec<String>),
    Section(Option<String>),
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum ActiveUserCmd {
    #[default]
    None,
    PendingNamespace,
    PendingWeakNsIdent,
    PendingWeakNsCmd,
    PendingDeclName(&'static str, usize),
    MetaOrInstance(&'static str),
}

#[derive(Default)]
struct CompatScanState {
    scope_stack: Vec<UserScopeEntry>,
    weak_ns: Vec<String>,
    active_cmd: ActiveUserCmd,
}

/// Reject user-supplied Lean files (`prelude`, `helpers`, `specs`/`Solution.lean`, and their
/// actual concatenated compilation scopes) that attempt to inject or forge compatibility aliases
/// (`CoreModels.core.cmp.Ord.clamp`, `core.cmp.Ord.clamp`, or `GateProbesCompat.*`) outside the
/// plugin's audited built-in adapter path. Normalizes Lean guillemet escapes (`«...»`), checks
/// `GateProbesCompat` before stripping `@[...]` attributes, tracks multi-line `namespace`,
/// `with_weak_namespace`, declarations, and precedence-suffixed meta/notation/instance commands,
/// while allowing legitimate proof references such as `simp [..., core.cmp.Ord.clamp]`.
pub fn detect_user_compat_alias_injection(
    file_label: &str,
    source: &str,
    stage: DiagnosticStage,
) -> Vec<StructuredDiagnostic> {
    let stripped = strip_lean_comments_and_strings_preserving_lines(source);
    let unescaped = strip_lean_guillemets(&stripped);
    let mut diags = Vec::new();
    for (idx, raw_line) in unescaped.lines().enumerate() {
        if raw_line.contains("GateProbesCompat") {
            diags.push(compat_injection_diag(
                file_label,
                idx + 1,
                stage,
                "GateProbesCompat",
            ));
        }
    }
    let attr_stripped = strip_lean_attributes_preserving_lines(&unescaped);
    let mut state = CompatScanState::default();

    for (idx, decl_line) in attr_stripped.lines().enumerate() {
        let line_num = idx + 1;
        let line_indented = decl_line.starts_with(char::is_whitespace);
        for (seg_idx, segment) in decl_line.split(';').enumerate() {
            let trimmed = segment.trim();
            if trimmed.is_empty() {
                continue;
            }
            let is_indented = line_indented && seg_idx == 0;
            scan_compat_segment(
                file_label,
                line_num,
                stage,
                trimmed,
                is_indented,
                &mut state,
                &mut diags,
            );
        }
    }
    diags
}

fn scan_compat_segment(
    file_label: &str,
    line_num: usize,
    stage: DiagnosticStage,
    trimmed: &str,
    is_indented: bool,
    state: &mut CompatScanState,
    diags: &mut Vec<StructuredDiagnostic>,
) {
    if state.active_cmd == ActiveUserCmd::PendingNamespace {
        push_namespace_ident(trimmed, &mut state.scope_stack);
        state.active_cmd = ActiveUserCmd::None;
        state.weak_ns.clear();
        return;
    }
    let segment = match resolve_pending_weak_ns_ident(trimmed, state) {
        Some(rest) => rest,
        None => return,
    };
    let after_in = strip_leading_in_prefixes(segment);
    let Some(cmd_segment) = consume_with_weak_namespace(after_in, state) else {
        return;
    };
    if update_user_scope_stack(cmd_segment, state) {
        return;
    }
    let active_ns = active_namespace_segments(&state.scope_stack, &state.weak_ns);
    process_compat_alias_segment(
        file_label,
        line_num,
        stage,
        cmd_segment,
        is_indented,
        &active_ns,
        state,
        diags,
    );
}

fn resolve_pending_weak_ns_ident<'a>(
    trimmed: &'a str,
    state: &mut CompatScanState,
) -> Option<&'a str> {
    if state.active_cmd != ActiveUserCmd::PendingWeakNsIdent {
        return Some(trimmed);
    }
    let (ns, rest) = split_first_ws_token(trimmed);
    state.weak_ns.extend(split_ns_parts(ns));
    state.active_cmd = ActiveUserCmd::PendingWeakNsCmd;
    (!rest.is_empty()).then_some(rest)
}

fn consume_with_weak_namespace<'a>(mut s: &'a str, state: &mut CompatScanState) -> Option<&'a str> {
    loop {
        if s == "with_weak_namespace" {
            if state.active_cmd != ActiveUserCmd::PendingWeakNsCmd {
                state.weak_ns.clear();
            }
            state.active_cmd = ActiveUserCmd::PendingWeakNsIdent;
            return None;
        }
        let Some(tail) = strip_kw_ws(s, "with_weak_namespace") else {
            return Some(s);
        };
        if state.active_cmd != ActiveUserCmd::PendingWeakNsCmd {
            state.weak_ns.clear();
        }
        let (ns, rest) = split_first_ws_token(tail);
        state.weak_ns.extend(split_ns_parts(ns));
        let next = strip_leading_in_prefixes(rest);
        if next.is_empty() {
            state.active_cmd = ActiveUserCmd::PendingWeakNsCmd;
            return None;
        }
        state.active_cmd = ActiveUserCmd::PendingWeakNsCmd;
        s = next;
    }
}

fn split_first_ws_token(s: &str) -> (&str, &str) {
    let trimmed = s.trim_start();
    match trimmed.find(char::is_whitespace) {
        Some(pos) => (&trimmed[..pos], trimmed[pos..].trim_start()),
        None => (trimmed, ""),
    }
}

fn split_ns_parts(ns: &str) -> Vec<String> {
    ns.split('.')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn push_namespace_ident(trimmed: &str, scope_stack: &mut Vec<UserScopeEntry>) {
    let (ns, _) = split_first_ws_token(trimmed);
    let parts = split_ns_parts(ns);
    if !parts.is_empty() {
        scope_stack.push(UserScopeEntry::Namespace(parts));
    }
}

fn strip_kw_ws<'a>(s: &'a str, kw: &str) -> Option<&'a str> {
    let after = s.strip_prefix(kw)?;
    after
        .starts_with(char::is_whitespace)
        .then(|| after.trim_start())
}

fn strip_lean_guillemets(src: &str) -> String {
    src.chars().filter(|&c| c != '«' && c != '»').collect()
}

const DECL_MODIFIERS: &[&str] = &[
    "private",
    "protected",
    "noncomputable",
    "unsafe",
    "partial",
    "nonrec",
    "public",
    "meta",
    "local",
    "scoped",
];

#[allow(clippy::too_many_arguments)]
fn process_compat_alias_segment(
    file_label: &str,
    line_num: usize,
    stage: DiagnosticStage,
    trimmed: &str,
    is_indented: bool,
    active_ns: &[String],
    state: &mut CompatScanState,
    diags: &mut Vec<StructuredDiagnostic>,
) {
    let rest = strip_decl_modifiers_loop(trimmed);
    if rest.is_empty() {
        return;
    }
    if rest == "mutual" {
        let entry =
            if state.active_cmd == ActiveUserCmd::PendingWeakNsCmd && !state.weak_ns.is_empty() {
                UserScopeEntry::Namespace(std::mem::take(&mut state.weak_ns))
            } else {
                state.weak_ns.clear();
                UserScopeEntry::Section(None)
            };
        state.scope_stack.push(entry);
        state.active_cmd = ActiveUserCmd::None;
        return;
    }

    if let Some((kw, tail)) = match_keyword_prefix(rest, META_OR_INSTANCE_KEYWORDS, true) {
        let effective_ns = active_ns_for_new_cmd(active_ns, state);
        state.active_cmd = ActiveUserCmd::MetaOrInstance(kw);
        check_meta_command_segment(file_label, line_num, stage, kw, tail, &effective_ns, diags);
        return;
    }
    if let Some((kw, tail)) = match_keyword_prefix(rest, NAMED_DECL_KEYWORDS, false) {
        let effective_ns = active_ns_for_new_cmd(active_ns, state);
        if tail.is_empty() {
            state.active_cmd = ActiveUserCmd::PendingDeclName(kw, line_num);
        } else {
            if let Some(tok) = first_lean_decl_token(tail) {
                check_compat_alias_target(
                    file_label,
                    line_num,
                    stage,
                    kw,
                    &tok,
                    &effective_ns,
                    diags,
                );
            }
            state.active_cmd = ActiveUserCmd::None;
            state.weak_ns.clear();
        }
        return;
    }
    if !is_indented
        && !rest.ends_with(" in")
        && NEUTRAL_CMD_PREFIXES.iter().any(|p| rest.starts_with(p))
    {
        state.active_cmd = ActiveUserCmd::None;
        state.weak_ns.clear();
        return;
    }
    handle_compat_continuation(
        file_label, line_num, stage, trimmed, active_ns, state, diags,
    );
}

fn active_ns_for_new_cmd(active_ns: &[String], state: &mut CompatScanState) -> Vec<String> {
    if state.active_cmd == ActiveUserCmd::PendingWeakNsCmd {
        return active_ns.to_vec();
    }
    state.weak_ns.clear();
    active_namespace_segments(&state.scope_stack, &[])
}

fn handle_compat_continuation(
    file_label: &str,
    line_num: usize,
    stage: DiagnosticStage,
    trimmed: &str,
    active_ns: &[String],
    state: &mut CompatScanState,
    diags: &mut Vec<StructuredDiagnostic>,
) {
    match state.active_cmd {
        ActiveUserCmd::None
        | ActiveUserCmd::PendingNamespace
        | ActiveUserCmd::PendingWeakNsIdent => {}
        ActiveUserCmd::PendingWeakNsCmd => {
            if !trimmed.ends_with(" in") {
                state.active_cmd = ActiveUserCmd::None;
                state.weak_ns.clear();
            }
        }
        ActiveUserCmd::PendingDeclName(kw, kw_line) => {
            if let Some(tok) = first_lean_decl_token(trimmed) {
                check_compat_alias_target(file_label, kw_line, stage, kw, &tok, active_ns, diags);
                state.active_cmd = ActiveUserCmd::None;
                state.weak_ns.clear();
            }
        }
        ActiveUserCmd::MetaOrInstance(kw) => {
            check_meta_command_segment(file_label, line_num, stage, kw, trimmed, active_ns, diags);
        }
    }
}

fn match_keyword_prefix<'a>(
    rest: &'a str,
    keywords: &[&'static str],
    allow_colon_suffix: bool,
) -> Option<(&'static str, &'a str)> {
    for &kw in keywords {
        if rest == kw {
            return Some((kw, ""));
        }
        if let Some(after) = rest.strip_prefix(kw) {
            let valid_boundary = after.starts_with(char::is_whitespace)
                || after.starts_with('[')
                || after.starts_with('(')
                || after.starts_with('{')
                || (allow_colon_suffix && (after.starts_with(':') || after.starts_with('"')));
            if valid_boundary {
                return Some((kw, after.trim_start()));
            }
        }
    }
    None
}

fn check_meta_command_segment(
    file_label: &str,
    line_num: usize,
    stage: DiagnosticStage,
    kw: &str,
    tail: &str,
    active_ns: &[String],
    diags: &mut Vec<StructuredDiagnostic>,
) {
    if tail.is_empty() {
        return;
    }
    if line_mentions_forbidden_compat_symbol(tail)
        || meta_tail_targets_ord_clamp_in_ns(tail, active_ns)
    {
        diags.push(compat_injection_diag(file_label, line_num, stage, kw));
        return;
    }
    if kw == "instance" {
        if let Some(tok) = first_lean_decl_token(tail) {
            check_compat_alias_target(file_label, line_num, stage, kw, &tok, active_ns, diags);
        }
    }
}

fn meta_tail_targets_ord_clamp_in_ns(tail: &str, active_ns: &[String]) -> bool {
    let ns_joined = active_ns.join(".");
    let in_ord_ns = ns_joined == "CoreModels.core.cmp.Ord"
        || ns_joined == "core.cmp.Ord"
        || ns_joined.ends_with(".core.cmp.Ord");
    in_ord_ns && contains_lean_word(tail, "clamp")
}

fn active_namespace_segments(scope_stack: &[UserScopeEntry], weak_ns: &[String]) -> Vec<String> {
    let mut segs = Vec::new();
    for entry in scope_stack {
        if let UserScopeEntry::Namespace(parts) = entry {
            segs.extend(parts.iter().cloned());
        }
    }
    segs.extend(weak_ns.iter().cloned());
    segs
}

fn update_user_scope_stack(trimmed: &str, state: &mut CompatScanState) -> bool {
    if trimmed == "namespace" {
        state.active_cmd = ActiveUserCmd::PendingNamespace;
        state.weak_ns.clear();
        return true;
    }
    if let Some(rest) = strip_kw_ws(trimmed, "namespace") {
        push_namespace_ident(rest, &mut state.scope_stack);
        state.active_cmd = ActiveUserCmd::None;
        state.weak_ns.clear();
        return true;
    }
    if trimmed == "section" || strip_kw_ws(trimmed, "section").is_some() {
        let name = strip_kw_ws(trimmed, "section")
            .and_then(|r| r.split_whitespace().next())
            .map(str::to_string);
        state.scope_stack.push(UserScopeEntry::Section(name));
        state.active_cmd = ActiveUserCmd::None;
        state.weak_ns.clear();
        return true;
    }
    if trimmed == "end" || strip_kw_ws(trimmed, "end").is_some() {
        pop_user_scope(trimmed, &mut state.scope_stack);
        state.active_cmd = ActiveUserCmd::None;
        state.weak_ns.clear();
        return true;
    }
    false
}

fn pop_user_scope(trimmed: &str, scope_stack: &mut Vec<UserScopeEntry>) {
    let end_name = trimmed
        .strip_prefix("end")
        .and_then(|r| r.split_whitespace().next());
    let Some(name) = end_name else {
        scope_stack.pop();
        return;
    };
    if let Some(UserScopeEntry::Section(Some(sec))) = scope_stack.last() {
        if sec == name {
            scope_stack.pop();
            return;
        }
    }
    let end_segs: Vec<&str> = name.split('.').filter(|s| !s.is_empty()).collect();
    if let Some(UserScopeEntry::Namespace(parts)) = scope_stack.last_mut() {
        if parts.len() > end_segs.len() {
            parts.truncate(parts.len() - end_segs.len());
            return;
        }
    }
    scope_stack.pop();
}

fn strip_leading_in_prefixes(mut s: &str) -> &str {
    loop {
        let starts_cmd = s.starts_with("open ")
            || s.starts_with("set_option ")
            || s.starts_with("variable ")
            || s.starts_with("universe ")
            || s.starts_with("attribute ");
        if !starts_cmd {
            return s;
        }
        let Some(pos) = s.find(" in ") else {
            return s;
        };
        s = s[pos + 4..].trim_start();
    }
}

fn check_compat_alias_target(
    file_label: &str,
    line_num: usize,
    stage: DiagnosticStage,
    kw: &str,
    raw_name: &str,
    ns_stack: &[String],
    diags: &mut Vec<StructuredDiagnostic>,
) {
    let normalized = normalize_lean_decl_id(raw_name);
    let cleaned = normalized.strip_prefix("_root_.").unwrap_or(normalized);
    let fqn = if normalized.starts_with("_root_.") || ns_stack.is_empty() {
        cleaned.to_string()
    } else {
        format!("{}.{cleaned}", ns_stack.join("."))
    };
    if is_forbidden_compat_alias_fqn(cleaned) || is_forbidden_compat_alias_fqn(&fqn) {
        diags.push(compat_injection_diag(
            file_label,
            line_num,
            stage,
            &format!("{kw} {fqn}"),
        ));
    }
}

fn normalize_lean_decl_id(raw: &str) -> &str {
    let without_univ = raw.split(".{").next().unwrap_or(raw);
    without_univ.trim_end_matches('.')
}

fn is_forbidden_compat_alias_fqn(fqn: &str) -> bool {
    fqn == "CoreModels.core.cmp.Ord.clamp"
        || fqn == "core.cmp.Ord.clamp"
        || fqn.ends_with(".core.cmp.Ord.clamp")
        || fqn == "GateProbesCompat"
        || fqn.starts_with("GateProbesCompat.")
}

fn line_mentions_forbidden_compat_symbol(after: &str) -> bool {
    after.contains("CoreModels.core.cmp.Ord.clamp")
        || after.contains("core.cmp.Ord.clamp")
        || after.contains("GateProbesCompat")
}

fn compat_injection_diag(
    file_label: &str,
    line_num: usize,
    stage: DiagnosticStage,
    symbol: &str,
) -> StructuredDiagnostic {
    StructuredDiagnostic {
        stage,
        category: RootCauseCategory::ForbiddenConstruct,
        message: format!(
            "user Lean file `{file_label}` at line {line_num} attempts to inject restricted compatibility alias `{symbol}` (forbidden outside audited built-in adapter)"
        ),
        span: Some(SourceSpan {
            file: file_label.to_string(),
            line: Some(line_num),
            col: None,
            end_line: None,
            end_col: None,
        }),
        exit_code: None,
        symbol: Some(symbol.to_string()),
    }
}

fn forbidden_diag(
    file_label: &str,
    line_num: usize,
    stage: DiagnosticStage,
    kw: &str,
) -> StructuredDiagnostic {
    StructuredDiagnostic {
        stage,
        category: RootCauseCategory::ForbiddenConstruct,
        message: format!(
            "forbidden Lean construct `{kw}` found in `{file_label}` at line {line_num}"
        ),
        span: Some(SourceSpan {
            file: file_label.to_string(),
            line: Some(line_num),
            col: None,
            end_line: None,
            end_col: None,
        }),
        exit_code: None,
        symbol: Some(kw.to_string()),
    }
}

fn line_has_word_construct(line: &str, kw: &str) -> bool {
    let trimmed = line.trim();
    !trimmed.is_empty() && !trimmed.starts_with("#print axioms") && contains_lean_word(trimmed, kw)
}

fn line_has_decl_construct(line: &str, kw: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with("#print axioms") {
        return false;
    }
    has_decl_keyword(trimmed, kw)
}

fn strip_decl_modifiers_loop(mut rest: &str) -> &str {
    loop {
        let mut changed = false;
        for &modifier in DECL_MODIFIERS {
            if rest == modifier {
                return "";
            }
            if let Some(after) = strip_kw_ws(rest, modifier) {
                rest = after;
                changed = true;
            }
        }
        if !changed {
            return rest;
        }
    }
}

fn has_decl_keyword(trimmed: &str, kw: &str) -> bool {
    let rest = strip_decl_modifiers_loop(trimmed);
    rest == kw || strip_kw_ws(rest, kw).is_some()
}

fn contains_lean_word(text: &str, word: &str) -> bool {
    text.split(|c: char| !c.is_alphanumeric() && c != '_')
        .any(|tok| tok == word)
}

/// Recursively inspect EVERY `.lean` file under `extraction_dir` (including nested
/// `*_Template.lean` files BEFORE template filtering) and any sibling `Assumptions/**/*.lean`
/// directory for unproved `axiom`, `opaque`, `sorry`, or `admit` declarations—including
/// multi-line/wrapped or attribute-prefixed forms. Propagates filesystem/read errors fail-closed.
pub fn detect_external_template_axioms(extraction_dir: &Path) -> Result<Vec<StructuredDiagnostic>> {
    let mut lean_files = Vec::new();
    collect_all_lean_files_strict(extraction_dir, &mut lean_files)?;
    if let Some(parent) = extraction_dir.parent() {
        let assumptions = parent.join("Assumptions");
        if let Some(meta) = path_metadata_optional(&assumptions)? {
            if meta.is_dir() {
                collect_all_lean_files_strict(&assumptions, &mut lean_files)?;
            } else {
                anyhow::bail!(
                    "expected Lean Assumptions path {} to be a directory",
                    assumptions.display()
                );
            }
        }
    }
    lean_files.sort();
    lean_files.dedup();

    let label_root = extraction_dir.parent().unwrap_or(extraction_dir);
    let mut diags = Vec::new();
    for path in lean_files {
        let content = fs::read_to_string(&path).with_context(|| {
            format!(
                "failed to read extracted Lean file {} during external stub audit",
                path.display()
            )
        })?;
        let label = path
            .strip_prefix(label_root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        collect_external_decl_diags(&label, &content, &mut diags);
    }
    Ok(diags)
}

fn path_metadata_optional(path: &Path) -> Result<Option<fs::Metadata>> {
    match fs::metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => {
            Err(err).with_context(|| format!("failed to access metadata for {}", path.display()))
        }
    }
}

fn collect_all_lean_files_strict(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    let entries = fs::read_dir(dir)
        .with_context(|| format!("failed to read Lean extraction directory {}", dir.display()))?;
    for entry in entries {
        let entry = entry.with_context(|| {
            format!(
                "failed to read directory entry under Lean extraction directory {}",
                dir.display()
            )
        })?;
        let path = entry.path();
        let meta = fs::metadata(&path)
            .with_context(|| format!("failed to stat extracted Lean path {}", path.display()))?;
        if meta.is_dir() {
            collect_all_lean_files_strict(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("lean") {
            out.push(path);
        }
    }
    Ok(())
}

fn collect_external_decl_diags(label: &str, content: &str, diags: &mut Vec<StructuredDiagnostic>) {
    let stripped = strip_lean_comments_and_strings_preserving_lines(content);
    let attr_stripped = strip_lean_attributes_preserving_lines(&stripped);
    let mut pending_kw: Option<(&'static str, usize)> = None;

    for (idx, (raw_line, decl_line)) in stripped.lines().zip(attr_stripped.lines()).enumerate() {
        let line_num = idx + 1;
        let decl_trimmed = decl_line.trim();
        let raw_trimmed = raw_line.trim();

        if let Some((_kw, kw_line)) = pending_kw {
            if let Some(sym) = first_lean_decl_token(decl_trimmed) {
                diags.push(external_decl_diag(label, kw_line, sym));
                pending_kw = None;
            }
        }

        if pending_kw.is_none() {
            if let Some((kw, sym_opt)) = parse_external_decl_start(decl_trimmed) {
                if let Some(sym) = sym_opt {
                    diags.push(external_decl_diag(label, line_num, sym));
                } else {
                    pending_kw = Some((kw, line_num));
                }
            }
        }

        if !raw_trimmed.starts_with("#print axioms") {
            if let Some(hole) = find_hole_keyword(raw_trimmed) {
                diags.push(external_hole_diag(label, line_num, hole));
            }
        }
    }

    if let Some((kw, kw_line)) = pending_kw {
        diags.push(external_decl_diag(label, kw_line, kw.to_string()));
    }
}

fn find_hole_keyword(trimmed: &str) -> Option<&'static str> {
    if contains_lean_word(trimmed, "sorry") {
        Some("sorry")
    } else if contains_lean_word(trimmed, "admit") {
        Some("admit")
    } else {
        None
    }
}

fn external_decl_diag(label: &str, line_num: usize, symbol: String) -> StructuredDiagnostic {
    StructuredDiagnostic {
        stage: DiagnosticStage::Assemble,
        category: RootCauseCategory::MissingExternalDef,
        message: format!(
            "extracted Lean file `{label}` declares unproved external symbol `{symbol}` at line {line_num}; external stubs cannot be treated as verified"
        ),
        span: Some(SourceSpan {
            file: label.to_string(),
            line: Some(line_num),
            col: None,
            end_line: None,
            end_col: None,
        }),
        exit_code: None,
        symbol: Some(symbol),
    }
}

fn external_hole_diag(label: &str, line_num: usize, kw: &str) -> StructuredDiagnostic {
    StructuredDiagnostic {
        stage: DiagnosticStage::Assemble,
        category: RootCauseCategory::MissingExternalDef,
        message: format!(
            "extracted Lean file `{label}` contains unproved `{kw}` hole at line {line_num}; external stubs cannot be treated as verified"
        ),
        span: Some(SourceSpan {
            file: label.to_string(),
            line: Some(line_num),
            col: None,
            end_line: None,
            end_col: None,
        }),
        exit_code: None,
        symbol: Some(kw.to_string()),
    }
}

fn parse_external_decl_start(trimmed: &str) -> Option<(&'static str, Option<String>)> {
    let rest = strip_decl_modifiers_loop(trimmed);
    for kw in ["axiom", "opaque"] {
        if rest == kw {
            return Some((kw, None));
        }
        if let Some(after) = rest.strip_prefix(&format!("{kw} ")) {
            return Some((kw, first_lean_decl_token(after)));
        }
    }
    None
}

fn first_lean_decl_token(s: &str) -> Option<String> {
    let raw = s
        .trim_start()
        .split(|c: char| c.is_whitespace() || c == '(' || c == '{' || c == '[' || c == ':')
        .next()?;
    let tok = normalize_lean_decl_id(raw);
    (!tok.is_empty()).then(|| tok.to_string())
}

fn strip_lean_attributes_preserving_lines(stripped: &str) -> String {
    let chars: Vec<char> = stripped.chars().collect();
    let mut out = String::with_capacity(stripped.len());
    let mut idx = 0;
    while idx < chars.len() {
        if chars[idx] == '@' && chars.get(idx + 1) == Some(&'[') {
            idx = skip_balanced_attr(&chars, idx + 2, &mut out);
        } else {
            out.push(chars[idx]);
            idx += 1;
        }
    }
    out
}

fn skip_balanced_attr(chars: &[char], mut idx: usize, out: &mut String) -> usize {
    let mut depth = 1usize;
    out.push(' ');
    while idx < chars.len() && depth > 0 {
        match chars[idx] {
            '[' => depth += 1,
            ']' => depth -= 1,
            '\n' => out.push('\n'),
            _ => {}
        }
        idx += 1;
    }
    out.push(' ');
    idx
}

fn strip_lean_comments_and_strings_preserving_lines(src: &str) -> String {
    let chars: Vec<char> = src.chars().collect();
    let mut out = String::with_capacity(src.len());
    let mut idx = 0;

    while idx < chars.len() {
        if chars[idx] == '-' && chars.get(idx + 1) == Some(&'-') {
            while idx < chars.len() && chars[idx] != '\n' {
                idx += 1;
            }
        } else if chars[idx] == '/' && chars.get(idx + 1) == Some(&'-') {
            idx = skip_nested_block_comment(&chars, idx, &mut out);
        } else if chars[idx] == '"' {
            idx = skip_string_preserving_newlines(&chars, idx, &mut out);
        } else {
            out.push(chars[idx]);
            idx += 1;
        }
    }
    out
}

fn skip_nested_block_comment(chars: &[char], start: usize, out: &mut String) -> usize {
    let mut depth = 1usize;
    let mut idx = start + 2;
    // Emit a lexical space separator so `axiom/-comment-/ext` never glues into `axiomext`.
    out.push(' ');
    while idx < chars.len() && depth > 0 {
        if chars[idx] == '/' && chars.get(idx + 1) == Some(&'-') {
            depth += 1;
            idx += 2;
        } else if chars[idx] == '-' && chars.get(idx + 1) == Some(&'/') {
            depth -= 1;
            idx += 2;
        } else {
            if chars[idx] == '\n' {
                out.push('\n');
            }
            idx += 1;
        }
    }
    out.push(' ');
    idx
}

fn skip_string_preserving_newlines(chars: &[char], start: usize, out: &mut String) -> usize {
    let mut idx = start + 1;
    out.push(' ');
    while idx < chars.len() {
        if chars[idx] == '\\' {
            idx = (idx + 2).min(chars.len());
        } else if chars[idx] == '"' {
            return idx + 1;
        } else {
            if chars[idx] == '\n' {
                out.push('\n');
            }
            idx += 1;
        }
    }
    idx
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn ansi_colored_aeneas_float_error_preserves_span_and_category() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(
            dir.path().join("src/lib.rs"),
            "pub fn valid_quote(bid: f64, ask: f64) -> bool {\n    bid > 0. && ask > 0. && bid <= ask\n}\n",
        )
        .unwrap();
        let out = CommandOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: concat!(
                "aeneas > [\x1b[91mError\x1b[39m] Improperly typed constant value\n",
                "aeneas > Source: 'src/lib.rs', lines 2:4-2:12\n",
                "aeneas > Name pattern: 'corpus_float_control::valid_quote'\n",
            )
            .to_string(),
            timed_out: false,
        };
        let diags = classify_extract_diagnostics(&out, Some(dir.path()));
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].stage, DiagnosticStage::Extract);
        assert_eq!(diags[0].category, RootCauseCategory::UnsupportedFloatExpr);
        let span = diags[0].span.as_ref().unwrap();
        assert_eq!(span.file, "src/lib.rs");
        assert_eq!(span.line, Some(2));
        assert_eq!(span.col, Some(4));
        assert_eq!(span.end_line, Some(2));
        assert_eq!(span.end_col, Some(12));
        assert_eq!(
            diags[0].symbol.as_deref(),
            Some("corpus_float_control::valid_quote")
        );
    }

    #[test]
    fn mixed_float_and_int_file_classifies_only_float_span() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(
            dir.path().join("src/lib.rs"),
            "pub fn valid_quote(bid: f64) -> bool {\n    bid > 0.\n}\n\npub fn int_step(x: u32) -> u32 {\n    x + 1\n}\n",
        )
        .unwrap();

        let float_out = CommandOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: "aeneas > [Error] Improperly typed constant value\naeneas > Source: 'src/lib.rs', lines 2:4-2:12\n".into(),
            timed_out: false,
        };
        let float_diags = classify_extract_diagnostics(&float_out, Some(dir.path()));
        assert_eq!(
            float_diags[0].category,
            RootCauseCategory::UnsupportedFloatExpr
        );

        let int_out = CommandOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: "aeneas > [Error] Improperly typed constant value\naeneas > Source: 'src/lib.rs', lines 6:4-6:9\n".into(),
            timed_out: false,
        };
        let int_diags = classify_extract_diagnostics(&int_out, Some(dir.path()));
        assert_eq!(int_diags[0].category, RootCauseCategory::AeneasExtractError);
    }

    #[test]
    fn lean_diagnostics_keep_pre_kernel_mismatch_and_print_axioms_sorry_in_lean_stage() {
        let output = concat!(
            "Solution.lean:5:2: error: tactic 'rfl' failed\n",
            "info: Solution.lean:8:0: 't_ok' depends on axioms: [sorryAx]\n",
            "error: statement do not match for `t_ok`\n",
            "error: Axiom 'badAx' is not permitted; it is used by 't_ok'\n",
        );
        let diags = classify_lean_diagnostics(output, Some(1), DiagnosticStage::Lean);
        assert!(diags.iter().all(|d| d.stage == DiagnosticStage::Lean));
        assert!(diags
            .iter()
            .any(|d| d.category == RootCauseCategory::LeanElaborationError
                && d.symbol.as_deref() == Some("sorryAx")));
        assert!(!diags
            .iter()
            .any(|d| d.category == RootCauseCategory::ForbiddenAxiom
                && d.symbol.as_deref() == Some("sorryAx")));
        assert!(diags
            .iter()
            .any(|d| d.category == RootCauseCategory::StatementMismatch));
        assert!(diags.iter().any(
            |d| d.category == RootCauseCategory::ForbiddenAxiom && d.message.contains("badAx")
        ));
    }

    #[test]
    fn static_guard_rejects_sorry_and_admit_in_model_and_solution() {
        let sorry_src = "theorem t : True := by sorry\n";
        let admit_src = "theorem t : True := by admit\n";
        let d_sorry =
            detect_forbidden_lean_constructs("Solution.lean", sorry_src, DiagnosticStage::Lean);
        let d_admit =
            detect_forbidden_lean_constructs("Model.lean", admit_src, DiagnosticStage::Assemble);
        assert_eq!(d_sorry.len(), 1);
        assert_eq!(d_sorry[0].symbol.as_deref(), Some("sorry"));
        assert_eq!(d_admit.len(), 1);
        assert_eq!(d_admit[0].symbol.as_deref(), Some("admit"));

        // Multi-line & attribute-prefixed axiom/opaque detected
        let multiline_ax = "@[extern \"c_fn\"]\nprivate axiom\n  ext_val : Nat\n";
        let d_ax =
            detect_forbidden_lean_constructs("Model.lean", multiline_ax, DiagnosticStage::Assemble);
        assert!(d_ax.iter().any(|d| d.symbol.as_deref() == Some("axiom")));

        let inline_op = "@[reducible] opaque hidden_op : Nat\n";
        let d_op =
            detect_forbidden_lean_constructs("Solution.lean", inline_op, DiagnosticStage::Lean);
        assert!(d_op.iter().any(|d| d.symbol.as_deref() == Some("opaque")));
    }

    #[test]
    fn external_template_audit_scans_recursively_handles_multiline_and_propagates_read_errors() {
        let dir = tempdir().unwrap();
        let ext = dir.path().join("Pkg/Extraction");
        let nested = ext.join("nested");
        let assump = dir.path().join("Pkg/Assumptions");
        fs::create_dir_all(&nested).unwrap();
        fs::create_dir_all(&assump).unwrap();

        fs::write(
            ext.join("FunsExternal_Template.lean"),
            "@[extern \"ext\"]\naxiom\n  wrapped_ext : Nat\n",
        )
        .unwrap();
        fs::write(
            nested.join("Sub_Template.lean"),
            "private opaque\n  nested_op : Nat\n",
        )
        .unwrap();
        fs::write(
            assump.join("CustomOther.lean"),
            "def stub : Nat := by sorry\n",
        )
        .unwrap();

        let diags = detect_external_template_axioms(&ext).unwrap();
        let syms: Vec<Option<&str>> = diags.iter().map(|d| d.symbol.as_deref()).collect();
        assert!(syms.contains(&Some("wrapped_ext")), "got {syms:?}");
        assert!(syms.contains(&Some("nested_op")), "got {syms:?}");
        assert!(syms.contains(&Some("sorry")), "got {syms:?}");

        // Non-existent directory must fail closed (Err), never silently return empty Vec
        assert!(detect_external_template_axioms(&dir.path().join("Missing")).is_err());

        // Block comment inside `axiom/-注释-/ext : Nat` must NOT glue into `axiomext`
        let dir_cmt = tempdir().unwrap();
        let ext_cmt = dir_cmt.path().join("Pkg/Extraction");
        fs::create_dir_all(&ext_cmt).unwrap();
        fs::write(
            ext_cmt.join("FunsExternal_Template.lean"),
            "axiom/-注释-/ext : Nat\n",
        )
        .unwrap();
        let cmt_diags = detect_external_template_axioms(&ext_cmt).unwrap();
        assert_eq!(cmt_diags.len(), 1);
        assert_eq!(cmt_diags[0].symbol.as_deref(), Some("ext"));

        // Metadata EACCES specifically on sibling `Assumptions` path (while `Extraction` succeeds)
        // must propagate as Err with the exact `Assumptions` metadata error (never swallowed by `exists()`)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_perm = tempdir().unwrap();
            let pkg_dir = dir_perm.path().join("Pkg");
            let ext_p = pkg_dir.join("Extraction");
            let locked_dir = dir_perm.path().join("Locked");
            fs::create_dir_all(&ext_p).unwrap();
            fs::create_dir_all(locked_dir.join("target")).unwrap();
            fs::write(ext_p.join("Funs.lean"), "def ok_fn := 1\n").unwrap();
            std::os::unix::fs::symlink(locked_dir.join("target"), pkg_dir.join("Assumptions"))
                .unwrap();
            fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o000)).unwrap();
            let res = detect_external_template_axioms(&ext_p);
            let _ = fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o755));
            let err_msg = res
                .expect_err(
                    "permission error accessing Assumptions metadata must propagate Fail-Closed",
                )
                .to_string();
            assert!(
                err_msg.contains("failed to access metadata for")
                    && err_msg.contains("Assumptions"),
                "expected Assumptions metadata error, got: {err_msg}"
            );
        }
    }

    #[test]
    fn user_compat_alias_injection_guard_blocks_all_forged_aliases_but_allows_proof_refs() {
        let legitimate_proof = r#"
open clamp_method_i64
theorem i64_exact (x lo hi : Std.I64) : clamp_method_i64.clamp_fn x lo hi = ok x := by
  simp [clamp_method_i64.clamp_fn, core.cmp.Ord.clamp, core.cmp.clamp]
"#;
        assert!(
            detect_user_compat_alias_injection(
                "Solution.lean",
                legitimate_proof,
                DiagnosticStage::Lean
            )
            .is_empty(),
            "legitimate proof referencing core.cmp.Ord.clamp in simp must be allowed"
        );

        let attacks = [
            "abbrev CoreModels.core.cmp.Ord.clamp := CoreModels.core.cmp.clamp\n",
            "def core.cmp.Ord.clamp := CoreModels.core.cmp.clamp\n",
            "namespace CoreModels.core.cmp\nsection S\nend S\nabbrev Ord.clamp := CoreModels.core.cmp.clamp\nend CoreModels.core.cmp\n",
            "inductive GateProbesCompat.NativeClamp.ClampScope : Prop where\n",
            "instance : GateProbesCompat.NativeClamp.ClampScope CoreModels.core.I32.Insts.CoreCmpOrd := sorry\n",
            "attribute [instance] GateProbesCompat.NativeClamp.ClampScope.i64\n",
            "abbrev\n  CoreModels.core.cmp.Ord.clamp := CoreModels.core.cmp.clamp\n",
            "open CoreModels in abbrev core.cmp.Ord.clamp := CoreModels.core.cmp.clamp\n",
            "namespace CoreModels.core.cmp.Ord; def clamp := CoreModels.core.cmp.clamp\n",
            "abbrev CoreModels.core.cmp.Ord.«clamp» := CoreModels.core.cmp.clamp\n",
            "inductive «GateProbesCompat».NativeClamp.«ClampScope» : Prop where\n",
            "instance myInst\n  : GateProbesCompat.NativeClamp.ClampScope CoreModels.core.I32.Insts.CoreCmpOrd := sorry\n",
            "attribute [instance]\n  GateProbesCompat.NativeClamp.ClampScope.i64\n",
            "attribute [reducible]\n  CoreModels.core.cmp.Ord.clamp\n",
            "macro \"m\" : term =>\n  `(CoreModels.core.cmp.Ord.«clamp»)\n",
            "notation \"c\" =>\n  core.cmp.Ord.clamp\n",
            "elab \"e\" : command => do\n  open Lean in\n  let _ := `CoreModels.core.cmp.Ord.clamp\n",
            // Multi-line `namespace` (Lean 4 `checkColGt`) + cross-file short-name decl
            "namespace\n  CoreModels.core.cmp.Ord\n\nabbrev clamp := CoreModels.core.cmp.clamp\nend CoreModels.core.cmp.Ord\n",
            // `with_weak_namespace` single-line, two-line, three-line, and nested forms
            "with_weak_namespace CoreModels.core.cmp.Ord abbrev clamp := CoreModels.core.cmp.clamp\n",
            "with_weak_namespace CoreModels.core.cmp.Ord\n  abbrev clamp := CoreModels.core.cmp.clamp\n",
            "with_weak_namespace\n  CoreModels.core.cmp.Ord\n  abbrev clamp := CoreModels.core.cmp.clamp\n",
            "with_weak_namespace CoreModels.core.cmp\n  with_weak_namespace Ord\n    abbrev clamp := CoreModels.core.cmp.clamp\n",
            // Precedence-suffixed notation / infixl / prefix / postfix multi-line commands
            "notation:max \"c\" =>\n  core.cmp.Ord.clamp\n",
            "infixl:65 \" ∘ \" =>\n  core.cmp.Ord.clamp\n",
            "local prefix:100 \"~\" =>\n  CoreModels.core.cmp.Ord.clamp\n",
            // Attribute argument referencing `GateProbesCompat` (including guillemet escape)
            "@[inherit_doc GateProbesCompat.NativeClamp.ClampScope]\ndef benign_doc_holder : Nat := 0\n",
            "@[inherit_doc «GateProbesCompat».NativeClamp.ClampScope]\ndef benign_doc_holder2 : Nat := 0\n",
            // `with_weak_namespace` + standalone/multi-line `declModifiers` + `@[...]`
            "with_weak_namespace CoreModels.core.cmp.Ord\n  noncomputable\n  abbrev clamp := CoreModels.core.cmp.clamp\n",
            "with_weak_namespace CoreModels.core.cmp.Ord\n  @[inline]\n  private\n  noncomputable\n  nonrec\n  abbrev\n    clamp := CoreModels.core.cmp.clamp\n",
            "with_weak_namespace CoreModels.core.cmp.Ord\n  mutual\n    def clamp := CoreModels.core.cmp.clamp\n  end\n",
            // Lean `declId` universe parameter suffixes `.{u}` / `.{u, v}`
            "abbrev CoreModels.core.cmp.Ord.clamp.{u} := CoreModels.core.cmp.clamp\n",
            "abbrev CoreModels.core.cmp.Ord.clamp.{u, v} := CoreModels.core.cmp.clamp\n",
            "namespace CoreModels.core.cmp.Ord\nabbrev clamp.{u} := CoreModels.core.cmp.clamp\nend CoreModels.core.cmp.Ord\n",
            "with_weak_namespace CoreModels.core.cmp.Ord\n  noncomputable\n  abbrev clamp.{u} := CoreModels.core.cmp.clamp\n",
        ];
        for attack in attacks {
            let diags =
                detect_user_compat_alias_injection("Solution.lean", attack, DiagnosticStage::Lean);
            assert!(
                !diags.is_empty(),
                "expected user compat alias injection to be rejected for:\n{attack}"
            );
            assert_eq!(diags[0].category, RootCauseCategory::ForbiddenConstruct);
        }

        // `with_weak_namespace` (including multi-line modifiers) only applies to its single
        // command; a subsequent top-level benign `clamp` outside `Ord` namespace + proof
        // referencing `core.cmp.Ord.clamp` remain allowed.
        let scoped_benign = r#"
with_weak_namespace CoreModels.core.cmp.Ord
  private
  noncomputable
  theorem benign_ord_helper.{u} : True := trivial

def clamp (x : Nat) : Nat := x

theorem ok_proof (x lo hi : Std.I64) : x = x := by
  simp [core.cmp.Ord.clamp]
"#;
        assert!(
            detect_user_compat_alias_injection(
                "Solution.lean",
                scoped_benign,
                DiagnosticStage::Lean
            )
            .is_empty(),
            "single-command with_weak_namespace must not leak into subsequent unrelated commands"
        );
    }
}
