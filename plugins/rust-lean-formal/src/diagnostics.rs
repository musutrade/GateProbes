use crate::process::CommandOutput;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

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
    let (start_s, end_s) = range.split_once('-')?;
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
    let mut diags = Vec::new();
    for (idx, line) in stripped.lines().enumerate() {
        for kw in [
            "sorry",
            "sorryAx",
            "admit",
            "axiom",
            "opaque",
            "native_decide",
        ] {
            if line_has_forbidden_keyword(line, kw) {
                diags.push(StructuredDiagnostic {
                    stage,
                    category: RootCauseCategory::ForbiddenConstruct,
                    message: format!(
                        "forbidden Lean construct `{kw}` found in `{file_label}` at line {}",
                        idx + 1
                    ),
                    span: Some(SourceSpan {
                        file: file_label.to_string(),
                        line: Some(idx + 1),
                        col: None,
                        end_line: None,
                        end_col: None,
                    }),
                    exit_code: None,
                    symbol: Some(kw.to_string()),
                });
            }
        }
    }
    diags
}

fn line_has_forbidden_keyword(line: &str, kw: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with("#print axioms") {
        return false;
    }
    if matches!(kw, "axiom" | "opaque") {
        return has_decl_keyword(trimmed, kw);
    }
    contains_lean_word(trimmed, kw)
}

fn has_decl_keyword(trimmed: &str, kw: &str) -> bool {
    let mut rest = trimmed;
    for modifier in [
        "private ",
        "protected ",
        "noncomputable ",
        "unsafe ",
        "partial ",
        "public ",
        "meta ",
    ] {
        if let Some(after) = rest.strip_prefix(modifier) {
            rest = after.trim_start();
        }
    }
    rest.starts_with(&format!("{kw} "))
}

fn contains_lean_word(text: &str, word: &str) -> bool {
    text.split(|c: char| !c.is_alphanumeric() && c != '_')
        .any(|tok| tok == word)
}

/// Inspect Aeneas-generated `FunsExternal*` / `TypesExternal*` template files for unproved
/// `axiom` or `opaque` external declarations and fail closed so template stubs are never
/// counted as verified.
pub fn detect_external_template_axioms(extraction_dir: &Path) -> Vec<StructuredDiagnostic> {
    let mut candidates = vec![
        extraction_dir.join("FunsExternal_Template.lean"),
        extraction_dir.join("FunsExternal.lean"),
        extraction_dir.join("TypesExternal_Template.lean"),
        extraction_dir.join("TypesExternal.lean"),
    ];
    if let Some(parent) = extraction_dir.parent() {
        let assumptions = parent.join("Assumptions");
        candidates.push(assumptions.join("FunsExternal.lean"));
        candidates.push(assumptions.join("TypesExternal.lean"));
    }
    let mut diags = Vec::new();
    for path in candidates {
        if !path.is_file() {
            continue;
        }
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        let label = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("FunsExternal.lean");
        collect_external_decl_diags(label, &content, &mut diags);
    }
    diags
}

fn collect_external_decl_diags(label: &str, content: &str, diags: &mut Vec<StructuredDiagnostic>) {
    let stripped = strip_lean_comments_and_strings_preserving_lines(content);
    for (idx, line) in stripped.lines().enumerate() {
        let trimmed = line.trim();
        if let Some(symbol) = extract_external_decl_symbol(trimmed) {
            diags.push(StructuredDiagnostic {
                stage: DiagnosticStage::Assemble,
                category: RootCauseCategory::MissingExternalDef,
                message: format!(
                    "external template `{label}` declares unproved external symbol `{symbol}` at line {}; external stubs cannot be treated as verified",
                    idx + 1
                ),
                span: Some(SourceSpan {
                    file: label.to_string(),
                    line: Some(idx + 1),
                    col: None,
                    end_line: None,
                    end_col: None,
                }),
                exit_code: None,
                symbol: Some(symbol),
            });
        } else if !trimmed.starts_with("#print axioms")
            && (contains_lean_word(trimmed, "sorry") || contains_lean_word(trimmed, "admit"))
        {
            let kw = if contains_lean_word(trimmed, "sorry") {
                "sorry"
            } else {
                "admit"
            };
            diags.push(StructuredDiagnostic {
                stage: DiagnosticStage::Assemble,
                category: RootCauseCategory::MissingExternalDef,
                message: format!(
                    "external template `{label}` contains unproved `{kw}` hole at line {}; external stubs cannot be treated as verified",
                    idx + 1
                ),
                span: Some(SourceSpan {
                    file: label.to_string(),
                    line: Some(idx + 1),
                    col: None,
                    end_line: None,
                    end_col: None,
                }),
                exit_code: None,
                symbol: Some(kw.to_string()),
            });
        }
    }
}

fn extract_external_decl_symbol(trimmed: &str) -> Option<String> {
    let mut rest = trimmed;
    for modifier in [
        "private ",
        "protected ",
        "noncomputable ",
        "public ",
        "meta ",
    ] {
        if let Some(after) = rest.strip_prefix(modifier) {
            rest = after.trim_start();
        }
    }
    let after_kw = rest
        .strip_prefix("axiom ")
        .or_else(|| rest.strip_prefix("opaque "))?;
    let name = after_kw
        .split(|c: char| c.is_whitespace() || c == '(' || c == '{' || c == ':')
        .next()?;
    (!name.is_empty()).then(|| name.to_string())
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
    }
}
