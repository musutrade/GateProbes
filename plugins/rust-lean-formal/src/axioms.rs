use anyhow::{bail, Result};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

pub const DEFAULT_ALLOWED_AXIOMS: &[&str] = &["propext", "Classical.choice", "Quot.sound"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TheoremReport {
    pub theorem: String,
    pub printed_name: Option<String>,
    pub axioms: Vec<String>,
    pub forbidden_axioms: Vec<String>,
    pub verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AxiomAudit {
    pub theorems: Vec<TheoremReport>,
    pub errors: Vec<String>,
}

/// Returns true if an axiom compromises Lean kernel soundness and may never be allowlisted.
pub fn is_unconditionally_forbidden_axiom(axiom: &str) -> bool {
    let trimmed = axiom.trim();
    trimmed == "sorryAx"
        || trimmed.ends_with(".sorryAx")
        || trimmed == "Lean.ofReduceBool"
        || trimmed == "Lean.ofReduceNat"
        || trimmed == "Lean.trustCompiler"
        || trimmed.ends_with("_native")
        || trimmed.contains("._native")
}

pub fn validate_allowlist(raw: &[String]) -> Result<BTreeSet<String>> {
    let mut allowed = BTreeSet::new();
    for item in raw {
        let name = item.trim();
        if name.is_empty() {
            continue;
        }
        if is_unconditionally_forbidden_axiom(name) {
            bail!("axiom `{name}` is unconditionally forbidden and cannot be allowlisted");
        }
        allowed.insert(name.to_string());
    }
    Ok(allowed)
}

/// Parse single-line and multiline `#print axioms` output emitted by Lean 4.
pub fn parse_printed_axioms(lean_output: &str) -> BTreeMap<String, Vec<String>> {
    let mut map = BTreeMap::new();
    let bytes = lean_output.as_bytes();
    let mut pos = 0;

    while pos < bytes.len() {
        let Some(quote_offset) = lean_output[pos..].find('\'') else {
            break;
        };
        let name_start = pos + quote_offset + 1;
        let Some(name_end_rel) = lean_output[name_start..].find('\'') else {
            break;
        };
        let name_end = name_start + name_end_rel;
        let name = &lean_output[name_start..name_end];
        let rest = &lean_output[name_end + 1..];

        if let Some((axioms, consumed)) = parse_axiom_clause(rest) {
            if !name.is_empty() && !name.contains('\n') {
                map.insert(name.to_string(), axioms);
            }
            pos = name_end + 1 + consumed;
        } else {
            pos = name_start;
        }
    }

    map
}

fn parse_axiom_clause(rest: &str) -> Option<(Vec<String>, usize)> {
    let trimmed = rest.trim_start_matches([' ', '\t']);
    let leading = rest.len() - trimmed.len();
    if let Some(after) = trimmed.strip_prefix("does not depend on any axioms") {
        let consumed = leading + (trimmed.len() - after.len());
        return Some((Vec::new(), consumed));
    }
    let after_prefix = trimmed.strip_prefix("depends on axioms:")?;
    let after_ws = after_prefix.trim_start();
    let bracket_body = after_ws.strip_prefix('[')?;
    let close_idx = bracket_body.find(']')?;
    let inside = &bracket_body[..close_idx];
    let axioms = inside
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect();
    let consumed = rest.len() - bracket_body.len() + close_idx + 1;
    Some((axioms, consumed))
}

/// Discover theorem names referenced by `#print axioms <name>` in Lean spec sources,
/// ignoring `--` line comments, nested `/- ... -/` block comments, and string literals.
pub fn discover_printed_theorems(spec_sources: &[&str]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut ordered = Vec::new();
    for source in spec_sources {
        let stripped = strip_lean_comments_and_strings(source);
        for name in extract_print_axiom_targets(&stripped) {
            if seen.insert(name.clone()) {
                ordered.push(name);
            }
        }
    }
    ordered
}

fn strip_lean_comments_and_strings(src: &str) -> String {
    let chars: Vec<char> = src.chars().collect();
    let mut out = String::with_capacity(src.len());
    let mut idx = 0;

    while idx < chars.len() {
        if let Some(next) = skip_line_comment(&chars, idx) {
            out.push('\n');
            idx = next;
        } else if let Some(next) = skip_block_comment(&chars, idx) {
            out.push(' ');
            idx = next;
        } else if let Some(next) = skip_string_literal(&chars, idx) {
            out.push(' ');
            idx = next;
        } else {
            out.push(chars[idx]);
            idx += 1;
        }
    }

    out
}

fn skip_line_comment(chars: &[char], idx: usize) -> Option<usize> {
    if chars.get(idx) == Some(&'-') && chars.get(idx + 1) == Some(&'-') {
        let mut cur = idx + 2;
        while cur < chars.len() && chars[cur] != '\n' {
            cur += 1;
        }
        return Some(cur.saturating_add(1).min(chars.len()));
    }
    None
}

fn skip_block_comment(chars: &[char], idx: usize) -> Option<usize> {
    if chars.get(idx) != Some(&'/') || chars.get(idx + 1) != Some(&'-') {
        return None;
    }
    let mut depth = 1usize;
    let mut cur = idx + 2;
    while cur < chars.len() && depth > 0 {
        if chars[cur] == '/' && chars.get(cur + 1) == Some(&'-') {
            depth += 1;
            cur += 2;
        } else if chars[cur] == '-' && chars.get(cur + 1) == Some(&'/') {
            depth -= 1;
            cur += 2;
        } else {
            cur += 1;
        }
    }
    Some(cur)
}

fn skip_string_literal(chars: &[char], idx: usize) -> Option<usize> {
    if chars.get(idx) != Some(&'"') {
        return None;
    }
    let mut cur = idx + 1;
    while cur < chars.len() {
        if chars[cur] == '\\' {
            cur = (cur + 2).min(chars.len());
        } else if chars[cur] == '"' {
            return Some(cur + 1);
        } else {
            cur += 1;
        }
    }
    Some(cur)
}

fn extract_print_axiom_targets(stripped: &str) -> Vec<String> {
    let mut targets = Vec::new();
    for line in stripped.lines() {
        let trimmed = line.trim();
        let Some(after_print) = trimmed.strip_prefix("#print") else {
            continue;
        };
        if !after_print.starts_with(char::is_whitespace) {
            continue;
        }
        let mut parts = after_print.split_whitespace();
        if parts.next() != Some("axioms") {
            continue;
        }
        if let Some(target) = parts.next() {
            let clean = target.trim_matches(|c: char| c == '`' || c == ';');
            if !clean.is_empty() {
                targets.push(clean.to_string());
            }
        }
    }
    targets
}

/// Extract counterexample diagnostics emitted by tactics such as `bv_decide` or `omega`.
pub fn extract_counterexamples(lean_output: &str) -> Vec<String> {
    let lines: Vec<&str> = lean_output.lines().collect();
    let mut findings = Vec::new();
    let mut idx = 0;

    while idx < lines.len() {
        if lines[idx].to_ascii_lowercase().contains("counterexample") {
            let (snippet, next_idx) = collect_counterexample_block(&lines, idx);
            findings.push(snippet.join(" | "));
            idx = next_idx;
        } else {
            idx += 1;
        }
    }

    findings
}

fn collect_counterexample_block(lines: &[&str], start: usize) -> (Vec<String>, usize) {
    let mut snippet = vec![lines[start].trim().to_string()];
    let mut idx = start + 1;

    while idx < lines.len() {
        let raw = lines[idx].trim_end();
        if raw.trim().is_empty() {
            if snippet.len() > 1 {
                break;
            }
            idx += 1;
            continue;
        }
        if is_diagnostic_boundary(raw) {
            break;
        }
        snippet.push(raw.trim().to_string());
        idx += 1;
    }

    (snippet, idx)
}

fn is_diagnostic_boundary(line: &str) -> bool {
    if line.starts_with('\'') && line.contains("depends on axioms:") {
        return true;
    }
    if line.starts_with('\'') && line.contains("does not depend on any axioms") {
        return true;
    }
    looks_like_lean_location_header(line)
}

fn looks_like_lean_location_header(line: &str) -> bool {
    let Some(first_colon) = line.find(':') else {
        return false;
    };
    let rest = &line[first_colon + 1..];
    let mut segments = rest.splitn(3, ':');
    let line_num = segments.next().unwrap_or("");
    let col_num = segments.next().unwrap_or("");
    let tail = segments.next().unwrap_or("").trim_start();
    !line_num.is_empty()
        && line_num.chars().all(|c| c.is_ascii_digit())
        && !col_num.is_empty()
        && col_num.chars().all(|c| c.is_ascii_digit())
        && (tail.starts_with("error:") || tail.starts_with("warning:"))
}

/// Fail-closed audit of required theorems against Lean exit status and `#print axioms` output.
pub fn verify_axioms(
    lean_output: &str,
    lean_exit_code: i32,
    required_theorems: &[String],
    allowed_axioms: &BTreeSet<String>,
) -> AxiomAudit {
    let axioms_map = parse_printed_axioms(lean_output);
    let mut theorems = Vec::new();
    let mut errors = Vec::new();

    if lean_exit_code != 0 {
        errors.push(format!("lean exited with non-zero code {lean_exit_code}"));
    }
    if required_theorems.is_empty() {
        errors.push("zero required theorems configured or discovered".to_string());
    }

    for theorem in required_theorems {
        let report = evaluate_theorem(
            theorem,
            &axioms_map,
            lean_exit_code,
            allowed_axioms,
            &mut errors,
        );
        theorems.push(report);
    }

    AxiomAudit { theorems, errors }
}

fn evaluate_theorem(
    theorem: &str,
    axioms_map: &BTreeMap<String, Vec<String>>,
    lean_exit_code: i32,
    allowed_axioms: &BTreeSet<String>,
    errors: &mut Vec<String>,
) -> TheoremReport {
    let Some((printed_name, used)) = lookup_printed_theorem(theorem, axioms_map) else {
        errors.push(format!("missing `#print axioms {theorem}` output"));
        return TheoremReport {
            theorem: theorem.to_string(),
            printed_name: None,
            axioms: Vec::new(),
            forbidden_axioms: vec!["<missing-axiom-print>".to_string()],
            verified: false,
        };
    };

    let forbidden: Vec<String> = used
        .iter()
        .filter(|ax| is_unconditionally_forbidden_axiom(ax) || !allowed_axioms.contains(*ax))
        .cloned()
        .collect();

    if !forbidden.is_empty() {
        errors.push(format!(
            "theorem `{theorem}` depends on forbidden axioms: [{}]",
            forbidden.join(", ")
        ));
    }

    TheoremReport {
        theorem: theorem.to_string(),
        printed_name: Some(printed_name.to_string()),
        axioms: used.clone(),
        forbidden_axioms: forbidden.clone(),
        verified: lean_exit_code == 0 && forbidden.is_empty(),
    }
}

fn lookup_printed_theorem<'a>(
    theorem: &str,
    axioms_map: &'a BTreeMap<String, Vec<String>>,
) -> Option<(&'a str, &'a Vec<String>)> {
    if let Some((key, val)) = axioms_map.get_key_value(theorem) {
        return Some((key.as_str(), val));
    }
    if theorem.contains('.') {
        return None;
    }
    let suffix = format!(".{theorem}");
    let mut matches = axioms_map.iter().filter(|(key, _)| key.ends_with(&suffix));
    let first = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    Some((first.0.as_str(), first.1))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_allowed() -> BTreeSet<String> {
        DEFAULT_ALLOWED_AXIOMS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    }

    #[test]
    fn parses_multiline_and_zero_axiom_outputs() {
        let output = r#"
'ready_matches_spec' depends on axioms: [propext,
 Classical.choice,
 Quot.sound]
'ready_minute_irrelevant' does not depend on any axioms
'ns.helper' depends on axioms: [propext, Quot.sound]
"#;
        let parsed = parse_printed_axioms(output);
        assert_eq!(
            parsed.get("ready_matches_spec").unwrap(),
            &vec!["propext", "Classical.choice", "Quot.sound"]
        );
        assert!(parsed.get("ready_minute_irrelevant").unwrap().is_empty());
        assert_eq!(
            parsed.get("ns.helper").unwrap(),
            &vec!["propext", "Quot.sound"]
        );
    }

    #[test]
    fn rejects_sorry_ax_even_when_lean_exits_zero() {
        let output = "'thm_cheat' depends on axioms: [propext, sorryAx, Quot.sound]\n";
        let audit = verify_axioms(output, 0, &["thm_cheat".to_string()], &default_allowed());
        assert!(!audit.errors.is_empty());
        assert!(audit.errors[0].contains("sorryAx"));
        assert!(!audit.theorems[0].verified);
        assert_eq!(audit.theorems[0].forbidden_axioms, vec!["sorryAx"]);
    }

    #[test]
    fn rejects_native_reduction_and_custom_axioms() {
        let output = r#"
'thm_native' depends on axioms: [propext, Lean.ofReduceBool, thm_native._native.decide.1]
'thm_custom' depends on axioms: [propext, my_unchecked_axiom]
"#;
        let audit = verify_axioms(
            output,
            0,
            &["thm_native".to_string(), "thm_custom".to_string()],
            &default_allowed(),
        );
        assert_eq!(audit.errors.len(), 2);
        assert!(!audit.theorems[0].verified);
        assert!(audit.theorems[0]
            .forbidden_axioms
            .contains(&"Lean.ofReduceBool".to_string()));
        assert!(audit.theorems[0]
            .forbidden_axioms
            .contains(&"thm_native._native.decide.1".to_string()));
        assert!(!audit.theorems[1].verified);
        assert_eq!(
            audit.theorems[1].forbidden_axioms,
            vec!["my_unchecked_axiom"]
        );
    }

    #[test]
    fn rejects_missing_theorem_and_zero_theorems_fail_closed() {
        let output = "'only_one' does not depend on any axioms\n";
        let audit = verify_axioms(
            output,
            0,
            &["only_one".to_string(), "missing_thm".to_string()],
            &default_allowed(),
        );
        assert!(audit.theorems[0].verified);
        assert!(!audit.theorems[1].verified);
        assert!(audit.errors.iter().any(|e| e.contains("missing_thm")));

        let empty_audit = verify_axioms(output, 0, &[], &default_allowed());
        assert!(empty_audit
            .errors
            .iter()
            .any(|e| e.contains("zero required theorems")));
    }

    #[test]
    fn discovers_print_axioms_ignoring_comments_and_strings() {
        let spec = r##"
-- #print axioms commented_out
/-
  /- nested #print axioms nested_commented -/
  #print axioms block_commented
-/
def note := "#print axioms inside_string"
#print axioms real_thm_one
  #print   axioms   ns.real_thm_two
#print axioms real_thm_one
"##;
        let found = discover_printed_theorems(&[spec]);
        assert_eq!(found, vec!["real_thm_one", "ns.real_thm_two"]);
    }

    #[test]
    fn extracts_bv_decide_counterexamples() {
        let lean_out = r#"
Verify.lean:18:72: error: The prover found a counterexample, consider the following assignment:
target = 0#32
daily = 0#32
minute = 0#32
Verify.lean:25:0: warning: declaration uses 'sorry'
'ready_matches_spec' depends on axioms: [propext]
"#;
        let ces = extract_counterexamples(lean_out);
        assert_eq!(ces.len(), 1);
        assert!(ces[0].contains("counterexample"));
        assert!(ces[0].contains("target = 0#32"));
        assert!(ces[0].contains("minute = 0#32"));
        assert!(!ces[0].contains("warning:"));
    }

    #[test]
    fn validates_allowlist_cannot_permit_sorry_or_native() {
        assert!(validate_allowlist(&["sorryAx".into()]).is_err());
        assert!(validate_allowlist(&["foo._native".into()]).is_err());
        assert!(validate_allowlist(&["Lean.trustCompiler".into()]).is_err());
        assert!(validate_allowlist(&["propext".into(), "Quot.sound".into()]).is_ok());
    }
}
