//! Zero-allowlist Tree-sitter Rust function inventory and cyclomatic complexity engine.
//!
//! Emits production functions, methods, and default trait methods with folded nested
//! closure complexity (`rust-treesitter-decisions/v1`). Excludes `#[cfg(test)]` modules
//! and items as well as `#[test]` / `#[*::test]` / `#[rstest]` functions.

use serde::Serialize;
use tree_sitter::{Node, Parser, Point};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TreeSitterCallable {
    pub name: String,
    pub qualified_name: String,
    pub kind: &'static str,
    pub start: [usize; 2],
    pub end: [usize; 2],
    pub start_line: usize,
    pub end_line: usize,
    pub complexity: u64,
    pub asynchronous: bool,
    pub excluded_test: bool,
}

pub fn inventory(source: &str) -> Result<Vec<TreeSitterCallable>, String> {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_rust::LANGUAGE.into())
        .map_err(|e| format!("failed to initialize tree-sitter-rust: {e}"))?;
    let tree = parser
        .parse(source, None)
        .ok_or_else(|| "tree-sitter failed to produce syntax tree".to_string())?;
    let root = tree.root_node();
    if root.has_error() {
        let pos = first_error_position(root).unwrap_or_else(|| root.start_position());
        return Err(format!(
            "tree-sitter syntax error at line {} column {}",
            pos.row + 1,
            pos.column + 1
        ));
    }
    let mut collector = Collector {
        source: source.as_bytes(),
        functions: Vec::new(),
        parents: Vec::new(),
    };
    collector.visit_container(root, ContainerKind::Module);
    Ok(collector.functions)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ContainerKind {
    Module,
    Impl,
    Trait,
}

struct Collector<'a> {
    source: &'a [u8],
    functions: Vec<TreeSitterCallable>,
    parents: Vec<String>,
}

impl<'a> Collector<'a> {
    fn text(&self, node: Node<'_>) -> &'a str {
        node.utf8_text(self.source).unwrap_or("")
    }

    fn visit_container(&mut self, container: Node<'_>, kind: ContainerKind) {
        if self.container_is_test_only(container) {
            return;
        }
        let mut attrs: Vec<Node<'_>> = Vec::new();
        let mut cursor = container.walk();
        for child in container.children(&mut cursor) {
            match child.kind() {
                "attribute_item" => attrs.push(child),
                "line_comment" | "block_comment" => {}
                _ => {
                    self.visit_item(child, kind, &attrs);
                    attrs.clear();
                }
            }
        }
    }

    fn container_is_test_only(&self, container: Node<'_>) -> bool {
        let mut cursor = container.walk();
        for child in container.children(&mut cursor) {
            if child.kind() == "inner_attribute_item" && self.is_test_attribute(child) {
                return true;
            }
        }
        false
    }

    fn visit_item(&mut self, item: Node<'_>, container: ContainerKind, attrs: &[Node<'_>]) {
        if attrs.iter().any(|attr| self.is_test_attribute(*attr)) {
            return;
        }
        match item.kind() {
            "function_item" => self.record_function(item, container),
            "mod_item" => self.visit_mod(item),
            "impl_item" => self.visit_impl(item),
            "trait_item" => self.visit_trait(item),
            _ => {}
        }
    }

    fn visit_mod(&mut self, item: Node<'_>) {
        let Some(body) = item.child_by_field_name("body") else {
            return;
        };
        let name = item
            .child_by_field_name("name")
            .map(|n| self.text(n).to_string())
            .unwrap_or_default();
        self.push_scope_and_visit(name, body, ContainerKind::Module);
    }

    fn visit_impl(&mut self, item: Node<'_>) {
        let Some(body) = item.child_by_field_name("body") else {
            return;
        };
        let ty = item
            .child_by_field_name("type")
            .map(|n| compact_whitespace(self.text(n)))
            .unwrap_or_default();
        let label = match item.child_by_field_name("trait") {
            Some(tr) => format!("<{ty} as {}>", compact_whitespace(self.text(tr))),
            None => ty,
        };
        self.push_scope_and_visit(label, body, ContainerKind::Impl);
    }

    fn visit_trait(&mut self, item: Node<'_>) {
        let Some(body) = item.child_by_field_name("body") else {
            return;
        };
        let name = item
            .child_by_field_name("name")
            .map(|n| self.text(n).to_string())
            .unwrap_or_default();
        self.push_scope_and_visit(name, body, ContainerKind::Trait);
    }

    fn push_scope_and_visit(&mut self, label: String, body: Node<'_>, kind: ContainerKind) {
        let pushed = !label.is_empty();
        if pushed {
            self.parents.push(label);
        }
        self.visit_container(body, kind);
        if pushed {
            self.parents.pop();
        }
    }

    fn record_function(&mut self, item: Node<'_>, container: ContainerKind) {
        let Some(body) = item.child_by_field_name("body") else {
            return;
        };
        let name = item
            .child_by_field_name("name")
            .map(|n| self.text(n).to_string())
            .unwrap_or_else(|| "<anonymous>".to_string());
        let qualified_name = if self.parents.is_empty() {
            name.clone()
        } else {
            format!("{}::{name}", self.parents.join("::"))
        };
        let kind = match container {
            ContainerKind::Module => "function",
            ContainerKind::Impl => "method",
            ContainerKind::Trait => "default-method",
        };
        let start = point_one_based(item.start_position());
        let end = point_one_based(item.end_position());
        let complexity = 1 + count_decisions(body, self.source);
        self.functions.push(TreeSitterCallable {
            name,
            qualified_name,
            kind,
            start,
            end,
            start_line: start[0],
            end_line: end[0],
            complexity,
            asynchronous: self.is_async_function(item),
            excluded_test: false,
        });
    }

    fn is_async_function(&self, item: Node<'_>) -> bool {
        let mut cursor = item.walk();
        for child in item.children(&mut cursor) {
            if child.kind() == "function_modifiers" && self.text(child).contains("async") {
                return true;
            }
        }
        false
    }

    fn is_test_attribute(&self, attr_item: Node<'_>) -> bool {
        let mut cursor = attr_item.walk();
        for child in attr_item.children(&mut cursor) {
            if child.kind() == "attribute" {
                return self.attribute_is_test(child);
            }
        }
        false
    }

    fn attribute_is_test(&self, attr: Node<'_>) -> bool {
        let Some(path_node) = attr.child(0) else {
            return false;
        };
        let path = compact_whitespace(self.text(path_node));
        if is_test_macro_path(&path) {
            return true;
        }
        if path == "cfg"
            && let Some(args) = attr.child_by_field_name("arguments")
        {
            return cfg_expr_is_test_only(self.text(args));
        }
        false
    }
}

fn point_one_based(p: Point) -> [usize; 2] {
    [p.row + 1, p.column + 1]
}

fn compact_whitespace(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn is_test_macro_path(path: &str) -> bool {
    path == "test" || path == "rstest" || path.ends_with("::test") || path.ends_with("::rstest")
}

fn cfg_expr_is_test_only(raw_args: &str) -> bool {
    let inner = strip_outer_parens(raw_args.trim());
    eval_cfg_test_only(inner)
}

fn strip_outer_parens(s: &str) -> &str {
    s.strip_prefix('(')
        .and_then(|rest| rest.strip_suffix(')'))
        .map(str::trim)
        .unwrap_or(s)
}

fn eval_cfg_test_only(expr: &str) -> bool {
    let expr = expr.trim();
    if expr == "test" {
        return true;
    }
    if let Some(inner) = strip_call(expr, "all") {
        let parts = split_top_level(inner);
        return !parts.is_empty() && parts.into_iter().any(eval_cfg_test_only);
    }
    if let Some(inner) = strip_call(expr, "any") {
        let parts = split_top_level(inner);
        return !parts.is_empty() && parts.into_iter().all(eval_cfg_test_only);
    }
    false
}

fn strip_call<'a>(expr: &'a str, name: &str) -> Option<&'a str> {
    let rest = expr.strip_prefix(name)?.trim_start();
    rest.strip_prefix('(')?.strip_suffix(')')
}

fn split_top_level(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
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

fn count_decisions(root: Node<'_>, source: &[u8]) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        total += node_decision_weight(node, source);
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            stack.push(child);
        }
    }
    total
}

fn node_decision_weight(node: Node<'_>, source: &[u8]) -> u64 {
    match node.kind() {
        "if_expression" | "for_expression" | "while_expression" | "try_expression" => 1,
        "binary_expression" => u64::from(is_logical_binary(node, source)),
        "let_declaration" => u64::from(node.child_by_field_name("alternative").is_some()),
        "match_expression" => match_arm_decisions(node),
        "match_pattern" => u64::from(node.child_by_field_name("condition").is_some()),
        _ => 0,
    }
}

fn is_logical_binary(node: Node<'_>, source: &[u8]) -> bool {
    node.child_by_field_name("operator")
        .and_then(|op| op.utf8_text(source).ok())
        .is_some_and(|op| op == "&&" || op == "||")
}

fn match_arm_decisions(match_node: Node<'_>) -> u64 {
    let Some(body) = match_node.child_by_field_name("body") else {
        return 0;
    };
    let mut arms = 0u64;
    let mut cursor = body.walk();
    for child in body.children(&mut cursor) {
        if child.kind() == "match_arm" {
            arms += 1;
        }
    }
    arms.saturating_sub(1)
}

fn first_error_position(root: Node<'_>) -> Option<Point> {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.is_error() || node.is_missing() {
            return Some(node.start_position());
        }
        let mut cursor = node.walk();
        let children: Vec<_> = node.children(&mut cursor).collect();
        for child in children.into_iter().rev() {
            if child.has_error() {
                stack.push(child);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_decisions_and_folded_closures() {
        let src = r#"
fn sample(x: Option<i32>) -> Option<i32> {
    let Some(y) = x else { return None };
    if y > 0 && y < 4 {
        for _ in 0..y {}
    }
    while false {}
    match y {
        0 => {},
        1 if true => {},
        _ => {},
    }
    let f = |z: i32| if z > 0 || z < -5 { 1 } else { 0 };
    let _ = f(y);
    Some(x?)
}
"#;
        let rows = inventory(src).unwrap();
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.name, "sample");
        assert_eq!(row.qualified_name, "sample");
        assert_eq!(row.kind, "function");
        // base(1) + let..else(1) + if(1) + &&(1) + for(1) + while(1)
        // + match(3-1=2) + guard(1) + closure if(1) + closure ||(1) + ?(1) = 12
        assert_eq!(row.complexity, 12);
    }

    #[test]
    fn excludes_cfg_test_modules_and_test_functions_accurately() {
        let src = r#"
pub fn prod_before(x: bool) -> i32 {
    if x { 1 } else { 0 }
}

#[test]
fn unit_test() {
    if true { panic!(); }
}

#[tokio::test(flavor = "multi_thread")]
async fn async_unit_test() {
    if true {}
}

#[cfg(test)]
mod tests {
    use super::*;

    fn helper_inside_cfg_test(x: bool) -> i32 {
        if x { 1 } else { 0 }
    }

    mod nested {
        struct S;
        impl S {
            fn deeply_nested_helper(&self) {
                if true {}
            }
        }
    }
}

#[cfg(all(unix, test))]
fn unix_test_only() {}

#[cfg(not(test))]
pub fn prod_not_test() {}

#[cfg(any(test, feature = "bench"))]
pub fn prod_or_bench() {}

pub fn prod_after() {}
"#;
        let rows = inventory(src).unwrap();
        let names: Vec<_> = rows.iter().map(|r| r.qualified_name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "prod_before",
                "prod_not_test",
                "prod_or_bench",
                "prod_after"
            ]
        );
    }

    #[test]
    fn excludes_inner_cfg_test_file_and_module() {
        let file_src = "#![cfg(test)]\nfn only_in_test_file() { if true {} }\n";
        assert!(inventory(file_src).unwrap().is_empty());

        let mod_src = r#"
mod sub {
    #![cfg(test)]
    pub fn hidden() {}
}
pub fn visible() {}
"#;
        let rows = inventory(mod_src).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name, "visible");
    }

    #[test]
    fn zero_allowlist_real_world_rust_syntax() {
        let src = r#"
use clap::Parser;
use thiserror::Error;

macro_rules! define_helper {
    ($name:ident) => {
        fn $name() -> i32 { 42 }
    };
}

define_helper!(generated_by_macro);

#[derive(Debug, Parser)]
#[command(name = "fq-cli", version, about = "CLI")]
pub struct Cli {
    #[arg(long, default_value_t = 8080)]
    pub port: u16,
}

#[derive(Debug, Error)]
pub enum AppError {
    #[error("db failure: {0}")]
    Db(#[from] std::io::Error),
    #[error("custom code {code}")]
    Custom { code: i32 },
}

#[cfg(feature = "postgres")]
pub async fn fetch_user(id: i64) -> Result<String, AppError> {
    let row = sqlx::query!("SELECT name FROM users WHERE id = $1", id)
        .fetch_one()
        .await?;
    Ok(row.name)
}

#[axum::debug_handler]
pub async fn handle_stream(flag: bool) -> Result<(), AppError> {
    tokio::select! {
        biased;
        res = fetch_user(1), if flag => {
            let _ = res?;
        }
        else => {}
    }
    Ok(())
}

pub fn diverge_forever(code: i32) -> ! {
    if code == 0 {
        std::process::exit(0);
    }
    loop {
        std::hint::spin_loop();
    }
}
"#;
        let rows = inventory(src).unwrap();
        let names: Vec<_> = rows.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["fetch_user", "handle_stream", "diverge_forever"]
        );
        assert!(rows[0].asynchronous);
        assert_eq!(rows[0].complexity, 2); // base + ?
        assert!(rows[1].asynchronous);
        assert_eq!(rows[2].complexity, 2); // base + if (unconditional loop adds 0)
    }

    #[test]
    fn impl_trait_and_default_methods_qualified_names() {
        let src = r#"
pub struct Engine;

impl Engine {
    pub fn run(&self, ok: bool) -> i32 {
        if ok { 1 } else { 0 }
    }
}

pub trait Runner {
    fn required(&self);
    fn default_run(&self, a: bool, b: bool) -> bool {
        a && b
    }
}

impl Runner for Engine {
    fn required(&self) {}
}

mod inner {
    pub fn helper() {}
}
"#;
        let rows = inventory(src).unwrap();
        let summary: Vec<_> = rows
            .iter()
            .map(|r| (r.qualified_name.as_str(), r.kind, r.complexity))
            .collect();
        assert_eq!(
            summary,
            vec![
                ("Engine::run", "method", 2),
                ("Runner::default_run", "default-method", 2),
                ("<Engine as Runner>::required", "method", 1),
                ("inner::helper", "function", 1),
            ]
        );
    }

    #[test]
    fn unicode_columns_are_byte_offsets_and_invalid_syntax_fails_closed() {
        let src = "fn café() -> i32 {\n    1\n}\n";
        let rows = inventory(src).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name, "café");
        assert_eq!(rows[0].start, [1, 1]);
        assert_eq!(rows[0].end, [3, 2]);
        assert_eq!(rows[0].start_line, 1);
        assert_eq!(rows[0].end_line, 3);

        assert!(inventory("fn broken( { let x = ;").is_err());
    }

    #[test]
    fn complex_cfg_attributes_and_special_fn_modifiers() {
        let src = r#"
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Config {
    pub enabled: bool,
}

#[cfg(any(all(unix, target_pointer_width = "64"), target_os = "macos"))]
pub const fn platform_const(x: i32) -> i32 {
    if x > 0 { x } else if x < 0 { -x } else { 0 }
}

#[cfg(not(target_arch = "wasm32"))]
pub unsafe extern "C" fn ffi_entry(ptr: *const i32) -> i32 {
    if ptr.is_null() { 0 } else { 1 }
}

#[cfg(all(test, feature = "integration"))]
fn integration_test_helper() {}

#[sqlx::test]
async fn db_test() {}

#[rstest::rstest]
fn parameterized_test() {}

#[cfg(test)]
impl Config {
    fn test_only_method(&self) {}
}

#[cfg(test)]
trait TestTrait {
    fn default_test_method(&self) {}
}
"#;
        let rows = inventory(src).unwrap();
        let summary: Vec<_> = rows
            .iter()
            .map(|r| (r.qualified_name.as_str(), r.complexity))
            .collect();
        assert_eq!(summary, vec![("platform_const", 3), ("ffi_entry", 2)]);
    }
}
