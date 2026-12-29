//! Explicit source-expression parsers for supported Rust macros.
//!
//! Macro expansion control flow is outside this source-only metric: only
//! expressions authored directly in source are parsed and visited. Unknown
//! macros and malformed macro arguments fail closed.
use syn::{Expr, Token, parse::ParseStream, parse::Parser};

pub fn tracing_expressions(input: ParseStream) -> syn::Result<Vec<Expr>> {
    let mut expressions = Vec::new();
    while !input.is_empty() {
        // Named fields (`field = ...`, `a.b = ...`) and directives (`target: ...`,
        // `parent: ...`). Parse formatting markers (`%`, `?`) separately so they
        // cannot hide executable expressions.
        let fork = input.fork();
        if consume_tracing_field(&fork) {
            consume_tracing_field(input);
        }
        if input.peek(Token![%]) {
            input.parse::<Token![%]>()?;
        } else if input.peek(Token![?]) {
            input.parse::<Token![?]>()?;
        }
        expressions.push(input.parse()?);
        if !input.is_empty() {
            input.parse::<Token![,]>()?;
        }
    }
    Ok(expressions)
}

fn consume_tracing_field(input: ParseStream) -> bool {
    let dotted = input.fork();
    if dotted.parse::<syn::Ident>().is_ok() {
        let mut has_dot = false;
        while dotted.peek(Token![.]) {
            if dotted.parse::<Token![.]>().is_err() || dotted.parse::<syn::Ident>().is_err() {
                has_dot = false;
                break;
            }
            has_dot = true;
        }
        if has_dot && dotted.peek(Token![=]) {
            let _ = input.parse::<syn::Ident>();
            while input.peek(Token![.]) {
                let _ = input.parse::<Token![.]>();
                let _ = input.parse::<syn::Ident>();
            }
            let _ = input.parse::<Token![=]>();
            return true;
        }
    }
    let path_fork = input.fork();
    if path_fork.parse::<syn::Path>().is_ok()
        && (path_fork.peek(Token![=]) || path_fork.peek(Token![:]))
    {
        let _ = input.parse::<syn::Path>();
        if input.peek(Token![=]) {
            let _ = input.parse::<Token![=]>();
        } else {
            let _ = input.parse::<Token![:]>();
        }
        return true;
    }
    false
}

pub fn vec_expressions(tokens: proc_macro2::TokenStream) -> syn::Result<Vec<Expr>> {
    (|input: ParseStream| {
        let value: Expr = input.parse()?;
        input.parse::<Token![;]>()?;
        let length: Expr = input.parse()?;
        Ok(vec![value, length])
    })
    .parse2(tokens.clone())
    .or_else(|_| {
        syn::punctuated::Punctuated::<Expr, Token![,]>::parse_terminated
            .parse2(tokens)
            .map(|args| args.into_iter().collect())
    })
}

pub fn comma_expressions(input: ParseStream) -> syn::Result<Vec<Expr>> {
    let expressions = syn::punctuated::Punctuated::<Expr, Token![,]>::parse_terminated(input)?;
    Ok(expressions.into_iter().collect())
}

pub fn at_least_expressions(
    tokens: proc_macro2::TokenStream,
    min: usize,
) -> syn::Result<Vec<Expr>> {
    let expressions = comma_expressions.parse2(tokens)?;
    if expressions.len() < min {
        return Err(syn::Error::new(
            proc_macro2::Span::call_site(),
            format!("expected at least {min} expression(s)"),
        ));
    }
    Ok(expressions)
}

pub fn try_join_expressions(input: ParseStream) -> syn::Result<Vec<Expr>> {
    let fork = input.fork();
    if fork.parse::<syn::Ident>().is_ok_and(|id| id == "biased") && fork.peek(Token![;]) {
        input.parse::<syn::Ident>()?;
        input.parse::<Token![;]>()?;
    }
    let expressions = comma_expressions(input)?;
    if expressions.is_empty() {
        return Err(input.error("expected at least one future expression"));
    }
    Ok(expressions)
}

pub fn parse_expression_macro(
    path: &str,
    tokens: proc_macro2::TokenStream,
) -> Option<syn::Result<Vec<Expr>>> {
    match path {
        "tracing::trace"
        | "tracing::debug"
        | "tracing::info"
        | "tracing::warn"
        | "tracing::error"
        | "tracing::trace_span"
        | "tracing::debug_span"
        | "tracing::info_span"
        | "tracing::warn_span"
        | "tracing::error_span"
        | "tracing::event"
        | "tracing::span" => Some(tracing_expressions.parse2(tokens)),
        "vec" | "std::vec" => Some(vec_expressions(tokens)),
        "tokio::try_join" => Some(try_join_expressions.parse2(tokens)),
        "anyhow::anyhow" | "anyhow" | "anyhow::bail" | "bail" | "print" | "eprint" | "write"
        | "writeln" | "assert" | "debug_assert" | "env" | "option_env" => {
            Some(at_least_expressions(tokens, 1))
        }
        "assert_eq" | "assert_ne" | "debug_assert_eq" | "debug_assert_ne" => {
            Some(at_least_expressions(tokens, 2))
        }
        "format" | "std::format" | "println" | "eprintln" | "panic" | "unreachable" | "todo"
        | "concat" | "sqlx::migrate" => Some(comma_expressions.parse2(tokens)),
        _ => None,
    }
}
