//! Pure-`std` Rust function declaration, trait-impl, and call/value-path extractor.
//!
//! First principles: builds the raw per-file symbol inventory feeding
//! `TaintGraph` directly from comment-and-string-stripped `RustTokenStream`
//! tokens, recording visibility (`pub`, `pub(crate)`, `private`), formal proof
//! markers (`#[kani::proof]`, `#[requires]`, `#[ensures]`, `#[invariant]`,
//! `#[verifier::...]`), trait implementations, direct/method calls, and
//! function-pointer / callback value references while excluding bodiless trait
//! method stubs so `&dyn Trait` dispatch is never shadowed.

use std::collections::{BTreeMap, BTreeSet};

use crate::axiom_attr::{extract_attr_path, matching_local_delim, split_top_level_commas};
use crate::rust_strip::{RustToken, RustTokenStream, TokenKind};

pub(crate) const CALL_DIRECT: u8 = 0;
pub(crate) const CALL_METHOD: u8 = 1;
pub(crate) const CALL_VALUE: u8 = 2;

pub(crate) type RawCall = (String, u8);
pub(crate) type TraitImplMap = BTreeMap<(String, String), BTreeSet<String>>;

/// Metadata for a single function node in the workspace call graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionNode {
    pub symbol: String,
    pub short_name: String,
    pub module_path: String,
    pub pure_mod_path: String,
    pub file: String,
    pub start_line: usize,
    pub end_line: usize,
    pub visibility: String,
    pub formally_verified: bool,
    pub direct_axioms: Vec<String>,
}

impl FunctionNode {
    /// Extracts all function nodes, short-name index entries, trait-impl method
    /// mappings, and raw call/value references from one parsed Rust file.
    pub(crate) fn extract_file(
        rel_path: &str,
        base_mod: &str,
        stream: &RustTokenStream,
        nodes: &mut BTreeMap<String, FunctionNode>,
        short_index: &mut BTreeMap<String, BTreeSet<String>>,
        raw_calls: &mut BTreeMap<String, Vec<RawCall>>,
        trait_impls: &mut TraitImplMap,
    ) {
        let toks = stream.tokens();
        let mut scopes: Vec<(&str, String, Option<String>)> = Vec::new();
        let mut pending: Option<(&str, String, Option<String>)> = None;
        let mut pending_verified = false;
        let mut pending_assumed = false;
        let mut pending_attr_line: Option<usize> = None;
        let mut i = 0usize;

        while i < toks.len() {
            let tok = &toks[i];
            if tok.kind == TokenKind::Hash {
                if let Some((close, is_ver, is_assumed)) = check_verified_attr(stream, i) {
                    if toks.get(i + 1).map(|t| t.kind) != Some(TokenKind::Bang) {
                        pending_attr_line.get_or_insert(tok.line);
                    }
                    if is_ver {
                        pending_verified = true;
                    }
                    if is_assumed {
                        pending_assumed = true;
                    }
                    i = close + 1;
                    continue;
                }
            }
            if tok.kind == TokenKind::LBrace {
                scopes.push(pending.take().unwrap_or(("other", String::new(), None)));
                pending_verified = false;
                pending_assumed = false;
                pending_attr_line = None;
                i += 1;
                continue;
            }
            if tok.kind == TokenKind::RBrace {
                scopes.pop();
                pending_verified = false;
                pending_assumed = false;
                pending_attr_line = None;
                i += 1;
                continue;
            }
            if tok.kind == TokenKind::Semi {
                pending = None;
                pending_verified = false;
                pending_assumed = false;
                pending_attr_line = None;
            } else if tok.is_keyword("mod") {
                pending_verified = false;
                pending_assumed = false;
                pending_attr_line = None;
                if let Some(name) = toks.get(i + 1).filter(|t| t.kind == TokenKind::Ident) {
                    if toks.get(i + 2).map(|t| t.kind) == Some(TokenKind::LBrace) {
                        pending = Some(("mod", name.ident_name().to_string(), None));
                    }
                }
            } else if tok.is_keyword("trait") {
                pending_verified = false;
                pending_assumed = false;
                pending_attr_line = None;
                if let Some(name) = toks.get(i + 1).filter(|t| t.kind == TokenKind::Ident) {
                    pending = Some(("trait", name.ident_name().to_string(), None));
                }
            } else if tok.is_keyword("impl")
                && !i.checked_sub(1).and_then(|p| toks.get(p)).is_some_and(|t| {
                    matches!(t.kind, TokenKind::Arrow | TokenKind::Comma | TokenKind::Eq)
                        || matches!(t.text.as_str(), ":" | "+" | "<")
                })
            {
                pending_verified = false;
                pending_assumed = false;
                pending_attr_line = None;
                let (tr_name, ty_name) = parse_impl_header(toks, i + 1);
                pending = Some(("impl", ty_name, tr_name));
            } else if tok.is_keyword("fn") {
                if let Some(name_tok) = toks.get(i + 1).filter(|t| t.kind == TokenKind::Ident) {
                    let body = find_fn_body_bounds(stream, i + 2);
                    let in_trait = scopes.last().is_some_and(|(k, _, _)| *k == "trait");
                    if in_trait && body.is_none() {
                        // Exclude bodiless trait method stubs (`fn run(...);`) so they
                        // never shadow concrete `impl` methods on `&dyn Trait` calls.
                        pending_verified = false;
                        pending_assumed = false;
                        pending_attr_line = None;
                        i += 1;
                        continue;
                    }
                    let short_name = name_tok.ident_name().to_string();
                    let mod_path = format_mod_scope(base_mod, &scopes);
                    let pure_mod = format_pure_mod_scope(base_mod, &scopes);
                    let symbol = format!("{mod_path}::{short_name}");
                    let start_line = pending_attr_line.unwrap_or(tok.line);
                    let end_line = body.map(|(_, c)| toks[c].line).unwrap_or(name_tok.line);
                    let calls = body
                        .map(|(o, c)| {
                            let locals = collect_locals(&toks[i + 2..o], &toks[o + 1..c]);
                            collect_calls_in_body(&toks[o + 1..c], &locals)
                        })
                        .unwrap_or_default();

                    if let Some((kind, scope_name, impl_tr)) = scopes.last() {
                        if *kind == "impl" {
                            if let Some(tr) = impl_tr {
                                trait_impls
                                    .entry((tr.clone(), short_name.clone()))
                                    .or_default()
                                    .insert(symbol.clone());
                            }
                        } else if *kind == "trait" && !scope_name.is_empty() {
                            trait_impls
                                .entry((scope_name.clone(), short_name.clone()))
                                .or_default()
                                .insert(symbol.clone());
                        }
                    }

                    nodes.insert(
                        symbol.clone(),
                        FunctionNode {
                            symbol: symbol.clone(),
                            short_name: short_name.clone(),
                            module_path: mod_path,
                            pure_mod_path: pure_mod,
                            file: rel_path.to_string(),
                            start_line,
                            end_line,
                            visibility: detect_visibility(toks, i),
                            formally_verified: pending_verified && !pending_assumed,
                            direct_axioms: Vec::new(),
                        },
                    );
                    short_index
                        .entry(short_name)
                        .or_default()
                        .insert(symbol.clone());
                    raw_calls.insert(symbol, calls);
                    pending_verified = false;
                    pending_assumed = false;
                    pending_attr_line = None;
                    if let Some((_, close_idx)) = body {
                        i = close_idx + 1;
                        continue;
                    }
                }
            }
            i += 1;
        }
    }
}

fn check_verified_attr(stream: &RustTokenStream, hash_idx: usize) -> Option<(usize, bool, bool)> {
    let toks = stream.tokens();
    let b_idx = if toks.get(hash_idx + 1)?.kind == TokenKind::Bang {
        hash_idx + 2
    } else {
        hash_idx + 1
    };
    if toks.get(b_idx)?.kind != TokenKind::LBracket {
        return None;
    }
    let close = stream.matching_delimiter(b_idx)?;
    let (is_ver, is_assumed) = classify_attr_verification(&toks[b_idx + 1..close], 0);
    Some((close, is_ver, is_assumed))
}

fn classify_attr_verification(inner: &[RustToken], depth: usize) -> (bool, bool) {
    if inner.is_empty() {
        return (false, false);
    }
    if depth > 8 {
        return (false, true);
    }
    let (attr_path, rest_idx) = extract_attr_path(inner);
    if attr_path == "cfg_attr" && inner.get(rest_idx).map(|t| t.kind) == Some(TokenKind::LParen) {
        if let Some(rp) = matching_local_delim(inner, rest_idx) {
            let parts = split_top_level_commas(&inner[rest_idx + 1..rp]);
            let (mut ver, mut assumed) = (false, false);
            for sub in parts.iter().skip(1) {
                let (v, a) = classify_attr_verification(sub, depth + 1);
                ver |= v;
                assumed |= a;
            }
            return (ver, assumed);
        }
    }
    let is_assumed = matches!(
        attr_path.as_str(),
        "verifier::external_body" | "external_body" | "verifier::admit" | "admit"
    );
    let is_ver = !is_assumed
        && matches!(
            attr_path.as_str(),
            "kani::proof"
                | "requires"
                | "ensures"
                | "invariant"
                | "verifier::proof"
                | "verifier::spec"
                | "verifier::exec"
                | "creusot_contracts::requires"
                | "creusot_contracts::ensures"
        );
    (is_ver, is_assumed)
}

fn detect_visibility(toks: &[RustToken], fn_idx: usize) -> String {
    let start = fn_idx.saturating_sub(8);
    let mut k = fn_idx;
    while k > start {
        k -= 1;
        if matches!(
            toks[k].kind,
            TokenKind::Semi | TokenKind::RBrace | TokenKind::LBrace
        ) {
            break;
        }
        if toks[k].kind == TokenKind::Ident && toks[k].text == "pub" {
            if toks.get(k + 1).map(|n| n.kind) == Some(TokenKind::LParen) {
                let inner = toks.get(k + 2).map(|n| n.text.as_str()).unwrap_or("crate");
                return format!("pub({inner})");
            }
            return "pub".to_string();
        }
    }
    "private".to_string()
}

fn format_mod_scope(base_mod: &str, scopes: &[(&str, String, Option<String>)]) -> String {
    let mut parts = vec![base_mod.to_string()];
    for (kind, name, _) in scopes {
        if matches!(*kind, "mod" | "impl" | "trait") && !name.is_empty() {
            parts.push(name.clone());
        }
    }
    parts.join("::")
}

fn format_pure_mod_scope(base_mod: &str, scopes: &[(&str, String, Option<String>)]) -> String {
    let mut parts = vec![base_mod.to_string()];
    for (kind, name, _) in scopes {
        if *kind == "mod" && !name.is_empty() {
            parts.push(name.clone());
        }
    }
    parts.join("::")
}

fn parse_impl_header(toks: &[RustToken], start: usize) -> (Option<String>, String) {
    let (mut i, mut angles) = (start, 0usize);
    let mut trait_name: Option<String> = None;
    let mut last = String::new();
    let mut seen_for = false;
    while i < toks.len() && !matches!(toks[i].kind, TokenKind::LBrace | TokenKind::Semi) {
        if toks[i].text == "<" {
            angles += 1;
        } else if toks[i].text == ">" {
            angles = angles.saturating_sub(1);
        } else if angles == 0 && toks[i].kind == TokenKind::Ident {
            if toks[i].is_keyword("where") {
                break;
            }
            if toks[i].is_keyword("for") {
                if !last.is_empty() {
                    trait_name = Some(last.clone());
                }
                seen_for = true;
            } else {
                last = toks[i].ident_name().to_string();
            }
        }
        i += 1;
    }
    (if seen_for { trait_name } else { None }, last)
}

fn find_fn_body_bounds(stream: &RustTokenStream, start: usize) -> Option<(usize, usize)> {
    let toks = stream.tokens();
    let (mut p_depth, mut b_depth) = (0usize, 0usize);
    for (j, tok) in toks.iter().enumerate().skip(start) {
        match tok.kind {
            TokenKind::LParen => p_depth += 1,
            TokenKind::RParen => p_depth = p_depth.saturating_sub(1),
            TokenKind::LBracket => b_depth += 1,
            TokenKind::RBracket => b_depth = b_depth.saturating_sub(1),
            TokenKind::Semi if p_depth == 0 && b_depth == 0 => return None,
            TokenKind::LBrace if p_depth == 0 && b_depth == 0 => {
                return stream.matching_delimiter(j).map(|c| (j, c));
            }
            _ => {}
        }
    }
    None
}

fn collect_locals(sig: &[RustToken], body: &[RustToken]) -> BTreeSet<String> {
    let mut locals = BTreeSet::new();
    // Parameter names inside the top-level `(...)` parameter list (`ident : Type`).
    if let Some(lp) = sig.iter().position(|t| t.kind == TokenKind::LParen) {
        if let Some(rp) = matching_local_delim(sig, lp) {
            let params = &sig[lp + 1..rp];
            let mut depth = 0usize;
            for idx in 0..params.len() {
                match params[idx].kind {
                    TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => depth += 1,
                    TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                        depth = depth.saturating_sub(1);
                    }
                    TokenKind::Ident if depth == 0 => {
                        if params.get(idx + 1).is_some_and(|n| n.text == ":") {
                            locals.insert(params[idx].ident_name().to_string());
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    // Simple `let [mut] ident` bindings inside body.
    for idx in 0..body.len() {
        if body[idx].is_keyword("let") {
            let mut k = idx + 1;
            if body.get(k).is_some_and(|t| t.is_keyword("mut")) {
                k += 1;
            }
            if let Some(id) = body.get(k).filter(|t| t.kind == TokenKind::Ident) {
                locals.insert(id.ident_name().to_string());
            }
        }
    }
    locals
}

fn is_non_callable_kw(tok: &RustToken) -> bool {
    matches!(
        tok.text.as_str(),
        "if" | "else"
            | "while"
            | "match"
            | "for"
            | "loop"
            | "in"
            | "return"
            | "break"
            | "continue"
            | "let"
            | "mut"
            | "ref"
            | "fn"
            | "pub"
            | "as"
            | "where"
            | "type"
            | "struct"
            | "enum"
            | "trait"
            | "impl"
            | "mod"
            | "use"
            | "const"
            | "static"
            | "unsafe"
            | "async"
            | "await"
            | "move"
            | "true"
            | "false"
            | "Some"
            | "None"
            | "Ok"
            | "Err"
    )
}

fn collect_calls_in_body(body: &[RustToken], locals: &BTreeSet<String>) -> Vec<RawCall> {
    let mut calls = Vec::new();
    let mut i = 0usize;
    while i < body.len() {
        if body[i].kind != TokenKind::Ident || is_non_callable_kw(&body[i]) {
            i += 1;
            continue;
        }
        let prev = i.checked_sub(1).and_then(|p| body.get(p));
        let is_method = prev.is_some_and(|t| t.kind == TokenKind::Dot);
        let first_seg = if matches!(body[i].text.as_str(), "crate" | "super" | "self") {
            if body.get(i + 1).map(|t| t.kind) != Some(TokenKind::ColonColon) {
                i += 1;
                continue;
            }
            body[i].text.clone()
        } else {
            body[i].ident_name().to_string()
        };

        let mut path = vec![first_seg];
        let mut j = i;
        while body.get(j + 1).map(|t| t.kind) == Some(TokenKind::ColonColon)
            && body.get(j + 2).map(|t| t.kind) == Some(TokenKind::Ident)
        {
            path.push(body[j + 2].ident_name().to_string());
            j += 2;
        }
        let after = body.get(j + 1);
        let is_call = after.map(|t| t.kind) == Some(TokenKind::LParen)
            || (after.map(|t| t.kind) == Some(TokenKind::ColonColon)
                && body.get(j + 2).map(|t| t.text.as_str()) == Some("<"));
        if is_call {
            let kind = if is_method && path.len() == 1 {
                CALL_METHOD
            } else {
                CALL_DIRECT
            };
            calls.push((path.join("::"), kind));
            i = j + 1;
            continue;
        }

        // Capture function-pointer & callback value references (`let f = a::evil_leaf;`,
        // `apply(evil_leaf, x)`, `Some(a::evil_leaf)`, `a::evil_leaf as fn(...)`).
        let prev_decl = prev.is_some_and(|t| {
            t.kind == TokenKind::Arrow
                || (t.kind == TokenKind::Ident
                    && matches!(
                        t.text.as_str(),
                        "fn" | "let"
                            | "mut"
                            | "ref"
                            | "mod"
                            | "use"
                            | "struct"
                            | "enum"
                            | "trait"
                            | "type"
                            | "impl"
                            | "const"
                            | "static"
                            | "for"
                    ))
        });
        let bad_after = after.is_some_and(|t| {
            matches!(
                t.kind,
                TokenKind::LBrace | TokenKind::Bang | TokenKind::Eq | TokenKind::Dot
            ) || t.text == ":"
        });
        if !is_method && !prev_decl && !bad_after {
            if path.len() >= 2 {
                calls.push((path.join("::"), CALL_VALUE));
                i = j + 1;
                continue;
            }
            let ok_value_after = after.is_some_and(|t| {
                matches!(
                    t.kind,
                    TokenKind::Comma
                        | TokenKind::RParen
                        | TokenKind::Semi
                        | TokenKind::RBracket
                        | TokenKind::RBrace
                ) || t.is_keyword("as")
            });
            if ok_value_after && !locals.contains(&path[0]) {
                calls.push((path[0].clone(), CALL_VALUE));
            }
        }
        i = j + 1;
    }
    calls
}
