//! Attribute-based TCB axiom rules (`#[no_mangle]`, `#[export_name]`, `#[link]`,
//! `#[link_section]`, `#[link_name]`, `#[used]`, `#[unsafe(...)]`,
//! `#[verifier::external_body]`, `#[verifier::admit]`, and recursive
//! `#[cfg_attr(..., ...)]`), outer-attribute `fn` lookahead, and canonical
//! block-body `sha256-c1` hashing for monotonic ratchet diffing.

use crate::axiom_rules::Axiom;
use crate::rust_strip::{RustToken, RustTokenStream, TokenKind};
use crate::velum::stamp::{self, Scheme};

/// Stateless helper scanning Rust attributes and `unsafe` body spans.
pub struct AttrAxiomScanner;

impl AttrAxiomScanner {
    /// Scans an attribute `#[...]` or `#![...]` starting at `hash_idx` in `stream`.
    /// Returns the token index immediately after the closing `]`.
    pub(crate) fn scan_attribute(
        rel_path: &str,
        stream: &RustTokenStream,
        hash_idx: usize,
        enc: &str,
        allow_fn_lookahead: bool,
        out: &mut Vec<Axiom>,
    ) -> Option<usize> {
        let toks = stream.tokens();
        let is_inner = toks.get(hash_idx + 1)?.kind == TokenKind::Bang;
        let b_idx = if is_inner { hash_idx + 2 } else { hash_idx + 1 };
        if toks.get(b_idx)?.kind != TokenKind::LBracket {
            return None;
        }
        let close = stream.matching_delimiter(b_idx)?;
        let inner = &toks[b_idx + 1..close];
        let line = toks[hash_idx].line;

        let target_enc = if allow_fn_lookahead && !is_inner {
            if let Some(fn_name) = lookahead_fn_after_attrs(stream, close + 1) {
                format!("{enc}::{fn_name}")
            } else {
                enc.to_string()
            }
        } else {
            enc.to_string()
        };

        Self::inspect_attr_tokens(rel_path, stream, inner, line, &target_enc, 0, out);
        Some(close + 1)
    }

    /// Recursively inspects the token slice inside `[...]` (unwrapping `unsafe(...)`
    /// and `cfg_attr(predicate, attr1, attr2, ...)`).
    pub(crate) fn inspect_attr_tokens(
        rel_path: &str,
        stream: &RustTokenStream,
        inner: &[RustToken],
        line: usize,
        enc: &str,
        depth: usize,
        out: &mut Vec<Axiom>,
    ) {
        if inner.is_empty() {
            return;
        }
        if depth > 8 {
            out.push(make_axiom(
                rel_path,
                stream,
                "attr_depth_exceeded",
                "formal_axiom",
                "cfg_attr_depth_exceeded",
                line,
                enc,
            ));
            return;
        }
        let (attr_path, rest_idx) = extract_attr_path(inner);
        if attr_path == "cfg_attr" && inner.get(rest_idx).map(|t| t.kind) == Some(TokenKind::LParen)
        {
            if let Some(rparen) = matching_local_delim(inner, rest_idx) {
                let args = &inner[rest_idx + 1..rparen];
                let parts = split_top_level_commas(args);
                if parts.len() >= 2 && !is_statically_false_cfg(parts[0]) {
                    for sub_attr in &parts[1..] {
                        Self::inspect_attr_tokens(
                            rel_path,
                            stream,
                            sub_attr,
                            line,
                            enc,
                            depth + 1,
                            out,
                        );
                    }
                }
            }
            return;
        }

        if attr_path == "unsafe" && inner.get(rest_idx).map(|t| t.kind) == Some(TokenKind::LParen) {
            if let Some(rparen) = matching_local_delim(inner, rest_idx) {
                Self::inspect_attr_tokens(
                    rel_path,
                    stream,
                    &inner[rest_idx + 1..rparen],
                    line,
                    enc,
                    depth + 1,
                    out,
                );
                return;
            }
        }

        let ffi_label = match attr_path.as_str() {
            "no_mangle" => Some("#[no_mangle]"),
            "export_name" => Some("#[export_name]"),
            "link_section" => Some("#[link_section]"),
            "link_name" => Some("#[link_name]"),
            "link_ordinal" => Some("#[link_ordinal]"),
            "used" => Some("#[used]"),
            "link" if inner.get(rest_idx).map(|t| t.kind) == Some(TokenKind::LParen) => {
                Some("#[link]")
            }
            _ => None,
        };
        if let Some(label) = ffi_label {
            let mut ax = make_axiom(
                rel_path,
                stream,
                "ffi_boundary",
                "ffi_boundary",
                label,
                line,
                enc,
            );
            ax.abi_or_link = Some(label.into());
            out.push(ax);
            return;
        }

        match attr_path.as_str() {
            "verifier::external_body" | "external_body" => {
                out.push(make_axiom(
                    rel_path,
                    stream,
                    "formal_axiom",
                    "formal_axiom",
                    "verifier::external_body",
                    line,
                    enc,
                ));
            }
            "verifier::admit" | "admit" => {
                out.push(make_axiom(
                    rel_path,
                    stream,
                    "formal_axiom",
                    "formal_axiom",
                    "verifier::admit",
                    line,
                    enc,
                ));
            }
            _ => {}
        }
    }

    /// Computes a canonical `sha256-c1` hash over the source lines from `start_line`
    /// through `end_line` (inclusive) so expanding or editing an `unsafe` block body
    /// is always detected by the monotonic ratchet even when the opening line stays identical.
    pub(crate) fn hash_line_range(
        stream: &RustTokenStream,
        start_line: usize,
        end_line: usize,
    ) -> String {
        let mut buf = String::new();
        for ln in start_line..=end_line.max(start_line) {
            if ln > start_line {
                buf.push('\n');
            }
            buf.push_str(stream.line_text(ln));
        }
        stamp::hash(buf.as_bytes(), Scheme::C1)
            .map(|s| s.to_string())
            .unwrap_or_else(|_| "sha256-c1:invalid-utf8".to_string())
    }
}

pub(crate) fn brace_line_span(stream: &RustTokenStream, open_idx: usize) -> usize {
    let toks = stream.tokens();
    let end = stream
        .matching_delimiter(open_idx)
        .map(|c| toks[c].line)
        .unwrap_or(toks[open_idx].line);
    end.saturating_sub(toks[open_idx].line) + 1
}

pub(crate) fn item_body_span(
    stream: &RustTokenStream,
    start_idx: usize,
    start_line: usize,
) -> (usize, usize) {
    let toks = stream.tokens();
    let (mut p_depth, mut b_depth) = (0usize, 0usize);
    for (j, tok) in toks.iter().enumerate().skip(start_idx) {
        match tok.kind {
            TokenKind::LParen => p_depth += 1,
            TokenKind::RParen => p_depth = p_depth.saturating_sub(1),
            TokenKind::LBracket => b_depth += 1,
            TokenKind::RBracket => b_depth = b_depth.saturating_sub(1),
            TokenKind::Semi if p_depth == 0 && b_depth == 0 => {
                return (tok.line.saturating_sub(start_line) + 1, tok.line);
            }
            TokenKind::LBrace if p_depth == 0 && b_depth == 0 => {
                let end = stream
                    .matching_delimiter(j)
                    .map(|c| toks[c].line)
                    .unwrap_or(tok.line);
                return (end.saturating_sub(start_line) + 1, end);
            }
            _ => {}
        }
    }
    (1, start_line)
}

pub(crate) fn next_ident(toks: &[RustToken], idx: usize) -> Option<&str> {
    toks.get(idx)
        .filter(|t| t.kind == TokenKind::Ident)
        .map(RustToken::ident_name)
}

pub(crate) fn find_fn_after_extern(toks: &[RustToken], idx: usize) -> Option<usize> {
    if toks.get(idx + 1).map(|t| t.kind) == Some(TokenKind::StringLit)
        && toks.get(idx + 2).is_some_and(|t| t.is_keyword("fn"))
    {
        return Some(idx + 2);
    }
    toks.get(idx + 1)
        .is_some_and(|t| t.is_keyword("fn"))
        .then_some(idx + 1)
}

pub(crate) fn extract_impl_target(toks: &[RustToken], start: usize) -> String {
    let (mut i, mut last, mut angles) = (start, String::from("Impl"), 0usize);
    while i < toks.len() && !matches!(toks[i].kind, TokenKind::LBrace | TokenKind::Semi) {
        if toks[i].text == "<" {
            angles += 1;
        } else if toks[i].text == ">" {
            angles = angles.saturating_sub(1);
        } else if angles == 0 && toks[i].is_keyword("where") {
            break;
        } else if angles == 0 && toks[i].kind == TokenKind::Ident && !toks[i].is_keyword("for") {
            last = toks[i].ident_name().into();
        }
        i += 1;
    }
    last
}

/// Looks ahead past chained outer attributes and item qualifiers to find the
/// decorated function name (`fn <ident>`), if any.
pub(crate) fn lookahead_fn_after_attrs(stream: &RustTokenStream, mut idx: usize) -> Option<&str> {
    let toks = stream.tokens();
    while idx < toks.len() {
        if toks[idx].kind == TokenKind::Hash
            && toks.get(idx + 1).map(|t| t.kind) == Some(TokenKind::LBracket)
        {
            idx = stream.matching_delimiter(idx + 1)? + 1;
            continue;
        }
        if toks[idx].kind != TokenKind::Ident {
            return None;
        }
        match toks[idx].text.as_str() {
            "fn" => {
                return toks
                    .get(idx + 1)
                    .filter(|t| t.kind == TokenKind::Ident)
                    .map(RustToken::ident_name);
            }
            "pub" => {
                idx += 1;
                if toks.get(idx).map(|t| t.kind) == Some(TokenKind::LParen) {
                    idx = stream.matching_delimiter(idx)? + 1;
                }
            }
            "extern" => {
                idx += 1;
                if toks.get(idx).map(|t| t.kind) == Some(TokenKind::StringLit) {
                    idx += 1;
                }
            }
            "async" | "const" | "unsafe" | "default" | "spec" | "proof" | "exec" | "open"
            | "closed" => {
                idx += 1;
            }
            _ => return None,
        }
    }
    None
}

/// Returns `(attr_path, next_index)` for the leading identifier path inside an attribute
/// with any `r#` raw-identifier prefixes stripped.
pub(crate) fn extract_attr_path(inner: &[RustToken]) -> (String, usize) {
    let mut parts = Vec::new();
    let mut i = 0usize;
    while i < inner.len() {
        match inner[i].kind {
            TokenKind::Ident => parts.push(inner[i].ident_name()),
            TokenKind::ColonColon => {}
            _ => break,
        }
        i += 1;
    }
    (parts.join("::"), i)
}

/// Finds the matching closing delimiter inside a local token slice.
pub(crate) fn matching_local_delim(slice: &[RustToken], open_idx: usize) -> Option<usize> {
    let open = slice.get(open_idx)?.kind;
    let close = match open {
        TokenKind::LParen => TokenKind::RParen,
        TokenKind::LBracket => TokenKind::RBracket,
        TokenKind::LBrace => TokenKind::RBrace,
        _ => return None,
    };
    let mut depth = 0usize;
    for (idx, tok) in slice.iter().enumerate().skip(open_idx) {
        depth = match tok.kind {
            k if k == open => depth + 1,
            k if k == close => depth - 1,
            _ => depth,
        };
        if depth == 0 {
            return Some(idx);
        }
    }
    None
}

/// Splits a token slice on top-level commas outside nested `()`, `[]`, `{}`.
pub(crate) fn split_top_level_commas(slice: &[RustToken]) -> Vec<&[RustToken]> {
    let mut out = Vec::new();
    let (mut start, mut depth) = (0usize, 0usize);
    for (i, tok) in slice.iter().enumerate() {
        match tok.kind {
            TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => depth += 1,
            TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                depth = depth.saturating_sub(1);
            }
            TokenKind::Comma if depth == 0 => {
                out.push(&slice[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    if start < slice.len() {
        out.push(&slice[start..]);
    }
    out
}

pub(crate) fn is_statically_false_cfg(pred: &[RustToken]) -> bool {
    match pred {
        [t] if t.kind == TokenKind::Ident && t.text == "false" => true,
        [t, lp, rp]
            if t.kind == TokenKind::Ident
                && t.text == "any"
                && lp.kind == TokenKind::LParen
                && rp.kind == TokenKind::RParen =>
        {
            true
        }
        _ => false,
    }
}

pub(crate) fn make_axiom(
    rel_path: &str,
    stream: &RustTokenStream,
    kind: &str,
    cat: &str,
    prim: &str,
    line: usize,
    enc: &str,
) -> Axiom {
    let line_sha256 = stamp::hash(stream.line_text(line).as_bytes(), Scheme::C1)
        .map(|s| s.to_string())
        .unwrap_or_else(|_| "sha256-c1:invalid-utf8".to_string());
    Axiom {
        id: String::new(),
        kind: kind.to_string(),
        category: cat.to_string(),
        primitive: Some(prim.to_string()),
        file: rel_path.to_string(),
        line,
        enclosing_fn: enc.to_string(),
        unsafe_loc: 0,
        has_safety_comment: None,
        abi_or_link: None,
        line_sha256,
        body_sha256: None,
    }
}
