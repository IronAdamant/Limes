//! Pure-`std` single-file TCB Axiom extraction rules over `RustTokenStream`.
//!
//! Detects all source-level TCB axiom categories without regexes:
//! - `unsafe_block` / `unsafe_fn` / `unsafe_impl` / `unsafe_trait` / `unsafe_extern`
//!   (bound to adjacent `// SAFETY:` comments with exact `unsafe_loc` spans)
//! - `ffi_boundary` (`extern "C"`/`"system"`/`"C-unwind"`, `#[no_mangle]`,
//!   `#[export_name]`, `#[link(...)]`)
//! - `memory_escape` (`transmute*`, `from_raw_parts*`, `get_unchecked*`,
//!   `unreachable_unchecked`, `assume_init*`, unary raw-pointer derefs inside
//!   `unsafe`, `asm!`, `global_asm!`)
//! - `formal_axiom` (`kani::assume`, `verus::assume`, `#[verifier::external_body]`,
//!   `#[verifier::admit]`, `debug_assert!`)
//! - `macro_unsafe_body` (`macro_rules!` bodies containing `unsafe`/FFI/escapes)

use std::collections::BTreeSet;

use crate::axiom_attr::{
    brace_line_span, extract_impl_target, find_fn_after_extern, item_body_span,
    lookahead_fn_after_attrs, make_axiom, next_ident, AttrAxiomScanner,
};
use crate::axiom_scan::module_prefix_from_path;
use crate::include_scan::IncludeDirective;
use crate::macro_axiom::MacroAxiomScanner;
use crate::rust_strip::{RustToken, RustTokenStream, TokenKind};
use crate::use_alias::{is_use_item_start, UseAliasMap};

pub(crate) const MEMORY_ESCAPE_IDENTS: &[&str] = &[
    "transmute",
    "transmute_copy",
    "from_raw_parts",
    "from_raw_parts_mut",
    "get_unchecked",
    "get_unchecked_mut",
    "unreachable_unchecked",
    "assume_init",
    "assume_init_read",
    "assume_init_ref",
    "assume_init_mut",
    "assume_init_drop",
];
pub(crate) const ASM_MACROS: &[&str] = &["asm", "global_asm", "naked_asm"];
pub(crate) const DEBUG_ASSERT_MACROS: &[&str] =
    &["debug_assert", "debug_assert_eq", "debug_assert_ne"];

/// One unproved trust-boundary assumption discovered in Rust source code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Axiom {
    pub id: String,
    pub kind: String,
    pub category: String,
    pub primitive: Option<String>,
    pub file: String,
    pub line: usize,
    pub enclosing_fn: String,
    pub unsafe_loc: usize,
    pub has_safety_comment: Option<bool>,
    pub abi_or_link: Option<String>,
    pub line_sha256: String,
    pub body_sha256: Option<String>,
}

impl Axiom {
    /// Scans one Rust source string into unsorted TCB axioms. Any unresolved
    /// `include!()` / `#[path = "..."]` directives fail closed as `unverified_include`.
    pub fn scan_source(rel_path: &str, source: &str) -> Vec<Self> {
        let (mut axioms, directives) = Self::scan_source_with_directives(rel_path, source);
        for d in directives {
            let reason = if d.literal_target.is_none() {
                "dynamic"
            } else {
                "unverified"
            };
            axioms.push(d.to_unverified_axiom(reason));
        }
        axioms
    }

    /// Scans one Rust source string into `(axioms, include_directives)` so workspace
    /// and git-blob scanners can safely resolve in-repo literal targets while failing
    /// closed on out-of-repo, dynamic, symlinked, or unreadable targets.
    pub(crate) fn scan_source_with_directives(
        rel_path: &str,
        source: &str,
    ) -> (Vec<Self>, Vec<IncludeDirective>) {
        let stream = RustTokenStream::parse(source);
        let toks = stream.tokens();
        let base_mod = module_prefix_from_path(rel_path);
        let aliases = UseAliasMap::extract(rel_path, &base_mod, &stream);
        let macro_spans = stream.macro_rules_spans();
        let directives =
            IncludeDirective::extract_from_stream(rel_path, &base_mod, &stream, &aliases);
        let mut ctx = ScanCtx {
            rel_path,
            stream: &stream,
            out: Vec::new(),
        };

        MacroAxiomScanner::scan_macro_rules_bodies(
            rel_path,
            &base_mod,
            &stream,
            &macro_spans,
            &aliases,
            &mut ctx.out,
        );

        let mut scopes: Vec<Scope> = Vec::new();
        let mut pending_item: Option<Scope> = None;
        let mut pending_expr_unsafe = false;
        let (mut unsafe_depth, mut verus_depth) = (0usize, 0usize);
        let (mut paren_depth, mut bracket_depth) = (0usize, 0usize);
        let mut in_use = false;
        let mut seen_deref = BTreeSet::new();
        let mut i = 0usize;

        while i < toks.len() {
            if let Some((_, _, close)) = macro_spans.iter().find(|(_, s, _)| *s == i) {
                i = *close + 1;
                continue;
            }
            let tok = &toks[i];
            match tok.kind {
                TokenKind::LParen => {
                    paren_depth += 1;
                    i += 1;
                    continue;
                }
                TokenKind::RParen => {
                    paren_depth = paren_depth.saturating_sub(1);
                    i += 1;
                    continue;
                }
                TokenKind::LBracket => {
                    bracket_depth += 1;
                    i += 1;
                    continue;
                }
                TokenKind::RBracket => {
                    bracket_depth = bracket_depth.saturating_sub(1);
                    i += 1;
                    continue;
                }
                _ => {}
            }
            if tok.kind == TokenKind::Ident && tok.text == "use" && is_use_item_start(toks, i) {
                in_use = true;
            } else if tok.kind == TokenKind::Semi {
                in_use = false;
                if paren_depth == 0 && bracket_depth == 0 {
                    pending_item = None;
                }
                pending_expr_unsafe = false;
            }
            if tok.kind == TokenKind::LBrace {
                let sc = if pending_expr_unsafe {
                    pending_expr_unsafe = false;
                    Scope::UnsafeBlock
                } else if paren_depth == 0 && bracket_depth == 0 {
                    pending_item.take().unwrap_or(Scope::Other)
                } else {
                    Scope::Other
                };
                if matches!(sc, Scope::UnsafeBlock | Scope::UnsafeFn(_)) {
                    unsafe_depth += 1;
                }
                if matches!(sc, Scope::VerusMacro) {
                    verus_depth += 1;
                }
                scopes.push(sc);
                i += 1;
                continue;
            }
            if tok.kind == TokenKind::RBrace {
                if let Some(popped) = scopes.pop() {
                    if matches!(popped, Scope::UnsafeBlock | Scope::UnsafeFn(_)) {
                        unsafe_depth = unsafe_depth.saturating_sub(1);
                    }
                    if matches!(popped, Scope::VerusMacro) {
                        verus_depth = verus_depth.saturating_sub(1);
                    }
                }
                i += 1;
                continue;
            }

            if tok.kind == TokenKind::Ident && paren_depth == 0 && bracket_depth == 0 {
                update_pending_scope(toks, i, &mut pending_item);
            }

            let enc = format_enclosing(&base_mod, &scopes);
            if tok.kind == TokenKind::Hash {
                if let Some(after) = AttrAxiomScanner::scan_attribute(
                    rel_path,
                    &stream,
                    i,
                    &enc,
                    paren_depth == 0 && bracket_depth == 0,
                    &mut ctx.out,
                ) {
                    i = after;
                    continue;
                }
            }
            if !in_use && tok.kind == TokenKind::Ident && tok.text == "unsafe" {
                match scan_unsafe(&mut ctx, &base_mod, &scopes, i) {
                    Some(Scope::UnsafeBlock) => pending_expr_unsafe = true,
                    Some(sc) if paren_depth == 0 && bracket_depth == 0 => pending_item = Some(sc),
                    None if (paren_depth > 0 || bracket_depth > 0)
                        && toks.get(i + 1).is_some_and(|n| {
                            matches!(
                                n.kind,
                                TokenKind::Comma
                                    | TokenKind::Semi
                                    | TokenKind::RParen
                                    | TokenKind::RBracket
                            )
                        }) =>
                    {
                        let has_safety = ctx.stream.has_safety_comment_for(tok.line);
                        let ax = ctx.emit(
                            "macro_unsafe_body",
                            "macro_unsafe_body",
                            "unsafe",
                            tok.line,
                            &enc,
                        );
                        ax.unsafe_loc = 1;
                        ax.has_safety_comment = Some(has_safety);
                    }
                    _ => {}
                }
            }
            if !in_use && tok.kind == TokenKind::Ident && tok.text == "extern" {
                let before_len = ctx.out.len();
                scan_extern_ffi(&mut ctx, i, &enc);
                if ctx.out.len() == before_len
                    && (paren_depth > 0 || bracket_depth > 0)
                    && toks.get(i + 1).is_some_and(|n| {
                        matches!(
                            n.kind,
                            TokenKind::Comma
                                | TokenKind::Semi
                                | TokenKind::RParen
                                | TokenKind::RBracket
                        )
                    })
                {
                    let ax = ctx.emit(
                        "ffi_boundary",
                        "ffi_boundary",
                        "extern",
                        tok.line,
                        &enc,
                    );
                    ax.abi_or_link = Some("extern (macro arg)".to_string());
                }
            }
            if !in_use
                && (paren_depth > 0 || bracket_depth > 0)
                && tok.kind == TokenKind::Ident
                && matches!(tok.ident_name(), "include" | "asm" | "global_asm" | "naked_asm")
                && toks.get(i + 1).is_some_and(|n| n.kind == TokenKind::Comma)
            {
                let kw = tok.ident_name();
                let has_safety = ctx.stream.has_safety_comment_for(tok.line);
                let ax = ctx.emit("macro_unsafe_body", "macro_unsafe_body", kw, tok.line, &enc);
                ax.unsafe_loc = 1;
                ax.has_safety_comment = Some(has_safety);
            }
            if !in_use {
                scan_escapes_and_formal(
                    &mut ctx,
                    &aliases,
                    i,
                    &enc,
                    unsafe_depth,
                    verus_depth,
                    &mut seen_deref,
                );
            }
            i += 1;
        }
        (ctx.out, directives)
    }
}

struct ScanCtx<'a> {
    rel_path: &'a str,
    stream: &'a RustTokenStream,
    out: Vec<Axiom>,
}

impl ScanCtx<'_> {
    fn emit(&mut self, kind: &str, cat: &str, prim: &str, line: usize, enc: &str) -> &mut Axiom {
        self.out.push(make_axiom(
            self.rel_path,
            self.stream,
            kind,
            cat,
            prim,
            line,
            enc,
        ));
        let last = self.out.len() - 1;
        &mut self.out[last]
    }
}

#[derive(Debug, Clone)]
enum Scope {
    Mod(String),
    Impl(String),
    Fn(String),
    UnsafeFn(String),
    UnsafeBlock,
    VerusMacro,
    Other,
}

fn update_pending_scope(toks: &[RustToken], i: usize, pending: &mut Option<Scope>) {
    match toks[i].text.as_str() {
        "mod" => {
            if let Some(name) = next_ident(toks, i + 1) {
                if toks.get(i + 2).map(|t| t.kind) == Some(TokenKind::LBrace) {
                    *pending = Some(Scope::Mod(name.to_string()));
                }
            }
        }
        "impl"
            if !matches!(pending, Some(Scope::Fn(_) | Scope::UnsafeFn(_)))
                && !i.checked_sub(1).and_then(|p| toks.get(p)).is_some_and(|t| {
                    matches!(t.kind, TokenKind::Arrow | TokenKind::Comma | TokenKind::Eq)
                        || matches!(t.text.as_str(), ":" | "+" | "<")
                }) =>
        {
            *pending = Some(Scope::Impl(extract_impl_target(toks, i + 1)));
        }
        "fn" => {
            if let Some(name) = next_ident(toks, i + 1) {
                if !matches!(pending, Some(Scope::UnsafeFn(_))) {
                    *pending = Some(Scope::Fn(name.to_string()));
                }
            }
        }
        "verus" if toks.get(i + 1).map(|t| t.kind) == Some(TokenKind::Bang) => {
            *pending = Some(Scope::VerusMacro);
        }
        _ if toks[i].ident_name() == "verus"
            && toks.get(i + 1).map(|t| t.kind) == Some(TokenKind::Bang) =>
        {
            *pending = Some(Scope::VerusMacro);
        }
        _ => {}
    }
}

fn scan_unsafe(ctx: &mut ScanCtx<'_>, base_mod: &str, scopes: &[Scope], i: usize) -> Option<Scope> {
    let toks = ctx.stream.tokens();
    let line = toks[i].line;
    let next = toks.get(i + 1)?;
    let has_safety = ctx.stream.has_safety_comment_for(line);

    if next.kind == TokenKind::LBrace {
        let enc = format_enclosing(base_mod, scopes);
        let loc = brace_line_span(ctx.stream, i + 1);
        let close_line = ctx
            .stream
            .matching_delimiter(i + 1)
            .map(|c| toks[c].line)
            .unwrap_or(next.line);
        let block_safety = has_safety
            || ctx
                .stream
                .has_inner_safety_comment_between(next.line, close_line);
        let body_hash = AttrAxiomScanner::hash_line_range(ctx.stream, line, close_line);
        let ax = ctx.emit("unsafe_block", "unsafe", "unsafe_block", line, &enc);
        ax.unsafe_loc = loc;
        ax.has_safety_comment = Some(block_safety);
        ax.body_sha256 = Some(body_hash);
        return Some(Scope::UnsafeBlock);
    }

    let fn_idx = if next.kind == TokenKind::Ident && next.text == "fn" {
        Some(i + 1)
    } else if next.kind == TokenKind::Ident && next.text == "extern" {
        find_fn_after_extern(toks, i + 1)
    } else {
        None
    };
    if let Some(fidx) = fn_idx {
        // Function-pointer types (`unsafe fn()`, `unsafe extern "C" fn()`) have `(`
        // rather than a function identifier immediately after `fn` and are NOT items.
        let fn_name = next_ident(toks, fidx + 1)?.to_string();
        let mut ext = scopes.to_vec();
        ext.push(Scope::Fn(fn_name.clone()));
        let enc = format_enclosing(base_mod, &ext);
        let (loc, end_line) = item_body_span(ctx.stream, fidx, line);
        let body_hash = AttrAxiomScanner::hash_line_range(ctx.stream, line, end_line);
        let ax = ctx.emit("unsafe_fn", "unsafe", "unsafe_fn", line, &enc);
        ax.unsafe_loc = loc;
        ax.has_safety_comment = Some(has_safety);
        ax.body_sha256 = Some(body_hash);
        return Some(Scope::UnsafeFn(fn_name));
    }

    if next.kind == TokenKind::Ident && matches!(next.text.as_str(), "impl" | "trait" | "extern") {
        let kind = match next.text.as_str() {
            "impl" => "unsafe_impl",
            "trait" => "unsafe_trait",
            _ => "unsafe_extern",
        };
        let enc = format_enclosing(base_mod, scopes);
        let (loc, end_line) = item_body_span(ctx.stream, i + 1, line);
        let body_hash = AttrAxiomScanner::hash_line_range(ctx.stream, line, end_line);
        let ax = ctx.emit(kind, "unsafe", kind, line, &enc);
        ax.unsafe_loc = loc;
        ax.has_safety_comment = Some(has_safety);
        ax.body_sha256 = Some(body_hash);
        if next.text == "impl" {
            return Some(Scope::Impl(extract_impl_target(toks, i + 2)));
        }
    }
    None
}

fn scan_extern_ffi(ctx: &mut ScanCtx<'_>, i: usize, enc: &str) {
    let toks = ctx.stream.tokens();
    let Some(next) = toks.get(i + 1) else {
        return;
    };
    let abi = match next.kind {
        TokenKind::Ident if next.is_keyword("crate") => return,
        TokenKind::StringLit if next.text != "Rust" => format!("extern \"{}\"", next.text),
        TokenKind::LBrace => "extern \"C\"".to_string(),
        TokenKind::Ident if next.is_keyword("fn") => "extern \"C\"".to_string(),
        _ => return,
    };
    let target_enc = if let Some(fn_name) = lookahead_fn_after_attrs(ctx.stream, i) {
        format!("{enc}::{fn_name}")
    } else {
        enc.to_string()
    };
    let ax = ctx.emit(
        "ffi_boundary",
        "ffi_boundary",
        &abi,
        toks[i].line,
        &target_enc,
    );
    ax.abi_or_link = Some(abi);
}

fn scan_escapes_and_formal(
    ctx: &mut ScanCtx<'_>,
    aliases: &UseAliasMap,
    i: usize,
    enc: &str,
    unsafe_depth: usize,
    verus_depth: usize,
    seen_deref: &mut BTreeSet<usize>,
) {
    let toks = ctx.stream.tokens();
    let tok = &toks[i];
    if tok.kind == TokenKind::Star && unsafe_depth > 0 && is_unary_deref(toks, i) {
        if seen_deref.insert(tok.line) {
            ctx.emit(
                "memory_escape",
                "memory_escape",
                "raw_ptr_deref",
                tok.line,
                enc,
            );
        }
        return;
    }
    if tok.kind != TokenKind::Ident {
        return;
    }
    let name = tok.ident_name();
    let next_bang = toks.get(i + 1).map(|t| t.kind) == Some(TokenKind::Bang);

    if ASM_MACROS.contains(&name) && next_bang {
        ctx.emit(
            "memory_escape",
            "memory_escape",
            &format!("{name}!"),
            tok.line,
            enc,
        );
    } else if MEMORY_ESCAPE_IDENTS.contains(&name) && is_call_or_path_site(toks, i) {
        ctx.emit("memory_escape", "memory_escape", name, tok.line, enc);
    } else if (name == "kani" || name == "verus")
        && toks.get(i + 1).map(|t| t.kind) == Some(TokenKind::ColonColon)
        && toks.get(i + 2).map(RustToken::ident_name) == Some("assume")
    {
        ctx.emit(
            "formal_axiom",
            "formal_axiom",
            &format!("{name}::assume"),
            tok.line,
            enc,
        );
    } else if verus_depth > 0
        && (name == "assume" || name == "admit")
        && toks.get(i + 1).map(|t| t.kind) == Some(TokenKind::LParen)
        && toks.get(i.saturating_sub(1)).map(|t| t.kind) != Some(TokenKind::ColonColon)
    {
        let p = if name == "assume" {
            "verus::assume"
        } else {
            "verifier::admit"
        };
        ctx.emit("formal_axiom", "formal_axiom", p, tok.line, enc);
    } else if DEBUG_ASSERT_MACROS.contains(&name) && next_bang {
        ctx.emit(
            "formal_axiom",
            "formal_axiom",
            &format!("{name}!"),
            tok.line,
            enc,
        );
    } else {
        let prev = i.checked_sub(1).and_then(|p| toks.get(p));
        let skip_dot = matches!(prev.map(|t| t.kind), Some(TokenKind::Dot));
        let skip_path = matches!(prev.map(|t| t.kind), Some(TokenKind::ColonColon))
            && !i
                .checked_sub(2)
                .and_then(|p| toks.get(p))
                .is_some_and(|t| matches!(t.text.as_str(), "self" | "super" | "crate"));
        if !skip_dot && !skip_path {
            for (cat, prim) in aliases.classify_alias_hits(toks, i, name, next_bang, false) {
                ctx.emit(cat, cat, &prim, tok.line, enc);
            }
        }
    }
}

fn format_enclosing(base_mod: &str, scopes: &[Scope]) -> String {
    let mut parts = vec![base_mod.to_string()];
    for sc in scopes {
        if let Scope::Mod(m) | Scope::Impl(m) | Scope::Fn(m) | Scope::UnsafeFn(m) = sc {
            parts.push(m.clone());
        }
    }
    parts.join("::")
}

fn is_call_or_path_site(toks: &[RustToken], i: usize) -> bool {
    let prev = i.checked_sub(1).and_then(|p| toks.get(p));
    if matches!(prev, Some(t) if t.kind == TokenKind::Ident && t.text == "fn") {
        return false;
    }
    matches!(
        toks.get(i + 1).map(|t| t.kind),
        Some(TokenKind::LParen | TokenKind::ColonColon)
    ) || matches!(
        prev.map(|t| t.kind),
        Some(TokenKind::Dot | TokenKind::ColonColon)
    )
}

fn is_unary_deref(toks: &[RustToken], i: usize) -> bool {
    let Some(next) = toks.get(i + 1) else {
        return false;
    };
    if (next.kind == TokenKind::Ident && matches!(next.text.as_str(), "const" | "mut"))
        || !matches!(
            next.kind,
            TokenKind::Ident | TokenKind::LParen | TokenKind::Star
        )
    {
        return false;
    }
    match i.checked_sub(1).and_then(|p| toks.get(p)) {
        None => true,
        Some(prev) => match prev.kind {
            TokenKind::Number | TokenKind::StringLit | TokenKind::RParen | TokenKind::RBracket => {
                false
            }
            TokenKind::Ident => matches!(
                prev.text.as_str(),
                "return"
                    | "in"
                    | "match"
                    | "if"
                    | "else"
                    | "while"
                    | "loop"
                    | "unsafe"
                    | "mut"
                    | "ref"
                    | "as"
                    | "let"
            ),
            _ => true,
        },
    }
}
