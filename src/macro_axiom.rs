//! `macro_rules!` body TCB axiom scanner.
//!
//! First principles: Rust `macro_rules!` definitions can smuggle `unsafe`,
//! `extern $abi:literal`, FFI attributes (`#[no_mangle]`, `#[link_section]`,
//! `#[used]`), memory escapes, formal assumptions, and `use`-aliased primitives
//! without invoking `cargo expand`. Inspecting every `macro_rules!` token body
//! catches these statically, including raw-identifier (`r#...`) obfuscations.

use std::collections::BTreeSet;

use crate::axiom_attr::{brace_line_span, make_axiom, AttrAxiomScanner};
use crate::axiom_rules::{Axiom, ASM_MACROS, DEBUG_ASSERT_MACROS, MEMORY_ESCAPE_IDENTS};
use crate::rust_strip::{RustToken, RustTokenStream, TokenKind};
use crate::use_alias::UseAliasMap;

/// Stateless scanner inspecting `macro_rules!` bodies for embedded TCB axioms.
pub struct MacroAxiomScanner;

impl MacroAxiomScanner {
    /// Scans `macro_rules!` definition bodies for embedded `unsafe`, FFI (incl.
    /// `extern $abi:literal`), escape, formal, and `use`-aliased tokens.
    pub(crate) fn scan_macro_rules_bodies(
        rel_path: &str,
        base_mod: &str,
        stream: &RustTokenStream,
        spans: &[(String, usize, usize)],
        aliases: &UseAliasMap,
        out: &mut Vec<Axiom>,
    ) {
        let toks = stream.tokens();
        for (macro_name, open_idx, close_idx) in spans {
            let enc = format!("{base_mod}::macro_rules!{macro_name}");
            let mut seen = BTreeSet::new();
            let mut idx = *open_idx + 1;
            while idx < *close_idx {
                let tok = &toks[idx];
                if tok.kind == TokenKind::Hash {
                    if let Some(after) =
                        AttrAxiomScanner::scan_attribute(rel_path, stream, idx, &enc, false, out)
                    {
                        if after <= *close_idx {
                            idx = after;
                            continue;
                        }
                    }
                }
                if tok.kind != TokenKind::Ident || (idx > 0 && toks[idx - 1].text == "$") {
                    idx += 1;
                    continue;
                }
                if tok.is_keyword("extern") {
                    scan_macro_extern(rel_path, stream, idx, &enc, &mut seen, out);
                    idx += 1;
                    continue;
                }

                let name = tok.ident_name();
                let next_bang = toks.get(idx + 1).map(|t| t.kind) == Some(TokenKind::Bang);
                if (name == "kani" || name == "verus")
                    && toks.get(idx + 1).map(|t| t.kind) == Some(TokenKind::ColonColon)
                    && toks.get(idx + 2).map(RustToken::ident_name) == Some("assume")
                {
                    let prim = format!("{name}::assume");
                    if seen.insert((tok.line, prim.clone())) {
                        out.push(make_axiom(
                            rel_path,
                            stream,
                            "formal_axiom",
                            "formal_axiom",
                            &prim,
                            tok.line,
                            &enc,
                        ));
                    }
                    idx += 3;
                    continue;
                }
                if DEBUG_ASSERT_MACROS.contains(&name) && next_bang {
                    let prim = format!("{name}!");
                    if seen.insert((tok.line, prim.clone())) {
                        out.push(make_axiom(
                            rel_path,
                            stream,
                            "formal_axiom",
                            "formal_axiom",
                            &prim,
                            tok.line,
                            &enc,
                        ));
                    }
                    idx += 2;
                    continue;
                }

                let direct_prim = if tok.is_keyword("unsafe") {
                    Some("unsafe")
                } else if MEMORY_ESCAPE_IDENTS.contains(&name)
                    || (ASM_MACROS.contains(&name) && next_bang)
                {
                    Some(name)
                } else {
                    None
                };
                if let Some(p) = direct_prim {
                    emit_macro_unsafe(rel_path, stream, idx, tok.line, p, &enc, &mut seen, out);
                    idx += 1;
                    continue;
                }

                if idx == 0 || toks[idx - 1].kind != TokenKind::Dot {
                    for (cat, prim) in aliases.classify_alias_hits(toks, idx, name, next_bang, true)
                    {
                        if cat == "formal_axiom" {
                            if seen.insert((tok.line, prim.clone())) {
                                out.push(make_axiom(
                                    rel_path,
                                    stream,
                                    "formal_axiom",
                                    "formal_axiom",
                                    &prim,
                                    tok.line,
                                    &enc,
                                ));
                            }
                        } else {
                            let bare = prim.strip_suffix('!').unwrap_or(&prim);
                            emit_macro_unsafe(
                                rel_path, stream, idx, tok.line, bare, &enc, &mut seen, out,
                            );
                        }
                    }
                }
                idx += 1;
            }
        }
    }
}

fn scan_macro_extern(
    rel_path: &str,
    stream: &RustTokenStream,
    idx: usize,
    enc: &str,
    seen: &mut BTreeSet<(usize, String)>,
    out: &mut Vec<Axiom>,
) {
    let toks = stream.tokens();
    let next = toks.get(idx + 1);
    let is_crate = next.is_some_and(|t| t.is_keyword("crate"));
    let is_rust_abi = next.is_some_and(|t| t.kind == TokenKind::StringLit && t.text == "Rust");
    if is_crate || is_rust_abi {
        return;
    }
    let abi = match next {
        Some(t) if t.kind == TokenKind::StringLit => format!("extern \"{}\"", t.text),
        Some(t) if t.text == "$" => "extern $abi".to_string(),
        _ => "extern \"C\"".to_string(),
    };
    let line = toks[idx].line;
    if seen.insert((line, format!("ffi:{abi}"))) {
        let mut ax = make_axiom(
            rel_path,
            stream,
            "ffi_boundary",
            "ffi_boundary",
            &abi,
            line,
            enc,
        );
        ax.abi_or_link = Some(abi);
        out.push(ax);
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_macro_unsafe(
    rel_path: &str,
    stream: &RustTokenStream,
    idx: usize,
    line: usize,
    prim: &str,
    enc: &str,
    seen: &mut BTreeSet<(usize, String)>,
    out: &mut Vec<Axiom>,
) {
    if !seen.insert((line, prim.to_string())) {
        return;
    }
    let toks = stream.tokens();
    let (loc, end_line) =
        if prim == "unsafe" && toks.get(idx + 1).map(|t| t.kind) == Some(TokenKind::LBrace) {
            let cl = stream
                .matching_delimiter(idx + 1)
                .map(|c| toks[c].line)
                .unwrap_or(line);
            (brace_line_span(stream, idx + 1), cl)
        } else {
            (1, line)
        };
    let mut ax = make_axiom(
        rel_path,
        stream,
        "macro_unsafe_body",
        "macro_unsafe_body",
        prim,
        line,
        enc,
    );
    ax.unsafe_loc = loc;
    ax.has_safety_comment = Some(stream.has_safety_comment_for(line));
    ax.body_sha256 = Some(AttrAxiomScanner::hash_line_range(stream, line, end_line));
    out.push(ax);
}
