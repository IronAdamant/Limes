//! Source-inclusion directive extractor (`include!(...)` and `#[path = "..."]`).
//!
//! First principles: `include!("evil.inc")`, `r#include!(...)`, `use core::include
//! as inc; inc!(...)`, `#[path = "evil.inc"]`, `#[r#path = "..."]`, and
//! `#[cfg_attr(..., path = "...")]` inject arbitrary external or non-`.rs` files
//! into compilation. Extracting every directive cleanly lets `IncludeResolver`
//! recursively scan safe in-repo literal targets and fail closed on all others.

use std::path::{Component, Path};

use crate::axiom_attr::{
    extract_attr_path, is_statically_false_cfg, matching_local_delim, split_top_level_commas,
};
use crate::axiom_rules::Axiom;
use crate::path_guard::OutputPathGuard;
use crate::rust_strip::{RustToken, RustTokenStream, TokenKind};
use crate::use_alias::UseAliasMap;
use crate::velum::root::has_ntfs_ads;
use crate::velum::stamp::{self, Scheme};

/// One `include!(...)` or `#[path = ...]` source-inclusion directive discovered in Rust code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncludeDirective {
    pub source_file: String,
    pub directive_kind: &'static str,
    pub literal_target: Option<String>,
    pub is_inline_mod: bool,
    pub mod_dirs: Vec<String>,
    pub line: usize,
    pub enclosing_fn: String,
    pub line_sha256: String,
}

impl IncludeDirective {
    /// Extracts all `include!(...)` (incl. `r#include!`, `core::include!`, `use ... as inc`)
    /// and `#[path = ...]` (incl. `#[r#path = ...]`, `#[cfg_attr(..., path = ...)]`,
    /// and occurrences inside `macro_rules!`) from `stream`.
    pub(crate) fn extract_from_stream(
        rel_path: &str,
        base_mod: &str,
        stream: &RustTokenStream,
        aliases: &UseAliasMap,
    ) -> Vec<Self> {
        let mut out = Vec::new();
        let toks = stream.tokens();
        let macro_spans = stream.macro_rules_spans();
        let mut scopes: Vec<(&str, String)> = Vec::new();
        let mut pending: Option<(&str, String)> = None;
        let mut i = 0usize;

        while i < toks.len() {
            if let Some((mname, _, close)) = macro_spans.iter().find(|(_, s, _)| *s == i) {
                let enc = format!("{base_mod}::macro_rules!{mname}");
                scan_range_for_directives(
                    rel_path,
                    stream,
                    aliases,
                    i + 1,
                    *close,
                    &enc,
                    &[],
                    &mut out,
                );
                i = *close + 1;
                continue;
            }
            let tok = &toks[i];
            if tok.kind == TokenKind::LBrace {
                scopes.push(pending.take().unwrap_or(("other", String::new())));
                i += 1;
                continue;
            }
            if tok.kind == TokenKind::RBrace {
                scopes.pop();
                pending = None;
                i += 1;
                continue;
            }
            if tok.kind == TokenKind::Semi {
                pending = None;
                i += 1;
                continue;
            }
            if tok.is_keyword("mod") {
                if let Some(n) = toks.get(i + 1).filter(|t| t.kind == TokenKind::Ident) {
                    if toks.get(i + 2).map(|t| t.kind) == Some(TokenKind::LBrace) {
                        pending = Some(("mod", n.ident_name().to_string()));
                    }
                }
            } else if tok.is_keyword("fn") {
                if let Some(n) = toks.get(i + 1).filter(|t| t.kind == TokenKind::Ident) {
                    pending = Some(("fn", n.ident_name().to_string()));
                }
            }

            let enc = format_scope(base_mod, &scopes);
            let mod_dirs: Vec<String> = scopes
                .iter()
                .filter(|(k, _)| *k == "mod")
                .map(|(_, v)| v.clone())
                .collect();

            if tok.kind == TokenKind::Hash {
                if let Some(after) = scan_path_attr(rel_path, stream, i, &enc, &mod_dirs, &mut out)
                {
                    i = after;
                    continue;
                }
            }
            if let Some(after) =
                try_extract_include_macro(rel_path, stream, aliases, i, &enc, &mod_dirs, &mut out)
            {
                i = after;
                continue;
            }
            i += 1;
        }
        out
    }

    /// Converts an unverified/blocked directive into a fail-closed TCB axiom.
    pub(crate) fn to_unverified_axiom(&self, reason: &str) -> Axiom {
        Axiom {
            id: String::new(),
            kind: "unverified_include".to_string(),
            category: "formal_axiom".to_string(),
            primitive: Some(format!("{}:{reason}", self.directive_kind)),
            file: self.source_file.clone(),
            line: self.line,
            enclosing_fn: self.enclosing_fn.clone(),
            unsafe_loc: 0,
            has_safety_comment: None,
            abi_or_link: None,
            line_sha256: self.line_sha256.clone(),
            body_sha256: None,
        }
    }
}

/// Computes safe in-repo candidate relative paths for `dir` + `raw_lit`, returning
/// `None` if `raw_lit` is absolute, uses Windows devices/ADS, or escapes repo root.
pub(crate) fn candidate_rel_paths(dir: &IncludeDirective, raw_lit: &str) -> Option<Vec<String>> {
    if raw_lit.is_empty()
        || raw_lit.contains('\0')
        || raw_lit.starts_with('/')
        || raw_lit.starts_with('\\')
        || has_ntfs_ads(Path::new(raw_lit))
        || OutputPathGuard::has_reserved_dos_device(raw_lit)
        || (raw_lit.len() >= 2
            && raw_lit.as_bytes()[0].is_ascii_alphabetic()
            && raw_lit.as_bytes()[1] == b':')
    {
        return None;
    }
    let clean_lit = raw_lit.replace('\\', "/");
    let src_norm = dir.source_file.replace('\\', "/");
    let parent = src_norm.rsplit_once('/').map_or("", |(p, _)| p);

    let mut bases = Vec::new();
    if dir.directive_kind == "include!" {
        bases.push(parent.to_string());
    } else {
        let fname = src_norm.rsplit('/').next().unwrap_or("");
        let is_mod_root = matches!(fname, "lib.rs" | "main.rs" | "mod.rs");
        let mut with_mods: Vec<String> = if parent.is_empty() {
            Vec::new()
        } else {
            parent.split('/').map(str::to_string).collect()
        };
        if !is_mod_root {
            let stem = fname.strip_suffix(".rs").unwrap_or(fname);
            let mut alt = with_mods.clone();
            alt.push(stem.to_string());
            alt.extend(dir.mod_dirs.iter().cloned());
            bases.push(alt.join("/"));
        }
        with_mods.extend(dir.mod_dirs.iter().cloned());
        bases.push(with_mods.join("/"));
    }

    let mut out = Vec::new();
    for base in bases {
        let joined = if base.is_empty() {
            clean_lit.clone()
        } else {
            format!("{base}/{clean_lit}")
        };
        if let Some(norm) = normalize_in_repo_rel(&joined) {
            if !out.contains(&norm) {
                out.push(norm);
            }
        }
    }
    (!out.is_empty()).then_some(out)
}

fn normalize_in_repo_rel(joined: &str) -> Option<String> {
    let mut stack: Vec<&str> = Vec::new();
    for seg in joined.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop()?;
            }
            other => {
                let mut comps = Path::new(other).components();
                match (comps.next(), comps.next()) {
                    (Some(Component::Normal(_)), None) => stack.push(other),
                    _ => return None,
                }
            }
        }
    }
    (!stack.is_empty()).then(|| stack.join("/"))
}

#[allow(clippy::too_many_arguments)]
fn scan_range_for_directives(
    rel_path: &str,
    stream: &RustTokenStream,
    aliases: &UseAliasMap,
    start: usize,
    end: usize,
    enc: &str,
    mod_dirs: &[String],
    out: &mut Vec<IncludeDirective>,
) {
    let toks = stream.tokens();
    let mut i = start;
    while i < end {
        if toks[i].kind == TokenKind::Hash {
            if let Some(after) = scan_path_attr(rel_path, stream, i, enc, mod_dirs, out) {
                if after <= end {
                    i = after;
                    continue;
                }
            }
        }
        if let Some(after) =
            try_extract_include_macro(rel_path, stream, aliases, i, enc, mod_dirs, out)
        {
            if after <= end {
                i = after;
                continue;
            }
        }
        i += 1;
    }
}

fn try_extract_include_macro(
    rel_path: &str,
    stream: &RustTokenStream,
    aliases: &UseAliasMap,
    i: usize,
    enc: &str,
    mod_dirs: &[String],
    out: &mut Vec<IncludeDirective>,
) -> Option<usize> {
    let toks = stream.tokens();
    let tok = toks.get(i)?;
    if tok.kind != TokenKind::Ident || (i > 0 && toks[i - 1].kind == TokenKind::Dot) {
        return None;
    }
    let name = tok.ident_name();
    let mut bang_idx = None;
    if toks.get(i + 1).map(|t| t.kind) == Some(TokenKind::Bang) {
        let is_direct = name == "include";
        let is_aliased = !is_direct
            && (i == 0
                || toks[i - 1].kind != TokenKind::ColonColon
                || (i >= 2 && matches!(toks[i - 2].text.as_str(), "self" | "super" | "crate")))
            && aliases.resolves_to_include_macro(name, None);
        if is_direct || is_aliased {
            bang_idx = Some(i + 1);
        }
    } else if toks.get(i + 1).map(|t| t.kind) == Some(TokenKind::ColonColon)
        && toks.get(i + 2).map(|t| t.kind) == Some(TokenKind::Ident)
        && toks.get(i + 3).map(|t| t.kind) == Some(TokenKind::Bang)
    {
        let tail = toks[i + 2].ident_name();
        if tail != "include" && aliases.resolves_to_include_macro(name, Some(tail)) {
            bang_idx = Some(i + 3);
        }
    }

    let b_idx = bang_idx?;
    let open = toks.get(b_idx + 1)?;
    if !matches!(
        open.kind,
        TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace
    ) {
        return None;
    }
    let close = stream.matching_delimiter(b_idx + 1)?;
    let literal_target = match &toks[b_idx + 2..close] {
        [t] if t.kind == TokenKind::StringLit => unescape_path_lit(&t.text),
        _ => None,
    };
    out.push(IncludeDirective {
        source_file: rel_path.to_string(),
        directive_kind: "include!",
        literal_target,
        is_inline_mod: false,
        mod_dirs: mod_dirs.to_vec(),
        line: tok.line,
        enclosing_fn: enc.to_string(),
        line_sha256: hash_line(stream, tok.line),
    });
    Some(close + 1)
}

fn scan_path_attr(
    rel_path: &str,
    stream: &RustTokenStream,
    hash_idx: usize,
    enc: &str,
    mod_dirs: &[String],
    out: &mut Vec<IncludeDirective>,
) -> Option<usize> {
    let toks = stream.tokens();
    let is_inner = toks.get(hash_idx + 1)?.kind == TokenKind::Bang;
    let b_idx = if is_inner { hash_idx + 2 } else { hash_idx + 1 };
    if toks.get(b_idx)?.kind != TokenKind::LBracket {
        return None;
    }
    let close = stream.matching_delimiter(b_idx)?;
    let is_inline = !is_inner && lookahead_is_inline_mod(stream, close + 1);
    inspect_path_attr_tokens(
        rel_path,
        stream,
        &toks[b_idx + 1..close],
        toks[hash_idx].line,
        enc,
        mod_dirs,
        is_inline,
        0,
        out,
    );
    Some(close + 1)
}

#[allow(clippy::too_many_arguments)]
fn inspect_path_attr_tokens(
    rel_path: &str,
    stream: &RustTokenStream,
    inner: &[RustToken],
    line: usize,
    enc: &str,
    mod_dirs: &[String],
    is_inline: bool,
    depth: usize,
    out: &mut Vec<IncludeDirective>,
) {
    if inner.is_empty() || depth > 8 {
        return;
    }
    let (attr_path, rest_idx) = extract_attr_path(inner);
    if attr_path == "cfg_attr" && inner.get(rest_idx).map(|t| t.kind) == Some(TokenKind::LParen) {
        if let Some(rp) = matching_local_delim(inner, rest_idx) {
            let parts = split_top_level_commas(&inner[rest_idx + 1..rp]);
            if parts.len() >= 2 && !is_statically_false_cfg(parts[0]) {
                for sub in &parts[1..] {
                    inspect_path_attr_tokens(
                        rel_path,
                        stream,
                        sub,
                        line,
                        enc,
                        mod_dirs,
                        is_inline,
                        depth + 1,
                        out,
                    );
                }
            }
        }
        return;
    }
    if attr_path == "path" {
        let literal_target = match &inner[rest_idx..] {
            [eq, val] if eq.kind == TokenKind::Eq && val.kind == TokenKind::StringLit => {
                unescape_path_lit(&val.text)
            }
            _ => None,
        };
        out.push(IncludeDirective {
            source_file: rel_path.to_string(),
            directive_kind: "#[path]",
            literal_target,
            is_inline_mod: is_inline,
            mod_dirs: mod_dirs.to_vec(),
            line,
            enclosing_fn: enc.to_string(),
            line_sha256: hash_line(stream, line),
        });
    }
}

fn lookahead_is_inline_mod(stream: &RustTokenStream, mut idx: usize) -> bool {
    let toks = stream.tokens();
    while idx < toks.len() {
        if toks[idx].kind == TokenKind::Hash
            && toks.get(idx + 1).map(|t| t.kind) == Some(TokenKind::LBracket)
        {
            let Some(c) = stream.matching_delimiter(idx + 1) else {
                return false;
            };
            idx = c + 1;
            continue;
        }
        if toks[idx].is_keyword("pub") {
            idx += 1;
            if toks.get(idx).map(|t| t.kind) == Some(TokenKind::LParen) {
                let Some(c) = stream.matching_delimiter(idx) else {
                    return false;
                };
                idx = c + 1;
            }
            continue;
        }
        if toks[idx].is_keyword("mod") {
            return toks.get(idx + 1).map(|t| t.kind) == Some(TokenKind::Ident)
                && toks.get(idx + 2).map(|t| t.kind) == Some(TokenKind::LBrace);
        }
        return false;
    }
    false
}

fn unescape_path_lit(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() >= 512 {
        return None;
    }
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\' | '/') => out.push('/'),
                Some(c) if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-') => {
                    out.push('/');
                    out.push(c);
                }
                _ => return None,
            }
        } else {
            out.push(ch);
        }
    }
    Some(out)
}

fn format_scope(base_mod: &str, scopes: &[(&str, String)]) -> String {
    let mut parts = vec![base_mod.to_string()];
    for (k, v) in scopes {
        if matches!(*k, "mod" | "fn") && !v.is_empty() {
            parts.push(v.clone());
        }
    }
    parts.join("::")
}

fn hash_line(stream: &RustTokenStream, line: usize) -> String {
    stamp::hash(stream.line_text(line).as_bytes(), Scheme::C1)
        .map(|s| s.to_string())
        .unwrap_or_else(|_| "sha256-c1:invalid-utf8".to_string())
}
