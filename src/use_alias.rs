//! Pure-`std` Rust `use` tree parser and alias/re-export map.
//!
//! First principles: Rust `use` statements support nested braces (`{a, b as c}`),
//! `self` / `self as alias`, `super::` / `crate::` relative anchors, raw `r#`
//! identifiers, glob `*` imports, and `pub use` re-exports. Parsing them once
//! in one dedicated module eliminates alias-bypass blind spots in both
//! `Axiom::scan_source` (`L-P2-3`/`L-P2-4`) and `TaintGraph` (`L-P2-5`).

use std::collections::{BTreeMap, BTreeSet};

use crate::axiom_attr::{matching_local_delim, split_top_level_commas};
use crate::axiom_rules::{ASM_MACROS, DEBUG_ASSERT_MACROS, MEMORY_ESCAPE_IDENTS};
use crate::rust_strip::{RustToken, RustTokenStream, TokenKind};

/// Per-file map of Rust `use` aliases, workspace-normalized imports, and `pub use` re-exports.
#[derive(Debug, Clone, Default)]
pub struct UseAliasMap {
    /// Raw Rust target paths per local alias name (e.g. `"ga" -> {"core::arch::global_asm"}`).
    /// Stores sets so opposing `#[cfg]` decoy `use` items cannot shadow a dangerous alias.
    raw_aliases: BTreeMap<String, BTreeSet<String>>,
    /// Workspace-normalized module/symbol paths per local alias name (for `TaintGraph`).
    imports: BTreeMap<String, BTreeSet<String>>,
    /// Public re-export edges `"{export_mod}::{alias}" -> {resolved_target_path}`.
    reexports: BTreeMap<String, BTreeSet<String>>,
    /// Public glob re-exports `"{export_mod}" -> {resolved_source_mod}`.
    glob_reexports: BTreeMap<String, BTreeSet<String>>,
}

impl UseAliasMap {
    /// Extracts all `use` aliases and `pub use` re-exports from `stream`.
    pub fn extract(rel_path: &str, base_mod: &str, stream: &RustTokenStream) -> Self {
        let mut map = Self::default();
        let toks = stream.tokens();
        let crate_root = crate_root_prefix(rel_path);
        let mut scopes: Vec<Option<String>> = Vec::new();
        let mut pending_mod: Option<String> = None;
        let mut i = 0usize;

        while i < toks.len() {
            let tok = &toks[i];
            if tok.kind == TokenKind::LBrace {
                scopes.push(pending_mod.take());
                i += 1;
                continue;
            }
            if tok.kind == TokenKind::RBrace {
                scopes.pop();
                pending_mod = None;
                i += 1;
                continue;
            }
            if tok.kind == TokenKind::Semi {
                pending_mod = None;
                i += 1;
                continue;
            }
            if tok.is_keyword("mod") {
                if let Some(name) = toks.get(i + 1).filter(|t| t.kind == TokenKind::Ident) {
                    if toks.get(i + 2).map(|t| t.kind) == Some(TokenKind::LBrace) {
                        pending_mod = Some(name.ident_name().to_string());
                    }
                }
            } else if tok.is_keyword("use") && is_use_item_start(toks, i) {
                let is_reexport = is_pub_before(toks, i);
                let end = find_use_stmt_end(toks, i + 1);
                let cur_mod = format_mod_stack(base_mod, &scopes);
                parse_use_tree(
                    &toks[i + 1..end],
                    &[],
                    is_reexport,
                    crate_root.as_deref(),
                    &cur_mod,
                    &mut map,
                );
                pending_mod = None;
                i = if end < toks.len() && toks[end].kind == TokenKind::Semi {
                    end + 1
                } else {
                    end
                };
                continue;
            }
            i += 1;
        }
        expand_raw_alias_chains(&mut map.raw_aliases);
        map
    }

    /// Returns all raw Rust target paths aliased to local identifier `alias`.
    pub fn raw_targets(&self, alias: &str) -> Option<&BTreeSet<String>> {
        self.raw_aliases.get(alias)
    }

    /// Returns all workspace-normalized import targets for local identifier `alias`.
    pub fn import_targets(&self, alias: &str) -> Option<&BTreeSet<String>> {
        self.imports.get(alias)
    }

    /// Returns `pub use` re-export edges discovered in this file.
    pub fn reexports(&self) -> &BTreeMap<String, BTreeSet<String>> {
        &self.reexports
    }

    /// Returns `pub use foo::*;` glob re-export edges discovered in this file.
    pub fn glob_reexports(&self) -> &BTreeMap<String, BTreeSet<String>> {
        &self.glob_reexports
    }

    /// Classifies any aliased TCB primitive (`ASM_MACROS`, `DEBUG_ASSERT_MACROS`,
    /// `MEMORY_ESCAPE_IDENTS`, `kani::assume`, `verus::assume`) reached via `name`
    /// at token index `i`, returning deduplicated `(category, primitive)` pairs.
    pub(crate) fn classify_alias_hits(
        &self,
        toks: &[RustToken],
        i: usize,
        name: &str,
        next_bang: bool,
        in_macro_body: bool,
    ) -> Vec<(&'static str, String)> {
        let Some(targets) = self.raw_aliases.get(name) else {
            return Vec::new();
        };
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        let mut push = |cat: &'static str, prim: String| {
            if seen.insert((cat, prim.clone())) {
                out.push((cat, prim));
            }
        };
        for target in targets {
            let leaf = target.rsplit("::").next().unwrap_or(target.as_str());
            if next_bang && ASM_MACROS.contains(&leaf) {
                push("memory_escape", format!("{leaf}!"));
            } else if next_bang && DEBUG_ASSERT_MACROS.contains(&leaf) {
                push("formal_axiom", format!("{leaf}!"));
            } else if MEMORY_ESCAPE_IDENTS.contains(&leaf)
                && (in_macro_body || is_alias_call_or_value(toks, i))
            {
                push("memory_escape", leaf.to_string());
            } else if (target == "kani::assume" || target.ends_with("::kani::assume"))
                && (in_macro_body || is_alias_call_or_value(toks, i))
            {
                push("formal_axiom", "kani::assume".to_string());
            } else if (target == "verus::assume" || target.ends_with("::verus::assume"))
                && (in_macro_body || is_alias_call_or_value(toks, i))
            {
                push("formal_axiom", "verus::assume".to_string());
            } else if (leaf == "kani" || leaf == "verus")
                && toks.get(i + 1).map(|t| t.kind) == Some(TokenKind::ColonColon)
                && toks.get(i + 2).map(RustToken::ident_name) == Some("assume")
            {
                push("formal_axiom", format!("{leaf}::assume"));
            }
        }
        out
    }

    /// Returns `true` when `head` (optionally followed by `::tail`) resolves via an
    /// explicit `use` alias to `core::include` or `std::include`.
    pub fn resolves_to_include_macro(&self, head: &str, tail: Option<&str>) -> bool {
        let Some(targets) = self.raw_aliases.get(head) else {
            return false;
        };
        for target in targets {
            let full = match tail {
                Some(t) => format!("{target}::{t}"),
                None => target.clone(),
            };
            if full == "include"
                || full == "core::include"
                || full == "std::include"
                || full.ends_with("::include")
            {
                return true;
            }
        }
        false
    }
}

fn is_alias_call_or_value(toks: &[RustToken], i: usize) -> bool {
    let prev = i.checked_sub(1).and_then(|p| toks.get(p));
    if prev.is_some_and(|t| {
        t.kind == TokenKind::Ident
            && matches!(
                t.text.as_str(),
                "fn" | "let"
                    | "mut"
                    | "ref"
                    | "mod"
                    | "struct"
                    | "enum"
                    | "trait"
                    | "type"
                    | "const"
                    | "static"
                    | "pub"
            )
    }) {
        return false;
    }
    let next = toks.get(i + 1);
    if matches!(
        next.map(|t| t.kind),
        Some(TokenKind::LParen | TokenKind::ColonColon)
    ) || matches!(prev.map(|t| t.kind), Some(TokenKind::ColonColon))
    {
        return true;
    }
    !matches!(next.map(|t| t.text.as_str()), Some(":" | "="))
        && (matches!(
            next.map(|t| t.kind),
            Some(
                TokenKind::Semi
                    | TokenKind::Comma
                    | TokenKind::RParen
                    | TokenKind::RBracket
                    | TokenKind::RBrace
            )
        ) || next.is_some_and(|t| t.is_keyword("as")))
}

/// Returns `true` when token `i` (`use`) starts a `use` item rather than a
/// Rust 2024 `impl Trait + use<'a>` precise-capturing bound.
pub(crate) fn is_use_item_start(toks: &[RustToken], i: usize) -> bool {
    let next_ok = toks.get(i + 1).is_some_and(|n| {
        matches!(
            n.kind,
            TokenKind::Ident | TokenKind::ColonColon | TokenKind::LBrace
        )
    });
    let after_plus = i
        .checked_sub(1)
        .and_then(|p| toks.get(p))
        .is_some_and(|t| t.text == "+");
    next_ok && !after_plus
}

/// Derives the workspace member crate prefix (`crates/<name>/src/...` -> `Some(<name>)`)
/// or `None` for root-crate files (`src/...`).
pub(crate) fn crate_root_prefix(rel_path: &str) -> Option<String> {
    let norm = rel_path.replace('\\', "/");
    let parts: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    let src_pos = parts.iter().position(|&p| p == "src")?;
    (src_pos > 0).then(|| parts[src_pos - 1].replace('-', "_"))
}

fn is_pub_before(toks: &[RustToken], use_idx: usize) -> bool {
    let Some(prev_idx) = use_idx.checked_sub(1) else {
        return false;
    };
    if toks[prev_idx].is_keyword("pub") {
        return true;
    }
    if toks[prev_idx].kind == TokenKind::RParen {
        let mut depth = 0usize;
        let mut k = prev_idx;
        loop {
            match toks[k].kind {
                TokenKind::RParen => depth += 1,
                TokenKind::LParen => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return k.checked_sub(1).is_some_and(|p| toks[p].is_keyword("pub"));
                    }
                }
                _ => {}
            }
            if k == 0 {
                break;
            }
            k -= 1;
        }
    }
    false
}

fn find_use_stmt_end(toks: &[RustToken], start: usize) -> usize {
    let mut depth = 0usize;
    let mut i = start;
    while i < toks.len() {
        match toks[i].kind {
            TokenKind::LBrace => depth += 1,
            TokenKind::RBrace if depth > 0 => depth -= 1,
            TokenKind::RBrace => return i,
            TokenKind::Semi if depth == 0 => return i,
            _ => {}
        }
        i += 1;
    }
    i
}

fn format_mod_stack(base_mod: &str, scopes: &[Option<String>]) -> String {
    let mut parts = vec![base_mod.to_string()];
    for name in scopes.iter().flatten() {
        parts.push(name.clone());
    }
    parts.join("::")
}

fn parse_use_tree(
    slice: &[RustToken],
    prefix: &[String],
    is_reexport: bool,
    crate_root: Option<&str>,
    cur_mod: &str,
    map: &mut UseAliasMap,
) {
    let mut segs = prefix.to_vec();
    let mut i = 0usize;
    if slice.first().map(|t| t.kind) == Some(TokenKind::ColonColon) {
        i += 1;
    }

    while i < slice.len() {
        let tok = &slice[i];
        if tok.is_keyword("as") {
            if let Some(alias_tok) = slice.get(i + 1).filter(|t| t.kind == TokenKind::Ident) {
                let alias = alias_tok.ident_name();
                if alias != "_" {
                    record_binding(alias, &segs, is_reexport, crate_root, cur_mod, map);
                }
            }
            return;
        }
        match tok.kind {
            TokenKind::Ident => {
                // Keep structural keywords (`crate`, `super`, `self`) exact; strip `r#` on idents.
                let seg = if matches!(tok.text.as_str(), "crate" | "super" | "self") {
                    tok.text.clone()
                } else {
                    tok.ident_name().to_string()
                };
                segs.push(seg);
            }
            TokenKind::ColonColon => {}
            TokenKind::Star => {
                if is_reexport {
                    if let Some(target_mod) = normalize_graph_path(&segs, crate_root, cur_mod) {
                        map.glob_reexports
                            .entry(cur_mod.to_string())
                            .or_default()
                            .insert(target_mod);
                    }
                }
                return;
            }
            TokenKind::LBrace => {
                let close = matching_local_delim(slice, i).unwrap_or(slice.len());
                let inside = &slice[i + 1..close];
                for branch in split_top_level_commas(inside) {
                    if !branch.is_empty() {
                        parse_use_tree(branch, &segs, is_reexport, crate_root, cur_mod, map);
                    }
                }
                return;
            }
            _ => return,
        }
        i += 1;
    }

    if segs.is_empty() {
        return;
    }
    let effective = if segs.last().map(String::as_str) == Some("self") {
        &segs[..segs.len() - 1]
    } else {
        &segs[..]
    };
    if let Some(alias) = effective.last() {
        if !matches!(alias.as_str(), "crate" | "super" | "self" | "_") {
            record_binding(alias, effective, is_reexport, crate_root, cur_mod, map);
        }
    }
}

fn record_binding(
    alias: &str,
    segs: &[String],
    is_reexport: bool,
    crate_root: Option<&str>,
    cur_mod: &str,
    map: &mut UseAliasMap,
) {
    let trimmed: Vec<&str> = segs
        .iter()
        .map(String::as_str)
        .filter(|&s| s != "self")
        .collect();
    if trimmed.is_empty() {
        return;
    }
    let raw_target = trimmed.join("::");
    map.raw_aliases
        .entry(alias.to_string())
        .or_default()
        .insert(raw_target);

    if let Some(graph_target) = normalize_graph_path(segs, crate_root, cur_mod) {
        map.imports
            .entry(alias.to_string())
            .or_default()
            .insert(graph_target.clone());
        if is_reexport {
            map.reexports
                .entry(format!("{cur_mod}::{alias}"))
                .or_default()
                .insert(graph_target);
        }
    }
}

fn normalize_graph_path(
    segs: &[String],
    crate_root: Option<&str>,
    cur_mod: &str,
) -> Option<String> {
    let effective = if segs.last().map(String::as_str) == Some("self") {
        &segs[..segs.len() - 1]
    } else {
        segs
    };
    if effective.is_empty() {
        return None;
    }

    let mut out: Vec<String> = Vec::new();
    let mut idx = 0usize;
    match effective[0].as_str() {
        "crate" => {
            if let Some(cr) = crate_root {
                out.push(cr.to_string());
            }
            idx = 1;
        }
        "self" => {
            if cur_mod != "crate" {
                out.extend(cur_mod.split("::").map(str::to_string));
            }
            idx = 1;
        }
        "super" => {
            let mut base: Vec<String> = cur_mod.split("::").map(str::to_string).collect();
            while idx < effective.len() && effective[idx] == "super" {
                if base.len() > 1 {
                    base.pop();
                } else if base.first().map(String::as_str) != Some("crate") {
                    base.clear();
                }
                idx += 1;
            }
            if !(base.len() == 1 && base[0] == "crate") {
                out.extend(base);
            }
        }
        _ => {}
    }

    for seg in &effective[idx..] {
        if seg != "self" && seg != "super" {
            out.push(seg.clone());
        }
    }
    (!out.is_empty()).then(|| out.join("::"))
}

fn expand_raw_alias_chains(raw_aliases: &mut BTreeMap<String, BTreeSet<String>>) {
    for _ in 0..8 {
        let snapshot = raw_aliases.clone();
        let mut changed = false;
        for targets in raw_aliases.values_mut() {
            let mut extra = Vec::new();
            for t in targets.iter() {
                let clean = t
                    .strip_prefix("crate::")
                    .or_else(|| t.strip_prefix("super::"))
                    .unwrap_or(t.as_str());
                if let Some((head, tail)) = clean.split_once("::") {
                    if let Some(head_targets) = snapshot.get(head) {
                        for ht in head_targets {
                            extra.push(format!("{ht}::{tail}"));
                        }
                    }
                } else if let Some(direct_targets) = snapshot.get(clean) {
                    extra.extend(direct_targets.iter().cloned());
                }
            }
            for e in extra {
                if targets.insert(e) {
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
}
