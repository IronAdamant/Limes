//! Transitive TCB Taint Graph (`tcb_axioms(F)` and `voided_if_false(A)`).
//!
//! First principles: an unproved axiom inside a low-level helper silently enters
//! the Trusted Computing Base of EVERY public API and formally verified function
//! that transitively calls it. This module resolves call edges over extracted
//! `FunctionNode` records and supports two dual BFS queries:
//! - **Forward (`tcb_axioms(F)`):** Which axioms does function/module `F` trust?
//! - **Reverse (`voided_if_false(A)`):** If axiom `A` is false, which downstream
//!   public APIs and formally verified functions have their guarantees voided?

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::axiom_scan::{module_prefix_from_path, Axiom};
pub use crate::call_extract::FunctionNode;
use crate::call_extract::{RawCall, TraitImplMap, CALL_METHOD, CALL_VALUE};
use crate::rust_strip::RustTokenStream;
use crate::use_alias::UseAliasMap;

/// One axiom reachable from a forward `tcb_axioms(F)` query with witness path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintedAxiomHit {
    pub axiom: Axiom,
    pub call_path: Vec<String>,
}

/// One downstream function invalidated by a reverse `voided_if_false(A)` query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoidedCaller {
    pub symbol: String,
    pub visibility: String,
    pub formally_verified: bool,
    pub call_path: Vec<String>,
}

/// Deterministic workspace call graph linking functions <-> TCB axioms.
#[derive(Debug, Clone, Default)]
pub struct TaintGraph {
    nodes: BTreeMap<String, FunctionNode>,
    short_index: BTreeMap<String, BTreeSet<String>>,
    callees: BTreeMap<String, BTreeSet<String>>,
    callers: BTreeMap<String, BTreeSet<String>>,
    axioms_by_id: BTreeMap<String, Axiom>,
    axiom_owners: BTreeMap<String, BTreeSet<String>>,
}

impl TaintGraph {
    /// Builds the deterministic call graph from scanned file sources and axioms.
    pub fn build(sources: &BTreeMap<String, String>, axioms: &[Axiom]) -> Self {
        let mut graph = Self::default();
        let mut raw_calls_per_fn: BTreeMap<String, Vec<RawCall>> = BTreeMap::new();
        let mut aliases_per_file: BTreeMap<String, UseAliasMap> = BTreeMap::new();
        let mut all_reexports: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut all_glob_reexports: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut trait_impls: TraitImplMap = BTreeMap::new();

        for (rel_path, src) in sources {
            let stream = RustTokenStream::parse(src);
            let base_mod = module_prefix_from_path(rel_path);
            let alias_map = UseAliasMap::extract(rel_path, &base_mod, &stream);
            for (k, vs) in alias_map.reexports() {
                all_reexports
                    .entry(k.clone())
                    .or_default()
                    .extend(vs.iter().cloned());
            }
            for (k, vs) in alias_map.glob_reexports() {
                all_glob_reexports
                    .entry(k.clone())
                    .or_default()
                    .extend(vs.iter().cloned());
            }
            aliases_per_file.insert(rel_path.clone(), alias_map);
            FunctionNode::extract_file(
                rel_path,
                &base_mod,
                &stream,
                &mut graph.nodes,
                &mut graph.short_index,
                &mut raw_calls_per_fn,
                &mut trait_impls,
            );
        }

        // Bind each axiom to its owning function node (exact symbol or tightest span).
        for ax in axioms {
            graph.axioms_by_id.insert(ax.id.clone(), ax.clone());
            let owner = if graph.nodes.contains_key(&ax.enclosing_fn) {
                Some(ax.enclosing_fn.clone())
            } else {
                graph
                    .nodes
                    .values()
                    .filter(|n| {
                        n.file == ax.file && ax.line >= n.start_line && ax.line <= n.end_line
                    })
                    .min_by_key(|n| n.end_line.saturating_sub(n.start_line))
                    .map(|n| n.symbol.clone())
            };
            if let Some(sym) = owner {
                if let Some(node) = graph.nodes.get_mut(&sym) {
                    node.direct_axioms.push(ax.id.clone());
                }
                graph
                    .axiom_owners
                    .entry(ax.id.clone())
                    .or_default()
                    .insert(sym);
            }
        }

        // Resolve bidirectional call edges deterministically.
        let ctx = ResolveCtx {
            nodes: &graph.nodes,
            short_index: &graph.short_index,
            reexports: &all_reexports,
            glob_reexports: &all_glob_reexports,
            trait_impls: &trait_impls,
        };
        let empty_alias = UseAliasMap::default();
        for (caller_sym, raw_calls) in raw_calls_per_fn {
            let Some(caller) = graph.nodes.get(&caller_sym).cloned() else {
                continue;
            };
            let aliases = aliases_per_file.get(&caller.file).unwrap_or(&empty_alias);
            for (target, kind) in raw_calls {
                for callee in resolve_callee(&target, kind, &caller, aliases, &ctx) {
                    if callee != caller_sym {
                        graph
                            .callees
                            .entry(caller_sym.clone())
                            .or_default()
                            .insert(callee.clone());
                        graph
                            .callers
                            .entry(callee)
                            .or_default()
                            .insert(caller_sym.clone());
                    }
                }
            }
        }
        graph
    }

    /// Returns all registered function nodes.
    pub fn nodes(&self) -> &BTreeMap<String, FunctionNode> {
        &self.nodes
    }

    /// Forward query `tcb_axioms(F)`: finds every TCB axiom transitively trusted
    /// by symbol or module prefix `target`, with shortest call-chain witnesses.
    pub fn tcb_axioms(&self, target: &str) -> Result<Vec<TaintedAxiomHit>, String> {
        let seeds = self.resolve_seed_symbols(target);
        if seeds.is_empty() {
            return Err(format!(
                "symbol or module '{target}' not found in call graph"
            ));
        }

        let mut visited: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut queue: VecDeque<(String, Vec<String>)> = VecDeque::new();
        for s in seeds {
            visited.insert(s.clone(), vec![s.clone()]);
            queue.push_back((s.clone(), vec![s]));
        }

        while let Some((cur, path)) = queue.pop_front() {
            if let Some(nexts) = self.callees.get(&cur) {
                for nxt in nexts {
                    if !visited.contains_key(nxt) {
                        let mut next_path = path.clone();
                        next_path.push(nxt.clone());
                        visited.insert(nxt.clone(), next_path.clone());
                        queue.push_back((nxt.clone(), next_path));
                    }
                }
            }
        }

        let mut hits: BTreeMap<String, TaintedAxiomHit> = BTreeMap::new();
        for (sym, path) in visited {
            if let Some(node) = self.nodes.get(&sym) {
                for ax_id in &node.direct_axioms {
                    if let Some(ax) = self.axioms_by_id.get(ax_id) {
                        hits.entry(ax_id.clone())
                            .or_insert_with(|| TaintedAxiomHit {
                                axiom: ax.clone(),
                                call_path: path.clone(),
                            });
                    }
                }
            }
        }
        Ok(hits.into_values().collect())
    }

    /// Reverse blast radius `voided_if_false(A)`: given an axiom ID (`TCB-001`)
    /// or `file:line`, computes every downstream function whose guarantees fail.
    pub fn voided_if_false(&self, axiom_target: &str) -> Result<Vec<VoidedCaller>, String> {
        let axiom_ids = self.resolve_axiom_ids(axiom_target);
        if axiom_ids.is_empty() {
            return Err(format!("axiom '{axiom_target}' not found in TCB ledger"));
        }

        let mut visited: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut queue: VecDeque<(String, Vec<String>)> = VecDeque::new();
        for ax_id in axiom_ids {
            if let Some(owners) = self.axiom_owners.get(&ax_id) {
                for owner in owners {
                    if !visited.contains_key(owner) {
                        visited.insert(owner.clone(), vec![owner.clone()]);
                        queue.push_back((owner.clone(), vec![owner.clone()]));
                    }
                }
            }
        }

        while let Some((cur, rev_path)) = queue.pop_front() {
            if let Some(parents) = self.callers.get(&cur) {
                for parent in parents {
                    if !visited.contains_key(parent) {
                        let mut next_rev = vec![parent.clone()];
                        next_rev.extend(rev_path.iter().cloned());
                        visited.insert(parent.clone(), next_rev.clone());
                        queue.push_back((parent.clone(), next_rev));
                    }
                }
            }
        }

        let mut out: Vec<VoidedCaller> = visited
            .into_iter()
            .filter_map(|(sym, call_path)| {
                let node = self.nodes.get(&sym)?;
                Some(VoidedCaller {
                    symbol: node.symbol.clone(),
                    visibility: node.visibility.clone(),
                    formally_verified: node.formally_verified,
                    call_path,
                })
            })
            .collect();

        out.sort_by(|a, b| {
            b.formally_verified
                .cmp(&a.formally_verified)
                .then_with(|| (b.visibility == "pub").cmp(&(a.visibility == "pub")))
                .then_with(|| a.call_path.len().cmp(&b.call_path.len()))
                .then_with(|| a.symbol.cmp(&b.symbol))
        });
        Ok(out)
    }

    /// Returns sorted downstream `pub` or formally verified callers for `axiom_id`.
    pub fn downstream_public_callers(&self, axiom_id: &str) -> Vec<String> {
        let Ok(callers) = self.voided_if_false(axiom_id) else {
            return Vec::new();
        };
        callers
            .into_iter()
            .filter(|c| c.visibility == "pub" || c.formally_verified)
            .map(|c| c.symbol)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    fn resolve_seed_symbols(&self, target: &str) -> Vec<String> {
        if self.nodes.contains_key(target) {
            return vec![target.to_string()];
        }
        let prefix = format!("{target}::");
        let prefixed: Vec<String> = self
            .nodes
            .keys()
            .filter(|k| k.starts_with(&prefix))
            .cloned()
            .collect();
        if !prefixed.is_empty() {
            return prefixed;
        }
        if let Some(matches) = self.short_index.get(target) {
            return matches.iter().cloned().collect();
        }
        let suffix = format!("::{target}");
        self.nodes
            .keys()
            .filter(|k| k.ends_with(&suffix))
            .cloned()
            .collect()
    }

    fn resolve_axiom_ids(&self, target: &str) -> Vec<String> {
        if self.axioms_by_id.contains_key(target) {
            return vec![target.to_string()];
        }
        if let Some((file_part, line_part)) = target.rsplit_once(':') {
            if let Ok(line_no) = line_part.parse::<usize>() {
                let norm = file_part.replace('\\', "/");
                return self
                    .axioms_by_id
                    .values()
                    .filter(|a| (a.file == norm || a.file.ends_with(&norm)) && a.line == line_no)
                    .map(|a| a.id.clone())
                    .collect();
            }
        }
        Vec::new()
    }
}

struct ResolveCtx<'a> {
    nodes: &'a BTreeMap<String, FunctionNode>,
    short_index: &'a BTreeMap<String, BTreeSet<String>>,
    reexports: &'a BTreeMap<String, BTreeSet<String>>,
    glob_reexports: &'a BTreeMap<String, BTreeSet<String>>,
    trait_impls: &'a TraitImplMap,
}

fn resolve_callee(
    target: &str,
    call_kind: u8,
    caller: &FunctionNode,
    aliases: &UseAliasMap,
    ctx: &ResolveCtx<'_>,
) -> Vec<String> {
    // Method calls (`r.run(x)`) dispatch dynamically across `&dyn Trait` and impls,
    // so never let a same-module free function or trait stub shadow concrete impl methods.
    if call_kind == CALL_METHOD {
        return ctx
            .short_index
            .get(target)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default();
    }

    let mut seeds = Vec::new();
    collect_initial_candidates(target, caller, aliases, &mut seeds);

    let expanded = expand_reexports(&seeds, ctx.reexports, ctx.glob_reexports);
    let mut hits = BTreeSet::new();

    for cand in &expanded {
        if ctx.nodes.contains_key(cand) {
            hits.insert(cand.clone());
        }
        let crate_prefixed = format!("crate::{cand}");
        if ctx.nodes.contains_key(&crate_prefixed) {
            hits.insert(crate_prefixed);
        }
        if let Some(stripped) = cand.strip_prefix("crate::") {
            if ctx.nodes.contains_key(stripped) {
                hits.insert(stripped.to_string());
            }
        }
        // UFCS trait call (`Runner::run(r, x)`) -> link every `impl Runner` method.
        if let Some((tr_part, meth)) = cand.rsplit_once("::") {
            let tr_short = tr_part.rsplit("::").next().unwrap_or(tr_part);
            if let Some(impls) = ctx
                .trait_impls
                .get(&(tr_short.to_string(), meth.to_string()))
            {
                hits.extend(impls.iter().cloned());
            }
        }
    }
    if !hits.is_empty() {
        return hits.into_iter().collect();
    }

    // Qualified suffix fallback across expanded targets (e.g. `a::evil_leaf` -> `crate::a::evil_leaf`).
    for cand in &expanded {
        if cand.contains("::") {
            let suffix = format!("::{cand}");
            for sym in ctx.nodes.keys() {
                if sym.ends_with(&suffix) {
                    hits.insert(sym.clone());
                }
            }
        }
    }
    if !hits.is_empty() {
        return hits.into_iter().collect();
    }

    // For direct calls (`foo()`), fall back to workspace-wide `short_index`; skip blind
    // cross-module fallback on bare unqualified value idents to avoid local-var collisions.
    if call_kind != CALL_VALUE {
        let cleaned = target
            .strip_prefix("crate::")
            .or_else(|| target.strip_prefix("self::"))
            .unwrap_or(target);
        if !cleaned.contains("::") {
            if let Some(set) = ctx.short_index.get(cleaned) {
                return set.iter().cloned().collect();
            }
        }
    }
    Vec::new()
}

fn collect_initial_candidates(
    target: &str,
    caller: &FunctionNode,
    aliases: &UseAliasMap,
    out: &mut Vec<String>,
) {
    let mut push = |s: String| {
        if !out.contains(&s) {
            out.push(s);
        }
    };
    push(target.to_string());

    if target.starts_with("super::") {
        let mut parts: Vec<&str> = caller.pure_mod_path.split("::").collect();
        let mut rest = target;
        while let Some(r) = rest.strip_prefix("super::") {
            if parts.len() > 1 {
                parts.pop();
            } else if parts.first().is_some_and(|p| *p != "crate") {
                parts[0] = "crate";
            }
            rest = r;
        }
        push(format!("{}::{rest}", parts.join("::")));
        push(rest.to_string());
    }

    let cleaned = target
        .strip_prefix("crate::")
        .or_else(|| target.strip_prefix("self::"))
        .unwrap_or(target);
    push(cleaned.to_string());
    push(format!("{}::{cleaned}", caller.module_path));
    push(format!("{}::{cleaned}", caller.pure_mod_path));

    if let Some(imp_set) = aliases.import_targets(cleaned) {
        for imp in imp_set {
            push(imp.clone());
        }
    }
    if let Some((head, tail)) = cleaned.split_once("::") {
        if let Some(imp_set) = aliases.import_targets(head) {
            for imp_mod in imp_set {
                push(format!("{imp_mod}::{tail}"));
            }
        }
    }
}

fn expand_reexports(
    seeds: &[String],
    reexports: &BTreeMap<String, BTreeSet<String>>,
    glob_reexports: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<String> {
    const MAX_HOPS: usize = 16;
    const MAX_EXPANSIONS: usize = 64;
    let mut visited = BTreeSet::new();
    let mut queue: VecDeque<(String, usize)> = VecDeque::new();
    let mut out = Vec::new();

    for s in seeds {
        if visited.insert(s.clone()) {
            queue.push_back((s.clone(), 0));
            out.push(s.clone());
        }
    }

    while let Some((cur, depth)) = queue.pop_front() {
        if depth >= MAX_HOPS || out.len() >= MAX_EXPANSIONS {
            continue;
        }
        let mut variants = vec![cur.clone()];
        if let Some(s) = cur.strip_prefix("crate::") {
            variants.push(s.to_string());
        } else {
            variants.push(format!("crate::{cur}"));
        }

        for v in &variants {
            // 1. Exact re-export match (`b::reexp` -> `a::evil_leaf`).
            if let Some(targets) = reexports.get(v) {
                for nxt in targets {
                    if visited.insert(nxt.clone()) && out.len() < MAX_EXPANSIONS {
                        out.push(nxt.clone());
                        queue.push_back((nxt.clone(), depth + 1));
                    }
                }
            }
            // 2. Module prefix re-export match (`b::a_alias::evil_leaf` -> `a::evil_leaf`).
            let mut split_pos = v.len();
            while let Some(pos) = v[..split_pos].rfind("::") {
                let (prefix, rest) = (&v[..pos], &v[pos + 2..]);
                if let Some(targets) = reexports.get(prefix) {
                    for t_mod in targets {
                        let nxt = format!("{t_mod}::{rest}");
                        if visited.insert(nxt.clone()) && out.len() < MAX_EXPANSIONS {
                            out.push(nxt.clone());
                            queue.push_back((nxt.clone(), depth + 1));
                        }
                    }
                }
                if let Some(globs) = glob_reexports.get(prefix) {
                    for src_mod in globs {
                        let nxt = format!("{src_mod}::{rest}");
                        if visited.insert(nxt.clone()) && out.len() < MAX_EXPANSIONS {
                            out.push(nxt.clone());
                            queue.push_back((nxt.clone(), depth + 1));
                        }
                    }
                }
                split_pos = pos;
            }
        }
    }
    out
}
