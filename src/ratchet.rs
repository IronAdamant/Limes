//! Monotonic TCB Ratchet & Git Diff Engine (`limes diff`).
//!
//! First principles: comparing two TCB Axiom Ledgers (`base` revision vs working
//! tree or `--staged` index) exposes every newly smuggled `unsafe` block, FFI
//! call, memory escape, or formal assumption — including inside untracked files.
//! The ratchet fails closed whenever:
//! 1. Any Law G4 denominator invariant fails (zero files, skipped files, git crash).
//! 2. Any newly added or modified `unsafe_*` / `macro_unsafe_body` lacks an
//!    adjacent `// SAFETY:` invariant (`undocumented_unsafe > 0`).
//! 3. `.sigillum/allowlist.json` is malformed, contains untrusted fields, lacks a
//!    valid OpenSSH `-n sigillum-allowlist` signature, has drifted `lineSha256`,
//!    or contains stale/unused entries.
//! 4. `--ratchet` is enabled and any added/modified axiom is not approved by a
//!    verified signed `Sigillum` allowlist entry.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::allowlist::{
    AllowlistOutcome, SigillumAllowlist, StagedAllowlistInput, ALLOWLIST_REL_PATH,
    ALLOWLIST_SIG_REL_PATH,
};
use crate::axiom_scan::{assign_deterministic_ids, Axiom, AxiomScanner, ScanReport};
use crate::dep_audit::{DepAuditReport, DependencyAuditor};
use crate::git_exec::GitExec;
use crate::include_resolve::IncludeResolver;
use crate::taint_graph::TaintGraph;
use crate::velum::git_union::{normalize_rel_path, DenominatorAccounting, DENOMINATOR_SOURCE};
use crate::velum::os_tools::{ToolLedgerEntry, ToolLedgerState};
use crate::velum::root::discover_git_root;

/// One added or modified axiom enriched with its downstream public blast radius.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffAxiomEntry {
    pub axiom: Axiom,
    pub approved_by_allowlist: bool,
    pub downstream_public_callers: Vec<String>,
}

/// Complete deterministic output of `limes diff` and monotonic ratchet checks.
#[derive(Debug, Clone)]
pub struct DiffReport {
    pub repo_root: PathBuf,
    pub base_rev: String,
    pub staged: bool,
    pub ratchet_enforced: bool,
    pub denominator: DenominatorAccounting,
    pub total_axioms: usize,
    pub added: Vec<DiffAxiomEntry>,
    pub modified: Vec<DiffAxiomEntry>,
    pub removed: Vec<Axiom>,
    pub undocumented_unsafe: usize,
    pub unapproved_growth: usize,
    pub unsafe_loc_delta: i64,
    pub dep_audit: DepAuditReport,
    pub allowlist: AllowlistOutcome,
    pub tool_ledger: Vec<ToolLedgerEntry>,
    pub ratchet_passed: bool,
    pub failure_reasons: Vec<String>,
}

/// Monotonic TCB diff and ratchet engine.
#[derive(Debug, Clone)]
pub struct TcbRatchet {
    pub base_rev: String,
    pub staged: bool,
    pub enforce_ratchet: bool,
    pub expand: bool,
    pub allow_home_root: bool,
}

impl Default for TcbRatchet {
    fn default() -> Self {
        Self {
            base_rev: "HEAD".to_string(),
            staged: false,
            enforce_ratchet: false,
            expand: false,
            allow_home_root: false,
        }
    }
}

impl TcbRatchet {
    /// Computes the TCB diff and evaluates all fail-closed ratchet invariants
    /// using the hardcoded `<os-home>/.config/sigillum/allowed_signers` trust root.
    pub fn evaluate(&self, start_path: &Path) -> Result<DiffReport, String> {
        self.evaluate_with_signers_for_test(start_path, None)
    }

    /// Internal evaluation entrypoint permitting isolated Rust tests to supply a
    /// temporary `allowed_signers` file. Never exposed to CLI or MCP callers.
    pub fn evaluate_with_signers_for_test(
        &self,
        start_path: &Path,
        signers_override: Option<&Path>,
    ) -> Result<DiffReport, String> {
        let repo_root =
            discover_git_root(start_path, self.allow_home_root).map_err(|e| e.to_string())?;

        // 1. Collect head axioms (either staged index or Law G4 working tree).
        let head_report = if self.staged {
            scan_staged_index(&repo_root)?
        } else {
            AxiomScanner::new(self.expand, self.allow_home_root).scan_workspace(&repo_root)?
        };

        // 2. Collect base axioms from git revision (e.g. `HEAD`).
        let base_axioms = scan_git_revision(&repo_root, &self.base_rev)?;

        // 3. Build transitive taint graph on head sources to map downstream public callers.
        let graph = TaintGraph::build(&head_report.sources, &head_report.axioms);

        // 4. Audit dependencies & compile-time trust boundaries.
        let dep_audit =
            DependencyAuditor::new(self.allow_home_root).audit_for_ledger(&repo_root)?;

        // 5. Verify hardcoded `.sigillum/allowlist.json` + `.sig` (strictly staged on `--staged`).
        let allowlist = if self.staged {
            let staged_input = load_staged_allowlist(&repo_root, &head_report.sources)?;
            SigillumAllowlist::verify_staged_with_signers_for_test(
                &staged_input,
                &head_report.axioms,
                signers_override,
            )
        } else {
            SigillumAllowlist::verify_with_signers_for_test(
                &repo_root,
                &head_report.axioms,
                signers_override,
            )
        };

        // 6. Diff base vs head axioms deterministically.
        let (added_raw, modified_raw, removed) = diff_axioms(&base_axioms, &head_report.axioms);

        let enrich = |ax: Axiom| -> DiffAxiomEntry {
            let approved = allowlist.approves(&ax);
            let callers = graph.downstream_public_callers(&ax.id);
            DiffAxiomEntry {
                axiom: ax,
                approved_by_allowlist: approved,
                downstream_public_callers: callers,
            }
        };

        let added: Vec<DiffAxiomEntry> = added_raw.into_iter().map(enrich).collect();
        let modified: Vec<DiffAxiomEntry> = modified_raw.into_iter().map(enrich).collect();

        let base_unsafe_loc: usize = base_axioms.iter().map(|a| a.unsafe_loc).sum();
        let head_unsafe_loc: usize = head_report.total_unsafe_loc();
        let unsafe_loc_delta = head_unsafe_loc as i64 - base_unsafe_loc as i64;

        let undocumented_unsafe = added
            .iter()
            .chain(modified.iter())
            .filter(|e| e.axiom.has_safety_comment == Some(false))
            .count();

        let unapproved_growth = added
            .iter()
            .chain(modified.iter())
            .filter(|e| !e.approved_by_allowlist)
            .count();

        let mut failure_reasons = Vec::new();
        if let Some(reason) = head_report.denominator.fail_closed_reason() {
            failure_reasons.push(format!("law_g4_denominator_failed:{reason}"));
        }
        if !allowlist.valid {
            failure_reasons.push(format!(
                "allowlist_{}: {}",
                allowlist.status, allowlist.detail
            ));
        }
        if undocumented_unsafe > 0 {
            failure_reasons.push(format!(
                "undocumented_unsafe:{undocumented_unsafe} new/modified unsafe site(s) missing // SAFETY: invariant"
            ));
        }
        if self.enforce_ratchet && unapproved_growth > 0 {
            failure_reasons.push(format!(
                "unapproved_tcb_growth:{unapproved_growth} new/modified axiom(s) not covered by signed .sigillum/allowlist.json"
            ));
        }

        let ratchet_passed = failure_reasons.is_empty();

        Ok(DiffReport {
            repo_root,
            base_rev: self.base_rev.clone(),
            staged: self.staged,
            ratchet_enforced: self.enforce_ratchet,
            denominator: head_report.denominator,
            total_axioms: head_report.axioms.len(),
            added,
            modified,
            removed,
            undocumented_unsafe,
            unapproved_growth,
            unsafe_loc_delta,
            dep_audit,
            allowlist,
            tool_ledger: head_report.tool_ledger,
            ratchet_passed,
            failure_reasons,
        })
    }
}

fn diff_axioms(base: &[Axiom], head: &[Axiom]) -> (Vec<Axiom>, Vec<Axiom>, Vec<Axiom>) {
    let mut base_used = vec![false; base.len()];
    let mut head_used = vec![false; head.len()];

    // Pass 1: exact match on `(file, kind, primitive, enclosing_fn, line_sha256,
    // has_safety_comment, unsafe_loc, body_sha256)` -> unchanged.
    for (hi, h) in head.iter().enumerate() {
        for (bi, b) in base.iter().enumerate() {
            if !base_used[bi]
                && b.file == h.file
                && b.kind == h.kind
                && b.primitive == h.primitive
                && b.enclosing_fn == h.enclosing_fn
                && b.line_sha256 == h.line_sha256
                && b.has_safety_comment == h.has_safety_comment
                && b.unsafe_loc == h.unsafe_loc
                && b.body_sha256 == h.body_sha256
            {
                base_used[bi] = true;
                head_used[hi] = true;
                break;
            }
        }
    }

    // Pass 2: same `(file, kind, enclosing_fn)` among remaining -> modified.
    let mut modified = Vec::new();
    for (hi, h) in head.iter().enumerate() {
        if head_used[hi] {
            continue;
        }
        let best_match = base
            .iter()
            .enumerate()
            .filter(|(bi, b)| {
                !base_used[*bi]
                    && b.file == h.file
                    && b.kind == h.kind
                    && b.enclosing_fn == h.enclosing_fn
            })
            .min_by_key(|(_, b)| b.line.abs_diff(h.line))
            .map(|(bi, _)| bi);

        if let Some(bi) = best_match {
            base_used[bi] = true;
            head_used[hi] = true;
            modified.push(h.clone());
        }
    }

    let added: Vec<Axiom> = head
        .iter()
        .enumerate()
        .filter(|(hi, _)| !head_used[*hi])
        .map(|(_, h)| h.clone())
        .collect();
    let removed: Vec<Axiom> = base
        .iter()
        .enumerate()
        .filter(|(bi, _)| !base_used[*bi])
        .map(|(_, b)| b.clone())
        .collect();

    (added, modified, removed)
}

fn scan_git_revision(repo_root: &Path, rev: &str) -> Result<Vec<Axiom>, String> {
    let trimmed = rev.trim();
    if trimmed.is_empty() || trimmed.contains('\0') || trimmed.starts_with('-') {
        return Err(format!(
            "invalid git revision '{rev}': must be non-empty and must not start with '-'"
        ));
    }
    let list_bytes = run_git_bytes(
        repo_root,
        &["--no-optional-locks", "ls-tree", "-r", "-z", trimmed],
    )?;

    let mut entries = BTreeMap::new();
    let mut rs_paths = Vec::new();
    for entry in list_bytes.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        let Ok(raw_entry) = std::str::from_utf8(entry) else {
            continue;
        };
        let Some((meta, raw_rel)) = raw_entry.split_once('\t') else {
            continue;
        };
        let mode = meta.split_whitespace().next().unwrap_or("");
        let rel = normalize_rel_path(raw_rel);
        entries.insert(rel.clone(), mode.to_string());
        if mode != "120000" && mode != "160000" && rel.ends_with(".rs") {
            rs_paths.push(rel);
        }
    }

    let mut axioms = Vec::new();
    let mut directives = Vec::new();
    let mut visited = BTreeSet::new();
    let mut dummy_sources = BTreeMap::new();
    for rel in rs_paths {
        let spec = format!("{trimmed}:{rel}");
        let content = run_git_bytes(repo_root, &["--no-optional-locks", "show", &spec])?;
        if let Ok(src) = std::str::from_utf8(&content) {
            visited.insert(rel.clone());
            let (file_axioms, file_dirs) = Axiom::scan_source_with_directives(&rel, src);
            axioms.extend(file_axioms);
            directives.extend(file_dirs);
        }
    }
    IncludeResolver::resolve_git_blobs(
        &entries,
        &|rel| {
            run_git_bytes(
                repo_root,
                &["--no-optional-locks", "show", &format!("{trimmed}:{rel}")],
            )
        },
        &directives,
        &mut visited,
        &mut axioms,
        &mut dummy_sources,
    );
    assign_deterministic_ids(&mut axioms);
    Ok(axioms)
}

fn scan_staged_index(repo_root: &Path) -> Result<ScanReport, String> {
    let list_bytes = run_git_bytes(
        repo_root,
        &[
            "--no-optional-locks",
            "ls-files",
            "--cached",
            "--stage",
            "-z",
        ],
    )?;

    let mut entries = BTreeMap::new();
    let mut rs_paths = Vec::new();
    let mut sources = BTreeMap::new();
    let mut axioms = Vec::new();
    let mut directives = Vec::new();
    let mut visited = BTreeSet::new();
    let mut scanned_rs_count = 0usize;
    let mut skipped_file_count = 0usize;

    for entry in list_bytes.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        let Ok(raw_entry) = std::str::from_utf8(entry) else {
            skipped_file_count += 1;
            continue;
        };
        let Some((meta, raw_rel)) = raw_entry.split_once('\t') else {
            skipped_file_count += 1;
            continue;
        };
        let mode = meta.split_whitespace().next().unwrap_or("");
        let rel = normalize_rel_path(raw_rel);
        entries.insert(rel.clone(), mode.to_string());
        if mode == "120000" {
            // Law G4: staged symlink (mode 120000) MUST fail closed, never scan target text.
            skipped_file_count += 1;
            continue;
        }
        if mode == "160000" || !rel.ends_with(".rs") {
            continue;
        }
        rs_paths.push(rel);
    }

    for rel in rs_paths {
        let spec = format!(":{rel}");
        match run_git_bytes(repo_root, &["--no-optional-locks", "show", &spec]) {
            Ok(bytes) => match String::from_utf8(bytes) {
                Ok(src) => {
                    scanned_rs_count += 1;
                    visited.insert(rel.clone());
                    let (file_axioms, file_dirs) = Axiom::scan_source_with_directives(&rel, &src);
                    axioms.extend(file_axioms);
                    directives.extend(file_dirs);
                    sources.insert(rel, src);
                }
                Err(_) => skipped_file_count += 1,
            },
            Err(_) => skipped_file_count += 1,
        }
    }

    IncludeResolver::resolve_git_blobs(
        &entries,
        &|rel| {
            run_git_bytes(
                repo_root,
                &["--no-optional-locks", "show", &format!(":{rel}")],
            )
        },
        &directives,
        &mut visited,
        &mut axioms,
        &mut sources,
    );

    assign_deterministic_ids(&mut axioms);
    let denominator = DenominatorAccounting {
        source: DENOMINATOR_SOURCE,
        scanned_file_count: scanned_rs_count,
        skipped_file_count,
        skipped_rule_count: 0,
        subprocess_exit_code: 0,
        headers_included: true,
        tests_and_gates_included: true,
    };

    Ok(ScanReport {
        repo_root: repo_root.to_path_buf(),
        denominator,
        axioms,
        tool_ledger: vec![ToolLedgerEntry {
            tool: "cargo-expand".to_string(),
            state: ToolLedgerState::NotRun,
            detail: "--expand skipped on --staged index scan".to_string(),
        }],
        sources,
    })
}

fn load_staged_allowlist(
    repo_root: &Path,
    staged_sources: &BTreeMap<String, String>,
) -> Result<StagedAllowlistInput, String> {
    let list_bytes = run_git_bytes(
        repo_root,
        &[
            "--no-optional-locks",
            "ls-files",
            "--cached",
            "--stage",
            "-z",
            "--",
            ALLOWLIST_REL_PATH,
            ALLOWLIST_SIG_REL_PATH,
        ],
    )?;
    let mut has_alw = false;
    let mut has_sig = false;
    let mut symlink_rejected = false;
    for entry in list_bytes.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        let Ok(raw) = std::str::from_utf8(entry) else {
            continue;
        };
        let Some((meta, rel)) = raw.split_once('\t') else {
            continue;
        };
        let mode = meta.split_whitespace().next().unwrap_or("");
        let norm = normalize_rel_path(rel);
        if mode == "120000" {
            symlink_rejected = true;
        } else if norm == ALLOWLIST_REL_PATH {
            has_alw = true;
        } else if norm == ALLOWLIST_SIG_REL_PATH {
            has_sig = true;
        }
    }
    let allowlist_bytes = if has_alw && !symlink_rejected {
        Some(run_git_bytes(
            repo_root,
            &[
                "--no-optional-locks",
                "show",
                &format!(":{ALLOWLIST_REL_PATH}"),
            ],
        )?)
    } else {
        None
    };
    let sig_bytes = if has_sig && !symlink_rejected {
        Some(run_git_bytes(
            repo_root,
            &[
                "--no-optional-locks",
                "show",
                &format!(":{ALLOWLIST_SIG_REL_PATH}"),
            ],
        )?)
    } else {
        None
    };
    Ok(StagedAllowlistInput {
        allowlist_bytes,
        sig_bytes,
        symlink_rejected,
        staged_sources: staged_sources.clone(),
    })
}

fn run_git_bytes(repo_root: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    let output = GitExec::run_output(repo_root, args)?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "git {} exited {}: {}",
            args.join(" "),
            output.status.code().unwrap_or(-1),
            stderr.trim()
        ));
    }
    Ok(output.stdout)
}
