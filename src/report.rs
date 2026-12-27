//! Deterministic JSON Schema v1 & Markdown TCB Ledger Reporter with private
//! temp-index and ephemeral object-store `git_tree` provenance stamping.
//!
//! First principles: receipts consumed by `Adsertio` (`limes:`) and `Chisel`
//! (`R2` elevation) bind to the exact working-tree SHA-1 (`git_tree`) including
//! untracked files without EVER mutating `.git/index` OR `.git/objects/`.
//! A RAII `TempGitSandbox` copies `.git/index` into an ephemeral temp dir,
//! sets `GIT_OBJECT_DIRECTORY` to a temp `objects/` dir with
//! `GIT_ALTERNATE_OBJECT_DIRECTORIES` pointing read-only at real
//! `git-common-dir/objects`, runs `add`/`write-tree`, and deletes the entire
//! temp dir unconditionally on `Drop`.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use crate::axiom_scan::{Axiom, ScanReport};
use crate::dep_audit::DepAuditReport;
use crate::git_exec::GitExec;
use crate::path_guard::OutputPathGuard;
use crate::ratchet::{DiffAxiomEntry, DiffReport};
use crate::taint_graph::{TaintedAxiomHit, VoidedCaller};
use crate::velum::crypto::id_hex;
use crate::velum::git_union::DenominatorAccounting;
use crate::velum::json::JsonValue;
use crate::velum::os_tools::{ToolLedgerEntry, ToolLedgerState};
use crate::velum::root::{normalize_separators, strip_verbatim_prefix};

const ZERO_SHA: &str = "0000000000000000000000000000000000000000";
const SUITE_TOOL_STATE_DIRS: &str = ".adsertio .atlas .bilanx .certum .chisel .coordinationhub \
.fabrica .hub .legatus .libellus .limes .mem-harness .mnema .praxis .probatio .relatum .sigillum \
.stele .stele-context .swarmnotes .swarmwork .trammel .vigil .wikifier .wikifier_staging _harness";

/// Git provenance pair stamping HEAD commit and exact working-tree hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitProvenance {
    pub git_commit: String,
    pub git_tree: String,
}

/// Deterministic JSON/Markdown TCB ledger formatter and provenance stamper.
#[derive(Debug, Clone, Default)]
pub struct LedgerReporter;

impl LedgerReporter {
    /// Computes `git_commit` (`HEAD`) and exact working-tree `git_tree` using a
    /// private ephemeral copy of `.git/index` removed automatically on `Drop`.
    pub fn stamp_provenance(repo_root: &Path) -> GitProvenance {
        let git_commit = run_git_capture(
            repo_root,
            &["--no-optional-locks", "rev-parse", "HEAD"],
            None,
        )
        .unwrap_or_else(|| ZERO_SHA.to_string());
        let git_tree =
            compute_private_working_tree(repo_root).unwrap_or_else(|| ZERO_SHA.to_string());
        GitProvenance {
            git_commit,
            git_tree,
        }
    }

    /// Formats uppercase 5-state `ToolLedgerState` matching the Limes JSON schema.
    pub fn tool_state_upper(state: ToolLedgerState) -> &'static str {
        match state {
            ToolLedgerState::Pass => "PASS",
            ToolLedgerState::Fail => "FAIL",
            ToolLedgerState::NotInstalled => "NOT_INSTALLED",
            ToolLedgerState::UnsupportedEnv => "UNSUPPORTED_ENV",
            ToolLedgerState::NotRun => "NOT_RUN",
        }
    }

    /// Serializes `tool_ledger` entries in canonical `{tool, status, evidence}` shape.
    pub fn tool_ledger_to_json(entries: &[ToolLedgerEntry]) -> JsonValue {
        JsonValue::Array(
            entries
                .iter()
                .map(|e| {
                    JsonValue::object(vec![
                        ("tool", JsonValue::Str(e.tool.clone())),
                        (
                            "status",
                            JsonValue::Str(Self::tool_state_upper(e.state).into()),
                        ),
                        ("evidence", JsonValue::Str(e.detail.clone())),
                    ])
                })
                .collect(),
        )
    }

    /// Formats an `Adsertio`-compatible `limes:<receipt_path>[#strict]` evidence pointer.
    pub fn format_adsertio_pointer(receipt_rel: &str, strict: bool) -> String {
        let norm = receipt_rel.trim().replace('\\', "/");
        let clean = norm.trim_start_matches("./");
        let rel = if clean.is_empty() {
            ".limes/receipt.json"
        } else {
            clean
        };
        let suffix = if strict { "#strict" } else { "" };
        format!("limes:{rel}{suffix}")
    }

    /// Converts a receipt output path inside `repo_root` to a repo-relative POSIX path.
    pub fn repo_relative_receipt(repo_root: &Path, receipt: &Path) -> Option<String> {
        OutputPathGuard::repo_relative_receipt(repo_root, receipt)
    }

    /// Renders a full `limes scan` report as deterministic JSON Schema v1.
    pub fn scan_to_json(
        scan: &ScanReport,
        deps: &DepAuditReport,
        prov: &GitProvenance,
    ) -> JsonValue {
        let undoc = scan.undocumented_unsafe_count();
        let summary = JsonValue::object(vec![
            ("total_axioms", jint(scan.axioms.len())),
            ("added_in_diff", JsonValue::Int(0)),
            ("undocumented_unsafe", jint(undoc)),
            ("total_unsafe_loc", jint(scan.total_unsafe_loc())),
            ("external_crates", jint(deps.external_crates)),
            ("build_scripts", jint(deps.build_scripts.len())),
            ("proc_macro_crates", jint(deps.proc_macro_crates.len())),
        ]);
        let ptr = Self::format_adsertio_pointer(".limes/scan.json", false);
        let axioms = scan.axioms.iter().map(axiom_to_json).collect();
        JsonValue::object(vec![
            ("schema_version", JsonValue::Int(1)),
            ("tool", jstr("limes")),
            ("git_commit", jstr(&prov.git_commit)),
            ("git_tree", jstr(&prov.git_tree)),
            ("denominator", denominator_to_json(&scan.denominator)),
            ("summary", summary),
            ("axioms", JsonValue::Array(axioms)),
            ("tool_ledger", Self::tool_ledger_to_json(&scan.tool_ledger)),
            ("adsertio_pointer", jstr(&ptr)),
            ("truncated_count", JsonValue::Int(0)),
            ("verbose_hint", JsonValue::Null),
        ])
    }

    /// Renders a human-readable Markdown TCB Axiom Ledger report.
    pub fn scan_to_markdown(
        scan: &ScanReport,
        deps: &DepAuditReport,
        prov: &GitProvenance,
    ) -> String {
        let mut out = format!(
            "# Limes — TCB Axiom Ledger\n\n\
             - **Git Commit:** `{}`\n\
             - **Git Tree:** `{}`\n\
             - **Denominator:** `{}` (`{}` Rust files scanned, `{}` skipped)\n\
             - **Summary:** `{}` axioms | `{}` undocumented `unsafe` | `{}` `unsafe` LOC | `{}` external crates | `{}` `build.rs` | `{}` proc-macros\n\n",
            prov.git_commit,
            prov.git_tree,
            scan.denominator.source,
            scan.denominator.scanned_file_count,
            scan.denominator.skipped_file_count,
            scan.axioms.len(),
            scan.undocumented_unsafe_count(),
            scan.total_unsafe_loc(),
            deps.external_crates,
            deps.build_scripts.len(),
            deps.proc_macro_crates.len(),
        );
        if scan.axioms.is_empty() {
            out.push_str("Zero source-level TCB axioms detected.\n");
            return out;
        }
        out.push_str("| ID | Kind | Location | Enclosing Symbol | SAFETY? | Stamp |\n");
        out.push_str("| :--- | :--- | :--- | :--- | :---: | :--- |\n");
        for ax in &scan.axioms {
            let safety = match ax.has_safety_comment {
                Some(true) => "yes",
                Some(false) => "MISSING",
                None => "-",
            };
            let short = ax.line_sha256.get(..22).unwrap_or(&ax.line_sha256);
            out.push_str(&format!(
                "| `{}` | `{}` | `{}:{}` | `{}` | {} | `{}...` |\n",
                ax.id, ax.kind, ax.file, ax.line, ax.enclosing_fn, safety, short
            ));
        }
        out
    }

    /// Renders `limes diff` as JSON Schema v1 (with `Chisel` `R2` & `Adsertio` `limes:` signals).
    pub fn diff_to_json(diff: &DiffReport, prov: &GitProvenance) -> JsonValue {
        Self::diff_to_json_with_receipt(diff, prov, None)
    }

    /// Renders `limes diff` as JSON Schema v1 with an optional repo-relative receipt path for `Adsertio`.
    pub fn diff_to_json_with_receipt(
        diff: &DiffReport,
        prov: &GitProvenance,
        receipt_rel: Option<&str>,
    ) -> JsonValue {
        let summary = JsonValue::object(vec![
            ("total_axioms", jint(diff.total_axioms)),
            ("added_in_diff", jint(diff.added.len())),
            ("modified_in_diff", jint(diff.modified.len())),
            ("removed_in_diff", jint(diff.removed.len())),
            ("undocumented_unsafe", jint(diff.undocumented_unsafe)),
            ("unsafe_loc_delta", JsonValue::Int(diff.unsafe_loc_delta)),
            ("external_crates", jint(diff.dep_audit.external_crates)),
            ("build_scripts", jint(diff.dep_audit.build_scripts.len())),
            (
                "proc_macro_crates",
                jint(diff.dep_audit.proc_macro_crates.len()),
            ),
        ]);
        let tier = if !diff.added.is_empty() || !diff.modified.is_empty() {
            "R2"
        } else {
            "R0"
        };
        let pointer = Self::format_adsertio_pointer(
            receipt_rel.unwrap_or(".limes/diff.json"),
            diff.added.is_empty(),
        );
        let receipt = JsonValue::object(vec![
            ("pointer", jstr(&pointer)),
            ("verified", JsonValue::Bool(diff.ratchet_passed)),
            ("base_rev", jstr(&diff.base_rev)),
            ("staged", JsonValue::Bool(diff.staged)),
        ]);
        JsonValue::object(vec![
            ("schema_version", JsonValue::Int(1)),
            ("tool", jstr("limes")),
            ("git_commit", jstr(&prov.git_commit)),
            ("git_tree", jstr(&prov.git_tree)),
            ("denominator", denominator_to_json(&diff.denominator)),
            ("summary", summary),
            ("allowlist_status", jstr(diff.allowlist.status)),
            ("ratchet_passed", JsonValue::Bool(diff.ratchet_passed)),
            ("failure_reasons", str_array(&diff.failure_reasons)),
            ("chisel_risk_tier", jstr(tier)),
            ("adsertio_pointer", jstr(&pointer)),
            ("adsertio_receipt", receipt),
            (
                "added",
                JsonValue::Array(diff.added.iter().map(diff_entry_to_json).collect()),
            ),
            (
                "modified",
                JsonValue::Array(diff.modified.iter().map(diff_entry_to_json).collect()),
            ),
            (
                "removed",
                JsonValue::Array(diff.removed.iter().map(axiom_to_json).collect()),
            ),
            ("tool_ledger", Self::tool_ledger_to_json(&diff.tool_ledger)),
            ("truncated_count", JsonValue::Int(0)),
            ("verbose_hint", JsonValue::Null),
        ])
    }

    /// Renders a forward `tcb_axioms(F)` query response as JSON Schema v1.
    pub fn forward_taint_to_json(target: &str, hits: &[TaintedAxiomHit]) -> JsonValue {
        let items = hits
            .iter()
            .map(|h| {
                let mut obj = axiom_to_json(&h.axiom);
                obj.set_key("call_path", str_array(&h.call_path));
                obj
            })
            .collect();
        JsonValue::object(vec![
            ("schema_version", JsonValue::Int(1)),
            ("query_kind", JsonValue::Str("forward_symbol".into())),
            ("target", JsonValue::Str(target.into())),
            ("tcb_axioms", JsonValue::Array(items)),
            ("voided_if_false", JsonValue::Array(Vec::new())),
            ("truncated_count", JsonValue::Int(0)),
            ("verbose_hint", JsonValue::Null),
        ])
    }

    /// Renders a reverse `voided_if_false(A)` blast-radius response as JSON Schema v1.
    pub fn reverse_taint_to_json(target: &str, callers: &[VoidedCaller]) -> JsonValue {
        let items = callers
            .iter()
            .map(|c| {
                JsonValue::object(vec![
                    ("symbol", JsonValue::Str(c.symbol.clone())),
                    ("visibility", JsonValue::Str(c.visibility.clone())),
                    ("formally_verified", JsonValue::Bool(c.formally_verified)),
                    ("call_path", str_array(&c.call_path)),
                ])
            })
            .collect();
        JsonValue::object(vec![
            ("schema_version", JsonValue::Int(1)),
            ("query_kind", JsonValue::Str("reverse_axiom".into())),
            ("target", JsonValue::Str(target.into())),
            ("tcb_axioms", JsonValue::Array(Vec::new())),
            ("voided_if_false", JsonValue::Array(items)),
            ("truncated_count", JsonValue::Int(0)),
            ("verbose_hint", JsonValue::Null),
        ])
    }

    /// Renders `limes audit-deps` in exact JSON Schema v1 format.
    pub fn dep_audit_to_json(report: &DepAuditReport) -> JsonValue {
        let reason_obj = |k: &'static str, v: &str, name: &str, why: &str| {
            JsonValue::object(vec![
                ("crate_name", JsonValue::Str(name.to_string())),
                (k, JsonValue::Str(v.to_string())),
                ("trust_boundary_reason", JsonValue::Str(why.to_string())),
            ])
        };
        let builds = report
            .build_scripts
            .iter()
            .map(|b| {
                reason_obj(
                    "script_path",
                    &b.script_path,
                    &b.crate_name,
                    &b.trust_boundary_reason,
                )
            })
            .collect();
        let pms = report
            .proc_macro_crates
            .iter()
            .map(|p| {
                reason_obj(
                    "manifest_path",
                    &p.manifest_path,
                    &p.crate_name,
                    &p.trust_boundary_reason,
                )
            })
            .collect();
        let deps = report
            .dependencies
            .iter()
            .map(|d| {
                JsonValue::object(vec![
                    ("crate_name", JsonValue::Str(d.crate_name.clone())),
                    ("version", JsonValue::Str(d.version.clone())),
                    (
                        "source",
                        d.source.clone().map_or(JsonValue::Null, JsonValue::Str),
                    ),
                    ("has_build_script", JsonValue::Bool(d.has_build_script)),
                    ("is_proc_macro", JsonValue::Bool(d.is_proc_macro)),
                    (
                        "trust_boundary_reason",
                        JsonValue::Str(d.trust_boundary_reason.clone()),
                    ),
                ])
            })
            .collect();
        JsonValue::object(vec![
            ("schema_version", JsonValue::Int(1)),
            ("workspace_crates", str_array(&report.workspace_crates)),
            (
                "external_crates",
                JsonValue::Int(report.external_crates as i64),
            ),
            ("lockfile_present", JsonValue::Bool(report.lockfile_present)),
            ("build_scripts", JsonValue::Array(builds)),
            ("proc_macro_crates", JsonValue::Array(pms)),
            ("dependencies", JsonValue::Array(deps)),
            ("truncated_count", JsonValue::Int(0)),
            ("verbose_hint", JsonValue::Null),
        ])
    }
}

fn jstr(s: &str) -> JsonValue {
    JsonValue::Str(s.to_string())
}

fn jint(n: usize) -> JsonValue {
    JsonValue::Int(n as i64)
}

fn str_array(items: &[String]) -> JsonValue {
    JsonValue::Array(items.iter().cloned().map(JsonValue::Str).collect())
}

fn denominator_to_json(acc: &DenominatorAccounting) -> JsonValue {
    JsonValue::object(vec![
        ("source", jstr(acc.source)),
        ("scanned_file_count", jint(acc.scanned_file_count)),
        ("skipped_file_count", jint(acc.skipped_file_count)),
        (
            "subprocess_exit_code",
            JsonValue::Int(i64::from(acc.subprocess_exit_code)),
        ),
    ])
}

fn axiom_to_json(ax: &Axiom) -> JsonValue {
    let mut fields = vec![
        ("id", JsonValue::Str(ax.id.clone())),
        ("kind", JsonValue::Str(ax.kind.clone())),
        ("file", JsonValue::Str(ax.file.clone())),
        ("line", JsonValue::Int(ax.line as i64)),
        ("enclosing_fn", JsonValue::Str(ax.enclosing_fn.clone())),
    ];
    if let Some(ref p) = ax.primitive {
        fields.push(("primitive", JsonValue::Str(p.clone())));
    }
    if ax.unsafe_loc > 0 {
        fields.push(("unsafe_loc", JsonValue::Int(ax.unsafe_loc as i64)));
    }
    if let Some(has_s) = ax.has_safety_comment {
        fields.push(("has_safety_comment", JsonValue::Bool(has_s)));
    }
    if let Some(ref abi) = ax.abi_or_link {
        fields.push(("abi_or_link", JsonValue::Str(abi.clone())));
    }
    fields.push(("line_sha256", JsonValue::Str(ax.line_sha256.clone())));
    JsonValue::object(fields)
}

fn diff_entry_to_json(entry: &DiffAxiomEntry) -> JsonValue {
    let mut obj = axiom_to_json(&entry.axiom);
    obj.set_key(
        "approved_by_allowlist",
        JsonValue::Bool(entry.approved_by_allowlist),
    );
    obj.set_key(
        "downstream_public_callers",
        str_array(&entry.downstream_public_callers),
    );
    obj
}

struct TempGitSandbox {
    dir: PathBuf,
    index_file: PathBuf,
    objects_dir: PathBuf,
    exclude_file: PathBuf,
    alt_objects: String,
}

impl Drop for TempGitSandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn compute_private_working_tree(repo_root: &Path) -> Option<String> {
    let dot_git = repo_root.join(".git");
    let (gitdir, real_objects) = if dot_git.is_dir() {
        let gd = fs::canonicalize(&dot_git)
            .map(|c| strip_verbatim_prefix(&c))
            .unwrap_or_else(|_| strip_verbatim_prefix(&dot_git));
        let objs = gd.join("objects");
        (gd, objs)
    } else {
        let git_dir_raw = run_git_capture(
            repo_root,
            &["--no-optional-locks", "rev-parse", "--git-dir"],
            None,
        )?;
        let git_common_raw = run_git_capture(
            repo_root,
            &["--no-optional-locks", "rev-parse", "--git-common-dir"],
            None,
        )
        .unwrap_or_else(|| git_dir_raw.clone());
        let resolve = |raw: &str| {
            let p = PathBuf::from(raw);
            let joined = if p.is_absolute() {
                p
            } else {
                repo_root.join(p)
            };
            fs::canonicalize(&joined)
                .map(|c| strip_verbatim_prefix(&c))
                .unwrap_or(joined)
        };
        (
            resolve(&git_dir_raw),
            resolve(&git_common_raw).join("objects"),
        )
    };
    let dir = strip_verbatim_prefix(&env::temp_dir().join(format!(
        "limes-git-{}-{}",
        std::process::id(),
        id_hex(8)
    )));
    let objects_dir = dir.join("objects");
    fs::create_dir_all(&objects_dir).ok()?;
    let exclude_file = dir.join("exclude");
    let excludes = SUITE_TOOL_STATE_DIRS
        .split_whitespace()
        .fold(String::new(), |mut s, d| {
            s.extend(["/", d, "/\n/", d, "\n"]);
            s
        });
    fs::write(&exclude_file, excludes.as_bytes()).ok()?;
    let sb = TempGitSandbox {
        index_file: dir.join("index"),
        objects_dir,
        exclude_file,
        alt_objects: format_git_alt_dir(&real_objects),
        dir,
    };
    if gitdir.join("index").is_file() {
        let _ = fs::copy(gitdir.join("index"), &sb.index_file);
    }
    let _ = run_git_capture(
        repo_root,
        &["rm", "-r", "--cached", "--ignore-unmatch", "--", ".limes"],
        Some(&sb),
    );
    let exclude_cfg = format!(
        "core.excludesFile={}",
        normalize_separators(&strip_verbatim_prefix(&sb.exclude_file))
    );
    run_git_capture(repo_root, &["-c", &exclude_cfg, "add", "-A"], Some(&sb))?;
    run_git_capture(repo_root, &["write-tree"], Some(&sb)).filter(|s| !s.is_empty())
}

fn format_git_alt_dir(path: &Path) -> String {
    let raw = path.to_string_lossy().into_owned();
    let sep = if cfg!(windows) { ';' } else { ':' };
    if raw.contains(sep) || raw.starts_with('"') {
        format!("\"{}\"", raw.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        raw
    }
}

fn run_git_capture(
    repo_root: &Path,
    args: &[&str],
    sandbox: Option<&TempGitSandbox>,
) -> Option<String> {
    let trimmed = args.strip_prefix(&["--no-optional-locks"]).unwrap_or(args);
    let mut cmd = GitExec::command(repo_root).ok()?;
    cmd.args(trimmed);
    if let Some(sb) = sandbox {
        cmd.env("GIT_INDEX_FILE", &sb.index_file)
            .env("GIT_OBJECT_DIRECTORY", &sb.objects_dir)
            .env("GIT_ALTERNATE_OBJECT_DIRECTORIES", &sb.alt_objects);
    }
    let out = cmd.output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}
