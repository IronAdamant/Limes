//! 5-state operational readiness probe (`limes ready`), external warm cache
//! (`limes warm`), and bounded `wait_ms` cold-scan executor.
//!
//! First principles: store/index readiness (`HealthState`: `UNINDEXED | INDEXING
//! | READY_EMPTY | READY | ERROR`) is strictly distinct from external binary
//! availability (`ToolLedgerState`: `PASS | FAIL | NOT_INSTALLED |
//! UNSUPPORTED_ENV | NOT_RUN`). An un-warmed repo never pretends to be `PASS`,
//! and a missing optional `cargo-expand` binary is reported honestly as
//! `NOT_INSTALLED` without ever attempting auto-installation.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::allowlist::SigillumAllowlist;
use crate::axiom_scan::AxiomScanner;
use crate::git_exec::GitExec;
use crate::path_guard::OutputPathGuard;
use crate::report::LedgerReporter;
use crate::taint_graph::TaintGraph;
use crate::velum::crypto::id_hex;
use crate::velum::health::{indexing_progress_json, HealthState, ReadyEnvelope};
use crate::velum::json::JsonValue;
use crate::velum::os_tools::{probe_binary, run_with_deadline, ToolLedgerEntry, ToolLedgerState};
use crate::velum::root::{discover_git_root, strip_verbatim_prefix};

const SNAPSHOT_FILE: &str = "snapshot.json";
const WARMING_LOCK_FILE: &str = "warming.lock";

/// Default bounded wait window (5 seconds) for cold workspace scans.
pub const DEFAULT_WAIT_MS: u64 = 5_000;

/// Hard upper bound for `wait_ms` (1 hour) so timeout arithmetic never overflows.
pub const MAX_WAIT_MS: u64 = 3_600_000;

/// Operational readiness probe and warm-cache manager for Limes.
#[derive(Debug, Clone, Default)]
pub struct ReadyProbe {
    pub allow_home_root: bool,
    pub cache_dir_override: Option<PathBuf>,
}

impl ReadyProbe {
    /// Creates a new `ReadyProbe` with optional `$HOME` override and cache dir.
    pub fn new(allow_home_root: bool, cache_dir_override: Option<PathBuf>) -> Self {
        Self {
            allow_home_root,
            cache_dir_override,
        }
    }

    /// Resolves and validates externalized cache directory
    /// (`--cache-dir` -> `LIMES_CACHE_DIR` -> `<repo>/.limes`), rejecting `.git`/`.sigillum`,
    /// Windows DOS devices, ADS, and ancestor/leaf symlinks or junctions.
    pub fn resolve_cache_dir(&self, repo_root: &Path) -> Result<PathBuf, String> {
        let (candidate, label) = if let Some(ref custom) = self.cache_dir_override {
            (custom.clone(), "--cache-dir")
        } else if let Some(env_dir) = env::var_os("LIMES_CACHE_DIR") {
            if !env_dir.is_empty() {
                (PathBuf::from(env_dir), "LIMES_CACHE_DIR")
            } else {
                (repo_root.join(".limes"), "cache-dir")
            }
        } else {
            (repo_root.join(".limes"), "cache-dir")
        };
        OutputPathGuard::validate_dir_output(&candidate, label)
    }

    /// Probes workspace readiness (strictly read-only; never writes disk).
    pub fn probe(&self, start_path: &Path) -> Result<(JsonValue, bool), String> {
        let repo_root =
            discover_git_root(start_path, self.allow_home_root).map_err(|e| e.to_string())?;
        let tool_ledger = probe_host_tools();
        let git_ok = tool_ledger
            .iter()
            .any(|t| t.tool == "git" && t.state == ToolLedgerState::Pass);

        let cache_dir = self.resolve_cache_dir(&repo_root)?;
        let lock_path = cache_dir.join(WARMING_LOCK_FILE);
        let snap_path = cache_dir.join(SNAPSHOT_FILE);

        let expand_missing = tool_ledger
            .iter()
            .any(|t| t.tool == "cargo-expand" && t.state == ToolLedgerState::NotInstalled);
        let expand_note = if expand_missing {
            " optional cargo-expand not installed."
        } else {
            ""
        };

        let mut files_indexed: Option<usize> = None;
        let env_obj = if !git_ok {
            ReadyEnvelope::new(
                "limes",
                env!("CARGO_PKG_VERSION"),
                HealthState::Error,
                "Required git binary not found in trusted OS paths.",
            )
            .with_fix("Install git in a standard OS location.")
        } else if is_lock_fresh(&lock_path) {
            ReadyEnvelope::new(
                "limes",
                env!("CARGO_PKG_VERSION"),
                HealthState::Indexing,
                "Warm cache build is currently in progress.",
            )
        } else if snap_path.is_file() {
            match load_snapshot_meta(&snap_path) {
                Ok(meta) => {
                    files_indexed = Some(meta.scanned_file_count);
                    let health = if meta.axiom_count == 0 {
                        HealthState::ReadyEmpty
                    } else {
                        HealthState::Ready
                    };
                    let summary = format!(
                        "Workspace ready ({} Rust file(s), {} TCB axiom(s)).{}",
                        meta.scanned_file_count, meta.axiom_count, expand_note
                    );
                    let mut e =
                        ReadyEnvelope::new("limes", env!("CARGO_PKG_VERSION"), health, summary)
                            .with_analysed_at(meta.analysed_at);
                    if let Some(behind) = commits_behind(&repo_root, &meta.git_commit) {
                        e = e.with_behind_commits(behind);
                    }
                    e
                }
                Err(msg) => ReadyEnvelope::new(
                    "limes",
                    env!("CARGO_PKG_VERSION"),
                    HealthState::Error,
                    format!("Corrupt Limes warm cache: {msg}"),
                )
                .with_fix("Run 'limes warm' to rebuild the TCB snapshot."),
            }
        } else {
            ReadyEnvelope::new(
                "limes",
                env!("CARGO_PKG_VERSION"),
                HealthState::Unindexed,
                format!("Workspace not yet warmed for TCB caching.{expand_note}"),
            )
            .with_fix("Run 'limes warm' to build the workspace TCB cache.")
        };

        let is_fatal = env_obj.health.is_error();
        let mut json = env_obj.to_json();
        let enriched = build_ready_json(&mut json, &repo_root, &tool_ledger, files_indexed);
        Ok((enriched, !is_fatal))
    }

    /// Pre-builds the incremental axiom + call-graph snapshot inside the externalized
    /// cache directory and emits the updated readiness envelope.
    pub fn warm(&self, start_path: &Path) -> Result<JsonValue, String> {
        let repo_root =
            discover_git_root(start_path, self.allow_home_root).map_err(|e| e.to_string())?;
        let cache_dir = self.resolve_cache_dir(&repo_root)?;
        fs::create_dir_all(&cache_dir)
            .map_err(|e| format!("failed to create cache dir '{}': {e}", cache_dir.display()))?;

        let lock_path = OutputPathGuard::validate_file_output(
            &cache_dir.join(WARMING_LOCK_FILE),
            "warming.lock",
        )?;
        struct LockGuard(PathBuf);
        impl Drop for LockGuard {
            fn drop(&mut self) {
                let _ = fs::remove_file(&self.0);
            }
        }
        let _guard = acquire_warming_lock(&lock_path)?.map(LockGuard);

        let scan = AxiomScanner::new(false, self.allow_home_root).scan_workspace(&repo_root)?;
        // Enforce Law G4 fail-closed on subprocess errors, skipped/symlinked files,
        // or skipped rules while permitting clean empty/non-Rust repos (files_indexed: 0)
        // to warm cleanly into READY_EMPTY (matching `certum warm`).
        if scan.denominator.subprocess_exit_code != 0 {
            return Err("law_g4_denominator_failed:analyzer_crash_or_error".to_string());
        }
        if scan.denominator.skipped_file_count > 0 {
            return Err("law_g4_denominator_failed:incomplete_scan".to_string());
        }
        if scan.denominator.skipped_rule_count > 0 {
            return Err("law_g4_denominator_failed:incomplete_ruleset".to_string());
        }
        let graph = TaintGraph::build(&scan.sources, &scan.axioms);
        let prov = LedgerReporter::stamp_provenance(&repo_root);
        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let snapshot = JsonValue::object(vec![
            ("schema_version", JsonValue::Int(1)),
            ("git_commit", JsonValue::Str(prov.git_commit)),
            ("git_tree", JsonValue::Str(prov.git_tree)),
            (
                "scanned_file_count",
                JsonValue::Int(scan.denominator.scanned_file_count as i64),
            ),
            ("axiom_count", JsonValue::Int(scan.axioms.len() as i64)),
            ("function_count", JsonValue::Int(graph.nodes().len() as i64)),
            ("analysed_at", JsonValue::Str(format_iso8601_utc(now_s))),
        ]);

        let snap_path =
            OutputPathGuard::validate_file_output(&cache_dir.join(SNAPSHOT_FILE), "snapshot.json")?;
        atomic_write_snapshot(&snap_path, snapshot.to_json_pretty().as_bytes())?;

        drop(_guard);
        let (json, _) = self.probe(&repo_root)?;
        Ok(json)
    }

    /// Best-effort refresh of an externalized (`LIMES_CACHE_DIR`) or already-warmed
    /// `snapshot.json` and externalized receipt file (`scan.json` / `diff.json`) so
    /// `limes ready` stays current and `Adsertio` can verify `limes:.limes/*.json`
    /// without ever creating files inside an untouched repository.
    pub fn persist_external_state(
        &self,
        repo_root: &Path,
        receipt_name: &str,
        receipt_json: &JsonValue,
        scan_stats: Option<(usize, usize, usize, &str, &str)>,
    ) {
        let external_env = env::var_os("LIMES_CACHE_DIR").is_some_and(|v| !v.is_empty());
        let Ok(cache_dir) = self.resolve_cache_dir(repo_root) else {
            return;
        };
        let has_existing_snap = cache_dir.join(SNAPSHOT_FILE).is_file();
        if !external_env && !has_existing_snap {
            return;
        }
        if external_env {
            let _ = fs::create_dir_all(&cache_dir);
            if let Ok(rec_path) =
                OutputPathGuard::validate_file_output(&cache_dir.join(receipt_name), receipt_name)
            {
                let _ = atomic_write_snapshot(&rec_path, receipt_json.to_json_pretty().as_bytes());
            }
        }
        if let Some((scanned, axioms, funcs, git_commit, git_tree)) = scan_stats {
            let now_s = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let snapshot = JsonValue::object(vec![
                ("schema_version", JsonValue::Int(1)),
                ("git_commit", JsonValue::Str(git_commit.to_string())),
                ("git_tree", JsonValue::Str(git_tree.to_string())),
                ("scanned_file_count", JsonValue::Int(scanned as i64)),
                ("axiom_count", JsonValue::Int(axioms as i64)),
                ("function_count", JsonValue::Int(funcs as i64)),
                ("analysed_at", JsonValue::Str(format_iso8601_utc(now_s))),
            ]);
            if let Ok(snap_path) = OutputPathGuard::validate_file_output(
                &cache_dir.join(SNAPSHOT_FILE),
                SNAPSHOT_FILE,
            ) {
                let _ = atomic_write_snapshot(&snap_path, snapshot.to_json_pretty().as_bytes());
            }
        }
    }

    /// Executes a potentially long query closure within `wait_ms`.
    /// - Returns `Ok(Ok(val))` when the worker completes within `wait_ms`.
    /// - Returns `Ok(Err(indexing_json))` on genuine timeout (`RecvTimeoutError::Timeout`
    ///   or `wait_ms == 0`) with structured non-error `{"status":"indexing",...}`.
    /// - Returns `Err(msg)` if the background worker thread panicked (`Disconnected`).
    pub fn run_bounded<T, F>(
        wait_ms: u64,
        task_label: &str,
        work: F,
    ) -> Result<Result<T, JsonValue>, String>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        if wait_ms == 0 {
            let job_id = format!("limes-{}", id_hex(6));
            return Ok(Err(indexing_progress_json(
                "limes",
                &job_id,
                &format!("{task_label}: exceeded wait_ms=0; still indexing"),
            )));
        }
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let result = work();
            let _ = tx.send(result);
        });
        let wait_ms = wait_ms.min(MAX_WAIT_MS);
        match rx.recv_timeout(Duration::from_millis(wait_ms)) {
            Ok(val) => Ok(Ok(val)),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let job_id = format!("limes-{}", id_hex(6));
                Ok(Err(indexing_progress_json(
                    "limes",
                    &job_id,
                    &format!("{task_label}: exceeded wait_ms={wait_ms}; still indexing"),
                )))
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(format!(
                "{task_label}: background worker terminated unexpectedly (panic)"
            )),
        }
    }
}

struct SnapshotMeta {
    git_commit: String,
    scanned_file_count: usize,
    axiom_count: usize,
    analysed_at: String,
}

fn load_snapshot_meta(path: &Path) -> Result<SnapshotMeta, String> {
    let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let val = JsonValue::parse(&raw).map_err(|e| e.to_string())?;
    let git_commit = val
        .get("git_commit")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "missing git_commit".to_string())?
        .to_string();
    let scanned_file_count =
        val.get("scanned_file_count")
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| "missing scanned_file_count".to_string())? as usize;
    let axiom_count = val
        .get("axiom_count")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| "missing axiom_count".to_string())? as usize;
    let analysed_at = val
        .get("analysed_at")
        .and_then(JsonValue::as_str)
        .unwrap_or("unknown")
        .to_string();

    Ok(SnapshotMeta {
        git_commit,
        scanned_file_count,
        axiom_count,
        analysed_at,
    })
}

fn build_ready_json(
    base: &mut JsonValue,
    repo_root: &Path,
    tool_ledger: &[ToolLedgerEntry],
    files_indexed: Option<usize>,
) -> JsonValue {
    let mut fields: Vec<(&str, JsonValue)> = vec![("schema_version", JsonValue::Int(1))];
    if let Some(entries) = base.as_object() {
        for (k, v) in entries {
            fields.push((leak_static_or_copy(k), v.clone()));
        }
    }
    let mut obj = JsonValue::object(fields);
    if let Some(count) = files_indexed {
        obj.set_key("files_indexed", JsonValue::Int(count as i64));
    }
    obj.set_key(
        "project_root",
        JsonValue::Str(
            strip_verbatim_prefix(repo_root)
                .to_string_lossy()
                .into_owned(),
        ),
    );
    obj.set_key(
        "tool_ledger",
        LedgerReporter::tool_ledger_to_json(tool_ledger),
    );
    obj
}

fn leak_static_or_copy(k: &str) -> &'static str {
    match k {
        "tool" => "tool",
        "version" => "version",
        "ready" => "ready",
        "health" => "health",
        "state" => "state",
        "summary" => "summary",
        "fix" => "fix",
        "behind_commits" => "behind_commits",
        "analysed_at" => "analysed_at",
        _ => "extra",
    }
}

fn probe_host_tools() -> Vec<ToolLedgerEntry> {
    let git_entry = match GitExec::probe_version() {
        Some(ev) => ToolLedgerEntry {
            tool: "git".to_string(),
            state: ToolLedgerState::Pass,
            detail: ev,
        },
        None => ToolLedgerEntry {
            tool: "git".to_string(),
            state: ToolLedgerState::NotInstalled,
            detail: "git not found at trusted OS paths".to_string(),
        },
    };

    let expand_entry = match probe_binary("cargo-expand") {
        ToolLedgerState::Pass => {
            let ev = run_with_deadline(
                "cargo-expand",
                &["--version"],
                None,
                Duration::from_secs(3),
                4096,
                &[],
            )
            .ok()
            .filter(|o| o.exit_code == 0)
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "cargo-expand installed".to_string());
            ToolLedgerEntry {
                tool: "cargo-expand".to_string(),
                state: ToolLedgerState::Pass,
                detail: ev,
            }
        }
        state => ToolLedgerEntry {
            tool: "cargo-expand".to_string(),
            state,
            detail: "optional binary not in PATH".to_string(),
        },
    };

    let ssh_entry = match SigillumAllowlist::os_ssh_keygen_path() {
        Some(p) => ToolLedgerEntry {
            tool: "ssh-keygen".to_string(),
            state: ToolLedgerState::Pass,
            detail: strip_verbatim_prefix(&p).to_string_lossy().into_owned(),
        },
        None => ToolLedgerEntry {
            tool: "ssh-keygen".to_string(),
            state: ToolLedgerState::NotInstalled,
            detail: "OS ssh-keygen not found".to_string(),
        },
    };

    vec![git_entry, expand_entry, ssh_entry]
}

fn format_iso8601_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    // Howard Hinnant's civil-from-days algorithm (UTC, pure std).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if month <= 2 { 1 } else { 0 };
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

fn atomic_write_snapshot(dest: &Path, data: &[u8]) -> Result<(), String> {
    let tmp = dest.with_extension(format!("tmp-{}", id_hex(6)));
    if let Err(e) = fs::write(&tmp, data) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed to write temp snapshot: {e}"));
    }
    if fs::rename(&tmp, dest).is_err() {
        if dest.exists() {
            let _ = fs::remove_file(dest);
            if fs::rename(&tmp, dest).is_ok() {
                return Ok(());
            }
        }
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "failed to atomically replace warm snapshot '{}'",
            dest.display()
        ));
    }
    Ok(())
}

const LOCK_STALE_SECS: u64 = 60;

fn is_lock_fresh(lock_path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(lock_path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return false;
    }
    let Ok(mtime) = meta.modified() else {
        return true;
    };
    SystemTime::now()
        .duration_since(mtime)
        .map_or(true, |age| age < Duration::from_secs(LOCK_STALE_SECS))
}

fn acquire_warming_lock(lock_path: &Path) -> Result<Option<PathBuf>, String> {
    use std::io::Write;
    for attempt in 0..2 {
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(lock_path)
        {
            Ok(mut f) => {
                let _ = writeln!(f, "pid={}", std::process::id());
                return Ok(Some(lock_path.to_path_buf()));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if let Ok(meta) = fs::symlink_metadata(lock_path) {
                    if meta.file_type().is_symlink() {
                        return Err(format!(
                            "unsafe warming lock '{}': refusing symlink",
                            lock_path.display()
                        ));
                    }
                }
                if !is_lock_fresh(lock_path) && attempt == 0 {
                    let _ = fs::remove_file(lock_path);
                    continue;
                }
                // Live concurrent warm owns the lock; do not remove it when we finish.
                return Ok(None);
            }
            Err(e) => {
                return Err(format!(
                    "failed to write warming lock '{}': {e}",
                    lock_path.display()
                ));
            }
        }
    }
    Ok(None)
}

fn commits_behind(repo_root: &Path, cached_commit: &str) -> Option<u64> {
    if cached_commit.len() != 40 || cached_commit.chars().all(|c| c == '0') {
        return None;
    }
    let range = format!("{cached_commit}...HEAD");
    let out = GitExec::run_output(repo_root, &["rev-list", "--left-right", "--count", &range]).ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8(out.stdout).ok()?;
    let mut parts = text.split_whitespace();
    let left = parts.next()?.parse::<u64>().ok()?;
    let right = parts.next()?.parse::<u64>().ok()?;
    Some(if right > 0 { right } else { left })
}
