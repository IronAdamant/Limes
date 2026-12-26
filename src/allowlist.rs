//! Out-of-band `Sigillum` signed `line_sha256` allowlist verifier (Law G2).
//!
//! Reads ONLY the hardcoded repository-relative path `.sigillum/allowlist.json`
//! and its detached OpenSSH signature `.sigillum/allowlist.json.sig`:
//! - Zero-entry fast path (`zero_entries`): absent file or `"entries": []`.
//! - Non-empty allowlist: strict schema validation (rejects unknown fields like
//!   `"approvedBy"`), OS absolute `ssh-keygen -Y verify -n sigillum-allowlist`
//!   against `<os-home>/.config/sigillum/allowed_signers`, live `sha256-c1`
//!   line hash match (`line_drifted` on 1-char edit), and zero stale entries.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::allowlist_sig::{is_strictly_inside, AllowlistSigVerifier};
use crate::axiom_scan::Axiom;
use crate::velum::git_union::normalize_rel_path;
use crate::velum::json::JsonValue;
use crate::velum::root::strip_verbatim_prefix;
use crate::velum::stamp::{self, Scheme, Stamp};

/// Hardcoded repository-relative path to the signed allowlist JSON.
pub const ALLOWLIST_REL_PATH: &str = ".sigillum/allowlist.json";
/// Hardcoded repository-relative path to the detached OpenSSH signature.
pub const ALLOWLIST_SIG_REL_PATH: &str = ".sigillum/allowlist.json.sig";
/// Dedicated OpenSSH signing namespace preventing cross-context signature replay.
pub const SIGILLUM_NAMESPACE: &str = "sigillum-allowlist";

const ALLOWED_ROOT_KEYS: &[&str] = &["schema_version", "repo_id", "entries"];
const ALLOWED_ENTRY_KEYS: &[&str] = &[
    "id",
    "ruleId",
    "path",
    "symbol",
    "line",
    "lineSha256",
    "bodySha256",
    "reason",
];

/// One parsed, schema-validated allowlist record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowlistEntry {
    pub id: String,
    pub rule_id: String,
    pub path: String,
    pub symbol: String,
    pub line: usize,
    pub line_sha256: String,
    pub body_sha256: Option<String>,
    pub reason: String,
}

/// Approved `(file, line, canonical_line_sha256)` tuple set.
pub type ApprovedSet = BTreeSet<(String, usize, String)>;

/// Staged git-index inputs for `--staged` allowlist verification (never touching unstaged disk).
#[derive(Debug, Clone)]
pub struct StagedAllowlistInput {
    pub allowlist_bytes: Option<Vec<u8>>,
    pub sig_bytes: Option<Vec<u8>>,
    pub symlink_rejected: bool,
    pub staged_sources: BTreeMap<String, String>,
}

/// Canonical allowlist verification outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowlistOutcome {
    pub status: &'static str,
    pub valid: bool,
    pub detail: String,
    pub approved_keys: ApprovedSet,
    pub approved_entries: Vec<AllowlistEntry>,
}

impl AllowlistOutcome {
    /// Returns `true` strictly when an axiom matches a verified signed allowlist entry
    /// on `(path, line, lineSha256, symbol, ruleId)`.
    pub fn approves(&self, ax: &Axiom) -> bool {
        self.valid
            && self
                .approved_entries
                .iter()
                .any(|entry| entry_matches_axiom(entry, ax))
    }
}

/// Hardcoded `.sigillum/allowlist.json` + `.sig` verifier.
#[derive(Debug, Clone, Default)]
pub struct SigillumAllowlist;

impl SigillumAllowlist {
    /// Verifies `.sigillum/allowlist.json` against `<os-home>/.config/sigillum/allowed_signers`.
    pub fn verify(repo_root: &Path, live_axioms: &[Axiom]) -> AllowlistOutcome {
        Self::verify_with_signers_for_test(repo_root, live_axioms, None)
    }

    /// Internal verifier allowing isolated Rust tests to supply a temp `allowed_signers`
    /// file without touching `$HOME`. Never exposed to CLI, MCP, or env vars.
    pub fn verify_with_signers_for_test(
        repo_root: &Path,
        live_axioms: &[Axiom],
        signers_override: Option<&Path>,
    ) -> AllowlistOutcome {
        let canon_root = fs::canonicalize(repo_root)
            .map(|p| strip_verbatim_prefix(&p))
            .unwrap_or_else(|_| strip_verbatim_prefix(repo_root));

        let sigillum_dir = canon_root.join(".sigillum");
        if let Ok(dm) = fs::symlink_metadata(&sigillum_dir) {
            if dm.file_type().is_symlink() {
                return fail_outcome("schema_invalid", "refusing symlink '.sigillum' directory");
            }
        }
        let allowlist_path = sigillum_dir.join("allowlist.json");
        let meta = match fs::symlink_metadata(&allowlist_path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return ok_outcome(
                    "zero_entries",
                    "no .sigillum/allowlist.json present",
                    BTreeSet::new(),
                    Vec::new(),
                );
            }
            Err(e) => return fail_outcome("schema_invalid", format!("cannot stat allowlist: {e}")),
        };
        if meta.file_type().is_symlink()
            || !meta.file_type().is_file()
            || !is_strictly_inside(&allowlist_path, &canon_root)
        {
            return fail_outcome(
                "schema_invalid",
                format!("{ALLOWLIST_REL_PATH} must be an in-repo regular file"),
            );
        }

        let raw_bytes = match fs::read(&allowlist_path) {
            Ok(b) => b,
            Err(e) => {
                return fail_outcome("schema_invalid", format!("failed to read allowlist: {e}"))
            }
        };
        let Ok(raw_str) = std::str::from_utf8(&raw_bytes) else {
            return fail_outcome(
                "schema_invalid",
                format!("{ALLOWLIST_REL_PATH} is not valid UTF-8"),
            );
        };
        let (repo_id, entries) = match parse_strict_allowlist_doc(raw_str) {
            Ok(pair) => pair,
            Err(msg) => return fail_outcome("schema_invalid", msg),
        };
        if entries.is_empty() {
            return ok_outcome(
                "zero_entries",
                "allowlist has zero entries",
                BTreeSet::new(),
                Vec::new(),
            );
        }
        if let Some(ref expected_repo) = repo_id {
            if let Err(msg) = verify_repo_id(&canon_root, expected_repo) {
                return fail_outcome("repo_mismatch", msg);
            }
        }

        let sig_path = sigillum_dir.join("allowlist.json.sig");
        if let Err(msg) = AllowlistSigVerifier::verify_disk_sig(
            &canon_root,
            &sig_path,
            &raw_bytes,
            signers_override,
        ) {
            return fail_outcome("sig_invalid", msg);
        }

        match verify_entries_against_source(&entries, live_axioms, &|raw_rel| {
            let target =
                resolve_safe_entry_file(&canon_root, raw_rel).map_err(|m| ("schema_invalid", m))?;
            fs::read_to_string(&target)
                .map_err(|_| ("line_drifted", format!("missing file '{raw_rel}'")))
        }) {
            Ok((keys, norm_entries)) => ok_outcome(
                "verified",
                format!(
                    "verified {} signed entry/entries under '{SIGILLUM_NAMESPACE}'",
                    norm_entries.len()
                ),
                keys,
                norm_entries,
            ),
            Err((status, msg)) => fail_outcome(status, msg),
        }
    }

    /// Verifies allowlist strictly from staged git-index blobs (for `limes diff --staged`).
    pub fn verify_staged_with_signers_for_test(
        staged: &StagedAllowlistInput,
        live_axioms: &[Axiom],
        signers_override: Option<&Path>,
    ) -> AllowlistOutcome {
        if staged.symlink_rejected {
            return fail_outcome(
                "schema_invalid",
                "staged .sigillum/allowlist.json or .sig must not be a symlink",
            );
        }
        let Some(ref raw_bytes) = staged.allowlist_bytes else {
            return ok_outcome(
                "zero_entries",
                "no staged .sigillum/allowlist.json present",
                BTreeSet::new(),
                Vec::new(),
            );
        };
        let Ok(raw_str) = std::str::from_utf8(raw_bytes) else {
            return fail_outcome(
                "schema_invalid",
                format!("staged {ALLOWLIST_REL_PATH} is not valid UTF-8"),
            );
        };
        let (_repo_id, entries) = match parse_strict_allowlist_doc(raw_str) {
            Ok(pair) => pair,
            Err(msg) => return fail_outcome("schema_invalid", msg),
        };
        if entries.is_empty() {
            return ok_outcome(
                "zero_entries",
                "staged allowlist has zero entries",
                BTreeSet::new(),
                Vec::new(),
            );
        }
        let Some(ref sig_bytes) = staged.sig_bytes else {
            return fail_outcome(
                "sig_invalid",
                format!("missing staged detached signature '{ALLOWLIST_SIG_REL_PATH}'"),
            );
        };
        if let Err(msg) =
            AllowlistSigVerifier::verify_staged_sig_bytes(sig_bytes, raw_bytes, signers_override)
        {
            return fail_outcome("sig_invalid", msg);
        }
        match verify_entries_against_source(&entries, live_axioms, &|raw_rel| {
            let norm = validate_rel_path_syntax(raw_rel).map_err(|m| ("schema_invalid", m))?;
            staged.staged_sources.get(&norm).cloned().ok_or_else(|| {
                (
                    "line_drifted",
                    format!("staged entry file '{norm}' missing from git index"),
                )
            })
        }) {
            Ok((keys, norm_entries)) => ok_outcome(
                "verified",
                format!(
                    "verified {} staged signed entry/entries under '{SIGILLUM_NAMESPACE}'",
                    norm_entries.len()
                ),
                keys,
                norm_entries,
            ),
            Err((status, msg)) => fail_outcome(status, msg),
        }
    }

    /// Resolves the OS-standard absolute path to `ssh-keygen` (never project-local).
    pub fn os_ssh_keygen_path() -> Option<PathBuf> {
        AllowlistSigVerifier::os_ssh_keygen_path()
    }
}

fn ok_outcome(
    status: &'static str,
    detail: impl Into<String>,
    approved_keys: ApprovedSet,
    approved_entries: Vec<AllowlistEntry>,
) -> AllowlistOutcome {
    AllowlistOutcome {
        status,
        valid: true,
        detail: detail.into(),
        approved_keys,
        approved_entries,
    }
}

fn fail_outcome(status: &'static str, detail: impl Into<String>) -> AllowlistOutcome {
    AllowlistOutcome {
        status,
        valid: false,
        detail: detail.into(),
        approved_keys: BTreeSet::new(),
        approved_entries: Vec::new(),
    }
}

type EntrySourceReader<'a> = &'a dyn Fn(&str) -> Result<String, (&'static str, String)>;

fn verify_entries_against_source(
    entries: &[AllowlistEntry],
    live_axioms: &[Axiom],
    read_file: EntrySourceReader<'_>,
) -> Result<(ApprovedSet, Vec<AllowlistEntry>), (&'static str, String)> {
    let mut approved = BTreeSet::new();
    let mut normalized = Vec::with_capacity(entries.len());
    for entry in entries {
        let expected = Stamp::parse(&entry.line_sha256).map_err(|e| {
            (
                "schema_invalid",
                format!("entry '{}' invalid lineSha256: {e}", entry.id),
            )
        })?;
        if expected.scheme != Scheme::C1 {
            return Err((
                "schema_invalid",
                format!("entry '{}' must use sha256-c1", entry.id),
            ));
        }
        let text = read_file(&entry.path)?;
        let live_line = text
            .split('\n')
            .nth(entry.line.saturating_sub(1))
            .map(|l| l.strip_suffix('\r').unwrap_or(l))
            .ok_or_else(|| {
                (
                    "line_drifted",
                    format!("entry '{}' line {} out of range", entry.id, entry.line),
                )
            })?;
        let verdict = stamp::verify(live_line.as_bytes(), &expected).map_err(|e| {
            (
                "line_drifted",
                format!("entry '{}' hash error: {e}", entry.id),
            )
        })?;
        if !verdict.matches {
            return Err((
                "line_drifted",
                format!(
                    "entry '{}' lineSha256 drifted at {}:{}",
                    entry.id, entry.path, entry.line
                ),
            ));
        }
        let canon_body = match &entry.body_sha256 {
            None => None,
            Some(raw_body) => {
                let parsed = Stamp::parse(raw_body).map_err(|e| {
                    (
                        "schema_invalid",
                        format!("entry '{}' invalid bodySha256: {e}", entry.id),
                    )
                })?;
                if parsed.scheme != Scheme::C1 {
                    return Err((
                        "schema_invalid",
                        format!("entry '{}' bodySha256 must use sha256-c1", entry.id),
                    ));
                }
                Some(parsed.to_string())
            }
        };
        let canon_stamp = expected.to_string();
        let norm_path = normalize_rel_path(&entry.path);
        let norm_entry = AllowlistEntry {
            path: norm_path.clone(),
            line_sha256: canon_stamp.clone(),
            body_sha256: canon_body,
            ..entry.clone()
        };
        let matched = live_axioms
            .iter()
            .any(|ax| entry_matches_axiom(&norm_entry, ax));
        if !matched {
            return Err((
                "stale_entry",
                format!(
                    "stale entry '{}' (ruleId='{}', symbol='{}') at {}:{} matches no live axiom",
                    entry.id, entry.rule_id, entry.symbol, norm_path, entry.line
                ),
            ));
        }
        approved.insert((norm_path, entry.line, canon_stamp));
        normalized.push(norm_entry);
    }
    Ok((approved, normalized))
}

fn entry_matches_axiom(entry: &AllowlistEntry, ax: &Axiom) -> bool {
    let body_ok = match &entry.body_sha256 {
        None => true,
        Some(expected) => ax.body_sha256.as_deref() == Some(expected.as_str()),
    };
    body_ok
        && ax.file == entry.path
        && ax.line == entry.line
        && ax.line_sha256 == entry.line_sha256
        && ax.enclosing_fn == entry.symbol
        && rule_matches_axiom(&entry.rule_id, ax)
}

fn rule_matches_axiom(rule_id: &str, ax: &Axiom) -> bool {
    let r = rule_id
        .strip_prefix("tcb.")
        .or_else(|| rule_id.strip_prefix("limes."))
        .unwrap_or(rule_id);
    if r == ax.kind || r == ax.category {
        return true;
    }
    if let Some(ref prim) = ax.primitive {
        if r == prim
            || r == format!("{}.{}", ax.kind, prim)
            || r == format!("{}.{}", ax.category, prim)
        {
            return true;
        }
    }
    false
}

fn verify_repo_id(canon_root: &Path, expected: &str) -> Result<(), String> {
    let out = crate::git_exec::GitExec::run_output(
        canon_root,
        &["--no-optional-locks", "rev-list", "--max-parents=0", "HEAD"],
    )?;
    if !out.status.success() {
        return Err("allowlist specifies repo_id but repository has no git root commit".into());
    }
    let expected_norm = expected.trim().to_ascii_lowercase();
    let matched = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .any(|r| r.eq_ignore_ascii_case(&expected_norm));
    if matched {
        Ok(())
    } else {
        Err(format!(
            "allowlist repo_id '{expected}' does not match repository root commit"
        ))
    }
}

fn parse_strict_allowlist_doc(raw: &str) -> Result<(Option<String>, Vec<AllowlistEntry>), String> {
    let root = JsonValue::parse(raw).map_err(|e| format!("invalid allowlist JSON: {e}"))?;
    let obj = root
        .as_object()
        .ok_or("allowlist root must be a JSON object")?;
    for (k, _) in obj {
        if !ALLOWED_ROOT_KEYS.contains(&k.as_str()) {
            return Err(format!(
                "unknown/untrusted field '{k}' rejected in {ALLOWLIST_REL_PATH}"
            ));
        }
    }
    if root.get("schema_version").and_then(JsonValue::as_i64) != Some(1) {
        return Err("allowlist requires schema_version == 1".to_string());
    }
    let repo_id = match root.get("repo_id") {
        None => None,
        Some(v) => {
            let s = v
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or("allowlist 'repo_id' must be a non-empty string")?;
            Some(s.to_string())
        }
    };
    let arr = root
        .get("entries")
        .and_then(JsonValue::as_array)
        .ok_or("missing array 'entries'")?;
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let fields = item
            .as_object()
            .ok_or_else(|| format!("entries[{idx}] must be an object"))?;
        for (k, _) in fields {
            if !ALLOWED_ENTRY_KEYS.contains(&k.as_str()) {
                return Err(format!(
                    "unknown/untrusted field '{k}' rejected in entries[{idx}]"
                ));
            }
        }
        let req = |k: &str| -> Result<String, String> {
            item.get(k)
                .and_then(JsonValue::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string)
                .ok_or_else(|| format!("entries[{idx}] missing non-empty string '{k}'"))
        };
        let line = item
            .get("line")
            .and_then(JsonValue::as_u64)
            .filter(|&n| n >= 1)
            .ok_or_else(|| format!("entries[{idx}] missing positive integer 'line'"))?
            as usize;
        let body_sha256 = match item.get("bodySha256") {
            None => None,
            Some(v) => {
                let s = v
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        format!("entries[{idx}] 'bodySha256' must be a non-empty string")
                    })?;
                Some(s.to_string())
            }
        };
        out.push(AllowlistEntry {
            id: req("id")?,
            rule_id: req("ruleId")?,
            path: req("path")?,
            symbol: req("symbol")?,
            line,
            line_sha256: req("lineSha256")?,
            body_sha256,
            reason: req("reason")?,
        });
    }
    Ok((repo_id, out))
}

fn validate_rel_path_syntax(raw_rel: &str) -> Result<String, String> {
    let norm = normalize_rel_path(raw_rel);
    if norm.is_empty() || norm.starts_with('/') || raw_rel.contains('\0') {
        return Err(format!("invalid allowlist entry path '{raw_rel}'"));
    }
    for seg in norm.split('/') {
        let mut comps = Path::new(seg).components();
        match (comps.next(), comps.next()) {
            (Some(Component::Normal(_)), None) if seg != "." && seg != ".." => {}
            _ => return Err(format!("unsafe path component in '{raw_rel}'")),
        }
    }
    Ok(norm)
}

fn resolve_safe_entry_file(canon_root: &Path, raw_rel: &str) -> Result<PathBuf, String> {
    let norm = validate_rel_path_syntax(raw_rel)?;
    let mut full = canon_root.to_path_buf();
    for seg in norm.split('/') {
        full.push(seg);
    }
    let meta =
        fs::symlink_metadata(&full).map_err(|_| format!("entry path '{raw_rel}' missing"))?;
    if meta.file_type().is_symlink()
        || !meta.file_type().is_file()
        || !is_strictly_inside(&full, canon_root)
    {
        return Err(format!(
            "entry path '{raw_rel}' must be an in-repo regular file"
        ));
    }
    Ok(full)
}
