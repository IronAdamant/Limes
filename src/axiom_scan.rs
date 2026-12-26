//! Law G4 working-tree TCB Axiom Scanner and optional `cargo expand` adapter.
//!
//! First principles: enumerates every Rust file in the exact Law G4 working-tree
//! union (`velum::git_union`: tracked + untracked minus deleted, zero exemptions
//! for `tests/**` or `gates/**`, rejecting symlink escapes), applies `Axiom::scan_source`,
//! optionally runs presence-gated `cargo-expand` with bounded deadlines, and
//! produces deterministic `TCB-001`..`TCB-NNN` identifiers + Law G4 accounting.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub use crate::axiom_rules::Axiom;
use crate::git_exec::GitExec;
use crate::include_resolve::IncludeResolver;
use crate::velum::git_union::{
    compute_union_paths, DenominatorAccounting, GitUnionResult, DENOMINATOR_SOURCE,
};
use crate::velum::os_tools::{
    probe_binary, run_with_deadline, OsToolError, ToolLedgerEntry, ToolLedgerState, ToolOutput,
};

/// Complete Law G4 workspace scan output.
#[derive(Debug, Clone)]
pub struct ScanReport {
    pub repo_root: PathBuf,
    pub denominator: DenominatorAccounting,
    pub axioms: Vec<Axiom>,
    pub tool_ledger: Vec<ToolLedgerEntry>,
    pub sources: BTreeMap<String, String>,
}

impl ScanReport {
    /// Total lines of code enclosed in `unsafe` constructs across all scanned files.
    pub fn total_unsafe_loc(&self) -> usize {
        self.axioms.iter().map(|a| a.unsafe_loc).sum()
    }

    /// Count of `unsafe_*` / `macro_unsafe_body` axioms lacking a `// SAFETY:` comment.
    pub fn undocumented_unsafe_count(&self) -> usize {
        self.axioms
            .iter()
            .filter(|a| a.has_safety_comment == Some(false))
            .count()
    }
}

/// Pure-`std` workspace TCB axiom scanner over Law G4 file unions.
#[derive(Debug, Clone)]
pub struct AxiomScanner {
    pub expand: bool,
    pub allow_home_root: bool,
    pub expand_timeout_ms: u64,
}

impl Default for AxiomScanner {
    fn default() -> Self {
        Self {
            expand: false,
            allow_home_root: false,
            expand_timeout_ms: 30_000,
        }
    }
}

impl AxiomScanner {
    /// Creates a scanner configured with optional `--expand` and `$HOME` override.
    pub fn new(expand: bool, allow_home_root: bool) -> Self {
        Self {
            expand,
            allow_home_root,
            expand_timeout_ms: 30_000,
        }
    }

    /// Bounds optional `cargo-expand` execution strictly to `timeout_ms`.
    pub fn with_expand_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.expand_timeout_ms = timeout_ms.clamp(50, 30_000);
        self
    }

    /// Scans a single Rust source file string into TCB axioms.
    pub fn scan_source(rel_path: &str, source: &str) -> Vec<Axiom> {
        Axiom::scan_source(rel_path, source)
    }

    /// Scans all Rust files in the Law G4 working-tree denominator of `repo_root`.
    pub fn scan_workspace(&self, repo_root: &Path) -> Result<ScanReport, String> {
        let union = GitExec::collect_git_union(repo_root, self.allow_home_root)
            .map_err(|e| e.to_string())?;
        let in_repo_syms = find_in_repo_symlinks(&union)?;

        let mut sources = BTreeMap::new();
        let mut axioms = Vec::new();
        let mut directives = Vec::new();
        let mut visited = BTreeSet::new();
        let mut skipped_file_count = union.accounting.skipped_file_count + in_repo_syms.len();
        let mut scanned_rs_count = 0usize;

        for rel in &union.files {
            if !rel.ends_with(".rs") {
                continue;
            }
            match fs::read_to_string(union.repo_root.join(rel)) {
                Ok(src) => {
                    scanned_rs_count += 1;
                    visited.insert(rel.clone());
                    let (file_axioms, file_dirs) = Axiom::scan_source_with_directives(rel, &src);
                    axioms.extend(file_axioms);
                    directives.extend(file_dirs);
                    sources.insert(rel.clone(), src);
                }
                Err(_) => skipped_file_count += 1,
            }
        }

        IncludeResolver::resolve_workspace(
            &union.repo_root,
            &directives,
            &mut visited,
            &mut axioms,
            &mut sources,
        );

        let (expand_entry, expanded_axioms) = self.run_optional_expand(&union.repo_root, &axioms);
        let expand_failed = expand_entry.state == ToolLedgerState::Fail;
        axioms.extend(expanded_axioms);
        assign_deterministic_ids(&mut axioms);

        let denominator = DenominatorAccounting {
            source: DENOMINATOR_SOURCE,
            scanned_file_count: scanned_rs_count,
            skipped_file_count,
            skipped_rule_count: 0,
            subprocess_exit_code: if expand_failed { 1 } else { 0 },
            headers_included: true,
            tests_and_gates_included: true,
        };

        Ok(ScanReport {
            repo_root: union.repo_root,
            denominator,
            axioms,
            tool_ledger: vec![expand_entry],
            sources,
        })
    }

    fn run_optional_expand(
        &self,
        repo_root: &Path,
        static_axioms: &[Axiom],
    ) -> (ToolLedgerEntry, Vec<Axiom>) {
        if !self.expand {
            return (
                ToolLedgerEntry {
                    tool: "cargo-expand".to_string(),
                    state: ToolLedgerState::NotRun,
                    detail: "--expand not requested".to_string(),
                },
                Vec::new(),
            );
        }
        if probe_binary("cargo-expand") != ToolLedgerState::Pass {
            return (
                ToolLedgerEntry {
                    tool: "cargo-expand".to_string(),
                    state: ToolLedgerState::NotInstalled,
                    detail: "optional binary not in PATH".to_string(),
                },
                Vec::new(),
            );
        }

        let manifest = repo_root.join("Cargo.toml");
        if !manifest.is_file() {
            return (
                ToolLedgerEntry {
                    tool: "cargo-expand".to_string(),
                    state: ToolLedgerState::UnsupportedEnv,
                    detail: "no Cargo.toml at repository root".to_string(),
                },
                Vec::new(),
            );
        }

        let manifest_s = manifest.to_string_lossy().into_owned();
        let mut args = vec!["--manifest-path", manifest_s.as_str()];
        if repo_root.join("Cargo.lock").is_file() {
            args.push("--offline");
        }

        let Some(expand_bin) = resolve_binary_on_path("cargo-expand") else {
            return (
                ToolLedgerEntry {
                    tool: "cargo-expand".to_string(),
                    state: ToolLedgerState::NotInstalled,
                    detail: "optional binary not in PATH".to_string(),
                },
                Vec::new(),
            );
        };
        let expand_str = expand_bin.to_string_lossy().into_owned();
        let exec_res = invoke_expand_binary(&expand_str, &args, self.expand_timeout_ms);

        match exec_res {
            Ok(out) if !out.timed_out && out.exit_code == 0 => {
                let text = String::from_utf8_lossy(&out.stdout);
                let existing: BTreeSet<(String, Option<String>, String)> = static_axioms
                    .iter()
                    .map(|a| (a.kind.clone(), a.primitive.clone(), a.line_sha256.clone()))
                    .collect();
                let novel: Vec<Axiom> = Self::scan_source("<cargo-expand>", &text)
                    .into_iter()
                    .filter(|ax| {
                        !existing.contains(&(
                            ax.kind.clone(),
                            ax.primitive.clone(),
                            ax.line_sha256.clone(),
                        ))
                    })
                    .collect();
                (
                    ToolLedgerEntry {
                        tool: "cargo-expand".to_string(),
                        state: ToolLedgerState::Pass,
                        detail: format!("expanded cleanly; {} macro-only axiom(s)", novel.len()),
                    },
                    novel,
                )
            }
            Ok(out) => (
                ToolLedgerEntry {
                    tool: "cargo-expand".to_string(),
                    state: ToolLedgerState::Fail,
                    detail: if out.timed_out {
                        "cargo-expand timed out".to_string()
                    } else {
                        format!(
                            "exit {}: {}",
                            out.exit_code,
                            String::from_utf8_lossy(&out.stderr).trim()
                        )
                    },
                },
                Vec::new(),
            ),
            Err(e) => (
                ToolLedgerEntry {
                    tool: "cargo-expand".to_string(),
                    state: e.state,
                    detail: e.message,
                },
                Vec::new(),
            ),
        }
    }
}

fn resolve_binary_on_path(name: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let direct = dir.join(name);
        if is_exec_file(&direct) {
            return Some(direct);
        }
        #[cfg(windows)]
        for ext in [".exe", ".cmd", ".bat", ".com"] {
            let cand = dir.join(format!("{name}{ext}"));
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

fn invoke_expand_binary(
    bin: &str,
    args: &[&str],
    timeout_ms: u64,
) -> Result<ToolOutput, OsToolError> {
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut env_owned = cargo_env_allowlist();
    #[cfg(windows)]
    if !env_owned
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("ComSpec"))
    {
        let cmd_exe = env::var_os("SystemRoot")
            .map(|r| PathBuf::from(r).join("System32").join("cmd.exe"))
            .filter(|p| p.is_file())
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\cmd.exe"));
        env_owned.push((
            "ComSpec".to_string(),
            cmd_exe.to_string_lossy().into_owned(),
        ));
    }
    let env_refs: Vec<(&str, &str)> = env_owned
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    // Rust 1.77+ `std::process::Command` handles `.cmd`/`.bat` quoting natively
    // (preserving spaces in both script path and `--manifest-path`).
    run_with_deadline(
        bin,
        args,
        None,
        Duration::from_millis(timeout_ms),
        8 * 1024 * 1024,
        &env_refs,
    )
}

fn cargo_env_allowlist() -> Vec<(String, String)> {
    [
        "HOME",
        "USERPROFILE",
        "HOMEDRIVE",
        "HOMEPATH",
        "CARGO_HOME",
        "RUSTUP_HOME",
        "RUSTUP_TOOLCHAIN",
        "TEMP",
        "TMP",
        "TMPDIR",
        "ProgramData",
        "SystemDrive",
        "ComSpec",
        "PATHEXT",
    ]
    .into_iter()
    .filter_map(|k| env::var(k).ok().map(|v| (k.to_string(), v)))
    .collect()
}

fn is_exec_file(p: &Path) -> bool {
    let Ok(meta) = fs::metadata(p) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Detects in-repo symlinks present in the Law G4 `git ls-files` union that
/// `velum::git_union` silently omits without adding to `files` or `skipped_entries`.
pub(crate) fn find_in_repo_symlinks(union: &GitUnionResult) -> Result<Vec<String>, String> {
    let union_z = run_git_ls_bytes(
        &union.repo_root,
        &[
            "--no-optional-locks",
            "ls-files",
            "--cached",
            "--others",
            "--exclude-standard",
            "-z",
        ],
    )?;
    let deleted_z = run_git_ls_bytes(
        &union.repo_root,
        &["--no-optional-locks", "ls-files", "--deleted", "-z"],
    )?;
    let (candidates, _) = compute_union_paths(&union_z, &deleted_z);
    let known: BTreeSet<&str> = union
        .files
        .iter()
        .map(String::as_str)
        .chain(
            union
                .skipped_entries
                .iter()
                .map(|s| s.split(" (").next().unwrap_or(s.as_str())),
        )
        .collect();
    let mut symlinks = Vec::new();
    for rel in candidates {
        if rel.starts_with(".limes/") || known.contains(rel.as_str()) {
            continue;
        }
        if fs::symlink_metadata(union.repo_root.join(&rel))
            .is_ok_and(|m| m.file_type().is_symlink())
        {
            symlinks.push(rel);
        }
    }
    Ok(symlinks)
}

fn run_git_ls_bytes(repo_root: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    let out = GitExec::run_output(repo_root, args)?;
    if !out.status.success() {
        return Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(out.stdout)
}

/// Assigns deterministic `TCB-001`..`TCB-NNN` identifiers sorted by `(file, line, kind, primitive)`.
pub fn assign_deterministic_ids(axioms: &mut [Axiom]) {
    axioms.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.primitive.cmp(&b.primitive))
    });
    for (idx, ax) in axioms.iter_mut().enumerate() {
        ax.id = format!("TCB-{:03}", idx + 1);
    }
}

/// Derives a canonical Rust module prefix from a repository-relative source path.
pub fn module_prefix_from_path(rel_path: &str) -> String {
    let norm = rel_path.replace('\\', "/");
    let stripped = match norm.rsplit_once('/') {
        Some((dir, file)) => match file.rsplit_once('.') {
            Some((stem, _)) if !stem.is_empty() => format!("{dir}/{stem}"),
            _ => norm.clone(),
        },
        None => match norm.rsplit_once('.') {
            Some((stem, _)) if !stem.is_empty() => stem.to_string(),
            _ => norm.clone(),
        },
    };
    let parts: Vec<&str> = stripped.split('/').filter(|s| !s.is_empty()).collect();
    if let Some(src_pos) = parts.iter().position(|&p| p == "src") {
        let mut out = Vec::new();
        if src_pos > 0 {
            out.push(parts[src_pos - 1].replace('-', "_"));
        }
        for &seg in &parts[src_pos + 1..] {
            if !matches!(seg, "lib" | "main" | "mod") {
                out.push(seg.replace('-', "_"));
            }
        }
        return if out.is_empty() {
            "crate".into()
        } else {
            out.join("::")
        };
    }
    let segs: Vec<String> = parts
        .into_iter()
        .filter(|&s| s != "mod")
        .map(|s| s.replace('-', "_"))
        .collect();
    if segs.is_empty() {
        "crate".into()
    } else {
        segs.join("::")
    }
}
