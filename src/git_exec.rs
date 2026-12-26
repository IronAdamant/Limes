//! Trusted OS `git` binary resolution, full `GIT_*` environment scrubbing,
//! and hardened Law G4 working-tree file-union collection (`#![forbid(unsafe_code)]`).
//!
//! First principles:
//! 1. Never invoke `git` via `PATH` (preventing `git.cmd`/`git.bat` hijacking).
//!    Resolves strictly from fixed trusted OS installation directories with
//!    ancestor-to-leaf non-symlink/non-reparse verification.
//! 2. Scrubs EVERY `GIT_*` environment variable case-insensitively before
//!    pinning `PATH` to trusted OS directories, setting `GIT_CONFIG_NOSYSTEM=1`
//!    and `GIT_CONFIG_GLOBAL=NUL`/`/dev/null`, and prepending
//!    `--no-optional-locks -c core.fsmonitor=false -c core.quotepath=false`.

use std::env;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use crate::velum::git_union::{
    compute_union_paths, parse_staged_symlinks, DenominatorAccounting, GitUnionError,
    GitUnionResult, DENOMINATOR_SOURCE,
};
use crate::velum::os_tools::run_with_deadline;
use crate::velum::root::{normalize_separators, strip_verbatim_prefix, validate_root_path};

/// Hardened OS `git` executor and Law G4 file-union collector.
pub struct GitExec;

impl GitExec {
    /// Locate the trusted OS `git` binary strictly from fixed system locations
    /// (never consulting `PATH` and never accepting `.cmd`/`.bat` wrappers).
    pub fn system_git() -> Option<PathBuf> {
        #[cfg(windows)]
        {
            let sys_root = trusted_windows_system_root()?;
            let drive = windows_drive_prefix(&sys_root)?;
            let candidates = [
                format!(r"{drive}\Program Files\Git\cmd\git.exe"),
                format!(r"{drive}\Program Files\Git\mingw64\bin\git.exe"),
                format!(r"{drive}\Program Files\Git\bin\git.exe"),
                format!(r"{drive}\Program Files (x86)\Git\cmd\git.exe"),
                format!(r"{drive}\Program Files (x86)\Git\bin\git.exe"),
            ];
            candidates
                .into_iter()
                .map(PathBuf::from)
                .find(|cand| check_ancestors_no_symlinks(cand, true).is_ok())
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            const CANDIDATES: &[&str] = &[
                "/usr/bin/git",
                "/bin/git",
                "/usr/local/bin/git",
                "/opt/homebrew/bin/git",
                "/run/current-system/sw/bin/git",
            ];
            for cand in CANDIDATES {
                let path = Path::new(cand);
                if let Ok(meta) = fs::metadata(path) {
                    if meta.is_file()
                        && meta.uid() == 0
                        && (meta.mode() & 0o022) == 0
                        && (meta.mode() & 0o111) != 0
                    {
                        return Some(path.to_path_buf());
                    }
                }
            }
            None
        }
        #[cfg(not(any(windows, unix)))]
        {
            None
        }
    }

    /// Probe the trusted OS `git` binary with a bounded 3 s deadline and scrubbed env.
    pub fn probe_version() -> Option<String> {
        let git = strip_verbatim_prefix(&Self::system_git()?);
        let git_s = git.to_string_lossy().into_owned();
        let path_s = trusted_path(&git).to_string_lossy().into_owned();
        let env_pairs = [
            ("PATH", path_s.as_str()),
            ("GIT_OPTIONAL_LOCKS", "0"),
            ("GIT_TERMINAL_PROMPT", "0"),
            ("GIT_CONFIG_NOSYSTEM", "1"),
            ("GIT_CONFIG_GLOBAL", null_device()),
        ];
        let detail = run_with_deadline(
            &git_s,
            &["-c", "core.fsmonitor=false", "--version"],
            None,
            Duration::from_secs(3),
            4096,
            &env_pairs,
        )
        .ok()
        .filter(|o| !o.timed_out && o.exit_code == 0)
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "git installed".to_string());
        Some(detail)
    }

    /// Build a hardened `git` `Command` scoped to `repo_root` with all caller
    /// `GIT_*` env vars scrubbed case-insensitively, trusted `PATH`, disabled
    /// system/global git config, `-c core.fsmonitor=false`, and `CREATE_NO_WINDOW`.
    pub fn command(repo_root: &Path) -> Result<Command, String> {
        let git = Self::system_git().ok_or_else(|| {
            "git is not available (system git not found at trusted OS paths)".to_string()
        })?;
        let clean_git = strip_verbatim_prefix(&git);
        let clean_root = strip_verbatim_prefix(repo_root);
        let mut cmd = Command::new(&clean_git);
        scrub_git_env(&mut cmd, &clean_git);
        cmd.arg("--no-optional-locks")
            .args(["-c", "core.fsmonitor=false"])
            .args(["-c", "core.quotepath=false"])
            .args(["-c", "gc.auto=0"])
            .args(["-c", "maintenance.auto=false"])
            .args(["-c", "safe.directory=*"])
            .current_dir(&clean_root)
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", null_device())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            if let Some(autocrlf_arg) =
                crate::velum::git_union::windows_system_autocrlf_arg(&clean_git, &clean_root)
            {
                cmd.args(["-c", &autocrlf_arg]);
            }
            cmd.creation_flags(0x0800_0000);
        }
        Ok(cmd)
    }

    /// Execute a hardened `git` command in `repo_root` and capture its `Output`.
    pub fn run_output(repo_root: &Path, args: &[&str]) -> Result<Output, String> {
        let trimmed = args.strip_prefix(&["--no-optional-locks"]).unwrap_or(args);
        Self::command(repo_root)?
            .args(trimmed)
            .output()
            .map_err(|e| format!("failed to invoke git: {e}"))
    }

    /// Hardened Law G4 working-tree file-union collector (`tracked + untracked - deleted`)
    /// routing every `git ls-files` invocation through [`Self::command`].
    pub fn collect_git_union(
        repo_root: &Path,
        allow_home_root: bool,
    ) -> Result<GitUnionResult, GitUnionError> {
        let validated =
            validate_root_path(repo_root, allow_home_root).map_err(GitUnionError::InvalidRoot)?;
        let canon_root = fs::canonicalize(&validated)
            .map(|p| strip_verbatim_prefix(&p))
            .unwrap_or(validated);

        let union_z = run_ls_files(
            &canon_root,
            &[
                "ls-files",
                "--cached",
                "--others",
                "--exclude-standard",
                "-z",
            ],
        )?;
        let deleted_z = run_ls_files(&canon_root, &["ls-files", "--deleted", "-z"])?;
        let stage_z = run_ls_files(&canon_root, &["ls-files", "--cached", "--stage", "-z"])?;
        let staged_symlinks = parse_staged_symlinks(&stage_z);

        let (candidates, invalid_utf8) = compute_union_paths(&union_z, &deleted_z);
        let mut files = Vec::with_capacity(candidates.len());
        let mut symlink_escapes = Vec::new();
        let mut skipped_entries = invalid_utf8;

        for rel in candidates {
            let Some(full) = join_safe_rel(&canon_root, &rel) else {
                skipped_entries.push(rel);
                continue;
            };
            let ancestor_link = has_symlink_ancestor(&canon_root, &rel);
            let sym_meta = if ancestor_link {
                None
            } else {
                match fs::symlink_metadata(&full) {
                    Ok(m) => Some(m),
                    Err(_) => {
                        skipped_entries.push(rel);
                        continue;
                    }
                }
            };
            if ancestor_link || sym_meta.as_ref().is_some_and(is_symlink_or_reparse) {
                classify_symlink(
                    &rel,
                    fs::canonicalize(&full),
                    &canon_root,
                    &mut symlink_escapes,
                    &mut skipped_entries,
                );
                continue;
            }
            if staged_symlinks.contains(&rel) {
                skipped_entries.push(format!("{rel} (in_repo_symlink)"));
                continue;
            }
            let ft = sym_meta.expect("checked").file_type();
            if ft.is_dir() {
                continue;
            }
            if !ft.is_file() {
                skipped_entries.push(rel);
                continue;
            }
            match fs::canonicalize(&full) {
                Ok(canon_file)
                    if is_within_root(&strip_verbatim_prefix(&canon_file), &canon_root) =>
                {
                    files.push(rel);
                }
                _ => {
                    symlink_escapes.push(rel.clone());
                    skipped_entries.push(rel);
                }
            }
        }

        let accounting = DenominatorAccounting {
            source: DENOMINATOR_SOURCE,
            scanned_file_count: files.len(),
            skipped_file_count: skipped_entries.len(),
            skipped_rule_count: 0,
            subprocess_exit_code: 0,
            headers_included: true,
            tests_and_gates_included: true,
        };
        Ok(GitUnionResult {
            repo_root: canon_root,
            files,
            accounting,
            symlink_escapes,
            skipped_entries,
        })
    }
}

fn run_ls_files(repo_root: &Path, args: &[&str]) -> Result<Vec<u8>, GitUnionError> {
    let mut cmd =
        GitExec::command(repo_root).map_err(|message| GitUnionError::SpawnFailed { message })?;
    let output = cmd
        .args(args)
        .output()
        .map_err(|e| GitUnionError::SpawnFailed {
            message: e.to_string(),
        })?;
    let exit_code = output.status.code().unwrap_or(-1);
    if !output.status.success() {
        return Err(GitUnionError::SubprocessFailed {
            command: format!("git {}", args.join(" ")),
            exit_code,
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }
    Ok(output.stdout)
}

fn scrub_git_env(cmd: &mut Command, git_bin: &Path) {
    for (k, _) in env::vars_os() {
        if k.to_string_lossy().to_ascii_uppercase().starts_with("GIT_") {
            cmd.env_remove(&k);
        }
    }
    cmd.env("PATH", trusted_path(git_bin));
}

fn trusted_path(git_bin: &Path) -> OsString {
    let mut dirs = Vec::new();
    if let Some(parent) = git_bin.parent() {
        dirs.push(strip_verbatim_prefix(parent));
    }
    #[cfg(windows)]
    if let Some(sys_root) = trusted_windows_system_root() {
        dirs.push(sys_root.join("System32"));
    }
    #[cfg(not(windows))]
    {
        dirs.push(PathBuf::from("/usr/bin"));
        dirs.push(PathBuf::from("/bin"));
    }
    env::join_paths(dirs).unwrap_or_default()
}

const fn null_device() -> &'static str {
    #[cfg(windows)]
    {
        "NUL"
    }
    #[cfg(not(windows))]
    {
        "/dev/null"
    }
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

#[cfg(windows)]
fn check_ancestors_no_symlinks(path: &Path, expect_file: bool) -> Result<(), String> {
    let comps: Vec<Component<'_>> = path.components().collect();
    if comps.iter().any(|c| matches!(c, Component::ParentDir)) {
        return Err("refusing parent traversal".to_string());
    }
    let last_normal = comps
        .iter()
        .rposition(|c| matches!(c, Component::Normal(_)));
    let mut cur = PathBuf::new();
    for (idx, comp) in comps.iter().enumerate() {
        match comp {
            Component::Prefix(_) | Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => unreachable!(),
            Component::Normal(seg) => {
                cur.push(seg);
                let is_last = Some(idx) == last_normal;
                let meta = fs::symlink_metadata(&cur).map_err(|e| e.to_string())?;
                if is_symlink_or_reparse(&meta) {
                    return Err("refusing symlink or reparse segment".to_string());
                }
                if !is_last && !meta.is_dir() {
                    return Err("invalid dir segment".to_string());
                }
                if is_last && expect_file && !meta.is_file() {
                    return Err("not a regular file".to_string());
                }
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
fn windows_drive_prefix(path: &Path) -> Option<String> {
    let b = path.to_str()?.as_bytes();
    (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
        .then(|| format!("{}:", (b[0] as char).to_ascii_uppercase()))
}

#[cfg(windows)]
fn trusted_windows_system_root() -> Option<PathBuf> {
    let is_valid = |root: &Path| {
        let exe = root.join("System32").join("whoami.exe");
        check_ancestors_no_symlinks(&exe, true).is_ok()
    };
    let default_root = PathBuf::from(r"C:\Windows");
    if is_valid(&default_root) {
        return Some(default_root);
    }
    let env_root = PathBuf::from(env::var_os("SystemRoot")?);
    let normals: Vec<_> = env_root
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s),
            _ => None,
        })
        .collect();
    if normals.len() == 1
        && normals[0].to_string_lossy().eq_ignore_ascii_case("Windows")
        && windows_drive_prefix(&env_root).is_some()
        && is_valid(&env_root)
    {
        Some(env_root)
    } else {
        None
    }
}

fn join_safe_rel(root: &Path, rel: &str) -> Option<PathBuf> {
    if rel.is_empty() || rel.contains('\0') || rel.starts_with('/') {
        return None;
    }
    let mut joined = root.to_path_buf();
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return None;
        }
        let mut comps = Path::new(seg).components();
        match (comps.next(), comps.next()) {
            (Some(Component::Normal(os)), None) => joined.push(os),
            _ => return None,
        }
    }
    Some(joined)
}

fn is_within_root(candidate: &Path, canon_root: &Path) -> bool {
    let cand_s = normalize_separators(candidate);
    let root_s = normalize_separators(canon_root);
    let root_trimmed = root_s.trim_end_matches('/');
    let (c_cmp, r_cmp) = if cfg!(windows) {
        (
            cand_s.to_ascii_lowercase(),
            root_trimmed.to_ascii_lowercase(),
        )
    } else {
        (cand_s, root_trimmed.to_string())
    };
    c_cmp == r_cmp
        || c_cmp
            .strip_prefix(&r_cmp)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn has_symlink_ancestor(canon_root: &Path, rel: &str) -> bool {
    let mut cur = canon_root.to_path_buf();
    let mut segs = rel.split('/').peekable();
    while let Some(seg) = segs.next() {
        if segs.peek().is_none() {
            break;
        }
        cur.push(seg);
        if fs::symlink_metadata(&cur).is_ok_and(|m| is_symlink_or_reparse(&m)) {
            return true;
        }
    }
    false
}

fn classify_symlink(
    rel: &str,
    canon_target: io::Result<PathBuf>,
    canon_root: &Path,
    symlink_escapes: &mut Vec<String>,
    skipped_entries: &mut Vec<String>,
) {
    let escaped = match canon_target {
        Ok(target) => !is_within_root(&strip_verbatim_prefix(&target), canon_root),
        Err(_) => true,
    };
    if escaped {
        symlink_escapes.push(rel.to_string());
        skipped_entries.push(rel.to_string());
    } else {
        skipped_entries.push(format!("{rel} (in_repo_symlink)"));
    }
}
