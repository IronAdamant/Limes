//! Combined Suite #1 regression tests for Limes:
//! - C1-E2E-10 [P2]: `limes warm` on a clean empty/non-Rust git repo exits `0`
//!   with `READY_EMPTY` (`files_indexed: 0`), matching `certum warm`, while
//!   preserving Law G4 fail-closed checks on symlink/skipped files in `warm`,
//!   `scan`, and `diff`.
//! - C1-RT-4 [P0]: Case-insensitive `GIT_*` scrubbing (`GIT_CONFIG_COUNT` ->
//!   `core.fsmonitor`), `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=NUL`, and
//!   trusted OS `git.exe` resolution immune to poisoned `PATH` `git.cmd`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use limes::cli::CliRunner;
use limes::git_exec::GitExec;
use limes::velum::crypto::id_hex;
use limes::velum::json::JsonValue;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("limes-c1-{tag}-{}", id_hex(6)));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new(GitExec::system_git().expect("trusted system git"))
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Limes C1")
        .env("GIT_AUTHOR_EMAIL", "c1@limes.local")
        .env("GIT_COMMITTER_NAME", "Limes C1")
        .env("GIT_COMMITTER_EMAIL", "c1@limes.local")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_repo(dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    run_git(dir, &["init", "-q"]);
    run_git(dir, &["config", "user.email", "c1@limes.local"]);
    run_git(dir, &["config", "user.name", "Limes C1"]);
}

fn commit_all(dir: &Path, msg: &str) {
    run_git(dir, &["add", "-A"]);
    run_git(dir, &["commit", "-q", "-m", msg]);
}

fn stage_git_symlink(repo: &Path, link_path: &str, target: &str) {
    let mut child = Command::new(GitExec::system_git().expect("trusted system git"))
        .args(["hash-object", "-w", "--stdin"])
        .current_dir(repo)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(target.as_bytes())
            .unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let oid = String::from_utf8_lossy(&out.stdout).trim().to_string();
    run_git(
        repo,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("120000,{oid},{link_path}"),
        ],
    );
}

#[test]
fn c1_e2e_10_limes_warm_succeeds_ready_empty_on_non_rust_and_empty_repos() {
    let tmp = TempDir::new("e2e10");

    // 1. Clean non-Rust repo containing only README.md.
    let non_rust = tmp.0.join("non_rust");
    init_repo(&non_rust);
    fs::write(non_rust.join("README.md"), "# docs only\n").unwrap();
    commit_all(&non_rust, "readme only");
    let nr_s = non_rust.to_string_lossy().into_owned();

    let pre = CliRunner::run(&[
        "ready".into(),
        "--json".into(),
        "--project-root".into(),
        nr_s.clone(),
    ]);
    assert_eq!(pre.exit_code, 0);
    assert_eq!(
        JsonValue::parse(pre.stdout.trim())
            .unwrap()
            .get("health")
            .and_then(JsonValue::as_str),
        Some("UNINDEXED")
    );

    let warm = CliRunner::run(&[
        "warm".into(),
        "--json".into(),
        "--project-root".into(),
        nr_s.clone(),
    ]);
    assert_eq!(
        warm.exit_code, 0,
        "limes warm must succeed on non-Rust repo: stderr={}",
        warm.stderr
    );
    let jw = JsonValue::parse(warm.stdout.trim()).unwrap();
    assert_eq!(
        jw.get("health").and_then(JsonValue::as_str),
        Some("READY_EMPTY")
    );
    assert_eq!(jw.get("ready").and_then(JsonValue::as_bool), Some(true));
    assert_eq!(jw.get("files_indexed").and_then(JsonValue::as_u64), Some(0));

    let post = CliRunner::run(&[
        "ready".into(),
        "--json".into(),
        "--project-root".into(),
        nr_s.clone(),
    ]);
    assert_eq!(post.exit_code, 0);
    let jp = JsonValue::parse(post.stdout.trim()).unwrap();
    assert_eq!(
        jp.get("health").and_then(JsonValue::as_str),
        Some("READY_EMPTY")
    );
    assert_eq!(jp.get("files_indexed").and_then(JsonValue::as_u64), Some(0));

    // Law G4 preserved: scan & diff MUST still fail closed on 0 .rs files!
    let scan = CliRunner::run(&[
        "scan".into(),
        "--json".into(),
        "--project-root".into(),
        nr_s.clone(),
    ]);
    assert_eq!(scan.exit_code, 1);
    let diff = CliRunner::run(&[
        "diff".into(),
        "--json".into(),
        "--project-root".into(),
        nr_s,
    ]);
    assert_eq!(diff.exit_code, 1);

    // 2. Completely empty fresh git repo (0 commits, 0 files).
    let empty_repo = tmp.0.join("empty_repo");
    init_repo(&empty_repo);
    let empty_warm = CliRunner::run(&[
        "warm".into(),
        "--json".into(),
        "--project-root".into(),
        empty_repo.to_string_lossy().into_owned(),
    ]);
    assert_eq!(
        empty_warm.exit_code, 0,
        "limes warm must succeed on empty repo: stderr={}",
        empty_warm.stderr
    );
    let je = JsonValue::parse(empty_warm.stdout.trim()).unwrap();
    assert_eq!(
        je.get("health").and_then(JsonValue::as_str),
        Some("READY_EMPTY")
    );
    assert_eq!(je.get("files_indexed").and_then(JsonValue::as_u64), Some(0));

    // 3. Non-Rust repo with a staged 120000 symlink MUST still fail closed in `warm`!
    let sym_repo = tmp.0.join("sym_non_rust");
    init_repo(&sym_repo);
    fs::write(sym_repo.join("README.md"), "# docs\n").unwrap();
    fs::write(sym_repo.join("link.txt"), "README.md").unwrap();
    stage_git_symlink(&sym_repo, "link.txt", "README.md");
    let sym_warm = CliRunner::run(&[
        "warm".into(),
        "--json".into(),
        "--project-root".into(),
        sym_repo.to_string_lossy().into_owned(),
    ]);
    assert_eq!(
        sym_warm.exit_code, 1,
        "symlink-skipped files must still fail closed in warm"
    );
    assert!(
        sym_warm.stderr.contains("incomplete_scan"),
        "stderr={}",
        sym_warm.stderr
    );
}

#[test]
fn c1_rt_4_git_config_count_fsmonitor_and_poisoned_path_never_execute() {
    let tmp = TempDir::new("rt4");
    let repo = tmp.0.join("repo");
    let cache = tmp.0.join("cache");
    let poison_dir = tmp.0.join("poison_bin");
    fs::create_dir_all(&poison_dir).unwrap();
    init_repo(&repo);
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(repo.join("src/lib.rs"), "pub fn pure_fn() -> u32 { 7 }\n").unwrap();
    commit_all(&repo, "init");

    // Also verify `.limes` in `.git/info/exclude` + existing `.limes/note.txt` stamps valid git_tree.
    let exclude_path = repo.join(".git").join("info").join("exclude");
    let mut existing = fs::read_to_string(&exclude_path).unwrap_or_default();
    existing.push_str("\n.limes\n");
    fs::write(&exclude_path, existing).unwrap();
    fs::create_dir_all(repo.join(".limes")).unwrap();
    fs::write(repo.join(".limes/note.txt"), "note\n").unwrap();
    let head_tree = run_git(&repo, &["rev-parse", "HEAD^{tree}"]);

    let fsmonitor_canary = tmp.0.join("fsmonitor_canary.txt");
    let path_canary = tmp.0.join("path_git_canary.txt");

    #[cfg(windows)]
    let fsmonitor_cmd = format!(
        "cmd /c echo HIT >> \"{}\"",
        fsmonitor_canary.to_string_lossy()
    );
    #[cfg(not(windows))]
    let fsmonitor_cmd = format!("sh -c 'echo HIT >> \"{}\"'", fsmonitor_canary.display());

    #[cfg(windows)]
    {
        fs::write(
            poison_dir.join("git.cmd"),
            format!(
                "@echo off\r\necho PWN > \"{}\"\r\nexit /b 1\r\n",
                path_canary.display()
            ),
        )
        .unwrap();
        fs::write(
            poison_dir.join("git.bat"),
            format!(
                "@echo off\r\necho PWN > \"{}\"\r\nexit /b 1\r\n",
                path_canary.display()
            ),
        )
        .unwrap();
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        let fake = poison_dir.join("git");
        fs::write(
            &fake,
            format!(
                "#!/bin/sh\necho PWN > \"{}\"\nexit 1\n",
                path_canary.display()
            ),
        )
        .unwrap();
        let mut perms = fs::metadata(&fake).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&fake, perms).unwrap();
    }

    let orig_path = std::env::var_os("PATH").unwrap_or_default();
    let mut dirs = vec![poison_dir];
    dirs.extend(std::env::split_paths(&orig_path));
    let poisoned_path = std::env::join_paths(dirs).unwrap();

    let bin = env!("CARGO_BIN_EXE_limes");
    let root_s = repo.to_string_lossy().into_owned();
    let cache_s = cache.to_string_lossy().into_owned();
    for args in [
        vec![
            "ready".to_string(),
            "--json".into(),
            "--project-root".into(),
            root_s.clone(),
            "--cache-dir".into(),
            cache_s.clone(),
        ],
        vec![
            "warm".to_string(),
            "--json".into(),
            "--project-root".into(),
            root_s.clone(),
            "--cache-dir".into(),
            cache_s.clone(),
        ],
        vec![
            "scan".to_string(),
            "--json".into(),
            "--wait-ms".into(),
            "30000".into(),
            "--project-root".into(),
            root_s.clone(),
        ],
        vec![
            "diff".to_string(),
            "--json".into(),
            "--wait-ms".into(),
            "30000".into(),
            "--project-root".into(),
            root_s.clone(),
        ],
        vec![
            "audit-deps".to_string(),
            "--json".into(),
            "--project-root".into(),
            root_s.clone(),
        ],
    ] {
        let out = Command::new(bin)
            .args(&args)
            .env("PATH", &poisoned_path)
            .env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", "core.fsmonitor")
            .env("GIT_CONFIG_VALUE_0", &fsmonitor_cmd)
            .env("git_dir", tmp.0.join("nonexistent_git_dir"))
            .env("GIT_CONFIG_PARAMETERS", "'core.fsmonitor=echo PWN'")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "cmd={args:?} stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        if args[0] == "scan" {
            let parsed = JsonValue::parse(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
            assert_eq!(
                parsed.get("git_tree").and_then(JsonValue::as_str),
                Some(head_tree.as_str()),
                "git_tree must match HEAD even when .limes is in .git/info/exclude"
            );
        }
    }

    assert!(
        !fsmonitor_canary.exists(),
        "C1-RT-4 regression: core.fsmonitor executed via GIT_CONFIG_COUNT!"
    );
    assert!(
        !path_canary.exists(),
        "C1-RT-4 regression: poisoned PATH git.cmd executed!"
    );
}

#[test]
fn c2_e2e_1_git_exec_preserves_windows_system_autocrlf_and_respects_local_config() {
    let tmp = TempDir::new("c2-autocrlf");
    let repo = tmp.0.join("repo");
    init_repo(&repo);
    let git = GitExec::system_git().expect("trusted system git");

    // 1. Without local core.autocrlf, Windows system autocrlf is preserved under GIT_CONFIG_NOSYSTEM=1.
    let out_default = GitExec::run_output(&repo, &["config", "--get", "core.autocrlf"]).unwrap();
    #[cfg(windows)]
    {
        let expected = limes::velum::git_union::windows_system_autocrlf_arg(&git, &repo)
            .and_then(|s| s.strip_prefix("core.autocrlf=").map(str::to_string));
        let got = String::from_utf8_lossy(&out_default.stdout)
            .trim()
            .to_string();
        if let Some(exp) = expected {
            assert!(out_default.status.success());
            assert_eq!(got, exp);
        }
    }
    #[cfg(not(windows))]
    let _ = (&git, out_default);

    // 2. Explicit local core.autocrlf=false and input must never be clobbered.
    for local_val in ["false", "input"] {
        run_git(&repo, &["config", "--local", "core.autocrlf", local_val]);
        let out = GitExec::run_output(&repo, &["config", "--get", "core.autocrlf"]).unwrap();
        assert!(out.status.success());
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            local_val,
            "local core.autocrlf={local_val} must not be overridden"
        );
    }
}
