//! Meta-Adversarial Review #1 regressions for Limes:
//! - MR1-4: True OS account home (USERPROFILE/HOME/SystemRoot spoofing) + full
//!   ancestor symlink/NTFS-junction rejection from home to `allowed_signers`.
//! - MR1-6: Ephemeral `GIT_OBJECT_DIRECTORY` + `GIT_ALTERNATE_OBJECT_DIRECTORIES`
//!   so read-only `limes scan`, `limes diff`, and MCP `limes_scan` NEVER write
//!   to `.git/objects/`.
//! - MR1-8: `limes-mcp` `-h`/`--help`, `-V`/`--version`, and unknown-arg rejection.
//! - MR1-13: 9-level nested `#[cfg_attr]` fails CLOSED (emits `attr_depth_exceeded`,
//!   fails `limes diff --ratchet`, and refuses `formally_verified`).

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use limes::allowlist::SIGILLUM_NAMESPACE;
use limes::allowlist_sig::AllowlistSigVerifier;
use limes::axiom_scan::AxiomScanner;
use limes::cli::CliRunner;
use limes::mcp::LimesMcpHandler;
use limes::report::LedgerReporter;
use limes::taint_graph::TaintGraph;
use limes::velum::crypto::id_hex;
use limes::velum::json::JsonValue;
use limes::velum::mcp::{handle_jsonrpc_line, Access};
use limes::velum::stamp::{hash, Scheme};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = env::temp_dir().join(format!("limes-mr1-{tag}-{}", id_hex(6)));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn init_git_repo(dir: &Path) {
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "mr1@limes.local"][..],
        &["config", "user.name", "Limes MR1"][..],
    ] {
        run_git(dir, args);
    }
}

fn commit_all(dir: &Path, msg: &str) {
    run_git(dir, &["add", "-A"]);
    run_git(
        dir,
        &[
            "-c",
            "gc.auto=0",
            "-c",
            "maintenance.auto=false",
            "commit",
            "-q",
            "-m",
            msg,
        ],
    );
}

fn run_git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Limes MR1")
        .env("GIT_AUTHOR_EMAIL", "mr1@limes.local")
        .env("GIT_COMMITTER_NAME", "Limes MR1")
        .env("GIT_COMMITTER_EMAIL", "mr1@limes.local")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(out.status.success(), "git {:?} failed", args);
}

fn make_dir_link(target: &Path, link: &Path) -> bool {
    #[cfg(windows)]
    {
        Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &link.to_string_lossy(),
                &target.to_string_lossy(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
}

fn make_file_link(target: &Path, link: &Path) -> bool {
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(target, link).is_ok()
            || Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    &link.to_string_lossy(),
                    &target.to_string_lossy(),
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
}

fn snapshot_tree_files(dir: &Path) -> BTreeSet<PathBuf> {
    let mut out = BTreeSet::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(rd) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.insert(p.strip_prefix(dir).unwrap_or(&p).to_path_buf());
            }
        }
    }
    out
}

#[test]
fn mr1_4_env_spoofing_cannot_bypass_allowlist_and_ancestors_reject_links() {
    let true_home = AllowlistSigVerifier::os_account_home_dir().expect("OS account home dir");
    assert!(true_home.is_absolute(), "{}", true_home.display());

    // 1. Subprocess USERPROFILE / HOME / SystemRoot spoofing attack.
    let sandbox = TempDir::new("mr1-4-spoof");
    let repo = sandbox.0.join("repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    init_git_repo(&repo);
    fs::write(repo.join("src/lib.rs"), "pub fn safe() -> u32 { 1 }\n").unwrap();
    commit_all(&repo, "base");

    let new_src =
        "pub fn safe() -> u32 {\n    // SAFETY: test fixture invariant\n    unsafe { 1 }\n}\n";
    fs::write(repo.join("src/lib.rs"), new_src).unwrap();
    let line_hash = hash(b"    unsafe { 1 }", Scheme::C1).unwrap();

    let fake_home = sandbox.0.join("fake_home");
    let fake_sigillum = fake_home.join(".config").join("sigillum");
    fs::create_dir_all(&fake_sigillum).unwrap();
    let key_path = sandbox.0.join("attacker_ed25519");
    let ssh_keygen = AllowlistSigVerifier::os_ssh_keygen_path().expect("OS ssh-keygen");
    let gen = Command::new(&ssh_keygen)
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&key_path)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(gen.status.success(), "ssh-keygen keygen failed");
    let pub_key = fs::read_to_string(key_path.with_extension("pub")).unwrap();
    fs::write(
        fake_sigillum.join("allowed_signers"),
        format!("attacker@local {}", pub_key.trim()),
    )
    .unwrap();

    fs::create_dir_all(repo.join(".sigillum")).unwrap();
    let allowlist_path = repo.join(".sigillum/allowlist.json");
    let allowlist_json = format!(
        "{{\"schema_version\":1,\"entries\":[{{\"id\":\"ALW-1\",\"ruleId\":\"unsafe_block\",\"path\":\"src/lib.rs\",\"symbol\":\"crate::safe\",\"line\":3,\"lineSha256\":\"{line_hash}\",\"reason\":\"spoofed\"}}]}}\n"
    );
    fs::write(&allowlist_path, &allowlist_json).unwrap();
    let sign = Command::new(&ssh_keygen)
        .args(["-Y", "sign", "-f"])
        .arg(&key_path)
        .args(["-n", SIGILLUM_NAMESPACE])
        .arg(&allowlist_path)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(sign.status.success(), "ssh-keygen sign failed");

    let out = Command::new(env!("CARGO_BIN_EXE_limes"))
        .args(["diff", "--ratchet", "--project-root"])
        .arg(&repo)
        .arg("--json")
        .env("USERPROFILE", &fake_home)
        .env("HOME", &fake_home)
        .env("HOMEDRIVE", "Z:")
        .env("HOMEPATH", r"\fake")
        .env("SystemRoot", sandbox.0.join("fake_windows"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "spoofed USERPROFILE/HOME must NOT verify allowlist: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed = JsonValue::parse(&String::from_utf8_lossy(&out.stdout)).unwrap();
    assert_eq!(
        parsed.get("ratchet_passed").and_then(JsonValue::as_bool),
        Some(false)
    );
    assert_eq!(
        parsed.get("allowlist_status").and_then(JsonValue::as_str),
        Some("sig_invalid")
    );

    // 2. Full ancestor check: home itself, .config, .config/sigillum, and leaf allowed_signers.
    let real_home = sandbox.0.join("real_home");
    let real_sig_dir = real_home.join(".config").join("sigillum");
    fs::create_dir_all(&real_sig_dir).unwrap();
    fs::write(real_sig_dir.join("allowed_signers"), "ok\n").unwrap();
    assert!(AllowlistSigVerifier::resolve_allowed_signers_under_home(&real_home).is_ok());

    let home_link = sandbox.0.join("home_junction");
    assert!(make_dir_link(&real_home, &home_link));
    let err_home =
        AllowlistSigVerifier::resolve_allowed_signers_under_home(&home_link).unwrap_err();
    assert!(
        err_home.contains("symlink") || err_home.contains("reparse"),
        "{err_home}"
    );

    let cfg_host = sandbox.0.join("cfg_host");
    fs::create_dir_all(&cfg_host).unwrap();
    assert!(make_dir_link(
        &real_home.join(".config"),
        &cfg_host.join(".config")
    ));
    let err_cfg = AllowlistSigVerifier::resolve_allowed_signers_under_home(&cfg_host).unwrap_err();
    assert!(
        err_cfg.contains("symlink") || err_cfg.contains("reparse"),
        "{err_cfg}"
    );

    let sig_host = sandbox.0.join("sig_host");
    fs::create_dir_all(sig_host.join(".config")).unwrap();
    assert!(make_dir_link(
        &real_sig_dir,
        &sig_host.join(".config").join("sigillum")
    ));
    let err_sig = AllowlistSigVerifier::resolve_allowed_signers_under_home(&sig_host).unwrap_err();
    assert!(
        err_sig.contains("symlink") || err_sig.contains("reparse"),
        "{err_sig}"
    );

    let leaf_host = sandbox.0.join("leaf_host");
    let leaf_dir = leaf_host.join(".config").join("sigillum");
    fs::create_dir_all(&leaf_dir).unwrap();
    if make_file_link(
        &real_sig_dir.join("allowed_signers"),
        &leaf_dir.join("allowed_signers"),
    ) {
        let err_leaf =
            AllowlistSigVerifier::resolve_allowed_signers_under_home(&leaf_host).unwrap_err();
        assert!(
            err_leaf.contains("symlink") || err_leaf.contains("reparse"),
            "{err_leaf}"
        );
    }
}

#[test]
fn mr1_6_read_only_scans_diff_and_mcp_never_pollute_git_objects() {
    let repo = TempDir::new("mr1-6-git-objects");
    init_git_repo(&repo.0);
    fs::create_dir_all(repo.0.join("src")).unwrap();
    fs::write(repo.0.join("src/lib.rs"), "pub fn base() -> u32 { 1 }\n").unwrap();
    commit_all(&repo.0, "base");

    // Add untracked file + dirty edit so unisolated `git add -A` would write loose objects.
    fs::write(
        repo.0.join("src/untracked_extra.rs"),
        "pub fn extra(a: u32) -> u32 { a + 7 }\n",
    )
    .unwrap();
    fs::write(repo.0.join("src/lib.rs"), "pub fn base() -> u32 { 2 }\n").unwrap();

    let objects_dir = repo.0.join(".git").join("objects");
    let index_path = repo.0.join(".git").join("index");
    let before_objects = snapshot_tree_files(&objects_dir);
    let before_index = fs::read(&index_path).unwrap();

    let prov = LedgerReporter::stamp_provenance(&repo.0);
    assert_eq!(prov.git_tree.len(), 40);
    assert_ne!(prov.git_tree, "0000000000000000000000000000000000000000");

    let root_s = repo.0.to_string_lossy().into_owned();
    let scan_out = CliRunner::run(&[
        "scan".into(),
        "--project-root".into(),
        root_s.clone(),
        "--json".into(),
    ]);
    assert_eq!(scan_out.exit_code, 0, "stderr={}", scan_out.stderr);

    let diff_out = CliRunner::run(&[
        "diff".into(),
        "--project-root".into(),
        root_s.clone(),
        "--json".into(),
    ]);
    assert_eq!(diff_out.exit_code, 0, "stderr={}", diff_out.stderr);

    let mcp_req = JsonValue::object(vec![
        ("jsonrpc", JsonValue::Str("2.0".into())),
        ("id", JsonValue::Int(1)),
        ("method", JsonValue::Str("tools/call".into())),
        (
            "params",
            JsonValue::object(vec![
                ("name", JsonValue::Str("limes_scan".into())),
                (
                    "arguments",
                    JsonValue::object(vec![("project_root", JsonValue::Str(root_s))]),
                ),
            ]),
        ),
    ])
    .to_json_string();
    let mcp_resp = handle_jsonrpc_line(&LimesMcpHandler, Access::ReadOnly, &mcp_req).unwrap();
    assert!(mcp_resp.contains("\"result\""), "mcp_resp={mcp_resp}");

    let after_objects = snapshot_tree_files(&objects_dir);
    let after_index = fs::read(&index_path).unwrap();
    assert_eq!(
        before_objects, after_objects,
        "read-only limes scan/diff/limes_scan MUST NOT write into .git/objects/"
    );
    assert_eq!(
        before_index, after_index,
        ".git/index must remain untouched"
    );
}

#[test]
fn mr1_8_limes_mcp_handles_help_version_and_unknown_args() {
    let bin = env!("CARGO_BIN_EXE_limes-mcp");
    for flag in ["-h", "--help"] {
        let out = Command::new(bin)
            .arg(flag)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "flag={flag}");
        assert!(String::from_utf8_lossy(&out.stdout).contains("limes-mcp"));
    }
    for flag in ["-V", "--version"] {
        let out = Command::new(bin)
            .arg(flag)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "flag={flag}");
        assert!(String::from_utf8_lossy(&out.stdout)
            .trim()
            .starts_with("limes-mcp "));
    }
    let bad = Command::new(bin)
        .arg("--definitely-unknown-flag")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&bad.stderr).trim().is_empty());
}

#[test]
fn mr1_13_deep_cfg_attr_nesting_fails_closed_in_scan_ratchet_and_taint() {
    let deep_src = "\
#[cfg_attr(all(), cfg_attr(all(), cfg_attr(all(), cfg_attr(all(), cfg_attr(all(), cfg_attr(all(), cfg_attr(all(), cfg_attr(all(), cfg_attr(all(), no_mangle)))))))))]
pub fn smuggled() {}
";
    let axioms = AxiomScanner::scan_source("src/lib.rs", deep_src);
    assert!(
        axioms.iter().any(|a| {
            a.kind == "attr_depth_exceeded"
                && a.primitive.as_deref() == Some("cfg_attr_depth_exceeded")
                && a.enclosing_fn == "crate::smuggled"
        }),
        "9-deep cfg_attr MUST fail closed with attr_depth_exceeded, got: {axioms:?}"
    );

    // Also verify TaintGraph refuses formally_verified on >8-deep cfg_attr.
    let deep_ver = "\
#[cfg_attr(all(), cfg_attr(all(), cfg_attr(all(), cfg_attr(all(), cfg_attr(all(), cfg_attr(all(), cfg_attr(all(), cfg_attr(all(), cfg_attr(all(), kani::proof)))))))))]
pub fn claimed_verified() {}
";
    let mut sources = std::collections::BTreeMap::new();
    sources.insert("src/lib.rs".to_string(), deep_ver.to_string());
    let ver_axioms = AxiomScanner::scan_source("src/lib.rs", deep_ver);
    let graph = TaintGraph::build(&sources, &ver_axioms);
    let node = graph.nodes().get("crate::claimed_verified").unwrap();
    assert!(
        !node.formally_verified,
        "9-deep cfg_attr must never mark function formally_verified"
    );

    // End-to-end CLI scan & ratchet must fail closed (exit 1, ratchet_passed=false).
    let repo = TempDir::new("mr1-13-deep-cfg-attr");
    init_git_repo(&repo.0);
    fs::create_dir_all(repo.0.join("src")).unwrap();
    fs::write(repo.0.join("src/lib.rs"), "pub fn clean() -> u32 { 1 }\n").unwrap();
    commit_all(&repo.0, "base");

    fs::write(repo.0.join("src/lib.rs"), deep_src).unwrap();
    let root_s = repo.0.to_string_lossy().into_owned();

    let scan = CliRunner::run(&[
        "scan".into(),
        "--project-root".into(),
        root_s.clone(),
        "--wait-ms".into(),
        "18446744073709551615".into(),
        "--json".into(),
    ]);
    assert_eq!(scan.exit_code, 0, "stderr={}", scan.stderr);
    let scan_val = JsonValue::parse(&scan.stdout).unwrap();
    assert!(
        scan_val
            .get("summary")
            .and_then(|s| s.get("total_axioms"))
            .and_then(JsonValue::as_i64)
            .unwrap_or(0)
            >= 1,
        "scan={}",
        scan.stdout
    );

    let diff = CliRunner::run(&[
        "diff".into(),
        "--ratchet".into(),
        "--project-root".into(),
        root_s,
        "--json".into(),
    ]);
    assert_eq!(
        diff.exit_code, 1,
        "9-deep cfg_attr must fail limes diff --ratchet: stdout={}",
        diff.stdout
    );
    let diff_val = JsonValue::parse(&diff.stdout).unwrap();
    assert_eq!(
        diff_val.get("ratchet_passed").and_then(JsonValue::as_bool),
        Some(false)
    );
}
