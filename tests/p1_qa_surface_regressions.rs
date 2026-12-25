//! Pass #1 Adversarial QA regressions for Limes MCP, allowlist, Windows
//! `cargo-expand.cmd` spaces, `.limes/` `git_tree`, atomic snapshot, and BOM
//! `Cargo.toml` defects (4, 5, 8, 9).

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use limes::allowlist::{SigillumAllowlist, SIGILLUM_NAMESPACE};
use limes::axiom_scan::AxiomScanner;
use limes::cli::CliRunner;
use limes::dep_audit::DependencyAuditor;
use limes::mcp::LimesMcpHandler;
use limes::ratchet::TcbRatchet;
use limes::velum::crypto::id_hex;
use limes::velum::json::JsonValue;
use limes::velum::mcp::{handle_jsonrpc_line, Access};

struct TempRepo(PathBuf);

impl TempRepo {
    fn new(tag: &str) -> Self {
        let dir = env::temp_dir().join(format!("limes-qa-surf-{tag}-{}", id_hex(6)));
        fs::create_dir_all(&dir).unwrap();
        run_git(&dir, &["init", "-q"]);
        run_git(&dir, &["config", "user.email", "qa@limes.local"]);
        run_git(&dir, &["config", "user.name", "Limes QA"]);
        Self(dir)
    }

    fn write(&self, rel: &str, content: &str) {
        let full = self.0.join(rel);
        if let Some(p) = full.parent() {
            fs::create_dir_all(p).unwrap();
        }
        fs::write(&full, content).unwrap();
    }

    fn commit_all(&self, msg: &str) {
        run_git(&self.0, &["add", "-A"]);
        run_git(&self.0, &["commit", "-q", "-m", msg]);
    }
}

impl Drop for TempRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Limes QA")
        .env("GIT_AUTHOR_EMAIL", "qa@limes.local")
        .env("GIT_COMMITTER_NAME", "Limes QA")
        .env("GIT_COMMITTER_EMAIL", "qa@limes.local")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(out.status.success(), "git {:?} failed", args);
}

fn make_file_symlink(target: &Path, link: &Path) -> bool {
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
                .status()
                .is_ok_and(|s| s.success())
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
}

#[test]
fn p0_4_and_p1_8a_mcp_rejects_blank_or_wrong_typed_args() {
    let repo = TempRepo::new("mcp-args");
    repo.write("src/lib.rs", "pub fn ok() -> u32 { 1 }\n");
    repo.commit_all("base");
    let root_s = repo.0.to_string_lossy().into_owned();

    let bad_calls: Vec<(&str, Vec<(&str, JsonValue)>)> = vec![
        (
            "limes_ready",
            vec![("project_root", JsonValue::Str("".into()))],
        ),
        (
            "limes_ready",
            vec![("project_root", JsonValue::Str("   ".into()))],
        ),
        ("limes_scan", vec![("project_root", JsonValue::Int(12345))]),
        ("limes_scan", vec![("project_root", JsonValue::Bool(true))]),
        (
            "limes_diff",
            vec![
                ("project_root", JsonValue::Str(root_s.clone())),
                ("ratchet", JsonValue::Str("true".into())),
                ("base", JsonValue::Int(123)),
            ],
        ),
        (
            "limes_diff",
            vec![
                ("project_root", JsonValue::Str(root_s)),
                ("wait_ms", JsonValue::Int(-10)),
            ],
        ),
    ];
    for (idx, (tool, args)) in bad_calls.into_iter().enumerate() {
        let req = JsonValue::object(vec![
            ("jsonrpc", JsonValue::Str("2.0".into())),
            ("id", JsonValue::Int(50 + idx as i64)),
            ("method", JsonValue::Str("tools/call".into())),
            (
                "params",
                JsonValue::object(vec![
                    ("name", JsonValue::Str(tool.into())),
                    ("arguments", JsonValue::object(args)),
                ]),
            ),
        ]);
        let resp =
            handle_jsonrpc_line(&LimesMcpHandler, Access::ReadOnly, &req.to_json_string()).unwrap();
        assert!(
            resp.contains("\"isError\":true") && resp.contains("invalid_params"),
            "case #{idx} ({tool}) must fail invalid_params: {resp}"
        );
    }
}

#[test]
fn p1_5_allowlist_enforces_rule_symbol_staged_index_and_no_symlink_signers() {
    let Some(ssh_keygen) = SigillumAllowlist::os_ssh_keygen_path() else {
        return;
    };
    let repo = TempRepo::new("alw-hardening");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"alw\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write("src/lib.rs", "pub fn f(x: u32) -> f32 { x as f32 }\n");
    repo.commit_all("base");

    repo.write(
        "src/lib.rs",
        "pub fn f(x: u32) -> f32 {\n    // SAFETY: test\n    unsafe { kani::assume(x < 10); std::mem::transmute(x) }\n}\n",
    );
    let scan = AxiomScanner::new(false, false)
        .scan_workspace(&repo.0)
        .unwrap();
    let u_ax = scan
        .axioms
        .iter()
        .find(|a| a.kind == "unsafe_block")
        .unwrap();

    let key_dir = env::temp_dir().join(format!("limes-qa-keys-{}", id_hex(6)));
    fs::create_dir_all(&key_dir).unwrap();
    let key_path = key_dir.join("id_ed25519");
    assert!(Command::new(&ssh_keygen)
        .args([
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-f",
            key_path.to_str().unwrap()
        ])
        .status()
        .unwrap()
        .success());
    let pub_key = fs::read_to_string(key_dir.join("id_ed25519.pub")).unwrap();
    let signers = key_dir.join("allowed_signers");
    fs::write(&signers, format!("qa@limes.local {pub_key}")).unwrap();

    let sign_alw = |json_body: &str| {
        repo.write(".sigillum/allowlist.json", json_body);
        let _ = fs::remove_file(repo.0.join(".sigillum/allowlist.json.sig"));
        assert!(Command::new(&ssh_keygen)
            .args([
                "-Y",
                "sign",
                "-f",
                key_path.to_str().unwrap(),
                "-n",
                SIGILLUM_NAMESPACE,
                repo.0.join(".sigillum/allowlist.json").to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success());
    };

    sign_alw(&format!(
        r#"{{"schema_version":1,"entries":[{{"id":"A1","ruleId":"TOTALLY_FAKE_RULE","path":"src/lib.rs","symbol":"WRONG_SYMBOL","line":{},"lineSha256":"{}","reason":"fake"}}]}}"#,
        u_ax.line, u_ax.line_sha256
    ));
    let r = TcbRatchet {
        enforce_ratchet: true,
        ..TcbRatchet::default()
    };
    let bad_rule = r
        .evaluate_with_signers_for_test(&repo.0, Some(&signers))
        .unwrap();
    assert!(!bad_rule.ratchet_passed);
    assert_eq!(bad_rule.allowlist.status, "stale_entry");

    sign_alw(&format!(
        r#"{{"schema_version":1,"entries":[{{"id":"A1","ruleId":"tcb.unsafe","path":"src/lib.rs","symbol":"crate::f","line":{},"lineSha256":"{}","reason":"only unsafe"}}]}}"#,
        u_ax.line, u_ax.line_sha256
    ));
    let partial = r
        .evaluate_with_signers_for_test(&repo.0, Some(&signers))
        .unwrap();
    assert!(!partial.ratchet_passed);
    assert_eq!(partial.unapproved_growth, 2);

    let sym_signers = key_dir.join("sym_allowed_signers");
    assert!(make_file_symlink(&signers, &sym_signers));
    let sym_res = r
        .evaluate_with_signers_for_test(&repo.0, Some(&sym_signers))
        .unwrap();
    assert!(!sym_res.ratchet_passed);
    assert_eq!(sym_res.allowlist.status, "sig_invalid");

    repo.write(
        "src/lib.rs",
        "pub fn f(x: u32) -> f32 {\n    // SAFETY: ok\n    unsafe { x as f32 }\n}\n",
    );
    let scan2 = AxiomScanner::new(false, false)
        .scan_workspace(&repo.0)
        .unwrap();
    let ax2 = &scan2.axioms[0];
    sign_alw(&format!(
        r#"{{"schema_version":1,"entries":[{{"id":"A1","ruleId":"tcb.unsafe","path":"src/lib.rs","symbol":"crate::f","line":{},"lineSha256":"{}","reason":"staged ok"}}]}}"#,
        ax2.line, ax2.line_sha256
    ));
    run_git(&repo.0, &["add", "src/lib.rs"]);
    let r_staged = TcbRatchet {
        staged: true,
        enforce_ratchet: true,
        ..TcbRatchet::default()
    };
    let unstaged_alw = r_staged
        .evaluate_with_signers_for_test(&repo.0, Some(&signers))
        .unwrap();
    assert!(!unstaged_alw.ratchet_passed);
    assert_eq!(unstaged_alw.allowlist.status, "zero_entries");

    run_git(
        &repo.0,
        &[
            "add",
            ".sigillum/allowlist.json",
            ".sigillum/allowlist.json.sig",
        ],
    );
    let staged_ok = r_staged
        .evaluate_with_signers_for_test(&repo.0, Some(&signers))
        .unwrap();
    assert!(
        staged_ok.ratchet_passed,
        "reasons={:?}",
        staged_ok.failure_reasons
    );
    assert_eq!(staged_ok.allowlist.status, "verified");

    let _ = fs::remove_dir_all(&key_dir);
}

#[test]
fn p1_8b_cargo_expand_cmd_works_with_spaces_in_bin_and_repo_paths() {
    let base = env::temp_dir().join(format!("limes-exp-spaces-{}", id_hex(6)));
    let bin_dir = base.join("expand bin with spaces");
    let repo_dir = base.join("repo with spaces");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(repo_dir.join("src")).unwrap();
    run_git(&repo_dir, &["init", "-q"]);
    run_git(&repo_dir, &["config", "user.email", "qa@limes.local"]);
    run_git(&repo_dir, &["config", "user.name", "Limes QA"]);
    fs::write(
        repo_dir.join("Cargo.toml"),
        "[package]\nname = \"sp\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(repo_dir.join("src/lib.rs"), "pub fn clean() -> u32 { 1 }\n").unwrap();
    run_git(&repo_dir, &["add", "-A"]);
    run_git(&repo_dir, &["commit", "-q", "-m", "init"]);

    #[cfg(windows)]
    fs::write(
        bin_dir.join("cargo-expand.cmd"),
        "@echo off\r\necho pub fn gen() { unsafe { core::mem::transmute::^<u32, f32^>(0); } }\r\nexit /b 0\r\n",
    )
    .unwrap();
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        let p = bin_dir.join("cargo-expand");
        fs::write(
            &p,
            "#!/bin/sh\necho 'pub fn gen() { unsafe { core::mem::transmute::<u32, f32>(0); } }'\nexit 0\n",
        )
        .unwrap();
        let mut perms = fs::metadata(&p).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&p, perms).unwrap();
    }

    let orig_path = env::var_os("PATH").unwrap_or_default();
    let mut entries = vec![bin_dir];
    entries.extend(env::split_paths(&orig_path));
    let joined = env::join_paths(entries).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_limes"))
        .args([
            "scan",
            "--json",
            "--expand",
            "--verbose",
            "--project-root",
            repo_dir.to_str().unwrap(),
        ])
        .env("PATH", &joined)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("transmute"));
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn p2_9_limes_dir_excluded_from_git_tree_atomic_snapshot_and_bom_cargo_toml() {
    let repo = TempRepo::new("git-tree-bom");
    repo.write(
        "Cargo.toml",
        "\u{FEFF}[package]\nname = \"bom_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write(
        "Cargo.lock",
        "\u{FEFF}version = 4\n\n[[package]]\nname = \"bom_demo\"\nversion = \"0.1.0\"\n",
    );
    repo.write("src/lib.rs", "pub fn pure() -> u32 { 1 }\n");
    repo.commit_all("init");

    let audit = DependencyAuditor::new(false).audit(&repo.0).unwrap();
    assert_eq!(audit.workspace_crates, vec!["bom_demo"]);
    assert_eq!(audit.external_crates, 0);

    let root_s = repo.0.to_string_lossy().into_owned();
    let s1 = CliRunner::run(&[
        "scan".into(),
        "--json".into(),
        "--project-root".into(),
        root_s.clone(),
    ]);
    assert_eq!(s1.exit_code, 0);
    let t1 = JsonValue::parse(s1.stdout.trim())
        .unwrap()
        .get("git_tree")
        .and_then(JsonValue::as_str)
        .unwrap()
        .to_string();

    let w = CliRunner::run(&[
        "warm".into(),
        "--json".into(),
        "--project-root".into(),
        root_s.clone(),
    ]);
    assert_eq!(w.exit_code, 0);
    let snap = JsonValue::parse(&fs::read_to_string(repo.0.join(".limes/snapshot.json")).unwrap())
        .unwrap();
    let t_snap = snap
        .get("git_tree")
        .and_then(JsonValue::as_str)
        .unwrap()
        .to_string();

    let s2 = CliRunner::run(&[
        "scan".into(),
        "--json".into(),
        "--project-root".into(),
        root_s,
    ]);
    assert_eq!(s2.exit_code, 0);
    let t2 = JsonValue::parse(s2.stdout.trim())
        .unwrap()
        .get("git_tree")
        .and_then(JsonValue::as_str)
        .unwrap()
        .to_string();

    assert_eq!(
        t1, t_snap,
        "snapshot git_tree polluted by .limes/warming.lock"
    );
    assert_eq!(
        t1, t2,
        "post-warm scan git_tree polluted by .limes/snapshot.json"
    );
}
