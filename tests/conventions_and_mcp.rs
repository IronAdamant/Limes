//! Integration tests for all 4 Shared Standalone Conventions and strictly
//! read-only `limes-mcp` JSON-RPC 2.0 protocol enforcement.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use limes::cli::CliRunner;
use limes::mcp::LimesMcpHandler;
use limes::ready::ReadyProbe;
use limes::velum::compact::DEFAULT_MAX_BYTES;
use limes::velum::crypto::id_hex;
use limes::velum::json::JsonValue;
use limes::velum::mcp::{handle_jsonrpc_line, Access};

struct TempRepo(PathBuf);

impl TempRepo {
    fn new(tag: &str) -> Self {
        let dir = env::temp_dir().join(format!("limes-conv-{tag}-{}", id_hex(6)));
        fs::create_dir_all(&dir).expect("mkdir");
        run_git(&dir, &["init", "-q"]);
        run_git(&dir, &["config", "user.email", "test@limes.local"]);
        run_git(&dir, &["config", "user.name", "Limes Test"]);
        Self(dir)
    }

    fn write(&self, rel: &str, content: &str) {
        let full = self.0.join(rel);
        if let Some(p) = full.parent() {
            fs::create_dir_all(p).expect("mkdir parent");
        }
        fs::write(&full, content).expect("write");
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
    assert!(Command::new("git")
        .args(args)
        .current_dir(dir)
        .status()
        .expect("git")
        .success());
}

#[test]
fn convention_1_hard_refuses_home_and_filesystem_roots() {
    let home = env::var("USERPROFILE")
        .or_else(|_| env::var("HOME"))
        .unwrap_or_else(|_| "/home/alice".to_string());

    let cli_home = CliRunner::run(&[
        "ready".into(),
        "--json".into(),
        "--project-root".into(),
        home.clone(),
    ]);
    assert_eq!(cli_home.exit_code, 1);
    assert!(cli_home.stderr.contains("refusing home directory"));

    let fs_root = if cfg!(windows) { r"C:\" } else { "/" };
    let cli_root = CliRunner::run(&["scan".into(), "--project-root".into(), fs_root.into()]);
    assert_eq!(cli_root.exit_code, 1);
    assert!(cli_root.stderr.contains("refusing filesystem root"));

    // Regression: `limes diff --wait-ms 0` must still refuse $HOME and fs roots.
    let diff_home = CliRunner::run(&[
        "diff".into(),
        "--wait-ms".into(),
        "0".into(),
        "--project-root".into(),
        home.clone(),
    ]);
    assert_eq!(diff_home.exit_code, 1);
    assert!(diff_home.stderr.contains("refusing home directory"));

    let diff_root = CliRunner::run(&[
        "diff".into(),
        "--wait-ms".into(),
        "0".into(),
        "--project-root".into(),
        fs_root.into(),
    ]);
    assert_eq!(diff_root.exit_code, 1);
    assert!(diff_root.stderr.contains("refusing filesystem root"));

    // MCP also refuses $HOME with policy_denied.
    let req = JsonValue::object(vec![
        ("jsonrpc", JsonValue::Str("2.0".into())),
        ("id", JsonValue::Int(1)),
        ("method", JsonValue::Str("tools/call".into())),
        (
            "params",
            JsonValue::object(vec![
                ("name", JsonValue::Str("limes_ready".into())),
                (
                    "arguments",
                    JsonValue::object(vec![("project_root", JsonValue::Str(home))]),
                ),
            ]),
        ),
    ]);
    let resp = handle_jsonrpc_line(&LimesMcpHandler, Access::ReadOnly, &req.to_json_string())
        .expect("rpc response");
    assert!(
        resp.contains("policy_denied"),
        "expected policy_denied: {resp}"
    );
}

#[test]
fn convention_2_compact_default_bounds_output_and_verbose_emits_all() {
    let repo = TempRepo::new("compact");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"big\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    let mut big_src = String::new();
    for i in 0..45 {
        big_src.push_str(&format!(
            "pub fn f_{i}() -> u32 {{\n    // SAFETY: fixture {i}\n    unsafe {{ {i} }}\n}}\n"
        ));
    }
    repo.write("src/lib.rs", &big_src);
    repo.commit_all("many axioms");

    let root_s = repo.0.to_string_lossy().into_owned();
    let compact = CliRunner::run(&[
        "scan".into(),
        "--json".into(),
        "--project-root".into(),
        root_s.clone(),
    ]);
    assert_eq!(compact.exit_code, 0);
    let trimmed = compact.stdout.trim();
    assert!(
        trimmed.len() <= DEFAULT_MAX_BYTES,
        "compact output {} bytes exceeded {} bytes",
        trimmed.len(),
        DEFAULT_MAX_BYTES
    );
    let parsed_c = JsonValue::parse(trimmed).expect("valid compact json");
    assert!(
        parsed_c
            .get("truncated_count")
            .and_then(JsonValue::as_u64)
            .unwrap_or(0)
            > 0,
        "expected truncated_count > 0"
    );
    assert!(parsed_c
        .get("verbose_hint")
        .and_then(JsonValue::as_str)
        .is_some());

    let verbose = CliRunner::run(&[
        "scan".into(),
        "--json".into(),
        "--verbose".into(),
        "--project-root".into(),
        root_s,
    ]);
    assert_eq!(verbose.exit_code, 0);
    let parsed_v = JsonValue::parse(verbose.stdout.trim()).expect("valid verbose json");
    assert_eq!(
        parsed_v
            .get("axioms")
            .and_then(JsonValue::as_array)
            .map(|a| a.len()),
        Some(45)
    );
    assert_eq!(
        parsed_v.get("truncated_count").and_then(JsonValue::as_u64),
        Some(0)
    );
}

#[test]
fn convention_3_and_4_five_state_health_warm_and_bounded_wait_ms() {
    let repo = TempRepo::new("health");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"clean\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write("src/lib.rs", "pub fn pure_fn() -> u32 { 7 }\n");
    repo.commit_all("clean");
    let root_s = repo.0.to_string_lossy().into_owned();

    // 1. Before warm -> UNINDEXED
    let r1 = CliRunner::run(&[
        "ready".into(),
        "--json".into(),
        "--project-root".into(),
        root_s.clone(),
    ]);
    assert_eq!(r1.exit_code, 0);
    let j1 = JsonValue::parse(r1.stdout.trim()).expect("j1");
    assert_eq!(
        j1.get("health").and_then(JsonValue::as_str),
        Some("UNINDEXED")
    );
    assert_eq!(j1.get("ready").and_then(JsonValue::as_bool), Some(false));
    let ledger = j1
        .get("tool_ledger")
        .and_then(JsonValue::as_array)
        .expect("tool_ledger");
    assert!(ledger
        .iter()
        .any(|e| e.get("tool").and_then(JsonValue::as_str) == Some("git")));
    assert!(ledger
        .iter()
        .any(|e| e.get("tool").and_then(JsonValue::as_str) == Some("cargo-expand")));

    // 2. Active warming.lock -> INDEXING
    fs::create_dir_all(repo.0.join(".limes")).expect("mkdir .limes");
    fs::write(repo.0.join(".limes/warming.lock"), "pid=1\n").expect("lock");
    let r_idx = CliRunner::run(&[
        "ready".into(),
        "--json".into(),
        "--project-root".into(),
        root_s.clone(),
    ]);
    assert_eq!(r_idx.exit_code, 0);
    let j_idx = JsonValue::parse(r_idx.stdout.trim()).expect("j_idx");
    assert_eq!(
        j_idx.get("health").and_then(JsonValue::as_str),
        Some("INDEXING")
    );
    let _ = fs::remove_file(repo.0.join(".limes/warming.lock"));

    // 3. After warm on 0-axiom repo -> READY_EMPTY
    let w1 = CliRunner::run(&[
        "warm".into(),
        "--json".into(),
        "--project-root".into(),
        root_s.clone(),
    ]);
    assert_eq!(w1.exit_code, 0);
    let jw1 = JsonValue::parse(w1.stdout.trim()).expect("jw1");
    assert_eq!(
        jw1.get("health").and_then(JsonValue::as_str),
        Some("READY_EMPTY")
    );
    assert_eq!(jw1.get("ready").and_then(JsonValue::as_bool), Some(true));

    // 4. Add an axiom and re-warm -> READY
    repo.write(
        "src/lib.rs",
        "pub fn pure_fn() -> u32 { // SAFETY: ok\n unsafe { 7 } }\n",
    );
    let w2 = CliRunner::run(&[
        "warm".into(),
        "--json".into(),
        "--project-root".into(),
        root_s.clone(),
    ]);
    assert_eq!(w2.exit_code, 0);
    let jw2 = JsonValue::parse(w2.stdout.trim()).expect("jw2");
    assert_eq!(jw2.get("health").and_then(JsonValue::as_str), Some("READY"));
    assert_eq!(jw2.get("ready").and_then(JsonValue::as_bool), Some(true));

    // 5. Corrupt cache -> ERROR (exit 1)
    fs::write(repo.0.join(".limes/snapshot.json"), "{broken").expect("corrupt");
    let r_err = CliRunner::run(&[
        "ready".into(),
        "--json".into(),
        "--project-root".into(),
        root_s.clone(),
    ]);
    assert_eq!(r_err.exit_code, 1);
    let j_err = JsonValue::parse(r_err.stdout.trim()).expect("j_err");
    assert_eq!(
        j_err.get("health").and_then(JsonValue::as_str),
        Some("ERROR")
    );

    // 6. Bounded wait_ms=0 returns non-error indexing progress envelope
    let wait0 = CliRunner::run(&[
        "scan".into(),
        "--json".into(),
        "--wait-ms".into(),
        "0".into(),
        "--project-root".into(),
        root_s,
    ]);
    assert_eq!(wait0.exit_code, 0);
    let jw0 = JsonValue::parse(wait0.stdout.trim()).expect("jw0");
    assert_eq!(
        jw0.get("status").and_then(JsonValue::as_str),
        Some("indexing")
    );
    assert_eq!(
        jw0.get("health").and_then(JsonValue::as_str),
        Some("INDEXING")
    );
}

#[test]
fn mcp_server_is_strictly_read_only_and_fences_outputs() {
    let repo = TempRepo::new("mcp");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"mcpdemo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write(
        "Cargo.lock",
        "version = 4\n\n[[package]]\nname = \"mcpdemo\"\nversion = \"0.1.0\"\n",
    );
    repo.write(
        "src/lib.rs",
        "pub fn api() -> u32 {\n    // SAFETY: literal\n    unsafe { 9 }\n}\n",
    );
    repo.commit_all("init");
    let root_s = repo.0.to_string_lossy().into_owned();

    // tools/list under Access::ReadOnly returns all 5 tools.
    let list_resp = handle_jsonrpc_line(
        &LimesMcpHandler,
        Access::ReadOnly,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
    )
    .expect("tools/list");
    for tool in [
        "limes_ready",
        "limes_scan",
        "limes_diff",
        "limes_taint",
        "limes_audit_deps",
    ] {
        assert!(
            list_resp.contains(tool),
            "missing tool {tool} in {list_resp}"
        );
    }

    // Call limes_scan, limes_audit_deps, limes_taint, limes_diff via JSON-RPC.
    let call = |id: i64, name: &str, mut args: Vec<(&str, JsonValue)>| -> String {
        args.push(("project_root", JsonValue::Str(root_s.clone())));
        let req = JsonValue::object(vec![
            ("jsonrpc", JsonValue::Str("2.0".into())),
            ("id", JsonValue::Int(id)),
            ("method", JsonValue::Str("tools/call".into())),
            (
                "params",
                JsonValue::object(vec![
                    ("name", JsonValue::Str(name.into())),
                    ("arguments", JsonValue::object(args)),
                ]),
            ),
        ]);
        handle_jsonrpc_line(&LimesMcpHandler, Access::ReadOnly, &req.to_json_string())
            .expect("call response")
    };

    let scan_r = call(2, "limes_scan", vec![]);
    assert!(scan_r.contains("<stored-data>"), "output must be fenced");
    assert!(scan_r.contains("unsafe_block"));

    let deps_r = call(3, "limes_audit_deps", vec![]);
    assert!(deps_r.contains("mcpdemo"));

    let taint_r = call(
        4,
        "limes_taint",
        vec![("symbol", JsonValue::Str("crate::api".into()))],
    );
    assert!(taint_r.contains("forward_symbol"));
    assert!(taint_r.contains("TCB-001"));

    let diff_r = call(5, "limes_diff", vec![]);
    assert!(diff_r.contains("ratchet_passed"));
}

#[test]
fn empty_denominator_fails_closed_on_mcp_and_taint_and_panics_are_not_masked() {
    let repo = TempRepo::new("empty-rs");
    repo.write("README.md", "no rust source files here\n");
    repo.commit_all("no rs");
    let root_s = repo.0.to_string_lossy().into_owned();

    // CLI taint must fail closed on 0 .rs files (Law G4 empty_denominator).
    let cli_taint = CliRunner::run(&[
        "taint".into(),
        "--symbol".into(),
        "crate::missing".into(),
        "--project-root".into(),
        root_s.clone(),
    ]);
    assert_eq!(cli_taint.exit_code, 1);
    assert!(
        cli_taint.stderr.contains("empty_denominator"),
        "{}",
        cli_taint.stderr
    );

    // MCP limes_scan (JSON and Markdown) and limes_taint must return isError: true.
    let call_mcp = |id: i64, name: &str, mut args: Vec<(&str, JsonValue)>| -> String {
        args.push(("project_root", JsonValue::Str(root_s.clone())));
        let req = JsonValue::object(vec![
            ("jsonrpc", JsonValue::Str("2.0".into())),
            ("id", JsonValue::Int(id)),
            ("method", JsonValue::Str("tools/call".into())),
            (
                "params",
                JsonValue::object(vec![
                    ("name", JsonValue::Str(name.into())),
                    ("arguments", JsonValue::object(args)),
                ]),
            ),
        ]);
        handle_jsonrpc_line(&LimesMcpHandler, Access::ReadOnly, &req.to_json_string())
            .expect("rpc resp")
    };

    for (id, fmt) in [(10, "json"), (11, "markdown")] {
        let resp = call_mcp(
            id,
            "limes_scan",
            vec![("format", JsonValue::Str(fmt.into()))],
        );
        assert!(
            resp.contains("\"isError\":true"),
            "expected isError on {fmt}: {resp}"
        );
        assert!(
            resp.contains("empty_denominator"),
            "expected empty_denominator: {resp}"
        );
    }

    let taint_resp = call_mcp(
        12,
        "limes_taint",
        vec![("symbol", JsonValue::Str("crate::x".into()))],
    );
    assert!(taint_resp.contains("\"isError\":true"), "{taint_resp}");
    assert!(taint_resp.contains("empty_denominator"), "{taint_resp}");

    // Worker panic in ReadyProbe::run_bounded must return Err, never Ok(Err(indexing)).
    let panic_res = ReadyProbe::run_bounded(2_000, "panic-test", || -> usize {
        panic!("simulated worker crash");
    });
    assert!(
        panic_res.is_err(),
        "worker panic must not be masked as indexing"
    );
}
