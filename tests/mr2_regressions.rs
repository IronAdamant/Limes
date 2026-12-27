//! Meta-Adversarial Review #2 regression tests for Limes:
//! - MR2-S-6 [P1]: `scan_to_json()` emits `"added_in_diff": 0` in `summary`, and both
//!   `scan_to_json()` and `diff_to_json()` align `"adsertio_pointer"` (and
//!   `adsertio_receipt.pointer`) cleanly with Adsertio's `limes:<receipt_path>` /
//!   `limes:<receipt_path>#strict` contract (never `limes:scan#<tree>` / `limes:diff#<tree>`).
//! - MR2-S-7 [P1]: All 19 shared suite tool-state dotdirs excluded from untracked `git_tree`.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use limes::cli::CliRunner;
use limes::git_exec::GitExec;
use limes::mcp::LimesMcpHandler;
use limes::report::LedgerReporter;
use limes::velum::crypto::id_hex;
use limes::velum::json::JsonValue;
use limes::velum::mcp::{handle_jsonrpc_line, Access};

const SUITE_DOTDIRS: &[&str] = &[
    ".adsertio",
    ".atlas",
    ".bilanx",
    ".certum",
    ".chisel",
    ".coordinationhub",
    ".fabrica",
    ".legatus",
    ".libellus",
    ".limes",
    ".mem-harness",
    ".praxis",
    ".probatio",
    ".relatum",
    ".sigillum",
    ".stele-context",
    ".trammel",
    ".vigil",
    ".wikifier",
];

struct TempRepo(PathBuf);

impl TempRepo {
    fn new(tag: &str) -> Self {
        let dir = env::temp_dir().join(format!("limes-mr2-{tag}-{}", id_hex(6)));
        fs::create_dir_all(&dir).unwrap();
        run_git(&dir, &["init", "-q"]);
        run_git(&dir, &["config", "user.email", "mr2@limes.local"]);
        run_git(&dir, &["config", "user.name", "Limes MR2"]);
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

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new(GitExec::system_git().expect("trusted system git"))
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn assert_valid_adsertio_limes_pointer(ptr: &str) {
    let rest = ptr
        .strip_prefix("limes:")
        .expect("pointer must start with limes:");
    let (path, sel) = match rest.split_once('#') {
        Some((p, s)) => (p, Some(s)),
        None => (rest, None),
    };
    assert!(
        matches!(sel, None | Some("strict")),
        "invalid Adsertio limes selector in {ptr:?}"
    );
    assert!(
        !path.is_empty()
            && !path.starts_with('/')
            && !path.contains('\\')
            && !path.contains(':')
            && !path
                .split('/')
                .any(|s| s.is_empty() || s == "." || s == ".."),
        "invalid repo-relative receipt path in {ptr:?}"
    );
}

#[test]
fn mr2_s_6_scan_emits_added_in_diff_zero_and_adsertio_compatible_pointers() {
    let repo = TempRepo::new("s6");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"mr2demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write(
        "src/lib.rs",
        "pub fn safe_add(a: u32, b: u32) -> u32 { a + b }\n",
    );
    repo.commit_all("init");

    // 1. CLI `limes scan --json --verbose` emits summary.added_in_diff == 0 and valid pointer.
    let scan_out = CliRunner::run(&[
        "scan".into(),
        "--json".into(),
        "--verbose".into(),
        "--project-root".into(),
        repo.0.to_string_lossy().into_owned(),
    ]);
    assert_eq!(scan_out.exit_code, 0, "stderr={}", scan_out.stderr);
    let scan_json = JsonValue::parse(scan_out.stdout.trim()).unwrap();
    assert_eq!(
        scan_json
            .get("summary")
            .and_then(|s| s.get("added_in_diff"))
            .and_then(JsonValue::as_i64),
        Some(0),
        "scan_to_json must emit summary.added_in_diff = 0"
    );
    let scan_ptr = scan_json
        .get("adsertio_pointer")
        .and_then(JsonValue::as_str)
        .expect("adsertio_pointer");
    assert_eq!(scan_ptr, "limes:.limes/scan.json");
    assert_valid_adsertio_limes_pointer(scan_ptr);

    // 2. Clean `limes diff --base HEAD --json --verbose` emits `#strict` pointer (zero additions).
    let diff_out = CliRunner::run(&[
        "diff".into(),
        "--base".into(),
        "HEAD".into(),
        "--json".into(),
        "--verbose".into(),
        "--project-root".into(),
        repo.0.to_string_lossy().into_owned(),
    ]);
    assert_eq!(diff_out.exit_code, 0, "stderr={}", diff_out.stderr);
    let diff_json = JsonValue::parse(diff_out.stdout.trim()).unwrap();
    let diff_ptr = diff_json
        .get("adsertio_pointer")
        .and_then(JsonValue::as_str)
        .expect("diff adsertio_pointer");
    assert_eq!(diff_ptr, "limes:.limes/diff.json#strict");
    assert_eq!(
        diff_json
            .get("adsertio_receipt")
            .and_then(|r| r.get("pointer"))
            .and_then(JsonValue::as_str),
        Some("limes:.limes/diff.json#strict")
    );
    assert_valid_adsertio_limes_pointer(diff_ptr);

    // 3. `limes diff --receipt <repo-relative>` stamps exact repo-relative POSIX path in pointer.
    let receipt_abs = repo.0.join("reports").join("limes-diff.json");
    fs::create_dir_all(receipt_abs.parent().unwrap()).unwrap();
    let rec_out = CliRunner::run(&[
        "diff".into(),
        "--base".into(),
        "HEAD".into(),
        "--json".into(),
        "--verbose".into(),
        "--receipt".into(),
        receipt_abs.to_string_lossy().into_owned(),
        "--project-root".into(),
        repo.0.to_string_lossy().into_owned(),
    ]);
    assert_eq!(rec_out.exit_code, 0, "stderr={}", rec_out.stderr);
    let disk_json = JsonValue::parse(&fs::read_to_string(&receipt_abs).unwrap()).unwrap();
    assert_eq!(
        disk_json
            .get("adsertio_pointer")
            .and_then(JsonValue::as_str),
        Some("limes:reports/limes-diff.json#strict")
    );
    assert_eq!(
        disk_json
            .get("adsertio_receipt")
            .and_then(|r| r.get("pointer"))
            .and_then(JsonValue::as_str),
        Some("limes:reports/limes-diff.json#strict")
    );

    // 4. Diff with added axiom emits non-strict `limes:<receipt_path>` (never `#<tree>`).
    repo.write(
        "src/lib.rs",
        "// SAFETY: pure demo\npub fn safe_add(a: u32, b: u32) -> u32 { unsafe { a + b } }\n",
    );
    let added_out = CliRunner::run(&[
        "diff".into(),
        "--base".into(),
        "HEAD".into(),
        "--json".into(),
        "--verbose".into(),
        "--project-root".into(),
        repo.0.to_string_lossy().into_owned(),
    ]);
    let added_json = JsonValue::parse(added_out.stdout.trim()).unwrap();
    let added_ptr = added_json
        .get("adsertio_pointer")
        .and_then(JsonValue::as_str)
        .expect("added adsertio_pointer");
    assert_eq!(added_ptr, "limes:.limes/diff.json");
    assert_valid_adsertio_limes_pointer(added_ptr);

    // 5. MCP `limes_scan` also emits `summary.added_in_diff: 0` and aligned `adsertio_pointer`.
    let req = JsonValue::object(vec![
        ("jsonrpc", JsonValue::Str("2.0".into())),
        ("id", JsonValue::Int(1)),
        ("method", JsonValue::Str("tools/call".into())),
        (
            "params",
            JsonValue::object(vec![
                ("name", JsonValue::Str("limes_scan".into())),
                (
                    "arguments",
                    JsonValue::object(vec![
                        (
                            "project_root",
                            JsonValue::Str(repo.0.to_string_lossy().into_owned()),
                        ),
                        ("verbose", JsonValue::Bool(true)),
                    ]),
                ),
            ]),
        ),
    ])
    .to_json_string();
    let resp = handle_jsonrpc_line(&LimesMcpHandler, Access::ReadOnly, &req).unwrap();
    assert!(resp.contains("\\\"added_in_diff\\\":0"), "resp={resp}");
    assert!(
        resp.contains("limes:.limes/scan.json"),
        "MCP scan must emit aligned adsertio_pointer: {resp}"
    );
}

#[test]
fn mr2_s_7_limes_excludes_all_19_suite_tool_state_dotdirs_from_git_tree() {
    let repo = TempRepo::new("s7");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"mr2s7\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write("src/lib.rs", "pub fn clean() -> u32 { 1 }\n");
    repo.write(".sigillum/spec-lock.manifest", "# sigillum-spec-lock-v1\n");
    repo.commit_all("init");
    let head_tree = run_git(&repo.0, &["rev-parse", "HEAD^{tree}"]);

    for d in SUITE_DOTDIRS {
        repo.write(&format!("{d}/state.json"), "{\"ok\":true}\n");
    }
    let prov = LedgerReporter::stamp_provenance(&repo.0);
    assert_eq!(
        prov.git_tree, head_tree,
        "untracked suite tool dotdirs must not pollute Limes git_tree"
    );
}

#[test]
fn cold_repo_readonly_and_absent_info_exclude_ignores_all_sibling_tool_stores() {
    let repo = TempRepo::new("cold-exclude");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"colddemo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write("src/lib.rs", "pub fn clean() -> u32 { 1 }\n");
    repo.commit_all("init");
    let head_tree = run_git(&repo.0, &["rev-parse", "HEAD^{tree}"]);

    // Make `.git/info/exclude` empty and read-only (`0444`), simulating `legatus wrap`.
    let info_exclude = repo.0.join(".git/info/exclude");
    fs::write(&info_exclude, "").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&info_exclude, fs::Permissions::from_mode(0o444)).unwrap();
    }
    #[cfg(not(unix))]
    {
        let mut perms = fs::metadata(&info_exclude).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&info_exclude, perms).unwrap();
    }

    for rel in [
        ".adsertio/claims/c1.md",
        ".libellus/notes/n1.md",
        ".swarmnotes/r1.md",
        ".swarmwork/w1.txt",
        ".wikifier_staging/wk_cache",
        ".hub/state.json",
        ".stele/idx",
        ".mnema/db",
        "_harness/ready.json",
        ".trammel",
    ] {
        repo.write(rel, "tool-state\n");
    }

    let prov_ro = LedgerReporter::stamp_provenance(&repo.0);
    assert_eq!(
        prov_ro.git_tree, head_tree,
        "read-only empty .git/info/exclude must not let sibling tool stores pollute Limes git_tree"
    );

    // Restore writability, remove `.git/info/exclude`, and re-verify absent exclude behavior.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&info_exclude, fs::Permissions::from_mode(0o644)).unwrap();
    }
    #[cfg(not(unix))]
    {
        #[allow(clippy::permissions_set_readonly_false)]
        {
            let mut perms = fs::metadata(&info_exclude).unwrap().permissions();
            perms.set_readonly(false);
            fs::set_permissions(&info_exclude, perms).unwrap();
        }
    }
    fs::remove_file(&info_exclude).unwrap();

    let prov_absent = LedgerReporter::stamp_provenance(&repo.0);
    assert_eq!(
        prov_absent.git_tree, head_tree,
        "absent .git/info/exclude must not let sibling tool stores pollute Limes git_tree"
    );

    // Real untracked source file MUST still change `git_tree`.
    repo.write("src/extra.rs", "pub fn extra() -> u32 { 2 }\n");
    let prov_dirty = LedgerReporter::stamp_provenance(&repo.0);
    assert_ne!(
        prov_dirty.git_tree, head_tree,
        "real untracked source file src/extra.rs must change Limes git_tree"
    );
}
