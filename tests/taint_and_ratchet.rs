//! Integration tests for transitive TCB taint graph (`tcb_axioms`, `voided_if_false`),
//! monotonic TCB ratchet (`limes diff`), private temp-index provenance stamping,
//! and out-of-band OpenSSH `Sigillum` signed `line_sha256` allowlists.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use limes::allowlist::{SigillumAllowlist, SIGILLUM_NAMESPACE};
use limes::axiom_scan::AxiomScanner;
use limes::cli::CliRunner;
use limes::ratchet::TcbRatchet;
use limes::report::LedgerReporter;
use limes::taint_graph::TaintGraph;
use limes::velum::crypto::id_hex;

struct TempRepo(PathBuf);

impl TempRepo {
    fn new(tag: &str) -> Self {
        let dir = env::temp_dir().join(format!("limes-ratchet-{tag}-{}", id_hex(6)));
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
fn taint_graph_computes_forward_axioms_and_reverse_blast_radius() {
    let repo = TempRepo::new("taint");
    repo.write(
        "src/low.rs",
        r#"
// SAFETY: pointer validity guaranteed by caller
pub fn raw_id(ptr: *const u64) -> u64 {
    unsafe { *ptr }
}
"#,
    );
    repo.write(
        "src/mid.rs",
        r#"
use crate::low::raw_id;

pub(crate) fn helper(ptr: *const u64) -> u64 {
    raw_id(ptr)
}
"#,
    );
    repo.write(
        "src/api.rs",
        r#"
use crate::mid::helper;

pub fn is_protected(ptr: *const u64) -> bool {
    helper(ptr) != 0
}

#[kani::proof]
fn proof_invariant() {
    let v = 42u64;
    let _ = helper(&v as *const u64);
}

#[doc = "mentions kani::proof and verifier::external_body in docs only"]
pub fn unrelated_safe_api(x: u32) -> u32 {
    x + 1
}
"#,
    );
    repo.commit_all("initial");

    let scan = AxiomScanner::new(false, false)
        .scan_workspace(&repo.0)
        .expect("scan");
    let graph = TaintGraph::build(&scan.sources, &scan.axioms);

    let unsafe_ax = scan
        .axioms
        .iter()
        .find(|a| a.kind == "unsafe_block")
        .expect("unsafe_block axiom");

    // Forward taint query from public API reaches raw_id's unsafe_block through helper.
    let fwd = graph
        .tcb_axioms("api::is_protected")
        .expect("forward taint");
    assert!(fwd.iter().any(|h| h.axiom.id == unsafe_ax.id));
    let hit = fwd.iter().find(|h| h.axiom.id == unsafe_ax.id).unwrap();
    assert_eq!(
        hit.call_path,
        vec!["api::is_protected", "mid::helper", "low::raw_id"]
    );

    // Unrelated safe API trusts zero axioms and is NOT falsely marked formally_verified.
    let clean = graph
        .tcb_axioms("api::unrelated_safe_api")
        .expect("clean api");
    assert!(clean.is_empty());
    assert!(
        !graph
            .nodes()
            .get("api::unrelated_safe_api")
            .expect("unrelated_safe_api node")
            .formally_verified,
        "#[doc = \"...kani::proof...\"] must not mark function formally_verified"
    );

    // Reverse blast radius by axiom ID and by file:line includes pub API and #[kani::proof].
    let rev = graph.voided_if_false(&unsafe_ax.id).expect("reverse taint");
    assert!(rev
        .iter()
        .any(|c| c.symbol == "api::is_protected" && c.visibility == "pub"));
    assert!(rev
        .iter()
        .any(|c| c.symbol == "api::proof_invariant" && c.formally_verified));
    assert!(!rev.iter().any(|c| c.symbol == "api::unrelated_safe_api"));

    let by_loc = graph
        .voided_if_false(&format!("{}:{}", unsafe_ax.file, unsafe_ax.line))
        .expect("reverse by file:line");
    assert_eq!(by_loc.len(), rev.len());
}

#[test]
fn ratchet_fails_on_undocumented_unsafe_and_preserves_git_index() {
    let repo = TempRepo::new("undoc");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write(
        "src/lib.rs",
        "pub fn entry() -> u32 { helper() }\nfn helper() -> u32 { 1 }\n",
    );
    repo.commit_all("clean baseline");

    // Capture exact .git/index bytes before running Limes.
    let idx_before = fs::read(repo.0.join(".git/index")).expect("read .git/index");

    // Smuggle an undocumented unsafe block into helper() (and also an untracked file).
    repo.write(
        "src/lib.rs",
        "pub fn entry() -> u32 { helper() }\nfn helper() -> u32 { unsafe { 1 } }\n",
    );
    repo.write(
        "src/sneaky.rs",
        "pub fn hidden() { unsafe { let _ = 0; } }\n",
    );

    let diff = TcbRatchet::default()
        .evaluate(&repo.0)
        .expect("diff evaluate");

    assert!(!diff.ratchet_passed, "undocumented unsafe MUST fail closed");
    assert_eq!(diff.undocumented_unsafe, 2);
    assert_eq!(diff.added.len(), 2);
    let lib_add = diff
        .added
        .iter()
        .find(|e| e.axiom.file == "src/lib.rs")
        .expect("src/lib.rs added");
    assert!(lib_add
        .downstream_public_callers
        .contains(&"crate::entry".to_string()));

    let prov = LedgerReporter::stamp_provenance(&repo.0);
    assert_eq!(prov.git_tree.len(), 40);
    let json = LedgerReporter::diff_to_json(&diff, &prov);
    assert_eq!(
        json.get("chisel_risk_tier").and_then(|v| v.as_str()),
        Some("R2")
    );

    // .git/index MUST remain byte-for-byte untouched!
    let idx_after = fs::read(repo.0.join(".git/index")).expect("read .git/index after");
    assert_eq!(idx_before, idx_after, ".git/index must never be mutated");
}

#[test]
fn cli_rejects_allowlist_path_override_flag() {
    let out = CliRunner::run(&[
        "diff".to_string(),
        "--allowlist".to_string(),
        "/tmp/fake.json".to_string(),
    ]);
    assert_eq!(out.exit_code, 2);
    assert!(out.stderr.contains("--allowlist override is forbidden"));
}

#[test]
fn git_base_revision_rejects_option_injection() {
    let repo = TempRepo::new("rev-inject");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"revdemo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write("src/lib.rs", "pub fn ok() -> u32 { 1 }\n");
    repo.commit_all("init");

    for bad in ["--exec=evil", "-foo", ""] {
        let err = TcbRatchet {
            base_rev: bad.to_string(),
            ..TcbRatchet::default()
        }
        .evaluate(&repo.0)
        .expect_err("leading-dash or empty base rev must fail closed");
        assert!(err.contains("invalid git revision"), "{err}");
    }
}

#[test]
fn staged_diff_and_markdown_report_work_deterministically() {
    let repo = TempRepo::new("staged");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"staged_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write("src/lib.rs", "pub fn clean() -> u32 { 1 }\n");
    repo.commit_all("initial");

    // Stage an undocumented unsafe edit, while leaving a separate unstaged file.
    repo.write("src/lib.rs", "pub fn clean() -> u32 { unsafe { 1 } }\n");
    run_git(&repo.0, &["add", "src/lib.rs"]);
    repo.write("src/unstaged.rs", "pub fn u() { unsafe { let _ = 0; } }\n");

    let staged_diff = TcbRatchet {
        staged: true,
        ..TcbRatchet::default()
    }
    .evaluate(&repo.0)
    .expect("staged diff");
    assert!(!staged_diff.ratchet_passed);
    assert_eq!(staged_diff.added.len(), 1);
    assert_eq!(staged_diff.added[0].axiom.file, "src/lib.rs");

    // Verify Markdown rendering via CLI.
    let md_out = CliRunner::run(&[
        "scan".into(),
        "--markdown".into(),
        "--verbose".into(),
        "--project-root".into(),
        repo.0.to_string_lossy().into_owned(),
    ]);
    assert_eq!(md_out.exit_code, 0);
    assert!(md_out.stdout.contains("# Limes — TCB Axiom Ledger"));
    assert!(md_out.stdout.contains("MISSING"));
}

#[test]
fn sigillum_signed_allowlist_verifies_and_rejects_replay_drift_stale_and_approved_by() {
    let Some(ssh_keygen) = SigillumAllowlist::os_ssh_keygen_path() else {
        // Host lacks OpenSSH ssh-keygen; skip live signing check gracefully.
        return;
    };

    let repo = TempRepo::new("sigillum");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"sigdemo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write("src/lib.rs", "pub fn safe() -> u32 { 1 }\n");
    repo.commit_all("base");

    // Add a documented unsafe block (passes SAFETY check, requires signed allowlist under --ratchet).
    let unsafe_src =
        "pub fn safe() -> u32 {\n    // SAFETY: constant expression\n    unsafe { 1 }\n}\n";
    repo.write("src/lib.rs", unsafe_src);

    let scan = AxiomScanner::new(false, false)
        .scan_workspace(&repo.0)
        .expect("scan");
    let ax = &scan.axioms[0];

    // 1. Without allowlist, --ratchet fails closed.
    let mut r = TcbRatchet {
        enforce_ratchet: true,
        ..TcbRatchet::default()
    };
    let no_alw = r.evaluate(&repo.0).expect("eval");
    assert!(!no_alw.ratchet_passed);
    assert_eq!(no_alw.allowlist.status, "zero_entries");

    // Generate ephemeral ed25519 keypair + allowed_signers outside repo.
    let key_dir = env::temp_dir().join(format!("limes-keys-{}", id_hex(6)));
    fs::create_dir_all(&key_dir).expect("mkdir keys");
    let key_path = key_dir.join("id_ed25519");
    let st = Command::new(&ssh_keygen)
        .args([
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-f",
            key_path.to_str().unwrap(),
        ])
        .status()
        .expect("ssh-keygen keygen");
    assert!(st.success());
    let pub_key = fs::read_to_string(key_dir.join("id_ed25519.pub")).expect("read pub");
    let signers_path = key_dir.join("allowed_signers");
    fs::write(&signers_path, format!("reviewer@limes.local {pub_key}")).expect("write signers");

    // 2. Self-asserted "approvedBy" field is rejected as schema_invalid.
    let bad_schema = format!(
        r#"{{"schema_version":1,"entries":[{{"id":"ALW-1","ruleId":"tcb.unsafe","path":"src/lib.rs","symbol":"crate::safe","line":{},"lineSha256":"{}","reason":"waived","approvedBy":"human"}}]}}"#,
        ax.line, ax.line_sha256
    );
    repo.write(".sigillum/allowlist.json", &bad_schema);
    let res_bad = r
        .evaluate_with_signers_for_test(&repo.0, Some(&signers_path))
        .expect("eval bad schema");
    assert!(!res_bad.ratchet_passed);
    assert_eq!(res_bad.allowlist.status, "schema_invalid");

    // 3. Valid schema but unsigned -> sig_invalid.
    let good_json = format!(
        r#"{{"schema_version":1,"entries":[{{"id":"ALW-1","ruleId":"tcb.unsafe","path":"src/lib.rs","symbol":"crate::safe","line":{},"lineSha256":"{}","reason":"reviewed invariant"}}]}}"#,
        ax.line, ax.line_sha256
    );
    repo.write(".sigillum/allowlist.json", &good_json);
    let res_unsigned = r
        .evaluate_with_signers_for_test(&repo.0, Some(&signers_path))
        .expect("eval unsigned");
    assert!(!res_unsigned.ratchet_passed);
    assert_eq!(res_unsigned.allowlist.status, "sig_invalid");

    // 4. Signed under WRONG namespace (`praxis`) -> rejected as sig_invalid!
    let alw_file = repo.0.join(".sigillum/allowlist.json");
    let sign_wrong = Command::new(&ssh_keygen)
        .args([
            "-Y",
            "sign",
            "-f",
            key_path.to_str().unwrap(),
            "-n",
            "praxis",
            alw_file.to_str().unwrap(),
        ])
        .status()
        .expect("sign wrong ns");
    assert!(sign_wrong.success());
    let res_wrong_ns = r
        .evaluate_with_signers_for_test(&repo.0, Some(&signers_path))
        .expect("eval wrong ns");
    assert!(!res_wrong_ns.ratchet_passed);
    assert_eq!(res_wrong_ns.allowlist.status, "sig_invalid");

    // 5. Signed under exact `-n sigillum-allowlist` -> VERIFIED and ratchet passes!
    let _ = fs::remove_file(repo.0.join(".sigillum/allowlist.json.sig"));
    let sign_ok = Command::new(&ssh_keygen)
        .args([
            "-Y",
            "sign",
            "-f",
            key_path.to_str().unwrap(),
            "-n",
            SIGILLUM_NAMESPACE,
            alw_file.to_str().unwrap(),
        ])
        .status()
        .expect("sign right ns");
    assert!(sign_ok.success());
    let res_ok = r
        .evaluate_with_signers_for_test(&repo.0, Some(&signers_path))
        .expect("eval ok");
    assert!(
        res_ok.ratchet_passed,
        "valid signed allowlist should pass: {:?}",
        res_ok.failure_reasons
    );
    assert_eq!(res_ok.allowlist.status, "verified");

    // 6. Mutate 1 character on the exempted line -> line_drifted!
    repo.write(
        "src/lib.rs",
        "pub fn safe() -> u32 {\n    // SAFETY: constant expression\n    unsafe { 2 }\n}\n",
    );
    let res_drift = r
        .evaluate_with_signers_for_test(&repo.0, Some(&signers_path))
        .expect("eval drift");
    assert!(!res_drift.ratchet_passed);
    assert_eq!(res_drift.allowlist.status, "line_drifted");

    // 7. Re-sign for a safe line (no live axiom there) -> stale_entry!
    repo.write("src/lib.rs", "pub fn safe() -> u32 {\n    1\n    + 0\n}\n");
    let stale_stamp = limes::velum::stamp::hash(b"    + 0", limes::velum::stamp::Scheme::C1)
        .unwrap()
        .to_string();
    let stale_json = format!(
        r#"{{"schema_version":1,"entries":[{{"id":"ALW-1","ruleId":"tcb.unsafe","path":"src/lib.rs","symbol":"crate::safe","line":3,"lineSha256":"{stale_stamp}","reason":"old"}}]}}"#
    );
    repo.write(".sigillum/allowlist.json", &stale_json);
    let _ = fs::remove_file(repo.0.join(".sigillum/allowlist.json.sig"));
    assert!(Command::new(&ssh_keygen)
        .args([
            "-Y",
            "sign",
            "-f",
            key_path.to_str().unwrap(),
            "-n",
            SIGILLUM_NAMESPACE,
            alw_file.to_str().unwrap(),
        ])
        .status()
        .unwrap()
        .success());
    r.enforce_ratchet = false;
    let res_stale = r
        .evaluate_with_signers_for_test(&repo.0, Some(&signers_path))
        .expect("eval stale");
    assert!(!res_stale.ratchet_passed);
    assert_eq!(res_stale.allowlist.status, "stale_entry");

    let _ = fs::remove_dir_all(&key_dir);
}
