//! Pass #1 Adversarial QA regressions for Limes scanner, ratchet, Law G4,
//! and `TaintGraph` defects (1, 2, 3, 6, 7).

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use limes::axiom_scan::AxiomScanner;
use limes::cli::CliRunner;
use limes::ratchet::TcbRatchet;
use limes::taint_graph::TaintGraph;
use limes::velum::crypto::id_hex;

struct TempRepo(PathBuf);

impl TempRepo {
    fn new(tag: &str) -> Self {
        let dir = env::temp_dir().join(format!("limes-qa-scan-{tag}-{}", id_hex(6)));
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
fn p0_1_detects_use_precise_capturing_cfg_attr_and_macro_formal_ffi() {
    let src = r#"
pub fn f<'a>() -> impl Sized + use<'a> {
    unsafe { std::mem::transmute::<u32, f32>(1) }
}

#[cfg_attr(all(), no_mangle)]
#[cfg_attr(all(), verifier::external_body)]
pub fn g() {}

macro_rules! m {
    () => {
        kani::assume(false);
        #[no_mangle]
        #[verifier::external_body]
        fn h() {}
    };
}
"#;
    let axioms = AxiomScanner::scan_source("src/lib.rs", src);
    assert!(axioms
        .iter()
        .any(|a| a.kind == "unsafe_block" && a.enclosing_fn == "crate::f"));
    assert!(axioms
        .iter()
        .any(|a| a.primitive.as_deref() == Some("transmute") && a.enclosing_fn == "crate::f"));
    assert!(axioms
        .iter()
        .any(|a| a.kind == "ffi_boundary" && a.enclosing_fn == "crate::g"));
    assert!(axioms.iter().any(|a| {
        a.primitive.as_deref() == Some("verifier::external_body") && a.enclosing_fn == "crate::g"
    }));
    assert!(axioms.iter().any(|a| {
        a.primitive.as_deref() == Some("kani::assume") && a.enclosing_fn.contains("macro_rules!m")
    }));
    assert!(axioms
        .iter()
        .any(|a| a.kind == "ffi_boundary" && a.enclosing_fn.contains("macro_rules!m")));
    assert!(axioms.iter().any(|a| {
        a.primitive.as_deref() == Some("verifier::external_body")
            && a.enclosing_fn.contains("macro_rules!m")
    }));
}

#[test]
fn p0_2_ratchet_catches_safety_deletion_and_unsafe_block_expansion() {
    let repo = TempRepo::new("ratchet-expand");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"r\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write(
        "src/lib.rs",
        "pub fn f(v: &mut Vec<u8>) {\n    // SAFETY: ok\n    unsafe {\n        let _ = v.len();\n    }\n}\n",
    );
    repo.commit_all("base");

    repo.write(
        "src/lib.rs",
        "pub fn f(v: &mut Vec<u8>) {\n    unsafe {\n        v.set_len(1_000_000);\n        std::ptr::write_volatile(0x1000 as *mut u8, 42);\n    }\n}\n",
    );
    let r1 = TcbRatchet {
        enforce_ratchet: true,
        ..TcbRatchet::default()
    }
    .evaluate(&repo.0)
    .unwrap();
    assert!(!r1.ratchet_passed);
    assert!(r1.undocumented_unsafe >= 1);
    assert!(!r1.modified.is_empty());

    repo.write(
        "src/lib.rs",
        "pub fn f(v: &mut Vec<u8>) {\n    // SAFETY: ok\n    unsafe {\n        v.set_len(1_000_000);\n    }\n}\n",
    );
    let r2 = TcbRatchet {
        enforce_ratchet: true,
        ..TcbRatchet::default()
    }
    .evaluate(&repo.0)
    .unwrap();
    assert!(
        !r2.ratchet_passed,
        "mutated unsafe body must fail --ratchet"
    );
    assert_eq!(r2.modified.len(), 1);
}

#[test]
fn p0_3_law_g4_blocks_in_repo_symlink_staged_symlink_and_empty_warm() {
    let repo = TempRepo::new("inrepo-sym");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"s\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write("src/lib.rs", "pub fn ok() -> u32 { 1 }\n");
    repo.write(
        "assets.txt",
        "pub fn evil() { unsafe { core::mem::transmute::<u32, f32>(1); } }\n",
    );
    repo.commit_all("base");

    let link = repo.0.join("src/inrepo_evil.rs");
    assert!(make_file_symlink(&repo.0.join("assets.txt"), &link));
    let root_s = repo.0.to_string_lossy().into_owned();

    assert_eq!(
        CliRunner::run(&[
            "scan".into(),
            "--json".into(),
            "--project-root".into(),
            root_s.clone()
        ])
        .exit_code,
        1
    );
    let diff_out = CliRunner::run(&[
        "diff".into(),
        "--ratchet".into(),
        "--json".into(),
        "--project-root".into(),
        root_s.clone(),
    ]);
    assert_eq!(diff_out.exit_code, 1);
    assert!(diff_out.stdout.contains("\"ratchet_passed\":false"));
    assert_eq!(
        CliRunner::run(&[
            "warm".into(),
            "--json".into(),
            "--project-root".into(),
            root_s.clone()
        ])
        .exit_code,
        1
    );
    assert_eq!(
        CliRunner::run(&[
            "audit-deps".into(),
            "--json".into(),
            "--project-root".into(),
            root_s
        ])
        .exit_code,
        1
    );
    let _ = fs::remove_file(&link);

    let outside = env::temp_dir().join(format!("limes-outside-{}", id_hex(6)));
    fs::create_dir_all(&outside).unwrap();
    let evil_ext = outside.join("evil.rs");
    fs::write(&evil_ext, "pub fn x() { unsafe { let _ = 1; } }\n").unwrap();
    let sym_staged = repo.0.join("src/evil_sym.rs");
    assert!(make_file_symlink(&evil_ext, &sym_staged));
    run_git(&repo.0, &["add", "src/evil_sym.rs"]);
    let staged_res = TcbRatchet {
        staged: true,
        enforce_ratchet: true,
        ..TcbRatchet::default()
    }
    .evaluate(&repo.0)
    .unwrap();
    assert!(!staged_res.ratchet_passed);
    assert!(staged_res.denominator.skipped_file_count >= 1);
    let _ = fs::remove_file(&sym_staged);
    let _ = fs::remove_dir_all(&outside);

    // C1-E2E-10: clean non-Rust repo warms cleanly to READY_EMPTY (files_indexed: 0),
    // while `scan` and `diff` continue to fail closed under Law G4.
    let empty_repo = TempRepo::new("empty-warm");
    empty_repo.write("README.md", "no rust\n");
    empty_repo.commit_all("empty");
    let empty_root = empty_repo.0.to_string_lossy().into_owned();
    let warm_out = CliRunner::run(&[
        "warm".into(),
        "--json".into(),
        "--project-root".into(),
        empty_root.clone(),
    ]);
    assert_eq!(warm_out.exit_code, 0, "stderr={}", warm_out.stderr);
    assert!(warm_out.stdout.contains("READY_EMPTY"));
    assert_eq!(
        CliRunner::run(&[
            "scan".into(),
            "--json".into(),
            "--project-root".into(),
            empty_root,
        ])
        .exit_code,
        1
    );
}

#[test]
fn p1_6_unsafe_fn_const_ret_and_fnptr_params_keep_enclosing_fn_and_no_false_positive() {
    let src = r#"
pub unsafe fn const_ret_unsafe(p: *const u8) -> [u8; { 1 + 1 }] {
    let a = *p;
    [a, std::mem::transmute::<u8, u8>(a)]
}

pub unsafe fn fnptr_param_unsafe(cb: unsafe fn(), p: *const u8) -> u8 {
    let _ = cb;
    let a = *p;
    std::mem::transmute::<u8, u8>(a)
}

pub fn safe_with_fnptr(cb: unsafe fn()) {
    let _ = cb;
}
"#;
    let axioms = AxiomScanner::scan_source("src/lib.rs", src);
    assert!(!axioms.iter().any(|a| a.enclosing_fn.contains("anonymous")));
    assert!(!axioms
        .iter()
        .any(|a| a.enclosing_fn.contains("safe_with_fnptr")));
    for fn_name in ["crate::const_ret_unsafe", "crate::fnptr_param_unsafe"] {
        assert!(axioms
            .iter()
            .any(|a| a.kind == "unsafe_fn" && a.enclosing_fn == fn_name));
        assert!(axioms.iter().any(|a| {
            a.primitive.as_deref() == Some("raw_ptr_deref") && a.enclosing_fn == fn_name
        }));
        assert!(axioms
            .iter()
            .any(|a| a.primitive.as_deref() == Some("transmute") && a.enclosing_fn == fn_name));
    }
}

#[test]
fn p1_7_taint_graph_links_outer_attr_axioms_and_super_call_edges() {
    let repo = TempRepo::new("taint-outer-super");
    repo.write(
        "src/lib.rs",
        r#"
#[verifier::external_body]
pub fn assumed_helper() {}

#[kani::proof]
pub fn verified_caller() {
    assumed_helper();
}

pub fn danger() {
    // SAFETY: fixture
    unsafe { let _ = 1; }
}

pub mod child {
    pub fn caller() {
        super::danger();
    }
}
"#,
    );
    repo.commit_all("init");

    let scan = AxiomScanner::new(false, false)
        .scan_workspace(&repo.0)
        .unwrap();
    let graph = TaintGraph::build(&scan.sources, &scan.axioms);

    assert!(!graph.nodes()["crate::assumed_helper"].formally_verified);
    let ext_ax = scan
        .axioms
        .iter()
        .find(|a| a.primitive.as_deref() == Some("verifier::external_body"))
        .unwrap();
    let fwd = graph.tcb_axioms("verified_caller").unwrap();
    assert!(fwd.iter().any(|h| h.axiom.id == ext_ax.id));
    let rev = graph.voided_if_false(&ext_ax.id).unwrap();
    assert!(rev
        .iter()
        .any(|c| c.symbol == "crate::verified_caller" && c.formally_verified));

    let super_fwd = graph.tcb_axioms("child::caller").unwrap();
    assert!(super_fwd
        .iter()
        .any(|h| h.axiom.kind == "unsafe_block" && h.axiom.enclosing_fn == "crate::danger"));
}
