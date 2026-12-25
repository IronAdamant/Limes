//! Integration tests for pure-`std` comment/string-stripped TCB axiom scanning,
//! `// SAFETY:` binding, `macro_rules!` inspection, Law G4 untracked coverage,
//! and optional presence-gated `cargo expand` probing.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use limes::axiom_scan::AxiomScanner;
use limes::velum::crypto::id_hex;
use limes::velum::os_tools::ToolLedgerState;

struct TempRepo(PathBuf);

impl TempRepo {
    fn new(tag: &str) -> Self {
        let dir = env::temp_dir().join(format!("limes-test-{tag}-{}", id_hex(6)));
        fs::create_dir_all(&dir).expect("create temp dir");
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
        fs::write(&full, content).expect("write file");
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
    let st = Command::new("git")
        .args(args)
        .current_dir(dir)
        .status()
        .expect("spawn git");
    assert!(st.success(), "git {:?} failed", args);
}

#[test]
fn ignores_unsafe_and_axioms_in_comments_strings_raw_strings_and_raw_idents() {
    let decoy = r###"
// unsafe { std::mem::transmute::<u32, f32>(0) } extern "C" fn nope() {}
/* nested /* unsafe { asm!("nop"); kani::assume(true); } */ still comment unsafe fn f() {} */
#[doc = "not external_body, no_mangle, export_name, link(name), or kani::proof"]
pub fn decoys<'static_like>(x: u32, y: u32) -> &'static str {
    let a = "unsafe { std::mem::transmute(1); kani::assume(false); }";
    let b = r#"unsafe fn fake() { extern "C" { fn c(); } asm!("nop"); }"#;
    let c = br##"unsafe impl Send for Foo {} debug_assert!(false);"##;
    let d = c"#[no_mangle] #[verifier::external_body] get_unchecked";
    let _ch = '\'';
    let _bch = b'"';
    let r#unsafe = x * y;
    let _ = (a, b, c, d, r#unsafe);
    "clean"
}
"###;

    let axioms = AxiomScanner::scan_source("src/decoys.rs", decoy);
    assert!(
        axioms.is_empty(),
        "expected zero axioms on comment/string decoys, got: {axioms:?}"
    );
}

#[test]
fn detects_all_source_axiom_categories_and_safety_binding() {
    let src = r#"
use std::mem::transmute;

// SAFETY: caller guarantees ptr is valid and aligned.
#[inline]
pub unsafe fn read_ptr(ptr: *const u32) -> u32 {
    *ptr
}

pub fn undocumented_and_escapes(slice: &[u8], x: u32) -> u8 {
    let _f: f32 = unsafe { transmute(x) };
    // SAFETY: detached by blank line below.

    let b = unsafe { *slice.get_unchecked(0) };
    b
}

pub fn formal_and_ffi() {
    kani::assume(1 == 1);
    verus::assume(true);
    debug_assert!(true);
}

#[verifier::external_body]
pub fn external_proof_stub() {}

#[no_mangle]
pub extern "C" fn exported_symbol() {
    unsafe {
        // SAFETY: inline asm test fixture
        asm!("nop");
    }
}

unsafe impl Send for Marker {}
struct Marker;

macro_rules! smuggle {
    ($p:expr) => {
        unsafe { std::slice::from_raw_parts($p, 1) }
    };
}
"#;

    let axioms = AxiomScanner::scan_source("src/sample.rs", src);

    // 1. unsafe_fn with valid SAFETY across #[inline] attribute + inner raw_ptr_deref enclosing_fn
    let ufn = axioms
        .iter()
        .find(|a| a.kind == "unsafe_fn")
        .expect("unsafe_fn detected");
    assert_eq!(ufn.has_safety_comment, Some(true));
    assert_eq!(ufn.enclosing_fn, "sample::read_ptr");
    assert!(ufn.line_sha256.starts_with("sha256-c1:"));

    let inner_deref = axioms
        .iter()
        .find(|a| a.primitive.as_deref() == Some("raw_ptr_deref") && a.line < 10)
        .expect("raw_ptr_deref inside unsafe fn read_ptr");
    assert_eq!(inner_deref.enclosing_fn, "sample::read_ptr");

    // 2. undocumented unsafe_blocks (missing + blank-line detached)
    let undoc_blocks: Vec<_> = axioms
        .iter()
        .filter(|a| a.kind == "unsafe_block" && a.has_safety_comment == Some(false))
        .collect();
    assert_eq!(
        undoc_blocks.len(),
        2,
        "expected 2 undocumented unsafe blocks"
    );

    // 3. unsafe_impl
    assert!(axioms.iter().any(|a| a.kind == "unsafe_impl"));

    // 4. ffi_boundary (extern "C" and #[no_mangle])
    assert!(axioms
        .iter()
        .any(|a| a.kind == "ffi_boundary" && a.abi_or_link.as_deref() == Some("extern \"C\"")));
    assert!(axioms
        .iter()
        .any(|a| a.kind == "ffi_boundary" && a.abi_or_link.as_deref() == Some("#[no_mangle]")));

    // 5. memory_escape (transmute, get_unchecked, raw_ptr_deref, asm!)
    for prim in ["transmute", "get_unchecked", "raw_ptr_deref", "asm!"] {
        assert!(
            axioms
                .iter()
                .any(|a| a.kind == "memory_escape" && a.primitive.as_deref() == Some(prim)),
            "missing memory_escape primitive {prim}"
        );
    }

    // 6. formal_axiom (kani::assume, verus::assume, verifier::external_body, debug_assert!)
    for prim in [
        "kani::assume",
        "verus::assume",
        "verifier::external_body",
        "debug_assert!",
    ] {
        assert!(
            axioms
                .iter()
                .any(|a| a.kind == "formal_axiom" && a.primitive.as_deref() == Some(prim)),
            "missing formal_axiom primitive {prim}"
        );
    }

    // 7. macro_rules! body containing unsafe + from_raw_parts
    assert!(axioms.iter().any(|a| a.kind == "macro_unsafe_body"
        && a.enclosing_fn.contains("macro_rules!smuggle")
        && a.primitive.as_deref() == Some("unsafe")));
    assert!(
        axioms
            .iter()
            .any(|a| a.kind == "macro_unsafe_body"
                && a.primitive.as_deref() == Some("from_raw_parts"))
    );
}

#[test]
fn law_g4_scans_untracked_and_tests_files_and_excludes_deleted() {
    let repo = TempRepo::new("law-g4");
    repo.write("src/lib.rs", "pub fn safe_fn() -> u32 { 1 }\n");
    repo.write(
        "src/deleted.rs",
        "pub fn gone() { unsafe { core::hint::unreachable_unchecked(); } }\n",
    );
    repo.commit_all("initial");

    // Delete tracked file, add untracked file and tests/ file with unsafe.
    fs::remove_file(repo.0.join("src/deleted.rs")).expect("remove deleted.rs");
    repo.write(
        "src/untracked.rs",
        "pub fn sneaked() { unsafe { let _ = 1; } }\n",
    );
    repo.write(
        "tests/gate_case.rs",
        "#[test] fn t() { unsafe { let _ = 2; } }\n",
    );

    let report = AxiomScanner::new(false, false)
        .scan_workspace(&repo.0)
        .expect("scan workspace");

    assert!(report.denominator.is_valid());
    assert_eq!(report.denominator.scanned_file_count, 3);
    assert_eq!(report.denominator.skipped_file_count, 0);
    assert!(report.axioms.iter().any(|a| a.file == "src/untracked.rs"));
    assert!(report.axioms.iter().any(|a| a.file == "tests/gate_case.rs"));
    assert!(!report.axioms.iter().any(|a| a.file == "src/deleted.rs"));
    assert_eq!(report.tool_ledger[0].tool, "cargo-expand");
    assert_eq!(report.tool_ledger[0].state, ToolLedgerState::NotRun);
}

#[test]
fn self_scan_of_limes_sources_reports_zero_axioms() {
    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut stack = vec![src_dir.clone()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).expect("read src") {
            let p = entry.expect("entry").path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
                let rel = p
                    .strip_prefix(env!("CARGO_MANIFEST_DIR"))
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                let text = fs::read_to_string(&p).expect("read rs");
                let found = AxiomScanner::scan_source(&rel, &text);
                assert!(
                    found.is_empty(),
                    "Limes own source '{rel}' must contain zero TCB axioms, found: {found:?}"
                );
            }
        }
    }
}

#[test]
fn optional_cargo_expand_mock_detects_generated_unsafe_and_fails_closed_on_error() {
    let repo = TempRepo::new("expand-mock");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"expdemo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write("src/lib.rs", "pub fn clean_surface() -> u32 { 1 }\n");
    repo.commit_all("init");

    let limes_bin = env!("CARGO_BIN_EXE_limes");
    let orig_path = env::var_os("PATH").unwrap_or_default();

    // Create a mock cargo-expand script in a temp bin dir prepended to PATH.
    let bin_dir = env::temp_dir().join(format!("limes-mockbin-{}", id_hex(6)));
    fs::create_dir_all(&bin_dir).expect("mkdir mock bin");

    let write_mock = |script_ok: bool| {
        #[cfg(windows)]
        {
            let p = bin_dir.join("cargo-expand.cmd");
            let body = if script_ok {
                "@echo off\r\necho pub fn generated() { unsafe { core::mem::transmute::^<u32, f32^>(0); } }\r\nexit /b 0\r\n"
            } else {
                "@echo off\r\necho mock expand failure 1>&2\r\nexit /b 1\r\n"
            };
            fs::write(&p, body).expect("write cmd");
        }
        #[cfg(not(windows))]
        {
            use std::os::unix::fs::PermissionsExt;
            let p = bin_dir.join("cargo-expand");
            let body = if script_ok {
                "#!/bin/sh\necho 'pub fn generated() { unsafe { core::mem::transmute::<u32, f32>(0); } }'\nexit 0\n"
            } else {
                "#!/bin/sh\necho 'mock expand failure' >&2\nexit 1\n"
            };
            fs::write(&p, body).expect("write sh");
            let mut perms = fs::metadata(&p).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&p, perms).unwrap();
        }
    };

    let mut path_entries = vec![bin_dir.clone()];
    path_entries.extend(env::split_paths(&orig_path));
    let joined_path = env::join_paths(path_entries).expect("join PATH");

    // 1. Mock succeeds and surfaces macro-expanded `unsafe` + `transmute`.
    write_mock(true);
    let ok_out = Command::new(limes_bin)
        .args([
            "scan",
            "--json",
            "--expand",
            "--verbose",
            "--project-root",
            repo.0.to_str().unwrap(),
        ])
        .env("PATH", &joined_path)
        .output()
        .expect("run limes --expand");
    assert!(
        ok_out.status.success(),
        "expected exit 0, stderr={}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let stdout_ok = String::from_utf8_lossy(&ok_out.stdout);
    assert!(stdout_ok.contains("<cargo-expand>"), "{stdout_ok}");
    assert!(stdout_ok.contains("transmute"), "{stdout_ok}");
    assert!(
        stdout_ok.contains("\"status\":\"PASS\"") || stdout_ok.contains("\"status\": \"PASS\"")
    );

    // 2. Mock fails -> fail-closed exit 1 with FAIL in tool_ledger.
    write_mock(false);
    let fail_out = Command::new(limes_bin)
        .args([
            "scan",
            "--json",
            "--expand",
            "--verbose",
            "--project-root",
            repo.0.to_str().unwrap(),
        ])
        .env("PATH", &joined_path)
        .output()
        .expect("run limes --expand fail");
    assert_eq!(fail_out.status.code(), Some(1));
    let stdout_fail = String::from_utf8_lossy(&fail_out.stdout);
    assert!(
        stdout_fail.contains("\"status\":\"FAIL\"") || stdout_fail.contains("\"status\": \"FAIL\""),
        "{stdout_fail}"
    );

    let _ = fs::remove_dir_all(&bin_dir);
}
