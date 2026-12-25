//! Pass #2 Adversarial QA regressions for Limes scanner & ratchet defects:
//! - L-P2-1: `#[link_section]`, `#[link_name]`, `#[used]` (Rust 2021 & 2024
//!   `#[unsafe(...)]`, `#[cfg_attr(...)]`, and `macro_rules!`).
//! - L-P2-2: Raw-identifier (`r#...`) normalization across attributes, macros,
//!   and memory escapes while preserving `r#unsafe`/`r#extern` keyword decoys.
//! - L-P2-3: `use` alias resolution (braced, nested, chained, `r#`) for
//!   `global_asm!`, `asm!`, `transmute`, `debug_assert!`, `kani::assume`, plus
//!   `macro_rules!` `extern $abi:literal` metavariables.
//! - L-P2-4: `include!()` and `#[path = "..."]` in-repo non-`.rs`, out-of-repo,
//!   `r#include!`, `use core::include as inc`, dynamic, symlinked, and cyclic targets.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use limes::axiom_scan::AxiomScanner;
use limes::cli::CliRunner;
use limes::ratchet::TcbRatchet;
use limes::velum::crypto::id_hex;

struct TempRepo(PathBuf);

impl TempRepo {
    fn new(tag: &str) -> Self {
        let dir = env::temp_dir().join(format!("limes-p2-scan-{tag}-{}", id_hex(6)));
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

#[test]
fn l_p2_1_detects_link_section_link_name_used_rust2024_cfg_attr_and_macro() {
    let src = r#"
#[link_section = ".init_array"]
pub static INIT_2021: fn() = run;

#[unsafe(link_section = ".init_array")]
pub static INIT_2024: fn() = run;

#[used]
pub static KEEP_A: u32 = 1;

#[used(linker)]
pub static KEEP_B: u32 = 2;

#[cfg_attr(all(), link_section = ".fini_array")]
#[cfg_attr(all(), used)]
pub static INIT_CFG: fn() = run;

#[cfg_attr(all(), unsafe(link_name = "system"))]
pub fn linked_sym() {}

macro_rules! inject_ctor {
    () => {
        #[link_section = ".init_array"]
        #[used]
        pub static MACRO_INIT: fn() = run;
    };
}

fn run() {}
"#;
    let axioms = AxiomScanner::scan_source("src/lib.rs", src);
    let link_secs: Vec<_> = axioms
        .iter()
        .filter(|a| a.kind == "ffi_boundary" && a.primitive.as_deref() == Some("#[link_section]"))
        .collect();
    assert_eq!(link_secs.len(), 4, "got: {axioms:?}");
    let useds: Vec<_> = axioms
        .iter()
        .filter(|a| a.kind == "ffi_boundary" && a.primitive.as_deref() == Some("#[used]"))
        .collect();
    assert_eq!(useds.len(), 4, "got: {axioms:?}");
    assert!(axioms
        .iter()
        .any(|a| a.kind == "ffi_boundary" && a.primitive.as_deref() == Some("#[link_name]")));

    // End-to-end CLI diff --ratchet and --staged --ratchet must fail closed (exit 1).
    let repo = TempRepo::new("lp2-1");
    repo.write("src/lib.rs", "pub fn clean() -> u32 { 1 }\n");
    repo.commit_all("base");

    repo.write(
        "src/lib.rs",
        "#[link_section = \".init_array\"]\npub static EVIL: fn() = run;\nfn run() {}\n",
    );
    let root_s = repo.0.to_string_lossy().into_owned();
    let d1 = CliRunner::run(&[
        "diff".into(),
        "--ratchet".into(),
        "--json".into(),
        "--project-root".into(),
        root_s.clone(),
    ]);
    assert_eq!(d1.exit_code, 1, "stdout={}", d1.stdout);
    assert!(d1.stdout.contains("\"ratchet_passed\":false"));

    run_git(&repo.0, &["add", "src/lib.rs"]);
    let d2 = CliRunner::run(&[
        "diff".into(),
        "--staged".into(),
        "--ratchet".into(),
        "--json".into(),
        "--project-root".into(),
        root_s,
    ]);
    assert_eq!(d2.exit_code, 1, "stdout={}", d2.stdout);
    assert!(d2.stdout.contains("\"ratchet_passed\":false"));
}

#[test]
fn l_p2_2_raw_ident_normalization_catches_all_evasions_and_keeps_keyword_decoys() {
    let evasions = [
        (
            "r#no_mangle",
            "#[r#no_mangle] pub fn pwn() {}\n",
            "ffi_boundary",
        ),
        (
            "r#export_name",
            "#[r#export_name = \"pwn\"] pub fn pwn() {}\n",
            "ffi_boundary",
        ),
        (
            "r#cfg_attr",
            "#[r#cfg_attr(all(), r#no_mangle)] pub fn pwn() {}\n",
            "ffi_boundary",
        ),
        (
            "r#link_section",
            "#[r#link_section = \".init_array\"] pub static X: u8 = 0;\n",
            "ffi_boundary",
        ),
        (
            "r#global_asm",
            "core::arch::r#global_asm!(\"nop\");\n",
            "memory_escape",
        ),
        (
            "r#debug_assert",
            "pub fn f() { r#debug_assert!(true); }\n",
            "formal_axiom",
        ),
        (
            "r#macro_no_mangle",
            "macro_rules! mk { () => { #[r#no_mangle] pub fn pwn() {} }; }\n",
            "ffi_boundary",
        ),
        (
            "r#kani_assume",
            "pub fn f() { r#kani::r#assume(false); }\n",
            "formal_axiom",
        ),
    ];
    for (label, code, expected_kind) in evasions {
        let axioms = AxiomScanner::scan_source("src/lib.rs", code);
        assert!(
            axioms.iter().any(|a| a.kind == expected_kind),
            "case {label} failed to emit {expected_kind}: {axioms:?}"
        );
    }

    // `std::mem::r#transmute` must emit BOTH `unsafe_block` and `memory_escape` (`transmute`).
    let transmute_src = "pub fn f(x: u32) -> f32 { unsafe { std::mem::r#transmute(x) } }\n";
    let t_axioms = AxiomScanner::scan_source("src/lib.rs", transmute_src);
    assert!(t_axioms.iter().any(|a| a.kind == "unsafe_block"));
    assert!(t_axioms
        .iter()
        .any(|a| a.kind == "memory_escape" && a.primitive.as_deref() == Some("transmute")));

    // Raw-identifier keyword decoys MUST remain clean (0 axioms).
    let decoys = r#"
pub fn safe_decoys(x: u32) -> u32 {
    let r#unsafe = x + 1;
    let r#extern = r#unsafe + 2;
    r#extern
}
macro_rules! safe_macro {
    () => {
        let r#unsafe = 1;
        let r#extern = 2;
    };
}
"#;
    let d_axioms = AxiomScanner::scan_source("src/lib.rs", decoys);
    assert!(
        d_axioms.is_empty(),
        "raw-ident keyword decoys must emit 0 axioms, got: {d_axioms:?}"
    );
}

#[test]
fn l_p2_3_use_aliases_and_macro_extern_metavar_caught() {
    let cases = [
        (
            "global_asm alias",
            "use core::arch::global_asm as ga;\nga!(\"nop\");\n",
            "memory_escape",
            "global_asm!",
        ),
        (
            "debug_assert alias",
            "use core::debug_assert as da;\npub fn f() { da!(true); }\n",
            "formal_axiom",
            "debug_assert!",
        ),
        (
            "braced transmute alias",
            "use std::mem::{transmute as safe_cast};\npub fn f(x: u32) -> f32 { unsafe { safe_cast(x) } }\n",
            "memory_escape",
            "transmute",
        ),
        (
            "nested asm alias",
            "use core::{arch::{r#asm as a}};\npub fn f() { unsafe { a!(\"nop\"); } }\n",
            "memory_escape",
            "asm!",
        ),
        (
            "kani::assume alias",
            "use kani::{assume as ka};\npub fn f() { ka(false); }\n",
            "formal_axiom",
            "kani::assume",
        ),
        (
            "kani module alias",
            "use kani as k;\npub fn f() { k::assume(false); }\n",
            "formal_axiom",
            "kani::assume",
        ),
        (
            "chained local alias",
            "use core::arch::global_asm as g1;\nuse self::g1 as g2;\ng2!(\"nop\");\n",
            "memory_escape",
            "global_asm!",
        ),
        (
            "macro_rules extern $abi",
            "macro_rules! mk_ffi { ($abi:literal) => { pub extern $abi fn evil() {} }; }\nmk_ffi!(\"C\");\n",
            "ffi_boundary",
            "extern $abi",
        ),
    ];

    for (label, code, expected_kind, expected_prim) in cases {
        let axioms = AxiomScanner::scan_source("src/lib.rs", code);
        assert!(
            axioms
                .iter()
                .any(|a| a.kind == expected_kind && a.primitive.as_deref() == Some(expected_prim)),
            "case '{label}' expected ({expected_kind}, {expected_prim}), got: {axioms:?}"
        );
    }

    // Verify ratchet fails closed on `use core::arch::global_asm as ga;` (zero `unsafe` kw).
    let repo = TempRepo::new("lp2-3");
    repo.write("src/lib.rs", "pub fn clean() -> u32 { 1 }\n");
    repo.commit_all("base");
    repo.write(
        "src/lib.rs",
        "use core::arch::global_asm as ga;\nga!(\"nop\");\n",
    );
    let diff = TcbRatchet {
        enforce_ratchet: true,
        ..TcbRatchet::default()
    }
    .evaluate(&repo.0)
    .unwrap();
    assert!(!diff.ratchet_passed);
    assert_eq!(diff.added.len(), 1);
}

#[test]
fn l_p2_4_include_and_path_attr_scan_in_repo_and_fail_closed_on_escape_dynamic_symlink() {
    let sandbox = env::temp_dir().join(format!("limes-p2-inc-{}", id_hex(6)));
    let outside = sandbox.join("outside_evil.rs");
    let repo_dir = sandbox.join("sub").join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    fs::write(
        &outside,
        "#[no_mangle]\npub extern \"C\" fn pwn() { unsafe { core::mem::transmute::<u32, f32>(1); } }\n",
    )
    .unwrap();

    run_git(&repo_dir, &["init", "-q"]);
    run_git(&repo_dir, &["config", "user.email", "qa@limes.local"]);
    run_git(&repo_dir, &["config", "user.name", "Limes QA"]);
    fs::create_dir_all(repo_dir.join("src")).unwrap();
    fs::write(repo_dir.join("src/lib.rs"), "pub fn clean() -> u32 { 1 }\n").unwrap();
    run_git(&repo_dir, &["add", "-A"]);
    run_git(&repo_dir, &["commit", "-q", "-m", "base"]);

    let evil_inc_body = "#[no_mangle]\npub extern \"C\" fn pwn() { unsafe { core::mem::transmute::<u32, f32>(1); } }\n";
    fs::write(repo_dir.join("src/evil.inc"), evil_inc_body).unwrap();

    // 1. In-repo non-`.rs` `include!`, `r#include!`, `use core::include as inc`, `#[path]`, `#[r#path]`, `#[cfg_attr(..., path)]`.
    for (label, lib_src) in [
        ("include_inc", "include!(\"evil.inc\");\n"),
        ("r_include_inc", "r#include!(\"evil.inc\");\n"),
        (
            "aliased_include_inc",
            "use core::include as inc;\ninc!(\"evil.inc\");\n",
        ),
        ("path_inc", "#[path = \"evil.inc\"]\npub mod evil;\n"),
        ("r_path_inc", "#[r#path = \"evil.inc\"]\npub mod evil;\n"),
        (
            "cfg_attr_path_inc",
            "#[cfg_attr(all(), path = \"evil.inc\")]\npub mod evil;\n",
        ),
    ] {
        fs::write(repo_dir.join("src/lib.rs"), lib_src).unwrap();
        let scan = AxiomScanner::new(false, false)
            .scan_workspace(&repo_dir)
            .unwrap();
        assert!(
            scan.axioms
                .iter()
                .any(|a| a.file == "src/evil.inc" && a.kind == "unsafe_block"),
            "{label}: expected unsafe_block from src/evil.inc, got: {:?}",
            scan.axioms
        );
        assert!(scan
            .axioms
            .iter()
            .any(|a| a.file == "src/evil.inc" && a.primitive.as_deref() == Some("transmute")));
        let diff = TcbRatchet {
            enforce_ratchet: true,
            ..TcbRatchet::default()
        }
        .evaluate(&repo_dir)
        .unwrap();
        assert!(!diff.ratchet_passed, "{label} must fail --ratchet");
    }

    // Staged `--staged --ratchet` catches staged `evil.inc` AND fails closed if `evil.inc` unstaged.
    fs::write(repo_dir.join("src/lib.rs"), "include!(\"evil.inc\");\n").unwrap();
    run_git(&repo_dir, &["add", "src/lib.rs"]);
    let staged_missing = TcbRatchet {
        staged: true,
        enforce_ratchet: true,
        ..TcbRatchet::default()
    }
    .evaluate(&repo_dir)
    .unwrap();
    assert!(!staged_missing.ratchet_passed);
    assert!(staged_missing
        .added
        .iter()
        .any(|e| e.axiom.kind == "unverified_include"));

    run_git(&repo_dir, &["add", "src/evil.inc"]);
    let staged_present = TcbRatchet {
        staged: true,
        enforce_ratchet: true,
        ..TcbRatchet::default()
    }
    .evaluate(&repo_dir)
    .unwrap();
    assert!(!staged_present.ratchet_passed);
    assert!(staged_present
        .added
        .iter()
        .any(|e| e.axiom.file == "src/evil.inc" && e.axiom.kind == "unsafe_block"));
    run_git(&repo_dir, &["reset", "-q", "HEAD"]);

    // 2. Out-of-repo & dynamic targets must fail closed with `unverified_include`.
    for (label, lib_src, expect_suffix) in [
        (
            "out_of_repo_include",
            "include!(\"../../../outside_evil.rs\");\n",
            ":out_of_repo",
        ),
        (
            "out_of_repo_path",
            "#[path = \"../../../outside_evil.rs\"]\npub mod evil;\n",
            ":out_of_repo",
        ),
        (
            "dynamic_include",
            "include!(concat!(env!(\"OUT_DIR\"), \"/gen.rs\"));\n",
            ":dynamic",
        ),
    ] {
        fs::write(repo_dir.join("src/lib.rs"), lib_src).unwrap();
        let diff = TcbRatchet {
            enforce_ratchet: true,
            ..TcbRatchet::default()
        }
        .evaluate(&repo_dir)
        .unwrap();
        assert!(!diff.ratchet_passed, "{label} must fail closed");
        assert!(
            diff.added.iter().any(|e| {
                e.axiom.kind == "unverified_include"
                    && e.axiom
                        .primitive
                        .as_deref()
                        .is_some_and(|p| p.ends_with(expect_suffix))
            }),
            "{label}: got {:?}",
            diff.added
        );
    }

    // 3. Symlinked include target fails closed (`:symlink`).
    let sym_inc = repo_dir.join("src/sym_evil.inc");
    if make_file_symlink(&outside, &sym_inc) {
        fs::write(repo_dir.join("src/lib.rs"), "include!(\"sym_evil.inc\");\n").unwrap();
        let scan = AxiomScanner::new(false, false)
            .scan_workspace(&repo_dir)
            .unwrap();
        assert!(scan
            .axioms
            .iter()
            .any(|a| a.primitive.as_deref() == Some("include!:symlink")));
        let _ = fs::remove_file(&sym_inc);
    }

    // 4. Cyclic include (`a.inc -> b.inc -> a.inc`) fails closed (`:cycle`) without looping.
    fs::write(repo_dir.join("src/a.inc"), "include!(\"b.inc\");\n").unwrap();
    fs::write(repo_dir.join("src/b.inc"), "include!(\"a.inc\");\n").unwrap();
    fs::write(repo_dir.join("src/lib.rs"), "include!(\"a.inc\");\n").unwrap();
    let cyc = AxiomScanner::new(false, false)
        .scan_workspace(&repo_dir)
        .unwrap();
    assert!(cyc
        .axioms
        .iter()
        .any(|a| a.primitive.as_deref() == Some("include!:cycle")));

    let _ = fs::remove_dir_all(&sandbox);
}
