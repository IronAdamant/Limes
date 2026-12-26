//! Pass #2 Adversarial QA regressions for Limes taint graph, output/cache path
//! validation, and lockfile-absent dependency auditing:
//! - L-P2-5: `TaintGraph` braced `use {a as b}`, nested groups, multi-hop
//!   `pub use` re-exports, function pointers / callbacks, and `&dyn Trait` dispatch.
//! - L-P2-6: `--receipt`, `--cache-dir`, and `LIMES_CACHE_DIR` protection against
//!   `.git`/`.sigillum` (NTFS-normalized), Windows DOS devices, ADS, and symlinks/junctions.
//! - L-P2-7: `dep_audit` `[target.<cfg>.dependencies]` / `build-dependencies` and
//!   `[workspace.dependencies]` when `Cargo.lock` is absent.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use limes::axiom_scan::AxiomScanner;
use limes::cli::CliRunner;
use limes::dep_audit::DependencyAuditor;
use limes::taint_graph::TaintGraph;
use limes::velum::crypto::id_hex;
use limes::velum::json::JsonValue;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = env::temp_dir().join(format!("limes-p2-gpd-{tag}-{}", id_hex(6)));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn init_repo(dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "qa@limes.local"][..],
        &["config", "user.name", "Limes QA"][..],
    ] {
        run_git(dir, args);
    }
}

fn commit_all(dir: &Path, msg: &str) {
    run_git(dir, &["add", "-A"]);
    run_git(dir, &["commit", "-q", "-m", msg]);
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

#[test]
fn l_p2_5_taint_graph_resolves_braced_alias_reexports_fn_ptr_callbacks_and_dyn_trait() {
    let tmp = TempDir::new("taint-6way");
    let repo = tmp.0.join("repo");
    init_repo(&repo);
    fs::create_dir_all(repo.join("src")).unwrap();

    fs::write(
        repo.join("src/a.rs"),
        r#"
pub fn evil_leaf(x: u32) -> u32 {
    // SAFETY: fixture
    unsafe { core::mem::transmute::<u32, u32>(x) }
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("src/b.rs"),
        "pub use crate::a::{evil_leaf as hop1_leaf};\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/c.rs"),
        "pub use crate::b::hop1_leaf as hop2_leaf;\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/lib.rs"),
        r#"
pub mod a;
pub mod b;
pub mod c;

use crate::a::{evil_leaf as braced_alias};

pub trait Runner {
    fn run(&self, x: u32) -> u32;
}

pub struct EvilRunner;

impl Runner for EvilRunner {
    fn run(&self, x: u32) -> u32 {
        a::evil_leaf(x)
    }
}

fn apply_cb(cb: fn(u32) -> u32, x: u32) -> u32 {
    cb(x)
}

pub fn api_direct(x: u32) -> u32 {
    a::evil_leaf(x)
}

pub fn api_braced_alias(x: u32) -> u32 {
    braced_alias(x)
}

pub fn api_reexport(x: u32) -> u32 {
    c::hop2_leaf(x)
}

pub fn api_fn_ptr(x: u32) -> u32 {
    let f: fn(u32) -> u32 = a::evil_leaf;
    f(x)
}

pub fn api_callback(x: u32) -> u32 {
    apply_cb(a::evil_leaf, x)
}

pub fn api_trait_obj(r: &dyn Runner, x: u32) -> u32 {
    r.run(x)
}

pub fn api_ufcs_trait(r: &EvilRunner, x: u32) -> u32 {
    Runner::run(r, x)
}

pub fn api_clean_unrelated(evil_leaf: u32) -> u32 {
    evil_leaf + 1
}
"#,
    )
    .unwrap();
    commit_all(&repo, "init");

    let scan = AxiomScanner::new(false, false)
        .scan_workspace(&repo)
        .unwrap();
    assert_eq!(scan.axioms.len(), 2, "expected unsafe_block + transmute");
    let graph = TaintGraph::build(&scan.sources, &scan.axioms);

    // Bodiless trait stub `crate::run` must NOT exist in graph nodes.
    assert!(!graph.nodes().contains_key("crate::run"));

    let apis = [
        "crate::api_direct",
        "crate::api_braced_alias",
        "crate::api_reexport",
        "crate::api_fn_ptr",
        "crate::api_callback",
        "crate::api_trait_obj",
        "crate::api_ufcs_trait",
    ];
    for sym in apis {
        let fwd = graph.tcb_axioms(sym).unwrap();
        assert_eq!(
            fwd.len(),
            2,
            "forward tcb_axioms({sym}) expected 2 hits, got: {fwd:?}"
        );
    }

    // Unrelated clean API with shadowed parameter `evil_leaf` must remain untainted.
    let clean = graph.tcb_axioms("crate::api_clean_unrelated").unwrap();
    assert!(
        clean.is_empty(),
        "clean API must not be tainted, got: {clean:?}"
    );

    // Reverse `voided_if_false(TCB-001)` must include ALL 7 tainted APIs and exclude clean API.
    let rev = graph.voided_if_false("TCB-001").unwrap();
    let rev_syms: Vec<&str> = rev.iter().map(|c| c.symbol.as_str()).collect();
    for sym in apis {
        assert!(
            rev_syms.contains(&sym),
            "reverse voided_if_false(TCB-001) missing {sym}; got: {rev_syms:?}"
        );
    }
    assert!(!rev_syms.contains(&"crate::api_clean_unrelated"));
}

#[test]
fn l_p2_6_receipt_and_cache_dir_reject_protected_dirs_devices_ads_and_symlinks() {
    let tmp = TempDir::new("path-guard");
    let repo = tmp.0.join("repo");
    let outside = tmp.0.join("outside");
    init_repo(&repo);
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join(".sigillum")).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let manifest = repo.join(".sigillum/spec-lock.manifest");
    fs::write(&manifest, "ORIGINAL_MANIFEST\n").unwrap();
    let victim = outside.join("victim.txt");
    fs::write(&victim, "ORIGINAL_VICTIM\n").unwrap();
    fs::write(repo.join("src/lib.rs"), "pub fn ok() -> u32 { 1 }\n").unwrap();
    commit_all(&repo, "init");

    let root_s = repo.to_string_lossy().into_owned();

    // 1. Forbidden `--receipt` destinations.
    let mut bad_receipts = vec![
        repo.join(".sigillum/spec-lock.manifest"),
        repo.join(".SIGILLUM./pwn.json"),
        repo.join(".sigillum /pwn.json"),
        repo.join(".git/limes_pwn"),
        repo.join(".GIT../limes_pwn"),
        repo.join("src/../.sigillum/pwn.json"),
        repo.join("CONIN$"),
        repo.join("CONOUT$.json"),
        repo.join("CLOCK$. "),
        repo.join("COM1"),
        repo.join("LPT9.txt"),
        repo.join("NUL"),
        PathBuf::from(format!("{}:ads", repo.join("out.json").display())),
        PathBuf::from(r"\\?\CON"),
        PathBuf::from(r"\\.\PhysicalDrive0"),
    ];
    let rec_sym = repo.join("rec_sym.json");
    if make_file_link(&victim, &rec_sym) {
        bad_receipts.push(rec_sym.clone());
    }
    let junc_dir = repo.join("junc_dir");
    if make_dir_link(&outside, &junc_dir) {
        bad_receipts.push(junc_dir.join("escape.json"));
    }

    for bad in &bad_receipts {
        let out = CliRunner::run(&[
            "diff".into(),
            "--project-root".into(),
            root_s.clone(),
            "--receipt".into(),
            bad.to_string_lossy().into_owned(),
            "--json".into(),
        ]);
        assert_ne!(
            out.exit_code,
            0,
            "expected refusal for --receipt '{}', stdout={} stderr={}",
            bad.display(),
            out.stdout,
            out.stderr
        );
    }

    assert_eq!(
        fs::read_to_string(&manifest).unwrap(),
        "ORIGINAL_MANIFEST\n"
    );
    assert_eq!(fs::read_to_string(&victim).unwrap(), "ORIGINAL_VICTIM\n");
    assert!(!repo.join(".git/limes_pwn").exists());
    assert!(!outside.join("escape.json").exists());

    // Clean up symlinks before testing valid diff/warm (Law G4 refuses in-repo symlinks).
    let _ = fs::remove_file(&rec_sym);
    let _ = fs::remove_dir(&junc_dir).or_else(|_| fs::remove_file(&junc_dir));

    // 2. Forbidden `--cache-dir` destinations on `limes warm` and `limes ready`.
    let cache_junc = tmp.0.join("cache_junc");
    let has_cache_junc = make_dir_link(&outside, &cache_junc);
    let mut bad_caches = vec![
        repo.join(".sigillum"),
        repo.join(".SIGILLUM."),
        repo.join(".git"),
        repo.join("src/../.sigillum"),
        repo.join("CONIN$"),
        repo.join("COM3"),
        PathBuf::from(format!("{}:stream", tmp.0.join("c").display())),
    ];
    if has_cache_junc {
        bad_caches.push(cache_junc.clone());
    }

    for bad in &bad_caches {
        let w = CliRunner::run(&[
            "warm".into(),
            "--project-root".into(),
            root_s.clone(),
            "--cache-dir".into(),
            bad.to_string_lossy().into_owned(),
            "--json".into(),
        ]);
        assert_ne!(
            w.exit_code,
            0,
            "warm --cache-dir '{}' must fail",
            bad.display()
        );
        let r = CliRunner::run(&[
            "ready".into(),
            "--project-root".into(),
            root_s.clone(),
            "--cache-dir".into(),
            bad.to_string_lossy().into_owned(),
            "--json".into(),
        ]);
        assert_ne!(
            r.exit_code,
            0,
            "ready --cache-dir '{}' must fail",
            bad.display()
        );
    }
    assert!(!repo.join(".sigillum/snapshot.json").exists());
    assert!(!repo.join(".git/snapshot.json").exists());
    assert!(!outside.join("snapshot.json").exists());

    // 3. `LIMES_CACHE_DIR` env var pointing to `.sigillum` refused in subprocess.
    let env_out = Command::new(env!("CARGO_BIN_EXE_limes"))
        .args(["ready", "--project-root", &root_s, "--json"])
        .env("LIMES_CACHE_DIR", repo.join(".sigillum"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(env_out.status.code(), Some(1));

    // 4. Legitimate `--receipt` and `--cache-dir` succeed cleanly.
    let good_receipt = tmp.0.join("good_receipt.json");
    let ok_diff = CliRunner::run(&[
        "diff".into(),
        "--project-root".into(),
        root_s.clone(),
        "--receipt".into(),
        good_receipt.to_string_lossy().into_owned(),
        "--json".into(),
    ]);
    assert_eq!(ok_diff.exit_code, 0, "stderr={}", ok_diff.stderr);
    assert!(good_receipt.is_file());

    let good_cache = tmp.0.join("valid_cache");
    let ok_warm = CliRunner::run(&[
        "warm".into(),
        "--project-root".into(),
        root_s,
        "--cache-dir".into(),
        good_cache.to_string_lossy().into_owned(),
        "--json".into(),
    ]);
    assert_eq!(ok_warm.exit_code, 0, "stderr={}", ok_warm.stderr);
    assert!(good_cache.join("snapshot.json").is_file());
    let _ = fs::remove_dir(&cache_junc).or_else(|_| fs::remove_file(&cache_junc));
}

#[test]
fn l_p2_7_dep_audit_scans_target_cfg_and_workspace_dependencies_without_lockfile() {
    let tmp = TempDir::new("dep-target-ws");
    let repo = tmp.0.join("repo");
    init_repo(&repo);
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/lib.rs"), "pub fn ok() -> u32 { 1 }\n").unwrap();

    // No Cargo.lock present!
    fs::write(
        repo.join("Cargo.toml"),
        r#"[package]
name = "target_dep_demo"
version = "0.1.0"
edition = "2021"

[target.'cfg(unix)'.dependencies]
libc = "0.2"

[target.'cfg(windows)'.dependencies]
winapi = { version = "0.3", features = ["winuser"] }

[target.'cfg(unix)'.build-dependencies]
cc = "1.0"

[workspace.dependencies]
serde = "1.0"
renamed_dep = { package = "ring", version = "0.17" }
target_dep_demo = { path = "." }
"#,
    )
    .unwrap();
    commit_all(&repo, "init");

    let report = DependencyAuditor::new(false).audit(&repo).unwrap();
    assert!(!report.lockfile_present);
    assert_eq!(report.external_crates, 5, "got: {:?}", report.dependencies);
    let names: Vec<&str> = report
        .dependencies
        .iter()
        .map(|d| d.crate_name.as_str())
        .collect();
    assert_eq!(names, vec!["cc", "libc", "ring", "serde", "winapi"]);

    let cli = CliRunner::run(&[
        "audit-deps".into(),
        "--project-root".into(),
        repo.to_string_lossy().into_owned(),
        "--json".into(),
        "--verbose".into(),
    ]);
    assert_eq!(cli.exit_code, 0, "stderr={}", cli.stderr);
    let parsed = JsonValue::parse(cli.stdout.trim()).unwrap();
    assert_eq!(
        parsed.get("external_crates").and_then(JsonValue::as_i64),
        Some(5)
    );
}
