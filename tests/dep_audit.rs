//! Integration tests for `DependencyAuditor` (`Cargo.lock`, workspace `Cargo.toml`,
//! `build.rs` scripts, custom `package.build`, and `proc-macro = true` crates).

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use limes::dep_audit::DependencyAuditor;
use limes::velum::crypto::id_hex;

struct TempRepo(PathBuf);

impl TempRepo {
    fn new(tag: &str) -> Self {
        let dir = env::temp_dir().join(format!("limes-deps-{tag}-{}", id_hex(6)));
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
fn zero_dep_workspace_reports_zero_external_crates_and_zero_compile_hooks() {
    let repo = TempRepo::new("zero");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"pure_std_app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n",
    );
    repo.write(
        "Cargo.lock",
        "version = 4\n\n[[package]]\nname = \"pure_std_app\"\nversion = \"0.1.0\"\n",
    );
    repo.write("src/main.rs", "fn main() {}\n");

    let report = DependencyAuditor::new(false)
        .audit(&repo.0)
        .expect("audit zero-dep");

    assert_eq!(report.workspace_crates, vec!["pure_std_app"]);
    assert_eq!(report.external_crates, 0);
    assert!(report.lockfile_present);
    assert!(report.build_scripts.is_empty());
    assert!(report.proc_macro_crates.is_empty());
    assert!(report.dependencies.is_empty());
}

#[test]
fn multi_dep_workspace_flags_external_crates_build_scripts_and_proc_macros() {
    let repo = TempRepo::new("multi");
    repo.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/app\", \"crates/my_macros\", \"crates/sys_bind\"]\n",
    );
    repo.write(
        "crates/app/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write("crates/app/src/main.rs", "fn main() {}\n");

    // Workspace proc-macro crate
    repo.write(
        "crates/my_macros/Cargo.toml",
        "[package]\nname = \"my_macros\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\nproc-macro = true\n",
    );
    repo.write("crates/my_macros/src/lib.rs", "pub fn m() {}\n");

    // Workspace crate with custom build script + another with default build.rs
    repo.write(
        "crates/sys_bind/Cargo.toml",
        "[package]\nname = \"sys_bind\"\nversion = \"0.1.0\"\nedition = \"2021\"\nbuild = \"custom_gen.rs\"\n",
    );
    repo.write("crates/sys_bind/custom_gen.rs", "fn main() {}\n");
    repo.write("crates/sys_bind/src/lib.rs", "pub fn s() {}\n");
    repo.write("crates/app/build.rs", "fn main() {}\n");

    repo.write(
        "Cargo.lock",
        r#"version = 4

[[package]]
name = "app"
version = "0.1.0"
dependencies = ["my_macros", "serde", "serde_derive"]

[[package]]
name = "my_macros"
version = "0.1.0"

[[package]]
name = "sys_bind"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "serde_derive"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"
dependencies = ["proc-macro2", "quote", "syn"]
"#,
    );

    let report = DependencyAuditor::new(false)
        .audit(&repo.0)
        .expect("audit multi-dep");

    assert_eq!(
        report.workspace_crates,
        vec!["app", "my_macros", "sys_bind"]
    );
    assert_eq!(report.external_crates, 2);
    assert_eq!(report.build_scripts.len(), 2);
    assert!(report
        .build_scripts
        .iter()
        .any(|b| b.crate_name == "app" && b.script_path == "crates/app/build.rs"));
    assert!(report
        .build_scripts
        .iter()
        .any(|b| b.crate_name == "sys_bind" && b.script_path == "crates/sys_bind/custom_gen.rs"));

    assert_eq!(report.proc_macro_crates.len(), 1);
    assert_eq!(report.proc_macro_crates[0].crate_name, "my_macros");

    let serde_derive = report
        .dependencies
        .iter()
        .find(|d| d.crate_name == "serde_derive")
        .expect("serde_derive external dep");
    assert!(serde_derive.is_proc_macro);
}
