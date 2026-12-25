//! Mechanical zero-external-dependency & `#![forbid(unsafe_code)]` enforcement.

use std::fs;
use std::path::Path;

use limes::velum::toml::{self, TomlValue};

#[test]
fn cargo_toml_has_zero_dependencies() {
    let manifest_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let raw = fs::read_to_string(&manifest_path).expect("read Cargo.toml");
    let parsed = toml::parse(&raw).expect("parse Cargo.toml");

    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(tbl) = parsed.get(section).and_then(TomlValue::as_table) {
            assert!(
                tbl.is_empty(),
                "[{section}] must be empty; found {} dependency entries",
                tbl.len()
            );
        }
    }
}

#[test]
fn cargo_lock_contains_strictly_one_package_limes() {
    let lock_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.lock");
    let raw = fs::read_to_string(&lock_path).expect("read Cargo.lock");
    let parsed = toml::parse(&raw).expect("parse Cargo.lock");

    let packages = parsed
        .get("package")
        .and_then(TomlValue::as_array)
        .expect("Cargo.lock [[package]] array");
    assert_eq!(
        packages.len(),
        1,
        "Cargo.lock must contain strictly 1 package (limes), found {}",
        packages.len()
    );
    assert_eq!(
        packages[0].get("name").and_then(TomlValue::as_str),
        Some("limes")
    );
}

#[test]
fn crate_and_binaries_forbid_unsafe_code() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for rel in ["src/lib.rs", "src/main.rs", "src/bin/limes-mcp.rs"] {
        let src = fs::read_to_string(root.join(rel)).expect("read entrypoint");
        assert!(
            src.contains("#![forbid(unsafe_code)]"),
            "{rel} must enforce #![forbid(unsafe_code)]"
        );
    }
}
