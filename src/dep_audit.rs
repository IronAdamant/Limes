//! Cargo dependency & compile-time trust-boundary auditor (`tcb_audit_deps`).
//!
//! First principles: third-party crates, `build.rs` build scripts, and
//! `proc-macro = true` crates all expand the Trusted Computing Base (TCB).
//! Build scripts and procedural macros execute arbitrary host code during
//! `cargo build`, bypassing runtime isolation completely. This module parses
//! `Cargo.lock` and workspace `Cargo.toml` manifests purely with `velum::toml`
//! to distinguish zero-dependency pure-`std` workspaces (`external_crates: 0`)
//! from workspaces that pull in unverified dependencies or compile-time hooks.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::axiom_scan::find_in_repo_symlinks;
use crate::git_exec::GitExec;
use crate::velum::toml::{self, TomlValue};

/// One audited external dependency or compile-time trust boundary record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditedDependency {
    pub crate_name: String,
    pub version: String,
    pub source: Option<String>,
    pub has_build_script: bool,
    pub is_proc_macro: bool,
    pub trust_boundary_reason: String,
}

/// One detected `build.rs` or custom `[package].build` compile-time script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildScriptBoundary {
    pub crate_name: String,
    pub script_path: String,
    pub trust_boundary_reason: String,
}

/// One detected `proc-macro = true` compile-time code-generation crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcMacroBoundary {
    pub crate_name: String,
    pub manifest_path: String,
    pub trust_boundary_reason: String,
}

/// Complete workspace dependency and compile-time trust-boundary audit report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepAuditReport {
    pub workspace_crates: Vec<String>,
    pub external_crates: usize,
    pub lockfile_present: bool,
    pub build_scripts: Vec<BuildScriptBoundary>,
    pub proc_macro_crates: Vec<ProcMacroBoundary>,
    pub dependencies: Vec<AuditedDependency>,
}

/// Pure-`std` Cargo manifest and lockfile trust-boundary auditor.
#[derive(Debug, Clone, Default)]
pub struct DependencyAuditor {
    pub allow_home_root: bool,
}

impl DependencyAuditor {
    /// Creates a new auditor with optional `$HOME` refusal override.
    pub fn new(allow_home_root: bool) -> Self {
        Self { allow_home_root }
    }

    /// Audits `Cargo.lock`, workspace `Cargo.toml` manifests, `build.rs` scripts,
    /// and `proc-macro = true` crates across `repo_root`, failing closed on Law G4
    /// symlink escapes or skipped files.
    pub fn audit(&self, repo_root: &Path) -> Result<DepAuditReport, String> {
        self.audit_inner(repo_root, true)
    }

    /// Same as [`Self::audit`], allowing callers that already enforce Law G4
    /// denominator accounting (`scan` / `diff`) to still render structured JSON
    /// failure reports with `skipped_file_count > 0`.
    pub(crate) fn audit_for_ledger(&self, repo_root: &Path) -> Result<DepAuditReport, String> {
        self.audit_inner(repo_root, false)
    }

    fn audit_inner(
        &self,
        repo_root: &Path,
        fail_on_symlink: bool,
    ) -> Result<DepAuditReport, String> {
        let union = GitExec::collect_git_union(repo_root, self.allow_home_root)
            .map_err(|e| e.to_string())?;
        if fail_on_symlink {
            let in_repo_syms = find_in_repo_symlinks(&union)?;
            let bad_escapes: BTreeSet<&str> = union
                .symlink_escapes
                .iter()
                .chain(union.skipped_entries.iter())
                .filter(|p| !p.starts_with(".limes/"))
                .map(String::as_str)
                .collect();
            if !bad_escapes.is_empty() || !in_repo_syms.is_empty() {
                return Err(format!(
                    "law_g4_denominator_failed:incomplete_scan ({} symlink/skipped file(s))",
                    bad_escapes.len() + in_repo_syms.len()
                ));
            }
        }
        let root = &union.repo_root;

        let mut workspace_crates: BTreeSet<String> = BTreeSet::new();
        let mut build_scripts: Vec<BuildScriptBoundary> = Vec::new();
        let mut proc_macro_crates: Vec<ProcMacroBoundary> = Vec::new();
        let mut build_crates_set: BTreeSet<String> = BTreeSet::new();
        let mut proc_macro_set: BTreeSet<String> = BTreeSet::new();
        let mut manifest_declared_deps: BTreeMap<String, String> = BTreeMap::new();

        // Collect all Cargo.toml paths from the Law G4 union (plus root Cargo.toml).
        let mut manifest_rels: BTreeSet<String> = union
            .files
            .iter()
            .filter(|f| f.as_str() == "Cargo.toml" || f.ends_with("/Cargo.toml"))
            .cloned()
            .collect();
        if root.join("Cargo.toml").is_file() {
            manifest_rels.insert("Cargo.toml".to_string());
        }

        let union_files_set: BTreeSet<&str> = union.files.iter().map(String::as_str).collect();

        for rel in &manifest_rels {
            let full = root.join(rel);
            if fs::symlink_metadata(&full).is_ok_and(|m| m.file_type().is_symlink()) {
                return Err(format!(
                    "law_g4_denominator_failed:incomplete_scan (symlink manifest '{rel}')"
                ));
            }
            let raw =
                fs::read_to_string(&full).map_err(|e| format!("failed to read '{rel}': {e}"))?;
            let clean = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw);
            let parsed =
                toml::parse(clean).map_err(|e| format!("failed to parse TOML '{rel}': {e}"))?;

            let dir_rel = parent_rel(rel);
            let pkg_name = toml::get_path(&parsed, "package.name")
                .and_then(TomlValue::as_str)
                .map(str::to_string);

            if let Some(ref name) = pkg_name {
                workspace_crates.insert(name.clone());
                inspect_build_script(
                    root,
                    &union_files_set,
                    &dir_rel,
                    name,
                    &parsed,
                    &mut build_scripts,
                    &mut build_crates_set,
                );
                inspect_proc_macro(
                    rel,
                    name,
                    &parsed,
                    &mut proc_macro_crates,
                    &mut proc_macro_set,
                );
            }

            collect_manifest_deps(&parsed, &mut manifest_declared_deps);
        }

        // Parse Cargo.lock if present at workspace root.
        let lock_path = root.join("Cargo.lock");
        if fs::symlink_metadata(&lock_path).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(
                "law_g4_denominator_failed:incomplete_scan (symlink Cargo.lock)".to_string(),
            );
        }
        let (lockfile_present, mut dependencies) = if lock_path.is_file() {
            let raw_lock = fs::read_to_string(&lock_path)
                .map_err(|e| format!("failed to read Cargo.lock: {e}"))?;
            let clean_lock = raw_lock.strip_prefix('\u{FEFF}').unwrap_or(&raw_lock);
            let parsed_lock =
                toml::parse(clean_lock).map_err(|e| format!("failed to parse Cargo.lock: {e}"))?;
            let deps = extract_lockfile_external_deps(
                &parsed_lock,
                &workspace_crates,
                &build_crates_set,
                &proc_macro_set,
            );
            (true, deps)
        } else {
            let deps = manifest_declared_deps
                .into_iter()
                .filter(|(name, _)| !workspace_crates.contains(name))
                .map(|(name, ver)| AuditedDependency {
                    has_build_script: build_crates_set.contains(&name),
                    is_proc_macro: proc_macro_set.contains(&name),
                    crate_name: name,
                    version: ver,
                    source: None,
                    trust_boundary_reason: "declared external dependency (Cargo.lock absent)"
                        .to_string(),
                })
                .collect();
            (false, deps)
        };

        dependencies.sort_by(|a, b| {
            a.crate_name
                .cmp(&b.crate_name)
                .then_with(|| a.version.cmp(&b.version))
        });
        build_scripts.sort_by(|a, b| {
            a.crate_name
                .cmp(&b.crate_name)
                .then_with(|| a.script_path.cmp(&b.script_path))
        });
        proc_macro_crates.sort_by(|a, b| a.crate_name.cmp(&b.crate_name));

        let external_crates = dependencies.len();

        Ok(DepAuditReport {
            workspace_crates: workspace_crates.into_iter().collect(),
            external_crates,
            lockfile_present,
            build_scripts,
            proc_macro_crates,
            dependencies,
        })
    }
}

fn parent_rel(rel: &str) -> String {
    match rel.rsplit_once('/') {
        Some((dir, _)) => dir.to_string(),
        None => String::new(),
    }
}

fn join_rel(dir_rel: &str, child: &str) -> String {
    let clean = child.replace('\\', "/");
    let clean = clean.strip_prefix("./").unwrap_or(&clean);
    if dir_rel.is_empty() {
        clean.to_string()
    } else {
        format!("{dir_rel}/{clean}")
    }
}

fn inspect_build_script(
    root: &Path,
    union_files: &BTreeSet<&str>,
    dir_rel: &str,
    crate_name: &str,
    manifest: &TomlValue,
    out: &mut Vec<BuildScriptBoundary>,
    crate_set: &mut BTreeSet<String>,
) {
    let build_val = toml::get_path(manifest, "package.build");
    if let Some(TomlValue::Bool(false)) = build_val {
        return;
    }
    if let Some(TomlValue::Str(custom)) = build_val {
        let script_rel = join_rel(dir_rel, custom);
        crate_set.insert(crate_name.to_string());
        out.push(BuildScriptBoundary {
            crate_name: crate_name.to_string(),
            script_path: script_rel,
            trust_boundary_reason:
                "custom package.build script executes arbitrary code at compile time".to_string(),
        });
        return;
    }

    let default_rel = join_rel(dir_rel, "build.rs");
    if union_files.contains(default_rel.as_str()) || root.join(&default_rel).is_file() {
        crate_set.insert(crate_name.to_string());
        out.push(BuildScriptBoundary {
            crate_name: crate_name.to_string(),
            script_path: default_rel,
            trust_boundary_reason: "build.rs script executes arbitrary code at compile time"
                .to_string(),
        });
    }
}

fn inspect_proc_macro(
    manifest_rel: &str,
    crate_name: &str,
    manifest: &TomlValue,
    out: &mut Vec<ProcMacroBoundary>,
    crate_set: &mut BTreeSet<String>,
) {
    let is_pm = toml::get_path(manifest, "lib.proc-macro")
        .and_then(TomlValue::as_bool)
        .unwrap_or(false)
        || toml::get_path(manifest, "lib.proc_macro")
            .and_then(TomlValue::as_bool)
            .unwrap_or(false);
    if is_pm {
        crate_set.insert(crate_name.to_string());
        out.push(ProcMacroBoundary {
            crate_name: crate_name.to_string(),
            manifest_path: manifest_rel.to_string(),
            trust_boundary_reason:
                "proc-macro crate executes arbitrary code and emits uninspected tokens at compile time"
                    .to_string(),
        });
    }
}

fn collect_dep_table(entries: &[(String, TomlValue)], out: &mut BTreeMap<String, String>) {
    for (dep_name, spec) in entries {
        let (real_name, ver) = match spec {
            TomlValue::Str(v) => (dep_name.as_str(), v.clone()),
            TomlValue::Table(_) => {
                let pkg = spec
                    .get("package")
                    .and_then(TomlValue::as_str)
                    .unwrap_or(dep_name.as_str());
                let v = spec
                    .get("version")
                    .and_then(TomlValue::as_str)
                    .unwrap_or("path-or-workspace")
                    .to_string();
                (pkg, v)
            }
            _ => (dep_name.as_str(), "unknown".to_string()),
        };
        out.entry(real_name.to_string()).or_insert(ver);
    }
}

fn collect_manifest_deps(manifest: &TomlValue, out: &mut BTreeMap<String, String>) {
    let sections = ["dependencies", "dev-dependencies", "build-dependencies"];
    for section in sections {
        if let Some(entries) = manifest.get(section).and_then(TomlValue::as_table) {
            collect_dep_table(entries, out);
        }
    }
    if let Some(targets) = manifest.get("target").and_then(TomlValue::as_table) {
        for (_, target_cfg) in targets {
            for section in sections {
                if let Some(entries) = target_cfg.get(section).and_then(TomlValue::as_table) {
                    collect_dep_table(entries, out);
                }
            }
        }
    }
    if let Some(ws) = manifest.get("workspace") {
        if let Some(entries) = ws.get("dependencies").and_then(TomlValue::as_table) {
            collect_dep_table(entries, out);
        }
    }
}

fn extract_lockfile_external_deps(
    lock: &TomlValue,
    workspace_crates: &BTreeSet<String>,
    build_crates: &BTreeSet<String>,
    proc_macro_crates: &BTreeSet<String>,
) -> Vec<AuditedDependency> {
    let Some(packages) = lock.get("package").and_then(TomlValue::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for pkg in packages {
        let Some(name) = pkg.get("name").and_then(TomlValue::as_str) else {
            continue;
        };
        let source = pkg
            .get("source")
            .and_then(TomlValue::as_str)
            .map(str::to_string);
        if workspace_crates.contains(name) && source.is_none() {
            continue;
        }
        let version = pkg
            .get("version")
            .and_then(TomlValue::as_str)
            .unwrap_or("0.0.0")
            .to_string();

        let has_build = build_crates.contains(name);
        let is_pm = proc_macro_crates.contains(name) || looks_like_proc_macro_pkg(name, pkg);
        let reason = if is_pm {
            "external proc-macro crate executes arbitrary compile-time code".to_string()
        } else if has_build {
            "external crate with compile-time build script".to_string()
        } else if source.is_some() {
            "external transitive third-party crate in Cargo.lock".to_string()
        } else {
            "non-workspace path crate in Cargo.lock".to_string()
        };

        out.push(AuditedDependency {
            crate_name: name.to_string(),
            version,
            source,
            has_build_script: has_build,
            is_proc_macro: is_pm,
            trust_boundary_reason: reason,
        });
    }
    out
}

fn looks_like_proc_macro_pkg(name: &str, pkg: &TomlValue) -> bool {
    let name_hint = name.ends_with("-derive")
        || name.ends_with("_derive")
        || name.ends_with("-macro")
        || name.ends_with("-macros")
        || name.ends_with("_macros");
    if !name_hint {
        return false;
    }
    let deps = pkg
        .get("dependencies")
        .and_then(TomlValue::as_array)
        .map(|arr| {
            arr.iter().filter_map(TomlValue::as_str).any(|d| {
                d.starts_with("proc-macro2") || d.starts_with("syn") || d.starts_with("quote")
            })
        })
        .unwrap_or(false);
    deps
}
