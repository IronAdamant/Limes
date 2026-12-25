//! Safe recursive resolver for `include!(...)` and `#[path = "..."]` directives
//! across both working-tree disk files and git-index / git-revision blobs.
//!
//! First principles: safe in-repo literal targets (non-symlink, non-reparse,
//! bounded size/depth, cycle-checked) are scanned regardless of file extension;
//! dynamic, out-of-repo, symlinked, cyclic, missing, or unreadable targets emit
//! explicit fail-closed `unverified_include` TCB axioms.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::allowlist_sig::is_strictly_inside;
use crate::axiom_rules::Axiom;
use crate::include_scan::{candidate_rel_paths, IncludeDirective};
use crate::path_guard::OutputPathGuard;
use crate::velum::root::strip_verbatim_prefix;

const MAX_INCLUDE_DEPTH: usize = 16;
const MAX_INCLUDE_BYTES: u64 = 16 * 1024 * 1024;

/// Resolves and recursively scans `IncludeDirective` targets on disk or from git blobs.
pub struct IncludeResolver;

impl IncludeResolver {
    /// Resolves and recursively scans safe in-repo literal targets on disk, failing
    /// closed on dynamic, out-of-repo, symlinked/reparse, cyclic, or unreadable targets.
    pub(crate) fn resolve_workspace(
        repo_root: &Path,
        directives: &[IncludeDirective],
        visited: &mut BTreeSet<String>,
        axioms: &mut Vec<Axiom>,
        sources: &mut BTreeMap<String, String>,
    ) {
        let canon_root = fs::canonicalize(repo_root)
            .map(|p| strip_verbatim_prefix(&p))
            .unwrap_or_else(|_| strip_verbatim_prefix(repo_root));
        let mut active = BTreeSet::new();
        resolve_recursive(
            &|candidates, allow_dir| load_disk_candidate(&canon_root, candidates, allow_dir),
            directives,
            0,
            &mut active,
            visited,
            axioms,
            sources,
        );
    }

    /// Resolves and recursively scans safe in-repo literal targets from git blobs
    /// (`--staged` index or base git revision), failing closed on symlinks/missing/out-of-repo.
    pub(crate) fn resolve_git_blobs(
        entries: &BTreeMap<String, String>,
        read_blob: &dyn Fn(&str) -> Result<Vec<u8>, String>,
        directives: &[IncludeDirective],
        visited: &mut BTreeSet<String>,
        axioms: &mut Vec<Axiom>,
        sources: &mut BTreeMap<String, String>,
    ) {
        let mut active = BTreeSet::new();
        resolve_recursive(
            &|candidates, allow_dir| load_git_candidate(entries, read_blob, candidates, allow_dir),
            directives,
            0,
            &mut active,
            visited,
            axioms,
            sources,
        );
    }
}

enum LoadedTarget {
    File { rel: String, content: String },
    InlineDir,
}

type TargetLoader<'a> = &'a dyn Fn(&[String], bool) -> Result<LoadedTarget, &'static str>;

fn resolve_recursive(
    loader: TargetLoader<'_>,
    directives: &[IncludeDirective],
    depth: usize,
    active: &mut BTreeSet<String>,
    visited: &mut BTreeSet<String>,
    axioms: &mut Vec<Axiom>,
    sources: &mut BTreeMap<String, String>,
) {
    for dir in directives {
        if depth >= MAX_INCLUDE_DEPTH {
            axioms.push(dir.to_unverified_axiom("depth_exceeded"));
            continue;
        }
        let Some(ref raw_lit) = dir.literal_target else {
            axioms.push(dir.to_unverified_axiom("dynamic"));
            continue;
        };
        let Some(candidates) = candidate_rel_paths(dir, raw_lit) else {
            axioms.push(dir.to_unverified_axiom("out_of_repo"));
            continue;
        };
        let (target_rel, src) = match loader(&candidates, dir.is_inline_mod) {
            Ok(LoadedTarget::InlineDir) => continue,
            Ok(LoadedTarget::File { rel, content }) => (rel, content),
            Err(reason) => {
                axioms.push(dir.to_unverified_axiom(reason));
                continue;
            }
        };
        if active.contains(&target_rel) {
            axioms.push(dir.to_unverified_axiom("cycle"));
            continue;
        }
        if !visited.insert(target_rel.clone()) {
            continue;
        }
        let (child_axioms, child_dirs) = Axiom::scan_source_with_directives(&target_rel, &src);
        axioms.extend(child_axioms);
        sources.insert(target_rel.clone(), src);
        active.insert(target_rel.clone());
        resolve_recursive(
            loader,
            &child_dirs,
            depth + 1,
            active,
            visited,
            axioms,
            sources,
        );
        active.remove(&target_rel);
    }
}

fn load_disk_candidate(
    canon_root: &Path,
    candidates: &[String],
    allow_dir: bool,
) -> Result<LoadedTarget, &'static str> {
    let mut bad_reason: Option<&'static str> = None;
    for rel in candidates {
        match inspect_disk_target(canon_root, rel, allow_dir) {
            Ok((_, true)) => return Ok(LoadedTarget::InlineDir),
            Ok((full, false)) => {
                let content = fs::read_to_string(&full).map_err(|_| "unreadable")?;
                return Ok(LoadedTarget::File {
                    rel: rel.clone(),
                    content,
                });
            }
            Err("missing") => {}
            Err(r) => {
                bad_reason = Some(r);
                break;
            }
        }
    }
    Err(bad_reason.unwrap_or("missing"))
}

fn inspect_disk_target(
    canon_root: &Path,
    rel: &str,
    allow_dir: bool,
) -> Result<(PathBuf, bool), &'static str> {
    let mut cur = canon_root.to_path_buf();
    let segs: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
    if segs.is_empty() {
        return Err("out_of_repo");
    }
    for (idx, seg) in segs.iter().enumerate() {
        cur.push(seg);
        let meta = match fs::symlink_metadata(&cur) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err("missing"),
            Err(_) => return Err("unreadable"),
        };
        if OutputPathGuard::is_symlink_or_reparse(&meta) {
            return Err("symlink");
        }
        let is_last = idx + 1 == segs.len();
        if !is_last && !meta.is_dir() {
            return Err("unreadable");
        }
        if is_last {
            if !is_strictly_inside(&cur, canon_root) {
                return Err("out_of_repo");
            }
            if meta.is_dir() {
                return if allow_dir {
                    Ok((cur, true))
                } else {
                    Err("unreadable")
                };
            }
            if !meta.file_type().is_file() || meta.len() > MAX_INCLUDE_BYTES {
                return Err("unreadable");
            }
        }
    }
    Ok((cur, false))
}

fn load_git_candidate(
    entries: &BTreeMap<String, String>,
    read_blob: &dyn Fn(&str) -> Result<Vec<u8>, String>,
    candidates: &[String],
    allow_dir: bool,
) -> Result<LoadedTarget, &'static str> {
    for rel in candidates {
        if let Some(mode) = entries.get(rel) {
            if mode == "120000" {
                return Err("symlink");
            }
            if mode != "160000" {
                let bytes = read_blob(rel).map_err(|_| "unreadable")?;
                if bytes.len() as u64 > MAX_INCLUDE_BYTES {
                    return Err("unreadable");
                }
                let content = String::from_utf8(bytes).map_err(|_| "unreadable")?;
                return Ok(LoadedTarget::File {
                    rel: rel.clone(),
                    content,
                });
            }
        } else if allow_dir {
            let prefix = format!("{rel}/");
            if entries.keys().any(|k| k.starts_with(&prefix)) {
                return Ok(LoadedTarget::InlineDir);
            }
        }
    }
    Err("missing")
}
