//! Strict path validation for CLI/cache outputs (`--receipt`, `--cache-dir`,
//! `LIMES_CACHE_DIR`) and reusable symlink/NTFS-reparse checks.
//!
//! First principles: user-supplied write destinations MUST NEVER clobber
//! `.git/` internals, `.sigillum/` trust metadata, Windows DOS devices
//! (`CON`, `CONIN$`, `CONOUT$`, `CLOCK$`, `PRN`, `AUX`, `NUL`, `COM1`-`COM9`,
//! `LPT1`-`LPT9`), NTFS Alternate Data Streams (`:stream`), or escape via
//! leaf/ancestor symlinks or Windows directory junctions (NTFS reparse points).

use std::env;
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use crate::velum::root::{has_ntfs_ads, normalize_separators, strip_verbatim_prefix};

/// Validates write destinations (`--receipt`, `--cache-dir`) against protected
/// `.git`/`.sigillum` paths, Windows devices, ADS, and symlink/junction traversal.
pub struct OutputPathGuard;

impl OutputPathGuard {
    /// Validates a file destination path (e.g. `limes diff --receipt <PATH>`).
    pub fn validate_file_output(path: &Path, label: &str) -> Result<PathBuf, String> {
        validate_output_path(path, false, label)
    }

    /// Validates a directory destination path (e.g. `--cache-dir`, `LIMES_CACHE_DIR`, `.limes`).
    pub fn validate_dir_output(path: &Path, label: &str) -> Result<PathBuf, String> {
        validate_output_path(path, true, label)
    }

    /// Returns `true` when `meta` represents a symlink or Windows NTFS reparse point
    /// (including directory junctions and mount points).
    pub(crate) fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
        if meta.file_type().is_symlink() {
            return true;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return true;
            }
        }
        false
    }

    /// Returns `true` if any component in `raw` targets a Windows device namespace
    /// or reserved DOS device name (with or without extensions/trailing spaces/dots).
    pub(crate) fn has_reserved_dos_device(raw: &str) -> bool {
        is_device_namespace(raw) || split_after_prefix(raw).any(segment_is_dos_device)
    }

    /// Returns `true` if any path segment in `raw` normalizes (case-insensitive,
    /// NTFS trailing dots/spaces stripped) to `.git` or `.sigillum`.
    pub(crate) fn has_protected_segment(raw: &str) -> bool {
        split_after_prefix(raw).any(segment_is_protected)
    }

    /// Converts a receipt output path inside `repo_root` to a repo-relative POSIX path
    /// suitable for `Adsertio`'s `limes:<receipt_path>` pointer contract (`None` if outside).
    pub fn repo_relative_receipt(repo_root: &Path, receipt: &Path) -> Option<String> {
        let abs = if receipt.is_absolute() {
            strip_verbatim_prefix(receipt)
        } else {
            strip_verbatim_prefix(&env::current_dir().ok()?.join(receipt))
        };
        let canon_root = fs::canonicalize(repo_root)
            .map(|p| strip_verbatim_prefix(&p))
            .unwrap_or_else(|_| strip_verbatim_prefix(repo_root));
        let resolved = fs::canonicalize(&abs)
            .map(|p| strip_verbatim_prefix(&p))
            .unwrap_or_else(|_| canonicalize_deepest(&abs));
        let r = normalize_separators(&canon_root);
        let prefix = format!("{}/", r.trim_end_matches('/'));
        let f = normalize_separators(&resolved);
        let rel = if cfg!(windows) {
            (f.len() > prefix.len()
                && f.get(..prefix.len())
                    .is_some_and(|p| p.eq_ignore_ascii_case(&prefix)))
            .then(|| &f[prefix.len()..])?
        } else {
            f.strip_prefix(&prefix)?
        };
        (!rel.is_empty()
            && !rel.starts_with('/')
            && !rel.contains(':')
            && !rel
                .split('/')
                .any(|s| s.is_empty() || s == "." || s == ".."))
        .then(|| rel.to_string())
    }
}

fn canonicalize_deepest(path: &Path) -> PathBuf {
    let (mut cur, mut tail) = (path, Vec::new());
    while let Some(name) = cur.file_name() {
        tail.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            break;
        };
        if let Ok(mut c) = fs::canonicalize(parent).map(|p| strip_verbatim_prefix(&p)) {
            tail.into_iter().rev().for_each(|s| c.push(s));
            return c;
        }
        cur = parent;
    }
    path.to_path_buf()
}

fn validate_output_path(path: &Path, expect_dir: bool, label: &str) -> Result<PathBuf, String> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() {
        return Err(format!("unsafe {label} path rejected: path is empty"));
    }
    if raw.contains('\0') {
        return Err(format!("unsafe {label} path rejected: contains NUL byte"));
    }
    if is_device_namespace(&raw) {
        return Err(format!(
            "unsafe {label} path rejected: Windows device namespace '{raw}'"
        ));
    }
    if has_ntfs_ads(path) {
        return Err(format!(
            "unsafe {label} path rejected: NTFS alternate data stream '{raw}'"
        ));
    }
    if OutputPathGuard::has_reserved_dos_device(&raw) {
        return Err(format!(
            "unsafe {label} path rejected: reserved Windows DOS device name in '{raw}'"
        ));
    }
    if OutputPathGuard::has_protected_segment(&raw) {
        return Err(format!(
            "unsafe {label} path rejected: refusing protected '.git' or '.sigillum' segment in '{raw}'"
        ));
    }

    let stripped = strip_verbatim_prefix(path);
    let abs_raw = if stripped.is_absolute() {
        stripped
    } else {
        let cwd = env::current_dir()
            .map_err(|e| format!("failed to resolve current directory for {label}: {e}"))?;
        strip_verbatim_prefix(&cwd).join(stripped)
    };

    let abs_norm = lexically_normalize(&abs_raw);
    let norm_str = abs_norm.to_string_lossy();
    if OutputPathGuard::has_reserved_dos_device(&norm_str) {
        return Err(format!(
            "unsafe {label} path rejected: resolved reserved Windows DOS device name '{norm_str}'"
        ));
    }
    if OutputPathGuard::has_protected_segment(&norm_str) {
        return Err(format!(
            "unsafe {label} path rejected: resolved path enters protected '.git' or '.sigillum' ('{norm_str}')"
        ));
    }

    // Walk raw components on disk BEFORE `..` collapse so `symlink/..` cannot evade checks.
    check_path_walk(&abs_raw, label)?;
    let last_existing = check_path_walk(&abs_norm, label)?;

    if let Some(ref existing) = last_existing {
        if let Ok(canon) = fs::canonicalize(existing) {
            let canon_clean = strip_verbatim_prefix(&canon);
            let canon_str = canon_clean.to_string_lossy();
            if OutputPathGuard::has_protected_segment(&canon_str) {
                return Err(format!(
                    "unsafe {label} path rejected: canonical target enters '.git' or '.sigillum' ('{canon_str}')"
                ));
            }
        }
    }

    match fs::symlink_metadata(&abs_norm) {
        Ok(meta) => {
            if OutputPathGuard::is_symlink_or_reparse(&meta) {
                return Err(format!(
                    "unsafe {label} path rejected: refusing symlink or reparse target '{}'",
                    abs_norm.display()
                ));
            }
            if expect_dir && !meta.is_dir() {
                return Err(format!(
                    "unsafe {label} path rejected: '{}' exists and is not a directory",
                    abs_norm.display()
                ));
            }
            if !expect_dir && !meta.file_type().is_file() {
                return Err(format!(
                    "unsafe {label} path rejected: '{}' exists and is not a regular file",
                    abs_norm.display()
                ));
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!(
                "unsafe {label} path rejected: cannot stat '{}': {e}",
                abs_norm.display()
            ));
        }
    }

    Ok(abs_norm)
}

fn check_path_walk(path: &Path, label: &str) -> Result<Option<PathBuf>, String> {
    let comps: Vec<Component<'_>> = path.components().collect();
    let last_normal = comps
        .iter()
        .rposition(|c| matches!(c, Component::Normal(_)));
    let mut cur = PathBuf::new();
    let mut last_existing = None;
    let mut stopped_at_missing = false;

    for (idx, comp) in comps.iter().enumerate() {
        match comp {
            Component::Prefix(_) | Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !stopped_at_missing {
                    if let Ok(meta) = fs::symlink_metadata(&cur) {
                        if OutputPathGuard::is_symlink_or_reparse(&meta) {
                            return Err(format!(
                                "unsafe {label} path rejected: refusing symlink or reparse ancestor '{}'",
                                cur.display()
                            ));
                        }
                    }
                }
                cur.pop();
            }
            Component::Normal(seg) => {
                cur.push(seg);
                if stopped_at_missing {
                    continue;
                }
                #[cfg(target_os = "macos")]
                if matches!(cur.to_str(), Some("/var" | "/tmp" | "/etc")) {
                    continue;
                }
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if OutputPathGuard::is_symlink_or_reparse(&meta) {
                            return Err(format!(
                                "unsafe {label} path rejected: refusing symlink or reparse segment '{}'",
                                cur.display()
                            ));
                        }
                        let is_last = Some(idx) == last_normal;
                        if !is_last && !meta.is_dir() {
                            return Err(format!(
                                "unsafe {label} path rejected: ancestor '{}' is not a directory",
                                cur.display()
                            ));
                        }
                        last_existing = Some(cur.clone());
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => {
                        stopped_at_missing = true;
                    }
                    Err(e) => {
                        return Err(format!(
                            "unsafe {label} path rejected: cannot inspect '{}': {e}",
                            cur.display()
                        ));
                    }
                }
            }
        }
    }
    Ok(last_existing)
}

fn lexically_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    out
}

fn is_device_namespace(raw: &str) -> bool {
    let b = raw.as_bytes();
    let ns = |x: &[u8; 3], y: &[u8; 3]| {
        b.len() >= 3
            && (&b[..3] == x || &b[..3] == y)
            && (b.len() == 3 || matches!(b[3], b'\\' | b'/'))
    };
    if ns(br"\\.", b"//.") {
        return true;
    }
    if ns(br"\\?", b"//?") {
        let is_unc =
            b.len() >= 8 && b[4..7].eq_ignore_ascii_case(b"UNC") && matches!(b[7], b'\\' | b'/');
        let is_drive = b.len() >= 6
            && b[4].is_ascii_alphabetic()
            && b[5] == b':'
            && (b.len() == 6 || matches!(b[6], b'\\' | b'/'));
        return !is_unc && !is_drive;
    }
    false
}

fn split_after_prefix(raw: &str) -> impl Iterator<Item = &str> {
    let stripped = if let Some(r) = raw
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| raw.strip_prefix("//?/UNC/"))
    {
        r
    } else if let Some(r) = raw
        .strip_prefix(r"\\?\")
        .or_else(|| raw.strip_prefix("//?/"))
    {
        r
    } else {
        raw
    };
    let rest = if stripped.as_bytes().len() >= 2
        && stripped.as_bytes()[0].is_ascii_alphabetic()
        && stripped.as_bytes()[1] == b':'
    {
        &stripped[2..]
    } else {
        stripped
    };
    rest.split(['\\', '/']).filter(|s| !s.is_empty())
}

fn segment_is_protected(seg: &str) -> bool {
    if matches!(seg, "." | "..") {
        return false;
    }
    let trimmed = seg
        .split(':')
        .next()
        .unwrap_or(seg)
        .trim_end_matches([' ', '.']);
    trimmed.eq_ignore_ascii_case(".git") || trimmed.eq_ignore_ascii_case(".sigillum")
}

fn segment_is_dos_device(seg: &str) -> bool {
    if matches!(seg, "." | "..") {
        return false;
    }
    let base = seg
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches([' ', '.']);
    let stem = base.split('.').next().unwrap_or("").trim_end_matches(' ');
    let b = stem.as_bytes();
    (matches!(b.len(), 3 | 6 | 7)
        && ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$"]
            .iter()
            .any(|d| stem.eq_ignore_ascii_case(d)))
        || (b.len() == 4
            && (b[..3].eq_ignore_ascii_case(b"COM") || b[..3].eq_ignore_ascii_case(b"LPT"))
            && matches!(b[3], b'1'..=b'9'))
}
