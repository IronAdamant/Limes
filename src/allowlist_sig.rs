//! OpenSSH `ssh-keygen` detached signature verifier and symlink/reparse-safe
//! `<os-home>/.config/sigillum/allowed_signers` trust-anchor resolver.
//!
//! First principles:
//! 1. Never trust `USERPROFILE`, `HOME`, `HOMEDRIVE`, `HOMEPATH`, `PATH`, or
//!    unvalidated `SystemRoot`/`ProgramData` env vars for the human trust root.
//! 2. Resolve the true OS account profile directory via trusted OS queries
//!    (`System32\whoami.exe` + `System32\reg.exe` on Windows under `env_clear()`
//!    and `CREATE_NO_WINDOW`; `/usr/bin/id` + `/etc/passwd`/`getent` on Unix)
//!    while preserving `#![forbid(unsafe_code)]`.
//! 3. Verify EVERY ancestor segment from root through `home` down to
//!    `allowed_signers` is a non-symlink, non-NTFS-reparse directory or regular file.

use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::allowlist::SIGILLUM_NAMESPACE;
use crate::velum::crypto::id_hex;
use crate::velum::os_tools::run_with_deadline;
use crate::velum::root::{normalize_separators, strip_verbatim_prefix};

/// Stateless OpenSSH signature and trust-anchor verifier for `SigillumAllowlist`.
pub struct AllowlistSigVerifier;

impl AllowlistSigVerifier {
    /// Resolves the true OS account profile directory, ignoring `USERPROFILE`/`HOME`.
    pub fn os_account_home_dir() -> Option<PathBuf> {
        os_account_home_inner().filter(|p| p.is_absolute())
    }

    /// Resolves `<home>/.config/sigillum/allowed_signers`, verifying `home` itself
    /// and every ancestor/leaf segment is non-symlink and non-reparse.
    pub fn resolve_allowed_signers_under_home(home: &Path) -> Result<PathBuf, String> {
        if !home.is_absolute() {
            return Err("OS home directory must be absolute".to_string());
        }
        let target = home
            .join(".config")
            .join("sigillum")
            .join("allowed_signers");
        check_ancestors_no_symlinks(&target, true)?;
        Ok(strip_verbatim_prefix(&target))
    }

    /// Resolves the OS-standard absolute path to `ssh-keygen` (never project-local or `PATH`).
    pub fn os_ssh_keygen_path() -> Option<PathBuf> {
        #[cfg(windows)]
        {
            let sys_root = trusted_windows_system_root()?;
            let mut candidates = vec![sys_root
                .join("System32")
                .join("OpenSSH")
                .join("ssh-keygen.exe")];
            if let Some(drive) = windows_drive_prefix(&sys_root) {
                candidates.push(PathBuf::from(format!(
                    r"{drive}\Program Files\Git\usr\bin\ssh-keygen.exe"
                )));
            }
            candidates
                .into_iter()
                .find(|p| check_ancestors_no_symlinks(p, true).is_ok())
        }
        #[cfg(unix)]
        {
            [
                "/usr/bin/ssh-keygen",
                "/bin/ssh-keygen",
                "/usr/local/bin/ssh-keygen",
                "/opt/homebrew/bin/ssh-keygen",
            ]
            .into_iter()
            .map(PathBuf::from)
            .find(|p| check_ancestors_no_symlinks(p, true).is_ok())
        }
        #[cfg(not(any(windows, unix)))]
        {
            None
        }
    }

    /// Verifies a detached OpenSSH signature file on disk under `canon_root`.
    pub(crate) fn verify_disk_sig(
        canon_root: &Path,
        sig_path: &Path,
        payload: &[u8],
        signers_override: Option<&Path>,
    ) -> Result<(), String> {
        let meta = fs::symlink_metadata(sig_path)
            .map_err(|_| "missing detached signature '.sigillum/allowlist.json.sig'".to_string())?;
        if is_symlink_or_reparse(&meta)
            || !meta.file_type().is_file()
            || !is_strictly_inside(sig_path, canon_root)
        {
            return Err(
                "'.sigillum/allowlist.json.sig' must be an in-repo regular file".to_string(),
            );
        }
        Self::verify_sig_path(sig_path, payload, signers_override)
    }

    /// Verifies raw detached OpenSSH signature bytes (e.g. read from git staged index)
    /// using an ephemeral temp `.sig` file removed unconditionally on `Drop`.
    pub(crate) fn verify_staged_sig_bytes(
        sig_bytes: &[u8],
        payload: &[u8],
        signers_override: Option<&Path>,
    ) -> Result<(), String> {
        let tmp = env::temp_dir().join(format!(
            "limes-staged-sig-{}-{}.sig",
            std::process::id(),
            id_hex(8)
        ));
        struct TmpGuard(PathBuf);
        impl Drop for TmpGuard {
            fn drop(&mut self) {
                let _ = fs::remove_file(&self.0);
            }
        }
        fs::write(&tmp, sig_bytes)
            .map_err(|e| format!("failed to materialize staged signature: {e}"))?;
        let _guard = TmpGuard(tmp.clone());
        Self::verify_sig_path(&tmp, payload, signers_override)
    }

    fn verify_sig_path(
        sig_path: &Path,
        payload: &[u8],
        signers_override: Option<&Path>,
    ) -> Result<(), String> {
        let bin = Self::os_ssh_keygen_path().ok_or("OS ssh-keygen not found")?;
        let signers = resolve_allowed_signers_no_symlinks(signers_override)?;

        let bin_s = bin.to_string_lossy().into_owned();
        let signers_s = strip_verbatim_prefix(&signers)
            .to_string_lossy()
            .into_owned();
        let sig_s = strip_verbatim_prefix(sig_path)
            .to_string_lossy()
            .into_owned();
        let env_owned = trusted_ssh_env();
        let env_refs: Vec<(&str, &str)> = env_owned
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();

        let find = run_with_deadline(
            &bin_s,
            &["-Y", "find-principals", "-s", &sig_s, "-f", &signers_s],
            None,
            Duration::from_secs(10),
            64 * 1024,
            &env_refs,
        )
        .map_err(|e| format!("ssh-keygen find-principals failed: {e}"))?;
        if find.timed_out || find.exit_code != 0 {
            let stderr = String::from_utf8_lossy(&find.stderr);
            let stdout = String::from_utf8_lossy(&find.stdout);
            return Err(format!(
                "unauthorized signer (exit {}): {}{}",
                find.exit_code,
                stderr.trim(),
                stdout.trim()
            ));
        }

        for principal in String::from_utf8_lossy(&find.stdout)
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
        {
            let ver = run_with_deadline(
                &bin_s,
                &[
                    "-Y",
                    "verify",
                    "-f",
                    &signers_s,
                    "-I",
                    principal,
                    "-n",
                    SIGILLUM_NAMESPACE,
                    "-s",
                    &sig_s,
                ],
                Some(payload),
                Duration::from_secs(10),
                64 * 1024,
                &env_refs,
            )
            .map_err(|e| format!("ssh-keygen verify failed: {e}"))?;
            if !ver.timed_out && ver.exit_code == 0 {
                return Ok(());
            }
        }
        Err(format!(
            "OpenSSH signature invalid under namespace '{SIGILLUM_NAMESPACE}'"
        ))
    }
}

/// Resolves `<os-home>/.config/sigillum/allowed_signers` while strictly refusing
/// symlinks/NTFS reparse points on EVERY segment from root through `home` down
/// to `allowed_signers` (and on any test `signers_override`).
pub(crate) fn resolve_allowed_signers_no_symlinks(
    override_path: Option<&Path>,
) -> Result<PathBuf, String> {
    if let Some(p) = override_path {
        check_ancestors_no_symlinks(p, true)?;
        return Ok(strip_verbatim_prefix(p));
    }
    let home = AllowlistSigVerifier::os_account_home_dir()
        .ok_or("cannot resolve true OS account home for allowed_signers")?;
    AllowlistSigVerifier::resolve_allowed_signers_under_home(&home)
}

pub(crate) fn is_strictly_inside(path: &Path, canon_root: &Path) -> bool {
    let Ok(canon_p) = fs::canonicalize(path) else {
        return false;
    };
    let p_s = normalize_separators(&strip_verbatim_prefix(&canon_p));
    let r_s = normalize_separators(&strip_verbatim_prefix(canon_root));
    let r_trim = r_s.trim_end_matches('/');
    let (p_cmp, r_cmp) = if cfg!(windows) {
        (p_s.to_ascii_lowercase(), r_trim.to_ascii_lowercase())
    } else {
        (p_s, r_trim.to_string())
    };
    p_cmp
        .strip_prefix(&r_cmp)
        .map(|rest| rest.starts_with('/'))
        .unwrap_or(false)
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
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

fn check_ancestors_no_symlinks(path: &Path, expect_file: bool) -> Result<(), String> {
    let comps: Vec<Component<'_>> = path.components().collect();
    if comps.iter().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!("refusing `..` traversal in '{}'", path.display()));
    }
    let last_normal = comps
        .iter()
        .rposition(|c| matches!(c, Component::Normal(_)));
    let mut cur = PathBuf::new();
    for (idx, comp) in comps.iter().enumerate() {
        match comp {
            Component::Prefix(_) | Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => unreachable!(),
            Component::Normal(seg) => {
                cur.push(seg);
                #[cfg(target_os = "macos")]
                if matches!(cur.to_str(), Some("/var" | "/tmp" | "/etc")) {
                    continue;
                }
                let is_last = Some(idx) == last_normal;
                let meta = fs::symlink_metadata(&cur).map_err(|e| {
                    format!("allowed_signers unavailable at '{}': {e}", cur.display())
                })?;
                if is_symlink_or_reparse(&meta) {
                    return Err(format!(
                        "refusing symlink or reparse segment '{}' in allowed_signers path",
                        cur.display()
                    ));
                }
                if !is_last && !meta.is_dir() {
                    return Err(format!("invalid directory segment '{}'", cur.display()));
                }
                if is_last && expect_file && !meta.file_type().is_file() {
                    return Err(format!(
                        "allowed_signers '{}' is not a regular file",
                        cur.display()
                    ));
                }
            }
        }
    }
    Ok(())
}

fn trusted_ssh_env() -> Vec<(String, String)> {
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut out = vec![("PATH".to_string(), String::new())];
    #[cfg(windows)]
    if let Some(sys_root) = trusted_windows_system_root() {
        if let Some(drive) = windows_drive_prefix(&sys_root) {
            out.push(("ProgramData".to_string(), format!(r"{drive}\ProgramData")));
        }
        out.push((
            "SystemRoot".to_string(),
            sys_root.to_string_lossy().into_owned(),
        ));
    }
    out
}

#[cfg(windows)]
fn windows_drive_prefix(path: &Path) -> Option<String> {
    let b = path.to_str()?.as_bytes();
    (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
        .then(|| format!("{}:", (b[0] as char).to_ascii_uppercase()))
}

#[cfg(windows)]
fn trusted_windows_system_root() -> Option<PathBuf> {
    let is_valid = |root: &Path| {
        let exe = root.join("System32").join("whoami.exe");
        check_ancestors_no_symlinks(&exe, true).is_ok()
    };
    let default_root = PathBuf::from(r"C:\Windows");
    if is_valid(&default_root) {
        return Some(default_root);
    }
    let env_root = PathBuf::from(env::var_os("SystemRoot")?);
    let normals: Vec<_> = env_root
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s),
            _ => None,
        })
        .collect();
    if normals.len() == 1
        && normals[0].to_string_lossy().eq_ignore_ascii_case("Windows")
        && windows_drive_prefix(&env_root).is_some()
        && is_valid(&env_root)
    {
        Some(env_root)
    } else {
        None
    }
}

#[cfg(windows)]
fn run_clean_windows_tool(exe: &Path, args: &[&str], sys_root: &Path) -> Option<String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = Command::new(exe)
        .args(args)
        .env_clear()
        .env("SystemRoot", sys_root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(windows)]
fn os_account_home_inner() -> Option<PathBuf> {
    let sys_root = trusted_windows_system_root()?;
    let sys32 = sys_root.join("System32");
    let whoami_out = run_clean_windows_tool(
        &sys32.join("whoami.exe"),
        &["/user", "/fo", "csv", "/nh"],
        &sys_root,
    )?;
    let sid = whoami_out
        .lines()
        .find(|l| !l.trim().is_empty())?
        .rsplit(',')
        .next()?
        .trim()
        .trim_matches('"');
    if !sid.starts_with("S-")
        || sid.len() < 5
        || !sid
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'-' || b == b'S')
    {
        return None;
    }
    let reg_key = format!(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}");
    let reg_out = run_clean_windows_tool(
        &sys32.join("reg.exe"),
        &["query", &reg_key, "/v", "ProfileImagePath"],
        &sys_root,
    )?;
    for line in reg_out.lines() {
        if !line.contains("ProfileImagePath") {
            continue;
        }
        let val = line
            .split_once("REG_EXPAND_SZ")
            .or_else(|| line.split_once("REG_SZ"))?
            .1
            .trim();
        if val.is_empty() {
            return None;
        }
        return expand_trusted_win_vars(val, &sys_root).map(PathBuf::from);
    }
    None
}

#[cfg(windows)]
fn expand_trusted_win_vars(raw: &str, sys_root: &Path) -> Option<String> {
    let drive = windows_drive_prefix(sys_root)?;
    let root_s = sys_root.to_string_lossy();
    let lower = raw.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("%systemdrive%") {
        return Some(format!("{drive}{}", &raw[raw.len() - rest.len()..]));
    }
    if let Some(rest) = lower.strip_prefix("%systemroot%") {
        return Some(format!("{root_s}{}", &raw[raw.len() - rest.len()..]));
    }
    Some(raw.to_string())
}

#[cfg(unix)]
fn trusted_unix_sys_bin(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(canon) = fs::canonicalize(path) else {
        return false;
    };
    let Ok(meta) = fs::metadata(&canon) else {
        return false;
    };
    meta.is_file()
        && meta.uid() == 0
        && (meta.mode() & 0o022) == 0
        && (meta.mode() & 0o111) != 0
        && canon
            .parent()
            .and_then(|p| fs::metadata(p).ok())
            .is_some_and(|pm| pm.is_dir() && (pm.mode() & 0o002) == 0)
}

#[cfg(unix)]
fn unix_real_uid() -> Option<String> {
    #[cfg(target_os = "linux")]
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        if let Some(uid) = status
            .lines()
            .find_map(|l| l.strip_prefix("Uid:"))
            .and_then(|r| r.split_whitespace().next())
            .filter(|u| !u.is_empty() && u.bytes().all(|b| b.is_ascii_digit()))
        {
            return Some(uid.to_string());
        }
    }
    let id_bin = ["/usr/bin/id", "/bin/id"]
        .into_iter()
        .find(|p| trusted_unix_sys_bin(Path::new(p)))?;
    let out = Command::new(id_bin)
        .arg("-u")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    let uid = out
        .status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())?;
    (!uid.is_empty() && uid.bytes().all(|b| b.is_ascii_digit())).then_some(uid)
}

#[cfg(unix)]
fn os_account_home_inner() -> Option<PathBuf> {
    let uid = unix_real_uid()?;
    if let Ok(passwd) = fs::read_to_string("/etc/passwd") {
        if let Some(home) = parse_passwd_home(&passwd, &uid) {
            return Some(home);
        }
    }
    #[cfg(target_os = "macos")]
    if trusted_unix_sys_bin(Path::new("/usr/bin/dscacheutil")) {
        if let Ok(dc) = Command::new("/usr/bin/dscacheutil")
            .args(["-q", "user", "-a", "uid", &uid])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
        {
            if dc.status.success() {
                for line in String::from_utf8_lossy(&dc.stdout).lines() {
                    if let Some(rest) = line.strip_prefix("dir:") {
                        let home = rest.trim();
                        if !home.is_empty() && home.starts_with('/') {
                            return Some(PathBuf::from(home));
                        }
                    }
                }
            }
        }
    }
    if trusted_unix_sys_bin(Path::new("/usr/bin/getent")) {
        if let Ok(ge) = Command::new("/usr/bin/getent")
            .args(["passwd", &uid])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
        {
            if ge.status.success() {
                if let Some(home) = parse_passwd_home(&String::from_utf8_lossy(&ge.stdout), &uid) {
                    return Some(home);
                }
            }
        }
    }
    None
}

#[cfg(unix)]
fn parse_passwd_home(text: &str, uid: &str) -> Option<PathBuf> {
    for line in text.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() >= 6 && fields[2] == uid && !fields[5].is_empty() {
            return Some(PathBuf::from(fields[5]));
        }
    }
    None
}

#[cfg(not(any(windows, unix)))]
fn os_account_home_inner() -> Option<PathBuf> {
    None
}
