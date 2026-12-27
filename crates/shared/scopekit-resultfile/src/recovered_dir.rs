//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: crates/shared/scopekit-resultfile/src/lib.rs

use super::*;

/// The recovery dir for finished captures whose `-o` save fails.
/// Tests override it in process; production
/// always uses the per-euid `/var/tmp/<program>-recovered-<euid>`
/// (fixed behaviour, no knob), so one user's fallback never blocks
/// another's.
pub fn recovered_base_dir<N: Names>() -> PathBuf {
    #[cfg(any(test, feature = "test-hook"))]
    if let Some(dir) = recovered_override() {
        return dir;
    }
    recovered_production_base::<N>(unsafe { libc::geteuid() } as u32)
}

/// The production recovery dir for one euid: a per-user name under
/// `/var/tmp`, so an unprivileged run can never own root's fallback
/// dir out from under it (or the reverse).
pub(super) fn recovered_production_base<N: Names>(euid: u32) -> PathBuf {
    PathBuf::from(format!("/var/tmp/{}-recovered-{euid}", N::PROGRAM))
}

/// The ordered recovery parents production tries for `base`: the fixed
/// `/var/tmp` location, then the same per-euid leaf under an absolute
/// `$TMPDIR`, then `/tmp`. Each label names the parent in diagnostics.
/// A test override or a caller-supplied non-production base stays exact:
/// refusal twins must not gain a fallback the production chain owns.
pub fn recovery_base_chain<N: Names>(base: &Path) -> Vec<(PathBuf, &'static str)> {
    #[cfg(any(test, feature = "test-hook"))]
    if recovered_override().is_some_and(|dir| dir.as_os_str() == base.as_os_str()) {
        return vec![(base.to_path_buf(), "the test recovery parent")];
    }
    recovery_base_chain_with_tmpdir::<N>(base, std::env::var_os("TMPDIR").as_deref())
}

/// The pure chain selection behind [`recovery_base_chain`], split so the
/// order and de-duplication twins need no process-global env mutation.
pub(super) fn recovery_base_chain_with_tmpdir<N: Names>(
    base: &Path,
    tmpdir: Option<&OsStr>,
) -> Vec<(PathBuf, &'static str)> {
    let production = recovered_production_base::<N>(unsafe { libc::geteuid() } as u32);
    if base != production {
        return vec![(base.to_path_buf(), "the recovery parent")];
    }
    let Some(leaf) = base.file_name() else {
        return vec![(base.to_path_buf(), "the /var/tmp recovery parent")];
    };
    let mut chain = vec![(base.to_path_buf(), "/var/tmp")];
    if let Some(tmpdir) = tmpdir {
        let root = PathBuf::from(tmpdir);
        // TMPDIR is meaningful only as an absolute root. A relative one
        // would make recovery depend on the caller's cwd, so production
        // ignores it rather than silently writing an unexpected tree.
        if root.is_absolute() {
            let candidate = root.join(leaf);
            if !chain.iter().any(|(path, _)| *path == candidate) {
                chain.push((candidate, "$TMPDIR"));
            }
        }
    }
    let candidate = Path::new("/tmp").join(leaf);
    if !chain.iter().any(|(path, _)| *path == candidate) {
        chain.push((candidate, "/tmp"));
    }
    chain
}

/// Why a recovery base's parent cannot accept the per-euid directory:
/// either the parent cannot be opened at all, or the effective caller
/// lacks write+search on it. This preflight deliberately precedes the
/// base-name squatter fallback: an absent/unwritable parent selects the
/// next chain root, while a writable parent keeps recovery on its own
/// filesystem even when the exact base name is occupied.
pub(super) fn recovery_parent_unusable(base: &Path) -> Option<String> {
    let (parent, parent_path) = match open_recovery_parent(base) {
        Ok(opened) => opened,
        Err(error) => return Some(error),
    };
    let dot = CString::new(".").expect("a dot path contains no NUL");
    // SAFETY: the parent fd and NUL-terminated dot outlive the call.
    // AT_EACCESS checks the effective ids, matching the ids mkdirat uses.
    if unsafe {
        libc::faccessat(
            parent.as_raw_fd(),
            dot.as_ptr(),
            libc::W_OK | libc::X_OK,
            libc::AT_EACCESS,
        )
    } == -1
    {
        return Some(format!(
            "recovery parent {} is not writable: {}",
            parent_path.display(),
            std::io::Error::last_os_error()
        ));
    }
    None
}

/// Opens the recovery dir, creating it `0700` when absent, and refuses a
/// planted impostor: the held dir must be a real directory owned by the
/// caller with no group/other bits. All descriptor-relative (`mkdirat` /
/// `openat` on the retained parent, `fstat` on the held dir), never by
/// re-resolved pathname, so a symlink at the base cannot redirect root's
/// write and another user's dir is never reused.
pub(super) fn open_recovered_dir(base: &Path) -> Result<std::fs::File, String> {
    let name = base
        .file_name()
        .ok_or_else(|| format!("recovery directory {} has no file name", base.display()))?;
    let name = c_name(name, "recovery directory name")?;
    let (parent, _) = open_recovery_parent(base)?;
    // SAFETY: both the dir fd and the NUL-terminated name outlive the call.
    if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } == -1 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EEXIST) {
            return Err(format!(
                "creating recovery directory {} failed: {error}",
                base.display()
            ));
        }
    }
    // SAFETY: same lifetime as above; O_NOFOLLOW refuses a symlink base.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd == -1 {
        return Err(format!(
            "opening recovery directory {} failed: {}; refusing it",
            base.display(),
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: openat succeeded, so the fd is owned.
    let dir = unsafe { std::fs::File::from_raw_fd(fd) };
    verify_recovered_dir(&dir, base)?;
    Ok(dir)
}

/// A recovery-dir or recovery-file step failure carrying the exact
/// directory attempted, so double-failure lines name the attempted
/// dir. Built at the failing step (the base, or the fallback sibling
/// once held); outer messages use only this, never a recomputed base.
/// Derefs to the step's message text, which keeps the existing
/// combined-failure assertions compiling unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryAttemptError {
    pub(super) attempted: PathBuf,
    pub(super) message: String,
}

impl RecoveryAttemptError {
    pub(super) fn new(attempted: PathBuf, message: String) -> Self {
        Self { attempted, message }
    }

    /// The directory the failed step attempted. For `saving to` slots.
    pub fn attempted(&self) -> &Path {
        &self.attempted
    }

    /// The step's full cause text. For `also failed` slots.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl std::ops::Deref for RecoveryAttemptError {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.message
    }
}

impl std::fmt::Display for RecoveryAttemptError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

/// Opens the recovery dir, falling back to a fresh unique sibling
/// when the base is occupied by a foreign object (another uid's dir,
/// a file, a symlink, a permissive dir): the returned path is the
/// dir actually held, which the save names. The test override pins
/// the exact dir (no fallback), so refusal twins keep their precise
/// base, unless the twin holds the fallback guard to exercise the
/// production sibling path; production always falls back, so another
/// user can never block this caller's recovery, not even by squatting
/// its per-euid name.
pub(super) fn open_recovered_dir_or_sibling_fallback<N: Names>(
    base: &Path,
) -> Result<(std::fs::File, PathBuf), RecoveryAttemptError> {
    match open_recovered_dir(base) {
        Ok(dir) => Ok((dir, base.to_path_buf())),
        Err(first) => {
            #[cfg(any(test, feature = "test-hook"))]
            if recovered_override().is_some_and(|dir| dir.as_os_str() == base.as_os_str())
                && !test_recovery_fallback_enabled()
            {
                return Err(RecoveryAttemptError::new(base.to_path_buf(), first));
            }
            let (dir, fallback) = create_fallback_recovered_dir(base).map_err(|second| {
                RecoveryAttemptError::new(
                    base.to_path_buf(),
                    format!("{first}; recovery fallback also failed: {second}"),
                )
            })?;
            N::warn(&format!(
                "{}: warning: {first}; using {} instead",
                N::PROGRAM,
                fallback.display()
            ));
            Ok((dir, fallback))
        }
    }
}

/// Opens the recovery dir through the production parent chain. An
/// absent or unwritable parent moves to the next root (`$TMPDIR`, then
/// `/tmp`), and so does a failed base/sibling attempt on a writable
/// parent (a full recovery volume falls through to the next root
/// instead of losing the capture); once a root succeeds, the exact
/// per-euid base keeps its squatter-resistant sibling fallback on that
/// same parent. The warning names every parent skipped and its reason
/// before naming the parent actually used. A single-root chain (a
/// caller-supplied or test base, never production) attempts its root
/// directly: with no next root the preflight could only replace the
/// sibling attempt's error — which names the base and the failed
/// fallback — with its own verdict.
/// Names every skipped chain root and its reason before naming the
/// parent actually used. Shared by the whole-save and staging-fill
/// chains so the operator line stays identical.
pub(super) fn warn_chain_fallback<N: Names>(skipped: &[String], used: &Path) {
    let parent = used.parent().unwrap_or_else(|| Path::new("/")).display();
    N::warn(&format!(
        "{}: warning: {}; using {parent} instead",
        N::PROGRAM,
        skipped.join("; ")
    ));
}

/// The attempted dir for an exhausted multi-root chain: the primary
/// root, matching the single-root meaning (production chains always
/// start from the requested base); an empty chain (unit tests only)
/// reports no dir.
pub(super) fn chain_attempted_dir(chain: &[(PathBuf, &'static str)]) -> PathBuf {
    chain
        .first()
        .map(|(candidate, _)| candidate.clone())
        .unwrap_or_default()
}

/// Opens a recovery base's parent held (no symlink traversal), for
/// the base and fallback creators. Returns the held parent and its
/// path (for messages).
pub(super) fn open_recovery_parent(base: &Path) -> Result<(std::fs::File, PathBuf), String> {
    let mut parent_path = base
        .parent()
        .unwrap_or_else(|| Path::new("/"))
        .to_path_buf();
    if parent_path.as_os_str().is_empty() {
        parent_path = PathBuf::from(".");
    }
    let parent_c = CString::new(parent_path.as_os_str().as_bytes()).map_err(|_| {
        format!(
            "recovery parent {} contains a NUL byte",
            parent_path.display()
        )
    })?;
    // SAFETY: a NUL-terminated path that outlives the call; the returned
    // fd is owned below on success.
    let parent_fd = unsafe {
        libc::open(
            parent_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if parent_fd == -1 {
        return Err(format!(
            "opening recovery parent {} failed: {}",
            parent_path.display(),
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: open succeeded, so the fd is owned.
    Ok((
        unsafe { std::fs::File::from_raw_fd(parent_fd) },
        parent_path,
    ))
}

/// Verifies a held recovery dir: a real directory owned by the
/// caller with no group/other bits. `display` names the dir in
/// refusal lines.
pub(super) fn verify_recovered_dir(dir: &std::fs::File, display: &Path) -> Result<(), String> {
    let metadata = dir.metadata().map_err(|error| {
        format!(
            "checking recovery directory {} failed: {error}; refusing it",
            display.display()
        )
    })?;
    // NB: mode bits, not the is_dir helper — the retained-directory
    // pin forbids that path-lookup-shaped call in production code.
    if metadata.mode() & libc::S_IFMT != libc::S_IFDIR {
        return Err(format!(
            "recovery directory {} is not a directory; refusing it",
            display.display()
        ));
    }
    let euid = unsafe { libc::geteuid() };
    if metadata.uid() != euid {
        return Err(format!(
            "recovery directory {} is owned by uid {}, not {euid}; refusing it",
            display.display(),
            metadata.uid()
        ));
    }
    if metadata.mode() & 0o077 != 0 {
        return Err(format!(
            "recovery directory {} has mode {:04o} (group/other bits); refusing it",
            display.display(),
            metadata.mode() & 0o7777
        ));
    }
    Ok(())
}

/// Creates a fresh unique recovery dir beside an unusable base:
/// `<base>.<16 hex from getrandom>`, `0700`, held and verified like
/// the base. Random, never the pid, so another user cannot squat
/// the name in advance; exclusive `mkdirat` retries on collision.
pub(super) fn create_fallback_recovered_dir(
    base: &Path,
) -> Result<(std::fs::File, PathBuf), String> {
    let stem = base
        .file_name()
        .ok_or_else(|| format!("recovery directory {} has no file name", base.display()))?;
    let (parent, _) = open_recovery_parent(base)?;
    for _ in 0..128u32 {
        let mut word = [0u8; 8];
        let mut filled = 0;
        while filled < word.len() {
            // SAFETY: the slice is live and entirely writable;
            // getrandom writes at most the remaining length.
            let got = unsafe {
                libc::getrandom(word[filled..].as_mut_ptr().cast(), word.len() - filled, 0)
            };
            if got < 0 {
                let errno = std::io::Error::last_os_error();
                if errno.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(format!(
                    "reading recovery fallback randomness failed: {errno}"
                ));
            }
            if got == 0 {
                return Err(
                    "reading recovery fallback randomness failed: getrandom returned no randomness"
                        .to_string(),
                );
            }
            filled += got as usize;
        }
        let text = format!(
            "{}.{:016x}",
            stem.to_string_lossy(),
            u64::from_ne_bytes(word)
        );
        let name = CString::new(text.clone()).map_err(|_| {
            format!(
                "recovery directory {} has no usable file name",
                base.display()
            )
        })?;
        // SAFETY: both the dir fd and the NUL-terminated name outlive
        // the call; mkdirat is exclusive, so a squatter only costs a
        // retry.
        if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } == -1 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EEXIST) {
                continue;
            }
            return Err(format!(
                "creating recovery fallback directory beside {} failed: {error}",
                base.display()
            ));
        }
        // SAFETY: same lifetime as above; O_NOFOLLOW refuses a swapped
        // symlink (a sticky parent admits no swap by another user).
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd == -1 {
            return Err(format!(
                "opening recovery fallback directory beside {} failed: {}",
                base.display(),
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: openat succeeded, so the fd is owned.
        let dir = unsafe { std::fs::File::from_raw_fd(fd) };
        let fallback = base.parent().unwrap_or_else(|| Path::new("/")).join(text);
        // No cleanup on failure: a just-created dir always verifies
        // (caller-owned 0700, sticky parent admits no swap), so a failure
        // names a foreign object that must be left alone, never unlinked.
        // (A file `unlinkat` on a dir is a no-op in any case.)
        verify_recovered_dir(&dir, &fallback)?;
        return Ok((dir, fallback));
    }
    Err(format!(
        "cannot allocate a unique recovery fallback directory beside {}",
        base.display()
    ))
}

/// `SystemTime` → an RFC3339-ish UTC timestamp, no date dependency.
/// Civil-from-days conversion per Howard Hinnant's `civil_from_days`.
pub fn fmt_rfc3339(t: std::time::SystemTime) -> String {
    let secs = t
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (hour, min, sec) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let day = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let month = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// Current UTC time as `yyyymmddThhmmssZ` for recovery names.
pub(super) fn fallback_timestamp() -> String {
    fmt_rfc3339(std::time::SystemTime::now()).replace(['-', ':'], "")
}

/// The ownership note for a saved fallback, true for the actual
/// owner: root keeps `(root-only, mode 0600)`; anyone else names who
/// can read the `0600` file — their login name, or `uid <euid>`
/// without a passwd entry (a container bind mount's host owner
/// normally has none). Pure in its inputs, so both directions pin
/// without privilege.
pub(super) fn recovery_saved_note(euid: u32, owner_name: Option<&str>) -> String {
    if euid == 0 {
        return "(root-only, mode 0600)".to_string();
    }
    match owner_name {
        Some(name) => format!("(mode 0600, readable only by {name})"),
        None => format!("(mode 0600, readable only by uid {euid})"),
    }
}

/// The login name for `uid`, if the account database knows one.
pub(super) fn account_name(uid: u32) -> Option<String> {
    let mut account = unsafe { std::mem::zeroed::<libc::passwd>() };
    let mut result = std::ptr::null_mut();
    let mut buffer = vec![0u8; 16 * 1024];
    let status = unsafe {
        libc::getpwuid_r(
            uid,
            &mut account,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut result,
        )
    };
    if status != 0 || result.is_null() || account.pw_name.is_null() {
        return None;
    }
    // SAFETY: on success `pw_name` is a NUL-terminated string owned by
    // `buffer`, which outlives the copy below.
    let name = unsafe { CStr::from_ptr(account.pw_name) };
    Some(name.to_string_lossy().into_owned())
}
