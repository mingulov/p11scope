//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Held `/proc/<pid>` directories and bounded entry reads.
//!
//! Ports `open_proc_dir` (`src/discovery/retained_member.rs`), the
//! `relative_proc_open`/`open_relative`/`open_follow_relative` openat
//! helpers (`src/process.rs`, `src/discovery/retained_member.rs`) and the
//! take(`limit + 1`) bounded text reads (`src/process/leader_exit.rs`,
//! `src/process/view_filesystem.rs`). Liveness checks, deadlines and
//! budgets stay with the callers; this module only opens and reads.

use crate::error::{LimitKind, ProcError};
use std::ffi::{CStr, CString};
use std::io::Read;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::path::PathBuf;

/// A process id as `/proc` numbers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pid(u32);

impl Pid {
    pub fn new(pid: u32) -> Self {
        Self(pid)
    }

    pub fn get(self) -> u32 {
        self.0
    }
}

impl std::fmt::Display for Pid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// The procfs instance paths are built under. Production passes `/proc`;
/// tests pass a fixture root (the `read_proc_view_at` precedent in
/// `src/pidns.rs`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcRoot(PathBuf);

impl ProcRoot {
    pub fn new(root: PathBuf) -> Self {
        Self(root)
    }

    /// The live `/proc`.
    pub fn system() -> Self {
        Self(PathBuf::from("/proc"))
    }

    /// `<root>/<pid>`.
    pub fn pid_dir(&self, pid: Pid) -> PathBuf {
        self.0.join(pid.get().to_string())
    }

    /// `<root>/<pid>/<name>`.
    pub fn pid_entry(&self, pid: Pid, name: &str) -> PathBuf {
        self.pid_dir(pid).join(name)
    }
}

/// A held `/proc/<pid>` directory: opened `O_RDONLY | O_DIRECTORY |
/// O_CLOEXEC | O_NOFOLLOW`, so entries open relative to it cannot escape
/// through a swapped path.
#[derive(Debug)]
pub struct ProcDir {
    fd: OwnedFd,
}

impl ProcDir {
    /// Open `/proc/<pid>` (no symlinks, no inheritance, directory only).
    pub fn open(pid: Pid) -> Result<Self, ProcError> {
        Self::open_at_root(&ProcRoot::system(), pid)
    }

    /// Open `<root>/<pid>` with the same flags (tests, alternate roots).
    pub fn open_at_root(root: &ProcRoot, pid: Pid) -> Result<Self, ProcError> {
        let path = CString::new(root.pid_dir(pid).as_os_str().as_encoded_bytes())
            .map_err(|_| ProcError::Malformed(crate::error::ParseError::invalid("pid path")))?;
        // SAFETY: a NUL-terminated internally built path; a new fd on success.
        let fd = unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            return Err(ProcError::Unproven(std::io::Error::last_os_error()));
        }
        // SAFETY: open returned a newly owned fd.
        Ok(Self {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
        })
    }

    /// Borrow the held directory fd (for `openat` by callers that keep
    /// their own error vocabulary during the switch-over).
    pub fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    /// Open `name` relative to the held directory, `O_RDONLY | O_CLOEXEC |
    /// O_NOFOLLOW` (the `relative_proc_open` shape).
    pub fn open_entry(&self, name: &CStr) -> Result<OwnedFd, ProcError> {
        open_at(self.fd.as_fd(), name, false, false)
    }

    /// Open a subdirectory `name` relative to the held directory (the
    /// `open_relative(..., directory = true)` shape).
    pub fn open_entry_dir(&self, name: &CStr) -> Result<OwnedFd, ProcError> {
        open_at(self.fd.as_fd(), name, true, false)
    }

    /// Open `name` relative to the held directory following the final link
    /// like `stat` does (the `open_follow_relative` shape, for `exe` whose
    /// target carries the identity).
    pub fn open_entry_follow(&self, name: &CStr) -> Result<OwnedFd, ProcError> {
        open_at(self.fd.as_fd(), name, false, true)
    }

    /// Read `name` relative to the held directory: at most `limit` bytes
    /// of UTF-8 text, else [`LimitKind::Bytes`]. One byte past the limit
    /// refuses; the refusal shape is the `read_relative` one.
    pub fn read_limited(&self, name: &CStr, limit: u64) -> Result<String, ProcError> {
        let fd = self.open_entry(name)?;
        read_limited_text(std::fs::File::from(fd), limit)
    }
}

/// `openat` one entry of a held directory. `directory` adds
/// `O_DIRECTORY`; `follow` drops `O_NOFOLLOW`.
fn open_at(
    dir: BorrowedFd<'_>,
    name: &CStr,
    directory: bool,
    follow: bool,
) -> Result<OwnedFd, ProcError> {
    let mut flags = libc::O_RDONLY | libc::O_CLOEXEC;
    if directory {
        flags |= libc::O_DIRECTORY;
    }
    if !follow {
        flags |= libc::O_NOFOLLOW;
    }
    // SAFETY: a live directory fd and a NUL-terminated caller-chosen name.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags) };
    if fd < 0 {
        return Err(ProcError::Unproven(std::io::Error::last_os_error()));
    }
    // SAFETY: openat returned a newly owned fd.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Read `reader` to end, accepting at most `limit` bytes of UTF-8 text.
/// Reads `limit + 1` bytes: anything longer refuses with
/// [`LimitKind::Bytes`] (the `read_relative` probe shape, shared with
/// the `read_retained` bound check).
pub fn read_limited_text<R: Read>(reader: R, limit: u64) -> Result<String, ProcError> {
    let mut bytes = Vec::new();
    reader
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(ProcError::Unproven)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > limit {
        return Err(ProcError::Limit(LimitKind::Bytes { max: limit }));
    }
    String::from_utf8(bytes)
        .map_err(|_| ProcError::Malformed(crate::error::ParseError::not_utf8("proc entry text")))
}

/// Ceiling for [`read_bounded_to_end`]: mirrors the in-tree
/// `read_retained` bound check (`src/process.rs`), which refuses
/// `max_bytes == 0` and `max_bytes` above 8 MiB before any I/O.
pub const READ_RETAINED_MAX_BYTES: usize = 8 * 1024 * 1024;

/// Read `reader` to end in 8 KiB chunks, accepting at most `max_bytes`
/// (the `read_retained` loop shape without its deadline/liveness policy).
/// A zero bound or a bound above [`READ_RETAINED_MAX_BYTES`] is refused
/// with [`ProcError::InvalidBound`] before any I/O, exactly like in-tree.
pub fn read_bounded_to_end<R: Read>(mut reader: R, max_bytes: usize) -> Result<Vec<u8>, ProcError> {
    if max_bytes == 0 || max_bytes > READ_RETAINED_MAX_BYTES {
        return Err(ProcError::InvalidBound { bound: max_bytes });
    }
    let mut bytes = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        let count = reader.read(&mut buffer).map_err(ProcError::Unproven)?;
        if count == 0 {
            return Ok(bytes);
        }
        if count > max_bytes.saturating_sub(bytes.len()) {
            return Err(ProcError::Limit(LimitKind::Bytes {
                max: u64::try_from(max_bytes).unwrap_or(u64::MAX),
            }));
        }
        bytes.extend_from_slice(&buffer[..count]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_root_builds_pid_paths() {
        let root = ProcRoot::system();
        assert_eq!(root.pid_dir(Pid::new(42)), PathBuf::from("/proc/42"));
        assert_eq!(
            root.pid_entry(Pid::new(42), "stat"),
            PathBuf::from("/proc/42/stat")
        );
        let fixture = ProcRoot::new(PathBuf::from("/tmp/fake-proc"));
        assert_eq!(
            fixture.pid_entry(Pid::new(7), "status"),
            PathBuf::from("/tmp/fake-proc/7/status")
        );
    }

    #[test]
    fn limited_read_accepts_up_to_the_limit() {
        assert_eq!(read_limited_text(&b""[..], 0).unwrap(), "");
        assert_eq!(read_limited_text(&b"ab"[..], 2).unwrap(), "ab");
        assert!(matches!(
            read_limited_text(&b"abc"[..], 2),
            Err(ProcError::Limit(LimitKind::Bytes { max: 2 }))
        ));
        assert!(matches!(
            read_limited_text(&b"\xff"[..], 8),
            Err(ProcError::Malformed(_))
        ));
    }

    #[test]
    fn bounded_read_refuses_past_the_bound() {
        assert_eq!(read_bounded_to_end(&b"ab"[..], 2).unwrap(), b"ab");
        assert!(matches!(
            read_bounded_to_end(&b"abc"[..], 2),
            Err(ProcError::Limit(_))
        ));
    }

    /// A reader that must never be touched: any read is a test failure.
    struct RefusedReader;

    impl Read for RefusedReader {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            panic!("invalid bound must refuse before any I/O");
        }
    }

    #[test]
    fn bounded_read_refuses_an_invalid_bound_before_io() {
        for bound in [0usize, READ_RETAINED_MAX_BYTES + 1, usize::MAX] {
            assert!(matches!(
                read_bounded_to_end(RefusedReader, bound),
                Err(ProcError::InvalidBound { bound: b }) if b == bound
            ));
        }
        // Boundary validity: 1 and the ceiling itself are accepted.
        assert_eq!(read_bounded_to_end(&b""[..], 1).unwrap(), b"");
        assert_eq!(
            read_bounded_to_end(&b"ab"[..], READ_RETAINED_MAX_BYTES).unwrap(),
            b"ab"
        );
        assert_eq!(
            ProcError::InvalidBound { bound: 0 }.to_string(),
            "invalid byte bound 0"
        );
    }

    #[test]
    fn opens_the_live_proc_dir_and_reads_an_entry() {
        let dir = ProcDir::open(Pid::new(std::process::id())).expect("open own /proc dir");
        let stat = dir.read_limited(c"stat", 4096).expect("read own stat");
        assert!(stat.contains('(') && stat.contains(')'));
        let missing = ProcDir::open(Pid::new(u32::MAX));
        assert!(matches!(missing, Err(ProcError::Unproven(_))));
    }

    /// A fixture proc root: a pid directory holding a regular file, a
    /// subdirectory, a symlink to each, and nothing else; plus a
    /// symlinked pid directory and a regular-file pid directory for
    /// the root opener's own guards.
    struct FixtureRoot {
        root: PathBuf,
    }

    impl FixtureRoot {
        fn create(tag: &str) -> Self {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let root = std::env::temp_dir()
                .join(format!("scopekit-procfs-{}-{tag}-{id}", std::process::id()));
            let pid = root.join("42");
            std::fs::create_dir_all(pid.join("task")).expect("fixture pid dir");
            std::fs::write(pid.join("stat"), b"42 (fixture) R 0\n").expect("fixture stat");
            std::os::unix::fs::symlink("stat", pid.join("link-to-stat")).expect("fixture link");
            std::os::unix::fs::symlink("task", pid.join("link-to-task")).expect("fixture link");
            std::os::unix::fs::symlink("42", root.join("43")).expect("fixture pid link");
            std::fs::write(root.join("44"), b"not a directory\n").expect("fixture pid file");
            Self { root }
        }

        fn proc_root(&self) -> ProcRoot {
            ProcRoot::new(self.root.clone())
        }
    }

    impl Drop for FixtureRoot {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    /// The `flags:` word of an fd's fdinfo, parsed as octal: the
    /// kernel-observed open flags (`O_ACCMODE`, `O_CLOEXEC`, …).
    fn fdinfo_flags(fd: BorrowedFd<'_>) -> u32 {
        let text = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd()))
            .expect("fdinfo of held fd reads");
        let line = text
            .lines()
            .find(|line| line.starts_with("flags:"))
            .expect("fdinfo carries flags");
        u32::from_str_radix(line["flags:".len()..].trim(), 8).expect("flags parse as octal")
    }

    #[test]
    fn open_entry_contract_regular_ok_symlink_refused_cloexec_set() {
        let fixture = FixtureRoot::create("entry");
        let dir = ProcDir::open_at_root(&fixture.proc_root(), Pid::new(42)).expect("open pid dir");
        // A regular entry opens read-only and close-on-exec.
        let file = dir.open_entry(c"stat").expect("regular entry opens");
        let flags = fdinfo_flags(file.as_fd());
        assert_eq!(flags & 0o3, 0, "not O_RDONLY: {flags:o}");
        assert_ne!(flags & 0o2000000, 0, "O_CLOEXEC missing: {flags:o}");
        // A symlink refuses with ELOOP even when its target exists: the
        // O_NOFOLLOW guard. Kill check: dropping O_NOFOLLOW opens it.
        let refused = dir.open_entry(c"link-to-stat").unwrap_err();
        assert_eq!(
            refused.raw_os_error(),
            Some(libc::ELOOP),
            "symlink must refuse ELOOP, got {refused}"
        );
        assert_eq!(
            dir.open_entry(c"link-to-task").unwrap_err().raw_os_error(),
            Some(libc::ELOOP)
        );
        // A missing entry refuses with ENOENT.
        assert_eq!(
            dir.open_entry(c"no-such-entry").unwrap_err().raw_os_error(),
            Some(libc::ENOENT)
        );
    }

    #[test]
    fn open_entry_dir_contract_directory_only() {
        let fixture = FixtureRoot::create("entrydir");
        let dir = ProcDir::open_at_root(&fixture.proc_root(), Pid::new(42)).expect("open pid dir");
        // A subdirectory opens, close-on-exec.
        let sub = dir.open_entry_dir(c"task").expect("directory opens");
        assert_ne!(
            fdinfo_flags(sub.as_fd()) & 0o2000000,
            0,
            "O_CLOEXEC missing"
        );
        // A regular file refuses with ENOTDIR: the O_DIRECTORY guard.
        // Kill check: dropping O_DIRECTORY opens it.
        assert_eq!(
            dir.open_entry_dir(c"stat").unwrap_err().raw_os_error(),
            Some(libc::ENOTDIR),
            "file must refuse ENOTDIR"
        );
        // A symlink to a directory refuses — never followed-then-opened.
        // The errno is the kernel's refusal class for a nofollow directory
        // open (ELOOP or ENOTDIR depending on check order); killing the
        // O_NOFOLLOW flag opens it instead.
        assert!(
            matches!(
                dir.open_entry_dir(c"link-to-task")
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::ELOOP) | Some(libc::ENOTDIR)
            ),
            "symlink must refuse"
        );
    }

    #[test]
    fn open_entry_follow_follows_only_the_final_link() {
        let fixture = FixtureRoot::create("follow");
        let dir = ProcDir::open_at_root(&fixture.proc_root(), Pid::new(42)).expect("open pid dir");
        // The follow variant resolves the link to the same file.
        let followed = dir
            .open_entry_follow(c"link-to-stat")
            .expect("follow opens");
        let direct = dir.open_entry(c"stat").expect("direct opens");
        let ino_of = |fd: BorrowedFd<'_>| {
            // SAFETY: fstat on a held descriptor.
            let mut stat: libc::stat = unsafe { std::mem::zeroed() };
            assert_eq!(unsafe { libc::fstat(fd.as_raw_fd(), &mut stat) }, 0);
            (stat.st_dev, stat.st_ino)
        };
        assert_eq!(ino_of(followed.as_fd()), ino_of(direct.as_fd()));
        assert_ne!(
            fdinfo_flags(followed.as_fd()) & 0o2000000,
            0,
            "O_CLOEXEC missing"
        );
        // Kill check: adding O_NOFOLLOW to the follow path refuses ELOOP.
        assert_eq!(
            dir.open_entry(c"link-to-stat").unwrap_err().raw_os_error(),
            Some(libc::ELOOP)
        );
    }

    #[test]
    fn pid_dir_open_rejects_symlinks_and_non_directories() {
        let fixture = FixtureRoot::create("root");
        // The held pid directory itself is close-on-exec.
        let dir = ProcDir::open_at_root(&fixture.proc_root(), Pid::new(42)).expect("open pid dir");
        assert_ne!(
            fdinfo_flags(dir.as_fd()) & 0o2000000,
            0,
            "O_CLOEXEC missing"
        );
        // A symlinked pid directory refuses (ELOOP or ENOTDIR refusal
        // class, never followed): the O_NOFOLLOW guard. Killing the flag
        // opens it instead.
        assert!(
            matches!(
                ProcDir::open_at_root(&fixture.proc_root(), Pid::new(43))
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::ELOOP) | Some(libc::ENOTDIR)
            ),
            "symlinked pid dir must refuse"
        );
        // A regular-file pid directory refuses: the O_DIRECTORY guard.
        assert_eq!(
            ProcDir::open_at_root(&fixture.proc_root(), Pid::new(44))
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENOTDIR),
            "file pid dir must refuse ENOTDIR"
        );
    }
}
