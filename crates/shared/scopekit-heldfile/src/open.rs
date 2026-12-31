//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! Safe opens of regular files, ported from the in-tree `open_regular` and
//! `open_object`: pin the pathname with `O_PATH` (never invoking
//! device/FIFO open semantics), verify the pinned inode is regular, then
//! obtain a readable descriptor for that same inode through
//! `/proc/self/fd`. Normal symlinks keep working: the pin follows them once,
//! and everything after addresses the pinned inode, never the pathname.

use std::fmt::{Display, Formatter};
use std::os::fd::{AsRawFd as _, FromRawFd as _};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

/// Where an [`open_regular`]/[`open_object`] refusal happened. Every
/// production decision the in-tree callers make (handle-exhaustion waits
/// via the errno, gone-vs-missing classification) is expressible from
/// this kind plus [`OpenError::errno`]; no caller parses reason text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenKind {
    /// The initial pathname open failed.
    Open,
    /// `fstat` on the pinned or reopened descriptor failed.
    Metadata,
    /// The pinned inode is not a regular file. A type refusal: carries no
    /// errno and never classifies as exhaustion.
    NotRegular,
    /// Reopening the pinned descriptor readably failed.
    PinnedReopen,
}

/// A typed [`open_regular`]/[`open_object`] refusal: the refusal kind, the
/// open(2)-family errno when the failure came from a syscall, and the
/// historical reason text, byte-identical to the `String` the in-tree
/// functions report for the same failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenError {
    kind: OpenKind,
    reason: String,
    errno: Option<i32>,
}

impl OpenError {
    /// Where the open was refused.
    pub fn kind(&self) -> OpenKind {
        self.kind
    }

    /// The historical reason text, byte-identical to the in-tree `String`
    /// for the same failure.
    pub fn reason(&self) -> &str {
        &self.reason
    }

    /// The open(2)-family errno when the failure came from opening or
    /// stating; `None` for the `NotRegular` type refusal.
    pub fn errno(&self) -> Option<i32> {
        self.errno
    }

    /// The `fstat`-failure refusal. Unreachable in practice (a just-pinned
    /// fd always stats), so this named constructor — called by production,
    /// pinned by unit test — is what keeps the shape killed.
    pub(crate) fn metadata(error: std::io::Error) -> Self {
        open_error(
            OpenKind::Metadata,
            format!("metadata failed: {error}"),
            error.raw_os_error(),
        )
    }

    /// The pinned-reopen refusal for the plain path.
    pub(crate) fn pinned_reopen(error: std::io::Error) -> Self {
        open_error(
            OpenKind::PinnedReopen,
            format!("opening pinned regular file failed: {error}"),
            error.raw_os_error(),
        )
    }
}

impl Display for OpenError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.reason)
    }
}

impl std::error::Error for OpenError {}

/// Pins the pathname without invoking device/FIFO open semantics, verifies
/// the pinned inode is regular, then obtains a readable descriptor for that
/// same inode. Normal symlinks remain supported safely.
///
/// Refusals (reasons byte-identical to the in-tree `open_regular`):
/// `Open` (`open failed: …`, errno kept), `Metadata` (`metadata failed:
/// …`, errno kept), `NotRegular` (`not a regular file`, no errno),
/// `PinnedReopen` (`opening pinned regular file failed: …`, errno kept).
pub fn open_regular(path: &Path) -> Result<std::fs::File, crate::HeldError> {
    open_pinned(path, 0)
}

/// [`open_regular`] that refuses a symbolic link at the end of `path`
/// (`NotRegular`), for a path another user can swap.
pub fn open_regular_no_follow(path: &Path) -> Result<std::fs::File, crate::HeldError> {
    open_pinned(path, libc::O_NOFOLLOW)
}

/// Holds the file at `path` without opening it (`O_PATH`, closed on exec): no
/// device wakes up, nobody waits at a FIFO, and no right to read is needed.
/// `flags` are added, such as `O_NOFOLLOW`.
///
/// Not by `OpenOptions`: it takes the bits of the C library's `O_ACCMODE` out of
/// its custom flags, and in musl `O_PATH` is one of them. The static program then
/// opened the file for reading and waited at a FIFO for ever.
pub fn hold_unopened(path: &Path, flags: libc::c_int) -> std::io::Result<std::fs::File> {
    let path = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    loop {
        // SAFETY: the path ends with NUL and lives through the call.
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC | flags) };
        if fd >= 0 {
            // SAFETY: `open` gave a descriptor that nobody else owns.
            return Ok(unsafe { std::fs::File::from_raw_fd(fd) });
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

fn open_pinned(path: &Path, extra: libc::c_int) -> Result<std::fs::File, crate::HeldError> {
    let pinned = hold_unopened(path, extra).map_err(|error| {
        open_error(
            OpenKind::Open,
            format!("open failed: {error}"),
            error.raw_os_error(),
        )
    })?;
    let metadata = pinned.metadata().map_err(OpenError::metadata)?;
    if !metadata.file_type().is_file() {
        return Err(open_error(OpenKind::NotRegular, "not a regular file".into(), None).into());
    }
    reopen_pinned(&pinned, |error| OpenError::pinned_reopen(error).into())
}

/// The one shared pinned-reopen mechanics: a readable `O_CLOEXEC`
/// descriptor for the held inode through `/proc/self/fd`, never a
/// pathname re-resolve. `O_NONBLOCK`: another program's write lease makes
/// the open fail at once instead of holding us until the lease is broken. Plain, rooted and host opens all end here; the
/// caller supplies the error constructor so each path keeps its own
/// byte-identical reason.
pub(crate) fn reopen_pinned<E>(
    pinned: &std::fs::File,
    describe: impl FnOnce(std::io::Error) -> E,
) -> Result<std::fs::File, E> {
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
        .open(format!("/proc/self/fd/{}", pinned.as_raw_fd()))
        .map_err(describe)
}

/// [`open_regular`] plus a metadata read on the reopened descriptor: the
/// same extra `fstat` the in-tree `open_object` performs, with its reason
/// (`metadata failed: …`) and errno.
pub fn open_object(path: &Path) -> Result<std::fs::File, crate::HeldError> {
    let file = open_regular(path)?;
    file.metadata().map_err(OpenError::metadata)?;
    Ok(file)
}

fn open_error(kind: OpenKind, reason: String, errno: Option<i32>) -> OpenError {
    OpenError {
        kind,
        reason,
        errno,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The repo's `TMPDIR` lane override applies through the process temp
    /// dir, so fixtures land on the lane's disk filesystem.
    fn lane_tempdir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "scopekit-heldfile-open-{}-{name}",
            std::process::id()
        ));
        // Fresh start: a stale same-name dir (pid reuse, previous
        // run) must never poison fixtures or block on a stale FIFO.
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn missing_path_refuses_open_with_its_errno() {
        let missing = Path::new("/private/definitely-missing-scopekit-heldfile.so");
        let error = open_object(missing).unwrap_err();
        assert_eq!(
            error.reason(),
            &format!("open failed: {}", {
                std::io::Error::from_raw_os_error(libc::ENOENT).to_string()
            })
        );
        assert_eq!(error.errno(), Some(libc::ENOENT));
        assert!(matches!(
            error,
            crate::HeldError::Open(OpenError {
                kind: OpenKind::Open,
                ..
            })
        ));
    }

    #[test]
    fn directory_refuses_not_regular_without_errno() {
        for error in [
            open_object(&std::env::temp_dir()).unwrap_err(),
            open_regular(&std::env::temp_dir()).unwrap_err(),
        ] {
            assert_eq!(error.reason(), "not a regular file");
            assert_eq!(error.errno(), None);
            assert!(matches!(
                error,
                crate::HeldError::Open(OpenError {
                    kind: OpenKind::NotRegular,
                    ..
                })
            ));
        }
    }

    #[test]
    fn regular_file_opens_readable_with_cloexec() {
        use std::os::fd::AsRawFd as _;

        let dir = lane_tempdir("regular");
        let path = dir.join("plain.txt");
        std::fs::write(&path, b"held bytes").unwrap();
        for file in [open_object(&path).unwrap(), open_regular(&path).unwrap()] {
            let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
            assert_ne!(flags, -1);
            assert_ne!(
                flags & libc::FD_CLOEXEC,
                0,
                "the held fd must stay close-on-exec"
            );
            let mut text = String::new();
            std::io::Read::read_to_string(&mut &file, &mut text).unwrap();
            assert_eq!(text, "held bytes");
        }
    }

    #[test]
    fn symlink_to_regular_opens_the_target_inode() {
        use std::os::unix::fs::MetadataExt as _;

        let dir = lane_tempdir("symlink");
        let target = dir.join("target.txt");
        std::fs::write(&target, b"target").unwrap();
        let link = dir.join("link.txt");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let file = open_regular(&link).unwrap();
        assert_eq!(
            file.metadata().unwrap().ino(),
            std::fs::metadata(&target).unwrap().ino()
        );
    }

    #[test]
    fn symlink_to_directory_refuses_not_regular() {
        let dir = lane_tempdir("symlink-dir");
        let link = dir.join("link");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        assert_eq!(
            open_regular(&link).unwrap_err().reason(),
            "not a regular file"
        );
    }

    #[test]
    fn dangling_symlink_refuses_open_with_enoent() {
        let dir = lane_tempdir("dangling");
        let link = dir.join("dangling");
        std::os::unix::fs::symlink(dir.join("nowhere"), &link).unwrap();
        let error = open_regular(&link).unwrap_err();
        assert_eq!(error.errno(), Some(libc::ENOENT));
        assert!(
            error.reason().starts_with("open failed: "),
            "{}",
            error.reason()
        );
    }

    #[test]
    fn fifo_refuses_not_regular_without_blocking() {
        let dir = lane_tempdir("fifo");
        let fifo = dir.join("pipe");
        assert_eq!(
            unsafe {
                libc::mkfifo(
                    std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes())
                        .unwrap()
                        .as_ptr(),
                    0o644,
                )
            },
            0
        );
        // An O_PATH pin never blocks on a writerless FIFO; the type check
        // then refuses it. A plain open would hang here instead.
        assert_eq!(
            open_regular(&fifo).unwrap_err().reason(),
            "not a regular file"
        );
    }

    /// The kernel says so, in the static musl build as in the other.
    #[test]
    fn a_held_file_is_not_opened() {
        let dir = lane_tempdir("held");
        let path = dir.join("file");
        std::fs::write(&path, b"bytes").unwrap();
        let held = hold_unopened(&path, 0).unwrap();
        let flags = unsafe { libc::fcntl(held.as_raw_fd(), libc::F_GETFL) };
        assert_ne!(flags & libc::O_PATH, 0, "{flags:o}");
        assert!(std::io::read_to_string(&held).is_err());
        let flags = unsafe { libc::fcntl(held.as_raw_fd(), libc::F_GETFD) };
        assert_ne!(flags & libc::FD_CLOEXEC, 0);
        let link = dir.join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(
            hold_unopened(&link, 0)
                .unwrap()
                .metadata()
                .unwrap()
                .is_file()
        );
        let link = hold_unopened(&link, libc::O_NOFOLLOW).unwrap();
        assert!(link.metadata().unwrap().is_symlink());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A live fd the `/proc/self/fd` reopen deterministically refuses:
    /// a socket cannot be reopened by path (ENXIO), so the shared reopen
    /// fails without touching any real file.
    fn unreopenable_fd() -> std::fs::File {
        use std::os::fd::FromRawFd as _;

        let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        assert!(fd >= 0, "socket() for the unreopenable-fd fixture");
        // SAFETY: socket() returned a newly owned descriptor.
        unsafe { std::fs::File::from_raw_fd(fd) }
    }

    #[test]
    fn pinned_reopen_failure_keeps_the_plain_reason() {
        let pin = unreopenable_fd();
        let error =
            reopen_pinned::<crate::HeldError>(&pin, |error| OpenError::pinned_reopen(error).into())
                .unwrap_err();
        assert_eq!(
            error.reason(),
            format!(
                "opening pinned regular file failed: {}",
                std::io::Error::from_raw_os_error(libc::ENXIO)
            )
        );
        assert_eq!(error.errno(), Some(libc::ENXIO));
    }

    #[test]
    fn refusal_constructors_keep_kind_reason_and_errno() {
        let metadata = OpenError::metadata(std::io::Error::from_raw_os_error(libc::ESTALE));
        assert_eq!(metadata.kind(), OpenKind::Metadata);
        assert_eq!(
            metadata.reason(),
            format!(
                "metadata failed: {}",
                std::io::Error::from_raw_os_error(libc::ESTALE)
            )
        );
        assert_eq!(metadata.errno(), Some(libc::ESTALE));
        let reopen = OpenError::pinned_reopen(std::io::Error::from_raw_os_error(libc::ENXIO));
        assert_eq!(reopen.kind(), OpenKind::PinnedReopen);
        assert_eq!(
            reopen.reason(),
            format!(
                "opening pinned regular file failed: {}",
                std::io::Error::from_raw_os_error(libc::ENXIO)
            )
        );
        assert_eq!(reopen.errno(), Some(libc::ENXIO));
    }

    #[test]
    fn display_renders_the_reason() {
        let error = open_object(Path::new(
            "/private/definitely-missing-scopekit-heldfile.so",
        ))
        .unwrap_err();
        assert_eq!(format!("{error}"), error.reason());
        assert_eq!(
            format!(
                "{}",
                crate::HeldError::from(open_error(
                    OpenKind::Metadata,
                    "metadata failed: stale".into(),
                    Some(libc::ESTALE),
                ))
            ),
            "metadata failed: stale"
        );
    }

    #[test]
    fn a_leased_file_is_refused_at_once() {
        let dir = lane_tempdir("lease");
        let path = dir.join("leased.so");
        std::fs::write(&path, b"bytes").unwrap();
        let holder = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        // The notice of the break goes to a signal that is ignored by default.
        // SAFETY: plain commands on a descriptor owned here.
        unsafe {
            assert_eq!(
                libc::fcntl(holder.as_raw_fd(), 10 /* F_SETSIG */, libc::SIGURG),
                0
            );
            assert_eq!(
                libc::fcntl(holder.as_raw_fd(), libc::F_SETLEASE, libc::F_WRLCK),
                0
            );
        }
        let error = open_regular(&path).unwrap_err();
        assert_eq!(error.errno(), Some(libc::EWOULDBLOCK), "{error}");
        drop(holder);
        std::fs::remove_dir_all(&dir).ok();
    }
}
