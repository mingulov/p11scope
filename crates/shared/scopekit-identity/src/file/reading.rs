// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov

//! One owner reads what a file is: identity with birth, size, change
//! time, kind, mode and links from a single `statx` call. `Metadata`
//! cannot name a birth: `Metadata::created` answers nothing on the
//! static musl build, so two readings of the same file by two ways
//! would disagree there. Every production reading goes through one
//! of the three functions below; two readings of the same file by
//! any two ways are equal, on glibc and on musl.
//!
//! Where `statx` itself is refused (`ENOSYS` on a kernel without it,
//! `EPERM` from a seccomp filter in old container runtimes) the
//! reading falls back to one `stat`-family call without a birth,
//! the same on both builds. A genuine permission failure fails the
//! fallback too, so nothing is masked. A filesystem that answers
//! without a birth (the `BTIME` bit clear) reads unknown, as before.

use super::change::{Pin, Stamp, note_fstat};
use super::keys::{STATX_WANT_BIRTH, StatFileId, Statx};
use std::ffi::CStr;
use std::os::unix::io::{AsRawFd, RawFd};

/// What one reading of a file says. Immutable: every field comes
/// from the same call, so no caller can pair readings of two files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileReading {
    identity: StatFileId,
    birth: Option<std::time::SystemTime>,
    size: u64,
    ctime: (i64, i64),
    mtime: (i64, i64),
    kind: FileKind,
    mode: u32,
    links: u64,
}

/// The file kind, from the reading's mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    /// A regular file.
    Regular,
    /// A directory.
    Directory,
    /// A symbolic link (the reading followed it).
    Symlink,
    /// Anything else (socket, fifo, device).
    Other,
}

impl FileKind {
    fn of_mode(mode: u32) -> Self {
        match mode & libc::S_IFMT {
            libc::S_IFREG => Self::Regular,
            libc::S_IFDIR => Self::Directory,
            libc::S_IFLNK => Self::Symlink,
            _ => Self::Other,
        }
    }
}

impl FileReading {
    /// The file's identity, birth included.
    pub fn identity(self) -> StatFileId {
        self.identity
    }

    /// The file's birth. Only for the two namers that pair it with a
    /// pin-time stamp (`loader_elf_facts`, `is_other_than`); every
    /// other consumer compares [`FileReading::identity`].
    pub fn birth(self) -> Option<std::time::SystemTime> {
        self.birth
    }

    /// The file's size in bytes.
    pub fn size(self) -> u64 {
        self.size
    }

    /// The change time as `(seconds, nanoseconds)`.
    pub fn ctime(self) -> (i64, i64) {
        self.ctime
    }

    /// The modification time as `(seconds, nanoseconds)`.
    pub fn mtime(self) -> (i64, i64) {
        self.mtime
    }

    /// The file kind.
    pub fn kind(self) -> FileKind {
        self.kind
    }

    /// The raw mode bits.
    pub fn mode(self) -> u32 {
        self.mode
    }

    /// The link count.
    pub fn links(self) -> u64 {
        self.links
    }

    /// The identity, size and change time as one stamp.
    pub fn stamp(self) -> Stamp {
        Stamp::of_reading(self)
    }

    /// The `(ino, size, ctime)` pin. Pure: no second read.
    pub fn pin(self) -> Pin {
        Pin::from_parts(self.identity.ino, self.size, self.ctime)
    }

    fn of_statx(statx: &Statx) -> Self {
        let mode = statx.mode();
        Self {
            identity: StatFileId::from_statx(statx),
            birth: StatFileId::birth_of_statx(statx),
            size: statx.size(),
            ctime: statx.ctime(),
            mtime: statx.mtime(),
            kind: FileKind::of_mode(mode),
            mode,
            links: statx.links(),
        }
    }

    #[allow(
        clippy::useless_conversion,
        reason = "the link count has 32 bits on aarch64"
    )]
    fn of_stat(stat: &libc::stat) -> Self {
        let mode = stat.st_mode;
        Self {
            identity: StatFileId::from_stat(stat),
            birth: None,
            size: stat.st_size as u64,
            ctime: (stat.st_ctime, stat.st_ctime_nsec),
            mtime: (stat.st_mtime, stat.st_mtime_nsec),
            kind: FileKind::of_mode(mode),
            mode,
            links: u64::from(stat.st_nlink),
        }
    }
}

/// Whether `statx` itself is unavailable (`ENOSYS`: a kernel without
/// it; `EPERM`: a seccomp filter refusing it), as opposed to a
/// failure about this file.
fn statx_refused(error: &std::io::Error) -> bool {
    matches!(error.raw_os_error(), Some(libc::ENOSYS | libc::EPERM))
}

/// One `statx` of `name` below `dirfd`, asking for the basic stats
/// and the birth. Allocates nothing.
fn statx_one(dirfd: RawFd, name: &CStr, flags: libc::c_int) -> std::io::Result<Statx> {
    let mut buf = std::mem::MaybeUninit::<Statx>::zeroed();
    // SAFETY: a valid directory fd, a NUL-terminated name, and a
    // zeroed kernel-layout `statx` buffer read only on success.
    if unsafe {
        libc::syscall(
            libc::SYS_statx,
            dirfd,
            name.as_ptr() as *const libc::c_char,
            flags,
            STATX_WANT_BIRTH,
            buf.as_mut_ptr(),
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: zero-initialized and filled by the successful call.
    Ok(unsafe { buf.assume_init() })
}

/// The reading of one held file: one `statx` by fd, or one `fstat`
/// where `statx` is refused. The only production way to name what an
/// open file is.
pub fn read_open_file(file: &std::fs::File) -> std::io::Result<FileReading> {
    note_fstat();
    let fd = file.as_raw_fd();
    match statx_one(fd, c"", libc::AT_EMPTY_PATH) {
        Ok(statx) => Ok(FileReading::of_statx(&statx)),
        Err(error) if statx_refused(&error) => {
            let mut stat: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: `fstat` fills the buffer on success; the file is open.
            if unsafe { libc::fstat(fd, &mut stat) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(FileReading::of_stat(&stat))
        }
        Err(error) => Err(error),
    }
}

/// The reading of one path (links followed, like `std::fs::metadata`):
/// one `statx`, or one `stat` where `statx` is refused. Allocates the
/// path copy; the pre-exec child uses [`read_at`] instead.
pub fn read_path(path: &std::path::Path) -> std::io::Result<FileReading> {
    use std::os::unix::ffi::OsStrExt as _;
    let owned =
        std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(std::io::Error::other)?;
    match statx_one(libc::AT_FDCWD, &owned, 0) {
        Ok(statx) => Ok(FileReading::of_statx(&statx)),
        Err(error) if statx_refused(&error) => {
            let mut stat: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: `stat` fills the buffer on success; the path lives.
            if unsafe { libc::stat(owned.as_ptr(), &mut stat) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(FileReading::of_stat(&stat))
        }
        Err(error) => Err(error),
    }
}

/// The reading of `name` below a held directory (links followed):
/// one `statx`, or one `fstatat` where `statx` is refused.
/// Allocates nothing: the pre-exec child may call it.
pub fn read_at(dirfd: RawFd, name: &CStr) -> std::io::Result<FileReading> {
    match statx_one(dirfd, name, 0) {
        Ok(statx) => Ok(FileReading::of_statx(&statx)),
        Err(error) if statx_refused(&error) => {
            let mut stat: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: `fstatat` fills the buffer on success; the fd and
            // the name live.
            if unsafe { libc::fstatat(dirfd, name.as_ptr(), &mut stat, 0) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(FileReading::of_stat(&stat))
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every way to read one file's identity gives the same value:
    /// held file, path, and name below a held directory.
    #[test]
    fn every_reading_of_one_file_agrees() {
        let dir = std::env::temp_dir().join(format!("reading-one-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("file.so");
        std::fs::write(&path, b"bytes").unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let open = read_open_file(&file).unwrap();
        let by_path = read_path(&path).unwrap();
        let dirfd = std::fs::File::open(&dir).unwrap();
        let name = std::ffi::CString::new("file.so").unwrap();
        let below = read_at(dirfd.as_raw_fd(), &name).unwrap();
        assert_eq!(open.identity(), by_path.identity());
        assert_eq!(open.identity(), below.identity());
        assert_eq!(open.stamp(), by_path.stamp());
        assert_eq!(open.pin(), by_path.pin());
        assert_eq!(
            (open.size(), open.ctime(), open.kind()),
            (5, by_path.ctime(), FileKind::Regular)
        );
        assert_eq!(open.links(), by_path.links());
        assert_eq!(open.mtime(), by_path.mtime());
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }
}
