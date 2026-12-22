//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/shared/scopekit-procfs/src/metered.rs
//! The one-call primitives: links, polls, metadata, positioned reads,
//! directory names and the pid probe.
use super::{Native, NativeOp, Unproven, c_path, native, read_record};
use std::io;
use std::os::fd::{AsRawFd as _, BorrowedFd, RawFd};

/// The outcome of one bounded readlink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkRead {
    /// The whole target.
    Target(Vec<u8>),
    /// Any failure (`ENOENT` included: a hidden or racing link is no
    /// proof of an image-less process), or a possibly truncated target.
    Unknown,
}

/// One `readlink(2)` into a `PATH_MAX` buffer: one unit, no retry. A
/// target that fills the buffer may be truncated and reads as unknown.
pub fn readlink_once(path: &str, admit: &mut dyn FnMut() -> bool) -> Option<LinkRead> {
    let Ok(path) = c_path(path) else {
        return Some(LinkRead::Unknown);
    };
    let mut buf = vec![0u8; libc::PATH_MAX as usize];
    if !admit() {
        return None;
    }
    let len = buf.len();
    let target = buf.as_mut_ptr();
    // SAFETY: `path` is NUL-terminated and `buf` is writable for `len` bytes.
    let read = native(NativeOp::Readlink, || unsafe {
        libc::readlink(path.as_ptr(), target.cast(), len) as i64
    });
    let Ok(read) = read else {
        return Some(LinkRead::Unknown);
    };
    let read = read as usize;
    if read >= buf.len() {
        return Some(LinkRead::Unknown);
    }
    buf.truncate(read);
    Some(LinkRead::Target(buf))
}

/// One non-blocking `poll(2)` of a pidfd: one unit, no retry.
/// `Ok(true)` is readable (the process exited); an interrupted or failed
/// poll is unproven.
pub fn poll_ready_once(
    fd: BorrowedFd<'_>,
    admit: &mut dyn FnMut() -> bool,
) -> Option<Native<bool>> {
    let mut pollfd = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    if !admit() {
        return None;
    }
    let target = &mut pollfd as *mut libc::pollfd;
    // SAFETY: one valid pollfd, zero timeout.
    let polled = native(NativeOp::Poll, || {
        unsafe { libc::poll(target, 1, 0) }.into()
    });
    Some(match polled {
        Err(error) => Err(Unproven(error)),
        Ok(_) if pollfd.revents & (libc::POLLERR | libc::POLLNVAL) != 0 => Err(Unproven(
            io::Error::other(format!("pidfd poll failed: revents={:#x}", pollfd.revents)),
        )),
        Ok(_) => Ok(pollfd.revents & libc::POLLIN != 0),
    })
}

/// One `fstat(2)` of a held descriptor: one unit.
pub fn fstat(fd: RawFd, admit: &mut dyn FnMut() -> bool) -> Option<Native<libc::stat>> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    if !admit() {
        return None;
    }
    let target = stat.as_mut_ptr();
    // SAFETY: `fstat` fills `stat` for a valid fd; it is read only on success.
    let result = native(NativeOp::Fstat, || {
        unsafe { libc::fstat(fd, target) }.into()
    });
    Some(match result {
        // SAFETY: initialized by the successful call above.
        Ok(_) => Ok(unsafe { stat.assume_init() }),
        Err(error) => Err(Unproven(error)),
    })
}

/// One positioned `pread(2)` of a held descriptor at `offset`: one
/// unit, one attempt (an interrupted or short read is not retried).
pub fn pread_once(
    fd: BorrowedFd<'_>,
    buf: &mut [u8],
    offset: u64,
    admit: &mut dyn FnMut() -> bool,
) -> Option<Native<usize>> {
    let Ok(offset) = libc::off_t::try_from(offset) else {
        return Some(Err(Unproven::invalid(
            "positioned read offset out of range",
        )));
    };
    if !admit() {
        return None;
    }
    let fd = fd.as_raw_fd();
    // SAFETY: `fd` is a held open descriptor and `buf` is writable for
    // its length.
    let read = native(NativeOp::Pread, || unsafe {
        libc::pread(fd, buf.as_mut_ptr().cast(), buf.len(), offset) as i64
    });
    Some(read.map(|count| count as usize).map_err(Unproven))
}

/// One `fstatfs(2)` of a held descriptor: one unit.
pub fn fstatfs(fd: RawFd, admit: &mut dyn FnMut() -> bool) -> Option<Native<libc::statfs>> {
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if !admit() {
        return None;
    }
    let target = stat.as_mut_ptr();
    // SAFETY: `fstatfs` fills `stat` for a valid fd; it is read only on success.
    let result = native(NativeOp::Fstatfs, || {
        unsafe { libc::fstatfs(fd, target) }.into()
    });
    Some(match result {
        // SAFETY: initialized by the successful call above.
        Ok(_) => Ok(unsafe { stat.assume_init() }),
        Err(error) => Err(Unproven(error)),
    })
}

/// One `stat(2)` of a path: one unit.
pub fn stat_path(path: &str, admit: &mut dyn FnMut() -> bool) -> Option<Native<libc::stat>> {
    let path = match c_path(path) {
        Ok(path) => path,
        Err(error) => return Some(Err(error)),
    };
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    if !admit() {
        return None;
    }
    let target = stat.as_mut_ptr();
    // SAFETY: `path` is NUL-terminated; `stat` is read only on success.
    let result = native(NativeOp::Stat, || {
        unsafe { libc::stat(path.as_ptr(), target) }.into()
    });
    Some(match result {
        // SAFETY: initialized by the successful call above.
        Ok(_) => Ok(unsafe { stat.assume_init() }),
        Err(error) => Err(Unproven(error)),
    })
}

/// The mount-id bit of `statx(2)`'s mask (Linux 5.8).
const STATX_MNT_ID: u32 = 0x0000_1000;
/// The inode bit of `statx(2)`'s mask.
const STATX_INO: u32 = 0x0000_0100;

/// The kernel's `struct statx` (uapi `linux/stat.h`, 256 bytes), read
/// through the raw syscall: not every libc target binds `statx` (musl's
/// `libc` crate does not), so the layout is the kernel's own.
#[repr(C)]
#[derive(Clone, Copy)]
#[allow(
    dead_code,
    reason = "the kernel layout: unread fields keep the offsets"
)]
pub struct Statx {
    stx_mask: u32,
    stx_blksize: u32,
    stx_attributes: u64,
    stx_nlink: u32,
    stx_uid: u32,
    stx_gid: u32,
    stx_mode: u16,
    spare0: u16,
    pub stx_ino: u64,
    stx_size: u64,
    stx_blocks: u64,
    stx_attributes_mask: u64,
    stx_times: [[u64; 2]; 4],
    stx_rdev_major: u32,
    stx_rdev_minor: u32,
    pub stx_dev_major: u32,
    pub stx_dev_minor: u32,
    pub stx_mnt_id: u64,
    spare: [u64; 13],
}

const _: () = assert!(std::mem::size_of::<Statx>() == 256);

/// One `statx(2)` of `path` (following links) for its device, inode and
/// mount id: one unit, no retry.
pub fn statx_path(path: &str, admit: &mut dyn FnMut() -> bool) -> Option<Native<Statx>> {
    let path = match c_path(path) {
        Ok(path) => path,
        Err(error) => return Some(Err(error)),
    };
    let mut stat = std::mem::MaybeUninit::<Statx>::zeroed();
    if !admit() {
        return None;
    }
    let target = stat.as_mut_ptr();
    let mask = STATX_INO | STATX_MNT_ID;
    // SAFETY: `path` is NUL-terminated; `stat` is a zeroed kernel-layout
    // `struct statx` written by the kernel, read only on success.
    let result = native(NativeOp::Statx, || unsafe {
        libc::syscall(
            libc::SYS_statx,
            libc::AT_FDCWD,
            path.as_ptr(),
            0,
            mask,
            target,
        )
    });
    Some(match result {
        // SAFETY: zero-initialized and filled by the successful call above.
        Ok(_) => Ok(unsafe { stat.assume_init() }),
        Err(error) => Err(Unproven(error)),
    })
}

/// The entry names of `getdents64(2)` records in `buf[..len]` (no
/// native call). A malformed record ends the walk.
pub fn dirent_names(buf: &[u8]) -> Vec<Vec<u8>> {
    let mut names = Vec::new();
    let mut at = 0usize;
    // Each record: d_ino (8), d_off (8), d_reclen (2), d_type (1), name.
    while let Some(header) = buf.get(at..at + 19) {
        let reclen = usize::from(u16::from_ne_bytes([header[16], header[17]]));
        let Some(record) = buf.get(at..at + reclen).filter(|_| reclen > 19) else {
            break;
        };
        let name = &record[19..];
        let end = name
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(name.len());
        names.push(name[..end].to_vec());
        at += reclen;
    }
    names
}

/// Whether no process holds `pid`, from one `kill(pid, 0)` (no signal
/// is sent): one unit. `ESRCH` proves the pid unused, in the caller's
/// pid namespace (the one `pidfd_open` and procfs pids use); success or
/// `EPERM` proves it held. A pid above `i32::MAX` can never be assigned
/// and is absent with no call. Pid 0 names the caller's own process
/// group, so it proves nothing.
pub fn pid_absent(pid: u32, admit: &mut dyn FnMut() -> bool) -> Option<Native<bool>> {
    let Ok(raw) = libc::pid_t::try_from(pid) else {
        return Some(Ok(true));
    };
    if raw == 0 {
        return Some(Err(Unproven::invalid("pid 0 names the caller's group")));
    }
    if !admit() {
        return None;
    }
    // SAFETY: signal 0 only checks that `raw` names a process.
    let probed = native(NativeOp::Kill, || unsafe { libc::kill(raw, 0) }.into());
    Some(match probed {
        Ok(_) => Ok(false),
        Err(error) => match error.raw_os_error() {
            Some(libc::ESRCH) => Ok(true),
            Some(libc::EPERM) => Ok(false),
            _ => Err(Unproven(error)),
        },
    })
}

/// One `/proc/<pid>/stat` start time through the metered primitives
/// (the `metered_start_time` shape of `src/process.rs`): the whole
/// record (open with its close, reads to end of file), then the field.
/// A failed read proves nothing; `None` is a refused admission.
pub fn metered_start_time(pid: u32, admit: &mut dyn FnMut() -> bool) -> Option<Native<u64>> {
    let path = format!("/proc/{pid}/stat");
    Some(
        read_record(&path, crate::stat::STAT_LIMIT as usize, admit)?.and_then(|record| {
            crate::stat::start_time_from_stat(&String::from_utf8_lossy(&record))
                .map_err(Unproven::new)
        }),
    )
}
