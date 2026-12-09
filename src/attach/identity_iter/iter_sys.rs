//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/identity_iter.rs

use super::*;

// ---------------------------------------------------------------------------
// Raw iterator syscalls (F6). aya's `Iter::attach` cannot pass `iter_info`,
// so per-pid runs (the anchor run, phase-D confirms) need raw link creation.
// Layouts verified against `include/uapi/linux/bpf.h` (6.1 and 7.2 caches)
// and cross-checked against aya's generated bindings by the harness.
// ---------------------------------------------------------------------------

/// `BPF_LINK_CREATE` command number.
pub const BPF_LINK_CREATE: u32 = 28;
/// `BPF_ITER_CREATE` command number.
pub const BPF_ITER_CREATE: u32 = 33;
/// `BPF_MAP_CREATE` command number.
pub const BPF_MAP_CREATE: u32 = 0;
/// `BPF_MAP_UPDATE_ELEM` command number.
pub const BPF_MAP_UPDATE_ELEM: u32 = 2;
/// `BPF_MAP_DELETE_ELEM` command number.
pub const BPF_MAP_DELETE_ELEM: u32 = 3;
/// `BPF_MAP_LOOKUP_ELEM` command number (I6 read surface: tests only).
pub const BPF_MAP_LOOKUP_ELEM: u32 = 1;
/// `BPF_MAP_GET_NEXT_KEY` command number (I6 read surface: tests only).
pub const BPF_MAP_GET_NEXT_KEY: u32 = 4;
/// `BPF_MAP_LOOKUP_AND_DELETE_ELEM` command number (I6 read surface:
/// tests only).
pub const BPF_MAP_LOOKUP_AND_DELETE_ELEM: u32 = 21;
/// `BPF_MAP_LOOKUP_BATCH` command number (I6 read surface: tests only).
pub const BPF_MAP_LOOKUP_BATCH: u32 = 24;
/// `BPF_OBJ_GET_INFO_BY_FD` command number.
pub const BPF_OBJ_GET_INFO_BY_FD: u32 = 15;
/// `BPF_MAP_TYPE_HASH` map type.
pub const BPF_MAP_TYPE_HASH: u32 = 1;
/// `BPF_MAP_TYPE_ARRAY` map type.
pub const BPF_MAP_TYPE_ARRAY: u32 = 2;
/// `BPF_TRACE_ITER` attach type for `iter/task_vma` links.
pub const BPF_TRACE_ITER: u32 = 28;
/// `BPF_F_WRONLY` map flag: the kernel-only anchor maps.
pub const BPF_F_WRONLY: u32 = 16;
/// `BPF_F_MMAPABLE` map flag: the scope bitmap.
pub const BPF_F_MMAPABLE: u32 = 1024;
/// `BPF_ANY`: create or update.
pub const BPF_ANY: u64 = 0;

/// `union bpf_iter_link_info` (16 bytes): the task member is
/// `{tid@0, pid@4, pid_fd@8}` plus 4 bytes of union padding.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IterLinkInfo {
    pub tid: u32,
    pub pid: u32,
    pub pid_fd: u32,
    pub reserved: u32,
}

const _: () = assert!(size_of::<IterLinkInfo>() == 16);
const _: () = assert!(std::mem::offset_of!(IterLinkInfo, tid) == 0);
const _: () = assert!(std::mem::offset_of!(IterLinkInfo, pid) == 4);
const _: () = assert!(std::mem::offset_of!(IterLinkInfo, pid_fd) == 8);

/// `BPF_LINK_CREATE` attr through `iter_info_len` (F6: `iter_info` at 16,
/// `iter_info_len` at 24). Trailing union members stay zero: whole-system
/// links pass a null `iter_info`, per-pid links point at an [`IterLinkInfo`].
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkCreateAttr {
    pub prog_fd: u32,
    pub target_fd: u32,
    pub attach_type: u32,
    pub flags: u32,
    pub iter_info: u64,
    pub iter_info_len: u32,
    pub reserved: u32,
}

const _: () = assert!(size_of::<LinkCreateAttr>() == 32);
const _: () = assert!(std::mem::offset_of!(LinkCreateAttr, prog_fd) == 0);
const _: () = assert!(std::mem::offset_of!(LinkCreateAttr, attach_type) == 8);
const _: () = assert!(std::mem::offset_of!(LinkCreateAttr, flags) == 12);
const _: () = assert!(std::mem::offset_of!(LinkCreateAttr, iter_info) == 16);
const _: () = assert!(std::mem::offset_of!(LinkCreateAttr, iter_info_len) == 24);

/// `BPF_ITER_CREATE` attr: `{link_fd@0, flags@4}`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IterCreateAttr {
    pub link_fd: u32,
    pub flags: u32,
}

const _: () = assert!(size_of::<IterCreateAttr>() == 8);

/// `BPF_MAP_*_ELEM` attr: `{map_fd@0, key@8, value@16, flags@24}`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapElemAttr {
    pub map_fd: u32,
    pub reserved: u32,
    pub key: u64,
    pub value: u64,
    pub flags: u64,
}

const _: () = assert!(size_of::<MapElemAttr>() == 32);
const _: () = assert!(std::mem::offset_of!(MapElemAttr, map_fd) == 0);
const _: () = assert!(std::mem::offset_of!(MapElemAttr, key) == 8);
const _: () = assert!(std::mem::offset_of!(MapElemAttr, value) == 16);
const _: () = assert!(std::mem::offset_of!(MapElemAttr, flags) == 24);

/// `BPF_MAP_*_BATCH` attr: `{in_batch@0, out_batch@8, keys@16,
/// values@24, count@32, map_fd@36, elem_flags@40, flags@48}` (56 bytes).
/// Test-only use (I6): production code never reads the anchor maps.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapBatchAttr {
    pub in_batch: u64,
    pub out_batch: u64,
    pub keys: u64,
    pub values: u64,
    pub count: u32,
    pub map_fd: u32,
    pub elem_flags: u64,
    pub flags: u64,
}

const _: () = assert!(size_of::<MapBatchAttr>() == 56);
const _: () = assert!(std::mem::offset_of!(MapBatchAttr, in_batch) == 0);
const _: () = assert!(std::mem::offset_of!(MapBatchAttr, out_batch) == 8);
const _: () = assert!(std::mem::offset_of!(MapBatchAttr, keys) == 16);
const _: () = assert!(std::mem::offset_of!(MapBatchAttr, values) == 24);
const _: () = assert!(std::mem::offset_of!(MapBatchAttr, count) == 32);
const _: () = assert!(std::mem::offset_of!(MapBatchAttr, map_fd) == 36);
const _: () = assert!(std::mem::offset_of!(MapBatchAttr, elem_flags) == 40);
const _: () = assert!(std::mem::offset_of!(MapBatchAttr, flags) == 48);

/// `BPF_OBJ_GET_INFO_BY_FD` attr: `{bpf_fd@0, info_len@4, info@8}`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjGetInfoAttr {
    pub bpf_fd: u32,
    pub info_len: u32,
    pub info: u64,
}

const _: () = assert!(size_of::<ObjGetInfoAttr>() == 16);
const _: () = assert!(std::mem::offset_of!(ObjGetInfoAttr, bpf_fd) == 0);
const _: () = assert!(std::mem::offset_of!(ObjGetInfoAttr, info_len) == 4);
const _: () = assert!(std::mem::offset_of!(ObjGetInfoAttr, info) == 8);

/// Prefix of `struct bpf_map_info` the handle check reads: the kernel
/// fills what fits, so a short buffer is a supported query for exactly
/// these fields. Metadata only — keys and values are never read.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MapInfoPrefix {
    pub map_type: u32,
    pub id: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub map_flags: u32,
}

const _: () = assert!(size_of::<MapInfoPrefix>() == 24);
const _: () = assert!(std::mem::offset_of!(MapInfoPrefix, map_type) == 0);
const _: () = assert!(std::mem::offset_of!(MapInfoPrefix, key_size) == 8);
const _: () = assert!(std::mem::offset_of!(MapInfoPrefix, value_size) == 12);
const _: () = assert!(std::mem::offset_of!(MapInfoPrefix, max_entries) == 16);
const _: () = assert!(std::mem::offset_of!(MapInfoPrefix, map_flags) == 20);

/// Test-visible count of this module's `bpf()` wrapper entries
/// (attempted syscalls, counted before dispatch so failures count
/// too). The 5.15 denial cell asserts the selection/deny path issues
/// zero through this wrapper; a liveness ping proves the counter
/// moves on a real syscall. Scope is this wrapper only: aya and the
/// other raw `bpf()` sites bypass this counter. Zero product effect:
/// compiled out of non-test builds.
#[cfg(test)]
pub(super) static BPF_CALL_COUNT: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

pub(super) fn bpf(cmd: u32, attr: *mut std::ffi::c_void, size: usize) -> io::Result<i32> {
    #[cfg(test)]
    BPF_CALL_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    // SAFETY: raw bpf() with a caller-sized attr; exactly what libbpf does.
    let ret = unsafe { libc::syscall(libc::SYS_bpf, cmd as libc::c_long, attr, size) };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(ret as i32)
    }
}

/// Test seam: attempted `bpf()` syscalls through this module's
/// wrapper so far (other `bpf()` sites bypass this counter).
#[cfg(test)]
pub(crate) fn test_bpf_call_count() -> u64 {
    BPF_CALL_COUNT.load(std::sync::atomic::Ordering::Relaxed)
}

/// Encode the `iter_info` selector for a member (TID-scoped) run over
/// `tid` in group `tgid`: the tid set, `pid`/`pid_fd` zero, len 16. The
/// kernel narrows the task iterator only on this exact shape. The pair
/// is custody-derived by the caller (a validated member selector, never
/// a bare numeric); this encoder additionally refuses what cannot run:
/// a zero tgid or tid fails with `EINVAL`, and a tid that is not a live
/// member of the group (foreign TGID, stale or reaped selector) fails
/// with the `tgkill` `ESRCH`, before any `bpf()` syscall. `EPERM` means
/// alive (present but unpermitted), exactly like the custody gate.
pub fn encode_tid_selector(tgid: u32, tid: u32) -> io::Result<(IterLinkInfo, u32)> {
    if tgid == 0 || tid == 0 {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    // SAFETY: signal 0 sends nothing; only the existence check runs. The raw
    // syscall keeps the static musl build, whose libc has no tgkill wrapper.
    let done = unsafe {
        libc::syscall(
            libc::SYS_tgkill,
            libc::c_long::from(tgid),
            libc::c_long::from(tid),
            0,
        )
    };
    if done != 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::EPERM) {
            // Present but unpermitted: still a live member.
        } else {
            return Err(error);
        }
    }
    Ok((
        IterLinkInfo {
            tid,
            pid: 0,
            pid_fd: 0,
            reserved: 0,
        },
        size_of::<IterLinkInfo>() as u32,
    ))
}

/// Create a `task_vma` iterator link for `prog_fd`: whole-system with
/// `pid_fd = None`, or one process with `Some(pidfd)`. The pidfd names the
/// task only at attach (F2); generation proof stays the confirm pin's job.
/// A pidfd numbered 0 fails with `EINVAL` before any syscall (see
/// [`encode_task_vma_selector`]); it must never encode as `pid_fd: 0`.
pub fn link_create_task_vma(
    prog_fd: BorrowedFd<'_>,
    pid_fd: Option<BorrowedFd<'_>>,
) -> io::Result<OwnedFd> {
    let (info, len) = encode_task_vma_selector(pid_fd)?;
    let attr = LinkCreateAttr {
        prog_fd: prog_fd.as_raw_fd() as u32,
        target_fd: 0,
        attach_type: BPF_TRACE_ITER,
        flags: 0,
        iter_info: if len == 0 {
            0
        } else {
            std::ptr::addr_of!(info).addr() as u64
        },
        iter_info_len: len,
        reserved: 0,
    };
    let mut attr = attr;
    let fd = bpf(
        BPF_LINK_CREATE,
        std::ptr::addr_of_mut!(attr).cast(),
        size_of::<LinkCreateAttr>(),
    )?;
    // SAFETY: the syscall returned a new owned fd.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Create a `task_vma` iterator link for `prog_fd` scoped to exactly the
/// `tid` in group `tgid` (see [`encode_tid_selector`]): the member-run
/// shape, with `pid`/`pid_fd` zero. Unrunnable pairs refuse before any
/// syscall; the tid names the task only at attach and generation proof
/// stays the confirm path's job.
pub fn link_create_task_vma_tid(
    prog_fd: BorrowedFd<'_>,
    tgid: u32,
    tid: u32,
) -> io::Result<OwnedFd> {
    let (info, len) = encode_tid_selector(tgid, tid)?;
    link_create_task_vma_tid_encoded(prog_fd, &info, len)
}

/// Create the member-run link from an already-encoded selector: the
/// `bpf()` half of [`link_create_task_vma_tid`]. Callers that classify
/// encode-time refusals (a target that exited before the run) encode
/// once with [`encode_tid_selector`] and create here, so no second
/// gate can misclassify the same death as an attempted run.
pub fn link_create_task_vma_tid_encoded(
    prog_fd: BorrowedFd<'_>,
    info: &IterLinkInfo,
    len: u32,
) -> io::Result<OwnedFd> {
    let attr = LinkCreateAttr {
        prog_fd: prog_fd.as_raw_fd() as u32,
        target_fd: 0,
        attach_type: BPF_TRACE_ITER,
        flags: 0,
        iter_info: std::ptr::addr_of!(*info).addr() as u64,
        iter_info_len: len,
        reserved: 0,
    };
    let mut attr = attr;
    let fd = bpf(
        BPF_LINK_CREATE,
        std::ptr::addr_of_mut!(attr).cast(),
        size_of::<LinkCreateAttr>(),
    )?;
    // SAFETY: the syscall returned a new owned fd.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Open the readable iterator file for a link. The reader drains this fd.
pub fn iter_create(link_fd: BorrowedFd<'_>) -> io::Result<OwnedFd> {
    let mut attr = IterCreateAttr {
        link_fd: link_fd.as_raw_fd() as u32,
        flags: 0,
    };
    let fd = bpf(
        BPF_ITER_CREATE,
        std::ptr::addr_of_mut!(attr).cast(),
        size_of::<IterCreateAttr>(),
    )?;
    // SAFETY: the syscall returned a new owned fd.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

// ---------------------------------------------------------------------------
// Write-only anchor handle (I6). Deliberately no `Debug`, `Display`, or
// `Serialize`, and no read API: the fds cannot read by kernel enforcement,
// and this type cannot even ask.
// ---------------------------------------------------------------------------

/// Writer for the kernel-only anchor maps. Holds the two `WRONLY` fds;
/// production code constructs (validates) only. There is intentionally
/// no `get`, `lookup`, `iter`, `keys`, `insert`, or `Debug`
/// implementation: only the anchor program installs identity assertions.
/// Teardown lives behind `#[cfg(test)]` as an interim test-only
/// primitive — unrestricted bookkeeping has no place in the non-test API
/// (a stray `set_slot` could otherwise clear the slot cell the anchor
/// program's conflict guard reads); production teardown is W3-2's
/// kernel-side slot/generation command. Inode addresses enter the kernel
/// here and never come back.
///
/// The fields are intentionally never read (I6: no read API exists, and
/// the kernel refuses reads through these fds). The `dead_code` allow is
/// that invariant, not tidiness: any future read must go through a new
/// audited API, which the I6 exact-API test will flag.
#[allow(dead_code)]
pub struct AnchorMaps {
    pub(super) hash: OwnedFd,
    pub(super) slots: OwnedFd,
}

/// Check one anchor-map handle: a `WRONLY` fd (`EBADF` otherwise) for a
/// map with exactly the expected type, key/value sizes, and capacity
/// (`EINVAL` otherwise), via `BPF_OBJ_GET_INFO_BY_FD`. The creation-time
/// `WRONLY` map flag is NOT re-checked here: the kernel reports the live
/// shape in `map_info` but the write-only-ness on the fd itself (a
/// `WRONLY` map yields `O_WRONLY` fds, and reads through them fail with
/// `EPERM`). Metadata only — keys and values are never read.
pub(super) fn validated_map_fd(
    fd: BorrowedFd<'_>,
    want_type: u32,
    want_key: u32,
    want_value: u32,
    want_max: u32,
) -> io::Result<()> {
    // SAFETY: `fcntl(F_GETFL)` on a live owned fd.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if flags & libc::O_ACCMODE != libc::O_WRONLY {
        return Err(io::Error::from_raw_os_error(libc::EBADF));
    }
    let mut info = MapInfoPrefix::default();
    let mut attr = ObjGetInfoAttr {
        bpf_fd: fd.as_raw_fd() as u32,
        info_len: size_of::<MapInfoPrefix>() as u32,
        info: std::ptr::addr_of_mut!(info).addr() as u64,
    };
    bpf(
        BPF_OBJ_GET_INFO_BY_FD,
        std::ptr::addr_of_mut!(attr).cast(),
        size_of::<ObjGetInfoAttr>(),
    )?;
    if info.map_type != want_type
        || info.key_size != want_key
        || info.value_size != want_value
        || info.max_entries != want_max
    {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    Ok(())
}
