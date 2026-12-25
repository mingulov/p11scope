//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run/launch_env.rs

use super::*;

#[repr(C)]
pub(in crate::run) struct CapHeader {
    pub(in crate::run) version: u32,
    pub(in crate::run) pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(in crate::run) struct CapData {
    pub(in crate::run) effective: u32,
    pub(in crate::run) permitted: u32,
    pub(in crate::run) inheritable: u32,
}

pub(in crate::run) unsafe fn last_errno() -> i32 {
    // SAFETY: errno storage is thread-local and readable in this post-fork thread.
    unsafe { *libc::__errno_location() }
}

/// Closes every descriptor from 3 up except `keep`, then marks the kept ones
/// close-on-exec, in a fork child before it can block (DR-RUN-FD).
///
/// Close-on-exec alone is not enough before the exec. A child waiting behind
/// its release barrier, or stopped there, never execs, and until it does it
/// pins whatever the parent had open at the fork: in particular the handoff
/// pipes of a sibling another thread was spawning at that moment. That
/// sibling's exec EOF then never arrives, and its release runs into the
/// deadline although its command is already running.
///
/// Async-signal-safe: stack data and raw syscalls only. Keep entries below 3
/// are ignored: stdio is never closed, and Rust std reopens /dev/null on any
/// closed fd 0-2 at startup, so a keep below 3 can only name stdio itself.
pub(in crate::run) unsafe fn close_inherited_descriptors<const N: usize>(
    mut keep: [i32; N],
    use_close_range: bool,
) -> std::result::Result<(), i32> {
    // Insertion sort: N is tiny and this runs after fork.
    for index in 1..N {
        let mut at = index;
        while at > 0 && keep[at - 1] > keep[at] {
            keep.swap(at - 1, at);
            at -= 1;
        }
    }
    let mut closer = GapCloser {
        use_close_range,
        enum_dir: ENUM_DIR_UNOPENED,
    };
    let mut first = 3u32;
    for fd in keep {
        let Ok(fd) = u32::try_from(fd) else {
            continue;
        };
        if fd < first {
            continue;
        }
        if fd > first {
            unsafe { closer.close(first, fd - 1, &keep) }?;
        }
        first = fd + 1;
    }
    unsafe { closer.close(first, u32::MAX, &keep) }?;
    for fd in keep {
        if fd > 2 && unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
            return Err(unsafe { last_errno() });
        }
    }
    // The enumeration handle is this close's own tool, not a kept pipe: the
    // pre-exec child must not hold it at its barrier.
    if closer.enum_dir > 2 {
        unsafe { libc::close(closer.enum_dir) };
    }
    Ok(())
}

/// `GapCloser::enum_dir` before the fallback first needs it.
pub(in crate::run) const ENUM_DIR_UNOPENED: i32 = -2;

/// The closer's per-run state, on the fork child's stack. `close_range` is
/// tried until it is refused; from then on every gap uses the fallback, so a
/// later `close_range` success can never close the enumeration handle. That
/// handle opens only on the first refusal: the common path costs no
/// `/proc` lookup per spawn.
pub(in crate::run) struct GapCloser {
    pub(in crate::run) use_close_range: bool,
    /// The child's own `/proc/self/fd` handle: `ENUM_DIR_UNOPENED` until the
    /// fallback first runs, then the handle or -1 (unavailable: each gap
    /// degrades to the bounded sweep).
    pub(in crate::run) enum_dir: i32,
}

impl GapCloser {
    /// Closes `first..=last`. A fork child has a private descriptor table, so
    /// plain `close_range` (no CLOSE_RANGE_UNSHARE) closes exactly this
    /// child's copies. Where `close_range` is unavailable (ENOSYS before
    /// Linux 5.9) or denied (a seccomp policy answering EPERM), close exactly
    /// the enumerated open descriptors in range: a bounded sweep to the soft
    /// RLIMIT_NOFILE would miss inheritable descriptors above the current
    /// limit (opened before the limit was lowered) and leak them into the
    /// workload. Only when `/proc` is unavailable, sweep one by one to the
    /// hard limit. Async-signal-safe: raw syscalls and stack data only.
    #[allow(
        clippy::disallowed_methods,
        reason = "close_range calls, not pidfd ones"
    )]
    pub(in crate::run) unsafe fn close(
        &mut self,
        first: u32,
        last: u32,
        keep: &[i32],
    ) -> std::result::Result<(), i32> {
        if self.use_close_range {
            if unsafe { libc::syscall(libc::SYS_close_range, first, last, 0u32) } == 0 {
                return Ok(());
            }
            let errno = unsafe { last_errno() };
            if errno != libc::ENOSYS && errno != libc::EPERM {
                return Err(errno);
            }
            self.use_close_range = false;
        }
        if self.enum_dir == ENUM_DIR_UNOPENED {
            self.enum_dir = unsafe { open_own_fd_enumeration(keep) };
        }
        if unsafe { close_enumerated_range(first, last, self.enum_dir) } {
            return Ok(());
        }
        unsafe { close_sweep_range(first, last) }
    }
}

/// Opens the fork child's own `/proc/self/fd` for the fallback enumeration.
/// Runs in the child: a pre-fork handle would view the parent's live table,
/// which churns under parallelism and diverges as this child closes, so
/// entries would be missed. When the table is dense under a lowered
/// RLIMIT_NOFILE and no free number exists (EMFILE), closes one sacrificial
/// non-keep descriptor below the soft limit — doomed anyway — to free a
/// number first. Async-signal-safe: raw syscalls and stack data only, no
/// allocation. Returns -1 when `/proc` is unavailable or no number can be
/// freed, in which case the fallback degrades to the bounded sweep.
#[allow(clippy::disallowed_methods, reason = "prlimit64 calls, not pidfd ones")]
pub(in crate::run) unsafe fn open_own_fd_enumeration(keep: &[i32]) -> i32 {
    // "/proc/self/fd" with its NUL, passed to raw open without allocation.
    const SELF_FD: &[u8; 14] = b"/proc/self/fd\0";
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
    // SAFETY: raw open of a static path; O_CLOEXEC so the handle never
    // survives an untimely exec.
    let dir = unsafe { libc::open(SELF_FD.as_ptr().cast(), flags) };
    if dir >= 0 {
        return dir;
    }
    if unsafe { last_errno() } != libc::EMFILE {
        return -1;
    }
    let mut limit = libc::rlimit64 {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe {
        libc::syscall(
            libc::SYS_prlimit64,
            0,
            libc::RLIMIT_NOFILE,
            std::ptr::null::<libc::rlimit64>(),
            &mut limit,
        )
    } != 0
    {
        return -1;
    }
    // EMFILE means every number below the soft limit is open, so a victim
    // is found within a handful of probes (or every one is a keep, and
    // there is honestly no room).
    let soft = limit.rlim_cur.min(1 << 20) as u32;
    let mut victim = 3u32;
    while victim < soft {
        if !keep.contains(&(victim as i32)) {
            // SAFETY: fcntl probe of one number, then its close.
            if unsafe { libc::fcntl(victim as i32, libc::F_GETFD) } >= 0 {
                unsafe { libc::close(victim as i32) };
                break;
            }
        }
        victim += 1;
    }
    if victim >= soft {
        return -1;
    }
    // SAFETY: as above; the freed number below the soft limit is taken.
    let dir = unsafe { libc::open(SELF_FD.as_ptr().cast(), flags) };
    if dir >= 0 { dir } else { -1 }
}

/// Closes exactly the open descriptors in `first..=last` but `enum_dir`
/// itself, listed from the child's own `/proc/self/fd` handle with raw
/// `getdents64` into a stack buffer (the way glibc's closefrom does it).
/// Async-signal-safe: raw syscalls and stack data only, no allocation.
/// Collects the whole in-range set before closing anything. procfs positions
/// this directory by descriptor number, so closing mid-scan would not skip
/// entries there; collecting first just keeps the scan independent of that
/// filesystem detail, at the price of a bounded set. Returns false on any
/// enumeration error or an overfull set (more than 8192 in range), so the
/// caller falls back to the bounded sweep.
#[allow(
    clippy::disallowed_methods,
    reason = "getdents64 calls, not pidfd ones"
)]
pub(in crate::run) unsafe fn close_enumerated_range(first: u32, last: u32, enum_dir: i32) -> bool {
    if enum_dir < 0 {
        return false;
    }
    // Rewind: every gap scans the handle from the start (a previous gap left
    // it at EOF). A failed rewind degrades to the bounded sweep.
    // SAFETY: lseek on the live enumeration handle with constant arguments.
    if unsafe { libc::lseek(enum_dir, 0, libc::SEEK_SET) } != 0 {
        return false;
    }
    let mut listed = [0u32; 8192];
    let mut count = 0usize;
    let mut entries = [0u8; 4096];
    loop {
        // SAFETY: getdents64 fills the stack buffer; enum_dir is the live
        // child-owned handle, never closed before this scan.
        let filled = unsafe {
            libc::syscall(
                libc::SYS_getdents64,
                enum_dir,
                entries.as_mut_ptr(),
                entries.len(),
            )
        };
        if filled == 0 {
            break;
        }
        if filled < 0 {
            return false;
        }
        let filled = filled as usize;
        let mut at = 0;
        while at + 19 < filled {
            // linux_dirent64: d_ino u64, d_off i64, d_reclen u16 at 16,
            // d_type u8 at 18, NUL-terminated d_name at 19. Plain byte
            // reads: the stack buffer is only 1-aligned.
            let reclen = u16::from_ne_bytes([entries[at + 16], entries[at + 17]]) as usize;
            if reclen == 0 {
                return false;
            }
            let name = at + 19;
            let limit = at.saturating_add(reclen).min(filled);
            let mut end = name;
            while end < limit && entries[end] != 0 {
                end += 1;
            }
            if end < limit {
                let mut fd = 0u64;
                let mut digits = 0u32;
                for byte in &entries[name..end] {
                    // Non-numeric names (`.`, `..`) never name a descriptor.
                    if !byte.is_ascii_digit() {
                        digits = 0;
                        break;
                    }
                    fd = fd
                        .saturating_mul(10)
                        .saturating_add(u64::from(*byte - b'0'));
                    if fd > u64::from(u32::MAX) {
                        digits = 0;
                        break;
                    }
                    digits += 1;
                }
                if digits > 0 {
                    let fd = fd as u32;
                    if fd >= first && fd <= last && fd != enum_dir as u32 {
                        if count == listed.len() {
                            return false;
                        }
                        listed[count] = fd;
                        count += 1;
                    }
                }
            }
            at = at.saturating_add(reclen);
        }
        // Well-formed batches tile exactly; a short batch is malformed.
        if at != filled {
            return false;
        }
    }
    for listed in &listed[..count] {
        // Each number was listed exactly once above; Linux close never
        // needs a retry.
        unsafe { libc::close(*listed as i32) };
    }
    true
}

/// Sweeps `first..=last` closed one descriptor at a time, up to the hard
/// RLIMIT_NOFILE capped at 2^20 (fs.nr_open). Last resort when `/proc` is
/// unavailable: the hard limit still bounds every number the process could
/// hold below fs.nr_open, but not an inheritable descriptor above it (only
/// the enumeration reaches those). Async-signal-safe.
#[allow(clippy::disallowed_methods, reason = "prlimit64 calls, not pidfd ones")]
pub(in crate::run) unsafe fn close_sweep_range(
    first: u32,
    last: u32,
) -> std::result::Result<(), i32> {
    let mut limit = libc::rlimit64 {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe {
        libc::syscall(
            libc::SYS_prlimit64,
            0,
            libc::RLIMIT_NOFILE,
            std::ptr::null::<libc::rlimit64>(),
            &mut limit,
        )
    } != 0
    {
        return Err(unsafe { last_errno() });
    }
    let end = limit.rlim_max.min(1 << 20) as u32;
    let mut fd = first;
    while fd < end && fd <= last {
        // EBADF for a free slot is expected; Linux close never needs a retry.
        unsafe { libc::close(fd as i32) };
        fd += 1;
    }
    Ok(())
}

#[allow(
    clippy::disallowed_methods,
    reason = "credential and capability calls, not pidfd ones"
)]
pub(in crate::run) unsafe fn harden_owned_child(
    identity: &ChildIdentity,
) -> std::result::Result<(), i32> {
    if unsafe { libc::syscall(libc::SYS_prctl, libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0
        || unsafe {
            libc::syscall(
                libc::SYS_prctl,
                libc::PR_CAP_AMBIENT,
                libc::PR_CAP_AMBIENT_CLEAR_ALL,
                0,
                0,
                0,
            )
        } != 0
    {
        return Err(unsafe { last_errno() });
    }
    if let Some(drop) = identity.restored() {
        // Before setresgid/setresuid: only root may change the group list.
        // The list was resolved in the parent (name service calls are not
        // async-signal-safe); the child only applies it.
        if unsafe { libc::syscall(libc::SYS_setgroups, drop.groups.len(), drop.groups.as_ptr()) }
            != 0
        {
            return Err(unsafe { last_errno() });
        }
    }
    if unsafe {
        libc::syscall(
            libc::SYS_setresgid,
            identity.gid,
            identity.gid,
            identity.gid,
        )
    } != 0
        || unsafe {
            libc::syscall(
                libc::SYS_setresuid,
                identity.uid,
                identity.uid,
                identity.uid,
            )
        } != 0
    {
        return Err(unsafe { last_errno() });
    }
    let mut header = CapHeader {
        version: 0x2008_0522,
        pid: 0,
    };
    let data = [CapData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    if unsafe { libc::syscall(libc::SYS_capset, &mut header, data.as_ptr()) } != 0
        || unsafe {
            libc::syscall(
                libc::SYS_prctl,
                libc::PR_CAP_AMBIENT,
                libc::PR_CAP_AMBIENT_CLEAR_ALL,
                0,
                0,
                0,
            )
        } != 0
    {
        return Err(unsafe { last_errno() });
    }
    let mut uids = [0; 3];
    let mut gids = [0; 3];
    let mut actual_caps = [CapData {
        effective: u32::MAX,
        permitted: u32::MAX,
        inheritable: u32::MAX,
    }; 2];
    if unsafe {
        libc::syscall(
            libc::SYS_getresuid,
            uids.as_mut_ptr(),
            uids.as_mut_ptr().add(1),
            uids.as_mut_ptr().add(2),
        )
    } != 0
        || unsafe {
            libc::syscall(
                libc::SYS_getresgid,
                gids.as_mut_ptr(),
                gids.as_mut_ptr().add(1),
                gids.as_mut_ptr().add(2),
            )
        } != 0
        || unsafe { libc::syscall(libc::SYS_capget, &mut header, actual_caps.as_mut_ptr()) } != 0
    {
        return Err(unsafe { last_errno() });
    }
    if uids != [identity.uid; 3]
        || gids != [identity.gid; 3]
        || !unsafe { child_groups_match(identity) }
        || actual_caps
            .iter()
            .any(|caps| caps.effective != 0 || caps.permitted != 0 || caps.inheritable != 0)
        || unsafe { libc::syscall(libc::SYS_prctl, libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) } != 1
    {
        return Err(libc::EPERM);
    }
    Ok(())
}
