//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
use super::*;
use scopekit_procfs::mountinfo::MountIdDev;
use std::os::unix::io::{AsFd, AsRawFd};

/// One synthetic 32-byte open record with no fds (fd negative, no
/// pidfd info): the parser accepts it, the drain counts it, and
/// nothing needs closing. The mask is a plain open bit, never
/// overflow.
fn synthetic_open_record() -> [u8; 32] {
    let mut record = [0u8; 32];
    record[0..4].copy_from_slice(&32u32.to_ne_bytes());
    record[4] = super::FANOTIFY_METADATA_VERSION;
    record[8..16].copy_from_slice(&1u64.to_ne_bytes());
    record[16..20].copy_from_slice(&(-1i32).to_ne_bytes());
    record[20..24].copy_from_slice(&1234i32.to_ne_bytes());
    record
}

/// Opens a pidfd for a child the test owns (pidfd_open, Linux 5.3+).
fn test_pidfd(pid: u32) -> std::os::fd::OwnedFd {
    use std::os::unix::io::FromRawFd as _;
    // SAFETY: pidfd_open syscall with a plain pid and no flags.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    assert!(fd >= 0, "pidfd_open: {}", std::io::Error::last_os_error());
    // SAFETY: the syscall returned an owned fd.
    unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as i32) }
}

fn mnt(mount_id: u64, dev_major: u32, dev_minor: u32) -> MountIdDev {
    MountIdDev {
        mount_id,
        dev_major,
        dev_minor,
    }
}

fn visible_mount(point: &str, mount_id: u64, dev_major: u32, dev_minor: u32) -> super::MountToMark {
    super::MountToMark {
        point: std::path::PathBuf::from(point),
        identity: Some(mnt(mount_id, dev_major, dev_minor)),
    }
}

fn marked(mount_id: u64, dev_major: u32, dev_minor: u32) -> super::MarkOutcome {
    let identity = mnt(mount_id, dev_major, dev_minor);
    super::MarkOutcome {
        resolved: Some(identity),
        marked: Some(identity),
    }
}

fn failed(mount_id: u64, dev_major: u32, dev_minor: u32) -> super::MarkOutcome {
    super::MarkOutcome {
        resolved: Some(mnt(mount_id, dev_major, dev_minor)),
        marked: None,
    }
}

fn unresolved() -> super::MarkOutcome {
    super::MarkOutcome {
        resolved: None,
        marked: None,
    }
}

fn pass_outcome(uncovered: usize) -> super::MarkPassOutcome {
    super::MarkPassOutcome {
        covered: std::collections::BTreeSet::new(),
        uncovered,
        attempted: 0,
        spent: false,
        resume_after: None,
        table_gap: false,
    }
}

/// Writes a mountinfo fixture with `task` task mounts (100 bytes
/// each, points `/mnt/m51..`, distinct filesystems) plus `pseudo`
/// skipped pseudo base lines: `task + pseudo` lines total, `task`
/// mounts offered. Returns the table path.
fn write_task_mountinfo(
    dir: &std::path::Path,
    file: &str,
    task: u64,
    pseudo: u64,
) -> std::path::PathBuf {
    let mut text = String::new();
    for n in 0..pseudo {
        text.push_str(&format!(
            "{} 23 0:44 / /pseudo{n} rw - proc proc rw\n",
            20000 + n
        ));
    }
    for id in 51..51 + task {
        let mut line = format!("{id} 23 8:1 / /mnt/m{id} rw,relatime - ext4 /dev/sda1 rw");
        while line.len() < 99 {
            line.push(' ');
        }
        line.push('\n');
        assert_eq!(line.len(), 100);
        text.push_str(&line);
    }
    assert_eq!(text.lines().count() as u64, task + pseudo);
    let table = dir.join(file);
    std::fs::write(&table, &text).unwrap();
    table
}

/// The mount id carried in a task-fixture point name (`/mnt/m{id}`
/// or `/m{id}`), resolving each mark to its own mount's identity.
fn task_id_of(point: &std::path::Path) -> u64 {
    point
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix('m'))
        .and_then(|id| id.parse().ok())
        .expect("fixture points carry their mount id")
}

/// A pipe read end standing in for the fanotify group fd: polls
/// time out, `FIONREAD` reads zero, event reads never happen, and
/// the tail and shed paths see an idle queue. Returns
/// (read, write); the caller holds the write end so the pipe never
/// reads EOF.
fn pipe_group() -> (std::os::unix::io::OwnedFd, std::os::unix::io::OwnedFd) {
    use std::os::unix::io::FromRawFd;
    // SAFETY: pipe(2) on a live array; both ends checked below.
    let fds = crate::test_support::cloexec_pipe();
    // SAFETY: fcntl on our own live fds.
    let flags = unsafe { libc::fcntl(fds[0], libc::F_GETFL) };
    assert!(flags >= 0, "F_GETFL reads the pipe flags");
    assert_eq!(
        unsafe { libc::fcntl(fds[0], libc::F_SETFL, flags | libc::O_NONBLOCK) },
        0,
        "the test group never blocks"
    );
    // SAFETY: fresh owned descriptors from the pipe above.
    unsafe {
        (
            std::os::unix::io::OwnedFd::from_raw_fd(fds[0]),
            std::os::unix::io::OwnedFd::from_raw_fd(fds[1]),
        )
    }
}

/// Stops a test-driven drain on unwind: if the twin panics while
/// the drain thread still runs, dropping this guard sets shutdown
/// so the thread exits at its next tick instead of spinning past
/// the test.
struct StopDrainOnDrop(std::sync::Arc<super::LearnShutdownState>);

impl Drop for StopDrainOnDrop {
    fn drop(&mut self) {
        self.0
            .shutdown
            .store(true, std::sync::atomic::Ordering::Release);
    }
}

// libc 0.2.189 exposes `pthread_getattr_np` but not
// `pthread_attr_getdetachstate` on Linux, so the detach-state probe
// declares that one accessor here, test-only.
unsafe extern "C" {
    fn pthread_attr_getdetachstate(
        attr: *const libc::pthread_attr_t,
        detachstate: *mut libc::c_int,
    ) -> libc::c_int;
}

/// Reports the detach state of a live native thread without changing
/// it: `PTHREAD_CREATE_DETACHED` once its `JoinHandle` was dropped,
/// `PTHREAD_CREATE_JOINABLE` while it stays joinable. A second
/// `pthread_detach` is not a portable probe — it segfaults on musl —
/// so both detach twins read state through this query instead.
///
/// SAFETY: `tid` must identify a live thread that stays alive for the
/// whole call; both callers hold their worker on a release channel
/// across the probe.
unsafe fn detach_state_of(tid: libc::pthread_t) -> libc::c_int {
    unsafe {
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        let rc = libc::pthread_getattr_np(tid, &mut attr);
        assert_eq!(rc, 0, "the probe reads the live thread (rc={rc})");
        let mut state: libc::c_int = -1;
        let rc = pthread_attr_getdetachstate(&attr, &mut state);
        assert_eq!(rc, 0, "the probe reads the detach state (rc={rc})");
        let _ = libc::pthread_attr_destroy(&mut attr);
        state
    }
}

/// Counts this process's open fanotify group fds through
/// `/proc/self/fd` readlinks: the arming-timeout twin uses it to
/// prove the owner's duplicate is closed while the stalled helper
/// still holds the group.
fn fanotify_fd_count() -> usize {
    let mut count = 0;
    if let Ok(entries) = std::fs::read_dir("/proc/self/fd") {
        for entry in entries.flatten() {
            if let Ok(target) = std::fs::read_link(entry.path())
                && target.to_string_lossy().contains("anon_inode:[fanotify]")
            {
                count += 1;
            }
        }
    }
    count
}

/// Reads a group's queued events for `window`, closing every fd,
/// and reports whether one of them opened `target` (`st_dev`,
/// `st_ino`) and whether a kernel overflow record appeared.
fn read_events_for(
    raw: std::os::unix::io::RawFd,
    target: scopekit_identity::file::keys::StatFileId,
    window: std::time::Duration,
) -> (bool, bool) {
    use std::os::unix::io::FromRawFd;
    let deadline = std::time::Instant::now() + window;
    let mut buf = vec![0u8; 64 * 1024];
    let (mut seen, mut overflow) = (false, false);
    while std::time::Instant::now() < deadline {
        // SAFETY: libc read into a live buffer; the group is non-blocking.
        let read = unsafe { libc::read(raw, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if read <= 0 {
            std::thread::sleep(std::time::Duration::from_millis(10));
            continue;
        }
        let mut offset = 0usize;
        while offset < read as usize {
            let event = super::parse_fanotify_event(&buf[offset..read as usize]).unwrap();
            offset += event.total_len;
            overflow |= event.overflow;
            if let Some(pidfd) = event.pidfd.filter(|fd| *fd >= 0) {
                // SAFETY: the kernel handed this pidfd to us.
                drop(unsafe { std::os::fd::OwnedFd::from_raw_fd(pidfd) });
            }
            if event.fd >= 0 {
                // SAFETY: the kernel handed this event fd to us.
                let file = unsafe { std::fs::File::from_raw_fd(event.fd) };
                seen |= super::file_identity(&file).ok() == Some(target);
            }
        }
    }
    (seen, overflow)
}

/// Duplicates `fd` onto the first free number at or above a high
/// floor and closes the original: the kernel allocates the lowest
/// free fd, so a just-closed low number can be reused by another
/// test thread's open before the assert below observes it (flaked
/// under load: `fcntl` read back 1, a reused CLOEXEC file, instead
/// of `EBADF`). Test fds live low, so a high probe number is never
/// reused and the close assert observes only this test. The floor
/// derives from the soft `RLIMIT_NOFILE` (1024 where the limit
/// allows, 16 below it where it does not), so the dup works under
/// the common soft limit of 1024 as well as higher ones.
fn dup_fd_high(fd: std::os::unix::io::RawFd) -> std::os::unix::io::RawFd {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes the struct on success.
    let floor: libc::c_int = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } == 0 {
        // Below 1024 the floor must clear the soft limit (fd numbers
        // run below it), while staying high enough to avoid test fds.
        1024u64.min(lim.rlim_cur.saturating_sub(16)) as libc::c_int
    } else {
        1024
    };
    // SAFETY: fcntl dup of a live fd; the floor is within limits.
    let high = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, floor) };
    assert!(
        high >= floor,
        "the probe dup must clear the test fd range, got {high} for floor {floor}"
    );
    // SAFETY: close of the original, now duplicated, fd.
    unsafe {
        libc::close(fd);
    }
    high
}

/// A generation of a file that no test has to make.
fn generation(dev: u64, ino: u64, size: u64, seconds: i64, nanos: i64) -> FileGeneration {
    scopekit_identity::Stamp::joined(
        dev,
        scopekit_identity::file::change::Pin::from_parts(ino, size, (seconds, nanos)),
        None,
    )
}

mod churn;
mod drain;
mod events;
mod live;
mod mounts;
mod prefilter;
mod proofs;
mod startup;
mod tail;
