//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/fanotify.rs

use super::*;

/// One parsed fanotify record: the event fd, the reuse-immune pidfd info,
/// and whether the queue overflowed. The metadata pid is carried for the
/// self-skip only (our own pid cannot be reused while we live); every
/// attribution uses the pidfd-derived pid.
pub(crate) struct ParsedFanotifyEvent {
    pub fd: i32,
    pub pid: i32,
    pub pidfd: Option<i32>,
    pub overflow: bool,
    /// Total record length: the drain advances by this many bytes.
    pub total_len: usize,
}

/// Parses one record at the buffer start. Pure over bytes: fds are parsed,
/// never touched.
pub(crate) fn parse_fanotify_event(buf: &[u8]) -> Result<ParsedFanotifyEvent, String> {
    if buf.len() < FANOTIFY_META_LEN {
        return Err("short fanotify buffer".to_string());
    }
    let event_len = u32::from_ne_bytes(
        buf[0..4]
            .try_into()
            .map_err(|_| "short length".to_string())?,
    ) as usize;
    if event_len < FANOTIFY_META_LEN || buf.len() < event_len {
        return Err("short fanotify event".to_string());
    }
    if buf[4] != FANOTIFY_METADATA_VERSION {
        return Err("unknown fanotify version".to_string());
    }
    let mask = u64::from_ne_bytes(
        buf[8..16]
            .try_into()
            .map_err(|_| "short mask".to_string())?,
    );
    let fd = i32::from_ne_bytes(buf[16..20].try_into().map_err(|_| "short fd".to_string())?);
    let pid = i32::from_ne_bytes(
        buf[20..24]
            .try_into()
            .map_err(|_| "short pid".to_string())?,
    );
    if mask & libc::FAN_Q_OVERFLOW != 0 {
        return Ok(ParsedFanotifyEvent {
            fd,
            pid,
            pidfd: None,
            overflow: true,
            total_len: event_len,
        });
    }
    let mut pidfd = None;
    let mut offset = FANOTIFY_META_LEN;
    while offset + 4 <= event_len {
        let info_type = buf[offset];
        let info_len = u16::from_ne_bytes(
            buf[offset + 2..offset + 4]
                .try_into()
                .map_err(|_| "short info".to_string())?,
        ) as usize;
        if info_len < 4 || offset + info_len > event_len {
            break;
        }
        if info_type == libc::FAN_EVENT_INFO_TYPE_PIDFD && info_len >= 8 {
            pidfd = Some(i32::from_ne_bytes(
                buf[offset + 4..offset + 8]
                    .try_into()
                    .map_err(|_| "short pidfd".to_string())?,
            ));
        }
        offset += info_len;
    }
    Ok(ParsedFanotifyEvent {
        fd,
        pid,
        pidfd,
        overflow: false,
        total_len: event_len,
    })
}

/// Best-effort close of every kernel-installed fd in the unread tail
/// of an already-read buffer (records at `offset..len`): closing the
/// fanotify group does not close fds the kernel already returned, so
/// an early drain exit would otherwise leak the tail's event fds and
/// pidfds. Pure length-field walking; a malformed length stops it.
pub(super) fn close_unread_tail(buf: &[u8], mut offset: usize, len: usize) {
    while offset + FANOTIFY_META_LEN <= len {
        let event_len =
            u32::from_ne_bytes(buf[offset..offset + 4].try_into().unwrap_or([0; 4])) as usize;
        if event_len < FANOTIFY_META_LEN || offset + event_len > len {
            break;
        }
        // SAFETY: close(2) on kernel-returned fds parsed from the
        // record; negative values are not fds. Each record is walked
        // once, so no fd is closed twice.
        let fd = i32::from_ne_bytes(buf[offset + 16..offset + 20].try_into().unwrap_or([0; 4]));
        if fd >= 0 {
            unsafe { libc::close(fd) };
        }
        if let Ok(event) = parse_fanotify_event(&buf[offset..offset + event_len])
            && let Some(pidfd) = event.pidfd
            && pidfd >= 0
        {
            unsafe { libc::close(pidfd) };
        }
        offset += event_len;
    }
}

/// Counts the parseable records at the buffer start: pure
/// length-field walking, no fd touched. Stops at the first malformed
/// record. The tail and the shed owe events, not bytes, so this is
/// what their snapshots are accounted against.
pub(super) fn count_parsed_records(buf: &[u8]) -> usize {
    let mut count = 0usize;
    let mut offset = 0usize;
    while offset < buf.len() {
        match parse_fanotify_event(&buf[offset..]) {
            Ok(event) => {
                count += 1;
                offset += event.total_len;
            }
            Err(_) => break,
        }
    }
    count
}

/// Sets `FD_CLOEXEC` explicitly on a kernel-handed fd: the group is
/// created with `FAN_CLOEXEC`, but event and pid fds must not rely on
/// propagation through the observer's own `Command::spawn`s (the
/// discover helper) on every supported kernel. One syscall:
/// `FD_CLOEXEC` is the only fd flag, so no read-modify-write is needed.
pub(super) fn set_cloexec(fd: std::os::unix::io::RawFd) {
    // SAFETY: fcntl on a live owned fd; failure only loses the flag.
    unsafe {
        libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
    }
}

/// Whether the task a pidfd pins has exited: a pidfd becomes readable
/// exactly when its task terminates.
pub(super) fn pidfd_exited(pidfd: BorrowedFd<'_>) -> bool {
    let mut polled = libc::pollfd {
        fd: pidfd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: libc poll on one valid fd with a zero timeout.
    let ready = unsafe { libc::poll(&mut polled, 1, 0) };
    ready > 0 && polled.revents & libc::POLLIN != 0
}

/// Names the loading program through a live pidfd, bracketed: the pid
/// comes from the pidfd's fdinfo, the exe link is read only while the
/// pinned task provably still lives, and both are re-checked after
/// the read, so an exited-and-recycled pid can never be named. The
/// read happens mid-proof: after the cheap byte tests admit the file,
/// before the full export parse. A loader
/// that already exited — or exec'd a different program between the
/// open and this read, which no pidfd can exclude — resolves to the
/// finite unknown or the current image; callers and docs state the
/// field as the still-live loader's program at learn time. The borrowed
/// form serves both drain-owned pidfds and proving view pins.
pub(crate) fn loader_exe_for_pidfd(
    pidfd: BorrowedFd<'_>,
) -> (Option<String>, Option<&'static str>) {
    let unknown = (None, Some(LOADER_EXE_UNREADABLE_REASON));
    if pidfd_exited(pidfd) {
        return unknown;
    }
    let Some(pid) = pid_of_pidfd(pidfd) else {
        return unknown;
    };
    let (exe, _) = resolve_loader_exe(pid);
    let Some(exe) = exe else {
        return unknown;
    };
    if pidfd_exited(pidfd) || pid_of_pidfd(pidfd) != Some(pid) {
        return unknown;
    }
    (Some(exe), None)
}

/// Runs the arming mark pass on a bounded helper: `Some` with the
/// marked group when it finishes in time, `None` on timeout. On
/// timeout the helper is detached holding the group, so the owner
/// stops its further marks through a shared cancel flag and removes
/// the marks it already placed: a duplicate of the group names the
/// same group, and flushing the filesystem marks through it (the
/// startup `CAP_SYS_ADMIN` grant is still held here) plus draining
/// the events queued before the flush down to `EAGAIN` (closing their
/// fds, releasing their mount pins) leaves the detached group with
/// nothing queued behind it — no unbounded kernel queue, no pinned
/// mounts — before the duplicate is closed. The `mark` closure
/// receives the group and the cancel flag; production drives the
/// pre-shed slices, tests inject a stalled pass.
pub(super) fn arm_with_bound<T: Send + 'static>(
    group: OwnedFd,
    mark: impl FnOnce(&OwnedFd, &AtomicBool) -> T + Send + 'static,
) -> Option<(OwnedFd, T)> {
    let dup = group.try_clone().ok();
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_helper = Arc::clone(&cancel);
    let pass = run_with_bound("p11scope-learn-mark", LEARN_WORKER_BOUND, move || {
        let outcome = mark(&group, &cancel_helper);
        (group, outcome)
    });
    let Some(result) = pass else {
        cancel.store(true, Ordering::Release);
        if let Some(dup) = dup {
            flush_filesystem_marks(dup.as_raw_fd());
            drain_group_closing_to_eagain(dup.as_raw_fd());
        }
        return None;
    };
    drop(dup);
    Some(result)
}

/// Reads a group down to `EAGAIN`, closing every event's fds: after
/// the arming-timeout flush, the events queued before the flush still
/// pin their mounts until the hung helper exits — draining them
/// through the duplicate releases the pins now instead of waiting.
/// The group is non-blocking, so an empty queue ends the drain. A read
/// error other than `EAGAIN`/`EINTR` (a device-node `EBUSY`, whose head
/// was consumed) continues past the head instead of pinning the rest of
/// the queue behind it, bounded so a persistently failing fd cannot
/// spin forever.
pub(super) fn drain_group_closing_to_eagain(raw: std::os::unix::io::RawFd) {
    let mut buf = [0u8; 64 * 1024];
    let mut consecutive_errors = 0usize;
    loop {
        // SAFETY: libc read into a live buffer; NONBLOCK so no stall.
        let got = unsafe { libc::read(raw, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if got < 0 {
            match std::io::Error::last_os_error().raw_os_error() {
                Some(errno) if errno == libc::EINTR => continue,
                Some(errno) if errno == libc::EAGAIN => return,
                _ => {
                    consecutive_errors = consecutive_errors.saturating_add(1);
                    if consecutive_errors > 1024 {
                        return;
                    }
                    continue;
                }
            }
        }
        consecutive_errors = 0;
        if got == 0 {
            return;
        }
        close_unread_tail(&buf, 0, got as usize);
    }
}

/// Opens the fanotify group for learning: the kernel queue is
/// unlimited (`FAN_UNLIMITED_QUEUE`, which the startup grant allows)
/// so the events queued between arming and the post-shed drain start
/// — the whole BPF setup — and short bursts never overflow the
/// default 16384-event queue on a busy host. A kernel that refuses
/// the flag falls back to the finite queue, whose overflow is the
/// same named gap.
pub(super) fn open_learn_group() -> Result<OwnedFd, LearnAbsent> {
    let flags =
        libc::FAN_CLASS_NOTIF | libc::FAN_CLOEXEC | libc::FAN_NONBLOCK | libc::FAN_REPORT_PIDFD;
    // `O_CLOEXEC` in the event flags makes the kernel install every
    // event fd close-on-exec at read time (pidfds always are), so
    // the hot path needs no extra fcntl. `O_NONBLOCK` keeps the
    // read itself from blocking: the kernel opens each event's file
    // inside `read(2)`, and a FIFO opened read-only without it
    // waits for a writer, stalling the whole drain until one comes.
    let event_flags = libc::O_RDONLY as u32
        | libc::O_LARGEFILE as u32
        | libc::O_CLOEXEC as u32
        | libc::O_NONBLOCK as u32;
    // SAFETY: libc call with flag constants only; the return is
    // checked before any use.
    let mut fd = unsafe { libc::fanotify_init(flags | libc::FAN_UNLIMITED_QUEUE, event_flags) };
    if fd < 0 {
        // SAFETY: as above.
        fd = unsafe { libc::fanotify_init(flags, event_flags) };
    }
    if fd < 0 {
        return Err(LearnAbsent {
            reason: format!("fanotify_init failed: {}", std::io::Error::last_os_error()),
        });
    }
    // SAFETY: fanotify_init returned an owned fd.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// One startup mark step that honors cancellation: once the arming
/// helper is cancelled (its owner timed out and detached it), no
/// further mark is attempted — not even opening the mount point — so
/// a detached helper stops dirtying the group. Otherwise the mount is
/// marked through the group as usual.
pub(super) fn cancel_aware_mark(
    cancel: &AtomicBool,
    group: &OwnedFd,
    point: &std::path::Path,
    mounts: &[MountToMark],
) -> MarkOutcome {
    if cancel.load(Ordering::Acquire) {
        return MarkOutcome {
            resolved: None,
            marked: None,
        };
    }
    try_mark_filesystem(group, point, mounts)
}
