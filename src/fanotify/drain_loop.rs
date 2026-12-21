//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/fanotify.rs

use super::*;

/// What the kernel reports for the events queued on the group right
/// now: `FIONREAD` sums the queued records — but the unit differs by
/// kernel. Before upstream `68615158c12d` ("fanotify: report full event
/// length for FIONREAD", mainline v7.3, backported to 6.6.157+,
/// 6.12.110+, 6.18.52+ and 7.2.6+) it counts only the 24-byte event
/// header per event; after it the full event, 32 bytes with the pidfd
/// info record. Callers divide by the measured unit
/// (`measure_fionread_unit`) to count events. `None` when the kernel
/// cannot say.
pub(super) fn queued_event_bytes(raw: std::os::unix::io::RawFd) -> Option<usize> {
    let mut queued: libc::c_int = 0;
    // SAFETY: FIONREAD on a valid fd writes one int.
    let rc = unsafe { libc::ioctl(raw, libc::FIONREAD, &mut queued as *mut libc::c_int) };
    if rc != 0 {
        return None;
    }
    usize::try_from(queued).ok()
}

/// Measures this kernel's `FIONREAD` unit for the learning group: how
/// many bytes one queued event reports. Before upstream `68615158c12d`
/// ("fanotify: report full event length for FIONREAD", mainline v7.3,
/// backported to 6.6.157+, 6.12.110+, 6.18.52+ and 7.2.6+) the kernel
/// counts only the 24-byte event header; after it the full event, 32
/// bytes with the pidfd info record. Runs in `start()` before the
/// filesystem marks, while a private probe inode is the only marked
/// object: one open queues exactly one event, so the snapshot is the
/// unit. Never fails `start()`: any measurement doubt falls back to
/// the 24-byte header, the smaller unit, which only ever over-counts
/// the owed events — and over-draining ends at `EAGAIN` instead of
/// abandoning a tail. Returns the unit and whether it was exactly
/// measured (`true`) or fell back (`false`): with an exact unit the
/// snapshot divides evenly, so leftover owed with an empty queue is a
/// lease-blocked head, not over-count.
pub(super) fn measure_fionread_unit(group: &OwnedFd) -> (usize, bool) {
    // A probe file nobody else opens: created unmarked (so no event),
    // unlinked at once (no pathname left to swap for a FIFO or to go
    // stale on SIGKILL), inode-marked, opened once through
    // `/proc/self/fd` (exactly one event), drained, unmarked.
    // `tempfile` is a dev-dependency, so plain stdio it is.
    static PROBE_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let mut probe = None;
    for _ in 0..8 {
        let id = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut path = std::env::temp_dir();
        path.push(format!("p11scope-learn-probe-{}-{id}", std::process::id()));
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(file) => {
                probe = Some((file, path));
                break;
            }
            Err(_) => continue,
        }
    }
    let Some((probe, path)) = probe else {
        return (FANOTIFY_META_LEN, false);
    };
    // Unlink while open: the inode stays alive behind the fd for the
    // mark and the fd reopen below, but no pathname remains. Unlinked
    // once, with no guard: a second unlink could delete a file someone
    // else created at that name since.
    let _ = std::fs::remove_file(&path);
    // SAFETY: libc call; the group and probe descriptors are valid, and
    // a NULL pathname marks the probe's inode (the default mark type).
    let marked = 0
        == unsafe {
            libc::fanotify_mark(
                group.as_raw_fd(),
                libc::FAN_MARK_ADD,
                libc::FAN_OPEN,
                probe.as_raw_fd(),
                std::ptr::null(),
            )
        };
    if !marked {
        return (FANOTIFY_META_LEN, false);
    }
    // Reopen through the fd, never the pathname: a pathname reopen in a
    // caller-owned TMPDIR could be swapped for a FIFO (blocking `start`)
    // or hang on a hung mount. `O_NONBLOCK` is defense in depth (a
    // regular file ignores it).
    let proc_fd = format!("/proc/self/fd/{}", probe.as_raw_fd());
    let _opened = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&proc_fd)
        .ok();
    let snapshot = queued_event_bytes(group.as_raw_fd());
    let mut buf = [0u8; 4096];
    // SAFETY: libc read into a live buffer; NONBLOCK so no stall.
    let got = unsafe {
        libc::read(
            group.as_raw_fd(),
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
        )
    };
    if got > 0 {
        close_unread_tail(&buf, 0, got as usize);
    }
    // SAFETY: as above; removes the probe mark again. Best effort: the
    // probe file is deleted either way, so a stuck mark watches nothing.
    unsafe {
        libc::fanotify_mark(
            group.as_raw_fd(),
            libc::FAN_MARK_REMOVE,
            libc::FAN_OPEN,
            probe.as_raw_fd(),
            std::ptr::null(),
        );
    }
    fionread_unit_from_probe(snapshot, got, &buf)
}

/// Decides the `FIONREAD` unit from one probe round: the snapshot is
/// accepted only when the drain read back exactly one record and the
/// snapshot is exactly the 24-byte header or exactly the read size
/// (24-in-32 on an old kernel, 32-in-32 on a new one). Anything else —
/// no snapshot, no record, several records, a near-miss or oversized
/// snapshot — falls back to the 24-byte header (over-counts, safe).
/// Returns the unit and whether it was exactly measured (`true`) or
/// fell back (`false`).
pub(super) fn fionread_unit_from_probe(
    snapshot: Option<usize>,
    got: libc::ssize_t,
    buf: &[u8],
) -> (usize, bool) {
    let Ok(got) = usize::try_from(got) else {
        return (FANOTIFY_META_LEN, false);
    };
    let Some(snapshot) = snapshot else {
        return (FANOTIFY_META_LEN, false);
    };
    if snapshot != FANOTIFY_META_LEN && snapshot != got {
        return (FANOTIFY_META_LEN, false);
    }
    if buf.len() < got {
        return (FANOTIFY_META_LEN, false);
    }
    if count_parsed_records(&buf[..got]) != 1 {
        return (FANOTIFY_META_LEN, false);
    }
    (snapshot, true)
}

/// One meaning for group reads in the live loop and the tail: data to
/// decide, an empty queue (`EAGAIN`, or a zero read, which a fanotify
/// group never returns), an interrupted call to retry at once, a
/// device-node read that found no openable file (`EBUSY`/`ENXIO`/`ENODEV`
/// from a single-open or vanished device — counted as unreadable, never
/// filed), or a failed read whose head event is unproven — counted and
/// filed (see `note_read_error`), then the drain continues with the rest
/// of the queue instead of abandoning it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum GroupReadOutcome {
    Data(usize),
    Empty,
    Interrupted,
    Unreadable,
    Failed,
}

pub(super) fn classify_group_read(got: libc::ssize_t) -> GroupReadOutcome {
    if got > 0 {
        return GroupReadOutcome::Data(got as usize);
    }
    if got == 0 {
        return GroupReadOutcome::Empty;
    }
    // Raw errnos, not `ErrorKind`: several distinct fanotify failures
    // share one kind (`EBUSY` and `EACCES` are both `Other`/`PermissionDenied`
    // on some mappings), but only device-node misses are unreadable without
    // filing. `EWOULDBLOCK` equals `EAGAIN` on Linux, so one arm covers the
    // empty queue; a conflicting lease can also surface here (see the tail's
    // `Empty`-with-owed re-check).
    match std::io::Error::last_os_error().raw_os_error() {
        Some(errno) if errno == libc::EINTR => GroupReadOutcome::Interrupted,
        Some(errno) if errno == libc::EAGAIN => GroupReadOutcome::Empty,
        Some(errno) if errno == libc::EBUSY || errno == libc::ENXIO || errno == libc::ENODEV => {
            GroupReadOutcome::Unreadable
        }
        _ => GroupReadOutcome::Failed,
    }
}

/// User-space bound on the unlimited kernel queue: queued events past
/// `cap_bytes` of records (about 262,000 events at 32 `FIONREAD` bytes
/// per event, about 349,000 at 24 — the unit differs by kernel, see
/// `measure_fionread_unit` — a few tens of MiB of kernel memory either
/// way) are shed. 16 times the default finite queue, so only a drain
/// that truly cannot keep up reaches it.
pub(super) const LEARN_BACKLOG_CAP_BYTES: usize = 8 << 20;

/// Sheds a backlog past `cap_bytes` (production passes
/// `LEARN_BACKLOG_CAP_BYTES`): reads and closes queued events undecided
/// down to half of `cap_bytes` and files the named overflow once for
/// the episode — the finite-queue overflow, at a bound the drain
/// chooses. Counts events, not bytes: the shed owes `snapshot / unit`
/// events minus one per parsed record, so a 24-byte-unit kernel sheds
/// the same backlog as a 32-byte one. Returns false when the overflow
/// could not be sent (the drain must exit).
pub(super) fn shed_backlog_past_cap(
    raw: std::os::unix::io::RawFd,
    ctx: &mut DrainCtx<'_>,
    buf: &mut [u8],
    cap_bytes: usize,
) -> bool {
    let Some(queued) = queued_event_bytes(raw) else {
        return true;
    };
    if queued <= cap_bytes {
        return true;
    }
    let unit = ctx.fionread_unit.max(1);
    let mut owed = queued.div_ceil(unit).saturating_sub(cap_bytes / unit / 2);
    let mut consecutive_errors = 0usize;
    while owed > 0 {
        // SAFETY: libc read into a live buffer; NONBLOCK so no stall.
        let read = unsafe { libc::read(raw, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if read < 0 {
            match std::io::Error::last_os_error().raw_os_error() {
                Some(errno) if errno == libc::EINTR => continue,
                Some(errno) if errno == libc::EAGAIN => break,
                _ => {
                    // A failed head was consumed: account it and continue
                    // past it instead of pinning the rest behind it,
                    // bounded so a persistently failing fd ends the shed.
                    owed = owed.saturating_sub(1);
                    consecutive_errors = consecutive_errors.saturating_add(1);
                    if consecutive_errors > 1024 {
                        break;
                    }
                    continue;
                }
            }
        }
        consecutive_errors = 0;
        if read == 0 {
            break;
        }
        let read = read as usize;
        close_unread_tail(buf, 0, read);
        let shed = count_parsed_records(&buf[..read]);
        if shed == 0 {
            // Unaccountable bytes (no parseable record): stop instead
            // of spinning without progress — the backlog is still past
            // the cap, so the next check re-sheds.
            break;
        }
        owed = owed.saturating_sub(shed);
    }
    ctx.stats.overflows = ctx.stats.overflows.saturating_add(1);
    ctx.state.loss_shed.fetch_add(1, Ordering::Relaxed);
    ctx.send(LearnMsg::QueueOverflow, SendWindow::Live)
}

/// The end-of-capture tail: every event queued when the stop landed
/// happened inside the capture, so it is drained and decided like any
/// other — a busy host never has an empty queue at the stop, and
/// counting that queue as lost would file a learned-loss gap on every
/// busy desktop. Events queued after the snapshot are opens after the
/// capture ended (post-scope, like the engine's own end flush).
/// Returns true when the tail was fully decided; false (and the lost
/// tail marked) when it could not be within the bound.
pub(super) fn drain_final_tail(
    raw: std::os::unix::io::RawFd,
    ctx: &mut DrainCtx<'_>,
    buf: &mut [u8],
) -> bool {
    drain_final_tail_with(raw, ctx, buf, |fd, buf| {
        // SAFETY: libc read into a live buffer; NONBLOCK so no stall.
        unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) }
    })
}

/// The tail drain with an injectable read: production passes the
/// blocking-safe `read(2)` above, tests simulate read errors without
/// a group. A read error is counted and filed (`note_read_error`)
/// and the tail continues with the rest of the snapshot instead of
/// abandoning the whole tail as lost.
pub(super) fn drain_final_tail_with(
    raw: std::os::unix::io::RawFd,
    ctx: &mut DrainCtx<'_>,
    buf: &mut [u8],
    mut read: impl FnMut(std::os::unix::io::RawFd, &mut [u8]) -> libc::ssize_t,
) -> bool {
    let deadline = tail_deadline_from(ctx.state);
    let window = SendWindow::Final(deadline);
    let Some(snapshot) = queued_event_bytes(raw) else {
        ctx.state.loss_other.fetch_add(1, Ordering::Relaxed);
        return false;
    };
    // Events, not bytes: on a 24-byte-unit kernel a byte count stops
    // after 75% of the snapshot (each record reads back 32 bytes),
    // silently dropping the rest — so the tail owes `snapshot / unit`
    // events minus one per parsed record. The ceiling over-counts by
    // less than one event, which ends at `EAGAIN` instead of
    // abandoning a tail.
    let mut owed = snapshot.div_ceil(ctx.fionread_unit.max(1));
    while owed > 0 {
        if std::time::Instant::now() >= deadline {
            ctx.state.loss_tail_deadline.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let got = read(raw, buf);
        match classify_group_read(got) {
            GroupReadOutcome::Data(got) => {
                let (cont, decided) = ctx.process_read(&buf[..got], window);
                owed = owed.saturating_sub(decided);
                if !cont {
                    return false;
                }
            }
            GroupReadOutcome::Empty => {
                // Owed events remain but the read says empty: the empty
                // could be a conflicting-lease `EWOULDBLOCK` (the same
                // errno as `EAGAIN`) that consumed the head with more
                // queued behind it. Re-check the queue: more bytes means
                // continue, and an unreadable queue gives up. An empty
                // queue with an exact unit means the tail events were
                // lease-blocked (the snapshot divides evenly, so leftover
                // owed is the consumed-head count): count them, decided.
                // An empty queue after a fallback is the ceiling over-count
                // (harmless, decided).
                match queued_event_bytes(raw) {
                    Some(0) => {
                        if ctx.fionread_exact {
                            ctx.stats.unreadable = ctx.stats.unreadable.saturating_add(owed as u64);
                        }
                        return true;
                    }
                    Some(_) => continue,
                    None => {
                        ctx.state.loss_other.fetch_add(1, Ordering::Relaxed);
                        return false;
                    }
                }
            }
            GroupReadOutcome::Interrupted => continue,
            GroupReadOutcome::Unreadable => {
                // The head named an unopenable device node and was
                // consumed: account it without filing.
                owed = owed.saturating_sub(1);
                ctx.note_unreadable_without_filing();
                continue;
            }
            GroupReadOutcome::Failed => {
                // The head was consumed unproven: account it, file it,
                // and continue with the rest.
                owed = owed.saturating_sub(1);
                ctx.note_read_error();
                continue;
            }
        }
    }
    true
}

/// Prints the drain's `-v` telemetry line: progress counts plus the
/// per-source loss counters. Counts only, never paths, pids or bytes.
pub(super) fn print_drain_telemetry(ctx: &DrainCtx<'_>, state: &LearnShutdownState) {
    let stats = &ctx.stats;
    eprintln!(
        "p11scope: file learning: {} events, {} checked, {} providers, {} staged, {} loads, {} overflows, {} unreadable, {} doubted, {} doubt_hits, shed {}, tail_deadline {}, read_error {}, send_deadline {}, join_timeout {}, other {}, proof_bytes {}, proof_steps {}",
        stats.events,
        stats.checked,
        stats.proved,
        stats.sent_candidates,
        stats.sent_loads,
        stats.overflows,
        stats.unreadable,
        stats.doubted,
        stats.doubted_hits,
        state.loss_shed.load(Ordering::Relaxed),
        state.loss_tail_deadline.load(Ordering::Relaxed),
        state.loss_read_error.load(Ordering::Relaxed),
        state.loss_send_deadline.load(Ordering::Relaxed),
        state.loss_join_timeout.load(Ordering::Relaxed),
        state.loss_other.load(Ordering::Relaxed),
        stats.proof.bytes,
        stats.proof.steps,
    );
}

/// Prints the final learner `-v` line after the join: the drain's last
/// stored counters plus the current loss totals, so post-drain bumps
/// (panic, join timeout) appear. A poisoned or missing store prints
/// zeros for progress (the loss counters are still live atomics).
pub(super) fn print_final_telemetry(state: &LearnShutdownState) {
    let stats = state
        .final_stats
        .lock()
        .ok()
        .map(|guard| *guard)
        .unwrap_or_default();
    eprintln!(
        "p11scope: file learning: {} events, {} checked, {} providers, {} staged, {} loads, {} overflows, {} unreadable, {} doubted, {} doubt_hits, shed {}, tail_deadline {}, read_error {}, send_deadline {}, join_timeout {}, other {}, proof_bytes {}, proof_steps {}",
        stats.events,
        stats.checked,
        stats.proved,
        stats.sent_candidates,
        stats.sent_loads,
        stats.overflows,
        stats.unreadable,
        stats.doubted,
        stats.doubted_hits,
        state.loss_shed.load(Ordering::Relaxed),
        state.loss_tail_deadline.load(Ordering::Relaxed),
        state.loss_read_error.load(Ordering::Relaxed),
        state.loss_send_deadline.load(Ordering::Relaxed),
        state.loss_join_timeout.load(Ordering::Relaxed),
        state.loss_other.load(Ordering::Relaxed),
        stats.proof.bytes,
        stats.proof.steps,
    );
}

/// Stores the drain's counters for the join's final line: called at
/// every telemetry tick and at drain exit, so a drain that panics still
/// leaves its last tick behind. Poison is harmless (the store is
/// best-effort; the final line falls back to zeros).
pub(super) fn store_final_stats(state: &LearnShutdownState, stats: &DrainStats) {
    if let Ok(mut guard) = state.final_stats.lock() {
        *guard = *stats;
    }
}

/// The drain: poll/read the group, decide each opened file at most once
/// per generation, hold provider fds, and forward candidates, load
/// tallies and overflow. Never blocks the engine; the engine never
/// blocks it past the bounded channel (then the kernel queue absorbs,
/// then overflow names the loss). Remark coverage is adopted through
/// [`RemarkState`] and every gap send is driven by its sticky
/// `gap_owed` flag (send-once via `unavailable_sent`); the drain twins
/// drive this real loop with injected [`DrainDeps`].
pub(super) fn drain_loop(
    group: OwnedFd,
    tx: SyncSender<LearnMsg>,
    state: Arc<LearnShutdownState>,
    mut remark: RemarkState,
    fionread: FionreadUnit,
    deps: DrainDeps,
) {
    // Scheduling note: loader processes live ~15 ms, so the drain
    // wants prompt scheduling to name them (files still stage via
    // the unknown-loader reason when it loses the race). The observer
    // sheds CAP_SYS_NICE at startup (caps least privilege), so no
    // setpriority here could help; the drain inherits the observer's
    // nice, and an invoker-niced observer degrades naming latency
    // honestly instead of misnaming.
    let raw = group.as_raw_fd();
    // The group lives in the mutex from now on: `raw` borrows it for
    // the whole loop (poll, read, ignore marks), re-mark helpers lock
    // it only around each `fanotify_mark`, and drain exit takes and
    // drops it — killing the group even while a helper is still stuck
    // in a mount open. The take below is the last fd use.
    let shared_group = Arc::new(Mutex::new(Some(group)));
    let mut ctx = DrainCtx {
        group: raw,
        tx: &tx,
        state: &state,
        self_pid: std::process::id(),
        fionread_unit: fionread.bytes,
        fionread_exact: fionread.exact,
        cache: LearnCache::new(),
        stats: DrainStats::default(),
        ignore_marks: 0,
        marked_this_period: std::collections::HashSet::new(),
    };
    let mut buf = vec![0u8; 64 * 1024];
    let mut last_remark = std::time::Instant::now();
    let mut last_backlog_check = std::time::Instant::now();
    let mut unavailable_sent = false;
    let mut pending_remark: Option<Receiver<MarkPassOutcome>> = None;
    // The startup pass already left a visible filesystem uncovered:
    // name that partial coverage now, once (data-always), instead of
    // letting traffic on the covered filesystems stand in for it.
    if remark.gap_owed {
        unavailable_sent = true;
        if !send_learn(&tx, &state, LearnMsg::Unavailable) {
            return;
        }
    }
    // Whether the loop ended on an orderly stop (then the queued tail
    // is drained) rather than a failed send or poll.
    let mut stopped = false;
    'drain: loop {
        if state.shutdown.load(Ordering::Acquire) {
            stopped = true;
            break 'drain;
        }
        // A landed re-mark result is adopted on the tick it lands (the
        // spawn never waits for it), so coverage stays fresh without
        // the drain ever blocking on a mount.
        if let Some(outcome) = adopt_remark_result(&remark.covered, &mut pending_remark) {
            remark.adopt(outcome);
            if remark.gap_owed && !unavailable_sent {
                unavailable_sent = true;
                if !send_learn(&tx, &state, LearnMsg::Unavailable) {
                    break 'drain;
                }
            }
        }
        let mut polled = libc::pollfd {
            fd: raw,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: libc poll on one valid fd with the injected timeout.
        let ready = unsafe { libc::poll(&mut polled, 1, deps.poll_timeout_ms) };
        if ready < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if last_remark.elapsed() >= deps.remark_period {
            last_remark = std::time::Instant::now();
            // Ignore marks live one re-mark period at most: a change the
            // kernel never reports as a modification (a write through a
            // shared writable mapping) still moves the file's ctime, so
            // after the flush its next open is a new generation and is
            // re-proved. The flush costs one re-queued open per marked
            // file, then the marks come back.
            let flushed = flush_ignore_marks(raw);
            reset_marks_after_flush(&mut ctx, flushed);
            // Coverage is the retained-mark set, never event traffic:
            // a failed re-mark of a retained filesystem is harmless
            // (its startup mark still delivers), but a visible
            // filesystem that no pass ever covered — a new mount the
            // post-shed drain cannot mark — files the finite
            // unavailable-learning gap once, however busy the covered
            // filesystems are. The capture continues (data-always).
            // The pass runs on a detached helper sharing the group: a
            // hung mount must never stall the drain, because the
            // unlimited queue would grow behind it. The spawn never
            // waits — the result lands through the pending receiver on
            // a later tick — and a pass still running from the previous
            // period, or one that cannot start, leaves coverage
            // unproven, which files the unavailable-learning gap. A
            // pending pass starts nothing (never stacks another), but
            // the tick is a gap, not a silent skip.
            // A pass that finished between this iteration's adopt above
            // and the tick would otherwise file a false gap (the spawn
            // sees it still pending): adopt again before spawning, so
            // only a pass still running after a full period is unproven.
            if let Some(outcome) = adopt_remark_result(&remark.covered, &mut pending_remark) {
                remark.adopt(outcome);
                if remark.gap_owed && !unavailable_sent {
                    unavailable_sent = true;
                    if !send_learn(&tx, &state, LearnMsg::Unavailable) {
                        break 'drain;
                    }
                }
            }
            let snapshot = remark.clone();
            let mountinfo = deps.mountinfo.clone();
            let job: BoxedRemarkJob = Box::new(move |shared, prev| {
                snapshot.run_slice_for_prev(&mountinfo, &prev, |point, mounts| {
                    try_mark_filesystem_shared(&shared, point, mounts)
                })
            });
            if !(deps.spawner)(&shared_group, &remark.covered, &mut pending_remark, job) {
                remark.note_spawn_failure();
                if remark.gap_owed && !unavailable_sent {
                    unavailable_sent = true;
                    if !send_learn(&tx, &state, LearnMsg::Unavailable) {
                        break 'drain;
                    }
                }
            }
            // The join prints the final line from the last store, so
            // store every period even when diagnostics are off now.
            store_final_stats(&state, &ctx.stats);
            if crate::run::capture_diagnostics_on() {
                print_drain_telemetry(&ctx, &state);
            }
        }
        if ready == 0 {
            continue;
        }
        if last_backlog_check.elapsed() >= std::time::Duration::from_secs(1) {
            last_backlog_check = std::time::Instant::now();
            if !shed_backlog_past_cap(raw, &mut ctx, &mut buf, LEARN_BACKLOG_CAP_BYTES) {
                break 'drain;
            }
        }
        // SAFETY: libc read into a live buffer; NONBLOCK so no stall.
        let read = unsafe { libc::read(raw, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        match classify_group_read(read) {
            GroupReadOutcome::Data(got) => {
                if !ctx.process_read(&buf[..got], SendWindow::Live).0 {
                    // The engine is gone or a send hit the tail bound (the
                    // loss is marked): nothing more can be delivered.
                    break 'drain;
                }
            }
            GroupReadOutcome::Empty | GroupReadOutcome::Interrupted => continue,
            GroupReadOutcome::Unreadable => {
                ctx.note_unreadable_without_filing();
                continue;
            }
            GroupReadOutcome::Failed => {
                ctx.note_read_error();
                continue;
            }
        }
    }
    if stopped {
        if !drain_final_tail(raw, &mut ctx, &mut buf) {
            state.lost_tail.store(true, Ordering::Release);
        }
    } else {
        // Exiting with a readable queue means unprocessed events are lost
        // with the group fd: mark the tail so the engine files it loudly.
        let mut final_poll = libc::pollfd {
            fd: raw,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: libc poll on one valid fd with a zero timeout.
        let ready = unsafe { libc::poll(&mut final_poll, 1, 0) };
        if ready > 0 {
            state.lost_tail.store(true, Ordering::Release);
            state.loss_other.fetch_add(1, Ordering::Relaxed);
        }
    }
    // The group dies here even when a re-mark helper is still stuck in
    // a mount open: taking the shared fd drops the last reference
    // (helpers lock it only around each mark, never across the open),
    // so no filesystem marks and no unread unlimited queue survive the
    // drain. A stuck helper that later finishes finds no group and
    // skips its marks; its result is unadopted. The take never blocks
    // on a mount — a helper mid-mark holds the lock only for the
    // syscall — and poison is benign (no invariant on the value).
    drop(
        shared_group
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take(),
    );
    // The join prints the final line (after reaping, so its panic and
    // timeout bumps appear): store the exit counters for it. A drain
    // that exits past the join bound stores late — the join already
    // printed from the last tick — which is harmless.
    store_final_stats(&state, &ctx.stats);
}
