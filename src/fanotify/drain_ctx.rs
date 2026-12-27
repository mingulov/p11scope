//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/fanotify.rs

use super::*;
use p11scope_manifest::identity::{ProofRefusal, RefusalCause};

/// The tally pid for one event: the reuse-immune pidfd pid when the
/// loader is still alive, else the metadata pid the kernel captured at
/// event time. The metadata fallback is lower-bound-correct for counts
/// (a dead pid is still a real missed run; reuse can only merge two
/// runs into one tally entry) but must never name an executable.
pub(super) fn tally_pid(event: &ParsedFanotifyEvent, pidfd: Option<&OwnedFd>) -> Option<u32> {
    if let Some(pid) = pidfd.map(|fd| fd.as_fd()).and_then(pid_of_pidfd) {
        return Some(pid);
    }
    u32::try_from(event.pid).ok().filter(|pid| *pid > 0)
}

/// Captures the loading process's mount pin from the event pidfd: the
/// reuse-immune pid plus its start time and mount namespace, bracketed
/// by pidfd liveness exactly like [`loader_exe_for_pidfd`], so a
/// recycled pid is never pinned. `None` when the loader is already
/// gone or any proof read fails — the candidate then proves through
/// the observer table only, and a foreign mount refuses with the
/// named gap instead of healing through an unproven table.
pub(super) fn capture_loader_mount_pin(pidfd: BorrowedFd<'_>) -> Option<LoaderPid> {
    if pidfd_exited(pidfd) {
        return None;
    }
    let pid = pid_of_pidfd(pidfd)?;
    let start_time = crate::process::process_start_time(pid).ok()?;
    let mount_namespace = crate::process::mount_namespace_id(pid).ok()?;
    if pidfd_exited(pidfd) || pid_of_pidfd(pidfd) != Some(pid) {
        return None;
    }
    Some(LoaderPid::new(pid, start_time, mount_namespace))
}

/// Shutdown coordination between the learner handle and the drain
/// thread: `shutdown` stops the loop, `lost_tail` records an
/// unsent/unread tail so the engine files loss loudly instead of
/// dropping it silently at the boundary, and `stop` records when the
/// stop landed so the tail deadline is anchored to the stop — not to
/// whenever the drain notices it — and always fits inside the join
/// bound. The `loss_*` counters attribute every learning loss to its
/// source for the `-v` telemetry line: counts only, never paths, pids
/// or file bytes. `other` covers the residual sources — parse errors,
/// `FIONREAD` failures, drain exits after failed sends or poll errors,
/// drain panics, and engine disconnects — so the next
/// `learned_event_loss` can be traced. `final_stats` carries the
/// drain's last counters to the join for the final telemetry line (the
/// drain stores at every tick and at exit; the join prints after
/// reaping, so post-drain bumps appear). `unexpected_exit_filed` makes
/// the panic/disconnect `other` bump once-only: both the join and the
/// engine observe the same death, but the telemetry counts it once.
#[derive(Debug, Default)]
pub(super) struct LearnShutdownState {
    pub(super) shutdown: AtomicBool,
    pub(super) lost_tail: AtomicBool,
    pub(super) stop: std::sync::Mutex<Option<std::time::Instant>>,
    pub(super) loss_shed: std::sync::atomic::AtomicU64,
    pub(super) loss_tail_deadline: std::sync::atomic::AtomicU64,
    pub(super) loss_read_error: std::sync::atomic::AtomicU64,
    pub(super) loss_send_deadline: std::sync::atomic::AtomicU64,
    pub(super) loss_join_timeout: std::sync::atomic::AtomicU64,
    pub(super) loss_other: std::sync::atomic::AtomicU64,
    pub(super) final_stats: std::sync::Mutex<DrainStats>,
    pub(super) unexpected_exit_filed: AtomicBool,
    /// [`FINAL_DRAIN_BOUND`] as it applies to the thread that made this state:
    /// the drain runs on another one.
    pub(super) final_drain_bound: FinalDrainBound,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct FinalDrainBound(std::time::Duration);

impl Default for FinalDrainBound {
    fn default() -> Self {
        Self(time_limit(FINAL_DRAIN_BOUND))
    }
}

impl LearnShutdownState {
    /// Attributes one unexpected drain death (panic or disconnect) to
    /// `other`, once per learner: the join and the engine both observe
    /// the same death, but only the first files it.
    pub(super) fn note_unexpected_exit_once(&self) {
        if !self.unexpected_exit_filed.swap(true, Ordering::AcqRel) {
            self.loss_other.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Sends one message, waiting past a full channel in 1 ms steps so a
/// shutdown (or a dropped receiver) always breaks the wait within the
/// tail bound: a blocking send here could wedge the engine's drop on a
/// full channel. Returns false when the drain must exit; a message
/// still unsent at the bound marks the lost tail.
pub(super) fn send_learn(
    tx: &SyncSender<LearnMsg>,
    state: &Arc<LearnShutdownState>,
    msg: LearnMsg,
) -> bool {
    send_learn_in(tx, state, msg, SendWindow::Live)
}

/// When a send may still wait for channel room: during the capture
/// until shutdown, during the end-of-capture tail drain until its
/// deadline (the engine pumps the channel while it waits for the join).
#[derive(Clone, Copy)]
pub(super) enum SendWindow {
    Live,
    Final(std::time::Instant),
}

pub(super) fn send_learn_in(
    tx: &SyncSender<LearnMsg>,
    state: &Arc<LearnShutdownState>,
    mut msg: LearnMsg,
    mut window: SendWindow,
) -> bool {
    loop {
        // A live send caught by the stop keeps its message: the engine
        // pumps the channel while it waits for the join, so the send
        // gets the tail drain's bound — anchored to the stop, like the
        // tail itself — instead of dropping at once.
        if matches!(window, SendWindow::Live) && state.shutdown.load(Ordering::Acquire) {
            window = SendWindow::Final(tail_deadline_from(state));
        }
        let closed = match window {
            SendWindow::Live => false,
            SendWindow::Final(deadline) => crate::clock::now() >= deadline,
        };
        if closed {
            state.lost_tail.store(true, Ordering::Release);
            state.loss_send_deadline.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        match tx.try_send(msg) {
            Ok(()) => return true,
            Err(std::sync::mpsc::TrySendError::Full(returned)) => {
                msg = returned;
                crate::clock::sleep(std::time::Duration::from_millis(1));
            }
            Err(std::sync::mpsc::TrySendError::Disconnected(_)) => return false,
        }
    }
}

/// How long the end-of-capture tail drain may run: it must finish
/// inside the engine's join bound, so a tail it cannot finish is
/// reported as lost before the join gives up on the thread.
pub(super) const FINAL_DRAIN_BOUND: std::time::Duration = std::time::Duration::from_millis(750);

/// The end-of-capture tail deadline: the recorded stop instant plus
/// the final drain bound, so the tail fits inside the engine's join
/// bound however late the drain notices the stop. Falls back to now
/// plus the bound when no stop was recorded (a bare tail drain in
/// tests) or the lock is poisoned.
pub(super) fn tail_deadline_from(state: &LearnShutdownState) -> std::time::Instant {
    let stop = state.stop.lock().ok().and_then(|guard| *guard);
    let bound = state.final_drain_bound.0;
    stop.map(|at| at + bound)
        .unwrap_or_else(|| crate::clock::now() + bound)
}

/// Drain counters for the periodic `-v` telemetry line: counts only,
/// never paths, pids or file bytes.
#[derive(Default, Clone, Copy, Debug)]
pub(super) struct DrainStats {
    pub(super) events: u64,
    pub(super) checked: u64,
    pub(super) proved: u64,
    pub(super) sent_candidates: u64,
    pub(super) sent_loads: u64,
    pub(super) overflows: u64,
    pub(super) unreadable: u64,
    pub(super) doubted: u64,
    pub(super) doubted_hits: u64,
    /// Every open's proof spend, charged by [`scopekit_elf::ProofMeter::run`] on
    /// each outcome and printed with the telemetry. Each open's own
    /// meter bounds its proof; the drain has no pass budget to stop.
    pub(super) proof: scopekit_elf::ProofSpend,
}

/// The drain's per-event state: the decision cache, the counters and
/// the channel to the engine.
pub(super) struct DrainCtx<'a> {
    pub(super) group: std::os::unix::io::RawFd,
    pub(super) tx: &'a SyncSender<LearnMsg>,
    pub(super) state: &'a Arc<LearnShutdownState>,
    pub(super) self_pid: u32,
    /// This kernel's `FIONREAD` bytes per event, measured once in
    /// `start()`: the tail and the shed owe `snapshot / unit` events.
    /// 24 before upstream `68615158c12d`, 32 after.
    pub(super) fionread_unit: usize,
    /// Whether the unit above was exactly measured (`true`) or fell back
    /// to the header (`false`): with an exact unit the snapshot divides
    /// evenly, so leftover owed with an empty queue is a lease-blocked
    /// head, not over-count.
    pub(super) fionread_exact: bool,
    pub(super) cache: LearnCache,
    pub(super) stats: DrainStats,
    /// Inode ignore marks placed so far (bounded by
    /// `LEARN_IGNORE_MARK_CAP`).
    pub(super) ignore_marks: usize,
    /// Generations already ignore-marked since the last flush: each is
    /// marked at most once per flush period, so the counter above
    /// counts live marks, not mark calls.
    pub(super) marked_this_period: HashSet<FileGeneration>,
}

/// Bound on the kernel-side ignore marks the drain places on files it
/// proved negative: the marks count against the user's fanotify mark
/// limit, which other root watchers share. Past the cap repeat opens
/// are still decided through the user-space cache, only without the
/// kernel filter.
pub(super) const LEARN_IGNORE_MARK_CAP: usize = 16384;

/// Asks the kernel to stop queueing opens of one file the drain proved
/// is not a provider: an inode ignore mark (`FAN_MARK_IGNORED_MASK`)
/// suppresses the filesystem mark's `FAN_OPEN` for exactly that inode.
/// Without `FAN_MARK_IGNORED_SURV_MODIFY` the kernel clears the ignore
/// on the file's next modification, so rewritten bytes are re-proved on
/// their next open. The mark is evictable (`FAN_MARK_EVICTABLE`): it
/// never pins the inode, and an evicted inode simply reports its next
/// open again. Repeat opens of the same files dominate a busy
/// host's open traffic (shared libraries of every exec, build inputs,
/// mail and package stores); filtering them in the kernel is what keeps
/// the finite queue from overflowing under ordinary churn. Best effort:
/// a refused mark (mark limit, permission) leaves the user-space cache
/// deciding repeat opens as before.
pub(super) fn ignore_negative_inode(group: std::os::unix::io::RawFd, file: &std::fs::File) -> bool {
    // SAFETY: libc call; the group and the held event fd are valid,
    // and a NULL pathname marks the held fd's inode.
    let rc = unsafe {
        libc::fanotify_mark(
            group,
            libc::FAN_MARK_ADD | libc::FAN_MARK_IGNORED_MASK | libc::FAN_MARK_EVICTABLE,
            libc::FAN_OPEN,
            file.as_raw_fd(),
            std::ptr::null(),
        )
    };
    rc == 0
}

/// Removes one file's inode ignore mark again: the undo for a mark
/// that raced a writer between the proof reads and the mark syscall.
/// Best effort: a refused removal still leaves the periodic flush to
/// clear it within one re-mark period.
pub(super) fn remove_ignore_mark(group: std::os::unix::io::RawFd, file: &std::fs::File) -> bool {
    // SAFETY: libc call; the group and the held event fd are valid,
    // and a NULL pathname addresses the held fd's inode.
    let rc = unsafe {
        libc::fanotify_mark(
            group,
            libc::FAN_MARK_REMOVE | libc::FAN_MARK_IGNORED_MASK,
            libc::FAN_OPEN,
            file.as_raw_fd(),
            std::ptr::null(),
        )
    };
    rc == 0
}

/// What placing one ignore mark did: `Marked` means a mark is newly in
/// place for an unchanged file, `Refused` that the kernel took none
/// (mark limit, permission, or the cap — the user-space cache still
/// decides), and `Changed` that the file moved under the proof so its
/// mark was removed again and nothing may be cached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum IgnoreMarkOutcome {
    Marked,
    Refused,
    Changed,
}

/// Removes every filesystem mark of the group (inode ignore marks
/// stay): flushing filesystem marks needs `CAP_SYS_ADMIN`, so it runs
/// only where the startup grant is still held — the arming-timeout
/// cleanup below. Best effort.
pub(super) fn flush_filesystem_marks(group: std::os::unix::io::RawFd) -> bool {
    // SAFETY: libc call on the live group; flush takes no path.
    let rc = unsafe {
        libc::fanotify_mark(
            group,
            libc::FAN_MARK_FLUSH | libc::FAN_MARK_FILESYSTEM,
            0,
            libc::AT_FDCWD,
            std::ptr::null(),
        )
    };
    rc == 0
}

/// Clears the period ignore-mark state after the periodic flush —
/// but only when the flush succeeded. A failed flush leaves the marks
/// installed, so the counter and the per-period set stay: the cap
/// keeps bounding new marks instead of undercounting past it.
pub(super) fn reset_marks_after_flush(ctx: &mut DrainCtx<'_>, flushed: bool) {
    if flushed {
        ctx.ignore_marks = 0;
        ctx.marked_this_period.clear();
    }
}

/// Removes every inode ignore mark of the group (the filesystem marks
/// stay): `FAN_MARK_FLUSH` of inode marks needs no capability, so it
/// works after the post-setup shed. Best effort.
pub(super) fn flush_ignore_marks(group: std::os::unix::io::RawFd) -> bool {
    // SAFETY: libc call on the live group; flush takes no path.
    let rc = unsafe {
        libc::fanotify_mark(
            group,
            libc::FAN_MARK_FLUSH,
            0,
            libc::AT_FDCWD,
            std::ptr::null(),
        )
    };
    rc == 0
}

impl DrainCtx<'_> {
    /// Records a certain negative: cached in user space, and filtered
    /// in the kernel while the ignore-mark budget lasts. A file that
    /// moved under its proof is neither cached nor left marked: its
    /// next open re-proves the new content, and it counts as unsettled
    /// like every other unsettled path. One exception: a file that was
    /// seen to be `not_elf` and that no earlier look admitted (a log
    /// or a data file being appended to) has no provider to lose, so
    /// it is only looked at again.
    pub(super) fn note_negative(
        &mut self,
        generation: FileGeneration,
        file: &std::fs::File,
        not_elf: bool,
        outcome: IgnoreMarkOutcome,
        window: SendWindow,
    ) {
        match outcome {
            IgnoreMarkOutcome::Marked | IgnoreMarkOutcome::Refused => {
                self.cache.note_decided(generation, false);
            }
            IgnoreMarkOutcome::Changed
                if not_elf && !self.cache.was_admitted(generation.numbers()) =>
            {
                self.stats.unreadable = self.stats.unreadable.saturating_add(1);
            }
            IgnoreMarkOutcome::Changed => self.note_unsettled(generation, file, window),
        }
    }

    /// Records a proof the file moved under: no verdict from torn
    /// bytes is acted on or cached, and the next open retries. At
    /// [`LEARN_UNSETTLED_STRIKES`] the churn files its one torn-read
    /// gap for the episode — a proof that stays unstable surfaces
    /// instead of retrying silently for the whole capture. The send
    /// is best-effort like the settled park.
    pub(super) fn note_unsettled(
        &mut self,
        generation: FileGeneration,
        file: &std::fs::File,
        window: SendWindow,
    ) {
        self.stats.unreadable = self.stats.unreadable.saturating_add(1);
        if self.cache.strike_unstable(generation.numbers()) {
            self.file_proof_gap(
                file,
                &ProofRefusal::refused(RefusalCause::Changing, "the file moved under its proof"),
                window,
            );
        }
    }

    /// Sends one unproven examination's gap to the engine, and names
    /// the file and the full reason on the verbose channel.
    fn file_proof_gap(&mut self, file: &std::fs::File, refusal: &ProofRefusal, window: SendWindow) {
        progress!(
            "{}",
            proof_gap_line(display_path_for(file).as_deref(), refusal)
        );
        self.send(
            LearnMsg::ProofGap {
                reason: refusal.gap,
            },
            window,
        );
    }

    /// Places the kernel ignore mark for one proved-negative
    /// generation, at most once per flush period. After marking, the
    /// file's size and ctime are re-checked: a writer between the
    /// proof reads and the mark would otherwise leave the new content
    /// suppressed, so a changed file has its mark removed again and
    /// reports `Changed` (the caller must not cache it).
    pub(super) fn mark_ignored_for(
        &mut self,
        generation: FileGeneration,
        file: &std::fs::File,
    ) -> IgnoreMarkOutcome {
        if self.ignore_marks >= LEARN_IGNORE_MARK_CAP {
            return IgnoreMarkOutcome::Refused;
        }
        if !self.marked_this_period.insert(generation) {
            return IgnoreMarkOutcome::Refused;
        }
        if !ignore_negative_inode(self.group, file) {
            self.marked_this_period.remove(&generation);
            return IgnoreMarkOutcome::Refused;
        }
        let unchanged = file_generation(file).is_ok_and(|fresh| fresh == generation);
        if !unchanged {
            remove_ignore_mark(self.group, file);
            self.marked_this_period.remove(&generation);
            return IgnoreMarkOutcome::Changed;
        }
        self.ignore_marks += 1;
        IgnoreMarkOutcome::Marked
    }

    /// Decides every event in one read buffer. Returns whether the
    /// drain continues, and how many records were parsed: the tail
    /// owes `snapshot / unit` events and subtracts one per parsed
    /// record, so the count — not the bytes — drives it. A send
    /// failure (`false`) leaves the unread rest closed with the loss
    /// already marked; an unparseable record closes the tail's fds,
    /// marks the lost tail, and still continues (`true`).
    pub(super) fn process_read(&mut self, buf: &[u8], window: SendWindow) -> (bool, usize) {
        let len = buf.len();
        let mut offset = 0usize;
        let mut parsed = 0usize;
        while offset < len {
            let event = match parse_fanotify_event(&buf[offset..len]) {
                Ok(event) => event,
                Err(_) => {
                    // Unparseable tail: best-effort close of the fds
                    // its length fields still describe, then stop.
                    close_unread_tail(buf, offset, len);
                    self.state.lost_tail.store(true, Ordering::Release);
                    self.state.loss_other.fetch_add(1, Ordering::Relaxed);
                    return (true, parsed);
                }
            };
            if self.tail_is_over(window) {
                // This event and the rest of the read stay undecided.
                close_unread_tail(buf, offset, len);
                self.state.lost_tail.store(true, Ordering::Release);
                self.state
                    .loss_tail_deadline
                    .fetch_add(1, Ordering::Relaxed);
                return (false, parsed);
            }
            offset += event.total_len;
            parsed += 1;
            if !self.process_event(event, window) {
                close_unread_tail(buf, offset, len);
                return (false, parsed);
            }
        }
        (true, parsed)
    }

    /// Whether the end-of-capture drain has used up its time. One read
    /// holds some two thousand events, far more than a slow machine
    /// decides between the deadline and the join bound, so the deadline is
    /// asked for each event, also for those of a read that the stop found
    /// in work.
    fn tail_is_over(&self, window: SendWindow) -> bool {
        let deadline = match window {
            SendWindow::Final(deadline) => deadline,
            SendWindow::Live if self.state.shutdown.load(Ordering::Acquire) => {
                tail_deadline_from(self.state)
            }
            SendWindow::Live => return false,
        };
        crate::clock::now() >= deadline
    }

    pub(super) fn send(&self, msg: LearnMsg, window: SendWindow) -> bool {
        send_learn_in(self.tx, self.state, msg, window)
    }

    /// Files one group read error with the shared live/tail meaning:
    /// the failed read's head event is unproven, so it is counted in
    /// telemetry (`unreadable` plus the read-error loss counter) and in
    /// the report (`lost_tail`), then the drain continues — a lone
    /// error never abandons the queue. The 1 ms pacing keeps a
    /// persistently failing fd from hot-spinning the drain.
    pub(super) fn note_read_error(&mut self) {
        self.stats.unreadable = self.stats.unreadable.saturating_add(1);
        self.state.loss_read_error.fetch_add(1, Ordering::Relaxed);
        self.state.lost_tail.store(true, Ordering::Release);
        crate::clock::sleep(std::time::Duration::from_millis(1));
    }

    /// Counts one device-node miss (`EBUSY`/`ENXIO`/`ENODEV`) as
    /// unreadable without filing it: the head event named a file the
    /// observer could never open (a single-open device held by its
    /// owner, a vanished node), not a lost learning event. No pacing:
    /// each miss consumes a head, so it cannot spin, and a 1 ms sleep
    /// per miss would turn a burst of device events into a tail-deadline
    /// loss.
    pub(super) fn note_unreadable_without_filing(&mut self) {
        self.stats.unreadable = self.stats.unreadable.saturating_add(1);
    }

    pub(super) fn process_event(&mut self, event: ParsedFanotifyEvent, window: SendWindow) -> bool {
        self.process_event_inner(event, window, None)
    }

    /// Test seam: `proved_hook` runs after the proof, before the
    /// positive generation bracket — the deterministic mid-proof race
    /// a live writer wins only by timing.
    #[cfg(test)]
    pub(super) fn process_event_with_proved_hook(
        &mut self,
        event: ParsedFanotifyEvent,
        window: SendWindow,
        proved_hook: &mut dyn FnMut(&std::fs::File),
    ) -> bool {
        self.process_event_inner(event, window, Some(proved_hook))
    }

    pub(super) fn process_event_inner(
        &mut self,
        event: ParsedFanotifyEvent,
        window: SendWindow,
        proved_hook: Option<&mut dyn FnMut(&std::fs::File)>,
    ) -> bool {
        self.stats.events = self.stats.events.saturating_add(1);
        // Take ownership of the pidfd first: every path below closes.
        // SAFETY: the kernel sent an owned pidfd; negatives are not fds.
        let pidfd = match event.pidfd {
            Some(fd) if fd >= 0 => {
                set_cloexec(fd);
                Some(unsafe { OwnedFd::from_raw_fd(fd) })
            }
            _ => None,
        };
        if event.overflow {
            // Marks survive a queue overflow, so no re-mark here: the
            // periodic pass covers new mounts, and re-opening every
            // mount per overflow record would slow the drain exactly
            // when it is already behind.
            self.stats.overflows = self.stats.overflows.saturating_add(1);
            return self.send(LearnMsg::QueueOverflow, window);
        }
        if event.fd < 0 {
            return true;
        }
        set_cloexec(event.fd);
        // SAFETY: the kernel sent an owned event fd.
        let file = unsafe { std::fs::File::from_raw_fd(event.fd) };
        if event.pid as u32 == self.self_pid {
            return true;
        }
        let generation = match file_generation(&file) {
            Ok(generation) => generation,
            Err(_) => return true,
        };
        if !self.cache.needs_check(generation) {
            if self.cache.decided_provider(generation) != Some(true) {
                // A known negative that still reports opens (its mark was
                // flushed, refused or evicted): mark it again, at most
                // once per flush period.
                let _ = self.mark_ignored_for(generation, &file);
                return true;
            }
            // A later open of a sent file: tally the load. The pid
            // falls back to the metadata capture when the loader is
            // already gone (lower-bound-correct for counts).
            let Some(pid) = tally_pid(&event, pidfd.as_ref()) else {
                return true;
            };
            let stamp = generation;
            if !self.send(LearnMsg::Load { stamp, pid }, window) {
                return false;
            }
            self.stats.sent_loads = self.stats.sent_loads.saturating_add(1);
            return true;
        }
        // A parked stable doubt: the same bytes doubted before, so
        // skip the re-read without suppressing anything — a new
        // generation still proves.
        if self.cache.doubted_reason(generation).is_some() {
            self.stats.doubted_hits = self.stats.doubted_hits.saturating_add(1);
            return true;
        }
        self.stats.checked = self.stats.checked.saturating_add(1);
        // The loader is named inside the proof, after the cheap byte
        // tests admitted the file and before the full parse, bracketed
        // by pidfd liveness. Reaching it also marks the file as a
        // possible provider for its later generations.
        let mut admitted = false;
        let naming = || {
            admitted = true;
            match pidfd.as_ref() {
                Some(pidfd) => loader_exe_for_pidfd(pidfd.as_fd()),
                None => (None, Some(LOADER_EXE_UNREADABLE_REASON)),
            }
        };
        let (proved, _) = scopekit_elf::ProofMeter::run(&mut self.stats.proof, |m| {
            prove_with_loader(&file, naming, m)
        });
        if admitted {
            self.cache.note_admitted(generation.numbers());
        }
        if let Some(hook) = proved_hook {
            hook(&file);
        }
        let (loader_exe, loader_unknown_reason) = match proved {
            Ok(Proof::Provider(loader)) => loader,
            Ok(negative) => {
                let not_elf = matches!(negative, Proof::NotElf);
                let outcome = self.mark_ignored_for(generation, &file);
                self.note_negative(generation, &file, not_elf, outcome, window);
                return true;
            }
            Err(refusal) => {
                // Unprovable: park the doubt when the file sat still
                // under its proof (the same bytes would doubt again),
                // else retry on the next open like a transient stall.
                let settled = file_generation(&file).is_ok_and(|fresh| fresh == generation);
                if settled {
                    // The park files the capture-visible gap, once
                    // per generation; the send is best-effort (a
                    // disconnected engine is ending the capture
                    // anyway, and telemetry keeps the count).
                    self.cache.note_doubted(generation, &refusal.detail);
                    self.stats.doubted = self.stats.doubted.saturating_add(1);
                    self.file_proof_gap(&file, &refusal, window);
                } else {
                    self.note_unsettled(generation, &file, window);
                }
                return true;
            }
        };
        // The positive generation bracket: the negative arm rechecks
        // in `mark_ignored_for` and the doubt arm parks only settled
        // generations — a positive proved from bytes the file no
        // longer holds sends and caches nothing, and retries on the
        // next open like a transient stall.
        let settled = file_generation(&file).is_ok_and(|fresh| fresh == generation);
        if !settled {
            self.note_unsettled(generation, &file, window);
            return true;
        }
        self.stats.proved = self.stats.proved.saturating_add(1);
        // Provider-positive: tally this first run and send Load ahead
        // of the candidate so the staged note counts it.
        let tally = tally_pid(&event, pidfd.as_ref());
        let Some(display_path) = display_path_for(&file) else {
            // Not cached: a later open retries instead of losing
            // this proved provider for the whole capture.
            self.stats.unreadable = self.stats.unreadable.saturating_add(1);
            return true;
        };
        if let Some(pid) = tally {
            let stamp = generation;
            if !self.send(LearnMsg::Load { stamp, pid }, window) {
                return false;
            }
            self.stats.sent_loads = self.stats.sent_loads.saturating_add(1);
        }
        let candidate = LearnedCandidate {
            file,
            stamp: generation,
            display_path,
            changed_copy: false,
            brought_by: None,
            loader_exe,
            loader_unknown_reason,
            loader_pid: pidfd
                .as_ref()
                .and_then(|pidfd| capture_loader_mount_pin(pidfd.as_fd())),
            run_learned: false,
            proving_retained: false,
        };
        if !self.send(LearnMsg::Candidate(candidate), window) {
            return false;
        }
        // Only a sent candidate settles the generation: caching a
        // positive before the send would lose the file silently
        // if the send (or the display read above) failed.
        self.cache.note_decided(generation, true);
        self.stats.sent_candidates = self.stats.sent_candidates.saturating_add(1);
        true
    }
}
