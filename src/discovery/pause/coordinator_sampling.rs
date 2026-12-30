//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/pause.rs
//!
//! Pause coordinator: stop sampling and dequeue.

use super::*;

/// Why one task sample fails. Typed so the partial names its cause
/// without matching message text. Never lifecycle: an unreadable
/// sample refuses the stop, it never ends the capture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SampleError {
    TaskSetChanged,
    ConfirmationDeadline,
    SampleIo(String),
}

impl SampleError {
    pub(super) fn cause(&self) -> PauseDiagnostic {
        match self {
            Self::TaskSetChanged => PauseDiagnostic::other(PauseOtherReason::TaskSetChanged),
            Self::ConfirmationDeadline => PauseDiagnostic::LaterPauseBoundary,
            Self::SampleIo(_) => PauseDiagnostic::other(PauseOtherReason::TaskSampleUnreadable),
        }
    }

    pub(super) fn message(self) -> String {
        match self {
            Self::TaskSetChanged => MSG_TASK_SET_CHANGED.into(),
            Self::ConfirmationDeadline => MSG_PAUSE_CONFIRMATION_DEADLINE.into(),
            Self::SampleIo(error) => error,
        }
    }
}

/// Why the settling first sample fails: a sample failure, or a failed
/// wait between samples. Only the failed wait is lifecycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SettleError {
    Sample(SampleError),
    WaitIo(String),
}

impl PauseCoordinator {
    pub(super) fn reject_cycle(
        &mut self,
        io: &mut impl PauseIo,
        deadline: u64,
    ) -> Result<(), PauseError> {
        // Rejected: the helper refused the stop, so the child was never
        // held by this epoch.
        self.void_hold();
        self.set_diagnostic(PauseDiagnostic::PauseHelperRejected);
        if self.policy == PausePolicy::Always {
            return self.terminal_cleanup_with_cause(
                io,
                vec![MSG_PAUSE_HELPER_REJECTED.into()],
                true,
                false,
            );
        }
        let mut lifecycle_errors = Vec::new();
        // The helper refused the stop, so an undeleted key hides none; its
        // removal stays owed.
        let mut retained_error = self
            .remove_and_account(io)
            .err()
            .map(|error| error.to_string());
        self.armed = false;
        while self.failure_items < MAX_FAILURE_ITEMS {
            match self.timed_dequeue(io, Some(deadline)) {
                Ok(None) => match io.now_ns() {
                    Ok(now) if now < deadline => {
                        if let Err(error) = io.wait_one_ms() {
                            lifecycle_errors.push(error);
                            break;
                        }
                    }
                    Ok(_) => break,
                    Err(error) => {
                        lifecycle_errors.push(error);
                        break;
                    }
                },
                Ok(Some(TimedItem {
                    item: DiscoveryItem::Record(record),
                    ..
                })) if exact_pid(&record) == self.pid
                    && record.send_signal_rc == COALESCED_NO_HELPER_RC
                    && record.status_flags & DISCOVERY_STATUS_COALESCED_NO_HELPER != 0 =>
                {
                    self.failure_items += 1;
                }
                Ok(Some(_)) => {
                    self.failure_items += 1;
                    retained_error
                        .get_or_insert_with(|| "rejected epoch contained an invalid record".into());
                }
                Err(error) => {
                    let lifecycle = error.lifecycle();
                    let message = error.message();
                    if lifecycle {
                        lifecycle_errors.push(message);
                    } else {
                        retained_error.get_or_insert(message);
                    }
                    break;
                }
            }
        }
        if let Err(error) = io.apply_batch(
            std::mem::take(&mut self.pending_records),
            Some(deadline),
            true,
            true,
            &mut self.terminal_batch,
        ) {
            if let Some(diagnostic) = error.diagnostic {
                self.set_diagnostic(diagnostic);
            }
            retained_error.get_or_insert(error.to_string());
        }
        match io.same_generation(self.pid, self.generation) {
            Ok(true) => {}
            Ok(false) => lifecycle_errors.push("owned child generation changed".into()),
            Err(error) => lifecycle_errors.push(error),
        }
        self.may_be_stopped = false;
        self.armed = false;
        self.rearming_enabled = false;
        self.active_deadline = None;
        self.failure_deadline = None;
        self.failure_items = 0;
        if !lifecycle_errors.is_empty() {
            return self.terminal_cleanup_with_errors(io, lifecycle_errors);
        }
        self.epoch = PauseEpoch::default();
        self.finish_nonconfirmed(
            PauseDiagnostic::PauseHelperRejected,
            retained_error.unwrap_or_else(|| MSG_PAUSE_HELPER_REJECTED.into()),
        )
    }

    /// A strict sample: every thread must already be stopped and the task set
    /// must be exactly the expected one. Used once the stop was seen complete:
    /// a stopped group cannot clone, so a running or new thread means
    /// something ran under the stop.
    pub(super) fn sample_stopped(
        &mut self,
        io: &mut impl PauseIo,
        deadline: u64,
    ) -> Result<u64, SampleError> {
        self.sample_tasks(io, deadline, false)?
            .ok_or(SampleError::TaskSetChanged)
    }

    /// The stop's first sample. The helper's SIGSTOP is queued before its
    /// record, but on a loaded host a thread can still be running or about to
    /// be woken into the group stop when the record is serviced. Re-sample at
    /// the existing 1 ms cadence until every thread is stopped, inside the
    /// stop's existing deadline and never more than one cycle of samples. A
    /// thread still on its way at the deadline, or when the samples run out,
    /// reports the deadline; a changed set (vanished, reused or undated thread) or a thread that can
    /// never reach the stop refuses at once. Nothing is attached before this
    /// returns, so a thread that ran while the stop settled only ran before
    /// the hooks changed.
    pub(super) fn sample_until_stopped(
        &mut self,
        io: &mut impl PauseIo,
        deadline: u64,
    ) -> Result<u64, SettleError> {
        for _ in 0..=MAX_SETTLE_SAMPLES {
            if let Some(now) = self
                .sample_tasks(io, deadline, true)
                .map_err(SettleError::Sample)?
            {
                return Ok(now);
            }
            io.wait_one_ms().map_err(SettleError::WaitIo)?;
        }
        // Every sample found the threads on their way into the stop: running
        // out of samples is the deadline's twin.
        Err(SettleError::Sample(SampleError::ConfirmationDeadline))
    }

    /// One task sample, a single `stat` read per thread. The task set and
    /// thread states are judged before the deadline. A strict sample that is
    /// not fully stopped, or any sample with a thread that can never reach the
    /// stop, is today's task-set refusal. While `settling`, a sample whose
    /// threads are all in `T`, `R`, `S` or `D` waits (`Ok(None)`) for the
    /// ones on their way into the stop, and once past the deadline reports
    /// the deadline message, as a fully stopped sample past the deadline does.
    /// New threads are adopted only by a fully stopped settling sample.
    pub(super) fn sample_tasks(
        &mut self,
        io: &mut impl PauseIo,
        deadline: u64,
        settling: bool,
    ) -> Result<Option<u64>, SampleError> {
        let samples = io.task_samples(self.pid).map_err(SampleError::SampleIo)?;
        // Read after the starts: a later read can only see a later attach.
        let last_attach = io.last_hook_attach_boot_ns();
        let now = io.now_ns().map_err(SampleError::SampleIo)?;
        let births = self.covered_births(&samples, last_attach, settling)?;
        if samples.values().any(|sample| sample.state != b'T') {
            let settles = |sample: &TaskSample| matches!(sample.state, b'T' | b'R' | b'S' | b'D');
            if !settling || !samples.values().all(settles) {
                return Err(SampleError::TaskSetChanged);
            }
            if now > deadline {
                return Err(SampleError::ConfirmationDeadline);
            }
            return Ok(None);
        }
        if now > deadline {
            return Err(SampleError::ConfirmationDeadline);
        }
        for (tid, start) in births {
            self.expected_tasks.insert(tid, b'T');
            self.expected_starts.insert(tid, start);
        }
        Ok(Some(now))
    }

    /// Threads whose floored birth is strictly after the last completed
    /// provider hook attach (see [`birth_covered`]), which a settling sample
    /// may adopt into the expected set. Uprobes are per file: once attached
    /// they fire for every thread, so such a thread is no more exposed than a
    /// thread that existed at preflight. The pause arm is deliberately not the
    /// instant: a frame or successor re-arm is no attach. Only the first
    /// (`settling`) sample admits a new thread; at a strict sample any unknown
    /// tid is a refusal. Every other change — a missing expected tid, a
    /// reused tid (same tid, different start time), a floored birth at or
    /// before the attach, an unreadable start time, no recorded attach or one
    /// in flight — keeps today's task-set refusal. An adopted thread is then
    /// held to every later sample like a preflight thread, so this stop's own
    /// attach (which it was verified stopped through) does not undo it.
    pub(super) fn covered_births(
        &self,
        samples: &BTreeMap<u32, TaskSample>,
        last_attach_boot_ns: Option<u64>,
        admit_births: bool,
    ) -> Result<Vec<(u32, u64)>, SampleError> {
        for tid in self.expected_tasks.keys() {
            if !samples.contains_key(tid) {
                return Err(SampleError::TaskSetChanged);
            }
        }
        let mut births = Vec::new();
        for (tid, sample) in samples {
            let known = self.expected_tasks.contains_key(tid);
            match (known, self.expected_starts.get(tid), sample.start) {
                (true, Some(recorded), Some(start)) if start == *recorded => {}
                (false, None, Some(start))
                    if admit_births && birth_covered(start, last_attach_boot_ns) =>
                {
                    births.push((*tid, start));
                }
                _ => return Err(SampleError::TaskSetChanged),
            }
        }
        Ok(births)
    }

    pub(super) fn observe_resumed(
        &self,
        io: &mut impl PauseIo,
        deadline: u64,
        install_successor: bool,
    ) -> Result<(), ResumeFault> {
        let waited = |error: String| ResumeFault::Other(ResumeWaitFault::Io(error));
        loop {
            let same = io
                .same_generation(self.pid, self.generation)
                .map_err(waited)?;
            if !same {
                return Err(ResumeFault::Other(ResumeWaitFault::GenerationChanged));
            }
            let authorization = io
                .authorization(&self.cell)
                .map_err(ResumeKeyFault::AuthorizationIo)
                .map_err(ResumeFault::Key)?;
            if install_successor && authorization == Authorization::WonByHook {
                if io.now_ns().map_err(waited)? > deadline {
                    return Err(ResumeFault::Other(ResumeWaitFault::Deadline));
                }
                return Ok(());
            }
            let resting = if install_successor {
                Authorization::Armed
            } else {
                Authorization::Absent
            };
            if authorization != resting {
                return Err(ResumeFault::Key(ResumeKeyFault::RestingStateUnreached));
            }
            if io.original_exited().map_err(waited)? {
                if io.now_ns().map_err(waited)? > deadline {
                    return Err(ResumeFault::Other(ResumeWaitFault::Deadline));
                }
                return Ok(());
            }
            let states = io.task_states(self.pid).map_err(waited)?;
            let now = io.now_ns().map_err(waited)?;
            if now > deadline {
                return Err(ResumeFault::Other(ResumeWaitFault::Deadline));
            }
            if states.keys().ne(self.expected_tasks.keys()) {
                return Ok(());
            }
            if states.values().any(|state| *state != b'T') {
                return Ok(());
            }
            if now == deadline {
                return Err(ResumeFault::Other(ResumeWaitFault::Deadline));
            }
            io.wait_one_ms().map_err(waited)?;
        }
    }

    pub(super) fn timed_dequeue(
        &mut self,
        io: &mut impl PauseIo,
        deadline: Option<u64>,
    ) -> Result<Option<TimedItem>, TimedDequeueError> {
        let before_ns = io.now_ns().map_err(TimedDequeueError::Failure)?;
        if deadline.is_some_and(|deadline| before_ns > deadline) {
            return Err(TimedDequeueError::Deadline(
                MSG_DEADLINE_BEFORE_DEQUEUE.into(),
            ));
        }
        let item = io.dequeue().map_err(TimedDequeueError::Failure)?;
        if self.active_epoch()
            && let Some(DiscoveryItem::Record(record)) = &item
            && exact_pid(record) == self.pid
            && record.send_signal_rc == 0
            && !self.predates_arm(record)
        {
            self.may_be_stopped = true;
            self.epoch.zero_candidate = true;
        }
        if let Some(DiscoveryItem::Record(record)) = &item {
            match io.same_generation(self.pid, self.generation) {
                Ok(true) => self.pending_records.push(*record),
                Ok(false) => {
                    self.unvalidated_records = self.unvalidated_records.saturating_add(1);
                    return Err(TimedDequeueError::Failure(
                        "owned child generation changed after discovery decode".into(),
                    ));
                }
                Err(error) => {
                    self.unvalidated_records = self.unvalidated_records.saturating_add(1);
                    return Err(TimedDequeueError::Failure(error));
                }
            }
        }
        let after_ns = io.now_ns().map_err(TimedDequeueError::Failure)?;
        if deadline.is_some_and(|deadline| after_ns > deadline) {
            return Err(TimedDequeueError::Deadline(
                MSG_DEADLINE_AFTER_DEQUEUE.into(),
            ));
        }
        let Some(item) = item else {
            return Ok(None);
        };
        Ok(Some(TimedItem {
            before_ns,
            after_ns,
            item,
            terminal_batch: None,
        }))
    }
}
