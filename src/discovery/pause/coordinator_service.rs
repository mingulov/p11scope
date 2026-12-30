//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/pause.rs
//!
//! Pause coordinator: servicing stop records.

use super::*;

/// Why the ring-loss check fails. Typed so the partial names its
/// cause without matching message text.
pub(super) enum RingLossError {
    Unreadable(String),
    LossObserved,
}

impl RingLossError {
    pub(super) fn cause(&self) -> PauseDiagnostic {
        match self {
            Self::Unreadable(_) => PauseDiagnostic::other(PauseOtherReason::RingLossUnreadable),
            Self::LossObserved => PauseDiagnostic::other(PauseOtherReason::RingLossInEpoch),
        }
    }

    pub(super) fn message(self) -> String {
        match self {
            Self::Unreadable(error) => error,
            Self::LossObserved => "discovery ring loss in pause epoch".into(),
        }
    }
}

impl PauseCoordinator {
    pub(super) fn service_next(&mut self, io: &mut impl PauseIo) -> Result<(), PauseError> {
        if self.policy == PausePolicy::Never {
            return Ok(());
        }
        let received = match self.timed_dequeue(io, None) {
            Ok(received) => received,
            Err(error) => {
                let cause = error.cause();
                return self.fail_cycle(io, cause, error.message(), true);
            }
        };
        let Some(received) = received else {
            let ring_loss = match io.ring_loss() {
                Ok(loss) => loss,
                Err(error) => {
                    return self.fail_cycle(
                        io,
                        PauseDiagnostic::other(PauseOtherReason::RingLossUnreadable),
                        error,
                        true,
                    );
                }
            };
            #[cfg(test)]
            let ring_loss = if self.counters.confirmed >= 3 && cell::race::wants_removal() {
                u64::MAX
            } else {
                ring_loss
            };
            if self.armed && ring_loss > self.ring_loss_baseline {
                self.begin_attempt();
                return self.fail_cycle(
                    io,
                    PauseDiagnostic::other(PauseOtherReason::RingLossInEpoch),
                    "discovery record reservation loss",
                    false,
                );
            }
            if self.armed {
                let authorization = match io.authorization(&self.cell) {
                    Ok(authorization) => authorization,
                    Err(error) => {
                        return self.fail_key(
                            io,
                            PauseDiagnostic::other(PauseOtherReason::AuthorizationUnreadable),
                            error,
                        );
                    }
                };
                match authorization {
                    Authorization::Armed => {
                        return io
                            .look_after_arms(&mut self.terminal_batch)
                            .map_err(|error| {
                                Self::policy_error(self.policy, error.to_string(), false)
                            });
                    }
                    Authorization::WonByHook => {
                        let now = match io.now_ns() {
                            Ok(now) => now,
                            Err(error) => {
                                return self.fail_cycle(
                                    io,
                                    PauseDiagnostic::other(PauseOtherReason::IoFailed),
                                    error,
                                    true,
                                );
                            }
                        };
                        let deadline = now.saturating_add(CYCLE_NS);
                        return self.service_requested(io, deadline);
                    }
                    Authorization::Absent | Authorization::Unknown(_) => {
                        return self.fail_key(
                            io,
                            PauseDiagnostic::other(PauseOtherReason::EpochAuthorizationLost),
                            "armed pause authorization was absent or unknown",
                        );
                    }
                }
            }
            return Ok(());
        };
        self.service_received(io, received)
    }

    pub(super) fn service_requested(
        &mut self,
        io: &mut impl PauseIo,
        fixed_deadline: u64,
    ) -> Result<(), PauseError> {
        self.begin_attempt();
        self.may_be_stopped = true;
        self.epoch.authorization_consumed = true;
        let deadline = clamp_deadline(&mut self.failure_deadline, fixed_deadline);
        if !self.pending_records.is_empty()
            && let Err(error) = self.apply_unowned(io, Some(deadline))
        {
            return self.fail_cycle(
                io,
                PauseDiagnostic::other(PauseOtherReason::UnownedApplyFailed),
                error.to_string(),
                error.lifecycle(),
            );
        }
        loop {
            match io.cancelled() {
                Ok(false) => {}
                Ok(true) => {
                    return self.fail_cycle(
                        io,
                        PauseDiagnostic::other(PauseOtherReason::Cancelled),
                        "pause coordination cancelled",
                        true,
                    );
                }
                Err(error) => {
                    return self.fail_cycle(
                        io,
                        PauseDiagnostic::other(PauseOtherReason::IoFailed),
                        error,
                        true,
                    );
                }
            }
            if let Err(error) = self.check_ring_loss(io) {
                return self.fail_cycle(io, error.cause(), error.message(), false);
            }
            match self.timed_dequeue(io, Some(deadline)) {
                Ok(Some(received))
                    if matches!(
                        &received.item,
                        DiscoveryItem::Record(record)
                            if exact_pid(record) == self.pid && self.predates_arm(record)
                    ) =>
                {
                    let DiscoveryItem::Record(_) = received.item else {
                        unreachable!("stale-record guard matched a non-record")
                    };
                    if let Err(error) = self.apply_unowned(io, Some(deadline)) {
                        return self.fail_cycle(
                            io,
                            PauseDiagnostic::other(PauseOtherReason::UnownedApplyFailed),
                            error.to_string(),
                            error.lifecycle(),
                        );
                    }
                    continue;
                }
                Ok(Some(received)) => return self.service_received(io, received),
                Ok(None) => {
                    let now = match io.now_ns() {
                        Ok(now) => now,
                        Err(error) => {
                            return self.fail_cycle(
                                io,
                                PauseDiagnostic::other(PauseOtherReason::IoFailed),
                                error,
                                true,
                            );
                        }
                    };
                    if now >= deadline {
                        return self.fail_cycle(
                            io,
                            PauseDiagnostic::other(PauseOtherReason::RequestWithoutRecord),
                            "pause request had no discovery record",
                            false,
                        );
                    }
                    if let Err(error) = io.wait_one_ms() {
                        return self.fail_cycle(
                            io,
                            PauseDiagnostic::other(PauseOtherReason::IoFailed),
                            error,
                            true,
                        );
                    }
                }
                Err(error) => {
                    let lifecycle = error.lifecycle();
                    let cause = error.cause();
                    return self.fail_cycle(io, cause, error.message(), lifecycle);
                }
            }
        }
    }

    pub(super) fn service_received(
        &mut self,
        io: &mut impl PauseIo,
        received: TimedItem,
    ) -> Result<(), PauseError> {
        let mut received = received;
        if let Some(batch) = received.terminal_batch.take() {
            if self.terminal_batch.is_some() {
                self.void_hold();
                return Err(Self::policy_error(
                    self.policy,
                    "more than one terminal discovery batch reached the coordinator",
                    true,
                ));
            }
            self.terminal_batch = Some(batch);
        }
        self.take_stop_candidate_seen(io);
        let failure_candidate = received.after_ns.saturating_add(CYCLE_NS);
        clamp_deadline(&mut self.failure_deadline, failure_candidate);
        match io.cancelled() {
            Ok(false) => {}
            Ok(true) => {
                return self.fail_cycle(
                    io,
                    PauseDiagnostic::other(PauseOtherReason::Cancelled),
                    "pause coordination cancelled",
                    true,
                );
            }
            Err(error) => {
                return self.fail_cycle(
                    io,
                    PauseDiagnostic::other(PauseOtherReason::IoFailed),
                    error,
                    true,
                );
            }
        }
        let DiscoveryItem::Record(first) = received.item else {
            self.begin_attempt();
            return self.fail_cycle(
                io,
                PauseDiagnostic::other(PauseOtherReason::MalformedRecord),
                "malformed discovery record in pause epoch",
                false,
            );
        };
        if exact_pid(&first) != self.pid && self.armed {
            // Not our stop: the kernel attributes every record to the
            // process whose hook fired, and only the owned child holds
            // our key, so a foreign pid proves this record belongs to
            // another run member — its loads are the member-stop
            // backstop's to hold and the engine's to apply — and never
            // to the owned stop this epoch awaits. Apply it as unowned
            // and stay armed for our own stop instead of failing an
            // epoch that never began. (A foreign record while unarmed
            // keeps the key check below; mid-cycle foreign records
            // still refuse further down, where a stop is in flight and
            // its proof cannot span an unattributed gap.)
            return self.apply_unowned(io, None);
        }

        if !self.armed {
            if first.send_signal_rc == 0 {
                match io.authorization(&self.cell) {
                    Ok(Authorization::WonByHook) => {
                        self.may_be_stopped = true;
                        return self.fail_key(
                            io,
                            PauseDiagnostic::other(PauseOtherReason::RequestedWithoutEpoch),
                            "REQUESTED authorization existed without an active epoch",
                        );
                    }
                    Ok(_) => self.may_be_stopped = false,
                    Err(error) => {
                        return self.fail_key(
                            io,
                            PauseDiagnostic::other(PauseOtherReason::AuthorizationUnreadable),
                            error,
                        );
                    }
                }
            }
            return self.apply_unowned(io, None);
        }
        if self.predates_arm(&first) {
            let authorization = match io.authorization(&self.cell) {
                Ok(authorization) => authorization,
                Err(error) => {
                    return self.fail_key(
                        io,
                        PauseDiagnostic::other(PauseOtherReason::AuthorizationUnreadable),
                        error,
                    );
                }
            };
            let deadline = self.failure_deadline.unwrap_or(u64::MAX);
            match authorization {
                Authorization::WonByHook => return self.service_requested(io, deadline),
                Authorization::Armed => {
                    if let Err(error) = self.apply_unowned_opening_on_error(io, deadline) {
                        return self.fail_cycle(
                            io,
                            PauseDiagnostic::other(PauseOtherReason::UnownedApplyFailed),
                            error.to_string(),
                            error.lifecycle(),
                        );
                    }
                    match io.authorization(&self.cell) {
                        Ok(Authorization::Armed) => {
                            self.failure_deadline = None;
                            return Ok(());
                        }
                        Ok(Authorization::WonByHook) => {
                            return self.service_requested(io, deadline);
                        }
                        Ok(_) => {
                            return self.fail_key(
                                io,
                                PauseDiagnostic::other(PauseOtherReason::EpochAuthorizationLost),
                                "stale record authorization was absent or unknown",
                            );
                        }
                        Err(error) => {
                            return self.fail_key(
                                io,
                                PauseDiagnostic::other(PauseOtherReason::AuthorizationUnreadable),
                                error,
                            );
                        }
                    }
                }
                Authorization::Absent | Authorization::Unknown(_) => {
                    return self.fail_key(
                        io,
                        PauseDiagnostic::other(PauseOtherReason::EpochAuthorizationLost),
                        "stale record authorization was absent or unknown",
                    );
                }
            }
        }
        let state = match io.authorization(&self.cell) {
            Ok(state) => state,
            Err(error) => {
                return self.fail_key(
                    io,
                    PauseDiagnostic::other(PauseOtherReason::AuthorizationUnreadable),
                    error,
                );
            }
        };
        if self.epoch.authorization_consumed && state != Authorization::WonByHook {
            return self.fail_key(
                io,
                PauseDiagnostic::other(PauseOtherReason::RequestAuthorizationChanged),
                "pause request authorization did not remain REQUESTED",
            );
        }
        if state != Authorization::WonByHook {
            // An exact ARMED readback refutes the candidate. The kernel is the
            // only writer of REQUESTED and never clears it, and this arm is
            // rewritten only by `arm` (refused while armed) and by a successor
            // installed on a stopped child with a drained queue — so ARMED here
            // proves no hook won this arm's CAS. A zero helper result is not
            // proof of a stop (the producer writes the same zero when there was
            // no authorization to win: a lifecycle record, or any hook that
            // fired between epochs), and this one is explained. Anything else —
            // an authorization that vanished, an unknown value — is unexplained
            // and stays a lost stop authorization.
            if self.epoch.zero_candidate && state != Authorization::Armed {
                self.begin_attempt();
                return self.fail_cycle(
                    io,
                    PauseDiagnostic::other(PauseOtherReason::ZeroCandidateAuthorizationLost),
                    "zero stop candidate did not retain REQUESTED authorization",
                    false,
                );
            }
            self.epoch.zero_candidate = false;
            self.may_be_stopped = false;
            // Refuted: ARMED still held, so no hook won and nothing stopped
            // the child — it ran unstopped past this record.
            self.void_hold();
            return self.apply_unowned(io, None);
        }
        self.may_be_stopped = true;
        self.begin_attempt();
        let successor = self.epoch.successor_installed && self.epoch.successor_unresolved;
        if successor && !self.epoch.resume_succeeded {
            return self.fail_key(
                io,
                PauseDiagnostic::other(PauseOtherReason::SuccessorConsumedEarly),
                "successor was consumed before prior resume",
            );
        }
        let zero_candidate = self.epoch.zero_candidate;
        self.epoch = PauseEpoch {
            authorization_consumed: true,
            zero_candidate,
            ..PauseEpoch::default()
        };

        let mut records = Vec::new();
        let winner = if first.send_signal_rc == COALESCED_NO_HELPER_RC {
            self.failure_items = 1;
            if first.status_flags & DISCOVERY_STATUS_COALESCED_NO_HELPER == 0 {
                return self.fail_cycle(
                    io,
                    PauseDiagnostic::other(PauseOtherReason::UnknownCoalescedStatus),
                    "unknown coalesced record status",
                    false,
                );
            }
            let provisional_candidate = match cycle_deadline(first.hook_ts_ns) {
                Ok(deadline) => deadline,
                Err(error) => {
                    return self.fail_cycle(
                        io,
                        PauseDiagnostic::other(PauseOtherReason::DeadlineOverflow),
                        error,
                        false,
                    );
                }
            };
            let provisional = clamp_deadline(&mut self.failure_deadline, provisional_candidate);
            let provisional = clamp_deadline(&mut self.active_deadline, provisional);
            if let Err(error) = validate_received(&received, first.hook_ts_ns, provisional) {
                return self.fail_cycle(io, error.cause(), error.message(), false);
            }
            records.push(first);
            loop {
                if self.failure_items >= MAX_FAILURE_ITEMS {
                    return self.fail_cycle(
                        io,
                        PauseDiagnostic::other(PauseOtherReason::CoalescedWithoutWinner),
                        "coalesced record had no winner within the item budget",
                        false,
                    );
                }
                let next = match self.timed_dequeue(io, Some(provisional)) {
                    Ok(next) => next,
                    Err(error) => {
                        let lifecycle = error.lifecycle();
                        let cause = error.cause();
                        return self.fail_cycle(io, cause, error.message(), lifecycle);
                    }
                };
                let Some(next) = next else {
                    let now = match io.now_ns() {
                        Ok(now) => now,
                        Err(error) => {
                            return self.fail_cycle(
                                io,
                                PauseDiagnostic::other(PauseOtherReason::IoFailed),
                                error,
                                true,
                            );
                        }
                    };
                    if now >= provisional {
                        return self.fail_cycle(
                            io,
                            PauseDiagnostic::other(PauseOtherReason::CoalescedWithoutWinner),
                            "coalesced record had no winner",
                            false,
                        );
                    }
                    if let Err(error) = io.wait_one_ms() {
                        return self.fail_cycle(
                            io,
                            PauseDiagnostic::other(PauseOtherReason::IoFailed),
                            error,
                            true,
                        );
                    }
                    continue;
                };
                let DiscoveryItem::Record(record) = next.item else {
                    return self.fail_cycle(
                        io,
                        PauseDiagnostic::other(PauseOtherReason::MalformedRecord),
                        "malformed discovery record before winner",
                        false,
                    );
                };
                if exact_pid(&record) != self.pid {
                    return self.fail_cycle(
                        io,
                        PauseDiagnostic::other(PauseOtherReason::UnaccountedRecord),
                        "unaccounted discovery record before winner",
                        false,
                    );
                }
                if record.send_signal_rc == COALESCED_NO_HELPER_RC {
                    self.failure_items += 1;
                    if record.status_flags & DISCOVERY_STATUS_COALESCED_NO_HELPER == 0 {
                        return self.fail_cycle(
                            io,
                            PauseDiagnostic::other(PauseOtherReason::UnknownCoalescedStatus),
                            "unknown coalesced record status",
                            false,
                        );
                    }
                    if let Err(error) = validate_received(&next, record.hook_ts_ns, provisional) {
                        return self.fail_cycle(io, error.cause(), error.message(), false);
                    }
                    records.push(record);
                    continue;
                }
                break (next, record);
            }
        } else {
            (received, first)
        };
        let (winner_received, winner_record) = winner;
        if winner_record.send_signal_rc < 0 {
            self.epoch.rejected = true;
            self.epoch.zero_candidate = false;
            self.may_be_stopped = false;
            let candidate = cycle_deadline(winner_record.hook_ts_ns)
                .unwrap_or_else(|_| self.failure_deadline.unwrap_or(u64::MAX));
            let deadline = clamp_deadline(&mut self.failure_deadline, candidate);
            let deadline = clamp_deadline(&mut self.active_deadline, deadline);
            records.push(winner_record);
            return self.reject_cycle(io, deadline);
        }
        if winner_record.status_flags & DISCOVERY_STATUS_COALESCED_NO_HELPER != 0 {
            return self.fail_cycle(
                io,
                PauseDiagnostic::other(PauseOtherReason::WinnerCoalescedStatus),
                "winner carried coalesced status",
                false,
            );
        }
        if winner_record.send_signal_rc == 0 {
            // The record plus REQUESTED proves an accepted request, even if a
            // later timestamp/deadline check makes confirmation impossible.
            self.epoch.accepted = true;
        }
        let candidate = match cycle_deadline(winner_record.hook_ts_ns) {
            Ok(deadline) => deadline,
            Err(error) => {
                return self.fail_cycle(
                    io,
                    PauseDiagnostic::other(PauseOtherReason::DeadlineOverflow),
                    error,
                    false,
                );
            }
        };
        let deadline = clamp_deadline(&mut self.failure_deadline, candidate);
        let deadline = clamp_deadline(&mut self.active_deadline, deadline);
        if let Err(error) = validate_received(&winner_received, winner_record.hook_ts_ns, deadline)
        {
            return self.fail_cycle(io, error.cause(), error.message(), false);
        }
        if records.iter().any(|record| record.hook_ts_ns > deadline) {
            return self.fail_cycle(
                io,
                PauseDiagnostic::LaterPauseBoundary,
                MSG_COALESCED_RECORD_DEADLINE,
                false,
            );
        }
        records.push(winner_record);

        if winner_record.send_signal_rc != 0 {
            return self.fail_cycle(
                io,
                PauseDiagnostic::other(PauseOtherReason::WinnerUnknownHelper),
                "winner carried an unknown helper result",
                false,
            );
        }
        self.may_be_stopped = true;
        let ring_loss = match io.ring_loss() {
            Ok(loss) => loss,
            Err(error) => {
                return self.fail_cycle(
                    io,
                    PauseDiagnostic::other(PauseOtherReason::RingLossUnreadable),
                    error,
                    true,
                );
            }
        };
        if ring_loss > self.ring_loss_baseline {
            return self.fail_cycle(
                io,
                PauseDiagnostic::other(PauseOtherReason::RingLossInEpoch),
                "discovery ring loss in pause epoch",
                false,
            );
        }

        let first_sample = match self.sample_until_stopped(io, deadline) {
            Ok(sample) => sample,
            Err(SettleError::Sample(error)) => {
                return self.fail_cycle(io, error.cause(), error.message(), false);
            }
            Err(SettleError::WaitIo(error)) => {
                return self.fail_cycle(
                    io,
                    PauseDiagnostic::other(PauseOtherReason::IoFailed),
                    error,
                    true,
                );
            }
        };
        self.epoch.held = true;
        if let Err(error) = io.wait_one_ms() {
            return self.fail_cycle(
                io,
                PauseDiagnostic::other(PauseOtherReason::IoFailed),
                error,
                true,
            );
        }
        let second_sample = match self.sample_stopped(io, deadline) {
            Ok(sample) => sample,
            Err(error) => return self.fail_cycle(io, error.cause(), error.message(), false),
        };
        self.note_hold_sample(second_sample);
        if second_sample
            .checked_sub(first_sample)
            .is_none_or(|delta| delta < SAMPLE_NS)
        {
            return self.fail_cycle(
                io,
                PauseDiagnostic::other(PauseOtherReason::StoppedSnapshotsTooClose),
                "stopped snapshots were less than 1 ms apart",
                false,
            );
        }
        #[cfg(test)]
        raise_test_sigint_while_held();
        match io.cancelled() {
            Ok(false) => {}
            Ok(true) => {
                return self.fail_cycle(
                    io,
                    PauseDiagnostic::other(PauseOtherReason::Cancelled),
                    "pause coordination cancelled",
                    true,
                );
            }
            Err(error) => {
                return self.fail_cycle(
                    io,
                    PauseDiagnostic::other(PauseOtherReason::IoFailed),
                    error,
                    true,
                );
            }
        }

        loop {
            let received = match self.timed_dequeue(io, Some(deadline)) {
                Ok(received) => received,
                Err(error) => {
                    let lifecycle = error.lifecycle();
                    let cause = error.cause();
                    return self.fail_cycle(io, cause, error.message(), lifecycle);
                }
            };
            let Some(received) = received else { break };
            let DiscoveryItem::Record(record) = received.item else {
                return self.fail_cycle(
                    io,
                    PauseDiagnostic::other(PauseOtherReason::MalformedRecord),
                    "malformed discovery record in causal drain",
                    false,
                );
            };
            if exact_pid(&record) != self.pid
                || record.send_signal_rc != COALESCED_NO_HELPER_RC
                || record.status_flags & DISCOVERY_STATUS_COALESCED_NO_HELPER == 0
            {
                return self.fail_cycle(
                    io,
                    PauseDiagnostic::other(PauseOtherReason::UnexpectedDrainRecord),
                    "duplicate or unaccounted pause record",
                    false,
                );
            }
            if let Err(error) = validate_received(&received, record.hook_ts_ns, deadline) {
                return self.fail_cycle(io, error.cause(), error.message(), false);
            }
            records.push(record);
        }
        if let Err(error) = self.check_ring_loss(io) {
            return self.fail_cycle(io, error.cause(), error.message(), false);
        }
        let marker_seen = match io.marker_seen() {
            Ok(seen) => seen,
            Err(error) => {
                return self.fail_cycle(
                    io,
                    PauseDiagnostic::other(PauseOtherReason::IoFailed),
                    error,
                    true,
                );
            }
        };
        if marker_seen {
            return self.fail_cycle(
                io,
                PauseDiagnostic::other(PauseOtherReason::ProtectedMarkerObserved),
                "protected marker preceded attachment",
                false,
            );
        }
        // One return can write several records, but only one thread writes them.
        let one_thread = self
            .pending_records
            .iter()
            .all(|record| record.pid_tgid == winner_record.pid_tgid);
        let outcome = match io.apply_batch(
            std::mem::take(&mut self.pending_records),
            Some(deadline),
            true,
            true,
            &mut self.terminal_batch,
        ) {
            Ok(outcome) => outcome,
            Err(error) => {
                if let Some(diagnostic) = error.diagnostic {
                    self.set_diagnostic(diagnostic);
                }
                self.take_stop_candidate_seen(io);
                return self.fail_cycle(
                    io,
                    PauseDiagnostic::other(PauseOtherReason::FrozenApplyFailed),
                    error.to_string(),
                    false,
                );
            }
        };
        if let Some(diagnostic) = outcome.diagnostic {
            self.set_diagnostic(diagnostic);
        }
        if !outcome.required_complete {
            let engine_incomplete =
                outcome.diagnostic == Some(PauseDiagnostic::EngineIncompleteWithinDeadline);
            let cause = if engine_incomplete {
                PauseDiagnostic::EngineIncompleteWithinDeadline
            } else {
                PauseDiagnostic::other(PauseOtherReason::FrozenAttachmentsIncomplete)
            };
            return self.fail_cycle_inner(
                io,
                cause,
                "one or more frozen required attachments failed",
                false,
                engine_incomplete,
            );
        }
        if let Err(error) = io.wait_one_ms() {
            return self.fail_cycle(
                io,
                PauseDiagnostic::other(PauseOtherReason::IoFailed),
                error,
                true,
            );
        }
        match self.sample_stopped(io, deadline) {
            Ok(sample) => self.note_hold_sample(sample),
            Err(error) => return self.fail_cycle(io, error.cause(), error.message(), false),
        }
        let marker_seen = match io.marker_seen() {
            Ok(seen) => seen,
            Err(error) => {
                return self.fail_cycle(
                    io,
                    PauseDiagnostic::other(PauseOtherReason::IoFailed),
                    error,
                    true,
                );
            }
        };
        if marker_seen {
            return self.fail_cycle(
                io,
                PauseDiagnostic::other(PauseOtherReason::ProtectedMarkerObserved),
                "protected marker raced attachment",
                false,
            );
        }
        match self.timed_dequeue(io, Some(deadline)) {
            Ok(None) => {}
            Ok(Some(_)) => {
                return self.fail_cycle(
                    io,
                    PauseDiagnostic::other(PauseOtherReason::QueueNotEmptyBeforeResume),
                    "queue was not empty before resume",
                    false,
                );
            }
            Err(error) => {
                let lifecycle = error.lifecycle();
                let cause = error.cause();
                return self.fail_cycle(io, cause, error.message(), lifecycle);
            }
        }

        let providers = io.providers_known();
        if providers.adds_to(self.providers_seen) {
            self.providers_seen = providers;
            self.successors_left = MAX_SUCCESSORS_PER_ARM;
        }
        let wants_successor = self.successors_left > 0 && self.rearming_enabled;
        let renewed = self.unrenewed_left == 0;
        let renewals_spent = wants_successor && renewed && !self.renewed.may_prepare();
        let install_successor = wants_successor && one_thread && !renewals_spent;
        let mut successor_baseline = None;
        if install_successor {
            if let Err(error) = self.remove_and_account(io) {
                return self.fail_key(
                    io,
                    PauseDiagnostic::other(PauseOtherReason::KeyRemovalFailed),
                    error.to_string(),
                );
            }
            let armed_at = io.now_ns().ok();
            let outcome = match self.issue_key(io) {
                Ok(outcome) => outcome,
                Err(error) => {
                    return self.fail_key(
                        io,
                        PauseDiagnostic::other(PauseOtherReason::SuccessorArmFailed),
                        error,
                    );
                }
            };
            // The key is out: from here a win is the successor's.
            self.epoch.successor_installed = true;
            self.epoch.successor_unresolved = true;
            // The child is proven stopped, so no hook of it can win here.
            match outcome {
                ArmOutcome::Armed => {}
                ArmOutcome::WonByHook | ArmOutcome::Absent => {
                    return self.fail_key(
                        io,
                        PauseDiagnostic::other(PauseOtherReason::SuccessorConsumedEarly),
                        "successor was consumed before prior resume",
                    );
                }
                ArmOutcome::Unknown(cause) => {
                    return self.fail_key(
                        io,
                        PauseDiagnostic::other(PauseOtherReason::SuccessorArmUnknown),
                        cause,
                    );
                }
            }
            self.armed_at_ns = armed_at;
            successor_baseline = match io.ring_loss() {
                Ok(loss) => Some(loss),
                Err(error) => {
                    return self.fail_cycle(
                        io,
                        PauseDiagnostic::other(PauseOtherReason::RingLossUnreadable),
                        error,
                        true,
                    );
                }
            };
            self.successors_left -= 1;
            self.unrenewed_left = self.unrenewed_left.saturating_sub(1);
            if let Err(error) = io.wait_one_ms() {
                return self.fail_cycle(
                    io,
                    PauseDiagnostic::other(PauseOtherReason::IoFailed),
                    error,
                    true,
                );
            }
            match self.sample_stopped(io, deadline) {
                Ok(sample) => self.note_hold_sample(sample),
                Err(error) => return self.fail_cycle(io, error.cause(), error.message(), false),
            }
            match io.marker_seen() {
                Ok(false) => {}
                Ok(true) => {
                    return self.fail_cycle(
                        io,
                        PauseDiagnostic::other(PauseOtherReason::ProtectedMarkerObserved),
                        "marker raced successor pre-arm",
                        false,
                    );
                }
                Err(error) => {
                    return self.fail_cycle(
                        io,
                        PauseDiagnostic::other(PauseOtherReason::IoFailed),
                        error,
                        true,
                    );
                }
            }
            match self.timed_dequeue(io, Some(deadline)) {
                Ok(None) => {}
                Ok(Some(_)) => {
                    return self.fail_key(
                        io,
                        PauseDiagnostic::other(PauseOtherReason::SuccessorConsumedEarly),
                        "successor was consumed before prior resume",
                    );
                }
                Err(error) => {
                    let lifecycle = error.lifecycle();
                    let cause = error.cause();
                    return self.fail_cycle(io, cause, error.message(), lifecycle);
                }
            }
        } else if let Err(error) = self.remove_and_account(io) {
            return self.fail_key(
                io,
                PauseDiagnostic::other(PauseOtherReason::KeyRemovalFailed),
                error.to_string(),
            );
        }

        if let Err(error) = hold_until_the_attach_tick_passes(io, deadline) {
            return self.fail_cycle(
                io,
                PauseDiagnostic::other(PauseOtherReason::IoFailed),
                error,
                true,
            );
        }
        match io.cancelled() {
            Ok(false) => {}
            Ok(true) => {
                return self.fail_cycle(
                    io,
                    PauseDiagnostic::other(PauseOtherReason::Cancelled),
                    "pause coordination cancelled",
                    true,
                );
            }
            Err(error) => {
                return self.fail_cycle(
                    io,
                    PauseDiagnostic::other(PauseOtherReason::IoFailed),
                    error,
                    true,
                );
            }
        }
        if let Err(error) = self.check_ring_loss(io) {
            return self.fail_cycle(io, error.cause(), error.message(), false);
        }
        if let Err(error) = io.resume(&AUTHORITY) {
            return self.fail_cycle(
                io,
                PauseDiagnostic::other(PauseOtherReason::ResumeFailed),
                error,
                true,
            );
        }
        self.epoch.resume_succeeded = true;
        self.epoch.held = false;
        // The first completing resume freezes the from-start hold: the
        // child runs past here, so later cycles start a new interval.
        self.hold_frozen = true;
        if install_successor {
            self.epoch = PauseEpoch {
                successor_installed: true,
                successor_unresolved: true,
                resume_succeeded: true,
                ..PauseEpoch::default()
            };
        }
        match self.observe_resumed(io, deadline, install_successor) {
            Ok(()) => {}
            Err(ResumeFault::Key(error)) => {
                return self.fail_key(io, error.cause(), error.message());
            }
            // The child could not be seen to run again. Under `auto` that
            // costs this stop and not the recording: wake the child once
            // more, go on without the pause and report it. A wake that fails
            // still ends the capture, so that no thread stays stopped.
            Err(ResumeFault::Other(error)) if self.policy == PausePolicy::Auto => {
                self.release_owed = true;
                return self.fail_cycle(io, error.cause(), error.message(), false);
            }
            Err(ResumeFault::Other(error)) => {
                return self.fail_cycle(io, error.cause(), error.message(), true);
            }
        }
        if self.renewed.is_current()
            && let Ok(now) = io.now_ns()
        {
            self.renewed
                .settle(now.saturating_sub(winner_record.hook_ts_ns));
        }
        self.renewed.prepare(install_successor && renewed);
        // The other threads' records say that the child was not held at their
        // hooks, and no next stop is prepared: the pause held in part.
        if wants_successor && !one_thread {
            self.counters.partial = self.counters.partial.saturating_add(1);
        } else {
            self.counters.confirmed = self.counters.confirmed.saturating_add(1);
        }
        self.consecutive_engine_incomplete = 0;
        self.attempt_open = false;
        self.active_deadline = None;
        self.failure_deadline = None;
        self.failure_items = 0;
        self.armed = install_successor;
        if !install_successor {
            self.may_be_stopped = false;
            self.epoch = PauseEpoch::default();
            // The chain ends here: the child runs unpaused until the next
            // frame re-arms. A provider whose table is still unpublished may
            // be called before its probes attach, and that is said, not
            // silently absorbed. A child that used up the renewals goes on
            // showing new tables, so the same holds for it.
            if renewals_spent || io.publication_pending() {
                io.note_unpaused_publication();
            }
        } else {
            self.ring_loss_baseline = successor_baseline
                .expect("an installed successor froze its stopped ring-loss baseline");
        }
        debug_assert!(self.counters.valid());
        Ok(())
    }

    /// Nested revalidation transfers a generation-validated item directly;
    /// unlike `timed_dequeue`, it has not crossed the coordinator sink yet.
    pub(super) fn service_deferred(
        &mut self,
        io: &mut impl PauseIo,
        received: TimedItem,
    ) -> Result<(), PauseError> {
        if let DiscoveryItem::Record(record) = received.item {
            self.pending_records.push(record);
        }
        self.service_received(io, received)
    }

    /// A record the live arm cannot have produced. The producer reads its
    /// causal timestamp *after* the exchange that would have stopped the child,
    /// so nothing older than this arm ever won it: it is an ordinary record
    /// left in the ring from before the arm — every hook that fired between
    /// epochs made one, carrying the same zero helper result an accepted stop
    /// has. It is neither this epoch's winner nor a stop candidate. Without a
    /// recorded arm clock nothing is excluded, so the loud reading stands.
    pub(super) fn predates_arm(&self, record: &DiscoveryRecord) -> bool {
        self.armed
            && self
                .armed_at_ns
                .is_some_and(|armed_at| record.hook_ts_ns < armed_at)
    }

    /// Applies records this coordinator did not own. A bounded deadline is used
    /// while servicing a proven handoff; ordinary/unarmed application is
    /// unbounded and cannot attribute the record to this pause owner.
    pub(super) fn apply_unowned(
        &mut self,
        io: &mut impl PauseIo,
        deadline: Option<u64>,
    ) -> Result<(), PauseError> {
        if deadline.is_none() && !self.attempt_open {
            self.failure_deadline = None;
        }
        match io.apply_batch(
            std::mem::take(&mut self.pending_records),
            deadline,
            true,
            false,
            &mut self.terminal_batch,
        ) {
            Ok(outcome) => {
                if let Some(diagnostic) = outcome.diagnostic {
                    self.set_diagnostic(diagnostic);
                }
                Ok(())
            }
            Err(error) => {
                if let Some(diagnostic) = error.diagnostic {
                    self.set_diagnostic(diagnostic);
                }
                Err(Self::policy_error(self.policy, error.to_string(), false))
            }
        }
    }

    /// A bounded unowned apply whose failure ends this cycle. On error it
    /// opens the attempt, so the partial closes one, and keeps the category
    /// the failed apply recorded, which opening the attempt would otherwise
    /// clear as a leftover. A category left from before is set aside for the
    /// apply and restored only when it succeeds, as without this wrapper.
    pub(super) fn apply_unowned_opening_on_error(
        &mut self,
        io: &mut impl PauseIo,
        deadline: u64,
    ) -> Result<(), PauseError> {
        let leftover = if self.attempt_open {
            None
        } else {
            self.pending_diagnostic.take()
        };
        let result = self.apply_unowned(io, Some(deadline));
        if result.is_err() {
            let recorded = self.pending_diagnostic.take();
            self.begin_attempt();
            self.pending_diagnostic = recorded;
        } else if leftover.is_some() {
            self.pending_diagnostic = leftover;
        }
        result
    }

    pub(super) fn check_ring_loss(&mut self, io: &mut impl PauseIo) -> Result<(), RingLossError> {
        let loss = io.ring_loss().map_err(RingLossError::Unreadable)?;
        if loss > self.ring_loss_baseline {
            Err(RingLossError::LossObserved)
        } else {
            Ok(())
        }
    }
}
