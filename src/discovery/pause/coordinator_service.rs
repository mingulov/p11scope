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
