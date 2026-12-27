//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! How long a step that makes no progress may go on: the Audited stall
//! bounds of the running commit and the Finish, and the unpaid void retry.

use super::*;

owned_state! {
    #[derive(Default)]
    pub(super) struct ProgressWatch {
        /// Consecutive no-progress Audited polls inside this Finish: a
        /// diagnostic count for the gap text and the recorded trip. Any
        /// spending, publication or running visit resets it; the
        /// wall-time bound (not the count) trips the refusal.
        finish_polls: u32,
        /// Wall-clock start of the current consecutive no-progress Audited
        /// stall, if any. Shared by the finish and running bounds: any
        /// spending or publication clears it, and a mode flip restarts
        /// it; the wall-time bound trips when the stall reaches it.
        stalled_since: Option<Instant>,
        /// The recorded Audited no-progress trip, if the wall-time bound
        /// fired. Set once per Finish, never cleared: the trip latches the
        /// disposition and the lane is held past it.
        finish_trip: Option<FinishNoProgressTrip>,
        /// Consecutive no-progress Audited polls on the running commit
        /// path: a diagnostic count for the gap text and the recorded
        /// trip. Any spending, publication or finish visit resets it;
        /// the wall-time bound (not the count) trips the refusal.
        audit_polls: u32,
        /// The recorded running-commit Audited no-progress trip, if the
        /// wall-time bound fired. Set once per demand, never cleared:
        /// the trip latches the disposition and the lane is held past it.
        audit_trip: Option<FinishNoProgressTrip>,
        /// The last completed watchdog barrier decision for the stalled
        /// frame, if its scan finished: reused while the same frame and
        /// frontier stand, so a scan that consumed its whole reserve
        /// still leaves the next tick's reserve to the park.
        barrier_decision: Option<WatchdogBarrierDecision>,
        /// Consecutive running Idle ticks that yielded on an ingest-break
        /// void the semantic pool could not pay for (reset when one applies).
        unpaid_void_yields: u32,
        /// The last Audited try did not publish: the look it may have asked
        /// for comes before the next one.
        look_turn: bool,
    }
}

impl ProgressWatch {
    /// The Audited step spent, published or parked: no stall stands.
    pub(super) fn progressed(&mut self) {
        self.finish_polls = 0;
        self.audit_polls = 0;
        self.stalled_since = None;
    }

    /// The try did not publish: next is the look, if one was asked for.
    pub(super) fn give_look_turn(&mut self) {
        self.look_turn = true;
    }

    /// Whether it is the look's turn, which this call uses up.
    pub(super) fn take_look_turn(&mut self) -> bool {
        std::mem::take(&mut self.look_turn)
    }

    /// Count one Finish poll without progress and return how long the
    /// stall has lasted. A running stall before it does not count.
    pub(super) fn count_finish_stall(&mut self) -> Duration {
        if self.audit_polls > 0 {
            self.stalled_since = None;
        }
        self.audit_polls = 0;
        self.finish_polls = self.finish_polls.saturating_add(1);
        let now = crate::clock::now();
        let since = *self.stalled_since.get_or_insert(now);
        now.duration_since(since)
    }

    /// The same for one running commit poll.
    pub(super) fn count_audit_stall(&mut self) -> Duration {
        if self.finish_polls > 0 {
            self.stalled_since = None;
        }
        self.finish_polls = 0;
        self.audit_polls = self.audit_polls.saturating_add(1);
        let now = crate::clock::now();
        let since = *self.stalled_since.get_or_insert(now);
        now.duration_since(since)
    }

    /// Record the Finish trip and return the polls it counted.
    pub(super) fn trip_finish(&mut self, stalled: Duration) -> u32 {
        let polls = self.finish_polls;
        self.finish_trip = Some(FinishNoProgressTrip { polls, stalled });
        polls
    }

    /// Record the running trip and return the polls it counted.
    pub(super) fn trip_audit(&mut self, stalled: Duration) -> u32 {
        let polls = self.audit_polls;
        self.audit_trip = Some(FinishNoProgressTrip { polls, stalled });
        polls
    }

    pub(super) fn finish_trip(&self) -> Option<FinishNoProgressTrip> {
        self.finish_trip
    }

    pub(super) fn audit_trip(&self) -> Option<FinishNoProgressTrip> {
        self.audit_trip
    }

    /// The retained barrier decision for this frame and frontier.
    pub(super) fn barrier_for(
        &self,
        identity: RawQuantumIdentity,
        frontier: ConsumptionOrdinal,
    ) -> Option<bool> {
        self.barrier_decision
            .as_ref()
            .and_then(|decision| decision.matches(identity, frontier))
    }

    pub(super) fn retain_barrier(&mut self, decision: WatchdogBarrierDecision) {
        self.barrier_decision = Some(decision);
    }

    /// Whether an unpaid void may wait another tick.
    pub(super) fn may_wait_for_void(&self) -> bool {
        self.unpaid_void_yields < MAX_UNPAID_VOID_YIELDS
    }

    pub(super) fn note_unpaid_void_yield(&mut self) {
        self.unpaid_void_yields += 1;
    }

    /// The pool paid for a void.
    pub(super) fn note_void_paid(&mut self) {
        self.unpaid_void_yields = 0;
    }

    /// A re-arm consumed the stuck frame the running trip named, so a
    /// later stop must not report that trip again. (A Finish trip never
    /// reaches a re-arm: the shape gate refuses it.)
    pub(super) fn restart_after_rearm(&mut self) {
        self.progressed();
        self.audit_trip = None;
        self.unpaid_void_yields = 0;
    }

    #[cfg(test)]
    pub(super) fn set_stalled_since_for_test(&mut self, since: Option<Instant>) {
        self.stalled_since = since;
    }

    #[cfg(test)]
    pub(super) fn pose_finish_trip_for_test(&mut self, trip: FinishNoProgressTrip) {
        self.finish_trip = Some(trip);
    }

    #[cfg(test)]
    pub(super) fn pose_audit_trip_for_test(&mut self, trip: FinishNoProgressTrip) {
        self.audit_trip = Some(trip);
    }
}
