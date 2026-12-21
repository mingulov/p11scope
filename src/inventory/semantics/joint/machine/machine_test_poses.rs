//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/semantics/joint/machine.rs

use super::*;

impl LiveJointMachine {
    /// Pose (or clear) an Audited stall: while posed, Audited polls
    /// skip the commit and report Pending without spending, as a live
    /// no-progress poll would. The pose covers running polls too (the
    /// finish twin only poses around finish polls, so it is unaffected).
    #[cfg(test)]
    pub(crate) fn pose_no_progress_poll_for_test(&mut self, on: bool) {
        self.pose_no_progress_poll = on;
    }

    /// Pose (or clear) an expired pre-grant extension bound: while
    /// posed, the Collecting arm closes as if the wall-time bound
    /// expired, so the bound twin never waits it out.
    #[cfg(test)]
    pub(crate) fn pose_pregrant_close_timeout_for_test(&mut self, on: bool) {
        self.pose_pregrant_close_timeout = on;
    }

    /// Set (or clear) the Collecting quantum's first-poll stamp, so
    /// the twin can exercise the real wall-time comparison without
    /// waiting it out. Panics outside Collecting: the bound is read
    /// only there, and a silent no-op would fake the timeout.
    #[cfg(test)]
    pub(crate) fn set_pregrant_first_poll_for_test(&mut self, since: Option<Instant>) {
        let Some(Phase::Collecting(original)) = self.phase.as_mut() else {
            panic!("the pre-grant bound is read only in Collecting");
        };
        original.pregrant_first_poll = since;
    }

    /// Backdate (or clear) the current stall-clock start, so the twin
    /// can pose a stall of any wall-time age without waiting it out.
    #[cfg(test)]
    pub(crate) fn set_finish_no_progress_since_for_test(&mut self, since: Option<Instant>) {
        self.finish_no_progress_since = since;
    }

    /// Pose (or clear) the boot clock the running re-arm window
    /// reads, so the twin can age re-arms past the window without
    /// waiting it out. Production never sets this.
    #[cfg(test)]
    pub(crate) fn set_rearm_clock_for_test(&mut self, now: Option<u64>) {
        self.posed_rearm_now = now.map(Some);
    }

    /// Pose a failed boot-clock read for the running re-arm window
    /// (twins only): `rearm_now` then reports the failure exactly as
    /// a failed production read would.
    #[cfg(test)]
    pub(crate) fn fail_rearm_clock_for_test(&mut self) {
        self.posed_rearm_now = Some(None);
    }

    /// Boot clock for the running re-arm window, in nanoseconds: the
    /// posed test clock when set, else `CLOCK_BOOTTIME`, which keeps
    /// ticking across a suspend. `None` exactly when the clock read
    /// fails; the gate then fails closed.
    pub(crate) fn rearm_now(&self) -> Option<u64> {
        #[cfg(test)]
        if let Some(posed) = self.posed_rearm_now {
            return posed;
        }
        crate::discovery::pause::boot_ns()
    }

    /// Drop the re-arm stamps older than [`RUNNING_REARM_WINDOW`], so
    /// only the current rate counts against the bound.
    pub(super) fn prune_rearm_window(&mut self, now: u64) {
        for slot in &mut self.rearm_window {
            if slot.is_some_and(|stamp| {
                Duration::from_nanos(now.saturating_sub(stamp)) >= RUNNING_REARM_WINDOW
            }) {
                *slot = None;
            }
        }
    }

    /// The recorded Audited no-progress trip, if the wall-time bound fired.
    #[cfg(test)]
    pub(crate) fn finish_no_progress_trip_for_test(&self) -> Option<FinishNoProgressTrip> {
        self.finish_no_progress_trip
    }

    /// The recorded running-commit Audited no-progress trip, if fired.
    #[cfg(test)]
    pub(crate) fn audit_no_progress_trip_for_test(&self) -> Option<FinishNoProgressTrip> {
        self.audit_no_progress_trip
    }

    /// Running quanta abandoned and re-armed past (the stop gap's count).
    #[cfg(test)]
    pub(crate) fn running_rearms_for_test(&self) -> u32 {
        self.running_rearms
    }

    /// Diagnostic-only birth-funnel drops: birth-bearing receipts in
    /// collected batches refused at the accumulator merge.
    pub(crate) fn birth_merge_refused(&self) -> u64 {
        self.birth_merge_refused
    }

    /// Count one merge-refused batch's birth-bearing receipts into
    /// the funnel. The refused batch is never retried, so this counts
    /// exactly once.
    pub(super) fn note_merge_refused_births(&mut self, original: &Collected) {
        let births = original
            .reports
            .as_ref()
            .and_then(|reports| reports.refused.as_ref())
            .map_or(0, |refused| {
                crate::semantic_capture::count_birth_receipts(refused.current_receipts())
            });
        self.birth_merge_refused = self.birth_merge_refused.saturating_add(births);
    }

    /// Why the last attempted running re-arm was refused (`None`
    /// when none was attempted or the last one succeeded).
    #[cfg(test)]
    pub(crate) fn rearm_refusal_for_test(&self) -> Option<RunningRearmRefusal> {
        self.rearm_refusal
    }

    /// Pose a begun finish on a latched machine: no production path
    /// latches with finish state set (running service refuses early
    /// with a finish, `begin_finish` refuses when latched), so the
    /// finish twin poses the re-arm denial directly.
    #[cfg(test)]
    pub(crate) fn pose_finish_for_test(&mut self) {
        self.finish = Some(FinishControl {
            q: None,
            q_storage: None,
            discovery: FinishDiscovery::Pending,
        });
    }

    /// Pose the latched quantum as a finish original: the realistic
    /// finish shape at Audited. Panics outside Audited.
    #[cfg(test)]
    pub(crate) fn pose_finish_original_for_test(&mut self) {
        let Some(Phase::Audited { identity, .. }) = self.phase.as_ref() else {
            panic!("the finish-original pose needs the latched Audited phase");
        };
        self.finish_original = Some(*identity);
    }

    /// Pose a finish no-progress trip on a latched machine (the twin
    /// for the finish-side wall-time bound).
    #[cfg(test)]
    pub(crate) fn pose_finish_no_progress_trip_for_test(&mut self) {
        self.finish_no_progress_trip = Some(FinishNoProgressTrip {
            polls: 1,
            stalled: Duration::from_secs(6),
        });
    }

    /// Pose a running audit no-progress trip on a latched machine (the
    /// twin for the running-side wall-time bound, mirroring the finish
    /// pose above).
    #[cfg(test)]
    pub(crate) fn pose_audit_no_progress_trip_for_test(&mut self) {
        self.audit_no_progress_trip = Some(FinishNoProgressTrip {
            polls: 1,
            stalled: Duration::from_secs(6),
        });
    }

    /// Pose a seal failure on the retained Audited frame (the stuck-
    /// consumer twin's stand-in for any production Retry-pin): the next
    /// delivery serves this failure instead of sealing. The posed
    /// failure carries no buffers, so it needs no storage lease.
    #[cfg(test)]
    pub(crate) fn pose_frame_failure_for_test(
        &mut self,
        failure: crate::semantics_objects::journal::SealFailure,
    ) {
        let Some(Phase::Audited { frame, .. }) = self.phase.as_mut() else {
            panic!("the frame-failure pose needs the Audited phase");
        };
        let Some(frame) = frame.as_mut() else {
            panic!("the frame-failure pose needs the retained frame");
        };
        frame.set_posed_failure_for_test(failure);
    }

    /// Consumer states of the retained Audited frame, if one stands:
    /// (feed id, state label, streak, parked) in cursor order. Empty
    /// when no frame stands.
    #[cfg(test)]
    pub(crate) fn frame_consumer_states_for_test(
        &self,
    ) -> Vec<(
        crate::discovery::caller_registry::instance_input::RegistryInstanceId,
        &'static str,
        u32,
        bool,
    )> {
        match self.phase.as_ref() {
            Some(Phase::Audited {
                frame: Some(frame), ..
            }) => frame.consumer_states_for_test(),
            _ => Vec::new(),
        }
    }

    /// Drive the retained Audited frame's park directly with a
    /// controlled budget (no watchdog clock): yields and resumes
    /// like the production park path. Panics without a frame.
    #[cfg(test)]
    pub(crate) fn park_for_test(
        &mut self,
        budget: &mut usize,
    ) -> crate::semantics_objects::journal::joint_audit::ParkProgress {
        let Some(Phase::Audited { frame, .. }) = self.phase.as_mut() else {
            panic!("the park probe needs the Audited phase");
        };
        let Some(frame) = frame.as_mut() else {
            panic!("the park probe needs the retained frame");
        };
        frame.park_stuck_consumers_bounded(budget)
    }

    /// The current transaction's Collected, across every phase that
    /// carries one (the same coverage as `h0_guard_trip_for_test`).
    #[cfg(test)]
    pub(super) fn collected_mut_for_test(&mut self) -> Option<&mut Collected> {
        match self.phase.as_mut()? {
            Phase::Collecting(value)
            | Phase::Binding(value)
            | Phase::AwaitH0(value)
            | Phase::Preparing(value)
            | Phase::PreparationAttempted(value)
            | Phase::FinishStopReady(value)
            | Phase::PreparingAdmissions(value)
            | Phase::Ingesting(value)
            | Phase::StagingNegative(value) => Some(value),
            Phase::PendingQ { original, .. }
            | Phase::FinishStopReport { original, .. }
            | Phase::BindingKeys { original, .. } => Some(original),
            _ => None,
        }
    }

    /// Pose (or clear) a stale guard-trip cause on the current
    /// transaction, so the twin can stage the cause the PendingQ path
    /// would leave behind without reaching that unreachable path.
    #[cfg(test)]
    pub(crate) fn pose_h0_guard_trip_for_test(&mut self, cause: Option<&'static str>) {
        self.collected_mut_for_test()
            .expect("a transaction Collected carries the guard cause")
            .h0_guard_trip = cause;
    }

    /// Drive one real `note_h0_merge` against the current transaction
    /// with chosen signals, so the twin can pin each reset site
    /// deterministically.
    #[cfg(test)]
    pub(crate) fn note_h0_merge_for_test(
        &mut self,
        before: Option<(usize, usize)>,
        has_pending_scans: bool,
        has_future_job: bool,
        has_hold: bool,
    ) -> bool {
        self.collected_mut_for_test()
            .expect("a transaction Collected carries the guard count")
            .note_h0_merge(before, has_pending_scans, has_future_job, has_hold)
    }
}
