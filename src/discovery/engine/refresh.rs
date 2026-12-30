//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine.rs

use super::*;

mod candidate_reuse;
mod ended_in_tick;
mod inventory_refresh;
mod requests;
mod staged_retry;
mod tick_arming;
mod tick_stages;

/// Consecutive drops that keep serviced requests queued for retry
/// before a further drop completes them: two retries cover transient
/// faults, then the capture degrades instead of stalling.
pub(super) const DROPPED_PASS_RETAIN_LIMIT: u64 = 2;

/// The live-loss row for a consumed refresh request refused at a full
/// queue that no later pass can service (v0.7.1 wording, run-path R2).
pub(super) const REFRESH_QUEUE_DROPPED_REASON: &str =
    "refresh requests exceeded the bounded pending queue; excess requests were dropped";

#[derive(Clone, Copy)]
pub(super) enum InventoryDiagnosticPass {
    First,
    Final,
}

#[cfg(feature = "h6-reexec-diagnostic")]
impl InventoryDiagnosticPass {
    pub(super) fn candidate_phase(self) -> DiagnosticPhase {
        match self {
            Self::First => DiagnosticPhase::CandidateFirst,
            Self::Final => DiagnosticPhase::CandidateFinal,
        }
    }

    pub(super) fn admission_phase(self) -> DiagnosticPhase {
        match self {
            Self::First => DiagnosticPhase::AdmissionFirst,
            Self::Final => DiagnosticPhase::AdmissionFinal,
        }
    }
}

pub(super) fn inventory_candidate_observed<T>(
    _session: &dyn EngineSession,
    _pass: InventoryDiagnosticPass,
    _counts: impl FnOnce() -> [Option<u64>; 4],
    operation: impl FnOnce() -> Result<T>,
) -> Result<T> {
    crate::attach::reexec_diagnostic::evaluate!(
        _session,
        _pass.candidate_phase(),
        _counts(),
        operation,
        |result: &Result<T>| {
            if result.is_ok() {
                DiagnosticOutcome::Ok
            } else {
                DiagnosticOutcome::Error
            }
        }
    )
}

pub(super) fn inventory_admission_observed(
    _session: &dyn EngineSession,
    _pass: InventoryDiagnosticPass,
    _counts: impl FnOnce() -> [Option<u64>; 4],
    operation: impl FnOnce() -> CandidateAdmission,
) -> CandidateAdmission {
    crate::attach::reexec_diagnostic::evaluate!(
        _session,
        _pass.admission_phase(),
        _counts(),
        operation,
        |result: &CandidateAdmission| {
            if result.refuses_candidate() {
                DiagnosticOutcome::Refused
            } else {
                DiagnosticOutcome::Ok
            }
        }
    )
}

pub(super) const STALE_VIEW_REASON: &str = "accepted process generation changed during attach preparation; its discovery claims were removed";

/// Whether two inventory scan rounds produced identical candidate
/// inputs: same views in the same order, equal scanned modules, and pin
/// sets with identical identity content (scan-local pin ids aside).
pub(super) fn refreshed_scans_equal(
    first: &[(ProcessViewId, Vec<ScannedModule>, PinnedObjects)],
    second: &[(ProcessViewId, Vec<ScannedModule>, PinnedObjects)],
) -> bool {
    first.len() == second.len()
        && first.iter().zip(second).all(
            |(
                (first_view, first_modules, first_pins),
                (second_view, second_modules, second_pins),
            )| {
                first_view == second_view
                    && first_modules == second_modules
                    && first_pins.same_pin_content(second_pins)
            },
        )
}

pub(super) fn completed_retirement_intent(
    removed: &BTreeSet<ProcessViewId>,
    context_views: &BTreeSet<ProcessViewId>,
    failed: &BTreeSet<ProcessViewId>,
) -> BTreeSet<ProcessViewId> {
    removed
        .union(context_views)
        .filter(|view| !failed.contains(view))
        .copied()
        .collect()
}

pub(super) fn inventory_retirement_cause(
    original_current: bool,
    membership_authoritative: bool,
    still_in_scope: bool,
    refresh_requested: bool,
) -> Option<(RetirementCause, bool)> {
    if membership_authoritative && !still_in_scope {
        Some((RetirementCause::ExpectedRemoval, true))
    } else if !original_current {
        Some((RetirementCause::GenerationLost, false))
    } else if refresh_requested {
        Some((RetirementCause::ExecRefresh, false))
    } else {
        None
    }
}

impl Engine {
    /// One inventory tick. Every process view the tick opens waits in
    /// `new_views` until an accepted candidate moves it into `self.views`,
    /// and the tick has many earlier ways out: preflight refusals, stale
    /// generations, queued retirements, a refused apply, and every `?`.
    /// Whatever is still waiting when the tick returns was never admitted;
    /// it is settled here, once, whichever exit was taken (U-11).
    #[allow(clippy::too_many_arguments)]
    pub(in crate::discovery::engine) fn refresh_inventory(
        &mut self,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        records: &mut Vec<QueuedDiscoveryRecord>,
        pending_views: &mut PendingViewRetirements,
        collect: &mut DiscoveryCollector<'_>,
        closure: &mut PauseClosure,
        tick_now: &mut TickClock<'_>,
    ) -> Result<bool> {
        if self.module_only_active() {
            // Module-only runs no scope walk and admits no newcomers by
            // enumeration; discovery records are drained and dropped by
            // the batch gate, and this tick is their second line. Listed
            // files without hooks are asked again every pass (R19).
            return self.retry_unhooked_staged_files(session, additions_allowed, pending_views);
        }
        // Before the walk may be left out: a rewritten file needs no walk.
        self.read_rewritten_files(session, pending_views, crate::attach::monotonic_ns());
        let staged_changed =
            self.retry_unhooked_staged_files(session, additions_allowed, pending_views)?;
        self.read_waiting_copies(crate::attach::monotonic_ns());
        self.read_learned_tables(crate::attach::monotonic_ns());
        // Waiting requests need the walk now: the next records may bring more
        // than their queue has room for.
        if self.tick.leaves_the_scope_walk_to_the_last_part() && self.refresh_queue.is_empty() {
            return Ok(false);
        }
        #[cfg(feature = "h6-reexec-diagnostic")]
        let diagnostic_span = session.reexec_diagnostic().filter(|d| d.active()).map(|d| {
            d.begin(
                DiagnosticPhase::Refresh,
                [
                    Some(self.refresh_queue.len() as u64),
                    Some(self.view_table.exec_rearm_views().len() as u64),
                    None,
                    None,
                ],
            )
        });
        let mut new_views = Vec::new();
        self.newcomer.begin_pass();
        // One shared teardown-deferral budget for this tick: at most 1 s of
        // teardown waiting in total across every scan the tick runs.
        self.begin_teardown_pass();
        // Fix7: the handle baseline for the end-of-tick
        // release observation — only while a handles-deferred retry
        // pends, so idle ticks pay one `is_empty` for the whole round.
        let handle_baseline = if !self.handles.has_deferred() {
            None
        } else {
            self.handles.prune_closed();
            Some((self.handles.table().len(), self.view_table.views().len()))
        };
        self.tick.begin();
        let mut export_incomplete = BTreeSet::new();
        let mut tail_settled = false;
        let whole = self
            .stage_timings
            .begin_whole(crate::attach::monotonic_ns());
        let result = self.refresh_inventory_inner(
            session,
            additions_allowed,
            records,
            pending_views,
            collect,
            closure,
            &mut new_views,
            tick_now,
            &mut export_incomplete,
            &mut tail_settled,
        );
        self.stage_timings
            .end_whole(whole, crate::attach::monotonic_ns());
        // The sole stride export retry, once per exit the tail did not settle.
        if !tail_settled {
            self.request_stride_skipped_exports(*additions_allowed, &export_incomplete);
        }
        self.tick.end();
        self.scheduler.end_deep_scan_tick(tick_now());
        self.release_unadmitted_views(new_views);
        // Fix7: a release observed while a retry pends owes
        // the next round immediately — after the unadmitted drops, so
        // their freed pins count as the release they are.
        if let Some((held_before, views_before)) = handle_baseline {
            self.note_tick_handle_release(held_before, views_before);
        }
        #[cfg(feature = "h6-reexec-diagnostic")]
        if let Some(span) = diagnostic_span {
            span.finish_result(&result);
        }
        // The learned-staging latch clears only where a candidate was
        // accepted (`apply_candidate`), never on an early `Ok` (pending
        // global retirement, idle or dropped tick).
        result.map(|changed| changed || staged_changed)
    }
}
