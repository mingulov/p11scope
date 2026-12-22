//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/refresh.rs
//! Processes that end while a tick prepares its plan.

use super::*;

/// What a tick has to do after it left ended processes out.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::discovery::engine) enum LeftOut {
    /// The candidate named nothing of them but their views.
    Clean,
    /// The candidate still holds their providers: build it again.
    Rebuild,
}

impl Engine {
    /// Judges one candidate of the tick against the processes it needs.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::discovery::engine) fn preflight_tick_candidate(
        &mut self,
        session: &dyn EngineSession,
        pass: InventoryDiagnosticPass,
        candidate: &LiveCandidate,
        removed: &BTreeSet<ProcessViewId>,
        new_views: &[InventoryNewView],
        declined: &BTreeSet<ProcessViewId>,
    ) -> CandidateAdmission {
        let start = crate::attach::monotonic_ns();
        let admission = inventory_admission_observed(
            session,
            pass,
            || {
                [
                    Some(candidate.delta.new.len() as u64),
                    Some(candidate.delta.replace.len() as u64),
                    Some(candidate.views.len() as u64),
                    None,
                ]
            },
            || self.inventory_candidate_admission(session, candidate, removed, new_views, declined),
        );
        self.stage_timings.span(
            crate::timing::StageKind::Attach,
            "candidate_admission",
            start,
            crate::attach::monotonic_ns(),
        );
        admission
    }

    /// Leaves the processes that ended since the tick read them out of its
    /// candidate, so that the others are hooked in this tick. On a machine
    /// that always starts and ends processes a tick would otherwise never
    /// finish. `None` when the tick cannot go on: a retained process changed
    /// without ending, or the capture names one process.
    ///
    /// An ended newcomer is settled as before: counted, or named when a
    /// provider of it was missed. An ended retained process keeps its rows for
    /// this tick; it joins `ended`, and the next tick retires it.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::discovery::engine) fn leave_out_ended(
        &mut self,
        admission: &mut CandidateAdmission,
        candidate: &mut LiveCandidate,
        new_views: &mut Vec<InventoryNewView>,
        new_view_pids: &mut BTreeSet<u32>,
        refreshed_scans: &mut Vec<InventoryScan>,
        refreshed_ok: &mut BTreeSet<ProcessViewId>,
        ended: &mut BTreeSet<ProcessViewId>,
        failed_refresh_pids: &mut BTreeSet<u32>,
        lost_reason: &str,
    ) -> Option<LeftOut> {
        if matches!(self.inputs.scope(), Scope::Pid(_)) {
            return None;
        }
        let retained: BTreeSet<_> = self
            .view_table
            .views()
            .iter()
            .map(ProcessView::id)
            .filter(|view| admission.stale_views.contains(view))
            .collect();
        if self.retained_generation_lost(&retained) {
            return None;
        }
        if self.inventory_preflight_lost_generation(
            &retained,
            &admission.stale_views,
            new_views,
            candidate,
        ) {
            self.mark_live_loss("live inventory generation", lost_reason);
        }
        let mut left = LeftOut::Clean;
        let (gone, living): (Vec<_>, Vec<_>) = std::mem::take(new_views)
            .into_iter()
            .partition(|(view, _, _)| admission.stale_views.contains(&view.id()));
        *new_views = living;
        for (view, modules, pins) in gone {
            if !modules.is_empty() || pins.pinned().next().is_some() {
                left = LeftOut::Rebuild;
            }
            new_view_pids.remove(&view.pid());
            self.request_refresh(view.pid(), crate::attach::monotonic_ns());
            failed_refresh_pids.insert(view.pid());
            self.release_view_id(view.id());
        }
        if refreshed_scans
            .iter()
            .any(|(view, _, _)| retained.contains(view))
        {
            left = LeftOut::Rebuild;
        }
        refreshed_scans.retain(|(view, _, _)| !retained.contains(view));
        refreshed_ok.retain(|view| !retained.contains(view));
        ended.extend(retained);
        candidate
            .views
            .retain(|view| !admission.stale_views.contains(view));
        admission.stale_views.clear();
        if left == LeftOut::Rebuild {
            // The candidate that measured these providers is not the one that
            // attaches them.
            self.invalidate_causal_timing();
        }
        Some(left)
    }

    /// Leaves the other processes that ended out of a candidate that only arms
    /// one process's loader. They keep their rows until a tick retires them,
    /// and nothing new is attached for them. One of them would otherwise refuse
    /// every arm until then. A capture that names one process keeps that rule.
    pub(in crate::discovery::engine) fn leave_ended_out_of_arm(
        &mut self,
        candidate: &mut LiveCandidate,
        armed: ProcessViewId,
    ) {
        if matches!(self.inputs.scope(), Scope::Pid(_)) {
            return;
        }
        let ended: BTreeSet<_> = self
            .view_table
            .views()
            .iter()
            .filter(|view| {
                view.id() != armed
                    && candidate.views.contains(&view.id())
                    && !view.still_the_same()
                    && view.original_exited() == Ok(true)
            })
            .map(ProcessView::id)
            .collect();
        candidate.views.retain(|view| !ended.contains(view));
        self.withhold_declined_retry_targets(candidate, &ended);
    }
}
