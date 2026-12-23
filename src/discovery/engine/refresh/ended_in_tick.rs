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
        candidate: &mut LiveCandidate,
        removed: &BTreeSet<ProcessViewId>,
        new_views: &[InventoryNewView],
        declined: &BTreeSet<ProcessViewId>,
        failed_refresh_pids: &mut BTreeSet<u32>,
    ) -> CandidateAdmission {
        let start = crate::attach::monotonic_ns();
        let newcomers: Vec<_> = new_views.iter().map(|(view, _, _)| view).collect();
        failed_refresh_pids.extend(self.leave_changed_files_out(session, candidate, &newcomers));
        let candidate = &*candidate;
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

    /// Whether a newcomer that ended gave the candidate rows, so that only a
    /// new build gets them out. Never in a capture that names one process.
    pub(in crate::discovery::engine) fn an_ended_newcomer_brought_rows(
        &self,
        candidate: &LiveCandidate,
        admission: &CandidateAdmission,
        extra_views: &[&ProcessView],
    ) -> bool {
        !matches!(self.inputs.scope(), Scope::Pid(_))
            && extra_views.iter().any(|view| {
                let mut rows = candidate.modules.iter();
                admission.stale_views.contains(&view.id())
                    && rows.any(|module| module.scanned.view == view.id())
                    && view.original_exited() == Ok(true)
            })
    }

    /// The processes, other than `subject`, that are proven to have ended and
    /// that no tick has retired yet. A plan that is built for `subject` keeps
    /// what they own: without that it would also remove their hooks, and the
    /// removal would put off what `subject` reported. Empty in a capture that
    /// names one process.
    pub(in crate::discovery::engine) fn others_ended(
        &self,
        subject: ProcessViewId,
    ) -> BTreeSet<ProcessViewId> {
        if matches!(self.inputs.scope(), Scope::Pid(_)) {
            return BTreeSet::new();
        }
        self.view_table
            .views()
            .iter()
            .filter(|view| {
                view.id() != subject && !view.still_the_same() && view.original_exited() == Ok(true)
            })
            .map(ProcessView::id)
            .collect()
    }

    /// The apply of something that a call of `subject` reported was put off
    /// until other hooks are removed. The report is used up, so the process is
    /// read again, and when hooks were missing (`brought`) a row says so: what
    /// only the call knew is not found by reading.
    pub(in crate::discovery::engine) fn name_put_off_report(
        &mut self,
        outcome: &ApplyOutcome,
        brought: bool,
        subject: ProcessViewId,
    ) {
        if outcome.disposition != ApplyDisposition::Deferred {
            return;
        }
        let mut views = self.view_table.views().iter();
        if let Some(pid) = views
            .find(|view| view.id() == subject)
            .map(ProcessView::pid)
        {
            self.request_refresh(pid, crate::attach::monotonic_ns());
        }
        if brought {
            self.mark_live_loss(
                "live discovery attach",
                "functions that a call reported were not hooked, because other hooks were being removed at that moment; calls to them may be missing",
            );
        }
    }

    /// Leaves the processes that ended out of a candidate that is about to be
    /// applied: nothing new is attached for them. A retained one keeps its
    /// rows until a tick retires it. A newcomer without a provider is not
    /// published (returned), so the tick asks for it again and settles it as
    /// ended. What stays stale refuses the candidate: `subject`, the process
    /// it was built for, and every process that changed without a proven end.
    /// So does every change in a capture that names one process.
    pub(in crate::discovery::engine) fn leave_ended_out(
        &mut self,
        candidate: &mut LiveCandidate,
        admission: &mut CandidateAdmission,
        subject: Option<ProcessViewId>,
        extra_views: &[&ProcessView],
    ) -> BTreeSet<ProcessViewId> {
        if admission.stale_views.is_empty() || matches!(self.inputs.scope(), Scope::Pid(_)) {
            return BTreeSet::new();
        }
        let ended = |view: &ProcessView| {
            Some(view.id()) != subject
                && admission.stale_views.contains(&view.id())
                && view.original_exited() == Ok(true)
        };
        let mut left: BTreeSet<_> = self
            .view_table
            .views()
            .iter()
            .filter(|view| ended(view))
            .map(ProcessView::id)
            .collect();
        let newcomers: BTreeSet<_> = extra_views
            .iter()
            .filter(|view| ended(view))
            .map(|view| view.id())
            .filter(|view| {
                let mut rows = candidate.modules.iter();
                rows.all(|module| module.scanned.view != *view)
            })
            .collect();
        let targets =
            |candidate: &LiveCandidate| candidate.delta.new.len() + candidate.delta.replace.len();
        let before = targets(candidate);
        self.withhold_declined_retry_targets(candidate, &left);
        if targets(candidate) < before {
            self.mark_live_loss(
                "live inventory generation",
                "an exact retained or newly opened process generation changed during inventory preflight",
            );
        }
        left.extend(&newcomers);
        candidate.views.retain(|view| !left.contains(view));
        admission.stale_views.retain(|view| !left.contains(view));
        newcomers
    }
}
