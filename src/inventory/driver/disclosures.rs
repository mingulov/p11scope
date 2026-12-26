//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/driver.rs

use super::*;

impl ClassicDriver<'_> {
    /// A pass warning: stderr on the classic path; under the dashboard
    /// (which must never scribble beside its screen) the log tail, kept
    /// for stderr past the screen.
    pub(in crate::inventory) fn warn(&mut self, warning: &str) {
        Self::warn_recorded(&mut self.display, warning);
    }

    /// Once, after the first pass of a capture that goes on: the
    /// `--module` files that no process uses. A run of one pass says it
    /// in the summary alone.
    pub(in crate::inventory) fn say_unused_modules(&mut self) {
        if self.unused_modules_said || self.deadline.is_none() {
            return;
        }
        self.unused_modules_said = true;
        for line in self.coordinator.module_waiting_lines() {
            self.warn(&line);
        }
    }

    /// Scan-lane terminal newcomer disclosure, shared by both run tails
    /// (the native lane discloses in `on_lane_stopped`, which scan mode
    /// skips): diff the stop-time enumeration against the completed
    /// passes. True when anything staged, so the tail can publish it;
    /// silent runs commit nothing extra.
    pub(in crate::inventory) fn disclose_scan_terminal_newcomers(&mut self) -> bool {
        self.coordinator.enter_terminal_phase();
        let (live_at_stop, stop_lost) = crate::discovery::engine::scope_pids(&Scope::System);
        let staged = self
            .coordinator
            .note_post_pass_newcomers(&live_at_stop, stop_lost.len());
        // The counted short-lived gap stages beside the named disclosure.
        let counted = self.coordinator.note_short_lived_never_scanned();
        staged || counted
    }

    /// Publish one staged terminal disclosure; on failure stage the
    /// named gap and continue with the last published view (never
    /// abort). A later tail commit still publishes the staged
    /// failure gap; when none follows, the final-view guard reuses
    /// the last completed observation instead of a partial live read.
    pub(in crate::inventory) fn commit_tail_disclosure(&mut self, subject: &str) {
        if let Err(error) = self.commit(false) {
            self.coordinator
                .note_scope_gap(subject.to_string(), format!("{error:#}"));
            // No later commit may follow to publish that gap.
            self.warn(&format!(
                "warning: {subject}; the report may be missing its last gaps"
            ));
        }
    }

    /// Snapshot the identity summary for the final output without blocking,
    /// committing the summary-unavailable gap when the lock is held so the
    /// presentation below renders it. No commit on a clean snapshot (or
    /// with no identity state), so healthy runs keep their commit count.
    pub(in crate::inventory) fn snapshot_identity_summary_for_final(
        &mut self,
        shared: Option<&crate::inspect_system::IdentityShared>,
    ) -> Option<crate::inspect_system::IdentitySummary> {
        let snapshot = shared.and_then(|shared| self.coordinator.snapshot_identity_summary(shared));
        if snapshot.is_none() && shared.is_some() && self.commit(false).is_err() {
            self.coordinator.owe_tail_commit();
        }
        snapshot
    }

    /// The scan tail's scan-only terminal commits, shared by the classic
    /// and dashboard finals: close the pre-arm watches (or publish the
    /// terminal newcomer/seal disclosures). Runs only while no stop
    /// finalized (the final dispatcher below gates it); the all-lane
    /// reclaim disclosure runs unconditionally after it.
    /// `capture_failed` is the run's capture error verdict (an operator
    /// stop or failure ends `Stop`, a deadline `ScopeEnd`); the frozen
    /// probe result is never re-read past retirement.
    pub(in crate::inventory) fn commit_scan_terminal_disclosures(&mut self, capture_failed: bool) {
        let terminal_newcomers = self.disclose_scan_terminal_newcomers();
        // A scan seal that never seated would otherwise misread as
        // "needs --manifest": disclose the terminal state, published
        // with the same commit as the newcomers.
        let unseated_seal = self.disclose_unseated_scan_seal();
        let pending = self.disclose_terminal_scan_seal_pending();
        if self.coordinator.has_prearm() {
            let stop =
                self.stop.by_operator() || capture_failed || self.coordinator.capture_failed();
            let cause = if stop {
                crate::render::PrearmWatchEnd::Stop
            } else {
                crate::render::PrearmWatchEnd::ScopeEnd
            };
            self.coordinator.finish_prearm_watches(cause, None);
            self.commit_tail_disclosure("scan terminal prearm commit failed");
        } else if terminal_newcomers || unseated_seal || pending {
            self.commit_tail_disclosure("scan terminal disclosure commit failed");
        }
    }

    /// The pass-heap reclaim terminal disclosure (N2): unconditional, on
    /// every lane and both stopped shapes. A stalled reclaim discloses
    /// before the final view commits it even when a native lane stopped
    /// the run, unlike the scan-only legs above, which the stopped gate
    /// skips. The final dispatcher below calls this unconditionally
    /// (never inside the stopped gate).
    pub(in crate::inventory) fn commit_reclaim_stall_disclosure(&mut self) {
        if self.coordinator.disclose_reclaim_stall() {
            self.commit_tail_disclosure("scan terminal reclaim commit failed");
        }
    }

    /// The final disclosure dispatcher shared by the classic and dashboard
    /// finals: the scan-only legs run only while no stop finalized, the
    /// reclaim disclosure always, and the settled-aggregate disclosure
    /// always (every run mode — capture, scan-only, scan-fallback —
    /// funnels here). `stopped` is whether a native-lane stop
    /// finalized this run. Both tails call this unconditionally; the gate
    /// lives HERE (tested per stopped shape) rather than at the call
    /// sites, so a misplaced gate cannot silently drop a disclosure
    /// again.
    pub(in crate::inventory) fn commit_terminal_disclosures_for_final(
        &mut self,
        stopped: bool,
        capture_failed: bool,
    ) {
        // Every leg below commits: no publication may still stand.
        self.own_terminal_joint_publications(TerminalPath::FinalDispatch);
        if self.coordinator.retire_ended_callers(now_ns()) {
            self.commit_tail_disclosure("final process exits commit failed");
        }
        if !stopped {
            self.commit_scan_terminal_disclosures(capture_failed);
        }
        if self.coordinator.take_owed_tail_commit() {
            self.commit_tail_disclosure("final disclosure commit failed");
        }
        self.commit_reclaim_stall_disclosure();
        self.commit_retry_unarmed_disclosure();
        self.commit_settled_aggregate_disclosure();
        // Backstop: every run mode funnels here after its last
        // commit, so name any coverage latch the stop paths never
        // saw — a capture-final or tail commit that validated past
        // the terminal disclosure, or a retiring lane whose winding
        // stop ran healthy. Each lane names at most once.
        let mut warn = WarnSink {
            display: &mut self.display,
        };
        if let Some(lane) = self.seat.lane_mut() {
            name_latched_coverage_cause(lane, &mut warn);
        }
        let retiring = self
            .selected
            .winding_mut()
            .and_then(|winding| winding.lane_mut());
        if let Some(lane) = retiring {
            name_latched_coverage_cause(lane, &mut warn);
        }
    }

    /// The unarmed-retry leg of the final dispatcher: a seated lane
    /// that never reached a stop disclosure (or armed past it) drains
    /// its router's remaining unarmed-at-cap tally here, after every
    /// pass ran and before the final view, as the counted gap row.
    /// Commits only when something staged.
    pub(super) fn commit_retry_unarmed_disclosure(&mut self) {
        let Some(lane) = self.seat.lane_mut() else {
            return;
        };
        if self.coordinator.drain_retry_unarmed_at_cap(lane) {
            self.commit_tail_disclosure("unarmed retry disclosure commit failed");
        }
    }

    /// The settled-aggregate leg of the final dispatcher: every
    /// aggregated gap (shed, unrouted, exhaustion,
    /// demoted-placement, INFO lane) publishes once here with its
    /// final count, after every lane stopped, through the one shared
    /// finish function. Commits only when something staged, so an
    /// unaccumulated run keeps its commit count.
    ///
    /// A lane that is still at work here, seated or winding down, gets no
    /// tick any more: its ring is read to the end first, so the balance of
    /// the calls has these as well.
    pub(in crate::inventory) fn commit_settled_aggregate_disclosure(&mut self) {
        if let Some(lane) = self.seat.lane_mut() {
            self.coordinator.read_ring_to_end(lane);
        }
        let winding = self.selected.winding_mut();
        if let Some(lane) = winding.and_then(|winding| winding.lane_mut()) {
            self.coordinator.read_ring_to_end(lane);
        }
        let staged = self.coordinator.disclose_settled_aggregates_for_final();
        if self.coordinator.take_owed_tail_commit() || staged {
            self.commit_tail_disclosure("settled aggregate disclosure");
        }
        let untold = self.coordinator.registry().calls_untold();
        if untold < 0 {
            self.warn(&format!(
                "p11scope: fault in the count: {} calls are told twice",
                -untold
            ));
        }
    }

    /// One warning through a split display borrow (the stop
    /// disclosure calls this where `warn` cannot borrow `self`):
    /// stderr on the classic path, the log tail under the dashboard.
    pub(in crate::inventory) fn warn_recorded(display: &mut Option<Display>, warning: &str) {
        match display.as_mut() {
            Some(display) => display.warn(warning),
            None => inventory_diagnostic(warning),
        }
        #[cfg(test)]
        record_warned_for_test(warning);
    }

    /// The lane's sanitized summary for this pass's presentation:
    /// disabled without manifests, never permission-bearing.
    pub(in crate::inventory) fn semantic_summary(
        &self,
    ) -> crate::inventory_semantics::SemanticCaptureSummary {
        self.seat.summary().unwrap_or_default()
    }
}
