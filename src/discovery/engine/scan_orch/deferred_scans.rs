//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/scan_orch.rs
//! Scans that wait for a later tick, and the gap rows they file until then.

use super::*;

/// How much of the pass allowance one scan phase of a tick may take.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ScanShare {
    /// One view, and more while two twelfths are not spent: every view needs a
    /// second scan and its arming, which scans it too, in this same pass.
    First,
    /// All that is left.
    Rest,
}

/// Files the failed loader arming of one process.
pub(in crate::discovery::engine) const LOADER_ARMING_SUBJECT: &str = "live loader arming";

/// Files the allowance that reading the discovery ring used up. The records
/// themselves were read.
pub(in crate::discovery::engine) const DRAIN_SUBJECT: &str = "live discovery drain";

impl Engine {
    /// No scan can start any more in this pass. The deferral row the caller
    /// files reports the used-up allowance.
    pub(in crate::discovery::engine) fn waits_for_next_pass(&mut self) -> bool {
        let waits = self.budget.waits_for_next_pass();
        if waits {
            let _ = self.budget.take_scan_stop_reason();
        }
        waits
    }

    /// The startup scan has no allowance left for these processes: they are
    /// new to the first tick, which has a whole one.
    pub(in crate::discovery::engine) fn defer_startup_scans(&mut self, waiting: &[u32]) {
        let now = crate::attach::monotonic_ns();
        for pid in waiting {
            self.mark_newcomer_arrival(*pid, now);
        }
        self.tick.note_startup_deferral();
        let skipped = new_processes_deferred(NEW_PROCESSES_DEFERRED[0]);
        attribution::note(&skipped);
        self.cgroup.note_base_skip(skipped);
    }

    /// The scan of `pid` was cut short by a used-up pass allowance: `true` when
    /// it runs again in a later pass. The deferral row the caller files then
    /// reports the stop, so the pass does not report it a second time.
    pub(in crate::discovery::engine) fn retry_cut_scan(&mut self, pid: u32) -> bool {
        let again = self.tick.retry_cut_scan(pid);
        if again {
            let _ = self.budget.take_scan_stop_reason();
        }
        again
    }

    /// Work on this retained view was cut short by a used-up pass allowance.
    /// The next tick scans the view again, and its row stands until then.
    /// `false` when it was cut too often and is not scanned again.
    pub(in crate::discovery::engine) fn owe_cut_scan(&mut self, position: usize) -> bool {
        let view = &self.view_table.views()[position];
        let (id, pid) = (view.id(), view.pid());
        if !self.retry_cut_scan(pid) {
            return false;
        }
        let record = self.defer_rescans(&[id], &mut BTreeSet::new());
        self.note_object_skips(vec![record]);
        self.request_again(pid);
        true
    }

    /// Capture end: once every scan and arming that a used-up pass allowance
    /// cut short ran again whole, the rows that named the allowance for them
    /// are no gaps. Other work names it under its own subject and is not run
    /// again; while such a row is left, the rows that only sum a pass up stay
    /// as well.
    pub(in crate::discovery::engine) fn withdraw_redone_cuts(&mut self) {
        let names = |skip: &&Skipped| crate::discovery::scan::names_pass_allowance(&skip.reason);
        let rows = |engine: &Self| -> Vec<Skipped> {
            let filed = &engine.publish.scan_counters().object_skips;
            let plan = &engine.publish.plan().skipped;
            filed.iter().chain(plan).filter(names).cloned().collect()
        };
        for row in rows(self) {
            if matches!(
                row.subject.as_str(),
                "capture discovery" | LOADER_ARMING_SUBJECT
            ) {
                self.view_table.withdraw_scan_skip(&row);
                self.publish.withdraw_skip(&row);
            }
        }
        let sums: Vec<_> = rows(self)
            .into_iter()
            .chain([Skipped {
                subject: WORK_INTERVAL_GAP_SUBJECT.into(),
                reason: WORK_INTERVAL_GAP_REASON.into(),
            }])
            .collect();
        if sums.iter().all(|row| {
            matches!(
                row.subject.as_str(),
                DRAIN_SUBJECT | WORK_INTERVAL_GAP_SUBJECT
            )
        }) {
            for row in sums {
                self.publish.withdraw_skip(&row);
            }
        }
    }

    /// These rescans run in the next tick. Returns the gap row, which is
    /// withdrawn at capture end when all of them did.
    pub(super) fn defer_rescans(
        &mut self,
        waiting: &[ProcessViewId],
        deferred_pids: &mut BTreeSet<u32>,
    ) -> Skipped {
        let views = self.view_table.views();
        let deferred: Vec<_> = waiting
            .iter()
            .map(|id| {
                let view = views.iter().find(|view| view.id() == *id);
                deferred_pids.extend(view.map(ProcessView::pid));
                (*id, view.map(ProcessView::view_admission))
            })
            .collect();
        let record = Skipped {
            subject: "live discovery tick".into(),
            reason: "tick deep-scan quantum exhausted; refreshed views deferred to the next tick"
                .into(),
        };
        self.tick.note_quantum_deferral(
            |owed, admission| {
                views.iter().any(|view| {
                    view.id() == *owed && view.view_admission().same_allocation(admission)
                })
            },
            deferred,
            &record,
        );
        record
    }

    /// Scans refreshed views once more after their old generation retired.
    /// This tick scanned them already, so the first phase's time bounds their
    /// number. Judged by its deadline, which the first scans and the
    /// retirements used up on a slow machine, all of them would wait again in
    /// every tick and none would ever finish.
    pub(in crate::discovery::engine) fn rescan_after_retirement(
        &mut self,
        refreshed: &BTreeSet<ProcessViewId>,
    ) -> InventoryScanOutcome {
        let mut within_the_deadline = || Some(0);
        self.scan_views_within(
            refreshed,
            "a post-retirement inventory refresh failed",
            &mut within_the_deadline,
            ScanShare::Rest,
        )
    }

    /// Whether a poll alone asked for the scan of this view.
    pub(super) fn is_only_polled(&self, id: ProcessViewId) -> bool {
        self.scan_asked_by(id) == Some(AskedBy::Poll)
    }

    /// The order in which `views` are scanned again.
    pub(in crate::discovery::engine) fn rescan_order(
        &self,
        views: &BTreeSet<ProcessViewId>,
    ) -> Vec<ProcessViewId> {
        let (polled, requested): (Vec<_>, Vec<_>) =
            views.iter().partition(|view| self.is_only_polled(**view));
        let ids =
            |views: Vec<&ProcessViewId>| views.iter().map(|view| view.get()).collect::<Vec<_>>();
        let order = self.scheduler.rescan_order(&ids(requested), &ids(polled));
        // The scheduler orders the bare numbers; hand back the views given.
        let given: std::collections::BTreeMap<u32, ProcessViewId> =
            views.iter().map(|view| (view.get(), *view)).collect();
        order
            .iter()
            .filter_map(|number| given.get(number).copied())
            .collect()
    }
}
