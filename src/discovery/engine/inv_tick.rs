//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs
//! Owner of the inventory tick's own marks.

// The moved state struct uses the engine's imports.
#[allow(unused_imports)]
use super::*;

/// Passes in which one process may use up the scan allowance before its scan
/// is taken as far as it came and the rest reported as a gap. Processes wait
/// for each other's scans, so a few cuts are normal on a busy machine.
const MAX_CUT_SCANS: u8 = 8;

/// The gap row of processes that wait for their first scan. Withdrawn at
/// capture end when none waits any more.
pub(in crate::discovery::engine) const NEW_PROCESSES_DEFERRED: [&str; 2] = [
    "new processes pending beyond the tick admission limit; deferred to the next tick",
    "tick deep-scan quantum exhausted; remaining new processes deferred to the next tick",
];

/// One row of [`NEW_PROCESSES_DEFERRED`].
pub(in crate::discovery::engine) fn new_processes_deferred(reason: &str) -> Skipped {
    Skipped {
        subject: "live discovery tick".into(),
        reason: reason.into(),
    }
}

owned_state! {
    pub(in crate::discovery::engine) struct TickState {
        /// Inventory refresh ticks so far: one bounded incomplete-scan retry
        /// is spent per tick, however many rescans the tick runs.
        inventory_tick_serial: u64,
        /// Views the owned-child priority deferred last tick: they arm
        /// normally this tick, so a repeatedly-rescheduled child cannot
        /// starve provider-free descendants. Recomputed every tick arm pass.
        child_priority_spared: BTreeSet<ProcessViewId>,
        /// Test-only kill switch for the unchanged-tick candidate fast path.
        /// The equivalence twin compares both modes engine against engine.
        #[cfg(test)]
        disable_empty_tick_fast_path_for_test: bool,
        /// Test-only staging: latch the committed pin-set changed flags between
        /// the tick's First and Final candidate builds, exactly as a
        /// between-builds `check_unchanged` detection would. The reuse twin
        /// arms this on both engines to prove the fence sees the latch.
        #[cfg(test)]
        latch_pinned_changed_between_builds_for_test: bool,
        /// Set while an inventory tick runs. A tick's own leftover-record passes
        /// dispatch normally; only live-batch dispatch parks a pressure head, so
        /// a service pass can never nest inside the tick it is servicing.
        in_refresh_tick: bool,
        /// The part of the terminal drain that is being applied, if any.
        final_drain: Option<FinalDrain>,
        /// The terminal drain runs and has not looked at all processes yet.
        owes_final_look: bool,
        /// Refreshed views a spent tick deep-scan quantum deferred, still owed
        /// their rescan, and the deferral records announced for them. A
        /// deferral postpones a rescan with its request retained; it is a gap
        /// only when that rescan never completes. At capture end the records
        /// stand while any view is still owed and are withdrawn otherwise.
        /// Keyed by the view's allocation, not its pid or reusable id, so a
        /// later view that reuses either never settles a deferral.
        quantum_deferred_views: Vec<(ProcessViewId, ViewAdmission)>,
        /// A deferred view left before its rescan: that rescan can never
        /// run, so the records stand for the rest of the capture. Owed
        /// entries for such views are folded into this flag, which keeps
        /// the owed list bounded by the retained views.
        quantum_deferral_unsettled: bool,
        quantum_deferral_records: Vec<Skipped>,
        /// How often the scan of each process was cut short by a used-up pass
        /// allowance since its last whole scan.
        cut_scans: BTreeMap<u32, u8>,
        /// A process was cut short too often: what was left out stays out.
        cut_given_up: bool,
        /// Processes wait for the first tick, because the start had no
        /// allowance left to scan them.
        startup_deferred: bool,
        unread: UnreadProcesses,
        /// Test-only seam: skip the tick-tail loader-arm phase, simulating
        /// the production tick whose tail never runs (additions blocked,
        /// frame exhausted). Lets the B1 red twins construct the
        /// no-follow-up tick deterministically: admission commits, but no
        /// post-push apply follows.
        #[cfg(test)]
        skip_tick_arm_for_test: bool,
        /// An exec of this process arrives before the next removal of hooks.
        #[cfg(test)]
        exec_before_removal_for_test: Option<u32>,
    }
}

/// What the terminal drain has left to apply after the current records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::discovery::engine) enum FinalDrain {
    MoreFollows,
    LastPart,
}

impl TickState {
    /// The terminal drain applies its next records.
    pub(in crate::discovery::engine) fn note_final_drain(&mut self, part: FinalDrain) {
        self.final_drain = Some(part);
    }

    /// The capture is over and more of its records follow: the report needs
    /// one look at all processes, and that is after the last record.
    pub(in crate::discovery::engine) fn leaves_the_scope_walk_to_the_last_part(&self) -> bool {
        self.final_drain == Some(FinalDrain::MoreFollows)
    }

    /// The terminal drain begins and owes one look at all processes.
    pub(in crate::discovery::engine) fn owe_final_look(&mut self) {
        self.owes_final_look = true;
    }

    /// The last part is applied and its look at all processes is still due.
    pub(in crate::discovery::engine) fn final_look_is_due(&self) -> bool {
        self.owes_final_look && self.final_drain == Some(FinalDrain::LastPart)
    }

    /// All processes were looked at. Before the last part more records
    /// follow, so that look is not the last one.
    pub(in crate::discovery::engine) fn note_final_look(&mut self) {
        self.owes_final_look &= self.final_drain == Some(FinalDrain::MoreFollows);
    }

    /// The terminal drain is over. Whether it ended without its look.
    pub(in crate::discovery::engine) fn missed_final_look(&mut self) -> bool {
        std::mem::take(&mut self.owes_final_look)
    }

    /// The capture is over, so nothing is gained by looking again at a process
    /// that had no provider and asked for nothing.
    pub(in crate::discovery::engine) fn polls_processes(&self) -> bool {
        self.final_drain.is_none()
    }

    /// An inventory tick runs.
    pub(in crate::discovery::engine) fn is_running(&self) -> bool {
        self.in_refresh_tick
    }

    /// An inventory tick starts.
    pub(in crate::discovery::engine) fn begin(&mut self) {
        self.in_refresh_tick = true;
    }

    /// The inventory tick ended.
    pub(in crate::discovery::engine) fn end(&mut self) {
        self.in_refresh_tick = false;
    }

    /// The number of the current tick.
    pub(in crate::discovery::engine) fn serial(&self) -> u64 {
        self.inventory_tick_serial
    }

    /// The next tick begins its numbered part. It also takes the processes the
    /// start left to it.
    pub(in crate::discovery::engine) fn advance_serial(&mut self) {
        self.inventory_tick_serial = self.inventory_tick_serial.wrapping_add(1);
        self.startup_deferred = false;
    }

    /// The last tick deferred the arm of `view` for its parent.
    pub(in crate::discovery::engine) fn was_spared(&self, view: ProcessViewId) -> bool {
        self.child_priority_spared.contains(&view)
    }

    /// This tick deferred these arms so that parents came first.
    pub(in crate::discovery::engine) fn note_spared(&mut self, views: BTreeSet<ProcessViewId>) {
        self.child_priority_spared = views;
    }

    /// The scan quantum ended before `deferred` (their admissions, `None`
    /// for a view that is gone). `retained` tells whether an owed view is
    /// still there; `record` is the gap the deferral files.
    pub(in crate::discovery::engine) fn note_quantum_deferral(
        &mut self,
        retained: impl Fn(&ProcessViewId, &ViewAdmission) -> bool,
        deferred: Vec<(ProcessViewId, Option<ViewAdmission>)>,
        record: &Skipped,
    ) {
        // Owed views that are no longer retained can never be rescanned.
        let before = self.quantum_deferred_views.len();
        self.quantum_deferred_views
            .retain(|(owed, admission)| retained(owed, admission));
        if self.quantum_deferred_views.len() != before {
            self.quantum_deferral_unsettled = true;
        }
        for (id, admission) in deferred {
            let Some(admission) = admission else {
                self.quantum_deferral_unsettled = true;
                continue;
            };
            let known = self
                .quantum_deferred_views
                .iter()
                .any(|(owed, owed_admission)| {
                    *owed == id && owed_admission.same_allocation(&admission)
                });
            if !known {
                self.quantum_deferred_views.push((id, admission));
            }
        }
        if !self.quantum_deferral_records.contains(record) {
            self.quantum_deferral_records.push(record.clone());
        }
    }

    /// The deferred rescan of exactly this view allocation ran. A `hollow`
    /// scan (the group was already ending) did not see what the deferral
    /// postponed, so it leaves the deferral unsettled.
    pub(in crate::discovery::engine) fn settle_quantum_deferral(
        &mut self,
        view: ProcessViewId,
        admission: &ViewAdmission,
        hollow: bool,
    ) {
        let before = self.quantum_deferred_views.len();
        self.quantum_deferred_views
            .retain(|(owed, owed_admission)| {
                !(*owed == view && owed_admission.same_allocation(admission))
            });
        if hollow && self.quantum_deferred_views.len() != before {
            self.quantum_deferral_unsettled = true;
        }
    }

    /// The scan of `pid` was cut short because the pass allowance is used up.
    /// `true` while it should run again in a later pass; `false` once it was
    /// cut so often that no allowance seems large enough for it.
    pub(in crate::discovery::engine) fn retry_cut_scan(&mut self, pid: u32) -> bool {
        let cuts = self.cut_scans.entry(pid).or_default();
        *cuts = cuts.saturating_add(1);
        let again = *cuts <= MAX_CUT_SCANS;
        self.cut_given_up |= !again;
        again
    }

    /// Every scan that was cut short or put off ran again whole.
    pub(in crate::discovery::engine) fn all_cuts_redone(&self) -> bool {
        !self.cut_given_up
            && !self.quantum_deferral_unsettled
            && self.quantum_deferred_views.is_empty()
    }

    pub(in crate::discovery::engine) fn note_startup_deferral(&mut self) {
        self.startup_deferred = true;
    }

    pub(in crate::discovery::engine) fn startup_deferral_waits(&self) -> bool {
        self.startup_deferred
    }

    /// The scan of `pid` was not cut short.
    pub(in crate::discovery::engine) fn note_uncut_scan(&mut self, pid: u32) {
        self.cut_scans.remove(&pid);
    }

    /// Processes that could not be read once.
    pub(in crate::discovery::engine) fn unread(&self) -> &UnreadProcesses {
        &self.unread
    }

    /// Kept by the unread steps of the engine (`unread.rs`) only.
    pub(in crate::discovery::engine) fn unread_mut(&mut self) -> &mut UnreadProcesses {
        &mut self.unread
    }

    /// Only processes in scope are remembered.
    pub(in crate::discovery::engine) fn forget_cut_scans_except(&mut self, live: &BTreeSet<u32>) {
        self.cut_scans.retain(|pid, _| live.contains(pid));
    }

    /// Capture end: the gap records of deferrals that all completed later.
    /// Empty while any deferred view is still owed.
    pub(in crate::discovery::engine) fn take_completed_deferrals(&mut self) -> Vec<Skipped> {
        if self.quantum_deferral_unsettled || !self.quantum_deferred_views.is_empty() {
            return Vec::new();
        }
        std::mem::take(&mut self.quantum_deferral_records)
    }

    /// The state of a capture that has not started.
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            inventory_tick_serial: 0,
            child_priority_spared: BTreeSet::new(),
            #[cfg(test)]
            disable_empty_tick_fast_path_for_test: false,
            #[cfg(test)]
            latch_pinned_changed_between_builds_for_test: false,
            in_refresh_tick: false,
            final_drain: None,
            owes_final_look: false,
            quantum_deferred_views: Vec::new(),
            quantum_deferral_unsettled: false,
            quantum_deferral_records: Vec::new(),
            cut_scans: BTreeMap::new(),
            cut_given_up: false,
            startup_deferred: false,
            unread: UnreadProcesses::default(),
            #[cfg(test)]
            skip_tick_arm_for_test: false,
            #[cfg(test)]
            exec_before_removal_for_test: None,
        }
    }
}
