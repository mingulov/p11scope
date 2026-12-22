//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/newcomer.rs

use super::*;

impl Engine {
    /// Pass containment (P1-5): one tick's candidate or apply failing
    /// drops that pass's delta with a counted named gap, keeping the
    /// previous committed plan, pins and modules. Only pre-commit
    /// failures reach here: `apply_candidate` fails before its first
    /// link mutation (its one `?` is the pre-mutation preflight), and
    /// `inventory_candidate` builds from clones, so the committed state
    /// is untouched. The first drop records the capture's one
    /// `live inventory pass` gap; later drops (any error) only update
    /// the internal aggregates and the skip-attribution count, so the
    /// published output keeps exactly one entry however many passes drop.
    #[track_caller]
    pub(in crate::discovery::engine) fn note_dropped_pass(&mut self, error: &anyhow::Error) {
        const SUBJECT: &str = "live inventory pass";
        let pass = self.newcomer.inventory_passes;
        let key = format!("{error:#}");
        let aggregate = self
            .newcomer
            .dropped_pass_gaps
            .entry(key.clone())
            .or_insert(DroppedPassAggregate {
                count: 0,
                first_pass: pass,
                last_pass: pass,
            });
        aggregate.count = aggregate.count.saturating_add(1);
        aggregate.last_pass = pass;
        if let Some(gap) = &self.newcomer.dropped_pass_gap {
            // Counted for diagnostics only: the published gap and the
            // publication inputs stay unchanged.
            attribution::note(gap);
            return;
        }
        let reason = format!("pass {pass} dropped: {key}");
        self.newcomer.dropped_pass_gap = Some(Skipped {
            subject: SUBJECT.into(),
            reason: reason.clone(),
        });
        self.mark_partial(SUBJECT, &reason);
    }

    /// Whether a held-back pid is still waiting for its retry pass.
    pub(in crate::discovery::engine) fn held_back_waiting(&self, pid: u32) -> bool {
        self.newcomer
            .held_back
            .get(&pid)
            .is_some_and(|hold| self.newcomer.inventory_passes < hold.retry_pass)
    }

    /// Test-only: processes currently held back from admission.
    #[cfg(test)]
    pub(in crate::discovery::engine) fn held_back_count_for_test(&self) -> usize {
        self.newcomer.held_back.len()
    }

    /// Test-only: isolation strikes recorded for one held-back pid.
    #[cfg(test)]
    pub(in crate::discovery::engine) fn held_back_strikes_for_test(&self, pid: u32) -> Option<u32> {
        self.newcomer.held_back.get(&pid).map(|hold| hold.strikes)
    }

    /// Test-only: make a hold's recorded generation differ from the live
    /// process, as after PID reuse.
    #[cfg(test)]
    pub(in crate::discovery::engine) fn age_held_back_start_for_test(&mut self, pid: u32) {
        if let Some(hold) = self.newcomer.held_back.get_mut(&pid) {
            hold.start_time = Some(hold.start_time.map_or(1, |time| time.wrapping_add(1)));
        }
    }

    /// Test-only: processes held back over the capture.
    #[cfg(test)]
    pub(in crate::discovery::engine) fn held_back_total_for_test(&self) -> u64 {
        self.newcomer.held_back_total
    }

    /// A dropped tick pass: counts toward the consecutive-drop chain
    /// (batch-tail drops do not), records the gap, then escalates.
    #[track_caller]
    pub(in crate::discovery::engine) fn note_dropped_tick(
        &mut self,
        error: &anyhow::Error,
        serviced: &BTreeMap<u32, u64>,
        failed: &BTreeSet<u32>,
    ) {
        self.newcomer.consecutive_dropped_passes =
            self.newcomer.consecutive_dropped_passes.saturating_add(1);
        self.note_dropped_pass(error);
        self.complete_serviced_after_repeated_drops(serviced, failed);
    }

    /// Test-only: dropped passes recorded for one error text.
    #[cfg(test)]
    pub(in crate::discovery::engine) fn dropped_pass_count_for_test(&self, error: &str) -> u64 {
        self.newcomer
            .dropped_pass_gaps
            .get(error)
            .map_or(0, |gap| gap.count)
    }

    /// Test-only: first and last dropped pass numbers for one error text.
    #[cfg(test)]
    pub(in crate::discovery::engine) fn dropped_pass_span_for_test(
        &self,
        error: &str,
    ) -> Option<(u64, u64)> {
        self.newcomer
            .dropped_pass_gaps
            .get(error)
            .map(|gap| (gap.first_pass, gap.last_pass))
    }
}
