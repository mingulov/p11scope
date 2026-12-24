//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Whose the last calls of a process are that ended near the end of a capture.

use super::*;

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Whether nothing about the pair's caller and provider is open. A pair
    /// that was proven a second time keeps the marks of that proof, because
    /// the later calls of a living process count only through it. They are
    /// history once the proof has succeeded and its first reading is told.
    /// The row must know every placed reading, or it would count one twice.
    pub(in crate::discovery::engine::inventory_coordinator) fn tie_is_settled(
        &self,
        key: PairKey,
        recovery: &PairRecovery,
    ) -> bool {
        if !recovery.blocked && !Self::retirement_armed(recovery) {
            return true;
        }
        let told = recovery.watermark;
        (recovery.recovered || !recovery.blocked && recovery.epoch.is_none())
            && !recovery.epoch_pending
            && !recovery.receipt_refused
            && recovery.fence.is_none_or(|fence| fence.count <= told)
            && recovery.withheld_through <= told
            && matches!(
                self.pairs.pair_targets.get(&key),
                Some(PairTarget::Bound { caller, staged, .. })
                    if *caller == recovery.caller && *staged == told
            )
    }

    /// The kernel counts for one process and one program of it: the key of a
    /// count holds the process's ticket and its exec number. So calls of a
    /// pair that already counts for a caller are that caller's, also when it
    /// ended meanwhile.
    ///
    /// True only after the stop and for a process that is gone or replaced:
    /// before the stop a pass records the end, and a caller that still runs
    /// needs no such rule. A process that ran another program just before the
    /// stop still runs, so its last calls wait for the ownership index.
    pub(super) fn last_calls_are_its_own(&self, key: PairKey, recovery: &PairRecovery) -> bool {
        if !self.stop.is_stopped()
            || !self.tie_is_settled(key, recovery)
            || !matches!(
                self.pairs.pair_targets.get(&key),
                Some(PairTarget::Bound { .. })
            )
        {
            return false;
        }
        self.adapter.record(recovery.caller).is_some_and(|record| {
            !record.retired
                && self.adapter.live_id(record.pid) == Some(recovery.caller)
                && self
                    .adapter
                    .live_pin(record.pid)
                    .is_some_and(|(_, pin)| !self.adapter.source().still_the_same(pin))
        })
    }

    /// Nothing is added to a row any more. Names the calls of every pair that
    /// were read and stand in no row, whatever they waited for. The steps of a
    /// stop visit few pairs each, so they cannot be relied on for this.
    pub(in crate::discovery::engine::inventory_coordinator) fn name_open_calls(&mut self) -> bool {
        // Per pair and caller how far its calls were read and told.
        let mut read: HashMap<(PairKey, CallerId), (u64, u64)> = HashMap::new();
        let mut note = |key: PairKey, caller: CallerId, through: u64, told: u64| {
            let pair = read.entry((key, caller)).or_default();
            *pair = (pair.0.max(through), pair.1.max(told));
        };
        for (key, target) in &self.pairs.pair_targets {
            // The held count is that of the caller who has the pair now.
            let held = self.pairs.pair_counts.get(key);
            let held = held.map_or(0, |held| held.count);
            match target {
                PairTarget::Bound { caller, staged, .. } => note(*key, *caller, held, *staged),
                // What was staged and waits no more got no row.
                PairTarget::Pending { caller, base, .. }
                | PairTarget::Suspended { caller, base, .. } => {
                    note(*key, *caller, held, *base);
                }
                PairTarget::Dropped { .. } => {}
            }
        }
        for (key, recovery) in &self.recovery.recoveries {
            let withheld = recovery.withheld_through.max(recovery.discarded_through);
            note(*key, recovery.caller, withheld, recovery.watermark);
        }
        // A pair that there was no room for has no target. What was read since
        // is held under its key.
        for (key, held) in &self.pairs.pair_counts {
            if !self.pairs.pair_targets.contains_key(key)
                && let Some((caller, base)) = self.folded_pairs.last_owner(key)
            {
                note(*key, caller, held.count, base);
            }
        }
        for pending in self.placement.pending() {
            note(pending.key, pending.caller, 0, pending.observation.count);
        }
        let mut open = false;
        for ((key, caller), (through, told)) in read {
            let told = told.max(self.placement.told_beside(&key, caller));
            if through > told {
                self.placement.note_told_beside(key, caller, through);
                let why = withheld_why(DiagnosticReason::CaptureStopped);
                self.name_uncounted_calls(caller, told, through, why);
                open = true;
            }
        }
        open
    }
}
