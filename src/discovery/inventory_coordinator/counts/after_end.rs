//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Calls that were read only after the counting had ended. No row takes them.

use super::*;

/// The hooks are removed after the counting ends, and the counters are read
/// again meanwhile. A counter does not say when its calls were made, so all
/// calls above the last reading before the end go to a gap.
#[derive(Debug, Clone, Copy)]
pub(in crate::discovery::engine::inventory_coordinator) struct CallsAfterEnd {
    /// Known once the pair has one.
    caller: Option<CallerId>,
    /// Kept because the caller's record may be gone already, and because a
    /// program that is never identified has only this.
    pid: Option<u32>,
    /// The calls up to here may stand in a row.
    before: u64,
    read: u64,
}

/// How the gap of such calls ends.
const WHY: &str = "; they were read when the counting had already ended, and the last of them \
                   before the end cannot be told from later ones";

impl PairCounts {
    /// What a row may take of a count. `ended_ns` is given when it was read
    /// after the end: then only the calls that were read before the end, or the
    /// first call when it was made before the end. The rest waits for its gap.
    /// `pid` is the process of the pair, where the reading tells it, and
    /// `pruned` what is left of a pair that was dropped long ago.
    pub(super) fn through_end(
        &mut self,
        ended_ns: Option<u64>,
        (key, pid): (PairKey, Option<u32>),
        pruned: Option<&PrunedPairBase>,
        read: u64,
        first_ns: u64,
    ) -> u64 {
        let Some(ended_ns) = ended_ns else {
            return read;
        };
        let refused = self.refused_pairs.get(&key);
        let pid = pid
            .or(refused.and_then(|pair| pair.pid()))
            .or(pruned.map(|pair| pair.pid));
        let refused = refused.map(|pair| pair.told_to());
        let caller = match self.pair_targets.get(&key) {
            Some(
                PairTarget::Bound { caller, .. }
                | PairTarget::Pending { caller, .. }
                | PairTarget::Suspended { caller, .. },
            ) => Some(*caller),
            _ => refused.and_then(|(caller, _)| caller).map(|(id, _)| id),
        };
        let held = self.pair_counts.get(&key).map(|held| held.count);
        // A pair that got its row again may have told calls and hold none.
        let told = match self.pair_targets.get(&key) {
            Some(PairTarget::Bound { staged, .. } | PairTarget::Pending { staged, .. }) => {
                Some(*staged)
            }
            Some(PairTarget::Dropped { base, .. } | PairTarget::Suspended { base, .. }) => {
                Some(*base)
            }
            None => None,
        };
        let before = held
            .or(refused.map(|(_, told)| told))
            .or(told)
            .or(pruned.map(|pair| pair.base))
            .unwrap_or(u64::from(first_ns <= ended_ns));
        let later = self.after_end.entry(key).or_insert(CallsAfterEnd {
            caller,
            pid,
            before,
            read: before,
        });
        later.caller = later.caller.or(caller);
        later.pid = later.pid.or(pid);
        later.read = later.read.max(read);
        read.min(later.before)
    }

    /// The pair got its caller only now.
    pub(super) fn note_caller_after_end(&mut self, key: &PairKey, caller: CallerId) {
        if let Some(later) = self.after_end.get_mut(key) {
            later.caller.get_or_insert(caller);
        }
    }
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// When the counting ended, for a reading that finished after that.
    pub(super) fn ended_before(&self, batch: &WitnessBatch) -> Option<u64> {
        self.counting_ended_ns()
            .filter(|ended_ns| batch.rows_read_ns > *ended_ns)
    }

    /// Names the calls that were read after the end, once per pair, also those
    /// of a program that was never identified: nothing else tells of them.
    pub(in crate::discovery::engine::inventory_coordinator) fn name_calls_after_end(
        &mut self,
    ) -> bool {
        let mut named = false;
        for (_, later) in std::mem::take(&mut self.pairs.after_end) {
            if later.read > later.before {
                let recorded = later.caller.and_then(|caller| self.with_pid(caller).1);
                let who = (later.caller, later.pid.or(recorded));
                self.registry
                    .note_retirement_count_gap(who, later.before, later.read, WHY);
                named = true;
            }
        }
        named
    }
}
