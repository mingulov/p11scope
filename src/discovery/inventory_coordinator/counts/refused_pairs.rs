//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Calls that a process makes after its count was refused.

use super::*;

/// A pair whose count was refused and named in a gap. The process may go on
/// calling, so what the kernel counts later is kept here: a new row for the
/// pair takes it, or a gap names it when there will be none.
#[derive(Debug, Clone, Copy)]
pub(in crate::discovery::engine::inventory_coordinator) struct RefusedPair {
    caller: CallerId,
    /// Its process, also when the caller's row is folded.
    pid: Option<u32>,
    /// The count up to here is in rows and gaps already.
    told: u64,
    /// The last count read, when it is higher.
    later: Option<PairCount>,
}

impl PairCounts {
    /// The pair's count is refused, `told` calls are in rows and gaps.
    pub(super) fn note_refused_pair(
        &mut self,
        key: PairKey,
        (caller, pid): (CallerId, Option<u32>),
        told: u64,
    ) {
        self.refused_pairs.insert(
            key,
            RefusedPair {
                caller,
                pid,
                told,
                later: None,
            },
        );
    }

    /// A further waiting count of a pair that is refused already was refused
    /// too, and its gap names the calls up to `told`.
    pub(super) fn raise_refused_pair(&mut self, key: &PairKey, caller: CallerId, told: u64) {
        let Some(pair) = self
            .refused_pairs
            .get_mut(key)
            .filter(|pair| pair.caller == caller)
        else {
            return;
        };
        pair.told = pair.told.max(told);
        let up_to = pair.told;
        pair.later = pair.later.filter(|later| later.count > up_to);
        if let Some(PairTarget::Dropped { base, .. }) = self.pair_targets.get_mut(key) {
            *base = up_to.max(*base);
        }
    }

    /// A later count of a pair without a target. Pairs that no known process
    /// owns are not here: their provider has the count as a lower bound.
    pub(super) fn note_count_after_refusal(&mut self, key: &PairKey, read: PairCount) {
        if let Some(pair) = self.refused_pairs.get_mut(key)
            && read.count > pair.told
            && pair.later.is_none_or(|later| read.count > later.count)
        {
            pair.later = Some(read);
        }
    }

    /// The last count read after the refusal, 0 when there is none.
    pub(super) fn read_after_refusal(&self, key: &PairKey) -> u64 {
        let later = self.refused_pairs.get(key).and_then(|pair| pair.later);
        later.map_or(0, |later| later.count)
    }

    /// The pair gets a target again: its later calls go there.
    pub(super) fn resume_refused_pair(&mut self, key: &PairKey) {
        if let Some(RefusedPair {
            later: Some(later), ..
        }) = self.refused_pairs.remove(key)
        {
            self.pair_counts
                .entry(*key)
                .or_insert(HeldPairCount::new(later));
        }
    }
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// The caller and the pid of its process, while its record is kept.
    pub(super) fn with_pid(&self, caller: CallerId) -> (CallerId, Option<u32>) {
        (caller, self.adapter.record(caller).map(|record| record.pid))
    }

    /// Names the calls of a counted range `(base, absolute]` that no row
    /// takes. `why` is the cause where one is known, or empty.
    pub(in crate::discovery::engine::inventory_coordinator) fn name_uncounted_calls(
        &mut self,
        caller: CallerId,
        base: u64,
        absolute: u64,
        why: &str,
    ) {
        let who = self.with_pid(caller);
        self.registry
            .note_retirement_count_gap(who, base, absolute, why);
    }

    /// Names the later calls of refused pairs that get no row any more.
    pub(in crate::discovery::engine::inventory_coordinator) fn name_calls_after_refusal(
        &mut self,
        ended: impl Fn(&PairKey) -> bool,
    ) -> bool {
        let keys: Vec<PairKey> = self
            .pairs
            .refused_pairs
            .keys()
            .filter(|key| ended(key))
            .copied()
            .collect();
        let mut named = false;
        for key in keys {
            let Some(pair) = self.pairs.refused_pairs.remove(&key) else {
                continue;
            };
            if let Some(later) = pair.later {
                self.registry.note_retirement_count_gap(
                    (pair.caller, pair.pid),
                    pair.told,
                    later.count,
                    "; the earlier calls were settled before and no row takes the rest",
                );
                named = true;
            }
        }
        named
    }
}
