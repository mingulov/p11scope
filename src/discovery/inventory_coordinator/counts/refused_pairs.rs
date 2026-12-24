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
    /// The count up to here is in rows and gaps already.
    told: u64,
    /// The last count read, when it is higher.
    later: Option<PairCount>,
}

impl PairCounts {
    /// The pair's count is refused, `told` calls are in rows and gaps.
    pub(super) fn note_refused_pair(&mut self, key: PairKey, caller: CallerId, told: u64) {
        self.refused_pairs.insert(
            key,
            RefusedPair {
                caller,
                told,
                later: None,
            },
        );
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
                    pair.caller,
                    pair.told,
                    later.count,
                    "; an earlier part of this count was refused and no new row came for the rest",
                );
                named = true;
            }
        }
        named
    }
}
