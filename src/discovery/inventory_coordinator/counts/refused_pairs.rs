//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Calls that a process makes after its count was refused.

use super::*;

/// A pair whose count was refused and named in a gap. The process may go on
/// calling, so what the kernel counts later is kept here: a new row for the
/// pair takes it, or a gap names it when there will be none.
#[derive(Debug, Clone)]
pub(in crate::discovery::engine::inventory_coordinator) struct RefusedPair {
    owner: RefusedOwner,
    /// The count up to here is in rows and gaps already.
    told: u64,
    /// When that count was read, at the earliest.
    told_ns: u64,
    /// The last count read, when it is higher.
    later: Option<PairCount>,
}

/// Who has the later calls of a refused pair.
#[derive(Debug, Clone)]
enum RefusedOwner {
    /// Its process is there also when the caller's row is folded.
    Caller { id: CallerId, pid: Option<u32> },
    /// No known process. The provider has them, as "at least" so many calls
    /// of a program that is not identified.
    Unidentified { module: ModuleKey, pid: u32 },
}

impl RefusedPair {
    fn caller(&self) -> Option<CallerId> {
        match self.owner {
            RefusedOwner::Caller { id, .. } => Some(id),
            RefusedOwner::Unidentified { .. } => None,
        }
    }

    /// Whose calls they are, with the pid, and how far they were read.
    pub(super) fn told_to(&self) -> (Option<(CallerId, Option<u32>)>, u64) {
        let who = match self.owner {
            RefusedOwner::Caller { id, pid } => Some((id, pid)),
            RefusedOwner::Unidentified { .. } => None,
        };
        (who, self.later.map_or(self.told, |later| later.count))
    }
}

impl RefusedPair {
    /// The process of the pair, also when it is not identified.
    pub(super) fn pid(&self) -> Option<u32> {
        match self.owner {
            RefusedOwner::Caller { pid, .. } => pid,
            RefusedOwner::Unidentified { pid, .. } => Some(pid),
        }
    }
}

impl PairCounts {
    /// The pair's count is refused, `told` calls are in rows and gaps.
    pub(super) fn note_refused_pair(
        &mut self,
        key: PairKey,
        (caller, pid): (CallerId, Option<u32>),
        (told, told_ns): (u64, u64),
    ) {
        self.refused_pairs.insert(
            key,
            RefusedPair {
                owner: RefusedOwner::Caller { id: caller, pid },
                told,
                told_ns,
                later: None,
            },
        );
    }

    /// The caller of a counted pair, and the calls that are in its row or on
    /// the way there.
    pub(super) fn in_row(&self, key: &PairKey) -> Option<(CallerId, u64)> {
        match self.pair_targets.get(key)? {
            PairTarget::Bound { caller, staged, .. }
            | PairTarget::Pending { caller, staged, .. } => Some((*caller, *staged)),
            PairTarget::Suspended { caller, base, .. } => Some((*caller, *base)),
            PairTarget::Dropped { .. } => None,
        }
    }

    /// A further waiting count of a pair that is refused already was refused
    /// too, and its gap names the calls up to `told`.
    pub(super) fn raise_refused_pair(&mut self, key: &PairKey, caller: CallerId, told: u64) {
        let Some(pair) = self
            .refused_pairs
            .get_mut(key)
            .filter(|pair| pair.caller() == Some(caller))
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

    /// A later count of a pair without a target.
    pub(super) fn note_count_after_refusal(&mut self, key: &PairKey, read: PairCount) {
        if let Some(pair) = self.refused_pairs.get_mut(key)
            && read.count > pair.told
            && pair.later.is_none_or(|later| read.count > later.count)
        {
            pair.later = Some(read);
        }
    }

    /// How far the calls of a refused pair were told, and when that was read.
    pub(super) fn told_of_refused_pair(&self, key: &PairKey) -> Option<(u64, u64)> {
        let pair = self.refused_pairs.get(key)?;
        Some((pair.told, pair.told_ns))
    }

    /// The pair gets a target again: its later calls go there. Gives the
    /// count that was told already, and when it was read.
    pub(super) fn resume_refused_pair(&mut self, key: &PairKey) -> Option<(u64, u64)> {
        let told = self.told_of_refused_pair(key);
        if let Some(later) = self.refused_pairs.remove(key).and_then(|pair| pair.later) {
            self.pair_counts
                .entry(*key)
                .or_insert(HeldPairCount::new(later));
        }
        told
    }
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// No known process has the pair of this row. Its provider has the `told`
    /// calls.
    pub(in crate::discovery::engine::inventory_coordinator) fn note_unidentified_pair(
        &mut self,
        row: &WitnessRow,
        module: ModuleKey,
        told: u64,
    ) {
        let key = PairKey::of(row);
        let (_, told_ns) = self.pair_drop_base(&key);
        self.pairs.refused_pairs.entry(key).or_insert(RefusedPair {
            owner: RefusedOwner::Unidentified {
                module,
                pid: row.host_tgid,
            },
            told,
            told_ns,
            later: None,
        });
    }

    /// The program of a pair is known after all: its calls leave what the
    /// provider has of unidentified programs, and the pair begins as one whose
    /// program was known at once.
    pub(in crate::discovery::engine::inventory_coordinator) fn take_back_unidentified_pair(
        &mut self,
        key: &PairKey,
        reason: UnboundReason,
    ) {
        let Some(RefusedPair {
            owner: RefusedOwner::Unidentified { module, .. },
            told,
            told_ns,
            later,
        }) = self.pairs.refused_pairs.get(key).cloned()
        else {
            // It was not told at one provider: what was said stays, and the
            // program gets the calls after it.
            return;
        };
        if !matches!(
            self.pairs.pair_targets.get(key),
            None | Some(PairTarget::Dropped { .. })
        ) {
            return;
        }
        self.pairs.refused_pairs.remove(key);
        self.registry
            .take_back_unidentified_use(module, key.image, reason, told);
        self.pairs.pair_targets.remove(key);
        self.take_pruned_pair_base(key);
        self.folded_pairs.base_is_known(key);
        let read = later.unwrap_or(PairCount {
            count: told,
            first_ns: told_ns,
            anchor_ns: told_ns,
            last_ns: told_ns,
            retirement_usable: false,
            diagnostic_observation: 0,
            diagnostic_transition: 0,
        });
        let held = self.pairs.pair_counts.get(key);
        if read.count > 0 && held.is_none_or(|held| held.count < read.count) {
            (self.pairs.pair_counts).insert(*key, HeldPairCount::new(read));
        }
    }

    /// The file of a counted pair belongs to no provider any more: a gap has
    /// its calls that are in no row yet, and later those that still come.
    pub(in crate::discovery::engine::inventory_coordinator) fn refuse_pair_without_provider(
        &mut self,
        key: &PairKey,
    ) {
        let Some((caller, in_row)) = self.pairs.in_row(key) else {
            return;
        };
        let (told, told_ns) = self.pair_drop_base(key);
        self.name_uncounted_calls(caller, in_row, told, "");
        let who = self.with_pid(caller);
        self.pairs.note_refused_pair(*key, who, (told, told_ns));
    }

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
        let (caller, pid) = self.with_pid(caller);
        let who = (Some(caller), pid);
        self.registry
            .note_retirement_count_gap(who, base, absolute, why);
    }

    /// Names the later calls of refused pairs, or adds them to what the
    /// provider has of an unidentified program. Only when no reading of the
    /// pair can come any more: it is forgotten here.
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
                match pair.owner {
                    RefusedOwner::Caller { id, pid } => self.registry.note_retirement_count_gap(
                        (Some(id), pid),
                        pair.told,
                        later.count,
                        "; the earlier calls were settled before and no row takes the rest",
                    ),
                    RefusedOwner::Unidentified { module, .. } => self
                        .registry
                        .note_later_unidentified_calls(module, key.image, later.count - pair.told),
                }
                named = true;
            }
        }
        named
    }
}
