//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal/reservations.rs

use super::*;

impl<C> ReservationTable<C> {
    pub(in crate::semantics_objects::journal) fn release(
        &mut self,
        role: Role,
        key: RoleKey,
    ) -> Option<(usize, C)> {
        let at = self.key_slot(role, key)?;
        if self.indexed() {
            Self::chain_unlink(
                &mut self.key_heads,
                &mut self.slots,
                KEY_LINKS,
                Self::key_bucket(role, key),
                node_code(at, role.index()),
            );
        }
        let operation = self.slots[at].operation.as_mut().unwrap();
        let member = operation.roles[role.index()].take().unwrap();
        self.bytes -= member.bytes;
        self.populations[role.index()] -= 1;
        if operation.roles.iter().all(Option::is_none) {
            let aliases = operation.aliases;
            Self::occ_unlink(&mut self.occ_head, &mut self.occ_tail, &mut self.slots, at);
            self.slots[at].operation = None;
            self.live -= 1;
            if self.indexed() {
                for (lane, alias) in aliases.iter().enumerate() {
                    if let Some(id) = alias {
                        Self::chain_unlink(
                            &mut self.id_heads,
                            &mut self.slots,
                            ID_LINKS,
                            Self::id_bucket(*id),
                            node_code(at, lane),
                        );
                    }
                }
                Self::free_push(&mut self.free_head, &mut self.slots, at);
            }
        }
        Some((member.bytes, member.charge))
    }

    /// Initial cursor for one budgeted membership release.
    pub(in crate::semantics_objects::journal) fn single_release_cursor(
        &self,
        role: Role,
        key: RoleKey,
    ) -> SingleReleaseCursor<C> {
        if self.indexed() {
            SingleReleaseCursor {
                role,
                key,
                state: SingleReleaseState::FindingHead {
                    bucket: Self::key_bucket(role, key),
                },
            }
        } else {
            SingleReleaseCursor {
                role,
                key,
                state: SingleReleaseState::FindingLinear { next_slot: 0 },
            }
        }
    }

    /// Initial cursor for one budgeted mint-preflight walk.
    pub(in crate::semantics_objects::journal) fn mint_walk_cursor(
        &self,
        role: Role,
        key: RoleKey,
    ) -> MintWalkCursor {
        if self.indexed() {
            MintWalkCursor {
                role,
                key,
                state: MintWalkState::FindingHead {
                    bucket: Self::key_bucket(role, key),
                },
            }
        } else {
            MintWalkCursor {
                role,
                key,
                state: MintWalkState::FindingLinear { next_slot: 0 },
            }
        }
    }

    /// One budgeted mint-preflight step through the shared pre-debit
    /// `gate` (bucket-head load, candidate inspection, next-link
    /// load, linear slot visit — one unit each, never beyond
    /// exhaustion). Returns whether the walk finished and, when it
    /// did, whether the key missed (true) or hit (false). The caller
    /// holds `cursor` across steps and must not insert, merge or
    /// transfer until completion.
    pub(in crate::semantics_objects::journal) fn mint_walk_step(
        &self,
        cursor: &mut MintWalkCursor,
        gate: &mut LeafBudget,
    ) -> Option<bool> {
        loop {
            if gate.remaining() == 0 {
                return None;
            }
            match cursor.state {
                MintWalkState::FindingHead { bucket } => {
                    let current = self.budgeted_head(KEY_LINKS, bucket, gate)?;
                    if current == INDEX_NONE {
                        cursor.state = MintWalkState::Miss;
                        return Some(true);
                    }
                    cursor.state = MintWalkState::FindingInspect { bucket, current };
                }
                MintWalkState::FindingInspect { bucket, current } => {
                    if current == INDEX_NONE {
                        cursor.state = MintWalkState::Miss;
                        return Some(true);
                    }
                    let slot = node_slot(current);
                    let lane = node_lane(current);
                    let role = cursor.role;
                    let target = cursor.key;
                    let found = self.budgeted_match(slot, lane, role, target, gate)?;
                    if found {
                        cursor.state = MintWalkState::Hit;
                        return Some(false);
                    }
                    cursor.state = MintWalkState::FindingNext { bucket, current };
                }
                MintWalkState::FindingNext { bucket, current } => {
                    let slot = node_slot(current);
                    let lane = node_lane(current);
                    let next = self.budgeted_next(slot, KEY_LINKS, lane, gate)?;
                    if next == INDEX_NONE {
                        cursor.state = MintWalkState::Miss;
                        return Some(true);
                    }
                    cursor.state = MintWalkState::FindingInspect {
                        bucket,
                        current: next,
                    };
                }
                MintWalkState::FindingLinear { next_slot } => {
                    if next_slot >= self.slots.len() {
                        cursor.state = MintWalkState::Miss;
                        return Some(true);
                    }
                    let role = cursor.role;
                    let key = self.budgeted_slot_key(next_slot, role, gate)?;
                    if key == Some(cursor.key) {
                        cursor.state = MintWalkState::Hit;
                        return Some(false);
                    }
                    cursor.state = MintWalkState::FindingLinear {
                        next_slot: next_slot + 1,
                    };
                }
                MintWalkState::Miss => {
                    return Some(true);
                }
                MintWalkState::Hit => {
                    return Some(false);
                }
            }
        }
    }

    /// Budgeted free-slot pop through the single pre-debit gate: one
    /// leaf for the free-list pop (head + link as one alloc-read,
    /// matching the sync-walk count). `Yield` returns WITHOUT popping
    /// when the credit is exhausted (caller yields); `Full` reports
    /// no vacant slot (caller refuses). Unindexed tables keep no free
    /// list, so they scan for a vacancy linearly instead — one leaf
    /// per visited slot, resuming at `resume` and saving the next
    /// visit there on `Yield`, so retries progress across credits
    /// and `Full` waits for full coverage. A restored slot re-scans
    /// from its own index (the caller resets `resume` to it).
    /// Production tables are indexed; the linear arm keeps larger
    /// tables honest.
    ///
    /// Retention: the linear scan never revisits indices below
    /// `resume` within one cursor, so a slot freed behind the cursor
    /// waits for a fresh cursor — which every new mint starts with
    /// (`free_scan` zero) — rather than being lost. The one
    /// in-cursor exception is the link-grant restore protocol above.
    /// Indexed tables pop from their free list and never read
    /// `resume`, so the rule touches unindexed tables only.
    pub(in crate::semantics_objects::journal) fn budgeted_free_pop(
        &mut self,
        resume: &mut usize,
        gate: &mut LeafBudget,
    ) -> FreePopOutcome {
        if !self.indexed() {
            for (at, slot) in self.slots.iter().enumerate().skip(*resume) {
                if !gate.try_charge() {
                    *resume = at;
                    return FreePopOutcome::Yield;
                }
                #[cfg(test)]
                self.test_leaf_reads.set(self.test_leaf_reads.get() + 1);
                if slot.operation.is_none() {
                    *resume = at + 1;
                    return FreePopOutcome::Slot(at);
                }
            }
            *resume = self.slots.len();
            return FreePopOutcome::Full;
        }
        if !gate.try_charge() {
            return FreePopOutcome::Yield;
        }
        #[cfg(test)]
        self.test_leaf_reads.set(self.test_leaf_reads.get() + 1);
        match Self::free_pop(&mut self.free_head, &mut self.slots) {
            Some(at) => FreePopOutcome::Slot(at),
            None => FreePopOutcome::Full,
        }
    }
}
