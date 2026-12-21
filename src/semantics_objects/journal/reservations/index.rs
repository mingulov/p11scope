//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal/reservations.rs

use super::*;

impl<C> ReservationTable<C> {
    pub(in crate::semantics_objects::journal) fn allocation_bytes(
        capacity: usize,
    ) -> Option<usize> {
        capacity.checked_mul(size_of::<TableSlot<C>>())
    }

    pub(in crate::semantics_objects::journal) fn try_new(
        capacity: usize,
    ) -> Result<Self, std::collections::TryReserveError> {
        let mut slots = Vec::new();
        slots.try_reserve_exact(capacity)?;
        slots.resize_with(capacity, TableSlot::vacant);
        // The free chain pops slot 0 first, matching the linear
        // first-vacant order on a fresh table.
        let mut free_head = INDEX_NONE;
        if capacity <= MAX_INDEXED {
            let mut prev = INDEX_NONE;
            for (at, slot) in slots.iter_mut().enumerate().rev() {
                slot.free_next = prev;
                prev = at as u16;
            }
            free_head = prev;
        }
        Ok(Self {
            slots,
            next: 0,
            live: 0,
            bytes: 0,
            populations: [0; ROLES],
            key_heads: [INDEX_NONE; INDEX_BUCKETS],
            id_heads: [INDEX_NONE; INDEX_BUCKETS],
            free_head,
            occ_head: OCC_NONE,
            occ_tail: OCC_NONE,
            #[cfg(test)]
            test_slot_visits: std::cell::Cell::new(0),
            #[cfg(test)]
            test_leaf_reads: std::cell::Cell::new(0),
            #[cfg(test)]
            test_preflight_reads: std::cell::Cell::new(0),
        })
    }

    /// Whether the intrusive index covers this table.
    pub(super) fn indexed(&self) -> bool {
        self.slots.len() <= MAX_INDEXED
    }

    pub(super) fn key_bucket(role: Role, key: RoleKey) -> usize {
        index_hash(&[role.index() as u64, key.namespace, key.value]) as usize % INDEX_BUCKETS
    }

    pub(super) fn id_bucket(id: ReservationId) -> usize {
        index_hash(&[id.0]) as usize % INDEX_BUCKETS
    }

    /// The single budgeted-read gate for reservation leaves: charge
    /// first via `budget`, then load. Returns `None` WITHOUT loading
    /// when the credit is exhausted. Every budgeted head, inspect,
    /// next/successor and slot-visit read goes through these three
    /// methods (one gate, shared across key/ID planes and lookup /
    /// unlink / sweep paths); direct indexing in budgeted paths is
    /// forbidden (see the accessor-only test). Writes (splices,
    /// takes, free-list links) cost nothing: they perform no
    /// chain-dependent read.
    pub(super) fn budgeted_head(
        &self,
        plane: usize,
        bucket: usize,
        budget: &mut LeafBudget,
    ) -> Option<u16> {
        if !budget.try_charge() {
            return None;
        }
        #[cfg(test)]
        self.test_leaf_reads.set(self.test_leaf_reads.get() + 1);
        let heads = if plane == KEY_LINKS {
            &self.key_heads
        } else {
            &self.id_heads
        };
        Some(heads[bucket])
    }

    /// Budgeted next-link / successor load through the single gate.
    pub(super) fn budgeted_next(
        &self,
        slot: usize,
        plane: usize,
        lane: usize,
        budget: &mut LeafBudget,
    ) -> Option<u16> {
        if !budget.try_charge() {
            return None;
        }
        #[cfg(test)]
        self.test_leaf_reads.set(self.test_leaf_reads.get() + 1);
        Some(self.slots[slot].next[plane][lane])
    }

    /// Budgeted occupied-list head load through the single gate: the
    /// first occupied slot, if any. Billed like an index-head load.
    pub(super) fn budgeted_occ_head(&self, budget: &mut LeafBudget) -> Option<u32> {
        if !budget.try_charge() {
            return None;
        }
        #[cfg(test)]
        self.test_leaf_reads.set(self.test_leaf_reads.get() + 1);
        Some(self.occ_head)
    }

    /// Budgeted candidate inspection through the single gate: whether
    /// the node at (`slot`, `lane`) owns `role`/`key`.
    pub(super) fn budgeted_match(
        &self,
        slot: usize,
        lane: usize,
        role: Role,
        key: RoleKey,
        budget: &mut LeafBudget,
    ) -> Option<bool> {
        if !budget.try_charge() {
            return None;
        }
        #[cfg(test)]
        self.test_leaf_reads.set(self.test_leaf_reads.get() + 1);
        Some(
            lane == role.index()
                && self.slots[slot]
                    .operation
                    .as_ref()
                    .is_some_and(|op| op.roles[lane].as_ref().is_some_and(|m| m.key == key)),
        )
    }

    /// Budgeted sweep/scan slot visit through the single gate: the
    /// retained key for `role` at `at`, if any.
    pub(super) fn budgeted_slot_key(
        &self,
        at: usize,
        role: Role,
        budget: &mut LeafBudget,
    ) -> Option<Option<RoleKey>> {
        if !budget.try_charge() {
            return None;
        }
        #[cfg(test)]
        self.test_leaf_reads.set(self.test_leaf_reads.get() + 1);
        Some(
            self.slots[at]
                .operation
                .as_ref()
                .and_then(|op| op.roles[role.index()].as_ref())
                .map(|member| member.key),
        )
    }

    /// Budgeted sweep/scan slot snapshot through the single gate: one
    /// charged slot access (1 leaf), including the occupied-list
    /// neighbors. The caller retains the snapshot across yields, so
    /// later vacancy, alias and advance decisions never re-read the
    /// slot.
    pub(super) fn budgeted_slot_snapshot(
        &self,
        at: usize,
        role: Role,
        budget: &mut LeafBudget,
    ) -> Option<SlotSnapshot> {
        if !budget.try_charge() {
            return None;
        }
        #[cfg(test)]
        self.test_leaf_reads.set(self.test_leaf_reads.get() + 1);
        let operation = self.slots[at].operation.as_ref();
        Some(SlotSnapshot {
            key: operation
                .and_then(|op| op.roles[role.index()].as_ref())
                .map(|member| member.key),
            occupied: operation.is_some(),
            other_vacant: operation.is_none_or(|op| {
                op.roles
                    .iter()
                    .enumerate()
                    .all(|(lane, member)| lane == role.index() || member.is_none())
            }),
            aliases: operation.map_or([None; ROLES], |op| op.aliases),
            occ_prev: self.slots[at].occ_prev,
            occ_next: self.slots[at].occ_next,
        })
    }

    /// Push a node onto its bucket chain. State is taken explicitly
    /// so maintenance sites can sequence their own borrows.
    pub(super) fn chain_link(
        heads: &mut [u16; INDEX_BUCKETS],
        slots: &mut [TableSlot<C>],
        plane: usize,
        bucket: usize,
        node: u16,
    ) {
        slots[node_slot(node)].next[plane][node_lane(node)] = heads[bucket];
        heads[bucket] = node;
    }

    /// Drop a node from its bucket chain. The node must be linked:
    /// every present membership and alias is linked exactly once.
    pub(super) fn chain_unlink(
        heads: &mut [u16; INDEX_BUCKETS],
        slots: &mut [TableSlot<C>],
        plane: usize,
        bucket: usize,
        node: u16,
    ) {
        if heads[bucket] == node {
            heads[bucket] = slots[node_slot(node)].next[plane][node_lane(node)];
            return;
        }
        let mut prev = heads[bucket];
        loop {
            assert_ne!(prev, INDEX_NONE, "indexed node linked");
            let next = slots[node_slot(prev)].next[plane][node_lane(prev)];
            if next == node {
                slots[node_slot(prev)].next[plane][node_lane(prev)] =
                    slots[node_slot(node)].next[plane][node_lane(node)];
                return;
            }
            prev = next;
        }
    }

    /// Resumable chain unlink through the single pre-debit gate
    /// (`INDEX_NONE` in `prev` starts at the head, `splice_ready`
    /// completes a retained splice). Drives at most the remaining
    /// `budget` leaves this call (head, predecessor and
    /// target-successor loads, one unit each, never beyond
    /// exhaustion: a refused charge yields WITHOUT loading). Returns
    /// whether the splice completed. When the budget ends at the
    /// discovered splice position, the unlink yields with
    /// `splice_ready` set and the chain unchanged, so the next
    /// step's successor load is exact.
    pub(super) fn chain_unlink_step(
        &mut self,
        pending: &mut PendingUnlink,
        budget: &mut LeafBudget,
    ) -> bool {
        if pending.splice_ready {
            let target_slot = node_slot(pending.node);
            let target_lane = node_lane(pending.node);
            let plane = pending.plane;
            let Some(successor) = self.budgeted_next(target_slot, plane, target_lane, budget)
            else {
                return false;
            };
            if pending.prev == INDEX_NONE {
                let heads = if plane == KEY_LINKS {
                    &mut self.key_heads
                } else {
                    &mut self.id_heads
                };
                heads[pending.bucket] = successor;
            } else {
                let prev_slot = node_slot(pending.prev);
                let prev_lane = node_lane(pending.prev);
                self.slots[prev_slot].next[plane][prev_lane] = successor;
            }
            pending.splice_ready = false;
            return true;
        }
        if pending.prev == INDEX_NONE {
            let plane = pending.plane;
            let bucket = pending.bucket;
            let Some(head) = self.budgeted_head(plane, bucket, budget) else {
                return false;
            };
            if head == pending.node {
                let target_slot = node_slot(pending.node);
                let target_lane = node_lane(pending.node);
                let Some(successor) = self.budgeted_next(target_slot, plane, target_lane, budget)
                else {
                    pending.splice_ready = true;
                    return false;
                };
                let heads = if plane == KEY_LINKS {
                    &mut self.key_heads
                } else {
                    &mut self.id_heads
                };
                heads[bucket] = successor;
                return true;
            }
            pending.prev = head;
            assert_ne!(pending.prev, INDEX_NONE, "indexed node linked");
            if budget.remaining() == 0 {
                return false;
            }
        }
        loop {
            let prev_slot = node_slot(pending.prev);
            let prev_lane = node_lane(pending.prev);
            let plane = pending.plane;
            let Some(next) = self.budgeted_next(prev_slot, plane, prev_lane, budget) else {
                return false;
            };
            if next == pending.node {
                let node_slot = node_slot(pending.node);
                let node_lane = node_lane(pending.node);
                let Some(successor) = self.budgeted_next(node_slot, plane, node_lane, budget)
                else {
                    pending.splice_ready = true;
                    return false;
                };
                self.slots[prev_slot].next[plane][prev_lane] = successor;
                return true;
            }
            pending.prev = next;
            assert_ne!(pending.prev, INDEX_NONE, "indexed node linked");
            if budget.remaining() == 0 {
                return false;
            }
        }
    }

    /// Append a fresh operation to the occupied list, keeping
    /// insertion order. State is taken explicitly so maintenance sites
    /// can sequence their own borrows.
    pub(super) fn occ_push(head: &mut u32, tail: &mut u32, slots: &mut [TableSlot<C>], at: usize) {
        debug_assert!(
            slots[at].occ_prev == OCC_NONE && slots[at].occ_next == OCC_NONE,
            "a fresh operation links exactly once"
        );
        let node = occ_link(at);
        slots[at].occ_prev = *tail;
        if *tail != OCC_NONE {
            slots[*tail as usize].occ_next = node;
        } else {
            *head = node;
        }
        *tail = node;
    }

    /// Drop a vacated slot from the occupied list with its retained
    /// neighbors (no reads: the caller snapshotted them at the charged
    /// visit). Writes only, like splices.
    pub(super) fn occ_unlink_known(
        head: &mut u32,
        tail: &mut u32,
        slots: &mut [TableSlot<C>],
        at: usize,
        prev: u32,
        next: u32,
    ) {
        if prev == OCC_NONE {
            *head = next;
        } else {
            slots[prev as usize].occ_next = next;
        }
        if next == OCC_NONE {
            *tail = prev;
        } else {
            slots[next as usize].occ_prev = prev;
        }
        slots[at].occ_prev = OCC_NONE;
        slots[at].occ_next = OCC_NONE;
    }

    /// Drop a vacated slot from the occupied list (synchronous paths,
    /// which read links unbilled like the synchronous chain unlink).
    pub(super) fn occ_unlink(
        head: &mut u32,
        tail: &mut u32,
        slots: &mut [TableSlot<C>],
        at: usize,
    ) {
        let prev = slots[at].occ_prev;
        let next = slots[at].occ_next;
        debug_assert!(
            (prev == OCC_NONE) == (*head == occ_link(at)),
            "the head agrees with the unlinked slot"
        );
        debug_assert!(
            (next == OCC_NONE) == (*tail == occ_link(at)),
            "the tail agrees with the unlinked slot"
        );
        Self::occ_unlink_known(head, tail, slots, at, prev, next);
    }

    /// Pop the first vacant slot from the intrusive free list.
    pub(super) fn free_pop(head: &mut u16, slots: &mut [TableSlot<C>]) -> Option<usize> {
        let at = *head;
        if at == INDEX_NONE {
            return None;
        }
        *head = slots[at as usize].free_next;
        slots[at as usize].free_next = INDEX_NONE;
        Some(at as usize)
    }

    /// Return a vacated slot to the intrusive free list.
    pub(super) fn free_push(head: &mut u16, slots: &mut [TableSlot<C>], at: usize) {
        slots[at].free_next = *head;
        *head = at as u16;
    }

    /// Restore one popped slot to the intrusive free list after a
    /// refused commit: the pop's head advance is undone exactly (no
    /// yield or table mutation may run between the pop and this
    /// call, so the head is unchanged and the push restores it). A
    /// write only: no chain-dependent read, no gate charge.
    pub(in crate::semantics_objects::journal) fn free_restore(&mut self, at: usize) {
        debug_assert!(
            self.slots[at].operation.is_none(),
            "only a popped vacancy restores"
        );
        // Unindexed tables scanned (no list pop), so nothing restores.
        if !self.indexed() {
            return;
        }
        Self::free_push(&mut self.free_head, &mut self.slots, at);
    }
}
