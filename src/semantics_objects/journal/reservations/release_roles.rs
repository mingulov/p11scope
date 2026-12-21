//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal/reservations.rs

use super::*;

impl<C> ReservationTable<C> {
    pub(in crate::semantics_objects::journal) fn release_role(&mut self, role: Role) {
        // Synchronous callers drain the same budgeted sweep without
        // yielding: each internal step still honors the leaf budget.
        let mut cursor = ReleaseRoleCursor::new();
        loop {
            let mut gate = LeafBudget::new(64);
            if self.release_role_step(role, &mut cursor, &mut gate) {
                break;
            }
        }
    }

    /// One budgeted sweep step over `role` through the shared
    /// pre-debit `gate` (occupied-slot visits plus chain-link reads:
    /// list-head, bucket-head, predecessor and target-successor
    /// loads, one unit each, never beyond exhaustion). Vacant slots
    /// are never visited. Returns whether the sweep completed. The
    /// caller holds `cursor` across steps and must not insert, merge
    /// or transfer until completion.
    pub(in crate::semantics_objects::journal) fn release_role_step(
        &mut self,
        role: Role,
        cursor: &mut ReleaseRoleCursor,
        gate: &mut LeafBudget,
    ) -> bool {
        let indexed = self.indexed();
        loop {
            if gate.remaining() == 0 {
                return false;
            }
            if let Some(mut pending) = cursor.pending_alias_unlink.take() {
                let done = self.chain_unlink_step(&mut pending, gate);
                if !done {
                    cursor.pending_alias_unlink = Some(pending);
                    return false;
                }
                cursor.pending_alias_lane += 1;
                continue;
            }
            if let Some(at) = cursor.pending_alias_slot {
                // The slot was cleared at vacate time; its aliases live in
                // the cursor snapshot until the free push. Unlink the next
                // present lane, or finish the slot when none remain.
                let mut advanced = false;
                while cursor.pending_alias_lane < ROLES {
                    let lane = cursor.pending_alias_lane;
                    if let Some(id) = cursor.pending_alias_ids[lane] {
                        cursor.pending_alias_unlink = Some(PendingUnlink {
                            plane: ID_LINKS,
                            bucket: Self::id_bucket(id),
                            node: node_code(at, lane),
                            prev: INDEX_NONE,
                            splice_ready: false,
                        });
                        advanced = true;
                        break;
                    }
                    cursor.pending_alias_lane += 1;
                }
                if !advanced {
                    if indexed {
                        Self::free_push(&mut self.free_head, &mut self.slots, at);
                    }
                    cursor.pending_alias_slot = None;
                    cursor.pending_alias_ids = [None; ROLES];
                }
                continue;
            }
            if let Some(mut pending) = cursor.pending_key.take() {
                let done = self.chain_unlink_step(&mut pending.unlink, gate);
                if !done {
                    cursor.pending_key = Some(pending);
                    return false;
                }
                // The advance past this slot was stashed at its visit.
                if pending.other_vacant {
                    self.clear_vacated_slot(
                        pending.slot,
                        cursor,
                        pending.aliases,
                        pending.occ_prev,
                        pending.occ_next,
                    );
                }
                continue;
            }
            let at = match cursor.next_occ {
                // A fresh sweep bills its list-head load like an
                // index-head load, then stashes it: a yield before the
                // first visit never re-reads the head.
                None => {
                    let Some(head) = self.budgeted_occ_head(gate) else {
                        return false;
                    };
                    if head == OCC_NONE {
                        return true;
                    }
                    cursor.next_occ = Some(head);
                    head as usize
                }
                Some(next) => {
                    if next == OCC_NONE {
                        return true;
                    }
                    next as usize
                }
            };
            let Some(snapshot) = self.budgeted_slot_snapshot(at, role, gate) else {
                return false;
            };
            // Advance past this slot before its unlinks: later yields
            // resume beyond it, so the visit never repeats even when
            // its unlinks span credits.
            cursor.next_occ = Some(snapshot.occ_next);
            if let Some(key) = snapshot.key {
                let member = self.slots[at]
                    .operation
                    .as_mut()
                    .and_then(|operation| operation.roles[role.index()].take())
                    .expect("swept membership retained");
                self.populations[role.index()] -= 1;
                self.bytes -= member.bytes;
                drop(member);
                if indexed {
                    cursor.pending_key = Some(PendingKeyUnlink {
                        unlink: PendingUnlink {
                            plane: KEY_LINKS,
                            bucket: Self::key_bucket(role, key),
                            node: node_code(at, role.index()),
                            prev: INDEX_NONE,
                            splice_ready: false,
                        },
                        slot: at,
                        other_vacant: snapshot.other_vacant,
                        aliases: snapshot.aliases,
                        occ_prev: snapshot.occ_prev,
                        occ_next: snapshot.occ_next,
                    });
                    continue;
                }
                if snapshot.other_vacant {
                    self.clear_vacated_slot(
                        at,
                        cursor,
                        snapshot.aliases,
                        snapshot.occ_prev,
                        snapshot.occ_next,
                    );
                    continue;
                }
                continue;
            }
            if snapshot.occupied && snapshot.other_vacant {
                self.clear_vacated_slot(
                    at,
                    cursor,
                    snapshot.aliases,
                    snapshot.occ_prev,
                    snapshot.occ_next,
                );
            }
        }
    }

    /// Clear a vacated slot, drop it from the occupied list with its
    /// retained neighbors, and queue its retained alias unlinks in
    /// the cursor. The slot's chain links stay (dangling but linked)
    /// until each alias splice completes; lookups skip the cleared
    /// operation meanwhile. Unindexed tables never linked aliases, so
    /// they finish immediately. Reads nothing: vacancy, aliases and
    /// neighbors were snapshotted at the charged visit.
    pub(super) fn clear_vacated_slot(
        &mut self,
        at: usize,
        cursor: &mut ReleaseRoleCursor,
        aliases: [Option<ReservationId>; ROLES],
        occ_prev: u32,
        occ_next: u32,
    ) {
        Self::occ_unlink_known(
            &mut self.occ_head,
            &mut self.occ_tail,
            &mut self.slots,
            at,
            occ_prev,
            occ_next,
        );
        self.slots[at].operation = None;
        self.live -= 1;
        if !self.indexed() {
            return;
        }
        cursor.pending_alias_slot = Some(at);
        cursor.pending_alias_lane = 0;
        cursor.pending_alias_ids = aliases;
    }

    pub(super) fn key_slot(&self, role: Role, key: RoleKey) -> Option<usize> {
        if self.indexed() {
            #[cfg(test)]
            self.test_preflight_reads
                .set(self.test_preflight_reads.get() + 1);
            let mut code = self.key_heads[Self::key_bucket(role, key)];
            while code != INDEX_NONE {
                #[cfg(test)]
                self.test_slot_visits.set(self.test_slot_visits.get() + 1);
                #[cfg(test)]
                self.test_preflight_reads
                    .set(self.test_preflight_reads.get() + 1);
                let slot = node_slot(code);
                let lane = node_lane(code);
                // Buckets mix lanes on collision: the node owns its own
                // lane's membership, so the lane must match exactly.
                if lane == role.index()
                    && self.slots[slot]
                        .operation
                        .as_ref()
                        .is_some_and(|operation| {
                            operation.roles[lane]
                                .as_ref()
                                .is_some_and(|member| member.key == key)
                        })
                {
                    return Some(slot);
                }
                #[cfg(test)]
                self.test_preflight_reads
                    .set(self.test_preflight_reads.get() + 1);
                code = self.slots[slot].next[KEY_LINKS][lane];
            }
            return None;
        }
        self.slots.iter().position(|slot| {
            #[cfg(test)]
            self.test_slot_visits.set(self.test_slot_visits.get() + 1);
            #[cfg(test)]
            self.test_preflight_reads
                .set(self.test_preflight_reads.get() + 1);
            slot.operation.as_ref().is_some_and(|operation| {
                operation.roles[role.index()]
                    .as_ref()
                    .is_some_and(|member| member.key == key)
            })
        })
    }

    pub(super) fn id_slot(&self, id: ReservationId) -> Option<usize> {
        if self.indexed() {
            #[cfg(test)]
            self.test_preflight_reads
                .set(self.test_preflight_reads.get() + 1);
            let mut code = self.id_heads[Self::id_bucket(id)];
            while code != INDEX_NONE {
                #[cfg(test)]
                self.test_slot_visits.set(self.test_slot_visits.get() + 1);
                #[cfg(test)]
                self.test_preflight_reads
                    .set(self.test_preflight_reads.get() + 1);
                let slot = node_slot(code);
                let lane = node_lane(code);
                if self.slots[slot]
                    .operation
                    .as_ref()
                    .is_some_and(|operation| operation.aliases[lane] == Some(id))
                {
                    return Some(slot);
                }
                #[cfg(test)]
                self.test_preflight_reads
                    .set(self.test_preflight_reads.get() + 1);
                code = self.slots[slot].next[ID_LINKS][lane];
            }
            return None;
        }
        self.slots.iter().position(|slot| {
            #[cfg(test)]
            self.test_slot_visits.set(self.test_slot_visits.get() + 1);
            #[cfg(test)]
            self.test_preflight_reads
                .set(self.test_preflight_reads.get() + 1);
            slot.operation
                .as_ref()
                .is_some_and(|operation| operation.aliases.contains(&Some(id)))
        })
    }

    /// Test-only linear oracles: the old scan algorithms, kept pure
    /// (no cost counting) so the differential test can compare old
    /// against new on every lookup.
    #[cfg(test)]
    pub(super) fn key_slot_linear_for_test(&self, role: Role, key: RoleKey) -> Option<usize> {
        self.slots.iter().position(|slot| {
            slot.operation.as_ref().is_some_and(|operation| {
                operation.roles[role.index()]
                    .as_ref()
                    .is_some_and(|member| member.key == key)
            })
        })
    }

    #[cfg(test)]
    pub(super) fn id_slot_linear_for_test(&self, id: ReservationId) -> Option<usize> {
        self.slots.iter().position(|slot| {
            slot.operation
                .as_ref()
                .is_some_and(|operation| operation.aliases.contains(&Some(id)))
        })
    }

    /// Test-only indexed-lookup probes for the differential test.
    #[cfg(test)]
    pub(in crate::semantics_objects::journal) fn key_slot_for_test(
        &self,
        role: Role,
        key: RoleKey,
    ) -> Option<usize> {
        self.key_slot(role, key)
    }

    #[cfg(test)]
    pub(in crate::semantics_objects::journal) fn id_slot_for_test(
        &self,
        id: ReservationId,
    ) -> Option<usize> {
        self.id_slot(id)
    }

    /// Test-only free-list census: listed slots plus live operations
    /// always cover the table. The walk is fuel-capped, so a corrupt
    /// list fails loudly instead of hanging the test.
    #[cfg(test)]
    pub(in crate::semantics_objects::journal) fn free_list_len_for_test(&self) -> usize {
        if !self.indexed() {
            return self
                .slots
                .iter()
                .filter(|slot| slot.operation.is_none())
                .count();
        }
        let mut len = 0;
        let mut at = self.free_head;
        while at != INDEX_NONE && len <= self.slots.len() {
            len += 1;
            at = self.slots[at as usize].free_next;
        }
        len
    }
}
