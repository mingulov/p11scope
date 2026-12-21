//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal/reservations.rs

use super::*;

impl<C> ReservationTable<C> {
    /// IDs are never recycled. A previously minted ID is released only
    /// after its entire operation (including every merged alias/role) left
    /// the table; a reused physical slot does not revive that identity.
    pub(in crate::semantics_objects::journal) fn reservation_is_released(
        &self,
        id: ReservationId,
    ) -> bool {
        id.0 != 0 && id.0 <= self.next && self.id_slot(id).is_none()
    }

    pub(in crate::semantics_objects::journal) fn preflight(
        &self,
        role: Role,
        key: RoleKey,
        existing: Option<ReservationId>,
        bytes: usize,
    ) -> Result<(), Refusal> {
        if self.key_slot(role, key).is_some() {
            return Err(Refusal::Replay);
        }
        if self.bytes.checked_add(bytes).is_none() {
            return Err(Refusal::Full);
        }
        match existing {
            Some(id) => {
                let at = self.id_slot(id).ok_or(Refusal::Foreign)?;
                if self.slots[at].operation.as_ref().unwrap().roles[role.index()].is_some() {
                    return Err(Refusal::Replay);
                }
            }
            None => {
                if self.live >= self.slots.len() || self.next.checked_add(1).is_none() {
                    return Err(Refusal::Full);
                }
            }
        }
        Ok(())
    }

    pub(in crate::semantics_objects::journal) fn insert(
        &mut self,
        role: Role,
        key: RoleKey,
        existing: Option<ReservationId>,
        bytes: usize,
        charge: C,
    ) -> Result<ReservationId, Refusal> {
        self.preflight(role, key, existing, bytes)?;
        self.insert_prechecked(role, key, existing, bytes, charge)
    }

    /// Insert after a successful [`Self::preflight`] with no yield or
    /// table mutation between (the synchronous charge path): skips
    /// the second preflight's duplicate chain walks (one key walk, or
    /// one key plus one id walk when joining), halving mint reads.
    /// Callers that yield between preflight and insert must use
    /// [`Self::insert`] (which re-checks). The `existing` operation
    /// lookup for `at` still walks once (its index is needed).
    pub(in crate::semantics_objects::journal) fn insert_prechecked(
        &mut self,
        role: Role,
        key: RoleKey,
        existing: Option<ReservationId>,
        bytes: usize,
        charge: C,
    ) -> Result<ReservationId, Refusal> {
        let at = match existing {
            Some(id) => self.id_slot(id).expect("preflight retained the operation"),
            None => {
                let at = if self.indexed() {
                    #[cfg(test)]
                    self.test_preflight_reads
                        .set(self.test_preflight_reads.get() + 1);
                    Self::free_pop(&mut self.free_head, &mut self.slots)
                        .expect("preflight retained a slot")
                } else {
                    self.slots
                        .iter()
                        .position(|slot| {
                            #[cfg(test)]
                            self.test_slot_visits.set(self.test_slot_visits.get() + 1);
                            #[cfg(test)]
                            self.test_preflight_reads
                                .set(self.test_preflight_reads.get() + 1);
                            slot.operation.is_none()
                        })
                        .expect("preflight retained a slot")
                };
                self.init_fresh_operation(at);
                at
            }
        };
        Ok(self.attach_role_member(role, key, bytes, charge, at))
    }

    /// Initialize a fresh operation in a popped slot: mint its never
    /// recycled id, link its id node, list it occupied, count it
    /// live. Shared by the synchronous insert and the budgeted mint
    /// commit so the two cannot drift.
    pub(in crate::semantics_objects::journal) fn init_fresh_operation(&mut self, at: usize) {
        let id = ReservationId(self.next + 1);
        let mut aliases = [None; ROLES];
        aliases[0] = Some(id);
        self.slots[at].operation = Some(Operation {
            aliases,
            roles: std::array::from_fn(|_| None),
        });
        self.next = id.0;
        self.live += 1;
        Self::occ_push(&mut self.occ_head, &mut self.occ_tail, &mut self.slots, at);
        if self.indexed() {
            Self::chain_link(
                &mut self.id_heads,
                &mut self.slots,
                ID_LINKS,
                Self::id_bucket(id),
                node_code(at, 0),
            );
        }
    }

    /// Attach one role membership to its retained slot: store the
    /// member, count population and bytes, link its key node, and
    /// return the operation's head id. Shared by the synchronous
    /// insert and the budgeted mint commit.
    pub(in crate::semantics_objects::journal) fn attach_role_member(
        &mut self,
        role: Role,
        key: RoleKey,
        bytes: usize,
        charge: C,
        at: usize,
    ) -> ReservationId {
        let operation = self.slots[at].operation.as_mut().unwrap();
        operation.roles[role.index()] = Some(Membership { key, bytes, charge });
        self.populations[role.index()] += 1;
        self.bytes += bytes;
        let head = operation.aliases[0].unwrap();
        if self.indexed() {
            Self::chain_link(
                &mut self.key_heads,
                &mut self.slots,
                KEY_LINKS,
                Self::key_bucket(role, key),
                node_code(at, role.index()),
            );
        }
        head
    }
}
