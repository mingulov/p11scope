//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_objects/journal/reservations.rs

use super::*;

impl<C> ReservationTable<C> {
    /// One budgeted step of a single membership release through the
    /// shared pre-debit `gate` (bucket-head load, candidate
    /// inspection, next-link/successor load, linear slot visit — one
    /// unit each, never beyond exhaustion). Returns whether the
    /// release completed plus the removed bytes and charge when a
    /// membership was found and the unlink finished. A missing key
    /// completes with `None` after its bounded lookup. An empty
    /// bucket costs its head load. The caller holds `cursor` across
    /// steps and must not insert, merge or transfer until completion.
    pub(in crate::semantics_objects::journal) fn release_single_step(
        &mut self,
        cursor: &mut SingleReleaseCursor<C>,
        gate: &mut LeafBudget,
    ) -> (bool, Option<(usize, C)>) {
        if matches!(cursor.state, SingleReleaseState::Done) {
            return (true, None);
        }
        loop {
            if gate.remaining() == 0 {
                return (false, None);
            }
            let state = std::mem::replace(&mut cursor.state, SingleReleaseState::Done);
            match state {
                SingleReleaseState::Done => {
                    cursor.state = SingleReleaseState::Done;
                    return (true, None);
                }
                SingleReleaseState::FindingHead { bucket } => {
                    let Some(current) = self.budgeted_head(KEY_LINKS, bucket, gate) else {
                        cursor.state = SingleReleaseState::FindingHead { bucket };
                        return (false, None);
                    };
                    if current == INDEX_NONE {
                        cursor.state = SingleReleaseState::Done;
                        return (true, None);
                    }
                    cursor.state = SingleReleaseState::FindingInspect {
                        bucket,
                        current,
                        prev: INDEX_NONE,
                    };
                }
                SingleReleaseState::FindingInspect {
                    bucket,
                    current,
                    prev,
                } => {
                    if current == INDEX_NONE {
                        cursor.state = SingleReleaseState::Done;
                        return (true, None);
                    }
                    let slot = node_slot(current);
                    let lane = node_lane(current);
                    let role = cursor.role;
                    let target = cursor.key;
                    let Some(snapshot) = self.budgeted_slot_snapshot(slot, role, gate) else {
                        cursor.state = SingleReleaseState::FindingInspect {
                            bucket,
                            current,
                            prev,
                        };
                        return (false, None);
                    };
                    // Buckets mix lanes on collision: the node owns its
                    // own lane's membership, so the lane must match
                    // exactly (pure check on the retained snapshot).
                    if lane == role.index() && snapshot.key == Some(target) {
                        let role_index = role.index();
                        let member = self.slots[slot]
                            .operation
                            .as_mut()
                            .and_then(|op| op.roles[role_index].take())
                            .expect("swept membership retained");
                        self.populations[role_index] -= 1;
                        self.bytes -= member.bytes;
                        let result = (member.bytes, member.charge);
                        let node = node_code(slot, lane);
                        cursor.state = SingleReleaseState::UnlinkingKey {
                            slot,
                            prev,
                            bucket,
                            node,
                            result: Some(result),
                            other_vacant: snapshot.other_vacant,
                            aliases: snapshot.aliases,
                            occ_prev: snapshot.occ_prev,
                            occ_next: snapshot.occ_next,
                        };
                        continue;
                    }
                    cursor.state = SingleReleaseState::FindingNext {
                        bucket,
                        current,
                        prev,
                    };
                }
                SingleReleaseState::FindingNext {
                    bucket,
                    current,
                    prev,
                } => {
                    let slot = node_slot(current);
                    let lane = node_lane(current);
                    let Some(next) = self.budgeted_next(slot, KEY_LINKS, lane, gate) else {
                        cursor.state = SingleReleaseState::FindingNext {
                            bucket,
                            current,
                            prev,
                        };
                        return (false, None);
                    };
                    if next == INDEX_NONE {
                        cursor.state = SingleReleaseState::Done;
                        return (true, None);
                    }
                    cursor.state = SingleReleaseState::FindingInspect {
                        bucket,
                        current: next,
                        prev: current,
                    };
                }
                SingleReleaseState::FindingLinear { next_slot } => {
                    if next_slot >= self.slots.len() {
                        cursor.state = SingleReleaseState::Done;
                        return (true, None);
                    }
                    let at = next_slot;
                    let role = cursor.role;
                    let Some(snapshot) = self.budgeted_slot_snapshot(at, role, gate) else {
                        cursor.state = SingleReleaseState::FindingLinear { next_slot };
                        return (false, None);
                    };
                    let target = cursor.key;
                    if snapshot.key == Some(target) {
                        let role_index = role.index();
                        let member = self.slots[at]
                            .operation
                            .as_mut()
                            .and_then(|op| op.roles[role_index].take())
                            .expect("swept membership retained");
                        self.populations[role_index] -= 1;
                        self.bytes -= member.bytes;
                        let result = (member.bytes, member.charge);
                        if snapshot.other_vacant {
                            Self::occ_unlink_known(
                                &mut self.occ_head,
                                &mut self.occ_tail,
                                &mut self.slots,
                                at,
                                snapshot.occ_prev,
                                snapshot.occ_next,
                            );
                            self.slots[at].operation = None;
                            self.live -= 1;
                        }
                        cursor.state = SingleReleaseState::Done;
                        return (true, Some(result));
                    }
                    cursor.state = SingleReleaseState::FindingLinear { next_slot: at + 1 };
                }
                SingleReleaseState::UnlinkingKey {
                    slot,
                    prev: prev_code,
                    bucket,
                    node,
                    mut result,
                    other_vacant,
                    aliases,
                    occ_prev,
                    occ_next,
                } => {
                    let target_slot = node_slot(node);
                    let target_lane = node_lane(node);
                    let Some(successor) =
                        self.budgeted_next(target_slot, KEY_LINKS, target_lane, gate)
                    else {
                        cursor.state = SingleReleaseState::UnlinkingKey {
                            slot,
                            prev: prev_code,
                            bucket,
                            node,
                            result,
                            other_vacant,
                            aliases,
                            occ_prev,
                            occ_next,
                        };
                        return (false, None);
                    };
                    if prev_code == INDEX_NONE {
                        self.key_heads[bucket] = successor;
                    } else {
                        self.slots[node_slot(prev_code)].next[KEY_LINKS][node_lane(prev_code)] =
                            successor;
                    }
                    let taken = result.take().expect("pending release keeps its charge");
                    if other_vacant {
                        Self::occ_unlink_known(
                            &mut self.occ_head,
                            &mut self.occ_tail,
                            &mut self.slots,
                            slot,
                            occ_prev,
                            occ_next,
                        );
                        self.slots[slot].operation = None;
                        self.live -= 1;
                        cursor.state = SingleReleaseState::UnlinkingAliases {
                            slot,
                            aliases,
                            lane: 0,
                            pending: None,
                            result: Some(taken),
                        };
                        continue;
                    }
                    cursor.state = SingleReleaseState::Done;
                    return (true, Some(taken));
                }
                SingleReleaseState::UnlinkingAliases {
                    slot,
                    aliases,
                    mut lane,
                    mut pending,
                    mut result,
                } => {
                    while lane < ROLES {
                        let id = aliases[lane];
                        if id.is_none() {
                            lane += 1;
                            continue;
                        }
                        let id = id.unwrap();
                        if pending.is_none() {
                            pending = Some(PendingUnlink {
                                plane: ID_LINKS,
                                bucket: Self::id_bucket(id),
                                node: node_code(slot, lane),
                                prev: INDEX_NONE,
                                splice_ready: false,
                            });
                        }
                        let mut unlink = pending.take().unwrap();
                        let done = self.chain_unlink_step(&mut unlink, gate);
                        if !done {
                            cursor.state = SingleReleaseState::UnlinkingAliases {
                                slot,
                                aliases,
                                lane,
                                pending: Some(unlink),
                                result,
                            };
                            return (false, None);
                        }
                        lane += 1;
                        if gate.remaining() == 0 {
                            cursor.state = SingleReleaseState::UnlinkingAliases {
                                slot,
                                aliases,
                                lane,
                                pending: None,
                                result,
                            };
                            return (false, None);
                        }
                        continue;
                    }
                    Self::free_push(&mut self.free_head, &mut self.slots, slot);
                    let taken = result.take().expect("pending release keeps its charge");
                    cursor.state = SingleReleaseState::Done;
                    return (true, Some(taken));
                }
            }
        }
    }

    /// Resource bookkeeping only. The enclosing journal must already own
    /// actual same-wire provenance before it may call this method.
    #[cfg(test)]
    pub(in crate::semantics_objects::journal) fn merge(
        &mut self,
        left: ReservationId,
        right: ReservationId,
    ) -> Result<ReservationId, Refusal> {
        let left = self.id_slot(left).ok_or(Refusal::Foreign)?;
        let right = self.id_slot(right).ok_or(Refusal::Foreign)?;
        if left == right {
            return Ok(self.slots[left].operation.as_ref().unwrap().aliases[0].unwrap());
        }
        let a = self.slots[left].operation.as_ref().unwrap();
        let b = self.slots[right].operation.as_ref().unwrap();
        if a.roles
            .iter()
            .zip(&b.roles)
            .any(|(a, b)| a.is_some() && b.is_some())
        {
            return Err(Refusal::Replay);
        }
        let aliases = a.aliases.iter().flatten().count() + b.aliases.iter().flatten().count();
        if aliases > ROLES {
            return Err(Refusal::Full);
        }
        // Every failure was checked before either original membership moves.
        let mut moved_roles = [(
            0usize,
            RoleKey {
                namespace: 0,
                value: 0,
            },
        ); ROLES];
        let mut moved_roles_len = 0;
        let mut moved_ids = [ReservationId(0); ROLES];
        let mut moved_ids_len = 0;
        if self.indexed() {
            // Gather first: the links live in the slots, so unlinking
            // borrows the same storage the membership is read from.
            let doomed = self.slots[right].operation.as_ref().unwrap();
            for (lane, member) in doomed.roles.iter().enumerate() {
                if let Some(member) = member {
                    moved_roles[moved_roles_len] = (lane, member.key);
                    moved_roles_len += 1;
                }
            }
            for alias in doomed.aliases.iter().flatten() {
                moved_ids[moved_ids_len] = *alias;
                moved_ids_len += 1;
            }
            for (lane, key) in &moved_roles[..moved_roles_len] {
                Self::chain_unlink(
                    &mut self.key_heads,
                    &mut self.slots,
                    KEY_LINKS,
                    Self::key_bucket(Role::at(*lane), *key),
                    node_code(right, *lane),
                );
            }
            // Alias lanes are positional; recover them from the stored order.
            let right_aliases = self.slots[right].operation.as_ref().unwrap().aliases;
            let mut unlink_pos = 0;
            for (lane, alias) in right_aliases.iter().enumerate() {
                if let Some(id) = alias {
                    Self::chain_unlink(
                        &mut self.id_heads,
                        &mut self.slots,
                        ID_LINKS,
                        Self::id_bucket(*id),
                        node_code(right, lane),
                    );
                    debug_assert_eq!(moved_ids[unlink_pos], *id);
                    unlink_pos += 1;
                }
            }
        }
        let right_operation = self.slots[right].operation.take().unwrap();
        let left_operation = self.slots[left].operation.as_mut().unwrap();
        let mut moved_pos = [0usize; ROLES];
        let mut moved_pos_len = 0;
        for alias in right_operation.aliases.into_iter().flatten() {
            let pos = left_operation
                .aliases
                .iter()
                .position(|slot| slot.is_none())
                .unwrap();
            left_operation.aliases[pos] = Some(alias);
            moved_pos[moved_pos_len] = pos;
            moved_pos_len += 1;
        }
        for (destination, source) in left_operation.roles.iter_mut().zip(right_operation.roles) {
            if source.is_some() {
                *destination = source;
            }
        }
        let head = left_operation.aliases[0].unwrap();
        Self::occ_unlink(
            &mut self.occ_head,
            &mut self.occ_tail,
            &mut self.slots,
            right,
        );
        self.live -= 1;
        if self.indexed() {
            for (lane, key) in &moved_roles[..moved_roles_len] {
                Self::chain_link(
                    &mut self.key_heads,
                    &mut self.slots,
                    KEY_LINKS,
                    Self::key_bucket(Role::at(*lane), *key),
                    node_code(left, *lane),
                );
            }
            for (pos, id) in moved_pos[..moved_pos_len]
                .iter()
                .zip(&moved_ids[..moved_ids_len])
            {
                Self::chain_link(
                    &mut self.id_heads,
                    &mut self.slots,
                    ID_LINKS,
                    Self::id_bucket(*id),
                    node_code(left, *pos),
                );
            }
            Self::free_push(&mut self.free_head, &mut self.slots, right);
        }
        Ok(head)
    }

    /// Atomically transfer a role. The old physical charge is returned rather
    /// than dropped: the caller releases it only after its old storage drops.
    #[cfg(test)]
    pub(in crate::semantics_objects::journal) fn transfer(
        &mut self,
        from: Role,
        from_key: RoleKey,
        to: Role,
        to_key: RoleKey,
        bytes: usize,
        charge: C,
    ) -> Result<(ReservationId, usize, C), Refusal> {
        let at = self.key_slot(from, from_key).ok_or(Refusal::Foreign)?;
        let operation = self.slots[at].operation.as_ref().unwrap();
        if from == to
            || self.key_slot(to, to_key).is_some()
            || operation.roles[to.index()].is_some()
        {
            return Err(Refusal::Replay);
        }
        let old_bytes = operation.roles[from.index()].as_ref().unwrap().bytes;
        let total = self
            .bytes
            .checked_sub(old_bytes)
            .and_then(|total| total.checked_add(bytes))
            .ok_or(Refusal::Full)?;
        let operation = self.slots[at].operation.as_mut().unwrap();
        let old = operation.roles[from.index()].take().unwrap();
        operation.roles[to.index()] = Some(Membership {
            key: to_key,
            bytes,
            charge,
        });
        self.populations[from.index()] -= 1;
        self.populations[to.index()] += 1;
        self.bytes = total;
        let head = operation.aliases[0].unwrap();
        if self.indexed() {
            Self::chain_unlink(
                &mut self.key_heads,
                &mut self.slots,
                KEY_LINKS,
                Self::key_bucket(from, from_key),
                node_code(at, from.index()),
            );
            Self::chain_link(
                &mut self.key_heads,
                &mut self.slots,
                KEY_LINKS,
                Self::key_bucket(to, to_key),
                node_code(at, to.index()),
            );
        }
        Ok((head, old.bytes, old.charge))
    }
}
