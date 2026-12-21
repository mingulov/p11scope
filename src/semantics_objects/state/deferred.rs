//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/state.rs

use super::*;

impl ModelState {
    /// Mint one deferred origin at a PENDING object END (6.07b
    /// §2.1–§2.2): the origin ticket, H0 position and catalog function
    /// (F1), domain and proof generation (F2), acting session
    /// incarnation or `None` (F3), and per-input frozen verdicts
    /// (F4–F6). Emits `DeferredMinted` on every mint (even with zero
    /// frozen inputs); a duplicate key mints nothing and resolves
    /// `AmbiguousOutcome` instead (first wins).
    pub(super) fn mint_deferred(
        &mut self,
        token: CallToken,
        call: &PendingCall,
        session: Option<SessionIncarnation>,
        interference: Option<ObjectGap>,
        effects: &mut ObjectEffects,
        ledger: &mut super::super::journal::StagingLedger,
    ) {
        // F4 key-use rule, per arm exactly as the Ok path: creation
        // freezes a use only for derive/unwrap; access freezes a use
        // for Access/OperationImport except GetObjectSize; destroy,
        // find and attributes never freeze a key use. KEM freezes no
        // positive at all (see below): its deferred inputs stay
        // unproven even though the Ok path counts a key use.
        let key_use = match call.kind {
            CallKind::Object(action) => match creation_family(action) {
                Some(CreationFamily::Derive | CreationFamily::Unwrap) => true,
                Some(_) => false,
                None => {
                    matches!(action, ObjectAction::Access | ObjectAction::OperationImport)
                        && !is_function(call.function, "C_GetObjectSize")
                }
            },
            _ => false,
        };
        // KEM deferred origins mint their uncertainty record but
        // freeze no positive: completion can never redeem a frozen
        // KEM use. The pending-result uncertainty is preserved.
        let kem_no_freeze = match call.kind {
            CallKind::Object(action) => matches!(
                creation_family(action),
                Some(CreationFamily::Encapsulate | CreationFamily::Decapsulate)
            ),
            _ => false,
        };
        let mut inputs = [DeferredInput::Absent; 2];
        if let Some(s) = session {
            for (index, slot) in inputs.iter_mut().enumerate() {
                *slot = match call.snapshot.inputs[index] {
                    OriginState::Absent => DeferredInput::Absent,
                    OriginState::Unproven(reason) => DeferredInput::Unproven(reason),
                    OriginState::Settled(_) if kem_no_freeze => {
                        DeferredInput::Unproven(ObjectGap::PendingResultUnavailable)
                    }
                    OriginState::Settled(id) => match call.inputs[index] {
                        HandleInput::Value(handle)
                            if self.domains[&call.domain].bindings.get(&(s, handle))
                                == Some(&Binding::View(id)) =>
                        {
                            match self.objects.get(&id) {
                                Some(view) => DeferredInput::Frozen {
                                    object: id,
                                    key_use,
                                    metadata: Self::metadata_flags_of(view),
                                    label: self.resolved_label(id),
                                    key_type: view.frozen_key_type(),
                                    attribution_valid: view.attribution
                                        == super::super::Attribution::Valid,
                                    first_observed: matches!(
                                        view.origin,
                                        ViewOrigin::FirstObserved
                                    ),
                                    lost: false,
                                },
                                // The binding names a view the model no
                                // longer holds: nothing to freeze.
                                None => DeferredInput::Unproven(ObjectGap::StaleOrigin),
                            }
                        }
                        _ => DeferredInput::Unproven(ObjectGap::StaleOrigin),
                    },
                    // F6: the deferred mint NEVER first-observes — no
                    // `alloc_view` here, however the Ok path reads.
                    OriginState::Deferred => {
                        DeferredInput::Unproven(ObjectGap::PendingResultUnavailable)
                    }
                };
            }
            // F5: the mint runs the interference verdict the Pending
            // arm skips; any gap voids every non-absent input.
            if let Some(gap) = interference {
                for slot in inputs.iter_mut() {
                    if !matches!(slot, DeferredInput::Absent) {
                        *slot = DeferredInput::Unproven(gap);
                    }
                }
            }
        }
        let Some(s) = session else {
            // F3: no incarnation key exists, so no record is stored.
            // Unknown stays unknown, explicitly.
            effects.push(ObjectEffect::DeferredMinted { call: token });
            return;
        };
        if self.deferred_pending.contains_key(&(s, call.function)) {
            // First wins: the live record stands; this origin joins
            // nothing and mints no effect of its own.
            self.unresolved(effects, token, ObjectGap::AmbiguousOutcome);
            return;
        }
        // Charge-before-insert (§§2.2/3.8): previously consumed or
        // disposed records release first, so a remint observes freed
        // budget; an exhausted budget refuses with counted evidence —
        // no record, no sequence advance, no growth.
        self.flush_deferred_releases(ledger);
        if ledger
            .charge_deferred(token.0, DEFERRED_ORIGIN_CHARGE)
            .is_err()
        {
            self.unresolved(effects, token, ObjectGap::PendingCapacity);
            return;
        }
        self.deferred_sequence = self.deferred_sequence.wrapping_add(1);
        let sequence = self.deferred_sequence;
        self.evict_deferred_if_needed(call.domain, ledger);
        self.deferred_pending.insert(
            (s, call.function),
            DeferredOrigin {
                ticket: token,
                position: call.key.admission(),
                function: call.function,
                domain: call.domain,
                generation: call.snapshot.generation,
                session: Some(s),
                inputs,
                sequence,
            },
        );
        effects.push(ObjectEffect::DeferredMinted { call: token });
    }

    /// Oldest-first deferred eviction past the per-domain combined
    /// bound (6.07b §2.2/§3.8): the model's scope for the shared S1
    /// `MAX_EDGE_PENDING` bound is the domain, whose custody never
    /// crosses to another domain. The S1 twin ends the matching
    /// originating machine Unknown; the model side disposes with
    /// capacity evidence.
    pub(super) fn evict_deferred_if_needed(
        &mut self,
        domain: ObjectDomain,
        ledger: &mut super::super::journal::StagingLedger,
    ) {
        let bound = crate::semantics_edge::MAX_EDGE_PENDING;
        let held = self
            .deferred_pending
            .values()
            .filter(|record| record.domain == domain)
            .count()
            + self
                .deferred_detached
                .keys()
                .filter(|(held, _, _, _)| *held == domain)
                .count();
        if held < bound {
            return;
        }
        let oldest_pending = self
            .deferred_pending
            .iter()
            .filter(|(_, record)| record.domain == domain)
            .min_by_key(|(_, record)| record.sequence)
            .map(|(key, record)| (*key, record.sequence));
        let oldest_detached = self
            .deferred_detached
            .iter()
            .filter(|(key, _)| key.0 == domain)
            .min_by_key(|(_, detached)| detached.origin.sequence)
            .map(|(key, detached)| (*key, detached.origin.sequence));
        match (oldest_pending, oldest_detached) {
            (Some((key, pending_seq)), Some((detached_key, detached_seq))) => {
                if pending_seq <= detached_seq {
                    if let Some(record) = self.deferred_pending.remove(&key) {
                        ledger.release_deferred(record.ticket.0);
                    }
                } else if let Some(detached) = self.deferred_detached.remove(&detached_key) {
                    ledger.release_deferred(detached.origin.ticket.0);
                }
            }
            (Some((key, _)), None) => {
                if let Some(record) = self.deferred_pending.remove(&key) {
                    ledger.release_deferred(record.ticket.0);
                }
            }
            (None, Some((key, _))) => {
                if let Some(detached) = self.deferred_detached.remove(&key) {
                    ledger.release_deferred(detached.origin.ticket.0);
                }
            }
            (None, None) => return,
        }
        self.gap(ObjectGap::PendingCapacity);
    }

    /// Release the shared-budget charges of deferred records
    /// consumed or disposed without ledger access. Idempotent and
    /// exact: tickets never recycle, so each queued ticket names a
    /// charge this ledger still holds or a no-op.
    pub(super) fn flush_deferred_releases(
        &mut self,
        ledger: &mut super::super::journal::StagingLedger,
    ) {
        for ticket in self.deferred_releases.drain(..) {
            ledger.release_deferred(ticket);
        }
    }

    /// 6.07b D1: a frozen input naming a dead view can never redeem a
    /// receipt. The record survives (its other input may be live);
    /// completion skips lost inputs. Death never re-resolves through
    /// current bindings.
    pub(super) fn mark_deferred_lost(&mut self, id: ObjectId) {
        for record in self.deferred_pending.values_mut() {
            for input in record.inputs.iter_mut() {
                Self::lose_deferred_input(input, id);
            }
        }
        for detached in self.deferred_detached.values_mut() {
            for input in detached.origin.inputs.iter_mut() {
                Self::lose_deferred_input(input, id);
            }
        }
    }

    pub(super) fn lose_deferred_input(input: &mut DeferredInput, id: ObjectId) {
        if let DeferredInput::Frozen { object, lost, .. } = input
            && *object == id
        {
            *lost = true;
        }
    }

    /// 6.07b D2: the acting session's death ends its deferred
    /// authority on both tables (a completion can never prove a dead
    /// origin live again); a dead non-origin holder merely floats the
    /// id it held (joinable). Session close, close-all, logout-widen
    /// retirement, finalize, exec/device loss and proof void all
    /// funnel through `end_session`, so one hook covers them.
    pub(super) fn dispose_session_deferred(&mut self, s: SessionIncarnation) {
        // Disposal has no ledger access: queue each removed record's
        // ticket so its charge releases at the next disposal return,
        // mint or prune with ledger access.
        let dead_pending: Vec<((SessionIncarnation, u32), u64)> = self
            .deferred_pending
            .iter()
            .filter(|((session, _), _)| *session == s)
            .map(|(key, record)| (*key, record.ticket.0))
            .collect();
        for (key, ticket) in dead_pending {
            self.deferred_pending.remove(&key);
            self.deferred_releases.push(ticket);
        }
        let dead_detached: Vec<((ObjectDomain, KnownScope, u32, AsyncValue), u64)> = self
            .deferred_detached
            .iter()
            .filter(|(_, detached)| detached.origin.session == Some(s))
            .map(|(key, detached)| (*key, detached.origin.ticket.0))
            .collect();
        for (key, ticket) in dead_detached {
            self.deferred_detached.remove(&key);
            self.deferred_releases.push(ticket);
        }
        for detached in self.deferred_detached.values_mut() {
            if detached.holder == Some(s) {
                detached.holder = None;
            }
        }
    }

    /// Cancel-selected disposal: the session's pending origins plus
    /// the detached records it holds, for operations the (full)
    /// cancel mask names. The per-record predicate mirrors S1's
    /// (`descriptor.operations & mask`, `direct_cancel_flag`), so an
    /// operation-less record survives on both trackers. Records the
    /// session originated but no longer holds stay, like S1's
    /// non-owned ids. Queued releases flush at the trailing disposal
    /// return with ledger access.
    pub(super) fn dispose_cancelled_deferred(&mut self, s: SessionIncarnation) {
        let mask = cancel_operation_mask(KNOWN_CANCEL_FLAGS);
        let selected = |function: u32| {
            let descriptor = pkcs11_module::function_name(function as usize)
                .and_then(crate::kinds::descriptor)
                .unwrap_or(SlotSemantics::COUNT_ONLY);
            descriptor.operations & mask != 0
                || direct_cancel_flag(descriptor.direct) & KNOWN_CANCEL_FLAGS != 0
        };
        let dead_pending: Vec<((SessionIncarnation, u32), u64)> = self
            .deferred_pending
            .iter()
            .filter(|((session, function), _)| *session == s && selected(*function))
            .map(|(key, record)| (*key, record.ticket.0))
            .collect();
        for (key, ticket) in dead_pending {
            self.deferred_pending.remove(&key);
            self.deferred_releases.push(ticket);
        }
        let dead_detached: Vec<((ObjectDomain, KnownScope, u32, AsyncValue), u64)> = self
            .deferred_detached
            .iter()
            .filter(|(_, detached)| {
                detached.holder == Some(s) && selected(detached.origin.function)
            })
            .map(|(key, detached)| (*key, detached.origin.ticket.0))
            .collect();
        for (key, ticket) in dead_detached {
            self.deferred_detached.remove(&key);
            self.deferred_releases.push(ticket);
        }
    }

    /// Resolve one input at completion against its begin-cut origin.
    pub(super) fn join_input(
        &mut self,
        call: &PendingCall,
        token: CallToken,
        index: usize,
        session: SessionIncarnation,
        effects: &mut ObjectEffects,
    ) -> Result<Option<ObjectId>, ObjectGap> {
        let HandleInput::Value(handle) = call.inputs[index] else {
            return match call.inputs[index] {
                HandleInput::Unreadable => Err(ObjectGap::UnprovenInput),
                _ => Ok(None),
            };
        };
        let current = self.domains[&call.domain]
            .bindings
            .get(&(session, handle))
            .copied();
        match call.snapshot.inputs[index] {
            OriginState::Absent => Ok(None),
            OriginState::Unproven(reason) => Err(reason),
            OriginState::Settled(id) => {
                if current == Some(Binding::View(id)) {
                    Ok(Some(id))
                } else {
                    Err(ObjectGap::StaleOrigin)
                }
            }
            OriginState::Deferred => match current {
                Some(Binding::Tombstone) => Err(ObjectGap::DependencyBroken),
                Some(Binding::View(_)) => Err(ObjectGap::StaleOrigin),
                None => {
                    let id = self.alloc_view(
                        call.domain,
                        session,
                        handle,
                        ViewOrigin::FirstObserved,
                        Birth::Unknown,
                        [FieldState::Unknown; METADATA_FIELDS],
                        Lifetime::Live,
                    )?;
                    effects.push(ObjectEffect::FirstObserved {
                        call: token,
                        object: id,
                        session,
                    });
                    Ok(Some(id))
                }
            },
        }
    }

    /// The published label for one view: its own established label,
    /// or — for an RSA private key without one — the established size
    /// of its pair-mate public key from the same successful
    /// `C_GenerateKeyPair` return. CKA_MODULUS_BITS is defined on RSA
    /// public keys only, so the provider never establishes the
    /// private size directly; reusing the mate's established read
    /// adds no new read. Anything else (an unpaired view, a failed
    /// call, a non-RSA mate, a non-public mate, an unestablished mate
    /// size) stays unlabeled. Every snapshot site (references,
    /// receipts, projections) resolves through here, so admission
    /// and publication cannot disagree.
    pub(super) fn resolved_label(&self, id: ObjectId) -> Option<KeyLabel> {
        let view = self.objects.get(&id)?;
        if let Some(label) = view.label() {
            return Some(label);
        }
        if view.origin != ViewOrigin::Created(CreationFamily::GeneratePair) {
            return None;
        }
        let scalar = |kind| match view.established[field_index(kind)] {
            FieldState::Value(FieldValue::Scalar(value)) => Some(value),
            _ => None,
        };
        if scalar(SafeAttributeKind::Class) != Some(3)
            || scalar(SafeAttributeKind::KeyType) != Some(0)
        {
            return None;
        }
        let mate = view.pair_mate?;
        let mate_view = self.objects.get(&mate)?;
        if mate_view.origin != ViewOrigin::Created(CreationFamily::GeneratePair) {
            return None;
        }
        if !matches!(
            mate_view.established[field_index(SafeAttributeKind::Class)],
            FieldState::Value(FieldValue::Scalar(2))
        ) {
            return None;
        }
        match mate_view.label() {
            Some(KeyLabel::Rsa { modulus_bits }) => Some(KeyLabel::Rsa { modulus_bits }),
            _ => None,
        }
    }
}
