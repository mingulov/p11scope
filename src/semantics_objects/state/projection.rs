//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/state.rs

use super::*;

impl ModelState {
    /// H9 metadata-at-use snapshot for one qualified key: presence
    /// bitmaps only, read by reference. Values never cross to H9
    /// (only discriminants are matched; nothing is copied out).
    /// `None` when the view is gone (a reference implies a live view
    /// at settle, so callers treat absence as unavailable metadata,
    /// never as proof of no metadata).
    pub(in crate::semantics_objects) fn key_metadata_flags(
        &self,
        key: ObjectId,
    ) -> Option<super::super::KeyMetadataFlags> {
        self.objects.get(&key).map(Self::metadata_flags_of)
    }

    /// Presence bitmaps for one view: the shared computation behind
    /// the current-state read above and the join-time snapshot in
    /// [`Self::reference`].
    pub(super) fn metadata_flags_of(view: &ViewRecord) -> super::super::KeyMetadataFlags {
        let mut requested = 0u8;
        let mut established = 0u8;
        let mut conflicted = 0u8;
        for index in 0..super::super::METADATA_FIELDS {
            let asked = !matches!(view.requested[index], FieldState::Unknown)
                || !matches!(view.queries[index], QueryStatus::NotQueried);
            let kept = matches!(
                view.established[index],
                FieldState::Value(_)
                    | FieldState::Conflict(Some(_))
                    | FieldState::Invalidated(Some(_))
            );
            let clash = matches!(
                view.requested[index],
                FieldState::Conflict(_) | FieldState::Invalidated(_)
            ) || matches!(
                view.established[index],
                FieldState::Conflict(_) | FieldState::Invalidated(_)
            );
            if asked {
                requested |= 1 << index;
            }
            if kept {
                established |= 1 << index;
            }
            if clash {
                conflicted |= 1 << index;
            }
        }
        super::super::KeyMetadataFlags {
            requested,
            established,
            conflicted,
        }
    }

    pub(in crate::semantics_objects) fn receipt_snapshot(
        &self,
        key: ObjectId,
    ) -> Option<super::super::ReceiptSnapshot> {
        let view = self.objects.get(&key)?;
        Some(super::super::ReceiptSnapshot {
            label: self.resolved_label(key),
            attribution_valid: view.attribution == super::super::Attribution::Valid,
            session: view.session,
        })
    }

    // -----------------------------------------------------------------------
    // 6.07b deferred async custody: seal-path (Q2) primitives. The completion
    // control quantum calls these once the journal P1 packet lands; until
    // then only tests drive them. Each refuses instead of overwriting.
    // -----------------------------------------------------------------------

    /// Move one deferred origin pending→detached (GetID mint): the
    /// record keeps its origin ticket, frozen inputs and position;
    /// custody opens under the origin session as holder. The
    /// shared-budget charge follows the origin ticket — no recharge.
    /// Refuses when no record is live, when the detached key already
    /// names a live origin (first wins), or when the origin session's
    /// slot scope is Unknown (U-4: no exact detached key exists).
    #[cfg_attr(not(test), allow(dead_code))] // First Q2 seal-path caller lands with journal P1.
    pub(in crate::semantics_objects) fn detach_deferred(
        &mut self,
        session: SessionIncarnation,
        target: u32,
        value: u64,
    ) -> Result<(), DeferredRefusal> {
        let Some(record) = self.deferred_pending.get(&(session, target)).copied() else {
            return Err(DeferredRefusal::NoRecord);
        };
        let SlotScope::Known(scope) = self.session_scope(Some(session)) else {
            return Err(DeferredRefusal::UnknownSlot);
        };
        let key = (record.domain, scope, target, AsyncValue::from(value));
        if self.deferred_detached.contains_key(&key) {
            return Err(DeferredRefusal::Occupied);
        }
        // Successful detach re-queues the record behind still-pending
        // elders (§3.1, S1 GetID order): the sequence advances only
        // here — refused detaches change nothing.
        self.deferred_sequence = self.deferred_sequence.wrapping_add(1);
        let mut record = record;
        record.sequence = self.deferred_sequence;
        self.deferred_pending.remove(&(session, target));
        self.deferred_detached.insert(
            key,
            DetachedDeferred {
                origin: record,
                holder: Some(session),
            },
        );
        Ok(())
    }

    /// Move whole detached custody to the joiner (Join transfer):
    /// origin, frozen inputs and position unchanged; the
    /// shared-budget charge follows the origin ticket. The record is
    /// resolved under the joiner's own scope, mirroring S1's
    /// slot-keyed Join; an unknown-scope joiner resolves nothing.
    /// Join acquires no destination key; a missing record mutates
    /// nothing.
    #[cfg_attr(not(test), allow(dead_code))] // First Q2 seal-path caller lands with journal P1.
    pub(in crate::semantics_objects) fn join_deferred_holder(
        &mut self,
        domain: ObjectDomain,
        target: u32,
        value: u64,
        joiner: SessionIncarnation,
    ) -> bool {
        let SlotScope::Known(scope) = self.session_scope(Some(joiner)) else {
            return false;
        };
        match self
            .deferred_detached
            .get_mut(&(domain, scope, target, AsyncValue::from(value)))
        {
            Some(detached) => {
                detached.holder = Some(joiner);
                true
            }
            None => false,
        }
    }

    /// Consume one live deferred origin exactly once (Complete): emits
    /// `Referenced` effects with the ORIGIN ticket and the frozen
    /// input ordinals/objects/metadata — current view state is never
    /// consulted. Lost/absent/unproven inputs yield nothing. Removal
    /// is the once-token; a second redeem finds no record. Refuses
    /// (consuming nothing) when the origin session is not Live or the
    /// domain's generation moved on.
    #[cfg_attr(not(test), allow(dead_code))] // First Q2 seal-path caller lands with journal P1.
    pub(in crate::semantics_objects) fn redeem_deferred(
        &mut self,
        ticket: CallToken,
    ) -> Option<ObjectEffects> {
        let pending_key = self
            .deferred_pending
            .iter()
            .find_map(|(key, record)| (record.ticket == ticket).then_some(*key));
        if let Some(key) = pending_key {
            if !self.redeem_legal(&self.deferred_pending[&key]) {
                return None;
            }
            let record = self.deferred_pending.remove(&key).expect("legal record");
            // Consumption has no ledger access: the charge releases
            // at the next disposal return, mint or prune with ledger access.
            self.deferred_releases.push(record.ticket.0);
            return Some(self.redeem_effects(&record));
        }
        let detached_key = self
            .deferred_detached
            .iter()
            .find_map(|(key, detached)| (detached.origin.ticket == ticket).then_some(*key));
        if let Some(key) = detached_key {
            if !self.redeem_legal(&self.deferred_detached[&key].origin) {
                return None;
            }
            let detached = self.deferred_detached.remove(&key).expect("legal record");
            self.deferred_releases.push(detached.origin.ticket.0);
            return Some(self.redeem_effects(&detached.origin));
        }
        None
    }

    /// A record redeems only while its frozen origin session is Live
    /// and its domain generation is current on a live domain.
    pub(super) fn redeem_legal(&self, record: &DeferredOrigin) -> bool {
        let session_live = record.session.is_some_and(|s| {
            self.sessions
                .get(&s)
                .is_some_and(|record| record.state == SessionState::Live)
        });
        let domain_current = self
            .domains
            .get(&record.domain)
            .is_some_and(|state| state.ended.is_none() && state.generation == record.generation);
        session_live && domain_current
    }

    /// The completion's `Referenced` effects: origin ticket, frozen
    /// input ordinal, frozen object id, frozen metadata/label/
    /// attribution. Reference counters bump like `reference` (key
    /// history retention), but no current value is read — a redeemed
    /// reference can only repeat what the origin END froze.
    pub(super) fn redeem_effects(&mut self, record: &DeferredOrigin) -> ObjectEffects {
        let mut effects = ObjectEffects::default();
        for (index, input) in record.inputs.iter().enumerate() {
            let DeferredInput::Frozen {
                object,
                key_use,
                metadata,
                label,
                key_type,
                attribution_valid,
                first_observed,
                lost: false,
            } = input
            else {
                continue;
            };
            if let Some(view) = self.objects.get_mut(object) {
                view.references = view.references.saturating_add(1);
                if *key_use {
                    view.key_uses = view.key_uses.saturating_add(1);
                    view.key_retained = true;
                }
            }
            effects.push(ObjectEffect::Referenced {
                call: record.ticket,
                object: *object,
                key_use: *key_use,
                input: u8::try_from(index).ok(),
                metadata: *metadata,
                label: *label,
                key_type: *key_type,
                attribution_valid: *attribution_valid,
                first_observed: *first_observed,
            });
        }
        effects
    }

    pub(in crate::semantics_objects) fn project(&self) -> ObjectProjection {
        // Access relations are derived from live bindings, not assumed.
        let mut relations: BTreeMap<ObjectId, usize> = BTreeMap::new();
        for state in self.domains.values() {
            for binding in state.bindings.values() {
                if let Binding::View(id) = binding {
                    *relations.entry(*id).or_insert(0) += 1;
                }
            }
        }
        let sessions = self
            .sessions
            .iter()
            .map(|(id, r)| SessionView {
                id: *id,
                origin: r.origin,
                scope_known: matches!(r.scope, SlotScope::Known(_)),
                state: r.state,
            })
            .collect();
        let objects = self
            .objects
            .iter()
            .map(|(id, v)| ObjectView {
                id: *id,
                session: v.session,
                origin: v.origin,
                creator: v.creator,
                birth: v.birth,
                lifetime: v.lifetime,
                attribution: v.attribution,
                references: v.references,
                key_uses: v.key_uses,
                requested: MetadataView {
                    fields: v.requested,
                    sources: [None; METADATA_FIELDS],
                },
                established: MetadataView {
                    fields: v.established,
                    sources: v.established_source,
                },
                queries: v.queries,
                label: self.resolved_label(*id),
                accessing_sessions: relations.get(id).copied().unwrap_or(0),
                creation_truncated: v.creation_truncated,
                creation_seen: v.creation_seen,
                creation_template_seen: v.creation_template_seen,
                creation_partly_read: v.creation_partly_read,
                keypair_private: v.keypair_private,
                creation_expects_curve_params: v.creation_expects_curve_params,
            })
            .collect();
        ObjectProjection {
            sessions,
            objects,
            gaps: self.gaps.iter().map(|(g, c)| (*g, *c)).collect(),
            usage: self.usage(),
        }
    }

    pub(in crate::semantics_objects) fn audit_loss_record_counts(&self) -> (usize, usize) {
        (self.objects.len(), self.sessions.len())
    }

    pub(in crate::semantics_objects) fn replay_pending_count(&self) -> usize {
        self.pending.len()
    }

    pub(super) fn usage(&self) -> StateUsage {
        let live_bindings = self
            .domains
            .values()
            .map(|d| {
                d.bindings
                    .values()
                    .filter(|b| matches!(b, Binding::View(_)))
                    .count()
            })
            .sum();
        StateUsage {
            domains: self.domains.len(),
            instances: self.instances.len(),
            live_sessions: self.domains.values().map(|d| d.live_sessions.len()).sum(),
            session_records: self.sessions.len(),
            object_records: self.objects.len(),
            live_bindings,
            tombstones: self.tombstones,
            pending_calls: self.pending.len(),
            deferred_origins: self.deferred_pending.len() + self.deferred_detached.len(),
            lifetime_objects: self.next_object,
            lifetime_sessions: self.next_session,
            pruned_objects: self.pruned_objects,
            pruned_sessions: self.pruned_sessions,
            refunded_tombstones: self.refunded_tombstones,
            pruned_domains: self.pruned_domains,
        }
    }

    pub(in crate::semantics_objects) fn estimate(&self) -> StateEstimate {
        let usage = self.usage();
        let object_records = usage.object_records * size_of::<(ObjectId, ViewRecord)>();
        let session_records = usage.session_records
            * size_of::<(SessionIncarnation, SessionRecord)>()
            + usage.live_sessions * size_of::<(SessionHandle, SessionIncarnation)>();
        let live_bindings = (usage.live_bindings + usage.tombstones)
            * size_of::<((SessionIncarnation, ObjectHandle), Binding)>();
        let pending_calls = usage.pending_calls
            * (size_of::<(CallToken, PendingCall)>()
                + size_of::<(CallKey, CallToken)>()
                + 2 * size_of::<u64>());
        let deferred_origins = self.deferred_pending.len()
            * size_of::<((SessionIncarnation, u32), DeferredOrigin)>()
            + self.deferred_detached.len()
                * size_of::<(
                    (ObjectDomain, KnownScope, u32, AsyncValue),
                    DetachedDeferred,
                )>();
        let prune_lists: usize = self
            .domains
            .values()
            .map(|d| {
                d.retired_views.len() * size_of::<(ObjectId, u64)>()
                    + d.ended_sessions.len() * size_of::<(SessionIncarnation, u64)>()
                    + d.cleared_tombstones.len() * size_of::<u64>()
            })
            .sum();
        let fixed = prune_lists
            + self.recently_pruned.len() * 2 * size_of::<ObjectDomain>()
            + usage.domains * size_of::<(ObjectDomain, DomainState)>()
            + usage.instances * size_of::<(InstanceKey, InstanceUsage)>()
            + self.gaps.len() * size_of::<(ObjectGap, u64)>();
        StateEstimate {
            occupied_bytes: object_records
                + session_records
                + live_bindings
                + pending_calls
                + deferred_origins
                + fixed,
            object_records,
            session_records,
            live_bindings,
            pending_calls,
            deferred_origins,
        }
    }
}
