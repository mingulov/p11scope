//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_objects/state.rs

use super::*;

impl ModelState {
    /// A0 lens (R4): session/object/pending tables plus pruned counts,
    /// the domain/instance maps, the deferred-origin tables, the
    /// pruned-domain memory, and the gap counts. Read-only;
    /// O(structures).
    pub(in crate::semantics_objects) fn memory_lens(&self) -> crate::memory_counters::ModelLens {
        use crate::memory_counters::{
            HEAP_DEFERRED_RECORD, HEAP_MAP_ENTRY, HEAP_MODEL_RECORD, counter_row,
        };
        use std::mem::size_of;
        crate::memory_counters::ModelLens {
            sessions: counter_row(
                self.sessions.len(),
                size_of::<(super::super::SessionIncarnation, SessionRecord)>(),
                HEAP_MODEL_RECORD,
            ),
            objects: counter_row(
                self.objects.len(),
                size_of::<(super::super::ObjectId, ViewRecord)>(),
                HEAP_MODEL_RECORD,
            ),
            pending: counter_row(
                self.pending.len(),
                size_of::<(super::super::CallToken, PendingCall)>(),
                HEAP_MODEL_RECORD,
            ),
            pruned_sessions: self.pruned_sessions,
            pruned_objects: self.pruned_objects,
            domains: counter_row(
                self.domains.len(),
                size_of::<(ObjectDomain, DomainState)>(),
                HEAP_MODEL_RECORD,
            ),
            instances: counter_row(
                self.instances.len(),
                size_of::<(InstanceKey, InstanceUsage)>(),
                HEAP_MODEL_RECORD,
            ),
            deferred_pending: counter_row(
                self.deferred_pending.len(),
                size_of::<((super::super::SessionIncarnation, u32), DeferredOrigin)>(),
                HEAP_DEFERRED_RECORD,
            ),
            deferred_detached: counter_row(
                self.deferred_detached.len(),
                size_of::<(
                    (
                        ObjectDomain,
                        super::super::KnownScope,
                        u32,
                        super::super::AsyncValue,
                    ),
                    DetachedDeferred,
                )>(),
                HEAP_DEFERRED_RECORD,
            ),
            deferred_releases: counter_row(self.deferred_releases.len(), size_of::<u64>(), 0),
            // The deque length; entry bytes cover the deque slot plus
            // the parallel set node for the same domain.
            recently_pruned: counter_row(
                self.recently_pruned.len(),
                size_of::<(ObjectDomain, ObjectDomain)>(),
                HEAP_MAP_ENTRY,
            ),
            gaps: counter_row(
                self.gaps.len(),
                size_of::<(super::super::ObjectGap, u64)>(),
                HEAP_MAP_ENTRY,
            ),
        }
    }

    pub(in crate::semantics_objects) fn new(limits: ObjectLimits) -> Self {
        Self {
            limits,
            next_object: 0,
            next_session: 0,
            next_token: 0,
            domains: BTreeMap::new(),
            instances: BTreeMap::new(),
            sessions: BTreeMap::new(),
            objects: BTreeMap::new(),
            pending: BTreeMap::new(),
            deferred_pending: BTreeMap::new(),
            deferred_detached: BTreeMap::new(),
            deferred_sequence: 0,
            deferred_releases: Vec::new(),
            tombstones: 0,
            tombstone_charges: 0,
            pruned_objects: 0,
            pruned_sessions: 0,
            refunded_tombstones: 0,
            pruned_domains: 0,
            recently_pruned: VecDeque::new(),
            recently_pruned_set: BTreeSet::new(),
            gaps: BTreeMap::new(),
            #[cfg(test)]
            test_retire_units: 0,
        }
    }

    /// Test-only: leaf units the retirement cursor charged so far.
    #[cfg(test)]
    pub(in crate::semantics_objects) fn test_retire_units(&self) -> usize {
        self.test_retire_units
    }

    /// Test-only: total retained bindings plus total retained call keys
    /// across held domains. A domain retirement visits at most these
    /// many views/bindings (views are bindings) and call tickets,
    /// so a void bound samples this for its fence term.
    #[cfg(test)]
    pub(in crate::semantics_objects) fn domain_rows_for_test(&self) -> (usize, usize) {
        self.domains
            .values()
            .fold((0usize, 0usize), |(bindings, calls), state| {
                (
                    bindings.saturating_add(state.bindings.len()),
                    calls.saturating_add(state.keys.len()),
                )
            })
    }

    /// Test-only: give one held (registering if absent) domain `rows`
    /// live sessions, each with one live view, plus `rows` pending call
    /// tickets, so a retirement has many model rows under one domain.
    #[cfg(test)]
    /// Test-only: one live session in `domain` holding `tombstones`
    /// tombstoned bindings and `deferred` pending deferred origins, so a
    /// retirement has many rows under a single session.
    #[cfg(test)]
    pub(in crate::semantics_objects) fn populate_session_tombstones_for_test(
        &mut self,
        domain: ObjectDomain,
        tombstones: usize,
        deferred: usize,
    ) {
        if !self.domains.contains_key(&domain) {
            self.register_domain(domain).expect("domain registers");
        }
        self.domains.get_mut(&domain).expect("domain").bootstrap = Some(0);
        let session = self
            .alloc_session(
                domain,
                SessionHandle::new(9_999).expect("session handle"),
                SessionOrigin::Opened,
                SlotScope::reference_known(0, 0),
            )
            .expect("session opens");
        for index in 0..tombstones as u64 {
            let handle = ObjectHandle::new(50_000 + index).expect("object handle");
            self.set_binding(domain, session, handle, Some(Binding::Tombstone));
        }
        for index in 0..deferred as u32 {
            self.deferred_pending.insert(
                (session, index),
                DeferredOrigin {
                    ticket: CallToken(60_000 + u64::from(index)),
                    function: 0,
                    domain,
                    generation: 0,
                    session: Some(session),
                    inputs: [DeferredInput::Absent, DeferredInput::Absent],
                    sequence: u64::from(index),
                },
            );
        }
    }

    #[cfg(test)]
    pub(in crate::semantics_objects) fn populate_domain_rows_for_test(
        &mut self,
        domain: ObjectDomain,
        rows: usize,
    ) {
        if !self.domains.contains_key(&domain) {
            self.register_domain(domain).expect("domain registers");
        }
        self.domains.get_mut(&domain).expect("domain").bootstrap = Some(0);
        let base = self.next_token + 1_000;
        for index in 0..rows as u64 {
            let session = self
                .alloc_session(
                    domain,
                    SessionHandle::new(10_000 + index).expect("session handle"),
                    SessionOrigin::Opened,
                    SlotScope::reference_known(0, 0),
                )
                .expect("session opens");
            self.alloc_view(
                domain,
                session,
                ObjectHandle::new(20_000 + index).expect("object handle"),
                ViewOrigin::FirstObserved,
                Birth::Unknown,
                [FieldState::Unknown; METADATA_FIELDS],
                Lifetime::Live,
            )
            .expect("view binds");
            let token = CallToken(base + index);
            let key = CallKey::reference(base + index);
            let begin = 30_000 + index;
            self.pending.insert(
                token,
                PendingCall {
                    domain,
                    key,
                    begin,
                    entry_ns: 100,
                    begin_thread: 10,
                    function: crate::kinds::function_id("C_SignInit").expect("catalog"),
                    kind: CallKind::Object(ObjectAction::Access),
                    session: HandleInput::Absent,
                    inputs: [HandleInput::Absent, HandleInput::Absent],
                    requested: [None, None],
                    derive_protocol: DeriveResultProtocol::Unavailable,
                    entry_mechanism: MechClass::Value,
                    entry_output: OutputEvidence::NotCaptured,
                    scope: SlotScope::Unknown,
                    completion: None,
                    fenced: false,
                    begin_applied: false,
                    end_applied: false,
                    snapshot: EMPTY_SNAPSHOT,
                },
            );
            let state = self.domains.get_mut(&domain).expect("domain");
            state.keys.insert(key, token);
            state.cuts.insert(begin);
        }
    }

    pub(super) fn gap(&mut self, reason: ObjectGap) {
        let count = self.gaps.entry(reason).or_insert(0);
        *count = count.saturating_add(1);
    }

    pub(super) fn gap_effect(&mut self, effects: &mut ObjectEffects, reason: ObjectGap) {
        self.gap(reason);
        effects.push(ObjectEffect::Gap { reason });
    }

    pub(super) fn unresolved(
        &mut self,
        effects: &mut ObjectEffects,
        call: CallToken,
        reason: ObjectGap,
    ) {
        self.gap(reason);
        effects.push(ObjectEffect::Unresolved { call, reason });
    }

    /// Count one voided pending key that holds no model domain: the
    /// loss lands as a bare OutcomeLost gap, without creating a model
    /// domain solely to emit it. Registered keys count through
    /// `outcome_lost` instead, so each affected domain counts exactly
    /// once.
    pub(in crate::semantics_objects) fn count_unregistered_loss(&mut self) {
        self.gap(ObjectGap::OutcomeLost);
    }

    /// Explicitly register a domain record (counted against the instance
    /// budget). Idempotent while held. Under the cap, ended and finalized
    /// domains with no remaining claims are pruned first. A recently pruned identity is
    /// refused (`DomainPruned`).
    pub(in crate::semantics_objects) fn register_domain(
        &mut self,
        domain: ObjectDomain,
    ) -> Result<(), ObjectGap> {
        if self.domains.contains_key(&domain) {
            return Ok(());
        }
        if self.recently_pruned_set.contains(&domain) {
            self.gap(ObjectGap::DomainPruned);
            return Err(ObjectGap::DomainPruned);
        }
        if self.domains.len() >= self.limits.instances {
            self.prune_domains();
        }
        if self.domains.len() >= self.limits.instances {
            self.gap(ObjectGap::InstanceCapacity);
            return Err(ObjectGap::InstanceCapacity);
        }
        self.domains.insert(domain, DomainState::default());
        self.instances.entry(domain.instance_key()).or_default();
        Ok(())
    }

    /// Facts only ever name a held domain: never an implicit creation.
    pub(super) fn held(&self, domain: ObjectDomain) -> Result<(), ObjectGap> {
        if self.domains.contains_key(&domain) {
            Ok(())
        } else if self.recently_pruned_set.contains(&domain) {
            Err(ObjectGap::DomainPruned)
        } else {
            Err(ObjectGap::UnknownDomain)
        }
    }

    /// Remove ended or finalized domains that hold no ticket, live view or live session,
    /// after pruning their records. Runs only from registration under the
    /// cap, never inside a replay.
    pub(super) fn prune_domains(&mut self) {
        let ended: Vec<ObjectDomain> = self
            .domains
            .iter()
            .filter(|(_, state)| {
                (state.ended.is_some() || state.is_finalized()) && state.keys.is_empty()
            })
            .map(|(domain, _)| *domain)
            .collect();
        for domain in ended {
            self.prune_records(domain);
            let state = &self.domains[&domain];
            let empty = state.retired_views.is_empty()
                && state.ended_sessions.is_empty()
                && state.cleared_tombstones.is_empty()
                && state.live_sessions.is_empty()
                && state.bindings.is_empty();
            if !empty {
                continue;
            }
            self.domains.remove(&domain);
            self.pruned_domains = self.pruned_domains.saturating_add(1);
            // Minor 6: never push a duplicate. A re-pruned domain must
            // not sit in the deque twice while the set holds it once
            // (lengths would diverge and an eviction could drop the set
            // entry while a copy remains). Skip when already present.
            if self.limits.instances > 0 && !self.recently_pruned_set.contains(&domain) {
                if self.recently_pruned.len() >= self.limits.instances
                    && let Some(oldest) = self.recently_pruned.pop_front()
                {
                    self.recently_pruned_set.remove(&oldest);
                }
                self.recently_pruned.push_back(domain);
                self.recently_pruned_set.insert(domain);
            }
        }
        let held: BTreeSet<InstanceKey> = self.domains.keys().map(|d| d.instance_key()).collect();
        self.instances.retain(|key, _| held.contains(key));
    }
}
