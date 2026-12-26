//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_objects/journal/joint_audit.rs

use super::*;

impl IngestedJointQuantum {
    pub(super) fn preflight(
        &self,
        ports: &JointPublicationPorts<'_>,
    ) -> Result<(), RawQuantumRefusal> {
        let (_, owner, _, producers) = ports.read();
        self.validate_owner(owner, producers)
    }

    pub(super) fn pending_raw_scope_contains(&self, domain: ObjectDomain) -> bool {
        let Some(raw) = &self.raw_failure else {
            return false;
        };
        let SealFailureScope::AffectedDomains(domains) = &raw.scope else {
            return false;
        };
        domains.binary_search(&domain).is_ok()
    }

    /// This exception belongs only to the exact pending continuation below.
    /// It neither makes a key live nor permits a new seal/fallback. The
    /// original bulk negative captured this typed key-era before refusal.
    pub(super) fn pending_refused_proof(
        &self,
        adapter: &JournalAdapter,
        key: super::super::JournalDomainKey,
    ) -> Option<super::super::JournalDomainProof> {
        let raw = self.raw_failure.as_ref()?;
        if !matches!(
            raw.gap,
            JournalGap::ImageTainted | JournalGap::DomainTainted
        ) || raw.h3_voided.is_some()
        {
            return None;
        }
        let state = adapter.domains.key_states().get(&key)?;
        let proof = super::super::JournalDomainProof {
            key,
            era: state.era,
        };
        (state.refused
            && !state.era_ended
            && (adapter.is_tainted((key.cookie, key.exec)) || state.s1only_original_refused)
            && self.pending_raw_scope_contains(proof.domain()))
        .then_some(proof)
    }

    pub(super) fn pending_negative_delivered(
        &self,
        consumer: &FrameConsumer,
        adapter: &JournalAdapter,
    ) -> bool {
        let proof = consumer.target.bootstrap().proof();
        if self.pending_refused_proof(adapter, proof.key) != Some(proof)
            || !matches!(
                consumer.state,
                ConsumerState::Pending | ConsumerState::Future | ConsumerState::LossDelivered
            )
            || consumer.failure.consumed != 0
            || consumer.failure.suffix.is_some()
            || consumer.failure.invalidated
            || consumer.failure.resource_failed
        {
            return false;
        }
        let Some(audited) = self.failure_for(consumer.target.bootstrap().domain()) else {
            return false;
        };
        // Same immutable owners as bounded delivery; empty originals still
        // need their actual transition consumed, never a readiness bit alone.
        audited.originals[consumer.failure.slot..]
            .iter()
            .all(Option::is_none)
    }

    /// A truthful H3-pending audit is not a clean audit and cannot seal or
    /// replay. Only the live producer's original pending custody permits its
    /// immutable frame metadata to retire so the next H0 batch can arrive.
    pub(super) fn pending_h3_is_owned(
        &self,
        ports: &JointPublicationPorts<'_>,
        view: &crate::inventory_semantics::JointContinuationView<'_>,
    ) -> bool {
        let (registry, owner, _, producers) = ports.read();
        let adapter = owner.adapter();
        let Some(failure) = &self.failure else {
            return false;
        };
        let H3DispositionEvidence::Clean {
            staged_max,
            pending_floor: Some(floor),
        } = &self.audit.h3
        else {
            return false;
        };
        if failure.gap != JournalGap::H3Pending
            || !matches!(failure.scope, SealFailureScope::Unqualified)
            || failure.h3_voided.is_some()
            || !failure.effects.effects.is_empty()
            || *floor >= self.audit.h0_below
            || self.audit.resource_refused
            || self.audit.closure_generation != adapter.audit.closure_generation()
            || adapter
                .audit.last_fault()
                .is_some_and(|previous| previous != self.audit.fault_after)
            || !adapter.staged.refused().is_empty()
            || adapter.stream.is_stopped()
            || adapter.stream.is_invalidated()
            || self.active.is_some()
            || self.raw_failure.iter().chain(&self.failure).any(|failure| {
                failure.h3_voided.is_some()
                    || disposition_of(failure.gap) == SealFailureDisposition::HistoryLoss
            })
            // A frame carrying a void (fenced, Fallback since the
            // ingest-break replay) or ended histories enters the pending
            // continuation only after every consumer the void affects is
            // LossDelivered: the void is taken once, so retiring
            // early would drop its fence and its invalidations with
            // it, leaving pre-void associations closable across the
            // hole. The void slot is the only fenced original that
            // can ride a continuation-eligible frame (audit voids
            // fail the gap check above; raw taints are fenceless).
            || self.void_failure.as_ref().is_some_and(|void| {
                self.consumers.iter().any(|consumer| {
                    void.affects_domain(consumer.target.bootstrap().domain())
                        && consumer.state != ConsumerState::LossDelivered
                })
            })
            || self.raw_failure.as_ref().is_some_and(|raw| {
                !matches!(
                    raw.gap,
                    JournalGap::ImageTainted | JournalGap::DomainTainted
                )
            })
        {
            return false;
        }
        view.inspect(|pending| {
            if !pending.matches(
                producers,
                self.audit.h0_below,
                *floor,
                self.audit.fault_after,
            ) {
                return false;
            }
            let mut verified_negative = 0usize;
            for consumer in &self.consumers {
                if !self.pending_raw_scope_contains(consumer.target.bootstrap().domain()) {
                    continue;
                }
                if !self.pending_negative_delivered(consumer, adapter) {
                    return false;
                }
                let Some(count) = registry.joint_staged_count(&consumer.target) else {
                    return false;
                };
                match registry.joint_history_mode(&consumer.target) {
                    Some(FeedMode::S1Only)
                        if count == 0 && consumer.state == ConsumerState::LossDelivered =>
                    {
                        continue;
                    }
                    Some(FeedMode::Joint) => {}
                    _ => return false,
                }
                // Visit the existing FIFO once; no target-vector lookup for
                // each H8 claim and no copied admission/native index. A call
                // the journal does not have has nothing here to verify.
                for index in 0..count {
                    let Some((admission, native)) =
                        registry.joint_staged_original_at(&consumer.target, index)
                    else {
                        continue;
                    };
                    let Some(entry) = adapter.staged.open().get(&native) else {
                        return false;
                    };
                    if adapter
                        .completed_fallback_original(
                            entry,
                            &self.audit,
                            consumer.target.bootstrap().proof().key,
                            self.frontier,
                            *staged_max,
                            &consumer.target,
                            registry,
                        )
                        .ok()
                        != Some(Some(admission))
                    {
                        return false;
                    }
                    verified_negative += 1;
                }
            }
            let mut unclaimed = 0usize;
            let mut claimed = 0usize;
            let mut refused_claimed = 0usize;
            for entry in adapter.staged.open().values() {
                let shape = super::super::shape_of_entry(entry);
                let claimants = adapter.claim_store.claims().get(&shape.identity);
                let has_claim = adapter.identity_claimed(&shape.identity);
                let Some(end) = entry.end else {
                    // A genuine unclaimed START remains in H8 unchanged.
                    if has_claim || entry.abandon.is_some() || entry.corroborated_return.is_some() {
                        return false;
                    }
                    continue;
                };
                let (Some(origin), Some(resource)) = (entry.collected_origin, entry.raw_resource)
                else {
                    return false;
                };
                if entry.begin_ordinal > self.frontier.0
                    || end.ordinal > self.frontier.0
                    || origin.position() >= self.audit.h0_below
                    || entry.converted_ticket.is_some()
                    || entry.converted_for.is_some()
                    || entry.call_key.is_some()
                    || entry.end_converted
                    || entry.abandon.is_some()
                    || entry.corroborated_return.is_some()
                    || !super::super::end_agrees_with_begin(&entry.begin, &end.end)
                {
                    return false;
                }
                if has_claim {
                    let mut originals = claimants
                        .into_iter()
                        .flat_map(|claimants| claimants.iter())
                        .flat_map(|(key, claims)| claims.iter().map(move |claim| (key, claim)));
                    let Some((key, claim)) = originals.next() else {
                        return false;
                    };
                    let live = adapter.key_is_live(*key);
                    if originals.next().is_some()
                        || !super::super::claim_names_shape(&shape, claim)
                        || (!live && self.pending_refused_proof(adapter, *key).is_none())
                        || key.domain_tag != producers.native_domain().journal_tag()
                        || (key.cookie, key.exec) != entry.image
                        || claim.admission != origin.position()
                        || claim.admission > *staged_max
                        || claim.return_ns != end.end.payload_base().event.ts_ns
                        || !adapter.ledger.matches_unconverted_original(
                            entry.begin_ordinal,
                            &resource,
                            Some((key.domain_tag, claim.admission)),
                        )
                    {
                        return false;
                    }
                    refused_claimed += usize::from(!live);
                    claimed += 1;
                } else {
                    if !adapter.ledger.matches_unconverted_original(
                        entry.begin_ordinal,
                        &resource,
                        None,
                    ) {
                        return false;
                    }
                    unclaimed += 1;
                }
            }
            // A shared physical fingerprint cannot count one admission for
            // two opens. Refused/unrepresented or unmatched claims also stay
            // local; a numeric pending floor cannot forgive them.
            if claimed != adapter.claim_store.claim_count() || refused_claimed != verified_negative
            {
                return false;
            }
            let mut covered = 0usize;
            let mut floor_seen = false;
            for (position, origin, record, resource) in pending.originals() {
                let (Some(position), Some(origin), Some(resource)) = (position, origin, resource)
                else {
                    return false;
                };
                let Some(entry) = adapter.staged.open().get(&resource.invocation()) else {
                    return false;
                };
                let Some(end) = entry.end else {
                    return false;
                };
                let shape = super::super::shape_of_entry(entry);
                if position != origin.position()
                    || position < *floor
                    || position >= self.audit.h0_below
                    || entry.collected_origin != Some(origin)
                    || !resource.matches_producers(producers)
                    || !super::super::event_names_shape(&shape, &record.event)
                    || record.event.ts_ns != end.end.payload_base().event.ts_ns
                    || adapter.identity_claimed(&shape.identity)
                    || !adapter.ledger.matches_unconverted_original(
                        entry.begin_ordinal,
                        resource.reservation(),
                        None,
                    )
                {
                    return false;
                }
                covered += 1;
                floor_seen |= position == *floor;
            }
            floor_seen && covered == unclaimed
        })
    }

    #[cfg(test)]
    pub(crate) fn defer_pending_h3(
        &mut self,
        ports: &mut JointPublicationPorts<'_>,
        lane: &crate::inventory_semantics::AttestedSemanticLane,
    ) -> Result<QuantumSealProgress, RawQuantumRefusal> {
        self.preflight(ports)?;
        if !self.bound || self.active.is_some() {
            return Err(RawQuantumRefusal::DispositionMismatch);
        }
        lane.with_joint_continuation(|view| self.defer_pending_h3_with_view(ports, view))
            .unwrap_or(Ok(QuantumSealProgress::LocalPending))
    }

    pub(crate) fn defer_pending_h3_with_view(
        &mut self,
        ports: &mut JointPublicationPorts<'_>,
        view: &crate::inventory_semantics::JointContinuationView<'_>,
    ) -> Result<QuantumSealProgress, RawQuantumRefusal> {
        self.preflight(ports)?;
        if !self.bound || self.active.is_some() {
            return Err(RawQuantumRefusal::DispositionMismatch);
        }
        if self.awaits_rejection() || !self.pending_h3_is_owned(ports, view) {
            return Ok(QuantumSealProgress::LocalPending);
        }
        // H3 remains pending. Preserve only the already-checked native fault
        // prefix so a first pending frame cannot forget a later epoch move.
        let (_, owner, _, _, _) = ports.split();
        owner.adapter_mut().audit.pin_fault(self.audit.fault_after);
        for consumer in &mut self.consumers {
            if consumer.state == ConsumerState::Pending {
                consumer.state = ConsumerState::Future;
                self.pending -= 1;
                self.future += 1;
            }
        }
        self.cursor = self.consumers.len();
        self.reset_park();
        Ok(self.progress())
    }

    pub(crate) fn bind_targets(
        &mut self,
        ports: &JointPublicationPorts<'_>,
    ) -> Result<(), RawQuantumRefusal> {
        self.preflight(ports)?;
        if self.bound {
            return Err(RawQuantumRefusal::DispositionMismatch);
        }
        let (registry, owner, bindings, _) = ports.read();
        let count = registry.joint_history_targets().count();
        for (target, mode) in registry.joint_history_targets() {
            // Negative fanout still reaches history whose caller binding has
            // ended. Only a fresh positive seal needs the current binding.
            if matches!(self.ingress, FrameIngress::Disposed(_))
                || mode == FeedMode::S1Only
                || self.failure_affects(owner.adapter(), &target)
            {
                continue;
            }
            check_positive_binding(bindings, &target)?;
        }
        let bytes = allocation_bytes::<FrameConsumer>(count).ok_or(RawQuantumRefusal::Capacity)?;
        let storage = owner
            .ledger()
            .resource_reserver()
            .ok_or(RawQuantumRefusal::ForeignLedger)?
            .reserve(bytes)
            .map_err(RawQuantumRefusal::Resource)?;
        let mut consumers = Vec::new();
        consumers
            .try_reserve_exact(count)
            .map_err(|_| RawQuantumRefusal::Allocation)?;
        if allocation_bytes::<FrameConsumer>(consumers.capacity())
            .is_none_or(|actual| actual > bytes)
        {
            return Err(RawQuantumRefusal::Capacity);
        }
        let mut provisional = false;
        consumers.extend(registry.joint_history_targets().map(|(target, mode)| {
            let affects = self.failure_affects(owner.adapter(), &target);
            // Pending only under a still-filling original's all-key
            // bound: the exact scope reconciles it after the fill.
            let tentative = affects && !self.exactly_affects(&target);
            provisional |= tentative;
            FrameConsumer {
                target,
                state: if mode == FeedMode::Joint || affects {
                    ConsumerState::Pending
                } else {
                    ConsumerState::NegativeOnly
                },
                failure: FailureReplayCursor::default(),
                stuck_streak: 0,
                parked: false,
                last_stuck_gap: None,
                cut_takes: 0,
                mode,
                provisional: tentative,
            }
        }));
        // One charged snapshot, no duplicate-domain hash table or queue.
        consumers.sort_unstable_by_key(|consumer| consumer.target.bootstrap().domain());
        if consumers
            .windows(2)
            .any(|pair| pair[0].target.bootstrap().domain() == pair[1].target.bootstrap().domain())
        {
            return Err(RawQuantumRefusal::Admission);
        }
        consumers.sort_unstable_by_key(|consumer| consumer.target.id());
        self.pending = consumers
            .iter()
            .filter(|consumer| consumer.state == ConsumerState::Pending)
            .count();
        self.cursor = consumers
            .iter()
            .position(|consumer| consumer.state == ConsumerState::Pending)
            .unwrap_or(consumers.len());
        self.consumers = consumers;
        self.targets_storage = Some(storage);
        self.provisional = provisional;
        self.bound = true;
        Ok(())
    }
}
