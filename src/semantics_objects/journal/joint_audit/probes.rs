//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal/joint_audit.rs

use super::*;

impl IngestedJointQuantum {
    #[cfg(test)]
    pub(crate) fn audited_failure_for_test(
        &self,
        domain: ObjectDomain,
    ) -> Option<AuditedFailure<'_>> {
        self.failure_for(domain)
    }

    #[cfg(test)]
    pub(crate) fn failure_for_test(&self) -> Option<&SealFailure> {
        self.original_failures()
            .max_by_key(|failure| failure_rank(failure))
    }

    /// Pose a seal failure as this frame's recorded failure (the
    /// stuck-consumer twin's stand-in): the next delivery serves it
    /// instead of sealing. Test-only; the posed failure carries no
    /// buffers, so no storage lease is retained for it.
    #[cfg(test)]
    pub(crate) fn set_posed_failure_for_test(&mut self, failure: SealFailure) {
        self.active = None;
        self.failure = Some(failure);
    }

    #[cfg(test)]
    pub(crate) fn original_failures_for_test(&self) -> impl Iterator<Item = &SealFailure> {
        self.original_failures()
    }

    /// Borrow the actual consumer cursor and original spans. This observer
    /// cannot advance work, construct evidence or qualify continuation.
    #[cfg(test)]
    pub(crate) fn negative_effects_complete_for_test(&self, domain: ObjectDomain) -> Option<bool> {
        let consumer = self
            .consumers
            .iter()
            .find(|consumer| consumer.target.bootstrap().domain() == domain)?;
        let originals = self.failure_for(domain)?.originals;
        Some(
            originals[consumer.failure.slot..]
                .iter()
                .all(Option::is_none),
        )
    }

    #[cfg(test)]
    pub(crate) fn audit_for_test(&self) -> &JournalAuditReceipt {
        &self.audit
    }

    /// Tests-only delivery-window pose: rewrite this frame's H3 staged
    /// maximum and H0 watermark after the seal, so the bounds twin
    /// drives staged claims outside their frame without touching
    /// staging. Delivery borrows this audit, so the posed window
    /// reaches the fallback classifier.
    #[cfg(test)]
    pub(crate) fn pose_delivery_window_for_test(&mut self, staged_max: u64, h0_below: u64) {
        self.audit.h3 = H3DispositionEvidence::Clean {
            staged_max,
            pending_floor: None,
        };
        self.audit.h0_below = h0_below;
    }

    #[cfg(test)]
    pub(crate) fn awaits_fill_for_test(&self) -> bool {
        self.audit_fill.is_some() || self.raw_fill.is_some()
    }

    #[cfg(test)]
    pub(crate) fn consumer_progress_for_test(&self) -> (usize, usize, usize) {
        (self.pending, self.future, self.cursor)
    }

    /// This frame's held seal scan (identities aggregated, units
    /// prepaid toward the decision, whether every row and identity was
    /// examined), or `None` when none is held.
    #[cfg(test)]
    pub(crate) fn seal_scan_for_test(&self) -> Option<super::super::SealScanProgress> {
        self.seal_barrier.progress_for_test()
    }

    /// Watchdog park cursors (resume index, parked total) for
    /// delivery tests. Reset on any frame advance and when a park
    /// run completes.
    #[cfg(test)]
    pub(crate) fn park_cursors_for_test(&self) -> (usize, usize) {
        (self.park_cursor, self.parked_total)
    }

    /// Consumer states for provenance tests: (feed id, state label,
    /// streak, parked) in cursor order.
    #[cfg(test)]
    pub(crate) fn consumer_states_for_test(
        &self,
    ) -> Vec<(
        crate::discovery::caller_registry::instance_input::RegistryInstanceId,
        &'static str,
        u32,
        bool,
    )> {
        self.consumers
            .iter()
            .map(|consumer| {
                let state = match consumer.state {
                    ConsumerState::Pending => "Pending",
                    ConsumerState::NegativeOnly => "NegativeOnly",
                    ConsumerState::Future => "Future",
                    ConsumerState::Delivered => "Delivered",
                    ConsumerState::LossDelivered => "LossDelivered",
                };
                (
                    consumer.target.id(),
                    state,
                    consumer.stuck_streak,
                    consumer.parked,
                )
            })
            .collect()
    }

    /// Stuck-delivery streaks and last gaps for progress tests:
    /// (feed id, streak, last gap) in cursor order.
    #[cfg(test)]
    pub(crate) fn consumer_stuck_causes_for_test(
        &self,
    ) -> Vec<(
        crate::discovery::caller_registry::instance_input::RegistryInstanceId,
        u32,
        Option<super::super::JournalGap>,
    )> {
        self.consumers
            .iter()
            .map(|consumer| {
                (
                    consumer.target.id(),
                    consumer.stuck_streak,
                    consumer.last_stuck_gap,
                )
            })
            .collect()
    }

    /// Feed ids the frame proves stuck: unfinished consumers (Pending
    /// or Future) with a stuck-delivery streak, parked for forced
    /// fallback, or named by the frame's failure. The watchdog re-arm
    /// discards exactly these (when non-empty) instead of every
    /// touched feed, so healthy sessions that staged in the abandoned
    /// quantum keep their work for retry. Empty when the frame proves
    /// nothing stuck (an ambiguous transient before any delivery), in
    /// which case the re-arm keeps the existing touched-set scope.
    /// Delivered consumers are done (their queues are empty), so they
    /// never narrow the set.
    pub(crate) fn provenance_stuck_feed_ids(
        &self,
    ) -> Vec<crate::discovery::caller_registry::instance_input::RegistryInstanceId> {
        self.consumers
            .iter()
            .filter(|consumer| {
                matches!(
                    consumer.state,
                    ConsumerState::Pending | ConsumerState::Future
                ) && (consumer.stuck_streak > 0
                    || consumer.parked
                    // An all-key original still filling covers every
                    // consumer it will name (fail closed).
                    || self.audit_fill.is_some()
                    || self.raw_fill.is_some()
                    || self
                        .failure_for(consumer.target.bootstrap().domain())
                        .is_some())
            })
            .map(|consumer| consumer.target.id())
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn active_seal_for_test(&self) -> Option<&SealSuccess> {
        self.active.as_ref()?.outcome.as_ref().ok()
    }

    /// Read-only budget discriminator for the genuine frame's refusal test.
    #[cfg(test)]
    pub(crate) fn replay_reservation_for_test(
        &self,
        ports: &JointPublicationPorts<'_>,
    ) -> Option<(usize, usize, usize)> {
        self.preflight(ports).ok()?;
        let (_, owner, _, _) = ports.read();
        let bounds = ReplayBounds::sample(owner.adapter(), owner.model())?;
        Some((
            result_storage_bound(owner.adapter(), owner.model())?,
            bounds.retained_bytes()?,
            bounds.temporary_bytes()?,
        ))
    }

    #[cfg(test)]
    pub(crate) fn retained_storage_bytes_for_test(&self) -> usize {
        self.retained_storage_bytes()
            .expect("retained bounded storage")
    }

    /// Classification controls borrow this real frame's original affected
    /// ResourceUnavailable. Restore the audit before any actual delivery.
    #[cfg(test)]
    pub(crate) fn assert_resource_disposition_provenance_for_test(&mut self, domain: ObjectDomain) {
        assert!(self.audit.resource_refused);
        assert_eq!(
            self.failure_for(domain).unwrap().disposition(),
            SealFailureDisposition::HistoryLoss
        );
        assert_eq!(
            disposition_of(JournalGap::ResourceUnavailable),
            SealFailureDisposition::Fallback,
            "seal-time resource refusal with retained custody still falls back"
        );
        self.audit.resource_refused = false;
        assert_eq!(
            self.failure_for(domain).unwrap().disposition(),
            SealFailureDisposition::Fallback,
            "ResourceUnavailable alone does not prove original audit disposal"
        );
        self.audit.resource_refused = true;
        assert_eq!(
            self.failure_for(domain).unwrap().disposition(),
            SealFailureDisposition::HistoryLoss
        );
    }

    /// Exercise rejection interlocks using the real mixed frame's three
    /// retained proofs. Every adversarial state/scope change is restored
    /// before the original frame continues through actual bounded delivery.
    #[cfg(test)]
    pub(crate) fn assert_pending_refusal_provenance_for_test(
        &mut self,
        adapter: &mut JournalAdapter,
        exact: super::super::JournalDomainProof,
        image: super::super::JournalDomainProof,
        healthy: super::super::JournalDomainProof,
    ) {
        assert_eq!(size_of::<super::super::JournalDomainState>(), 72);
        assert_eq!(std::mem::align_of::<super::super::JournalDomainState>(), 8);
        assert_ne!(exact.key, image.key);
        assert_ne!(exact.key, healthy.key);
        assert_ne!(image.key, healthy.key);
        assert!(!adapter.is_tainted((exact.key.cookie, exact.key.exec)));
        assert!(adapter.is_tainted((image.key.cookie, image.key.exec)));
        assert!(!adapter.is_tainted((healthy.key.cookie, healthy.key.exec)));
        assert!(adapter.domains.key_states()[&exact.key].s1only_original_refused);
        assert!(!adapter.domains.key_states()[&image.key].s1only_original_refused);
        assert!(!adapter.domains.key_states()[&healthy.key].s1only_original_refused);
        assert_eq!(self.pending_refused_proof(adapter, exact.key), Some(exact));
        assert_eq!(self.pending_refused_proof(adapter, image.key), Some(image));
        assert_eq!(self.pending_refused_proof(adapter, healthy.key), None);

        // An actual unrelated key cannot borrow the exact subject's flag,
        // even if a purported union names it and it also appears refused.
        let mut purported = vec![exact.domain(), healthy.domain()];
        purported.sort_unstable();
        let original_scope = std::mem::replace(
            &mut self.raw_failure.as_mut().unwrap().scope,
            SealFailureScope::AffectedDomains(purported),
        );
        let healthy_refused = adapter.domains.key_states()[&healthy.key].refused;
        adapter
            .domains
            .keys
            .edit()
            .get_mut(&healthy.key)
            .unwrap()
            .refused = true;
        assert_eq!(self.pending_refused_proof(adapter, healthy.key), None);
        adapter
            .domains
            .keys
            .edit()
            .get_mut(&healthy.key)
            .unwrap()
            .refused = healthy_refused;
        self.raw_failure.as_mut().unwrap().scope =
            SealFailureScope::AffectedDomains(vec![image.domain()]);
        assert_eq!(self.pending_refused_proof(adapter, exact.key), None);
        self.raw_failure.as_mut().unwrap().scope = original_scope;

        // The DomainTainted class alone is never exact-original provenance.
        // The same genuine original's flag, retained era and refusal must
        // all still qualify against the original immutable union.
        adapter
            .domains
            .keys
            .edit()
            .get_mut(&exact.key)
            .unwrap()
            .s1only_original_refused = false;
        assert_eq!(self.pending_refused_proof(adapter, exact.key), None);
        let original_gap = self.raw_failure.as_ref().unwrap().gap;
        self.raw_failure.as_mut().unwrap().gap = JournalGap::DomainTainted;
        assert_eq!(self.pending_refused_proof(adapter, exact.key), None);
        self.raw_failure.as_mut().unwrap().gap = original_gap;
        adapter
            .domains
            .keys
            .edit()
            .get_mut(&exact.key)
            .unwrap()
            .s1only_original_refused = true;

        adapter.domains.keys.edit().get_mut(&exact.key).unwrap().era =
            exact.era.checked_add(1).unwrap();
        assert_eq!(self.pending_refused_proof(adapter, exact.key), None);
        adapter.domains.keys.edit().get_mut(&exact.key).unwrap().era = exact.era;
        adapter
            .domains
            .keys
            .edit()
            .get_mut(&exact.key)
            .unwrap()
            .era_ended = true;
        assert_eq!(self.pending_refused_proof(adapter, exact.key), None);
        adapter
            .domains
            .keys
            .edit()
            .get_mut(&exact.key)
            .unwrap()
            .era_ended = false;
        adapter
            .domains
            .keys
            .edit()
            .get_mut(&exact.key)
            .unwrap()
            .refused = false;
        assert_eq!(self.pending_refused_proof(adapter, exact.key), None);
        adapter
            .domains
            .keys
            .edit()
            .get_mut(&exact.key)
            .unwrap()
            .refused = true;

        assert!(self.raw_failure.as_ref().unwrap().h3_voided.is_none());
        self.raw_failure.as_mut().unwrap().h3_voided = Some(self.audit.h0_below);
        assert_eq!(self.pending_refused_proof(adapter, exact.key), None);
        self.raw_failure.as_mut().unwrap().h3_voided = None;
        self.raw_failure.as_mut().unwrap().gap = JournalGap::H3Pending;
        assert_eq!(self.pending_refused_proof(adapter, exact.key), None);
        self.raw_failure.as_mut().unwrap().gap = original_gap;
        assert_eq!(self.pending_refused_proof(adapter, exact.key), Some(exact));
        assert_eq!(self.pending_refused_proof(adapter, image.key), Some(image));
    }
}
