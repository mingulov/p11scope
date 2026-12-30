//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_objects/journal/settle.rs

use super::*;

impl JournalAdapter {
    /// Grant the one grace frame for a barrier still in flight at `frontier`.
    pub(crate) fn take_unbound_in_flight_grace(&self, frontier: u64) -> bool {
        self.sealing.take_unbound_grace(frontier)
    }

    /// The one preservation decision for an unbounded abandonment
    /// against its image's completed basis (batch and sliced paths): a
    /// sole live key is doomed, a keyless image is tainted, and a shared
    /// image dooms its live claimants (or taints when no claimant names
    /// the shape). Membership is an indexed lookup per claimant.
    pub(in crate::semantics_objects::journal) fn preserve_decision(
        &self,
        basis: &PreservedBasis,
        shape: &StagedShape,
    ) -> (Vec<JournalDomainKey>, bool) {
        match basis.live.len() {
            1 => (basis.live.iter().copied().collect(), false),
            0 => (Vec::new(), !basis.keyed),
            _ => {
                let claimants: Vec<JournalDomainKey> = self
                    .claimants_naming(shape)
                    .map(|m| {
                        m.iter()
                            .filter(|(key, ordinals)| {
                                !ordinals.is_empty() && basis.live.contains(key)
                            })
                            .map(|(key, _)| *key)
                            .collect()
                    })
                    .unwrap_or_default();
                let tainted = claimants.is_empty();
                (claimants, tainted)
            }
        }
    }

    /// An unbounded abandonment that no key can account for. Returns whether
    /// its image is to be marked. A thread that is proven ended (`capable` is
    /// false) does not mark its program: the histories of the process end
    /// there, and new ones may begin.
    pub(in crate::semantics_objects::journal) fn unowned_abandonment_marks(
        &mut self,
        image: (u64, u64),
        capable: bool,
    ) -> bool {
        if !capable {
            self.end_histories_of(image.0);
        }
        capable
    }

    /// Advance one image's preservation basis by up to `*left` keys:
    /// first touch freezes key-table membership and the scan
    /// extent, then each examined key appends when live. Charges
    /// one unit per examined key. Returns true when the basis
    /// completes. Shared by the sliced scoped pass (which yields
    /// across credits) and atomic callers (which loop to
    /// completion).
    pub(in crate::semantics_objects::journal) fn preserve_basis_step(
        &self,
        bases: &mut BTreeMap<(u64, u64), PreservedBasis>,
        image: (u64, u64),
        left: &mut usize,
        budget: &mut usize,
    ) -> bool {
        let build = bases.entry(image).or_insert_with(|| {
            let listed = self.domains.image_keys().get(&image);
            PreservedBasis {
                live: BTreeSet::new(),
                keyed: listed.is_some(),
                next: 0,
                frozen_len: listed.map_or(0, Vec::len),
                done: false,
            }
        });
        if build.done {
            return true;
        }
        let extent = build.frozen_len;
        while build.next < extent && *left > 0 {
            let key = self
                .domains
                .image_keys()
                .get(&image)
                .and_then(|listed| listed.get(build.next))
                .copied();
            build.next += 1;
            *left -= 1;
            *budget = budget.saturating_sub(1);
            if let Some(key) = key
                && self.key_is_live(key)
            {
                build.live.insert(key);
            }
        }
        if build.next >= extent {
            build.done = true;
        }
        build.done
    }

    pub(in crate::semantics_objects::journal) fn retained_failure_domain(
        &self,
        bootstrap: &BootstrapReceipt,
    ) -> Option<ObjectDomain> {
        let proof = bootstrap.proof();
        self.domains
            .key_states()
            .get(&proof.key)
            .filter(|state| state.era == proof.era)
            .map(|state| {
                JournalDomainProof {
                    key: proof.key,
                    era: state.era,
                }
                .domain()
            })
    }

    pub(in crate::semantics_objects::journal) fn affected_failure_scope(&self) -> SealFailureScope {
        // Count bounded by the existing domain-key policy (4096). The
        // requested allocation is capacity * size_of::<ObjectDomain>();
        // the failure releases it on drop. H9's byte envelope remains a
        // separate enforcement carry; a None byte limit is not enforcement.
        let mut domains = Vec::with_capacity(self.domains.key_states().len());
        domains.extend(self.domains.key_states().iter().map(|(key, state)| {
            JournalDomainProof {
                key: *key,
                era: state.era,
            }
            .domain()
        }));
        SealFailureScope::AffectedDomains(domains)
    }

    pub(in crate::semantics_objects::journal) fn global_failure(
        &self,
        gap: JournalGap,
    ) -> SealFailure {
        SealFailure {
            scope: self.affected_failure_scope(),
            ..self.failure(gap)
        }
    }

    #[cfg(test)]
    pub(crate) fn scripted_failure(
        &self,
        gap: JournalGap,
        bootstrap: &BootstrapReceipt,
        effects: ObjectEffects,
    ) -> SealFailure {
        SealFailure {
            scope: self
                .retained_failure_domain(bootstrap)
                .map_or(SealFailureScope::Unqualified, SealFailureScope::Domain),
            effects,
            ..self.failure(gap)
        }
    }

    /// A seal wait, recording its cause for this attempt.
    pub(in crate::semantics_objects::journal) fn wait(&self, why: SealWait) -> SealFailure {
        self.sealing.record_wait(why);
        self.failure(JournalGap::BoundNotReady)
    }

    /// The last seal attempt's wait cause (`None` when it did not wait).
    pub(crate) fn last_seal_wait(&self) -> SealWait {
        self.sealing.wait_cause()
    }

    /// Whether the last decided seal wait could only be grounded by a
    /// future terminal, decided on the same paid scan as the wait.
    pub(crate) fn last_seal_awaits_terminal(&self) -> bool {
        self.sealing.awaits_terminal()
    }

    pub(in crate::semantics_objects::journal) fn failure(&self, gap: JournalGap) -> SealFailure {
        SealFailure::refused(gap, ObjectEffects::default())
    }

    /// Refuse one key permanently for its non-effect-free
    /// unbounded abandonment: invalidate its proof (reported), mark
    /// it, dispose its staged entries, and refuse the seal with the
    /// tainted-domain gap. Both seal-time doom paths (a staged
    /// non-effect-free abandonment, a model disagreement on
    /// per-call disposal) share this exact refusal. `capable` tells
    /// whether any grounding abandonment leaves a capable frame (no
    /// fresh incarnation ever mints past those).
    pub(in crate::semantics_objects::journal) fn doom_key_for_abandonment(
        &mut self,
        model: &mut ObjectSemantics,
        key: JournalDomainKey,
        bootstrap: &BootstrapReceipt,
        live: &[JournalDomainKey],
        capable: bool,
    ) -> SealFailure {
        let domain = ObjectDomain::sealed(&bootstrap.proof());
        // The key refusal publishes here; its image's staged rows and the
        // model domain's rows (views, sessions, bindings, call tickets)
        // drop and retire through one deferred rejection the frame drives
        // under its budget before it delivers this failure.
        let ticket = self.issue_doom_rejection(
            key,
            live,
            super::super::state::DomainRetirement::abandon(domain),
        );
        let lived = self.key_is_live(key);
        self.domains.refuse(key, capable);
        self.claim_store.note_key_death(lived);
        let mut failure = self.failure(JournalGap::DomainTainted);
        self.settle_inline(model, ticket, &mut failure);
        failure
    }

    /// Conversion and settlement after every structural rule passed. The
    /// only remaining failures are model surprises, which fail closed.
    #[allow(clippy::too_many_arguments)] // One validated domain keeps its original audit and prepaid replay storage.
    pub(in crate::semantics_objects::journal) fn seal_validated(
        &mut self,
        model: &mut ObjectSemantics,
        key: JournalDomainKey,
        bootstrap: &BootstrapReceipt,
        frontier: u64,
        model_fence: Option<u64>,
        replay: Option<ReplayPreparation>,
        disposable: &BTreeSet<JournalNativeKey>,
    ) -> Result<SealSuccess, SealFailure> {
        // Every structural rule (doom, return readiness, invocation
        // claims) was decided on the seal's paid scan; effect-free
        // abandonments it classified as disposable dispose inside
        // conversion, where the replay builder gives their effects and
        // their exact call an original terminal step.
        let outcome = self.convert_and_settle(
            model,
            key,
            bootstrap,
            frontier,
            model_fence,
            replay,
            disposable,
        );
        if let Err(failure) = &outcome {
            match failure.gap {
                JournalGap::ModelRefused => {
                    self.note_seal_stage(SealStageGate::ModelRefused);
                }
                JournalGap::ResourceUnavailable => {
                    self.note_seal_stage(SealStageGate::ResourceUnavailable);
                }
                JournalGap::DomainEnded => {
                    self.note_seal_stage(SealStageGate::DomainEnded);
                }
                _ => {}
            }
        }
        outcome
    }

    /// Taint one key for a model surprise at the current consumption
    /// point, recording the death ordinal for incarnation fencing.
    pub(in crate::semantics_objects::journal) fn surprise_taint_key(
        &mut self,
        key: JournalDomainKey,
    ) {
        let lived = self.key_is_live(key);
        assert!(self.domains.taint_key(key), "sealed key");
        self.claim_store.note_key_death(lived);
    }
}

impl SealFailure {
    /// A refusal that names no domain, voids nothing and fences nothing.
    pub(in crate::semantics_objects::journal) fn refused(
        gap: JournalGap,
        effects: ObjectEffects,
    ) -> Self {
        Self {
            take_failed: None,
            gap,
            effects,
            h3_voided: None,
            fence: None,
            scope: SealFailureScope::Unqualified,
        }
    }

    /// A refusal whose rows and scope a deferred rejection fills in.
    pub(in crate::semantics_objects::journal) fn deferred(gap: JournalGap) -> Self {
        Self {
            scope: Self::deferred_scope(),
            ..Self::refused(gap, ObjectEffects::default())
        }
    }

    /// A void of `domains`: what it applied, and the history it fenced.
    pub(in crate::semantics_objects::journal) fn voided(
        domains: Vec<ObjectDomain>,
        gap: JournalGap,
        effects: ObjectEffects,
        fence: u64,
    ) -> Self {
        Self {
            scope: SealFailureScope::AffectedDomains(domains),
            fence: Some(fence),
            ..Self::refused(gap, effects)
        }
    }
}
