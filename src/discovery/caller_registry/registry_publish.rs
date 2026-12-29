//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry.rs

use super::*;

owned_state! {
    /// Revisions, and first sightings of instances.
    pub(crate) struct RegistryPublication {
        /// One retained phase over the existing staging vector, never a second
        /// queue. New staged inputs belong to the next publication.
        joint_publication: Option<AppliedJointPublication>,
        /// Demoted growth staged per edge this publication (round 4,
        /// re-place): cleared at every `publish`.
        demoted_place_growth: HashMap<(CallerId, ModuleId, Option<CounterKey>), DemotedGrowth>,
        /// Advanced by each publication, so it is also the number of the
        /// published facts.
        facts_revision: u64,
        /// Publication-pass clock for the per-edge rose marks: each
        /// publication advances it once, expiring every stale mark
        /// without a clearing sweep.
        entry_pass: u64,
        /// Min first-seen per (caller, module) pair over retained
        /// instances, with the dirty pairs awaiting coverage
        /// reconciliation. Maintained at instance insert/fold and at
        /// edge entry/coverage writes; the reconcile drains the dirty
        /// set instead of walking all instances per publish.
        instance_first_observed: BTreeMap<(CallerId, ModuleId), u64>,
    }
}

impl RegistryPublication {
    pub(crate) fn new() -> Self {
        Self {
            joint_publication: None,
            demoted_place_growth: HashMap::new(),
            facts_revision: 1,
            entry_pass: 0,
            instance_first_observed: BTreeMap::new(),
        }
    }

    /// The joint publication under way, if there is one.
    pub(crate) fn joint(&self) -> Option<&AppliedJointPublication> {
        self.joint_publication.as_ref()
    }

    pub(crate) fn facts_revision(&self) -> u64 {
        self.facts_revision
    }

    /// The pass whose entry counts are being applied.
    pub(crate) fn entry_pass(&self) -> u64 {
        self.entry_pass
    }

    /// An instance of the pair was seen at `at_ns`.
    pub(crate) fn instance_observed(&mut self, caller: CallerId, module: ModuleId, at_ns: u64) {
        self.instance_first_observed
            .entry((caller, module))
            .and_modify(|first| *first = (*first).min(at_ns))
            .or_insert(at_ns);
    }

    /// Replace the pair's first sighting after one of its instances left.
    pub(crate) fn settle_first_observed(
        &mut self,
        pair: (CallerId, ModuleId),
        first_ns: Option<u64>,
    ) {
        match first_ns {
            Some(first) => self.instance_first_observed.insert(pair, first),
            None => self.instance_first_observed.remove(&pair),
        };
    }

    /// The growth a demoted pair placed on one edge, by segment.
    pub(super) fn demoted_growth(
        &mut self,
        (caller, module): (CallerId, ModuleId),
        counter: Option<CounterKey>,
    ) -> &mut DemotedGrowth {
        self.demoted_place_growth
            .entry((caller, module, counter))
            .or_default()
    }
}

impl CallerRegistry {
    /// Apply every staged mutation in order and publish the snapshot.
    /// Returns the number of applied mutations. Ledger-less: Joint
    /// feeds reduce S1Only-direct and key-use opens charge the
    /// fallback; tests use this for the no-ledger twin. Production
    /// commits borrow the capture owner's ledger instead.
    #[cfg(test)]
    pub(crate) fn publish(&mut self) -> usize {
        self.publish_inner(None, None)
    }

    /// Publish with the shared H8 staging ledger (guarded H9 path):
    /// Joint feeds stage against it; `None` (plain [`publish`]) keeps
    /// every feed S1Only-direct. Production commits borrow the
    /// capture owner's ledger here.
    pub(crate) fn publish_with_ledger(
        &mut self,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
    ) -> usize {
        self.publish_inner(None, Some(ledger))
    }

    /// Publish with a count observer plus the capture owner's ledger:
    /// the diagnostics commit path. Joint feeds stage against the
    /// owner's ledger exactly like [`publish_with_ledger`].
    pub(crate) fn publish_with_count_observer(
        &mut self,
        observer: Option<&mut dyn FnMut(CountPublication)>,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
    ) -> usize {
        self.publish_inner(observer, Some(ledger))
    }

    pub(crate) fn publication_pending(&self) -> bool {
        self.publication.joint_publication.is_some()
    }

    /// Check the actual original before any preparation/apply. The stamp only
    /// protects phase custody; H3/H9 still validate the original frame itself.
    pub(crate) fn validate_joint_publication(
        &self,
        frame: &IngestedJointQuantum,
        owner: &JointCaptureOwner,
        producers: &crate::attach::SessionDrainProducers,
    ) -> Result<()> {
        frame
            .validate_owner(owner, producers)
            .map_err(|reason| anyhow!("Joint publication original refused: {reason:?}"))?;
        if let Some(phase) = &self.publication.joint_publication
            && (phase.identity != frame.identity()
                || phase
                    .frontier
                    .is_some_and(|frontier| frontier != frame.frontier())
                || phase.base_revision != self.publication.facts_revision)
        {
            bail!("Joint publication must resume its exact original frame and revision");
        }
        Ok(())
    }

    pub(crate) fn begin_joint_publication(
        &mut self,
        raw: &RawJointQuantum,
        owner: &JointCaptureOwner,
        producers: &crate::attach::SessionDrainProducers,
    ) -> Result<()> {
        raw.validate_preparation(owner.adapter(), producers)
            .map_err(|reason| anyhow!("Joint preparation original refused: {reason:?}"))?;
        if self.publication.joint_publication.is_some() {
            bail!("Joint publication is already retained");
        }
        let storage = self
            .semantic_resources
            .reserve(std::mem::size_of::<AppliedJointPublication>())
            .map_err(|reason| anyhow!("Joint publication storage refused: {reason:?}"))?;
        self.publication.joint_publication = Some(AppliedJointPublication {
            identity: raw.h0_identity(),
            frontier: None,
            base_revision: self.publication.facts_revision,
            physical_prefix_end: None,
            applied: None,
            targets_bound: false,
            _storage: storage,
        });
        Ok(())
    }

    pub(crate) fn validate_joint_preparation(&self, raw: &RawJointQuantum) -> Result<()> {
        let phase = self
            .publication
            .joint_publication
            .as_ref()
            .ok_or_else(|| anyhow!("no original Joint preparation"))?;
        if phase.identity != raw.h0_identity()
            || phase.frontier.is_some()
            || phase.applied.is_some()
            || phase.base_revision != self.publication.facts_revision
        {
            bail!("Joint preparation must retain its original raw allocation and base revision");
        }
        Ok(())
    }

    /// Freeze only the actual successful physical preparation. Retrying the
    /// same original may validate this boundary, but never extends it.
    pub(crate) fn freeze_joint_physical_prefix(&mut self, raw: &RawJointQuantum) -> Result<()> {
        self.validate_joint_preparation(raw)?;
        let phase = self
            .publication
            .joint_publication
            .as_mut()
            .ok_or_else(|| anyhow!("no original Joint preparation"))?;
        if phase.targets_bound
            || phase
                .physical_prefix_end
                .is_some_and(|end| end > self.intake.staged().len())
        {
            bail!("Joint physical inputs no longer retain their original prefix");
        }
        phase
            .physical_prefix_end
            .get_or_insert(self.intake.staged().len());
        Ok(())
    }

    pub(crate) fn bind_joint_publication_frame(
        &mut self,
        frame: &IngestedJointQuantum,
        owner: &JointCaptureOwner,
        producers: &crate::attach::SessionDrainProducers,
    ) -> Result<()> {
        self.validate_joint_publication(frame, owner, producers)?;
        let phase = self
            .publication
            .joint_publication
            .as_mut()
            .ok_or_else(|| anyhow!("Joint physical preparation has not run"))?;
        if phase.frontier.is_none() {
            phase.frontier = Some(frame.frontier());
        }
        Ok(())
    }

    /// Only an engine-tail failure before preparation/application can unwind
    /// this new phase. An applied phase always retains its original frame.
    pub(crate) fn cancel_unapplied_joint_publication(&mut self) {
        assert!(
            self.publication
                .joint_publication
                .as_ref()
                .is_some_and(|phase| phase.applied.is_none())
        );
        self.publication.joint_publication = None;
    }

    pub(crate) fn apply_joint_publication(
        &mut self,
        owner: &mut JointCaptureOwner,
        frame: &IngestedJointQuantum,
        producers: &crate::attach::SessionDrainProducers,
        observer: Option<&mut dyn FnMut(CountPublication)>,
    ) -> Result<usize> {
        self.validate_joint_publication(frame, owner, producers)?;
        if !self
            .publication
            .joint_publication
            .as_ref()
            .is_some_and(|phase| phase.frontier == Some(frame.frontier()))
        {
            bail!("Joint inputs require their original bound frame before apply");
        }
        assert!(
            self.publication
                .joint_publication
                .as_ref()
                .is_some_and(|phase| phase.applied.is_none())
        );
        let applied = self.apply_staged(observer, Some(owner.ledger_mut()));
        self.publication
            .joint_publication
            .as_mut()
            .expect("retained original phase")
            .applied = Some(applied);
        Ok(applied)
    }

    pub(crate) fn joint_publication_applied(&self) -> bool {
        self.publication
            .joint_publication
            .as_ref()
            .is_some_and(|phase| phase.applied.is_some())
    }

    pub(crate) fn joint_publication_targets_bound(&self) -> bool {
        self.publication
            .joint_publication
            .as_ref()
            .expect("retained phase")
            .targets_bound
    }

    /// The retained phase as one value: every combination of its
    /// apply and target-binding flags.
    #[deny(clippy::wildcard_enum_match_arm)]
    pub(crate) fn joint_phase(&self) -> RegistryJointPhase {
        match self
            .publication
            .joint_publication
            .as_ref()
            .map(|phase| (phase.applied.is_some(), phase.targets_bound))
        {
            None => RegistryJointPhase::Absent,
            Some((false, false)) => RegistryJointPhase::UnappliedUnbound,
            Some((false, true)) => RegistryJointPhase::UnappliedBound,
            Some((true, false)) => RegistryJointPhase::AppliedUnbound,
            Some((true, true)) => RegistryJointPhase::AppliedBound,
        }
    }

    /// Whether `frame` is the retained phase's own original: same
    /// identity and frontier. No retained phase matches no frame.
    pub(crate) fn joint_frame_matches(&self, frame: &IngestedJointQuantum) -> bool {
        self.publication
            .joint_publication
            .as_ref()
            .is_some_and(|phase| {
                phase.identity == frame.identity() && phase.frontier == Some(frame.frontier())
            })
    }

    /// Abandonment-only completion of an applied phase. The applied
    /// inputs stay published (an apply cannot be undone without
    /// losing or misattributing what it applied); the publication
    /// completes exactly as the frame finish completes it, without
    /// requiring bound seal targets or the original frame: an abandon
    /// never seals or delivers, so neither is needed. Unsealed
    /// consumers are the abandon's named loss, the same as for an
    /// abandon after the targets bound. Returns the applied count.
    pub(crate) fn finish_abandoned_joint_publication(
        &mut self,
        owner: &mut JointCaptureOwner,
    ) -> usize {
        let applied = self
            .publication
            .joint_publication
            .as_ref()
            .and_then(|phase| phase.applied)
            .expect("an abandoned applied phase");
        self.complete_publication(Some(owner.ledger_mut()));
        self.publication.joint_publication = None;
        applied
    }

    /// Pose a retained registry phase with the given flags (test
    /// only): the abandon arms for flag combinations no real machine
    /// builds (`UnappliedBound`) or the context-free registry shapes.
    #[cfg(test)]
    pub(crate) fn pose_joint_phase_for_test(&mut self, applied: bool, targets_bound: bool) {
        let storage = self
            .semantic_resources
            .reserve(std::mem::size_of::<AppliedJointPublication>())
            .expect("the posed phase lease fits its budget");
        self.publication.joint_publication = Some(AppliedJointPublication {
            identity: RawQuantumIdentity::for_test(u64::MAX),
            frontier: None,
            base_revision: self.publication.facts_revision,
            physical_prefix_end: None,
            applied: applied.then_some(0),
            targets_bound,
            _storage: storage,
        });
    }

    pub(crate) fn mark_joint_publication_targets_bound(&mut self) {
        self.publication
            .joint_publication
            .as_mut()
            .expect("retained phase")
            .targets_bound = true;
    }

    /// Completion is supplied only by the actual frame finish, never callback
    /// words, a progress enum, a cut scalar or a second H3 take.
    pub(crate) fn finish_joint_publication(
        &mut self,
        owner: &mut JointCaptureOwner,
        disposed: &DisposedJointQuantum,
    ) -> Result<usize> {
        let phase = self
            .publication
            .joint_publication
            .as_ref()
            .ok_or_else(|| anyhow!("no retained Joint publication"))?;
        if phase.identity != disposed.identity()
            || phase.frontier != Some(disposed.frontier())
            || phase.base_revision != self.publication.facts_revision
            || !phase.targets_bound
        {
            bail!("Joint completion does not name the retained original publication");
        }
        let applied = phase
            .applied
            .ok_or_else(|| anyhow!("Joint inputs have not applied"))?;
        self.complete_publication(Some(owner.ledger_mut()));
        self.publication.joint_publication = None;
        Ok(applied)
    }

    pub(super) fn publish_inner(
        &mut self,
        observer: Option<&mut dyn FnMut(CountPublication)>,
        mut ledger: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) -> usize {
        assert!(
            !self.publication_pending(),
            "an unfinished Joint publication retains its original frame"
        );
        let applied = self.apply_staged(observer, ledger.as_deref_mut());
        self.complete_publication(ledger);
        applied
    }

    pub(super) fn apply_staged(
        &mut self,
        mut observer: Option<&mut dyn FnMut(CountPublication)>,
        mut ledger: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) -> usize {
        // Return eligible shared charges before staging new calls:
        // an association ended without its ledger must not cause a
        // false capacity refusal at the next ledger contact.
        if let Some(ledger) = ledger.as_deref_mut() {
            self.flush_joint_releases(ledger);
        }
        self.validate_joint_grants_staged();
        let staged = self.intake.take_staged();
        let applied = staged.len();
        // Per-pass activity starts quiet: the clock advance
        // expires every stale rose mark at once, and advances
        // below stamp the new ones.
        self.publication.entry_pass = self.publication.entry_pass.saturating_add(1);
        self.publication.demoted_place_growth.clear();
        #[cfg(test)]
        self.note_registry_visits(staged.len());
        for (position, mutation) in staged.into_iter().enumerate() {
            let Some(mutation) = self.keep_early_use(mutation) else {
                continue;
            };
            let count = if observer.is_some() {
                match &mutation {
                    Mutation::NoteCountedUse {
                        caller,
                        module,
                        count,
                        base,
                        ..
                    } => Some(CountPublication {
                        caller: *caller,
                        module: self.module_id_for(module),
                        staged: *count,
                        base: *base,
                        edge_total: None,
                    }),
                    _ => None,
                }
            } else {
                None
            };
            match mutation {
                Mutation::NoteInstance(input) => {
                    self.apply_instance(input, Some(position), ledger.as_deref_mut())
                }
                other => self.apply(other, ledger.as_deref_mut()),
            }
            if let Some(mut count) = count {
                count.edge_total = count
                    .module
                    .and_then(|module| self.edge(count.caller, module))
                    .map(|edge| edge.entry_count);
                observer.as_mut().expect("enabled count observer")(count);
            }
        }
        self.settle_early_uses();
        // Retention follows every apply, on the plain and joint paths
        // alike: staged rows just landed in the live maps, so fold the
        // run-wide images past the bound before any reader runs.
        self.fold_unbound_retention();
        applied
    }

    pub(super) fn complete_publication(
        &mut self,
        ledger: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) {
        // Settle original payload/association releases only after all frame
        // consumers finish, even when this publication had no new effects.
        if let Some(ledger) = ledger {
            self.flush_joint_releases(ledger);
        }
        self.reconcile_initial_semantic_coverage();
        self.publication.facts_revision = self.publication.facts_revision.saturating_add(1);
    }

    /// Disclose the initial observation interval after physical and semantic
    /// mutations join this publication, including a later physical reveal.
    /// Instance batch stamps are non-authority metadata: use before a stamp
    /// proves neither missing calls nor the actual start of semantic proof.
    /// Current receipts, reducers and physical counters remain untouched.
    pub(super) fn reconcile_initial_semantic_coverage(&mut self) {
        // Differential witness: the dirty drain must reproduce the
        // full-scan minima for every touched pair.
        #[cfg(test)]
        let witness: Option<BTreeMap<(CallerId, ModuleId), u64>> =
            if std::env::var_os("P11SCOPE_FO_COVERAGE_DIFFERENTIAL").is_some() {
                Some(self.reference_observe_minima_for_test())
            } else {
                None
            };
        // Drain only pairs dirtied since the last pass; the minima map
        // is maintained at instance insert/fold. Retained instances bound
        // this drain; direct edge lookups avoid scanning every edge for
        // each registration or replacement.
        let dirty: Vec<(CallerId, ModuleId)> = self.coverage.take_changed_pairs();
        #[cfg(test)]
        self.note_instance_visits(dirty.len());
        #[cfg(test)]
        if let Some(full) = witness {
            for pair in &dirty {
                debug_assert_eq!(
                    self.publication.instance_first_observed.get(pair).copied(),
                    full.get(pair).copied(),
                    "dirty-pair first-observed mismatch for {pair:?}"
                );
            }
        }
        for (caller, module) in dirty {
            let Some(first_observed_ns) = self
                .publication
                .instance_first_observed
                .get(&(caller, module))
                .copied()
            else {
                continue;
            };
            let Some(edge) = self.edge(caller, module) else {
                continue;
            };
            // Counted presentation can hide an earlier retained witness;
            // either positive history can precede this registration stamp.
            let physical_first_ns = edge
                .entry_first_seen_ns
                .filter(|_| edge.entry_count > 0)
                .into_iter()
                .chain(edge.coverage.witnessed_first_ns)
                .min();
            if !physical_first_ns.is_some_and(|first| first < first_observed_ns) {
                continue;
            }
            let gap = RegistryGap {
                caller: Some(caller),
                module: Some(module),
                pid: None,
                subject: "physical provider use preceded first observed semantic registration"
                    .into(),
                reason: instance_input::InstanceReason::BeforeSemanticBoundary
                    .label()
                    .into(),
                budget: None,
                units: None,
            };
            // Reconciliation is not a new occurrence each pass. Suppressed
            // identities retain the existing bounded fingerprint policy.
            if !self.gap_log.holds(&gap) {
                self.push_gap(gap);
            }
        }
    }
}

impl CallerRegistry {
    pub(crate) fn facts_revision(&self) -> u64 {
        self.publication.facts_revision
    }

    /// The revision of the published facts: staged inputs do not move
    /// [`Self::facts_revision`], so it is the same number.
    pub(crate) fn published_revision(&self) -> u64 {
        self.publication.facts_revision
    }
}
