//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_coordinator/semantics.rs

use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum AdmissionScope {
    Pid(u32),
    System,
    Cgroup,
    /// A call of exactly this image, recorded behind the kernel's cgroup
    /// filter: whoever made it was in the cgroup.
    CgroupCall(ImageIdentity),
}

impl AdmissionScope {
    pub(super) fn is_cgroup(self) -> bool {
        matches!(self, Self::Cgroup | Self::CgroupCall(_))
    }
}

/// Sealed before owner I/O: one chosen incarnation and already-owned process
/// handle. Commit checks this candidate; it never chooses a caller by PID.
pub(crate) struct SemanticAdmissionCandidate {
    pub(super) caller: CallerId,
    pub(super) incarnation: u32,
    pub(super) generation: crate::inspect_system::MemberGeneration,
    pub(super) pin: Arc<PidPin>,
    pub(super) domain: NativeDomainId,
    /// Present for an accepted prior receipt or a physical successor. H0
    /// must return this very Arc; only a first-ever scan may choose its own.
    pub(super) expected_pin: Option<Arc<PidPin>>,
    pub(super) from_successor: bool,
    pub(super) scope: AdmissionScope,
}

pub(crate) struct SemanticRefreshAttempt {
    pub(crate) caller: CallerId,
    pub(crate) slot: u32,
    pub(crate) module: Option<ModuleKey>,
}

/// Why a proof-gated lane install refused. Every variant returns the
/// lane and capacity uninstalled; nothing half-installs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SelectedInstallRefusal {
    /// The proof names another binding than the held lane.
    BindingMismatch,
    /// The binding set still holds entries: install never drops
    /// another domain's state.
    BindingsOccupied,
}

/// A refused install, with full restitution: the proof that
/// authorized only the failed attempt, the uninstalled lane (for
/// genuine disposal) and the unconsumed capacity (refunded by drop),
/// plus the finite reason.
pub(crate) struct SelectedInstallFailure {
    pub(crate) proof: SelectedActivationProof,
    pub(crate) lane: ProvisionalSelectedLane,
    pub(crate) capacity: PromotionInstallCapacity,
    pub(crate) reason: SelectedInstallRefusal,
}

impl std::fmt::Debug for SelectedInstallFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SelectedInstallFailure")
            .field("reason", &self.reason)
            .finish_non_exhaustive()
    }
}

/// A new binding whose image the Joint journal already refused (for
/// example a process whose earlier calls were shed as another caller's)
/// can never enter Joint: its refused history is a hole. It stays S1;
/// name that once, at the binding, so it never depends on a birth being
/// offered.
pub(in super::super) fn name_refused_image_binding(
    registry: &mut CallerRegistry,
    journal: &crate::semantics_objects::journal::JournalAdapter,
    caller: CallerId,
    image: ImageIdentity,
) {
    if journal.image_refused((image.task_cookie, image.exec_id)) {
        registry.record_gap(RegistryGap {
            caller: Some(caller),
            module: None,
            pid: None,
            subject: crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT.into(),
            reason: JOINT_IMAGE_REFUSED.into(),
            budget: None,
            units: None,
        });
    }
}

/// One existing promotion/diagnostic consumer for owned refreshes and
/// borrowed collected Current receipts. Only these disjoint coordinator
/// fields are borrowed; the original receipt stays with its sole owner.
#[allow(clippy::too_many_arguments)] // Disjoint coordinator fields plus the original admission inputs.
pub(super) fn consume_current_admission<Source: ProcessSource>(
    adapter: &CallerAdapter<Source>,
    registry: &mut CallerRegistry,
    journal: &crate::semantics_objects::journal::JournalAdapter,
    bindings: &mut SemanticBindingSet,
    candidate: SemanticAdmissionCandidate,
    receipt: &crate::semantic_capture::CurrentPartitionReceipt,
    provider: Result<SemanticProviderTarget, SemanticRefusal>,
    permit: Option<crate::inspect_system::inventory_cgroup::CgroupAdmissionPermit<'_>>,
) -> Result<(), SemanticBindingRefusal> {
    let caller = candidate.caller;
    let requested_file = receipt.endpoint().file_slot;
    let provider_module = provider
        .as_ref()
        .ok()
        .and_then(|provider| registry.module_id_for(provider.module()));
    let fresh = bindings.get(caller).is_none();
    let result = promotion::consume(
        adapter, registry, bindings, candidate, receipt, provider, permit,
    );
    if result.is_ok() && fresh {
        name_refused_image_binding(registry, journal, caller, receipt.image());
    }
    if let Err(reason) = result {
        // A provider-side Unavailable has exactly one source: the
        // provider-subject attachment check found no live owner (every
        // other provider error carries its own code). Name that site.
        let code = match reason {
            SemanticBindingRefusal::OwnerRefused(SemanticRefusal::Unavailable) => {
                AdmissionPreparationError::unavailable(
                    AdmissionUnavailableSite::ProviderSubjectUnavailable,
                )
                .to_string()
            }
            other => other.to_string(),
        };
        registry.record_gap(RegistryGap {
            caller: Some(caller),
            module: None,
            pid: None,
            subject: "semantic admission refused".into(),
            reason: code,
            budget: None,
            units: None,
        });
        if matches!(
            reason,
            SemanticBindingRefusal::Capacity
                | SemanticBindingRefusal::OwnerRefused(SemanticRefusal::ProviderStorage)
        ) {
            // A refused copy owns no ModuleKey. Preserve the original
            // bounded file context without allocating an identity first.
            registry.record_gap(RegistryGap {
                caller: Some(caller),
                module: provider_module,
                pid: None,
                subject: format!("semantic provider file {requested_file} admission refused"),
                reason: reason.to_string(),
                budget: None,
                units: None,
            });
        }
    }
    result
}

impl SemanticAdmissionCandidate {
    pub(crate) fn pin(&self) -> Arc<PidPin> {
        self.pin.clone()
    }
    pub(crate) fn pid(&self) -> u32 {
        self.pin.pid()
    }
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// The demand restricted rotation: the binder over `eligible`
    /// demand-admitted callers only, with the fairness cursor saved
    /// and restored so demand picks never move the ordinary rotation
    /// (T8). Same picks and charges as an eligible ordinary call.
    pub(crate) fn demand_refresh_attempts(
        &mut self,
        lane: &AttestedSemanticLane,
        eligible: &BTreeSet<CallerId>,
    ) -> Vec<SemanticRefreshAttempt> {
        let saved = self.semantic_bindings.refresh_cursor;
        let attempts = self.semantic_refresh_attempts(lane, Some(eligible), |_| true);
        self.semantic_bindings.refresh_cursor = saved;
        attempts
    }

    /// Whether a caller can be bound without a scan pass or a call that
    /// proves it is in the scope.
    pub(crate) fn scope_needs_no_member_proof(&self) -> bool {
        !matches!(self.engine.inputs.scope(), Scope::Cgroup { .. })
    }

    fn seal_semantic_candidate(
        &self,
        caller: CallerId,
        pin: &PidPin,
        scope: AdmissionScope,
        domain: NativeDomainId,
        required_generation: Option<&crate::inspect_system::MemberGeneration>,
        share_first_custody: impl FnOnce() -> Option<Arc<PidPin>>,
    ) -> Option<SemanticAdmissionCandidate> {
        let record = self.adapter.record(caller)?;
        if self.adapter.leader_exit_pending(caller)
            || record.retired
            || self.adapter.live_id(record.pid) != Some(caller)
            || record.pid != pin.pid()
            || record.start_time.is_none()
            || record.start_time != pin.start_time()
            || record.exe.is_none()
            || !pin.still_the_same()
        {
            return None;
        }
        let generation = crate::inspect_system::MemberGeneration {
            start_time: record.start_time,
            exe: record.exe.clone(),
        };
        if required_generation.is_some_and(|required| required != &generation) {
            return None;
        }
        let (expected_pin, from_successor) = self.semantic_bindings.candidate_custody(
            caller,
            record.incarnation,
            &generation,
            domain,
        )?;
        if expected_pin.as_ref().is_some_and(|expected| {
            expected.pid() != pin.pid() || expected.start_time() != pin.start_time()
        }) {
            return None;
        }
        let pin = if let Some(expected) = &expected_pin {
            expected.clone()
        } else {
            // First admission shares Inventory's original allocation. Known
            // H0 custody remains the exact same Arc across retries.
            let shared = share_first_custody()?;
            if shared.pid() != pin.pid()
                || shared.start_time() != pin.start_time()
                || !shared.still_the_same()
                || !pin.still_the_same()
            {
                return None;
            }
            shared
        };
        Some(SemanticAdmissionCandidate {
            caller,
            incarnation: record.incarnation,
            generation,
            pin,
            domain,
            expected_pin,
            from_successor,
            scope,
        })
    }

    pub(crate) fn prepare_legacy_semantic_candidate(
        &self,
        caller: CallerId,
        domain: NativeDomainId,
    ) -> Option<SemanticAdmissionCandidate> {
        self.prepare_called_semantic_candidate(caller, domain, None)
    }

    /// The same for a caller whose recorded call waits for it. With a cgroup
    /// only that call, of the image `called`, says the caller is a member.
    pub(crate) fn prepare_called_semantic_candidate(
        &self,
        caller: CallerId,
        domain: NativeDomainId,
        called: Option<ImageIdentity>,
    ) -> Option<SemanticAdmissionCandidate> {
        let scope = match self.engine.inputs.scope() {
            Scope::Pid(pid) => AdmissionScope::Pid(*pid),
            Scope::System => AdmissionScope::System,
            Scope::Cgroup { .. } => AdmissionScope::CgroupCall(called?),
        };
        let pin = self.adapter.semantic_custody_ref(caller)?;
        if matches!(scope, AdmissionScope::Pid(pid) if pid != pin.pid()) {
            return None;
        }
        self.seal_semantic_candidate(caller, pin, scope, domain, None, || {
            self.adapter.shared_semantic_custody(caller)
        })
    }

    pub(crate) fn prepare_scoped_semantic_candidate(
        &self,
        prepared: &crate::discovery::caller_registry::PreparedScopedCaller<Source::Pin>,
        domain: NativeDomainId,
    ) -> Option<SemanticAdmissionCandidate> {
        let caller = prepared.existing()?;
        let pin = self.adapter.scoped_semantic_custody_ref(prepared)?;
        self.seal_semantic_candidate(
            caller,
            pin,
            AdmissionScope::Cgroup,
            domain,
            Some(prepared.generation()),
            || self.adapter.scoped_shared_semantic_custody(prepared),
        )
    }

    /// Reserve before the SAME candidate factory clones generation identity.
    /// Looking up borrowed source facts and sharing the original Arc allocate
    /// no storage and grant no owner/provider authority.
    pub(crate) fn prepare_legacy_promotion_candidate(
        &self,
        caller: CallerId,
        domain: NativeDomainId,
    ) -> Result<(SemanticAdmissionCandidate, PromotionAdmissionReservation), SemanticBindingRefusal>
    {
        let record = self
            .adapter
            .record(caller)
            .ok_or(SemanticBindingRefusal::NoLiveCaller)?;
        let pin = self
            .adapter
            .shared_semantic_custody(caller)
            .ok_or(SemanticBindingRefusal::NoLiveCaller)?;
        let path_bytes = record
            .exe
            .as_ref()
            .and_then(|exe| exe.path.as_ref())
            .map_or(0, String::len);
        let reservation = PromotionAdmissionReservation::reserve(
            &self.registry,
            caller,
            domain,
            pin,
            path_bytes,
        )?;
        let candidate = self
            .prepare_legacy_semantic_candidate(caller, domain)
            .ok_or(SemanticBindingRefusal::NoLiveCaller)?;
        if !reservation.matches(&candidate) {
            return Err(SemanticBindingRefusal::NoLiveCaller);
        }
        Ok((candidate, reservation))
    }

    /// The original physical publication owns any cgroup completion. A
    /// collected Current may add a provider only under that SAME collection's
    /// actual member permit; PID/system keep their existing candidate path.
    pub(super) fn prepare_current_promotion_candidate(
        &self,
        caller: CallerId,
        domain: NativeDomainId,
    ) -> Result<(SemanticAdmissionCandidate, PromotionAdmissionReservation), SemanticBindingRefusal>
    {
        if !matches!(self.engine.inputs.scope(), Scope::Cgroup { .. }) {
            return self.prepare_legacy_promotion_candidate(caller, domain);
        }
        let record = self
            .adapter
            .record(caller)
            .ok_or(SemanticBindingRefusal::NoLiveCaller)?;
        let collection = &self
            .joint_commit
            .pending()
            .and_then(|pending| pending.completion.cgroup.as_ref())
            .ok_or(SemanticBindingRefusal::NoLiveCaller)?
            .0;
        let permit = collection
            .permit(record.pid)
            .ok_or(SemanticBindingRefusal::NoLiveCaller)?;
        let pin = self
            .adapter
            .shared_semantic_custody(caller)
            .ok_or(SemanticBindingRefusal::NoLiveCaller)?;
        let path_bytes = record
            .exe
            .as_ref()
            .and_then(|exe| exe.path.as_ref())
            .map_or(0, String::len);
        let reservation = PromotionAdmissionReservation::reserve(
            &self.registry,
            caller,
            domain,
            pin.clone(),
            path_bytes,
        )?;
        let candidate = self
            .seal_semantic_candidate(
                caller,
                &pin,
                AdmissionScope::Cgroup,
                domain,
                Some(permit.generation()),
                || self.adapter.shared_semantic_custody(caller),
            )
            .ok_or(SemanticBindingRefusal::NoLiveCaller)?;
        if !reservation.matches(&candidate) {
            return Err(SemanticBindingRefusal::NoLiveCaller);
        }
        Ok((candidate, reservation))
    }

    #[cfg_attr(not(test), allow(dead_code))] // Staged promotion path: exercised by the promotion staging tests; no production driver wires it yet.
    pub(crate) fn prepare_scoped_promotion_candidate(
        &self,
        prepared: &crate::discovery::caller_registry::PreparedScopedCaller<Source::Pin>,
        domain: NativeDomainId,
    ) -> Result<(SemanticAdmissionCandidate, PromotionAdmissionReservation), SemanticBindingRefusal>
    {
        let caller = prepared
            .existing()
            .ok_or(SemanticBindingRefusal::NoLiveCaller)?;
        let pin = self
            .adapter
            .scoped_shared_semantic_custody(prepared)
            .ok_or(SemanticBindingRefusal::NoLiveCaller)?;
        // The shared factory clones the current record before comparing it
        // with the preparation; size that actual copy even on a mismatch.
        let path_bytes = self
            .adapter
            .record(caller)
            .ok_or(SemanticBindingRefusal::NoLiveCaller)?
            .exe
            .as_ref()
            .and_then(|exe| exe.path.as_ref())
            .map_or(0, String::len);
        let reservation = PromotionAdmissionReservation::reserve(
            &self.registry,
            caller,
            domain,
            pin,
            path_bytes,
        )?;
        let candidate = self
            .prepare_scoped_semantic_candidate(prepared, domain)
            .ok_or(SemanticBindingRefusal::NoLiveCaller)?;
        if !reservation.matches(&candidate) {
            return Err(SemanticBindingRefusal::NoLiveCaller);
        }
        Ok((candidate, reservation))
    }

    pub(crate) fn reserve_promotion_install(
        &self,
    ) -> Result<PromotionInstallCapacity, SemanticBindingRefusal> {
        PromotionInstallCapacity::reserve(&self.registry)
    }

    /// Re-validate a taken promotion pair against live coordinator
    /// state (D10): the caller still known and unretired, its
    /// identity continuous with the resolved original, the provider
    /// module still loaded, and the caller/provider edge still
    /// mapped. Returns the live provider key for the subset's
    /// `proves_provider_module` check. An early filter only: unknown
    /// lifecycle evidence passes here, and the native permit
    /// validation stays the authority downstream.
    pub(crate) fn validate_selected_pair_liveness(
        &self,
        pair: PromotionPair,
        original: &Arc<PidPin>,
    ) -> Result<ModuleKey, PromotionRefusal> {
        let caller = CallerId(pair.caller());
        let provider = ModuleId(pair.provider());
        let Some(record) = self.adapter.record(caller) else {
            return Err(PromotionRefusal::UnknownCaller);
        };
        if record.retired
            || matches!(
                record.lifecycle,
                CallerLifecycle::Exited | CallerLifecycle::ExecRetired
            )
        {
            return Err(PromotionRefusal::CallerRetired);
        }
        if record.pid != original.pid()
            || record
                .start_time
                .is_some_and(|started| Some(started) != original.start_time())
        {
            return Err(PromotionRefusal::CallerChanged);
        }
        let Some(module) = self.registry.module(provider) else {
            return Err(PromotionRefusal::ProviderUnloaded);
        };
        if module.lifecycle == ModuleLifecycle::Unloaded || module.unloaded_observed {
            return Err(PromotionRefusal::ProviderUnloaded);
        }
        let paired = self
            .registry
            .edge(caller, provider)
            .is_some_and(|edge| edge.mapping == MappingState::Mapped);
        if !paired {
            return Err(PromotionRefusal::ProviderChanged);
        }
        Ok(module.key.clone())
    }

    /// Mint the attested subset for one clicked provider (DR37
    /// resolver): the live module's physical key names exactly one
    /// retained provider object, and the restricted subset covers it
    /// with the same rival-aware plan build as the full mint. An
    /// unknown or unloaded module reports the provider axis; an
    /// uncovered, incomplete or non-physical provider reports no
    /// manifest permission. The resolver mints twice for the
    /// attach/convert pair; both share the retained envelope.
    pub(crate) fn prepare_selected_subset(
        &mut self,
        provider: ModuleId,
    ) -> Result<AttestedSubset, PromotionRefusal> {
        let module = self.registry.module(provider).filter(|module| {
            module.lifecycle != ModuleLifecycle::Unloaded && !module.unloaded_observed
        });
        let Some(module) = module else {
            return Err(PromotionRefusal::ProviderUnloaded);
        };
        let key = module.key.clone();
        let retained = self
            .scan_mint
            .inputs_mut()
            .retained_or_load(&mut self.engine);
        let accepted = accept_retained_inputs(&self.engine, retained, false, None);
        let object = provider_object_for_key(&accepted.pins, &key)
            .ok_or(PromotionRefusal::ManifestUnavailable)?;
        let restrict = BTreeSet::from([object]);
        let (preparation, displaced) =
            build_subset_from_accepted(&self.engine, accepted, Some(&restrict), false)
                .with_plan_pins_only();
        self.reclaim_displaced_pins(displaced);
        preparation
            .subset
            .ok_or(PromotionRefusal::ManifestUnavailable)
    }

    /// Establish one taken request's original custody (DR37 resolver):
    /// the shared pidfd Arc plus the live incarnation the pre-view
    /// baseline binds. The record must exist, be unretired with a live
    /// lifecycle, and still hold shared custody; anything else fails
    /// closed. No continuity comparison happens here: this custody IS
    /// the expectation the downstream liveness re-check compares the
    /// live record against.
    pub(crate) fn prepare_selected_caller_custody(
        &self,
        caller: CallerId,
    ) -> Result<(Arc<PidPin>, u32), PromotionRefusal> {
        let record = self
            .adapter
            .record(caller)
            .ok_or(PromotionRefusal::UnknownCaller)?;
        if record.retired
            || matches!(
                record.lifecycle,
                CallerLifecycle::Exited | CallerLifecycle::ExecRetired
            )
        {
            return Err(PromotionRefusal::CallerRetired);
        }
        let pin = self
            .adapter
            .shared_semantic_custody(caller)
            .ok_or(PromotionRefusal::UnknownCaller)?;
        Ok((pin, record.incarnation))
    }

    /// Install a proof-gated promoted lane (DR37): the proof must
    /// name exactly the lane's binding (checked before any
    /// mutation), the pre-reserved capacity becomes the binding
    /// set's destination storage (refused when occupied, set
    /// untouched), and the sealed lane converts to live. Any
    /// refusal returns the lane and capacity uninstalled for
    /// genuine disposal; nothing half-installs. The proof is
    /// consumed by the install it authorized.
    #[allow(clippy::result_large_err)] // DR37: cold path returning the refused parts for genuine disposal.
    pub(crate) fn install_selected_lane(
        &mut self,
        proof: SelectedActivationProof,
        lane: ProvisionalSelectedLane,
        capacity: PromotionInstallCapacity,
    ) -> Result<AttestedSemanticLane, SelectedInstallFailure> {
        if !proof.matches_lane(lane.activation_binding()) {
            return Err(SelectedInstallFailure {
                proof,
                lane,
                capacity,
                reason: SelectedInstallRefusal::BindingMismatch,
            });
        }
        if let Err(capacity) = self.semantic_bindings.install_capacity(capacity) {
            return Err(SelectedInstallFailure {
                proof,
                lane,
                capacity,
                reason: SelectedInstallRefusal::BindingsOccupied,
            });
        }
        let live = lane
            .into_live_lane(&proof)
            .expect("proof matches the held lane");
        // The proof authorized exactly this install; its scope ends
        // here with the entry.
        Ok(live)
    }

    /// Run the ordinary consumer against fixed private storage. No registry
    /// diagnostic, history, registration or binding is published by this call.
    #[cfg_attr(not(test), allow(dead_code))] // Staged promotion path: exercised by the promotion staging tests; no production driver wires it yet.
    pub(crate) fn stage_promotion_admission(
        &self,
        reservation: PromotionAdmissionReservation,
        candidate: SemanticAdmissionCandidate,
        prepared: PreparedSemanticAdmission,
        permit: Option<crate::inspect_system::inventory_cgroup::CgroupAdmissionPermit<'_>>,
    ) -> StagedPromotionAdmission {
        StagedPromotionAdmission::consume(
            &self.adapter,
            &self.registry,
            reservation,
            candidate,
            prepared,
            permit,
        )
    }

    /// Consume unchanged owner evidence under the exact current scope guard.
    /// All provider/owner I/O precedes this call. After the final guard, only
    /// retained-record matching and bounded insertion remain.
    pub(crate) fn consume_semantic_admission(
        &mut self,
        candidate: SemanticAdmissionCandidate,
        prepared: PreparedSemanticAdmission,
        permit: Option<crate::inspect_system::inventory_cgroup::CgroupAdmissionPermit<'_>>,
    ) -> (
        crate::semantic_capture::CurrentPartitionReceipt,
        Result<(), SemanticBindingRefusal>,
    ) {
        let (receipt, provider) = prepared.into_parts();
        let result = consume_current_admission(
            &self.adapter,
            &mut self.registry,
            self.joint_capture.adapter(),
            &mut self.semantic_bindings,
            candidate,
            &receipt,
            provider,
            permit,
        );
        if result.is_ok() {
            self.accept_late_binding(receipt.domain(), receipt.image());
        }
        (receipt, result)
    }

    /// Record one failed admission preparation. A deferral (see
    /// `AdmissionPreparationError::is_deferral`) is a named non-loss
    /// note under `semantic admission deferred`; every other refusal
    /// stays the `semantic admission refused` loss gap.
    pub(crate) fn semantic_admission_prepare_failed(
        &mut self,
        caller: CallerId,
        reason: AdmissionPreparationError,
    ) {
        if !reason.is_deferral() {
            self.semantic_admission_refused(caller, &reason.to_string());
            return;
        }
        self.registry.record_gap(RegistryGap {
            caller: Some(caller),
            module: None,
            pid: None,
            subject: "semantic admission deferred".into(),
            reason: reason.to_string(),
            budget: None,
            units: None,
        });
    }

    pub(crate) fn semantic_admission_refused(&mut self, caller: CallerId, reason: &str) {
        self.registry.record_gap(RegistryGap {
            caller: Some(caller),
            module: None,
            pid: None,
            subject: "semantic admission refused".into(),
            reason: reason.into(),
            budget: None,
            units: None,
        });
    }
}
