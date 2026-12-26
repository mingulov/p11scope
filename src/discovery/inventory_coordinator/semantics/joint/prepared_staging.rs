//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_coordinator/semantics/joint.rs

use super::*;

#[cfg_attr(not(test), allow(dead_code))] // Staged ports; no Joint lane uses them yet.
impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Test fixtures move the actual validated New receipts from the owning
    /// slot into the existing birth verifier. The production prepared view
    /// remains read-only; no receipt or birth authority is copied or minted.
    #[cfg(test)]
    pub(crate) fn take_prepared_current_for_birth_test(
        &mut self,
    ) -> Option<Vec<crate::semantic_capture::CurrentPartitionReceipt>> {
        match self
            .semantic_finalizer
            .as_mut()?
            .pending_semantic
            .as_mut()?
        {
            PendingSemanticBatch::Prepared(batch) => Some(std::mem::take(&mut batch.current)),
            PendingSemanticBatch::Collected(_) => None,
        }
    }

    /// Test fixtures restage a duplicate registration window with the
    /// actual begin/end methods: the caller begins before staging the
    /// duplicate `NoteInstance`, then this ends and assigns the window.
    /// Production windows are built once at conversion; this repoints
    /// the prepared batch at honestly staged rows for the duplicate.
    #[cfg(test)]
    pub(crate) fn restage_prepared_registrations_for_test(
        &mut self,
        start: crate::discovery::caller_registry::instance_input::JointRegistrationStart,
    ) {
        let window = self.registry.end_joint_registrations(start);
        let Some(PendingSemanticBatch::Prepared(batch)) = self
            .semantic_finalizer
            .as_mut()
            .and_then(|state| state.pending_semantic.as_mut())
        else {
            panic!("a prepared batch owns the registration window");
        };
        batch.registrations = window;
    }

    pub(crate) fn prepared_semantic_batch(&self) -> Option<&PreparedSemanticBatch> {
        match self
            .semantic_finalizer
            .as_ref()?
            .pending_semantic
            .as_ref()?
        {
            PendingSemanticBatch::Prepared(batch) => Some(batch),
            PendingSemanticBatch::Collected(_) => None,
        }
    }

    /// D2 fault injection: overwrite the pending prepared batch's
    /// claim cursor (a stale-claim shape), so the next Births
    /// service hits the cursor refusal arm. Returns the prior
    /// cursor for restore, or None when no batch is pending.
    #[cfg(test)]
    pub(crate) fn pose_prepared_claim_cursor_for_test(&mut self, cursor: usize) -> Option<usize> {
        let Some(PendingSemanticBatch::Prepared(batch)) = self
            .semantic_finalizer
            .as_mut()
            .and_then(|state| state.pending_semantic.as_mut())
        else {
            return None;
        };
        Some(std::mem::replace(&mut batch.claim_cursor, cursor))
    }

    /// Test-only: drop the staged semantic batch, posing the
    /// nothing-staged state a fresh or post-finish lane holds.
    /// Reports whether a batch was dropped.
    #[cfg(test)]
    pub(crate) fn clear_staged_semantic_batch_for_test(&mut self) -> bool {
        self.semantic_finalizer
            .as_mut()
            .and_then(|state| state.pending_semantic.take())
            .is_some()
    }

    /// Whether the pending prepared batch is births-decided (its
    /// Ok tail or the D2 terminal wrapper marked it).
    #[cfg(test)]
    pub(crate) fn prepared_births_decided_for_test(&self) -> Option<bool> {
        self.prepared_semantic_batch()
            .map(|batch| batch.births_decided)
    }

    /// Staging progress for diagnosis: claim cursor, stage cursor, entry
    /// count, and whether the batch domain matches the lane.
    pub(crate) fn prepared_staging_progress(
        &self,
        lane: &AttestedSemanticLane,
    ) -> Option<(usize, usize, usize, bool)> {
        let batch = self.prepared_semantic_batch()?;
        Some((
            batch.claim_cursor,
            batch.stage_cursor,
            batch.entries.len(),
            batch.domain == lane.domain(),
        ))
    }

    /// Borrow the actual prepared originals beside the canonical capture
    /// owner for initial key binding and ingestion.
    pub(crate) fn prepared_joint_parts(
        &mut self,
    ) -> Option<(&PreparedSemanticBatch, &mut JointCaptureOwner)> {
        let Some(PendingSemanticBatch::Prepared(batch)) = self
            .semantic_finalizer
            .as_ref()
            .and_then(|state| state.pending_semantic.as_ref())
        else {
            return None;
        };
        Some((batch, &mut self.joint_capture))
    }

    /// One batch-wide deferral outcome for the three pressure
    /// exits (resource room, association capacity, transient
    /// registration): the disposition plus its pass accounting
    /// share this code, so all three state identically and the
    /// wrapper observes once. A deferred batch delays every
    /// birth-bearing offer (the per-key-consistent flow count);
    /// an all-duplicate batch delays nothing and only flushes.
    pub(super) fn defer_batch_outcome(
        registry: &mut CallerRegistry,
        batch: &PreparedSemanticBatch,
        count: usize,
        deferred_reason: String,
        original_reason: String,
    ) -> PreparedBirthDisposition {
        let reoffers =
            deferred_disposition(registry, batch, deferred_reason, original_reason.clone());
        let delayed = if reoffers.is_empty() { 0 } else { count };
        PreparedBirthDisposition {
            installed: 0,
            reoffers,
            unfinished: false,
            pass: Some(BirthsPassAccounting {
                domain: batch.domain,
                installed: 0,
                refused: delayed,
                causes: vec![original_reason],
            }),
        }
    }

    /// The idle machine walks actual accepted image bindings and actual
    /// attached targets, including providers absent from the Mapped catalog.
    /// Only disjoint binding/adapter borrows cross the native acquisition.
    pub(crate) fn joint_absence_parts(
        &mut self,
        at: usize,
    ) -> Option<(&SemanticCallerBinding, &mut JournalAdapter)> {
        Some((
            self.semantic_bindings.at(at)?,
            self.joint_capture.adapter_mut(),
        ))
    }

    pub(crate) fn joint_absence_binding(&self, at: usize) -> Option<&SemanticCallerBinding> {
        self.semantic_bindings.at(at)
    }

    /// The absence-scan revision for Idle invalidation: bumped only when
    /// binding membership, order, scope or providers actually change.
    pub(crate) fn semantic_absence_revision(&self) -> u64 {
        self.semantic_bindings.absence_revision()
    }

    pub(crate) fn prepare_staged_semantic_batch(
        &mut self,
        lane: &mut AttestedSemanticLane,
        floor: Option<u64>,
    ) -> Result<(), SemanticRefusal> {
        let floor = floor
            .into_iter()
            .chain(
                self.joint_commit
                    .pending()
                    .and_then(|pending| pending.cut_barrier),
            )
            .max();
        let state = self
            .semantic_finalizer
            .as_mut()
            .ok_or(SemanticRefusal::Unavailable)?;
        if state.domain != lane.domain() {
            return Err(SemanticRefusal::Unavailable);
        }
        let batch = state.take_collected().ok_or(SemanticRefusal::Unavailable)?;
        let mut prepared = self
            .prepare_semantic_batch(lane, batch, floor)
            .ok_or(SemanticRefusal::Unavailable)?;
        if !prepared.reserve_retention(&self.registry) {
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "semantic handoff storage refused".into(),
                reason: "semantic_resource_capacity".into(),
                budget: None,
                units: None,
            });
            self.drain_prepared_s1(&mut prepared, BirthDisposeCause::StorageRefused);
            self.finish_semantic_preparation(prepared, lane.stash_pending_floor());
            return Err(SemanticRefusal::ProviderStorage);
        }
        self.semantic_finalizer
            .as_mut()
            .expect("matching namespace retained")
            .pending_semantic = Some(PendingSemanticBatch::Prepared(prepared));
        Ok(())
    }

    /// The exact original ingestion precedes every claim. A refused proof
    /// leaves the original inputs and both phase cursors untouched.
    pub(crate) fn claim_next_prepared_admission(
        &mut self,
        producers: &SessionDrainProducers,
        ingested: &IngestedRaw,
    ) -> Result<Option<PreparedClaim>, RawQuantumRefusal> {
        let adapter = self.joint_capture.adapter_mut();
        ingested.validate_owner(adapter, producers)?;
        let Some(PendingSemanticBatch::Prepared(batch)) = self
            .semantic_finalizer
            .as_mut()
            .and_then(|state| state.pending_semantic.as_mut())
        else {
            return Ok(None);
        };
        if batch.domain != producers.native_domain() {
            return Err(RawQuantumRefusal::ForeignCapture);
        }
        let step = batch.claim_next(adapter, ingested, producers.journal_linked())?;
        Ok(step.claim)
    }

    /// Test-only legacy switch for the pending batch: file fingerprint
    /// claims even without a journal feed. The differential test sets
    /// this after every preparation on its legacy arm.
    #[cfg(test)]
    pub(crate) fn set_prepared_legacy_claims_for_test(&mut self, on: bool) {
        if let Some(PendingSemanticBatch::Prepared(batch)) = self
            .semantic_finalizer
            .as_mut()
            .and_then(|state| state.pending_semantic.as_mut())
        {
            batch.test_legacy_claims = on;
        }
    }

    /// Test-only: pose an incomplete claim scan on the pending prepared
    /// batch (see [`PreparedSemanticBatch::pose_incomplete_claim_scan_for_test`]).
    #[cfg(test)]
    pub(crate) fn pose_incomplete_claim_scan_for_test(&mut self) {
        if let Some(PendingSemanticBatch::Prepared(batch)) = self
            .semantic_finalizer
            .as_mut()
            .and_then(|state| state.pending_semantic.as_mut())
        {
            batch.pose_incomplete_claim_scan_for_test();
        }
    }

    /// Test-only: pose a birth offer on one current receipt of the
    /// pending prepared batch. The quarantine-end birth twin offers the
    /// birth a reseed retry would mint (its binding already ended that
    /// retry with real routed calls, and evicting for a real re-mint
    /// would reset the router state its mint reads).
    #[cfg(test)]
    pub(crate) fn inject_current_birth_for_test(
        &mut self,
        index: usize,
        birth: (
            u64,
            crate::semantics_objects::journal::JournalBirthCut,
            crate::semantics_objects::journal::joint_driver::RawQuantumIdentity,
        ),
    ) {
        let Some(PendingSemanticBatch::Prepared(batch)) = self
            .semantic_finalizer
            .as_mut()
            .and_then(|state| state.pending_semantic.as_mut())
        else {
            panic!("the birth pose needs a pending prepared batch");
        };
        batch.current[index].pose_birth_for_test(birth);
    }

    /// Test-only: rescan already-decided claims so a rescan twin reaches
    /// the retained-as-plain-S1 guard in `claim_next`.
    #[cfg(test)]
    pub(crate) fn rewind_prepared_claims_for_test(&mut self) {
        if let Some(PendingSemanticBatch::Prepared(batch)) = self
            .semantic_finalizer
            .as_mut()
            .and_then(|state| state.pending_semantic.as_mut())
        {
            batch.rewind_claims_for_test();
        }
    }

    /// Test-only: misalign the next prepared admission's H0 ordinal so the
    /// claim scan retains it as plain S1 within its own quantum.
    #[cfg(test)]
    pub(crate) fn misalign_next_prepared_ordinal_for_test(&mut self) {
        if let Some(PendingSemanticBatch::Prepared(batch)) = self
            .semantic_finalizer
            .as_mut()
            .and_then(|state| state.pending_semantic.as_mut())
        {
            batch.misalign_next_admission_ordinal_for_test();
        }
    }

    /// Test-only: pose the pending prepared batch's domain, so a
    /// Staging twin can stage a genuine `ForeignCapture` latch with
    /// the adapter untouched (resync stays possible, unlike the
    /// stopped-adapter pose, which can only pin the latch itself).
    /// The posed domain dies with the abandoned batch; recovery
    /// prepares fresh.
    #[cfg(test)]
    pub(crate) fn pose_prepared_batch_domain_for_test(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
    ) {
        if let Some(PendingSemanticBatch::Prepared(batch)) = self
            .semantic_finalizer
            .as_mut()
            .and_then(|state| state.pending_semantic.as_mut())
        {
            batch.domain = domain;
        }
    }

    /// Test-only: supersede the pending prepared batch's first
    /// attested claim, so a stuck-bar pressure cell births onto the
    /// next incarnation its two-quantum fixture never mints. The
    /// posed proof keeps the binding and era, bumps the incarnation,
    /// and still matches its admission (incarnation is not part of
    /// the admission match); the mint it mimics is pinned at the
    /// adapter. The posed claim dies with the abandoned batch.
    #[cfg(test)]
    pub(crate) fn pose_first_claim_superseding_for_test(&mut self) {
        if let Some(PendingSemanticBatch::Prepared(batch)) = self
            .semantic_finalizer
            .as_mut()
            .and_then(|state| state.pending_semantic.as_mut())
        {
            for entry in &mut batch.entries {
                if let Some(Ok(proof)) = entry.claim.as_mut() {
                    *proof = proof.superseding_for_test();
                    break;
                }
            }
        }
    }

    pub(crate) fn dispose_prepared_claims_s1(&mut self) {
        self.dispose_prepared_claims_s1_for_cause(BirthDisposeCause::S1Finalize);
    }

    /// Dispose prepared claims to S1, counting the batch's offers at
    /// the disposing cause unless births already decided or counted.
    pub(crate) fn dispose_prepared_claims_s1_for_cause(&mut self, cause: BirthDisposeCause) {
        if let Some(PendingSemanticBatch::Prepared(batch)) = self
            .semantic_finalizer
            .as_mut()
            .and_then(|state| state.pending_semantic.as_mut())
        {
            Self::note_disposed_births(&mut self.joint_births.joint_birth_funnel, batch, cause);
            batch.dispose_claims_s1();
        }
    }

    /// Count one disposed batch's birth-bearing receipts at its
    /// disposing cause, unless births already decided or counted.
    fn note_disposed_births(
        funnel: &mut JointBirthFunnel,
        prepared: &mut PreparedSemanticBatch,
        cause: BirthDisposeCause,
    ) {
        if prepared.births_decided || prepared.birth_funnel_accounted {
            return;
        }
        let drops = crate::semantic_capture::count_birth_receipts(prepared.current_receipts());
        prepared.birth_funnel_accounted = true;
        let bucket = match cause {
            BirthDisposeCause::SkippedNoGrant => &mut funnel.skip_no_grant,
            BirthDisposeCause::SkippedEmpty => &mut funnel.skip_empty,
            BirthDisposeCause::Abandoned => &mut funnel.abandoned_prepared,
            BirthDisposeCause::StorageRefused => &mut funnel.storage_refused,
            BirthDisposeCause::S1Finalize => &mut funnel.s1_finalize,
        };
        *bucket = bucket.saturating_add(drops);
    }

    pub(crate) fn stage_next_prepared_admission(
        &mut self,
        pre_grant: bool,
        journal_linked: bool,
    ) -> bool {
        let Some(state) = self.semantic_finalizer.as_mut() else {
            return false;
        };
        let Some(PendingSemanticBatch::Prepared(batch)) = state.pending_semantic.as_mut() else {
            return false;
        };
        // Pre-grant staging on a linked lane discloses why each staged
        // admission's Joint bind refused, read-only through the
        // adapter: the retained S1 row carries the refusal the birth
        // would have hit. Unlinked lanes never disclose per birth —
        // they keep the one O0 lane row. The peek takes the same
        // pending-exit verdict the staging below will use, so a
        // custody-refused input skips the disclosure.
        if pre_grant
            && journal_linked
            && let Some((caller, input)) =
                batch.stage_peek(|caller, at| self.leader_exit.withholds(&self.adapter, caller, at))
            && let Err(refusal) = self.joint_capture.adapter().probe_admitted_key(input)
        {
            disclose_s1_birth_refusal(
                &mut self.registry,
                caller,
                caller
                    .and_then(|caller| self.adapter.record(caller))
                    .map(|record| record.pid),
                BirthRefusal::Claim(Some(refusal)).reason(),
            );
        }
        batch.stage_next(
            &mut self.registry,
            &mut state.seal_admission,
            |caller, at| self.leader_exit.withholds(&self.adapter, caller, at),
            |caller| {
                let journal = self.joint_capture.adapter();
                LossReach::of_bound(&self.semantic_bindings, journal, caller).spares_the_others()
            },
        )
    }

    /// Preserve the actual negative subject before moving the original
    /// admission into registry staging. Adjudication waits until H9 has joined
    /// its own originals; a foreign proof cannot move either phase cursor.
    pub(crate) fn stage_next_prepared_admission_with_disposition(
        &mut self,
        producers: &SessionDrainProducers,
        ingested: &mut IngestedRaw,
    ) -> Result<bool, RawQuantumRefusal> {
        let adapter = self.joint_capture.adapter_mut();
        ingested.validate_owner(adapter, producers)?;
        let Some(state) = self.semantic_finalizer.as_mut() else {
            return Ok(false);
        };
        let Some(PendingSemanticBatch::Prepared(batch)) = state.pending_semantic.as_mut() else {
            return Ok(false);
        };
        if batch.domain != producers.native_domain() {
            return Err(RawQuantumRefusal::ForeignCapture);
        }
        if batch.claim_cursor != batch.entries.len() || batch.stage_cursor >= batch.claim_cursor {
            return Ok(false);
        }
        // Stream order: an admission whose own claim sits on a dead
        // predecessor while a later incarnation of its binding is live
        // executed before that binding's quarantine-end proof. It is the
        // predecessor's call: account its claim and original under the
        // predecessor and reduce it as plain S1 under a named counted
        // gap, on either feed mode. Neither the successor's S1-only
        // subject check nor its seal ever sees it (one O(1) decision per
        // staging step). A refused retirement still releases the exact
        // original under its own orphan gap, so the successor never waits
        // on it; only an unreleasable original refuses the step, and the
        // re-arm then recovers the quantum with counted gaps.
        {
            let entry = &mut batch.entries[batch.stage_cursor];
            if let (Some(Ok(input)), Some(Ok(proof))) = (entry.input.as_mut(), entry.claim.as_ref())
                && !input.plain_s1()
                && adapter.predecessor_claimed(proof)
            {
                match adapter.retire_predecessor_original(input, proof) {
                    PredecessorRetireOutcome::Retired
                    | PredecessorRetireOutcome::NothingRetained => {
                        input.retain_as_plain_s1(PlainS1Cause::Predecessor);
                    }
                    PredecessorRetireOutcome::Orphaned
                        if adapter.release_orphaned_predecessor_original(input, proof) =>
                    {
                        input.retain_as_plain_s1(PlainS1Cause::PredecessorOrphan);
                    }
                    PredecessorRetireOutcome::Orphaned => {
                        return Err(RawQuantumRefusal::Admission);
                    }
                }
            }
        }
        // No H8 association, no H8 subject: ordinary rows without
        // journal rows stage S1 directly. Associated originals still
        // take the strict disposition below.
        let mut removed_by_taint = false;
        if let Some(Ok(input)) = batch.entries[batch.stage_cursor].input.as_ref()
            && !input.plain_s1()
            && input.joint_resource_origin().is_some()
            && self.registry.admitted_feed_is_s1only(input)
            && crate::kinds::function_id(&input.s1_facts().function)
                .and_then(crate::semantics_objects::journal::endpoint_class)
                == Some(crate::semantics_objects::journal::EndpointClass::ModeledAffecting)
        {
            let marked = ingested
                .disposition_s1only_original(adapter, producers, input)
                .map(|disposition| disposition.consume_for(input));
            match marked {
                Ok(consumed) => {
                    let marked = consumed?;
                    if marked {
                        // Diagnostic-only: the mark committed. A
                        // released-tainted disposition marks nothing and
                        // leaves the counter unchanged.
                        self.joint_audit.subject_marked();
                    }
                }
                // An image taint that landed after the claim scan (a
                // claim ambiguity the scan itself found) removed the
                // exact original: the call still counts, as plain S1
                // under the claim step's own cause, and the quantum
                // goes on instead of abandoning every staged call.
                Err(RawQuantumRefusal::Admission) if adapter.original_removed_by_taint(input) => {
                    removed_by_taint = true;
                }
                Err(refusal) => return Err(refusal),
            }
        }
        if removed_by_taint
            && let Some(Ok(input)) = batch.entries[batch.stage_cursor].input.as_mut()
        {
            input.retain_as_plain_s1(PlainS1Cause::Unretained);
        }
        Ok(batch.stage_next(
            &mut self.registry,
            &mut state.seal_admission,
            |caller, at| self.leader_exit.withholds(&self.adapter, caller, at),
            |caller| {
                let journal = self.joint_capture.adapter();
                LossReach::of_bound(&self.semantic_bindings, journal, caller).spares_the_others()
            },
        ))
    }

    pub(crate) fn finish_prepared_semantic_batch(&mut self, lane: &AttestedSemanticLane) -> bool {
        if !self
            .prepared_semantic_batch()
            .is_some_and(|batch| batch.domain == lane.domain() && batch.complete())
        {
            return false;
        }
        let Some(PendingSemanticBatch::Prepared(batch)) = self
            .semantic_finalizer
            .as_mut()
            .and_then(|state| state.pending_semantic.take())
        else {
            unreachable!("complete matching prepared handoff checked before take");
        };
        self.finish_semantic_preparation(batch, lane.stash_pending_floor());
        true
    }

    pub(in crate::discovery::engine::inventory_coordinator::semantics) fn drain_prepared_s1(
        &mut self,
        prepared: &mut PreparedSemanticBatch,
        cause: BirthDisposeCause,
    ) {
        Self::note_disposed_births(&mut self.joint_births.joint_birth_funnel, prepared, cause);
        prepared.dispose_claims_s1();
        let state = self
            .semantic_finalizer
            .as_mut()
            .expect("matching finalizer namespace retained");
        while prepared.stage_next(
            &mut self.registry,
            &mut state.seal_admission,
            |caller, at| self.leader_exit.withholds(&self.adapter, caller, at),
            |caller| {
                let journal = self.joint_capture.adapter();
                LossReach::of_bound(&self.semantic_bindings, journal, caller).spares_the_others()
            },
        ) {}
    }
}
