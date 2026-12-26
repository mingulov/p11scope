//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_coordinator/semantics.rs

use super::*;

owned_state! {
    /// Callers whose physical identity waits for the end of the commit.
    pub(crate) struct SemanticTail {
        /// Pending physical adjudication (H3 Task 3): one marker per live
        /// caller whose unscanned placeholder waits for the commit tail.
        /// Bounded by the caller budget; drained every commit.
        pending_adjudication: BTreeMap<CallerId, u32>,
        /// Callers with genuine physical uncertainty this publication
        /// (unscanned members, incomplete absences): the tail-gap source.
        tail_uncertain: BTreeSet<CallerId>,
        /// Callers with complete same-custody caller/provider/full-image
        /// proof this publication: the suppression source.
        complete_scanned: BTreeSet<CallerId>,
        /// Callers not scanned in this publication whose maps are those an
        /// earlier complete read showed.
        unchanged: BTreeSet<CallerId>,
        /// Latest observed exec per Detailed ticket: H0-association proof
        /// for gap minting, keyed conservatively for refusal.
        proven_images: HashMap<(NativeDomainId, u64), u64>,
    }
}

impl SemanticTail {
    pub(crate) fn new() -> Self {
        Self {
            pending_adjudication: BTreeMap::new(),
            tail_uncertain: BTreeSet::new(),
            complete_scanned: BTreeSet::new(),
            unchanged: BTreeSet::new(),
            proven_images: HashMap::new(),
        }
    }

    /// Not every mapping of the caller was read in this publication.
    pub(crate) fn physically_uncertain(&mut self, caller: CallerId) {
        self.tail_uncertain.insert(caller);
    }

    /// The caller's mappings were read completely in this publication.
    pub(crate) fn scanned_completely(&mut self, caller: CallerId) {
        self.complete_scanned.insert(caller);
    }

    /// The caller was not scanned in this publication, but it maps the files
    /// that an earlier complete read showed.
    pub(crate) fn stands_unchanged(&mut self, caller: CallerId) {
        self.unchanged.insert(caller);
    }

    /// The complete read no longer counts: its owner is gone.
    pub(crate) fn owner_lost(&mut self, caller: CallerId) {
        self.complete_scanned.remove(&caller);
        self.unchanged.remove(&caller);
    }

    /// A new publication starts: earlier complete reads prove nothing in it.
    pub(crate) fn publication_began(&mut self) {
        self.complete_scanned.clear();
        self.unchanged.clear();
    }

    /// Decide the caller's physical identity at the end of the commit.
    pub(crate) fn adjudicate_later(&mut self, caller: CallerId, pid: u32) {
        self.pending_adjudication.insert(caller, pid);
    }

    /// Callers still waiting for that decision.
    pub(crate) fn undecided(&self) -> impl Iterator<Item = CallerId> + '_ {
        self.pending_adjudication.keys().copied()
    }

    pub(crate) fn forget_caller(&mut self, caller: CallerId) {
        self.tail_uncertain.remove(&caller);
        self.complete_scanned.remove(&caller);
        self.unchanged.remove(&caller);
        self.pending_adjudication.remove(&caller);
    }

    /// Keep only the image proofs `keep` accepts, by domain and ticket.
    pub(crate) fn retain_image_proofs(&mut self, keep: impl Fn(NativeDomainId, u64) -> bool) {
        self.proven_images
            .retain(|(domain, cookie), _| keep(*domain, *cookie));
    }

    /// What the image proofs keep in memory, for the memory line.
    pub(crate) fn retention(&self) -> crate::memory_counters::CounterRow {
        crate::memory_counters::counter_row(
            self.proven_images.len(),
            std::mem::size_of::<((NativeDomainId, u64), u64)>(),
            crate::memory_counters::HEAP_MAP_ENTRY,
        )
    }
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// The private semantic finalizer: consumes pending semantic batches,
    /// validates receipts through the lane owner, and alone constructs H2
    /// envelopes, staged negatives first, validated registrations second
    /// and eligible calls in original position order.
    pub(crate) fn finalize_semantic_batches(
        &mut self,
        lane: Option<&mut crate::inventory_semantics::AttestedSemanticLane>,
    ) {
        if self.semantic_finalizer.as_ref().is_some_and(|state| {
            state
                .pending_semantic
                .as_ref()
                .is_some_and(PendingSemanticBatch::is_prepared)
        }) {
            // The original prepared inputs have their own explicit cursors.
            // Another finalization cannot consume them or mint their H3 early.
            return;
        }
        match lane {
            None => {
                // No validation authority: refuse unpublished batches loudly.
                // Tail bits drain uncut: the cut joins its own publication
                // or not at all, never a later one.
                std::mem::take(&mut self.semantic_tail.tail_uncertain);
                if let Some(dropped) = self
                    .semantic_finalizer
                    .as_mut()
                    .and_then(SessionFinalizerState::take_collected)
                {
                    let births = Self::drained_batch_births(&dropped);
                    self.joint_births.joint_birth_funnel.dropped_no_lane = self
                        .joint_births
                        .joint_birth_funnel
                        .dropped_no_lane
                        .saturating_add(births);
                    self.registry.record_gap(RegistryGap {
                        caller: None,
                        module: None,
                        pid: None,
                        subject: "semantic batch dropped without lane authority".into(),
                        reason: "no lane validated the batch's receipts; the unpublished \
                             batch was dropped through the audited path"
                            .into(),
                        budget: None,
                        units: None,
                    });
                    self.record_semantic_drop(&dropped);
                    // The staged batch is same-domain: its calls were
                    // collected by this lane, so their shed waits for the
                    // next finalize with a lane (collected == joined + shed).
                    self.stash_drop_shed(&dropped, "no_lane");
                }
            }
            Some(lane) => self.finalize_with_lane(lane),
        }
    }

    /// Adjudicate the pending unscanned placeholders at the end of the
    /// commit's catalog work, before semantic inputs stage. A marker is
    /// suppressed only when a complete, same-custody caller/provider/
    /// full-image proof established continued authority in this same
    /// publication; every other marker becomes the real physical
    /// uncertainty plus tail semantic uncertainty. Markers already
    /// staged genuinely are consumed silently, never duplicated.
    pub(crate) fn adjudicate_provisional_unscanned(&mut self, publication_complete: bool) {
        let markers = std::mem::take(&mut self.semantic_tail.pending_adjudication);
        for (caller, pid) in markers {
            if self.semantic_tail.tail_uncertain.contains(&caller) {
                continue;
            }
            let live = self.adapter.live_id(pid) == Some(caller);
            let read = self.semantic_tail.complete_scanned.contains(&caller)
                || self.semantic_tail.unchanged.contains(&caller);
            if publication_complete && live && read {
                continue;
            }
            self.registry.note_member_unscanned(caller);
            self.semantic_tail.tail_uncertain.insert(caller);
        }
    }

    /// Assemble tail gaps for genuinely uncertain callers: one gap from a
    /// denied first admission's accepted H0 receipt, or from a bound caller's
    /// proven exact current image, plus affected domains for cut-failure
    /// handling. Genuine gaps before the first accepted H0 scan keep
    /// conservative refusal: no mint, no cut, audited disclosure, while
    /// the staged physical uncertainty stands on its own.
    pub(super) fn assemble_tail_gaps(&mut self) -> (Vec<PhysicalSemanticGap>, Vec<NativeDomainId>) {
        let mut gaps = Vec::new();
        let mut domains = Vec::new();
        for history in self.semantic_bindings.admission_images.values_mut() {
            if let Some(gap) = history.pending_gap.take() {
                if self.joint_domain.has_ended(history.domain) {
                    continue;
                }
                gaps.push(gap);
                if !domains.contains(&history.domain) {
                    domains.push(history.domain);
                }
            }
        }
        for caller in std::mem::take(&mut self.semantic_tail.tail_uncertain) {
            let Some(binding) = self.semantic_bindings.get(caller) else {
                continue;
            };
            if binding.scope_loss_told() {
                continue;
            }
            let domain = binding.domain();
            if self.joint_domain.has_ended(domain) {
                continue;
            }
            let image = binding.image();
            let proven = self
                .semantic_tail
                .proven_images
                .get(&(domain, image.task_cookie))
                .is_some_and(|exec| *exec == image.exec_id);
            if !proven {
                self.registry.record_gap(RegistryGap {
                    caller: Some(caller),
                    module: None,
                    pid: None,
                    subject: "semantic gap refused before first scan".into(),
                    reason: "no accepted H0 scan proves this image yet; the physical \
                         uncertainty stands without a semantic cut"
                        .into(),
                    budget: None,
                    units: None,
                });
                continue;
            }
            gaps.push(PhysicalSemanticGap::adjudicated(
                domain,
                image,
                binding.pin(),
            ));
            if !binding.scope_current() {
                self.semantic_bindings.cut_scope(caller);
            }
            if !domains.contains(&domain) {
                domains.push(domain);
            }
        }
        (gaps, domains)
    }

    /// Record H0 association: a receipt's presence proves its scan was
    /// accepted, whether or not the receipt still validates fresh. The
    /// latest observed exec per ticket decides gap minting. Retention keys
    /// on live bindings (`assemble_tail_gaps` consults the binding first,
    /// so entries for unbound tickets are never read): the map stays
    /// bounded by the binding cap instead of growing per distinct scan.
    pub(super) fn observe_proven_image(
        &mut self,
        receipt: &crate::semantic_capture::CurrentPartitionReceipt,
    ) {
        Self::record_proven_image(
            &self.semantic_bindings,
            &mut self.semantic_tail.proven_images,
            receipt,
        );
    }

    fn record_proven_image(
        bindings: &SemanticBindingSet,
        observed: &mut HashMap<(NativeDomainId, u64), u64>,
        receipt: &crate::semantic_capture::CurrentPartitionReceipt,
    ) {
        if !bindings.has_ticket(receipt.domain(), receipt.image().task_cookie) {
            return;
        }
        observed
            .entry((receipt.domain(), receipt.image().task_cookie))
            .and_modify(|exec| *exec = (*exec).max(receipt.image().exec_id))
            .or_insert(receipt.image().exec_id);
    }

    /// Receipt presence is actual accepted H0 association, never current
    /// authority. Keep the stored move-only batch intact through the cut.
    pub(super) fn observe_pending_h0_images(&mut self) {
        let Some(PendingSemanticBatch::Collected(batch)) = self
            .semantic_finalizer
            .as_ref()
            .and_then(|state| state.pending_semantic.as_ref())
        else {
            return;
        };
        for receipt in batch.current_receipts() {
            Self::record_proven_image(
                &self.semantic_bindings,
                &mut self.semantic_tail.proven_images,
                receipt,
            );
        }
    }

    /// Test seam: record an accepted H0 scan the shell lane cannot run,
    /// so the adjudication and cut legs exercise downstream of it. It
    /// mirrors production retention exactly: only bound tickets persist.
    #[cfg(test)]
    pub(crate) fn reference_prove_image(&mut self, domain: NativeDomainId, image: ImageIdentity) {
        if !self.semantic_bindings.has_ticket(domain, image.task_cookie) {
            return;
        }
        self.semantic_tail
            .proven_images
            .entry((domain, image.task_cookie))
            .and_modify(|exec| *exec = (*exec).max(image.exec_id))
            .or_insert(image.exec_id);
    }

    /// Test seam: mark tail uncertainty the cgroup adjudication would
    /// have staged, so the cut legs exercise downstream of it.
    #[cfg(test)]
    pub(crate) fn reference_mark_tail(&mut self, caller: CallerId) {
        self.semantic_tail.tail_uncertain.insert(caller);
    }

    /// The original H0 cut is finalized before preparing ordinary admissions.
    /// Its actual barrier and loss remain in the one finalizer namespace.
    pub(super) fn finalize_physical_tail(
        &mut self,
        lane: &mut AttestedSemanticLane,
        collected: Option<&mut crate::semantics_objects::journal::joint_driver::RawJointQuantum>,
    ) -> Option<u64> {
        // The tail cut joins this publication directly, ahead of the
        // pending ordinary quantum: its barrier fences every unpublished
        // positive below, including just-resolved and queued inputs.
        let (gaps, domains) = self.assemble_tail_gaps();
        let mut cut: Option<crate::inventory_semantics::SemanticBatch> = None;
        if !gaps.is_empty() {
            let publication = match collected {
                Some(raw) => lane.apply_physical_gaps_collected(gaps, raw),
                None => lane.apply_physical_gaps(gaps),
            };
            match publication {
                Ok(batch) => {
                    if batch.domain() == lane.domain() {
                        cut = Some(batch);
                    } else {
                        self.registry.record_gap(RegistryGap {
                            caller: None,
                            module: None,
                            pid: None,
                            subject: "semantic cut refused for a foreign domain".into(),
                            reason: "the cut batch names another lane domain; it was \
                                 dropped through the audited path"
                                .into(),
                            budget: None,
                            units: None,
                        });
                    }
                }
                Err(_) => {
                    // Cut failure permanently refuses new semantic
                    // authority in the affected domains; broad Inventory
                    // continues.
                    for domain in domains {
                        self.joint_domain.end(domain);
                        self.registry.record_gap(RegistryGap {
                            caller: None,
                            module: None,
                            pid: None,
                            subject: "semantic authority ended for domain".into(),
                            reason: "the physical cut failed; new semantic authority \
                                 in this domain refuses permanently"
                                .into(),
                            budget: None,
                            units: None,
                        });
                    }
                }
            }
        }
        // The cut's barrier fences the queued ordinary quantum too:
        // tokens resolve below it only as history, never as fresh
        // positives. The floor carries the cut's own endpoints, never
        // any token admitted by the finalization itself.
        let mut floor: Option<u64> = None;
        if let Some(cut) = cut {
            floor = cut.cut_barrier();
            self.finalize_batch(lane, cut, None);
        }
        floor
    }

    fn finalize_with_lane(&mut self, lane: &mut crate::inventory_semantics::AttestedSemanticLane) {
        let state = self
            .semantic_finalizer
            .get_or_insert_with(|| SessionFinalizerState::new(lane.domain()));
        if state.domain != lane.domain() {
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "semantic finalizer refused another Session".into(),
                reason: "the retained Session must complete before a fresh H0 namespace can be installed".into(),
                budget: None,
                units: None,
            });
            return;
        }
        // Stashed drop shed flushes on the matching lane only: a foreign
        // lane never collected these calls.
        self.flush_drop_shed(lane);
        let floor = self.finalize_physical_tail(lane, None);
        if let Some(pending) = self
            .semantic_finalizer
            .as_mut()
            .and_then(SessionFinalizerState::take_collected)
        {
            self.finalize_batch(lane, pending, floor);
        }
    }

    /// Finalize one owned batch: negatives (lane facts, then H0
    /// invalidations) stage first, validated registrations second, and
    /// eligible calls in original position order last. Refusals record
    /// finite gaps; the legacy reducer is never touched.
    fn finalize_batch(
        &mut self,
        lane: &mut crate::inventory_semantics::AttestedSemanticLane,
        batch: crate::inventory_semantics::SemanticBatch,
        floor: Option<u64>,
    ) {
        lane.begin_read_pass();
        let Some(mut prepared) = self.prepare_semantic_batch(lane, batch, floor) else {
            return;
        };
        self.drain_prepared_s1(&mut prepared, joint::BirthDisposeCause::S1Finalize);
        self.finish_semantic_preparation(prepared, lane.stash_pending_floor());
    }
}
