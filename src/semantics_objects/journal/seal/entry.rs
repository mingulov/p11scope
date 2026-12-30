//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_objects/journal/seal.rs

use super::*;

impl JournalAdapter {
    /// The plan's seal entry: audit (with a seal-time native fault
    /// re-read), re-verify the birth with fresh Session evidence,
    /// derive the model's fence, then convert staged history at or below
    /// the frontier, then settle. Validation precedes every model
    /// mutation; a model surprise fails closed with the key tainted.
    /// Staged inputs below a refused-but-recoverable seal are kept for
    /// a later seal; fault, malformed and H3 loss fence the void
    /// explicitly and drop staged proof.
    #[cfg(test)]
    pub(crate) fn seal(
        &mut self,
        model: &mut ObjectSemantics,
        audit: &JournalAuditReceipt,
        bootstrap: &BootstrapReceipt,
        frontier: ConsumptionOrdinal,
        births: &mut impl BirthEvidenceSource,
        fault: &impl FaultEpoch,
    ) -> Result<SealSuccess, SealFailure> {
        let requested = self.retained_failure_domain(bootstrap);
        self.seal_inner(model, audit, bootstrap, frontier, births, fault, None)
            .map_err(|mut failure| {
                if matches!(failure.scope, SealFailureScope::Unqualified)
                    && failure.gap != JournalGap::DrainMismatch
                    && let Some(domain) = requested
                {
                    failure.scope = SealFailureScope::Domain(domain);
                }
                failure
            })
    }

    pub(in crate::semantics_objects::journal) fn check_collection_owner(
        &self,
        audit: &JournalAuditReceipt,
    ) -> Result<(), SealFailure> {
        // A foreign/unbound EVENTS stream proves no loss of this adapter.
        // Check before global audit mutation, independently of the requested
        // bootstrap; an actual owned audit can still void owned domains when
        // that requested bootstrap is missing or otherwise invalid.
        if audit
            .drain_domain
            .is_some_and(|drained| !self.session.has_drain(drained))
        {
            return Err(self.failure(JournalGap::DrainMismatch));
        }
        if self.stream.is_stopped() {
            return Err(self.global_failure(JournalGap::Stopped));
        }
        if self.stream.is_invalidated() {
            return Err(self.global_failure(JournalGap::AdapterInvalidated));
        }
        Ok(())
    }

    /// Shared seal entry guard for both seal wrappers: the collection
    /// owner check and the consumed-frontier check, with their stage
    /// notes. The notes are diagnostic-only; the refusals below are
    /// unchanged. The wrappers keep their distinct audit and fault
    /// handling after this guard.
    pub(in crate::semantics_objects::journal) fn check_seal_entry(
        &mut self,
        audit: &JournalAuditReceipt,
        frontier: u64,
    ) -> Result<(), SealFailure> {
        if let Err(failure) = self.check_collection_owner(audit) {
            match failure.gap {
                JournalGap::DrainMismatch => {
                    self.note_seal_stage(SealStageGate::DrainMismatch);
                }
                JournalGap::Stopped => {
                    self.note_seal_stage(SealStageGate::Stopped);
                }
                JournalGap::AdapterInvalidated => {
                    self.note_seal_stage(SealStageGate::AdapterInvalidated);
                }
                _ => {}
            }
            return Err(failure);
        }
        if frontier > self.stream.consumed_through() {
            self.note_seal_stage(SealStageGate::FrontierRegression);
            return Err(self.failure(JournalGap::FrontierRegression));
        }
        Ok(())
    }

    /// [`Self::seal`] with the table a batch delivery walks, as the frame
    /// asks for it.
    #[cfg(test)]
    pub(crate) fn seal_for_batch_for_test(
        &mut self,
        model: &mut ObjectSemantics,
        audit: &JournalAuditReceipt,
        bootstrap: &BootstrapReceipt,
        births: &mut impl BirthEvidenceSource,
        fault: &impl FaultEpoch,
    ) -> Result<SealSuccess, SealFailure> {
        let frontier = self.consumed_frontier();
        let replay = ReplayPreparation::for_test(self, model);
        self.seal_inner(
            model,
            audit,
            bootstrap,
            frontier,
            births,
            fault,
            Some(replay),
        )
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(in crate::semantics_objects::journal) fn seal_inner(
        &mut self,
        model: &mut ObjectSemantics,
        audit: &JournalAuditReceipt,
        bootstrap: &BootstrapReceipt,
        frontier: ConsumptionOrdinal,
        births: &mut impl BirthEvidenceSource,
        fault: &impl FaultEpoch,
        replay: Option<ReplayPreparation>,
    ) -> Result<SealSuccess, SealFailure> {
        let mark = self.rejection_mark();
        let outcome = (|| {
            let frontier = frontier.0;
            self.check_seal_entry(audit, frontier)?;
            self.audit_collected(model, audit, fault)?;
            let mut barrier = SealBarrierState::default();
            let mut budget = usize::MAX;
            let mut pools = SealPools::shared(&mut budget);
            match self.seal_domain_inner(
                model,
                audit,
                bootstrap,
                ConsumptionOrdinal(frontier),
                births,
                replay,
                &mut barrier,
                &mut pools,
            ) {
                SealAttempt::Decided(outcome) => outcome,
                SealAttempt::Yielded => {
                    panic!("test-only seal with unbounded budget yielded its barrier scan")
                }
            }
        })();
        outcome.map_err(|failure| self.complete_rejection_now(model, mark, failure))
    }

    /// Per-domain conversion under the frame's already adjudicated collection.
    /// The opaque input can only be minted by that frame. A fresh fault read
    /// may add a later broad loss; it never takes or re-audits H3/counters.
    /// The barrier scan charges the pools' scan slice per examined row
    /// and resumes from `barrier` across retries; a yielded scan decides
    /// nothing and keeps `None` as this attempt's wait. The decision
    /// credit gate reads the step pool.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::semantics_objects::journal) fn seal_in_audit(
        &mut self,
        model: &mut ObjectSemantics,
        input: joint_audit::AuditedDomainInput<'_>,
        births: &mut impl BirthEvidenceSource,
        fault: &impl FaultEpoch,
        replay: ReplayPreparation,
        barrier: &mut SealBarrierState,
        pools: &mut SealPools,
    ) -> SealAttempt {
        let (audit, bootstrap, frontier) = input.into_parts();
        self.sealing.start_attempt();
        let requested = self.retained_failure_domain(bootstrap);
        let attempt = (|| {
            if let Err(failure) = self.check_seal_entry(audit, frontier.0) {
                return SealAttempt::Decided(Err(failure));
            }
            let reading = fault.fault_epoch();
            let gap = match reading {
                Err(FaultReadError::Saturated) => Some(JournalGap::FaultSaturated),
                Err(FaultReadError::Unreadable) => Some(JournalGap::FaultUnreadable),
                Ok(epoch) if epoch > u64::from(u32::MAX) => Some(JournalGap::FaultSaturated),
                Ok(epoch) if epoch != audit.fault_after => Some(JournalGap::FaultChanged),
                // Regression to an older bracket after the frame pinned a
                // newer baseline (7→8→7): the reader is broken (the native
                // cell never regresses), so refuse even though the reading
                // equals the audited epoch. Without this the domain would
                // convert on stale evidence.
                Ok(epoch)
                    if self
                        .audit
                        .last_fault()
                        .is_some_and(|pinned| epoch != pinned) =>
                {
                    Some(JournalGap::FaultChanged)
                }
                Ok(_) => None,
            };
            if let Some(gap) = gap {
                // An absorbed post-collection fault returns Ok and the
                // seal below proceeds; only real voids propagate.
                if let Err(failure) = self.reject_audit(model, audit, gap, reading) {
                    return SealAttempt::Decided(Err(failure));
                }
            }
            self.seal_domain_inner(
                model,
                audit,
                bootstrap,
                frontier,
                births,
                Some(replay),
                barrier,
                pools,
            )
        })();
        match attempt {
            SealAttempt::Yielded => SealAttempt::Yielded,
            SealAttempt::Decided(outcome) => {
                SealAttempt::Decided(outcome.map_err(|mut failure| {
                    if matches!(failure.scope, SealFailureScope::Unqualified)
                        && failure.gap != JournalGap::DrainMismatch
                        && let Some(domain) = requested
                    {
                        failure.scope = SealFailureScope::Domain(domain);
                    }
                    failure
                }))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::semantics_objects::journal) fn seal_domain_inner(
        &mut self,
        model: &mut ObjectSemantics,
        audit: &JournalAuditReceipt,
        bootstrap: &BootstrapReceipt,
        frontier: ConsumptionOrdinal,
        births: &mut impl BirthEvidenceSource,
        replay: Option<ReplayPreparation>,
        barrier: &mut SealBarrierState,
        pools: &mut SealPools,
    ) -> SealAttempt {
        let frontier = frontier.0;
        let key = bootstrap.proof().key;
        // A quarantine evidencing only fenced history lifts here (counted,
        // idempotent); anything else still refuses below.
        self.lift_fenced_image_taint((key.cookie, key.exec));
        let Some(state) = self.domains.key_states().get(&key) else {
            // Diagnostic-only (bootstrap arms): count the refusing arm. The
            // refusal below is unchanged.
            self.note_bootstrap_arm(SealBootstrapArm::Other);
            return SealAttempt::Decided(Err(self.failure(JournalGap::BootstrapMismatch)));
        };
        if state.refused || state.tainted {
            self.note_seal_stage(SealStageGate::DomainTainted);
            return SealAttempt::Decided(Err(self.failure(JournalGap::DomainTainted)));
        }
        if self.image_taint_blocks(
            (key.cookie, key.exec),
            state.void_fence.max(self.stream.voided_through()),
        ) {
            self.note_seal_stage(SealStageGate::ImageTainted);
            return SealAttempt::Decided(Err(self.failure(JournalGap::ImageTainted)));
        }
        // The collection's drain must be the EVENTS-map identity the
        // Session bound to this proof's native domain: one Session's
        // history never seals under another's key. The binding comes
        // from Session authority before any collection, never from
        // presentation or a caller label. Scripted (test-only) audits
        // carry no drain and skip this binding.
        if let Some(drained) = audit.drain_domain
            && self.session.drain_of(key.domain_tag) != Some(drained)
        {
            self.note_seal_stage(SealStageGate::DrainMismatch);
            return SealAttempt::Decided(Err(self.failure(JournalGap::DrainMismatch)));
        }
        if state.era_ended {
            self.note_seal_stage(SealStageGate::DomainEnded);
            return SealAttempt::Decided(Err(self.failure(JournalGap::DomainEnded)));
        }
        let completed = state.era_completed;
        // Era discipline: the proof carries the live era, or the next era
        // once the live one ended (handled below after the ended check can
        // observe it). Anything else is a mismatched bootstrap.
        if bootstrap.proof().era != state.era {
            // Diagnostic-only (bootstrap arms): count the refusing arm. The
            // refusal below is unchanged.
            self.note_bootstrap_arm(SealBootstrapArm::Other);
            return SealAttempt::Decided(Err(self.failure(JournalGap::BootstrapMismatch)));
        }
        // The receipt's own generation must be live: a birth verified
        // under a replaced endpoint set proves nothing under this one.
        if bootstrap.closure_generation() != self.audit.closure_generation() {
            self.note_seal_stage(SealStageGate::ClosureStale);
            return SealAttempt::Decided(Err(self.failure(JournalGap::ClosureStale)));
        }
        if let Some(stream) = bootstrap.grant.stream
            && !self.accepts_birth_cut(&JournalBirthCut {
                binding: stream,
                ordinal: ConsumptionOrdinal(bootstrap.birth_cut()),
            })
        {
            // Diagnostic-only (bootstrap arms): count the refusing arm. The
            // refusal below is unchanged.
            self.note_bootstrap_arm(SealBootstrapArm::Other);
            return SealAttempt::Decided(Err(self.failure(JournalGap::BootstrapMismatch)));
        }
        // Pull one fresh birth observation: the seal never receives a
        // reusable evidence value. A failed take refuses (the next tick
        // takes again), exactly like moved native evidence.
        let cut = SealCut {
            frontier: ConsumptionOrdinal(frontier),
            consumed: self.consumed_frontier(),
        };
        let fresh = match births.take_birth_evidence(cut) {
            Ok(fresh) => fresh,
            Err(refusal) => {
                // Diagnostic-only (bootstrap arms): count which refusal
                // failed the take. The refusal below is unchanged.
                self.note_bootstrap_arm(SealBootstrapArm::Take(refusal));
                // A failed take reports its refusal: delivery
                // retries transient takes with staging intact (the
                // next tick takes again) instead of ending the
                // session, while permanent take facts keep the
                // prompt fallback. The gap stays bootstrap
                // mismatch; takes that stay failed degrade via the
                // watchdog park, like any stuck retry.
                let mut failure = self.failure(JournalGap::BootstrapMismatch);
                failure.take_failed = Some(refusal);
                return SealAttempt::Decided(Err(failure));
            }
        };
        // Re-verify the birth with fresh Session evidence against
        // current retained truth: moved native evidence or a chain break
        // between attestation and seal still refuses. The fence is the
        // same global-aware fence attestation used, so the two agree.
        let fenced_through = self.key_resume_fence(key);
        if let Err(refusal) = self.verify_birth(
            &bootstrap.proof(),
            bootstrap.birth(),
            bootstrap.birth_cut(),
            fenced_through,
            &fresh,
            self.audit.closure_generation(),
        ) {
            // Diagnostic-only (bootstrap arms): count which refusal failed
            // re-verification. The refusal below is unchanged.
            self.note_bootstrap_arm(SealBootstrapArm::Reverify(refusal));
            // The receipt generation was checked above, so only taint
            // keeps its own gap here.
            let gap = match refusal {
                BirthRefusal::ImageTainted => JournalGap::ImageTainted,
                _ => JournalGap::BootstrapMismatch,
            };
            if gap == JournalGap::ImageTainted {
                self.note_seal_stage(SealStageGate::ImageTainted);
            }
            return SealAttempt::Decided(Err(self.failure(gap)));
        }
        // The birth cut pins per key-era at first seal: a later seal for
        // the same era must carry the same cut. Rebirth above kept staged
        // history is refused — void first.
        if let Some(pinned) = state.bootstraps.get(&bootstrap.proof().era)
            && *pinned != bootstrap.birth_cut()
        {
            // Diagnostic-only (bootstrap arms): count the refusing arm. The
            // refusal below is unchanged.
            self.note_bootstrap_arm(SealBootstrapArm::Pin);
            return SealAttempt::Decided(Err(self.failure(JournalGap::BootstrapMismatch)));
        }
        if frontier < state.sealed_through {
            self.note_seal_stage(SealStageGate::FrontierRegression);
            return SealAttempt::Decided(Err(self.failure(JournalGap::FrontierRegression)));
        }
        if bootstrap.birth_cut() > frontier {
            // Diagnostic-only (bootstrap arms): count the refusing arm. The
            // refusal below is unchanged.
            self.note_bootstrap_arm(SealBootstrapArm::Other);
            return SealAttempt::Decided(Err(self.failure(JournalGap::BootstrapMismatch)));
        }
        // Resumption below the void fence refuses: a fresh birth names
        // the fence it resumes at. At the fence is sound (the fenced
        // interval is explicitly lost, and conversion covers strictly
        // above the cut). The fence covers keys created after the void
        // as well as the keys the void fenced directly.
        if bootstrap.birth_cut() < fenced_through {
            // Diagnostic-only (Task 0): count the below-fence ending.
            // The refusal below is unchanged.
            self.diagnosis.note_below_fence();
            self.note_seal_stage(SealStageGate::BelowFence);
            return SealAttempt::Decided(Err(self.failure(JournalGap::BootstrapMismatch)));
        }
        let image = (key.cookie, key.exec);
        // One paid scan decides every staged-row gate below. The birth
        // covers all retained staged history for the key (conversion
        // proves staged begins, so a cut at or above any of them would
        // certify history the birth excludes; a sibling key's staging
        // belongs to its own birth). A record of an unknown process
        // barriers every seal past it; one of another known process does
        // not. Either is never silently excluded: it drops only through an
        // explicit void or a recorded refusal disposal (image taint, disposed
        // raw, or refused S1-only subjects), each with its gap and
        // ledger accounting. A birth failure wins even past an early
        // barrier.
        let look = loop {
            let look = self.scan_seal_inputs(
                barrier,
                frontier,
                pools.scan(),
                key,
                bootstrap.birth_cut(),
                audit,
                SealScanMode::Seal,
            );
            if !matches!(look, BarrierCheck::Yielded) || !pools.next_slice() {
                break look;
            }
        };
        match look {
            BarrierCheck::Barrier => {
                let facts = &barrier.scan.as_ref().expect("a decided seal scan").facts;
                self.sealing.record_unbound_in_flight(
                    facts
                        .barrier_in_flight_min
                        .filter(|_| !facts.barrier_settled),
                );
                self.note_seal_stage(SealStageGate::UnboundStaging);
                return SealAttempt::Decided(Err(self.wait(SealWait::UnboundStaging)));
            }
            BarrierCheck::BirthMismatch => {
                // Diagnostic-only (bootstrap arms): count the refusing arm.
                // The refusal below is unchanged.
                self.note_bootstrap_arm(SealBootstrapArm::Covers);
                // A straddler of the predecessor's fallback fence is kept
                // for this key's own close to count (once per key).
                let facts = barrier.scan.as_ref().map(|scan| scan.facts);
                if let Some(begin) = facts.and_then(|facts| facts.straddler_begin) {
                    self.domains.note_straddler(key, begin);
                }
                if facts.is_some_and(|facts| facts.straddlers_unscanned) {
                    self.domains.note_straddlers_unscanned(key);
                }
                return SealAttempt::Decided(Err(self.failure(JournalGap::BootstrapMismatch)));
            }
            BarrierCheck::Yielded => return SealAttempt::Yielded,
            BarrierCheck::Clear => {}
        }
        let scan = barrier.scan.as_mut().expect("a finished seal scan");
        let facts = scan.facts;
        let decision = Self::seal_decision(
            &facts,
            state,
            bootstrap.proof().era,
            bootstrap.birth_cut(),
            frontier,
            completed,
        );
        // No handle is told as a key's before a call that no history has, and
        // that can free it, has returned: its return ends this history with
        // everything that still waits (`WaitingCalls::push_back`).
        // Nor before the histories of a process that lost a call have ended.
        let decision = match decision {
            SealDecision::Convert { .. } if self.history_end_noted(image) => SealDecision::Wait(
                SealStageGate::AttributionPending,
                SealWait::AttributionPending,
            ),
            SealDecision::Convert { .. } if self.unseen_call_hides_keys(image) => {
                SealDecision::Wait(SealStageGate::AttributionPending, SealWait::UnseenCallRuns)
            }
            decision => decision,
        };
        // The decided outcome's own table work (a taint drain, the doom's
        // live set, conversion and pruning) is paid row by row first,
        // resuming across polls under the same stamp.
        let left_over = facts
            .left_over
            .map_or(0, |_| self.taint_cost() + self.staged.open().len());
        let owed = self
            .seal_decision_cost(&decision, image)
            .saturating_add(left_over);
        while !self.prepay_seal_decision(scan, owed, pools.scan()) {
            if !pools.next_slice() {
                return SealAttempt::Yielded;
            }
        }
        // The scan spent from its own slice; re-bound the inline
        // allowance to what remains of the step pool so a later doom
        // or void never spends past the service budget.
        self.rejections.limit_inline(*pools.steps());
        if *pools.steps() == 0 {
            // The last step spent the last credit: the finished scan
            // stays cached, but applying the decision and its Future
            // settlement need a paid decision credit of their own.
            // Yield so the same frame resumes with fresh budget
            // (re-running entry, fault and birth checks) instead of
            // settling at zero.
            return SealAttempt::Yielded;
        }
        self.sealing.record_awaits_terminal(facts.awaits_terminal());
        let disposable = &barrier
            .scan
            .as_ref()
            .expect("a finished seal scan")
            .disposable;
        let sealed = self.apply_seal_decision(
            model, decision, key, bootstrap, frontier, replay, disposable,
        );
        // One process with each seal: it is paid for above.
        if sealed.is_ok()
            && let Some(image) = facts.left_over
        {
            self.refuse_left_over(image);
        }
        SealAttempt::Decided(sealed)
    }

    /// The seal's gates after a clear scan, in their fixed priority:
    /// attribution, fresh-birth history, model floors, the held pin, a
    /// completed era, abandonment dooms, return readiness, invocation
    /// claims, then conversion. O(1) over the scan's final facts.
    pub(in crate::semantics_objects::journal) fn seal_decision(
        facts: &SealScanFacts,
        state: &JournalDomainState,
        era: u64,
        birth_cut: u64,
        frontier: u64,
        completed: bool,
    ) -> SealDecision {
        // With sibling keys, every staged entry for this image needs
        // its attribution: this key's entries convert, a sibling's
        // wait for their own seal, and unclaimed shapes (or live
        // collisions) hold the seal until admission authority names
        // them. A staged call no claim can ever name ends the attempt
        // named instead of holding.
        if facts.unmatched_perm || facts.unmatched_max.is_some() {
            let evidence = if facts.unmatched_perm {
                None
            } else {
                facts.unmatched_max
            };
            return SealDecision::Unmatched(evidence);
        }
        if facts.ended_inside {
            return SealDecision::EndedInside;
        }
        if facts.attribution_pending || !facts.claims_cover {
            return SealDecision::Wait(
                SealStageGate::AttributionPending,
                SealWait::AttributionPending,
            );
        }
        // A fresh birth (no pinned cut for this era) must ground its
        // authority in new staged history: naming the void fence with
        // an advanced frontier but no convertible begin above the cut
        // certifies nothing, so the seal waits instead of succeeding
        // vacantly.
        if !state.bootstraps.contains_key(&era) && !facts.staged_history {
            return SealDecision::Wait(
                SealStageGate::FreshBirthNoHistory,
                SealWait::FreshBirthNoHistory,
            );
        }
        // The model's bootstrap authority is derived, not supplied:
        // strictly above the birth, the last sealed frontier, the void
        // fence and every recorded or pending loss bound (this key's
        // staged bounded abandonments and refused begins with their
        // corroborating returns in the frontier). Held calls pinning
        // below those floors make the seal a continuation: it claims no
        // new bootstrap. Only floors past the frontier wait for more
        // history — a repeated seal at an unchanged frontier never
        // succeeds vacuously.
        let floors = match derive_model_floors(
            birth_cut,
            state.sealed_through,
            state.void_fence,
            state.bounded_upper,
            facts.pending_bound.as_slice(),
        ) {
            Ok(floors) => floors,
            Err(gap) => {
                debug_assert_eq!(gap, JournalGap::CutExhausted);
                return SealDecision::CutExhausted;
            }
        };
        if floors > frontier {
            return SealDecision::Wait(
                SealStageGate::FloorsPastFrontier,
                SealWait::FloorsPastFrontier,
            );
        }
        let fence = match facts.held {
            Some(pinned) if pinned < floors => None,
            _ => Some(floors),
        };
        // A completed era has nothing left to prove: with no new history
        // for this key it seals empty, like an idle key, never reaching
        // the ended model domain.
        if completed && !facts.history_through {
            return SealDecision::CompletedEra;
        }
        // Unbounded abandonment of this key's mutating calls staged at or
        // below the frontier refuses this key permanently; effect-free
        // ones with neutral returns dispose per call inside conversion.
        if facts.dooming {
            return SealDecision::Doom {
                capable: facts.doom_capable,
            };
        }
        // This key's bounded abandonments, and its refused begins, need
        // their corroborating returns within the frontier.
        if facts.abandon_unready {
            return SealDecision::Wait(
                SealStageGate::AbandonReturnPending,
                SealWait::AbandonReturnPending,
            );
        }
        if facts.refused_unready {
            return SealDecision::Wait(
                SealStageGate::RefusedReturnPending,
                SealWait::RefusedReturnPending,
            );
        }
        match facts.validation {
            Some(ClaimValidation::Ambiguous(image)) => SealDecision::Ambiguous(image),
            Some(ClaimValidation::H3Pending) => SealDecision::H3Pending,
            None => SealDecision::Convert { fence },
        }
    }

    /// Rows a decided seal's own application visits, prepaid one unit
    /// per row before it runs: an image taint's synchronous drain
    /// ([`SEAL_TAINT_PASSES`] visits per staged row), the doom's
    /// live-set build ([`SEAL_DOOM_KEY_PASSES`] visits per image key), or
    /// conversion with settlement and pruning
    /// ([`SEAL_CONVERT_OPEN_PASSES`] per open row,
    /// [`SEAL_CONVERT_REFUSED_PASSES`] per refused row, one key pass).
    /// Waits and refusals without table work owe nothing.
    pub(in crate::semantics_objects::journal) fn seal_decision_cost(
        &self,
        decision: &SealDecision,
        image: (u64, u64),
    ) -> usize {
        let keys = self.domains.image_keys().get(&image).map_or(0, Vec::len);
        match decision {
            SealDecision::Unmatched(_) | SealDecision::Ambiguous(_) | SealDecision::EndedInside => {
                self.taint_cost()
            }
            SealDecision::Doom { .. } => keys.saturating_mul(SEAL_DOOM_KEY_PASSES),
            SealDecision::Convert { .. } => self
                .staged
                .open()
                .len()
                .saturating_mul(SEAL_CONVERT_OPEN_PASSES)
                .saturating_add(
                    self.staged
                        .refused()
                        .len()
                        .saturating_mul(SEAL_CONVERT_REFUSED_PASSES),
                )
                .saturating_add(keys),
            SealDecision::Wait(..)
            | SealDecision::CutExhausted
            | SealDecision::CompletedEra
            | SealDecision::H3Pending => 0,
        }
    }

    /// Row visits to drop the records of one process.
    fn taint_cost(&self) -> usize {
        let rows = self.staged.open().len() + self.staged.refused().len();
        rows.saturating_mul(SEAL_TAINT_PASSES)
    }

    /// Apply one prepaid seal decision.
    #[allow(clippy::too_many_arguments)] // The decided outcome carries its key's bootstrap, frontier, prepaid replay storage and classified disposals.
    pub(in crate::semantics_objects::journal) fn apply_seal_decision(
        &mut self,
        model: &mut ObjectSemantics,
        decision: SealDecision,
        key: JournalDomainKey,
        bootstrap: &BootstrapReceipt,
        frontier: u64,
        replay: Option<ReplayPreparation>,
        disposable: &BTreeSet<JournalNativeKey>,
    ) -> Result<SealSuccess, SealFailure> {
        let image = (key.cookie, key.exec);
        match decision {
            SealDecision::Unmatched(evidence) => {
                self.taint_image_at(image, TaintCause::ClaimUnmatched, evidence);
                self.note_seal_stage(SealStageGate::ClaimUnmatched);
                Err(self.failure(JournalGap::ClaimUnmatched))
            }
            SealDecision::Wait(gate, wait) => {
                self.note_seal_stage(gate);
                Err(self.wait(wait))
            }
            SealDecision::EndedInside => {
                self.settle_calls_ended_inside(image, frontier);
                self.note_seal_stage(SealStageGate::AttributionPending);
                Err(self.wait(SealWait::AttributionPending))
            }
            SealDecision::CutExhausted => {
                self.note_seal_stage(SealStageGate::CutExhausted);
                Err(self.failure(JournalGap::CutExhausted))
            }
            SealDecision::CompletedEra => self.seal_completed_era(key, bootstrap, frontier, replay),
            SealDecision::Doom { capable } => {
                self.note_seal_stage(SealStageGate::DomainTainted);
                let live = self.live_keys_for_image(image);
                Err(self.doom_key_for_abandonment(model, key, bootstrap, &live, capable))
            }
            SealDecision::Ambiguous(tainted) => {
                // Do not let pruning/void turn this ambiguity into a later
                // singleton winner. Taint preserves every claim unconsumed.
                self.taint_image(tainted, TaintCause::ClaimAmbiguity);
                self.note_seal_stage(SealStageGate::ImageTainted);
                Err(self.failure(JournalGap::ImageTainted))
            }
            SealDecision::H3Pending => {
                self.note_seal_stage(SealStageGate::H3Pending);
                Err(self.failure(JournalGap::H3Pending))
            }
            SealDecision::Convert { fence } => {
                let outcome =
                    self.seal_validated(model, key, bootstrap, frontier, fence, replay, disposable);
                if outcome.is_ok() {
                    self.note_seal_stage(SealStageGate::Success);
                }
                outcome
            }
        }
    }

    /// The empty success of a completed era: nothing settles, no
    /// bootstrap is claimed, and the frontier advances exactly as an
    /// idle key's empty seal would. The model is not consulted.
    pub(in crate::semantics_objects::journal) fn seal_completed_era(
        &mut self,
        key: JournalDomainKey,
        bootstrap: &BootstrapReceipt,
        frontier: u64,
        replay: Option<ReplayPreparation>,
    ) -> Result<SealSuccess, SealFailure> {
        let mut prefix = SealedObjectPrefix {
            domain: ObjectDomain::sealed(&bootstrap.proof()),
            frontier,
            birth_cut: bootstrap.birth_cut(),
            bootstrap: None,
            settled: Vec::new(),
            settled_len: 0,
            replay_steps: Vec::new(),
            replay_index: None,
            open: Vec::new(),
        };
        if let Some(replay) = replay {
            let Some((steps, index)) = replay.finish(0) else {
                self.note_seal_stage(SealStageGate::ModelRefused);
                return Err(self.failure(JournalGap::ModelRefused));
            };
            prefix.replay_steps = steps;
            prefix.replay_index = Some(index);
        }
        self.domains.seal_through(key, frontier);
        self.note_seal_stage(SealStageGate::Success);
        Ok(SealSuccess {
            prefix,
            effects: ObjectEffects::default(),
        })
    }
}
