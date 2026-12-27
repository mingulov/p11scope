//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/semantics/joint/machine.rs

use super::*;

impl LiveJointMachine {
    // Disjoint canonical owners, one finite shared budget and the acquisition handle.
    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::result_large_err)] // Native callbacks return the original proof/frame without allocating.
    pub(super) fn advance<I: JointMachineIo>(
        &mut self,
        phase: Phase,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        io: &mut I,
        budget: &mut JointWorkBudget,
        q: Option<&CollectedFinishQ>,
        acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> (Phase, Result<Step, SemanticRefusal>) {
        if !matches!(phase, Phase::Idle) {
            // A non-Idle poll ends any Idle episode: the next Idle
            // episode re-scans absence from scratch (new births,
            // bindings, targets or scopes may have arrived outside Idle).
            self.absence.reopen();
        }
        match phase {
            phase @ (Phase::FinishStopReady(_) | Phase::FinishStopReport { .. }) => {
                self.advance_finish_stop(phase, lane, coordinator, io, budget, q)
            }
            phase @ Phase::PendingQ { .. } => {
                self.merge_pending_q_phase(phase, lane, coordinator, budget)
            }
            Phase::Idle => self.advance_idle(lane, coordinator, io, budget, q),
            Phase::Voiding => self.advance_voiding(coordinator, budget),
            Phase::VoidingStaged => self.advance_voiding_staged(coordinator, budget),
            Phase::Collecting(original) => {
                self.advance_collecting(original, lane, coordinator, io, budget, q)
            }
            Phase::Binding(mut original) => {
                let reserve = coordinator.registry().semantic_storage_reserver();
                // Measured anew at each step: it covers what the steps
                // before left in the stash.
                original.reports = None;
                let reports = match CollectedReports::new(lane, &original.raw, &reserve) {
                    Ok(reports) => reports,
                    Err(reason) => return (Phase::Binding(original), Err(reason)),
                };
                original.reports = Some(reports);
                let bound = match q {
                    Some(q) => {
                        let discovery = match io.finish_discovery_domain() {
                            Ok(domain) => domain.clone(),
                            Err(reason) => return (Phase::Binding(original), Err(reason)),
                        };
                        super::super::bind_collected_semantic_callers_at_q(
                            coordinator,
                            lane,
                            &mut original.raw,
                            &self.producers,
                            &discovery,
                            q,
                        )
                        .map(|()| CollectedBinding::Settled)
                    }
                    None => super::super::bind_collected_semantic_callers(
                        coordinator,
                        lane,
                        &mut original.raw,
                        &self.producers,
                    ),
                };
                let bound = retain_on_refusal!(Phase::Binding(original), bound);
                budget.spend(1);
                if bound == CollectedBinding::CallersWait {
                    return (Phase::Binding(original), Ok(Step::Continue));
                }
                (Phase::AwaitH0(original), Ok(Step::Continue))
            }
            Phase::AwaitH0(mut original) => {
                let ticked = match q {
                    Some(q) => io.tick_collected_at_q(
                        lane,
                        coordinator.semantic_bindings_for_tick(),
                        &mut original.raw,
                        q,
                    ),
                    None => io.tick_collected(
                        lane,
                        coordinator.semantic_bindings_for_tick(),
                        &mut original.raw,
                    ),
                };
                let batch = retain_on_refusal!(Phase::AwaitH0(original), ticked);
                // A successful at-Q tick can declare loss while still
                // permitting Finish. Keep that declaration on the lane
                // before any fallible merge; later healthy ticks and
                // retries cannot turn it into a lossless final drain.
                if q.is_some()
                    && batch.outcomes().iter().any(|outcome| {
                        matches!(outcome, TickOutcome::Invalidation(loss)
                            if matches!(loss.scope(), InvalidationScope::CoverageFailed))
                    })
                {
                    lane.stop.note_window_loss();
                }
                budget.spend(1);
                let before = original.h0_accumulated();
                let has_pending_scans = batch.has_pending_scans();
                let scans_left = batch.scans_left();
                let has_future_job = batch.awaited_jobs_pending();
                let has_hold = batch.awaited_hold_pending();
                let complete = match original
                    .reports
                    .as_mut()
                    .expect("prepaid before New")
                    .merge(batch)
                {
                    Ok(complete) => complete,
                    Err(reason) => {
                        self.tallies.note_merge_refused_births(&original);
                        return (Phase::AwaitH0(original), Err(reason));
                    }
                };
                if !complete {
                    if original.note_h0_merge(before, has_pending_scans, has_future_job, has_hold) {
                        original.h0_guard_trip = Some("h0_no_progress_no_job_no_hold_expired");
                        let expired =
                            match io.expire_collected_h0_for_guard(lane, &mut original.raw) {
                                Ok(expired) => expired,
                                Err(reason) => {
                                    return (Phase::AwaitH0(original), Err(reason));
                                }
                            };
                        let complete = match original
                            .reports
                            .as_mut()
                            .expect("prepaid before New")
                            .merge(expired)
                        {
                            Ok(complete) => complete,
                            Err(reason) => {
                                self.tallies.note_merge_refused_births(&original);
                                return (Phase::AwaitH0(original), Err(reason));
                            }
                        };
                        if !complete {
                            return (Phase::AwaitH0(original), Err(SemanticRefusal::Unavailable));
                        }
                        let batch = original
                            .reports
                            .as_mut()
                            .expect("same reports")
                            .batch
                            .take()
                            .expect("stage once");
                        coordinator.stage_semantic_batch(batch);
                        return (Phase::Preparing(original), Ok(Step::Continue));
                    }
                    // A call that waits needs time; a program that waits for
                    // its scan only needs the next tick.
                    let step = if scans_left {
                        Step::Continue
                    } else {
                        Step::Yield
                    };
                    return (Phase::AwaitH0(original), Ok(step));
                }
                let batch = original
                    .reports
                    .as_mut()
                    .expect("same reports")
                    .batch
                    .take()
                    .expect("stage once");
                coordinator.stage_semantic_batch(batch);
                (Phase::Preparing(original), Ok(Step::Continue))
            }
            Phase::Preparing(mut original) => {
                let identity = original.raw.h0_identity();
                let changed = self
                    .demand
                    .bind(identity, coordinator.registry().published_revision());
                budget.spend(1);
                let prepared = match q {
                    Some(q) => io.prepare_publication_at_q_with_acquisition(
                        lane,
                        coordinator,
                        &mut original.raw,
                        changed,
                        q,
                        acquisition,
                    ),
                    None => io.prepare_publication_with_acquisition(
                        lane,
                        coordinator,
                        &mut original.raw,
                        changed,
                        acquisition,
                    ),
                };
                retain_on_refusal!(Phase::PreparationAttempted(original), prepared);
                // An empty quantum is the last one only when nothing is left
                // to read before Q; a skip can end a read earlier.
                if q.is_some_and(|q| original.raw.ends_at_q(q))
                    && original.attempted == 0
                    && coordinator.collected_stop_candidate()
                {
                    (Phase::FinishStopReady(original), Ok(Step::Yield))
                } else {
                    (Phase::PreparingAdmissions(original), Ok(Step::Continue))
                }
            }
            Phase::PreparationAttempted(original) => (
                Phase::PreparationAttempted(original),
                Err(SemanticRefusal::Unavailable),
            ),
            Phase::PreparingAdmissions(mut original) => {
                budget.spend(1);
                retain_on_refusal!(
                    Phase::PreparingAdmissions(original),
                    coordinator.prepare_staged_semantic_batch(lane, None)
                );
                // The actual prepared entry/current lease now owns the nested
                // buffers. Refund the overlapping original-report allowance.
                drop(original.reports.take());
                (
                    Phase::BindingKeys {
                        original,
                        cursor: 0,
                    },
                    Ok(Step::Continue),
                )
            }
            Phase::BindingKeys {
                mut original,
                mut cursor,
            } => {
                let Some((prepared, owner)) = coordinator.prepared_joint_parts() else {
                    return (
                        Phase::BindingKeys { original, cursor },
                        Err(SemanticRefusal::Unavailable),
                    );
                };
                if cursor == prepared.entry_count() {
                    budget.spend(1);
                    return (Phase::Ingesting(original), Ok(Step::Continue));
                }
                if let Some(input) = prepared.admission_at(cursor) {
                    if self.binding.grant().is_none()
                        && let Some(q) = q
                    {
                        let discovery = retain_on_refusal!(
                            Phase::BindingKeys { original, cursor },
                            io.finish_discovery_domain()
                        );
                        // A later association comes only from this machine's
                        // real prepared original, never Q's optional metadata.
                        retain_on_refusal!(
                            Phase::BindingKeys { original, cursor },
                            original
                                .raw
                                .validate_preparation(owner.adapter(), &self.producers)
                        );
                        retain_on_refusal!(
                            Phase::BindingKeys { original, cursor },
                            original
                                .raw
                                .validate_collected_q(&self.producers, discovery, q)
                        );
                    }
                    if owner.adapter_mut().bind_admitted_key(input).is_ok()
                        && self.binding.grant().is_none()
                    {
                        let grant = retain_on_refusal!(
                            Phase::BindingKeys { original, cursor },
                            SessionDrainGrant::observe(&self.producers, input)
                        );
                        retain_on_refusal!(
                            Phase::BindingKeys { original, cursor },
                            owner.adapter_mut().bind_session_drain(&grant)
                        );
                        self.binding.keep_grant(grant);
                    }
                    if crate::kinds::function_id(&input.s1_facts().function)
                        .and_then(crate::semantics_objects::journal::endpoint_class)
                        == Some(EndpointClass::ProvedIrrelevant)
                    {
                        retain_on_refusal!(
                            Phase::BindingKeys { original, cursor },
                            original.raw.classify_ordinary(input)
                        );
                    }
                }
                cursor += 1;
                budget.spend(1);
                (Phase::BindingKeys { original, cursor }, Ok(Step::Continue))
            }
            Phase::Ingesting(original) => {
                budget.spend(1);
                let identity = original.raw.h0_identity();
                // Retained COMPLETE/claims need actual ingestion even when
                // no new wire arrived. A canonically quiet original may use
                // the existing negative-only path and its mandatory audit.
                let empty_disposition = if self.binding.grant().is_some() {
                    retain_on_refusal!(
                        Phase::Ingesting(original),
                        original.raw.can_dispose_empty(
                            coordinator.joint_capture().adapter(),
                            &self.producers,
                        )
                    )
                } else {
                    false
                };
                if self.binding.grant().is_none() || empty_disposition {
                    let cause = if self.binding.grant().is_none() {
                        crate::discovery::engine::inventory_coordinator::semantics::BirthDisposeCause::SkippedNoGrant
                    } else {
                        crate::discovery::engine::inventory_coordinator::semantics::BirthDisposeCause::SkippedEmpty
                    };
                    coordinator.dispose_prepared_claims_s1_for_cause(cause);
                    return (Phase::StagingNegative(original), Ok(Step::Continue));
                }
                let result = original.raw.ingest(
                    coordinator.joint_capture_mut().adapter_mut(),
                    &self.producers,
                    self.binding.grant().expect("real retained admission grant"),
                );
                match result {
                    Ok(ingested) => (
                        Phase::Claiming {
                            original: ingested,
                            identity,
                            base: self.demand.prepared_base(),
                        },
                        Ok(Step::Continue),
                    ),
                    Err((raw, _)) => (
                        Phase::Ingesting(Collected { raw, ..original }),
                        Err(SemanticRefusal::Unavailable),
                    ),
                }
            }
            Phase::StagingNegative(original) => {
                budget.spend(1);
                if coordinator.stage_next_prepared_admission(
                    self.binding.grant().is_none(),
                    self.producers.journal_linked(),
                ) {
                    return (Phase::StagingNegative(original), Ok(Step::Continue));
                }
                if !coordinator.finish_prepared_semantic_batch(lane) {
                    return (
                        Phase::StagingNegative(original),
                        Err(SemanticRefusal::Unavailable),
                    );
                }
                let identity = original.raw.h0_identity();
                let reason = if self.finish.is_final_original(identity) {
                    RawDisposeReason::TerminalLoss
                } else if original.attempted == 0 {
                    RawDisposeReason::Empty
                } else if original.attempted == RAW_CAPACITY {
                    RawDisposeReason::Capacity
                } else {
                    RawDisposeReason::NoAdmission
                };
                match original.raw.dispose_without_ingest(
                    coordinator.joint_capture_mut(),
                    &self.producers,
                    reason,
                ) {
                    Ok(disposed) => {
                        // Ruling O6-2b: a pre-key disposal's open calls
                        // are counted, named loss: one typed gap row per
                        // image with its exact call count. The images
                        // re-enter Joint at the next admission that
                        // binds above the disposal's fence.
                        if let Some(gap) = disposed.failure().map(|failure| failure.gap)
                            && crate::semantics_objects::journal::joint_driver::pregrant_loss_gap_reason(gap, 0)
                                .is_some()
                        {
                            for &calls in disposed.pregrant_losses() {
                                if let Some(reason) = crate::semantics_objects::journal::joint_driver::pregrant_loss_gap_reason(gap, calls) {
                                    coordinator.note_scope_gap(
                                        crate::inventory_present::JOINT_RETAINED_S1_SUBJECT.to_string(),
                                        reason,
                                    );
                                }
                            }
                            // F4: the close-reason counts for the R2 decision,
                            // only when the disposal released open calls.
                            #[cfg(debug_assertions)]
                            if !disposed.pregrant_losses().is_empty() {
                                eprintln!(
                                "p11scope: pre-grant disposal released open calls as loss: \
                                 reason={reason:?} closes={:?} images={}",
                                self.tallies.pregrant_close_counts(),
                                disposed.pregrant_losses().len(),
                            );
                            }
                        }
                        (
                            Phase::Negative {
                                original: disposed,
                                identity,
                                base: self.demand.prepared_base(),
                            },
                            Ok(Step::Continue),
                        )
                    }
                    Err((raw, _)) => (
                        Phase::StagingNegative(Collected { raw, ..original }),
                        Err(SemanticRefusal::Unavailable),
                    ),
                }
            }
            Phase::Claiming {
                original,
                identity,
                base,
            } => {
                budget.spend(1);
                let next = retain_on_refusal!(
                    Phase::Claiming {
                        original,
                        identity,
                        base
                    },
                    coordinator.claim_next_prepared_admission(&self.producers, &original)
                );
                let phase = if next.is_some() {
                    Phase::Claiming {
                        original,
                        identity,
                        base,
                    }
                } else {
                    Phase::InstallingClosure {
                        original,
                        identity,
                        base,
                    }
                };
                (phase, Ok(Step::Continue))
            }
            Phase::InstallingClosure {
                original,
                identity,
                base,
            } => {
                budget.spend(1);
                let installed = retain_on_refusal!(
                    Phase::InstallingClosure {
                        original,
                        identity,
                        base
                    },
                    native_for_phase(io, lane, &self.births, q, |io| coordinator
                        .joint_capture_mut()
                        .adapter_mut()
                        .install_closure_grant(&SessionClosureGrant::observe(io.attachment())))
                );
                if !installed {
                    return (
                        Phase::InstallingClosure {
                            original,
                            identity,
                            base,
                        },
                        Err(SemanticRefusal::Unavailable),
                    );
                }
                // End the immutable Capture/native view before the actual
                // candidate consumer mutably validates that same Capture.
                (
                    Phase::Births {
                        original,
                        identity,
                        base,
                    },
                    Ok(Step::Continue),
                )
            }
            Phase::Births {
                original,
                identity,
                base,
            } => {
                budget.spend(1);
                // D2 structural exit: every pass accounts at the
                // wrapper's single point. Only a batch that is not
                // this lane's escapes as Err (owner refusals) and
                // retains Births untouched, exactly as before; all
                // other refusals terminate inside the wrapper as
                // counted loss rows, and the machine advances.
                let disposition = retain_on_refusal!(
                    Phase::Births {
                        original,
                        identity,
                        base
                    },
                    coordinator.decide_joint_births(
                        &original,
                        &self.producers,
                        &mut self.births,
                        |offer, absence, input, binding, proof, adapter| match q {
                            Some(q) => io.consume_birth_at_q(
                                lane, offer, absence, input, binding, proof, adapter, q
                            ),
                            None => io.consume_birth(
                                lane, offer, absence, input, binding, proof, adapter
                            ),
                        },
                    )
                );
                // The Births tail, bounded per step: re-offer
                // transiently refused births (evict each named key's
                // router observation so a fresh instance can carry a
                // new birth; a key the lane cannot re-offer lands its
                // original refusal as final, exactly once), tick the
                // reseed cooldowns and fallback backoffs, re-queue
                // images whose feeds still wait on a rebirth, then
                // process reseed work items: clear each image's
                // pinned bootstrap cuts (stale below-cut evidence
                // would mismatch its fresh birth), then re-arm its
                // router retries so its next continued observation
                // offers one more birth at/above the fence. At most
                // one stride of leaf units per step; the rest resumes
                // next step from its cursor. Images the lane cannot
                // re-arm (unknown, retired, or a shell lane with no
                // capture) stay S1Only with their deferred gap
                // already disclosed. Every refusal the tail meets
                // (an oversized or capped re-offer, a retry left
                // unarmed at the router's cap) is counted and named
                // inside it; the typed record is test accounting.
                let tail =
                    coordinator.run_births_tail(disposition.reoffers, lane.live_capture_mut());
                #[cfg(test)]
                lane.note_reseed_rearms_for_test(&tail.rearm_started);
                #[cfg(not(test))]
                let _ = tail;
                if disposition.unfinished {
                    // The time of this pass is used up, or a check was
                    // cut short: the other work goes on, and the births
                    // still owed are decided before their calls move on.
                    return (
                        Phase::Births {
                            original,
                            identity,
                            base,
                        },
                        Ok(Step::Yield),
                    );
                }
                (
                    Phase::Staging {
                        original,
                        identity,
                        base,
                    },
                    Ok(Step::Continue),
                )
            }
            Phase::Staging {
                mut original,
                identity,
                base,
            } => {
                budget.spend(1);
                let staged = coordinator
                    .stage_next_prepared_admission_with_disposition(&self.producers, &mut original);
                let more = match staged {
                    Ok(more) => more,
                    Err(reason) => {
                        let stage = coordinator
                            .prepared_staging_progress(lane)
                            .map_or(0, |(_, stage, _, _)| stage);
                        self.latch
                            .note_staging_refusal(StagingDetail::StageNext { reason, stage });
                        return (
                            Phase::Staging {
                                original,
                                identity,
                                base,
                            },
                            Err(SemanticRefusal::Unavailable),
                        );
                    }
                };
                if more {
                    return (
                        Phase::Staging {
                            original,
                            identity,
                            base,
                        },
                        Ok(Step::Continue),
                    );
                }
                if !coordinator.finish_prepared_semantic_batch(lane) {
                    let (claim, stage, len, domain) = coordinator
                        .prepared_staging_progress(lane)
                        .unwrap_or((0, 0, 0, false));
                    self.latch.note_staging_refusal(StagingDetail::Finish {
                        claim,
                        stage,
                        len,
                        domain,
                    });
                    return (
                        Phase::Staging {
                            original,
                            identity,
                            base,
                        },
                        Err(SemanticRefusal::Unavailable),
                    );
                }
                (
                    Phase::Auditing {
                        original,
                        identity,
                        base,
                    },
                    Ok(Step::Continue),
                )
            }
            Phase::Auditing {
                original,
                identity,
                base,
            } => {
                if let Some(step) = self.end_at_lost_calls(coordinator, budget) {
                    let phase = Phase::Auditing {
                        original,
                        identity,
                        base,
                    };
                    return (phase, step);
                }
                budget.spend(1);
                let mut original = Some(original);
                let result = native_for_phase(io, lane, &self.births, q, |io| {
                    let attachment = io.attachment();
                    let (_, _, fault) = io.into_parts();
                    coordinator.audit_ingested_quantum(
                        original.take().expect("one actual ingestion"),
                        &self.producers,
                        attachment,
                        &ActualFault(fault),
                    )
                });
                match result {
                    Ok(Ok(frame)) => {
                        self.latch.clear_audit_refusal();
                        (
                            Phase::Audited {
                                frame: Some(frame),
                                identity,
                                base,
                            },
                            Ok(Step::Continue),
                        )
                    }
                    Ok(Err((ingested, reason))) => {
                        // Name which subject check disagreed with the
                        // mark, re-read at the refused quantum's
                        // frontier; other codes carry no subject.
                        let detail = if reason == RawQuantumRefusal::DispositionMismatch {
                            coordinator.joint_s1only_mismatch_detail(ingested.frontier())
                        } else {
                            None
                        };
                        self.latch.note_audit_refusal(reason.code(), detail);
                        (
                            Phase::Auditing {
                                original: ingested,
                                identity,
                                base,
                            },
                            Err(SemanticRefusal::Unavailable),
                        )
                    }
                    Err(reason) => (
                        Phase::Auditing {
                            original: original
                                .expect("native construction refused before acquisition"),
                            identity,
                            base,
                        },
                        Err(reason),
                    ),
                }
            }
            Phase::Negative {
                original,
                identity,
                base,
            } => {
                if let Some(step) = self.end_at_lost_calls(coordinator, budget) {
                    let phase = Phase::Negative {
                        original,
                        identity,
                        base,
                    };
                    return (phase, step);
                }
                budget.spend(1);
                let mut original = Some(original);
                let result = native_for_phase(io, lane, &self.births, q, |io| {
                    let attachment = io.attachment();
                    let (_, _, fault) = io.into_parts();
                    coordinator.audit_disposed_quantum(
                        original.take().expect("one original negative"),
                        &self.producers,
                        attachment,
                        &ActualFault(fault),
                    )
                });
                match result {
                    Ok(Ok(frame)) => (
                        Phase::Audited {
                            frame: Some(frame),
                            identity,
                            base,
                        },
                        Ok(Step::Continue),
                    ),
                    Ok(Err((disposed, _))) => (
                        Phase::Negative {
                            original: disposed,
                            identity,
                            base,
                        },
                        Err(SemanticRefusal::Unavailable),
                    ),
                    Err(reason) => (
                        Phase::Negative {
                            original: original
                                .expect("native construction refused before acquisition"),
                            identity,
                            base,
                        },
                        Err(reason),
                    ),
                }
            }
            Phase::Audited {
                frame,
                identity,
                base,
            } => self.advance_audited(frame, identity, base, lane, coordinator, io, budget, q),
            Phase::PublishedLossPoll {
                receipt,
                identity,
                base,
                final_original,
                ring_polled,
                stash_insert_polled,
                stash_mismatch_polled,
            } => {
                let mut ring_polled = ring_polled;
                let mut stash_insert_polled = stash_insert_polled;
                let mut stash_mismatch_polled = stash_mismatch_polled;
                let mut stash_mismatch_delta = None;
                // Each native loss lookup is budgeted before it
                // runs: an exhausted slice defers the remaining
                // polls to the next pass instead of reading past
                // the budget or deadline. The two stash lookups run
                // separately, in the plain commit path's order; the
                // insert delta waits in the lane for its mismatch
                // half, and both disclose together once the mismatch
                // lookup lands. The lane-held wait is shared with the
                // terminal hold, so an interrupted slice never strands
                // it in this dropped phase.
                if !ring_polled && budget.available() {
                    budget.spend(1);
                    coordinator.poll_and_disclose_events_ring_loss(lane);
                    ring_polled = true;
                }
                if !stash_insert_polled && budget.available() {
                    budget.spend(1);
                    let _ = lane.poll_length_stash_insert_loss();
                    stash_insert_polled = true;
                }
                if !stash_mismatch_polled && budget.available() {
                    budget.spend(1);
                    stash_mismatch_delta = lane.poll_length_stash_mismatch_loss();
                    stash_mismatch_polled = true;
                }
                if !ring_polled || !stash_insert_polled || !stash_mismatch_polled {
                    return (
                        Phase::PublishedLossPoll {
                            receipt,
                            identity,
                            base,
                            final_original,
                            ring_polled,
                            stash_insert_polled,
                            stash_mismatch_polled,
                        },
                        Ok(Step::Yield),
                    );
                }
                let stash_insert_delta = lane.take_pending_stash_insert_delta();
                coordinator.disclose_retained_length_stash_loss(
                    lane,
                    stash_insert_delta,
                    stash_mismatch_delta,
                );
                if final_original {
                    self.finish.keep_receipt(receipt);
                }
                // The polls ran before the demand check below can
                // return early, so a publish that outruns its
                // demand still discloses.
                if !self.demand.publish(identity, base, receipt) {
                    return (Phase::Idle, Err(SemanticRefusal::Unavailable));
                }
                // A published quantum is sealed history, never
                // abandoned: its feeds leave the stuck-session
                // candidate set for the next quantum.
                coordinator.reset_quantum_touched_feeds();
                (Phase::Idle, Ok(Step::Published))
            }
        }
    }
}
