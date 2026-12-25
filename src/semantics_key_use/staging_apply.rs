//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_key_use.rs

use super::*;

impl JointStaging {
    /// Apply one seal: replay the staged head iff the seal settled
    /// exactly its call — one settled call, exact-matched against
    /// the head (catalog function, session, mechanism shape),
    /// terminally bounded (END cut or abandonment bound) — and
    /// consume that claim once: a repeated seal never replays, even
    /// against a same-shaped head. Anything else holds staging
    /// intact. The replay runs through
    /// [`EdgeSemantics::observe_joint`] with this quantum's
    /// positional receipts (assembled from the seal's ticket-
    /// qualified references plus at-transition metadata snapshots);
    /// its effects feed both the caller's sink and the key-use
    /// reducer from the same single pass. Returns the outcome plus
    /// this quantum's per-edge bound refusals (the owner folds them
    /// into `semantic_refused`, like the direct feed). Resource
    /// refusal disposes the head as history (see
    /// [`SealApplyOutcome::ResourceRefused`]).
    #[allow(clippy::too_many_arguments)] // Staging borrows the exact pipeline facts plus the shared ledger.
    #[cfg(test)]
    pub(crate) fn apply_seal<S: OperationSink>(
        &mut self,
        seal: &SealSuccess,
        model: &ObjectSemantics,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
        reducer: &mut EdgeSemantics,
        keyuse: &mut KeyUseReducer,
        instance: RegistryInstanceId,
        sink: &mut S,
        assoc_fallback: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) -> (SealApplyOutcome, u64) {
        // A foreign receipt has no authority even over pending releases.
        if !self.accepts_seal(seal) {
            return (SealApplyOutcome::Held, 0);
        }
        // Ledger contact flushes pended releases first (C4).
        self.flush_pending_releases(ledger);
        // Matching old-domain contact may release already-owned charges,
        // but a degraded feed never consumes semantic evidence again.
        if self.mode != FeedMode::Joint {
            return (SealApplyOutcome::Held, 0);
        }
        // Qualified invalidations apply even when the quantum cannot
        // replay (N3): holding S1 replay must never hold
        // already-applied object invalidations. Runs before every
        // Held return below (idempotent: re-applied retirements find
        // their joins already lost and count nothing twice).
        keyuse.apply_invalidations(&seal.effects, model);
        let settled = seal.prefix.settled();
        if settled.is_empty() {
            return (SealApplyOutcome::Held, 0);
        }
        if settled.len() != 1 {
            // Multi-call seals need batched correlation H9 does not
            // run (carry): refuse loudly, keep staging.
            self.correlation_refusals = self.correlation_refusals.saturating_add(1);
            return (SealApplyOutcome::Held, 0);
        }
        if settled[0].key.admission() <= self.frontier {
            // Spent and disposed admissions can never match a live head:
            // stage() requires position > frontier and exact correlation
            // below requires seal admission == head position. Partial seals
            // do not advance frontier, so their eventual terminal can retry.
            // At MAX, no successor can stage; there is no wrap/reset path.
            self.correlation_refusals = self.correlation_refusals.saturating_add(1);
            return (SealApplyOutcome::Held, 0);
        }
        let Some(head) = self.staged.front() else {
            self.correlation_refusals = self.correlation_refusals.saturating_add(1);
            return (SealApplyOutcome::Held, 0);
        };
        // Exact binding: the settled call must BE the staged head
        // (function, session, mechanism shape) — never merely the
        // same function. The fingerprint rides the seal itself: the
        // model already settled (and pruned) this call, so no
        // model-side lookup can bind it afterwards. Mismatches hold
        // without consuming: a delayed seal can still redeem against
        // its own head later.
        let exact = crate::kinds::function_id(&head.facts.function).is_some_and(|function| {
            settled[0].matches_head(
                function,
                head.facts.session,
                head.facts.capture,
                head.position,
            )
        });
        if !exact {
            self.correlation_refusals = self.correlation_refusals.saturating_add(1);
            return (SealApplyOutcome::Held, 0);
        }
        if settled[0].end_cut.is_none() && !settled[0].abandoned {
            return (SealApplyOutcome::Held, 0);
        }
        self.redeemed = self.redeemed.saturating_add(1);
        let head = self.staged.pop_front().expect("head verified above");
        self.frontier = self.frontier.max(head.position);
        let receipts = keyuse.receipts_for_call(seal, &settled[0], model, head.position);
        // Legacy heads on a reserver-less ledger carry no resource
        // custody: release the staged charge before replay so the
        // replayed open can mint its association at a byte limit
        // (same N15 capacity order as fallback replay). Collected
        // heads hold custody through replay: the assoc mint joins
        // the live staged reservation. Legacy heads on a
        // resource-backed ledger keep the same order — their staged
        // charge holds a real lease — but mint separately: source
        // `None` takes no credit and joins nothing.
        let legacy = head.resource_origin.is_none();
        let early_release = legacy && !ledger.has_reserver();
        if early_release {
            ledger.release(head.position, head.charged_bytes());
        }
        // The seal's retirements already applied above (H9 §66),
        // before this replay: a terminal the replay emits can never
        // complete a binding this seal just unproved.
        let (replayed_head, refused_head) = self.replay_staged_head(
            reducer,
            &head.facts,
            &head.origin,
            head.resource_origin.as_ref(),
            &receipts,
            &seal.effects.effects,
            &settled[0],
            keyuse,
            instance,
            sink,
            ledger,
            assoc_fallback,
        );
        // H3 resource refusal (N14) keeps the feed Joint for later
        // seals; the shared replay already invalidated live S1 and
        // disposed the head as history.
        let outcome = if replayed_head {
            (SealApplyOutcome::ReplayedOne, refused_head)
        } else {
            (SealApplyOutcome::ResourceRefused, 0)
        };
        if early_release {
            drop(head);
        } else {
            head.release(ledger);
        }
        outcome
    }

    /// The real frame supplies original step/index custody. Effect order and
    /// FIFO admission order are independent: apply each span once, then redeem
    /// only the exact head's actual End or explicit bounded history loss.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply_seal_batch<S: OperationSink>(
        &mut self,
        batch: &mut crate::semantics_objects::journal::SealBatchDelivery<'_>,
        model: &ObjectSemantics,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
        reducer: &mut EdgeSemantics,
        keyuse: &mut KeyUseReducer,
        instance: RegistryInstanceId,
        sink: &mut S,
        mut assoc_fallback: Option<&mut crate::semantics_objects::journal::StagingLedger>,
        remaining: &mut usize,
    ) -> (SealBatchProgress, u64) {
        use crate::semantics_objects::journal::SealReplayPhase;
        if !self.accepts_seal(batch.seal()) || self.mode != FeedMode::Joint {
            return (SealBatchProgress::Held, 0);
        }
        self.flush_pending_releases(ledger);
        let (mut replayed, mut disposed, mut refused) = (0, 0, 0u64);
        loop {
            if self.staged.is_empty() && batch.effects_complete() {
                if let Some(calls) = self.handles_unproved {
                    self.close_segment(false, false, None);
                    let ended = SealBatchProgress::Ended {
                        replayed,
                        disposed,
                        calls,
                    };
                    return (ended, refused);
                }
                return (SealBatchProgress::Complete { replayed, disposed }, refused);
            }
            if *remaining == 0 {
                return (SealBatchProgress::Yielded { replayed, disposed }, refused);
            }
            let terminal = self
                .staged
                .front()
                .filter(|_| self.handles_unproved.is_none())
                .and_then(|head| batch.ready_terminal(head.position));
            if let Some(step) = terminal {
                let seal = batch.seal();
                let Some(call) = seal.prefix.call_for_step(step) else {
                    return (SealBatchProgress::Held, refused);
                };
                let head = self
                    .staged
                    .front()
                    .expect("ready terminal has a retained head");
                let exact =
                    crate::kinds::function_id(&head.facts.function).is_some_and(|function| {
                        call.matches_head(
                            function,
                            head.facts.session,
                            head.facts.capture,
                            head.position,
                        )
                    });
                let end = step.phase() == SealReplayPhase::End
                    && !call.abandoned
                    && call.end_cut.is_some()
                    && step.cut() == call.end_cut;
                let loss = step.phase() == SealReplayPhase::BoundedLoss
                    && call.abandoned
                    && call.end_cut.is_none()
                    && step.cut().is_some();
                // A per-call disposal: the provider return S1 observed
                // reduces through the live reducer as usual, with only
                // the receipts its own span carries (its named loss gap
                // grants none), so S1 order and session state stay
                // whole while the call's object detail stays lost.
                let call_loss = step.phase() == SealReplayPhase::CallLoss
                    && call.abandoned
                    && call.end_cut.is_none()
                    && step.cut().is_some();
                if !exact || (!end && !loss && !call_loss) {
                    self.correlation_refusals = self.correlation_refusals.saturating_add(1);
                    return (SealBatchProgress::Held, refused);
                }
                // The immutable original span/subject is checked before any
                // frontier, head, counter, reducer or resource mutation.
                let Some(effects) = seal.effects_for_step(step) else {
                    return (SealBatchProgress::Held, refused);
                };
                *remaining -= 1;
                let head = self.staged.pop_front().expect("exact original checked");
                self.frontier = head.position;
                if loss {
                    // An earlier-emitted B loss can wait behind A's actual
                    // End. Its late exact-head S1 invalidation is distinct
                    // from its already-applied object-retirement span.
                    self.dispose_as_loss(
                        reducer,
                        keyuse,
                        instance,
                        sink,
                        Some(&mut *ledger),
                        assoc_fallback.as_deref_mut(),
                    );
                    self.history_disposed = self.history_disposed.saturating_add(1);
                    head.release(ledger);
                    disposed += 1;
                    continue;
                }
                self.redeemed = self.redeemed.saturating_add(1);
                let receipts = keyuse.receipts_for_effects(effects, call, head.position);
                let early_release = head.resource_origin.is_none() && !ledger.has_reserver();
                if early_release {
                    ledger.release(head.position, head.charged_bytes());
                }
                let (outcome, count) = self.replay_staged_head(
                    reducer,
                    &head.facts,
                    &head.origin,
                    head.resource_origin.as_ref(),
                    &receipts,
                    effects,
                    call,
                    keyuse,
                    instance,
                    sink,
                    ledger,
                    assoc_fallback.as_deref_mut(),
                );
                refused = refused.saturating_add(count);
                if early_release {
                    drop(head);
                } else {
                    head.release(ledger);
                }
                if outcome {
                    replayed += 1;
                } else {
                    disposed += 1;
                }
                continue;
            }
            // An unrelated loss subject cannot hide a later End needed by
            // the admission head. Work through the SAME original spans once.
            let Some(effect) = batch.advance_effect() else {
                let passed = self.handles_unproved.is_some() && batch.effects_complete();
                let Some(head) = self
                    .staged
                    .pop_front_if(|head| passed || batch.never_names(head.position))
                else {
                    return (SealBatchProgress::Held, refused);
                };
                // The beginning of this call went with a lost stretch of the
                // journal. The calls behind it keep their proof only if it
                // left every handle as it was.
                *remaining -= 1;
                let harmless =
                    crate::kinds::function_id(&head.facts.function).is_some_and(|function| {
                        crate::semantics_objects::journal::call_leaves_key_history_whole(
                            function,
                            head.facts.rv,
                        )
                    });
                if !harmless || self.handles_unproved.is_some() {
                    *self.handles_unproved.get_or_insert(0) += 1;
                }
                self.frontier = head.position;
                self.unproved = self.unproved.saturating_add(1);
                let (outcome, count) = self.replay_without_proof(
                    head,
                    reducer,
                    keyuse,
                    instance,
                    sink,
                    ledger,
                    assoc_fallback.as_deref_mut(),
                );
                refused = refused.saturating_add(count);
                if outcome {
                    replayed += 1;
                } else {
                    disposed += 1;
                }
                continue;
            };
            *remaining -= 1;
            if let Some(effect) = effect {
                keyuse.apply_invalidation(effect, model);
            }
        }
    }

    /// Classify the complete original negative union before any frontier,
    /// role or mode mutation. The frame's one cursor applies both effect
    /// spans once and yields after at most one exact staged-head disposition.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply_failure_batch<S: OperationSink>(
        &mut self,
        batch: &mut crate::semantics_objects::journal::joint_audit::FailureBatchDelivery<'_>,
        model: &ObjectSemantics,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
        reducer: &mut EdgeSemantics,
        keyuse: &mut KeyUseReducer,
        instance: RegistryInstanceId,
        sink: &mut S,
        mut assoc_fallback: Option<&mut crate::semantics_objects::journal::StagingLedger>,
        remaining: &mut usize,
    ) -> (FailureBatchProgress, u64) {
        // D1: take the stop-loss dispose flag on entry, so a slice
        // that never pops (Held, Yielded) cannot leak it into a
        // later head; the wrapper re-arms it every slice.
        let stop_loss_dispose = batch.take_stop_loss_dispose();
        let audited = batch.audited();
        if self.selected_receipt.as_ref().map(BootstrapReceipt::domain) != Some(audited.domain())
            || !audited.matches_ledger(ledger)
            || !self.accepts_failure(audited.failure())
            || (self.mode == FeedMode::S1Only && !self.staged.is_empty())
        {
            return (FailureBatchProgress::Held, 0);
        }
        // A parked consumer's retry-mapped failure delivers as a
        // forced fallback (degrade with counted loss) instead of
        // retrying, so the frame cursor advances past it.
        let disposition = batch
            .forced_disposition()
            .unwrap_or_else(|| audited.disposition());
        let gap = audited.failure().gap;
        let fence = audited.fence();
        let covered = matches!(audited.h3(), H3DispositionEvidence::Clean {
            staged_max, pending_floor: None,
        } if self.covered_by(*staged_max));
        self.flush_pending_releases(ledger);
        while !batch.effects_complete() {
            if *remaining == 0 {
                return (FailureBatchProgress::Yielded, 0);
            }
            let Some(effect) = batch.advance_effect() else {
                return (FailureBatchProgress::Held, 0);
            };
            *remaining -= 1;
            if let Some(effect) = effect {
                keyuse.apply_invalidation(effect, model);
            }
        }
        let loss = disposition == SealFailureDisposition::HistoryLoss;
        if self.mode == FeedMode::Joint && disposition == SealFailureDisposition::Retry {
            return (
                FailureBatchProgress::Complete(FailureApplyOutcome::Retried),
                0,
            );
        }
        // A fenced failure is a void: the lost interval is explicit,
        // so the feed closes on its fence instead of holding for a
        // completeness the void already denied. Only an unfenced
        // fallback waits.
        if self.mode == FeedMode::Joint
            && disposition == SealFailureDisposition::Fallback
            && !covered
            && fence.is_none()
        {
            return (
                FailureBatchProgress::Complete(FailureApplyOutcome::HeldForCompleteness),
                0,
            );
        }
        if loss && batch.needs_loss_invalidation() {
            if *remaining == 0 {
                return (FailureBatchProgress::Yielded, 0);
            }
            *remaining -= 1;
            self.dispose_as_loss(
                reducer,
                keyuse,
                instance,
                sink,
                Some(&mut *ledger),
                assoc_fallback.as_deref_mut(),
            );
            batch.loss_started();
        }
        if self.mode == FeedMode::S1Only {
            // Mode only gates positive replay. A retained selected receipt
            // still binds later original negatives to this exact history.
            // S1Only never owns a staged suffix; refuse before completing if
            // that invariant is broken rather than discarding any head.
            if loss {
                self.degraded_loss = true;
                self.degraded_window = Some(DegradedWindow::Loss);
            }
            // A void that lands on an already-degraded feed still records
            // its fence (running maximum): a below-fence receipt never
            // resumes onto any voided interval, however the feed first
            // degraded.
            self.record_fence(fence);
            return (
                batch.negative_delivered().map_or(
                    FailureBatchProgress::Held,
                    FailureBatchProgress::NegativeDelivered,
                ),
                0,
            );
        }
        if self.staged.is_empty() {
            self.close_segment(loss, segment_resumable_after(gap), fence);
            return (
                FailureBatchProgress::Complete(if loss {
                    FailureApplyOutcome::Degraded { disposed: 0 }
                } else {
                    FailureApplyOutcome::FellBack { replayed: 0 }
                }),
                0,
            );
        }
        if *remaining == 0 {
            return (FailureBatchProgress::Yielded, 0);
        }
        *remaining -= 1;
        let head = self.staged.pop_front().expect("retained original head");
        self.frontier = head.position;
        let mut refused = 0;
        // D1: a capture-ended take disposes its stop-loss head
        // instead of replaying it: the head's END will never
        // arrive, so replay would invent the return. Counted by
        // the same disposed total the stop-loss gap names.
        if loss || batch.resource_failed() || stop_loss_dispose {
            self.history_disposed = self.history_disposed.saturating_add(1);
            batch.note_head_disposed();
            head.release(ledger);
        } else {
            let (replayed, count) = self.replay_without_proof(
                head,
                reducer,
                keyuse,
                instance,
                sink,
                ledger,
                assoc_fallback,
            );
            refused = count;
            if replayed {
                batch.note_head_replayed();
            } else {
                batch.note_head_disposed();
                batch.note_resource_failure();
            }
        }
        if self.staged.is_empty() {
            self.close_segment(loss, segment_resumable_after(gap), fence);
            // The completion carries the delivery's totals across all
            // its slices (each slice disposed exactly one head above),
            // not just this slice's head.
            (
                FailureBatchProgress::Complete(if loss {
                    FailureApplyOutcome::Degraded {
                        disposed: batch.delivered_disposed(),
                    }
                } else {
                    FailureApplyOutcome::FellBack {
                        replayed: batch.delivered_replayed(),
                    }
                }),
                refused,
            )
        } else {
            (FailureBatchProgress::Yielded, refused)
        }
    }

    /// Lower-level algorithm controls only. It creates no AuditedFailure and
    /// is absent from production; real-frame tests cover canonical custody.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply_algorithm_failure_for_test<S: OperationSink>(
        &mut self,
        failure: &SealFailure,
        finalizer: &mut impl H3EvidenceSource,
        model: &ObjectSemantics,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
        reducer: &mut EdgeSemantics,
        keyuse: &mut KeyUseReducer,
        instance: RegistryInstanceId,
        sink: &mut S,
        assoc_fallback: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) -> (FailureApplyOutcome, u64) {
        let h3 = if self.mode == FeedMode::Joint
            && self.accepts_failure(failure)
            && disposition_of(failure.gap) == SealFailureDisposition::Fallback
        {
            finalizer.take_h3_disposition()
        } else {
            H3DispositionEvidence::genesis()
        };
        self.apply_failure_inner(
            failure,
            &h3,
            model,
            ledger,
            reducer,
            keyuse,
            instance,
            sink,
            assoc_fallback,
        )
    }

    /// Apply one seal failure: real loss invalidates live operation
    /// authority before history-only disposal, preserving observed
    /// S1 completions as unknown-key rows beside the counted loss;
    /// proof-only refusal with an explicit complete H3 stream
    /// replays retained calls once in order through ordinary S1;
    /// anything transient or completeness-unproven holds staging
    /// intact. The H3 receipt is borrowed from the same original
    /// completed audit; this path never takes the finalizer again.
    /// Invalidation terminals and fallback effects feed the key-use
    /// reducer too (open rows close as Unknown on loss; fallback
    /// rows are unknown-key S1Only — object facts are never
    /// invented in fallback). Returns the outcome plus fallback
    /// per-edge bound refusals for `semantic_refused`.
    #[allow(clippy::too_many_arguments)] // Staging borrows the exact pipeline facts plus the model for retirement.
    #[cfg(test)]
    pub(super) fn apply_failure_inner<S: OperationSink>(
        &mut self,
        failure: &SealFailure,
        h3: &H3DispositionEvidence,
        model: &ObjectSemantics,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
        reducer: &mut EdgeSemantics,
        keyuse: &mut KeyUseReducer,
        instance: RegistryInstanceId,
        sink: &mut S,
        mut assoc_fallback: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) -> (FailureApplyOutcome, u64) {
        // A foreign receipt has no authority even over pending releases.
        if !self.accepts_failure(failure) {
            return (FailureApplyOutcome::Ignored, 0);
        }
        // Ledger contact flushes pended releases first (C4).
        self.flush_pending_releases(ledger);
        // Matching old-domain contact may release already-owned charges,
        // but a degraded feed never consumes semantic evidence again.
        if self.mode != FeedMode::Joint {
            return (FailureApplyOutcome::Ignored, 0);
        }
        // Contention-failed takes retry with staging intact, like
        // the production batch path through the audited disposition.
        match failure.delivery_disposition() {
            SealFailureDisposition::Retry => {
                // Transient waits keep staging, but never swallow
                // the refusal's own invalidations (N3).
                keyuse.apply_invalidations(&failure.effects, model);
                (FailureApplyOutcome::Retried, 0)
            }
            SealFailureDisposition::HistoryLoss => {
                // The failure's own invalidations close affected key
                // associations BEFORE loss disposal emits their
                // Unknown terminals (H9 §66).
                keyuse.apply_invalidations(&failure.effects, model);
                self.dispose_as_loss(
                    reducer,
                    keyuse,
                    instance,
                    sink,
                    Some(&mut *ledger),
                    assoc_fallback.as_deref_mut(),
                );
                // Bulk loss disposal preserves observed S1
                // completions as unknown-key rows beside the counted
                // `record_lost`; custody still releases to the ledger
                // and association mints ride the fallback (the ledger
                // cannot back both roles at once).
                let disposed = self.preserve_and_dispose_below_barrier(
                    None,
                    Some(ledger),
                    instance,
                    keyuse,
                    None,
                    assoc_fallback.as_deref_mut(),
                );
                self.close_segment(true, segment_resumable_after(failure.gap), failure.fence);
                (FailureApplyOutcome::Degraded { disposed }, 0)
            }
            SealFailureDisposition::Fallback => {
                match h3 {
                    H3DispositionEvidence::Clean {
                        staged_max,
                        pending_floor: None,
                    } if self.covered_by(*staged_max) => {
                        // Fallback replays staged S1 without object
                        // proof: the failure's invalidations close
                        // affected associations FIRST, so replayed
                        // terminals cannot complete unproved bindings.
                        keyuse.apply_invalidations(&failure.effects, model);
                        let (replayed, refused) = self.replay_staged(
                            reducer,
                            keyuse,
                            instance,
                            sink,
                            Some(&mut *ledger),
                            assoc_fallback.as_deref_mut(),
                        );
                        self.close_segment(
                            false,
                            segment_resumable_after(failure.gap),
                            failure.fence,
                        );
                        (FailureApplyOutcome::FellBack { replayed }, refused)
                    }
                    H3DispositionEvidence::StagedLoss { .. } | H3DispositionEvidence::Exhausted => {
                        // H3's own stream is lossy, so object proof
                        // for the staged calls is gone with it:
                        // real-loss treatment (invalidate, then
                        // dispose), with their observed S1
                        // completions preserved as unknown-key rows
                        // beside the counted `record_lost`.
                        keyuse.apply_invalidations(&failure.effects, model);
                        self.dispose_as_loss(
                            reducer,
                            keyuse,
                            instance,
                            sink,
                            Some(&mut *ledger),
                            assoc_fallback.as_deref_mut(),
                        );
                        let disposed = self.preserve_and_dispose_below_barrier(
                            None,
                            Some(ledger),
                            instance,
                            keyuse,
                            None,
                            assoc_fallback,
                        );
                        self.close_segment(
                            true,
                            segment_resumable_after(failure.gap),
                            failure.fence,
                        );
                        (FailureApplyOutcome::Degraded { disposed }, 0)
                    }
                    _ => {
                        // Completeness holds keep staging, but never
                        // swallow the refusal's own invalidations
                        // (N3).
                        keyuse.apply_invalidations(&failure.effects, model);
                        (FailureApplyOutcome::HeldForCompleteness, 0)
                    }
                }
            }
        }
    }

    /// Whether an H3 Clean receipt covers every staged position: the
    /// explicit completeness the fallback requires.
    pub(super) fn covered_by(&self, staged_max: u64) -> bool {
        self.staged
            .back()
            .is_none_or(|call| call.position <= staged_max)
    }

    /// Flush ledger-less fallback releases on ledger contact (C4).
    pub(crate) fn flush_pending_releases(
        &mut self,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
    ) {
        for (native, ticket, bytes) in self.pending_releases.drain(..) {
            match native {
                Some(native) => ledger.release_collected(native, ticket),
                None => ledger.release(ticket, bytes),
            }
        }
    }

    /// Test-only: whether releases still pend (the flush-queue
    /// differential asserts none survive a flush).
    #[cfg(test)]
    pub(crate) fn has_pending_releases_for_test(&self) -> bool {
        !self.pending_releases.is_empty()
    }
}
