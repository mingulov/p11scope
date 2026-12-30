//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_objects/journal/joint_audit.rs

use super::*;

impl IngestedJointQuantum {
    /// One shared service budget covers original effects, empty phases,
    /// completed-fallback preflight and exact head disposition. Yielding
    /// retains the same result, both negative originals and all held roles.
    #[cfg(test)]
    pub(crate) fn deliver_next_bounded(
        &mut self,
        ports: &mut JointPublicationPorts<'_>,
        remaining: &mut usize,
        diagnosis: &mut DeliverDiagnosis,
    ) -> Result<QuantumSealProgress, RawQuantumRefusal> {
        let mut pools = super::super::SealPools::shared(remaining);
        self.deliver_next_inner(ports, &mut pools, diagnosis)
    }

    /// Machine delivery call: the disposed-frame terminal scan draws from
    /// `scan`, the slices of the caller's poll, while every effect draws from
    /// the shared action pool; an unfinished scan resumes on the next poll's.
    pub(crate) fn deliver_next_credited(
        &mut self,
        ports: &mut JointPublicationPorts<'_>,
        scan: &mut super::super::ScanSlices,
        steps: &mut usize,
        diagnosis: &mut DeliverDiagnosis,
    ) -> Result<QuantumSealProgress, RawQuantumRefusal> {
        let mut pools = super::super::SealPools::split(scan, steps);
        self.deliver_next_inner(ports, &mut pools, diagnosis)
    }

    pub(super) fn deliver_next_inner(
        &mut self,
        ports: &mut JointPublicationPorts<'_>,
        pools: &mut super::super::SealPools,
        diagnosis: &mut DeliverDiagnosis,
    ) -> Result<QuantumSealProgress, RawQuantumRefusal> {
        self.preflight(ports)?;
        if !self.bound {
            return Err(RawQuantumRefusal::DispositionMismatch);
        }
        if self.awaits_rejection() {
            // An original still filling is never delivered partially:
            // its deferred work runs first, from this same budget.
            let (_, owner, _, _, _) = ports.split();
            let (adapter, model) = owner.parts();
            if !self.complete_rejections(adapter, model, pools.steps()) {
                diagnosis.note_other();
                return Ok(QuantumSealProgress::DeliveryReady);
            }
            self.reconcile_provisional(ports)?;
            if let Some(parked) = self.parked.take() {
                diagnosis.note_other();
                return Ok(self.settle_outcome(
                    ports,
                    parked.consumer,
                    parked.outcome,
                    parked.storage,
                    parked.bytes,
                    pools.steps(),
                ));
            }
        }
        if self.pending == 0 {
            diagnosis.note_other();
            return Ok(self.progress());
        }
        if self.cursor == self.consumers.len() {
            diagnosis.note_other();
            return Ok(QuantumSealProgress::LocalPending);
        }
        let index = self
            .active
            .as_ref()
            .map_or(self.cursor, |active| active.consumer);
        let target = self.consumers[index].target;
        if self
            .active
            .as_ref()
            .is_some_and(|active| active.outcome.is_ok())
        {
            let active = self.active.as_mut().expect("selected actual result");
            let seal = active.outcome.as_ref().expect("positive original result");
            let mut batch = SealBatchDelivery::new(seal, &mut active.replay);
            let entry_zero = *pools.steps() == 0;
            let entry_exhausted = batch.effects_complete();
            let (registry, owner, _, _, _) = ports.split();
            let (adapter, model) = owner.parts();
            let outcome = registry.deliver_joint_seal(
                target.id(),
                &mut batch,
                model,
                adapter.ledger_mut(),
                pools.steps(),
            );
            diagnosis.record(&outcome, entry_zero, entry_exhausted);
            return match outcome {
                SealBatchProgress::Complete { .. } => {
                    self.active = None;
                    self.advance_consumer(ConsumerState::Delivered);
                    Ok(self.progress())
                }
                SealBatchProgress::Ended { .. } => {
                    // The old handles stay with the old key: what is seen
                    // next belongs to its successor.
                    if let Some(end) = registry.take_unfenced_end(&target) {
                        fence_ended_key(registry, adapter, &target, self.frontier, None, end);
                    }
                    self.active = None;
                    self.advance_consumer(ConsumerState::Delivered);
                    Ok(self.progress())
                }
                SealBatchProgress::Yielded { .. } => Ok(QuantumSealProgress::DeliveryReady),
                SealBatchProgress::Held => Ok(QuantumSealProgress::LocalPending),
            };
        }
        let Some(audited) = AuditedFailure::new(
            [
                self.void_failure.as_ref(),
                self.raw_failure.as_ref(),
                self.failure
                    .as_ref()
                    .or_else(|| self.active.as_ref()?.outcome.as_ref().err()),
            ],
            &self.audit,
            &self.provenance,
            self.frontier,
            target.bootstrap().domain(),
        ) else {
            if matches!(self.ingress, FrameIngress::Disposed(_)) && self.failure.is_none() {
                if *pools.steps() == 0 {
                    diagnosis.note_other();
                    return Ok(QuantumSealProgress::DeliveryReady);
                }
                let (registry, owner, _, _) = ports.read();
                let Some(waiting) = registry.joint_staged_count(&target) else {
                    diagnosis.note_other();
                    return Ok(QuantumSealProgress::LocalPending);
                };
                // The terminal check is the seal's paid scan (one unit per
                // staged row and identity from the scan slice, resuming
                // under an identical stamp); the advance below takes its
                // own step after it.
                // Calls that wait for their proof leave with the seal of a
                // later frame: this one seals nothing.
                let awaits = loop {
                    if waiting != 0 {
                        break true;
                    }
                    if let Some(awaits) = owner.adapter().awaits_future_terminal_bounded(
                        &mut self.seal_barrier,
                        target.bootstrap(),
                        self.frontier,
                        &self.audit,
                        pools.scan(),
                    ) {
                        break awaits;
                    }
                    if !pools.next_slice() {
                        diagnosis.note_other();
                        return Ok(QuantumSealProgress::DeliveryReady);
                    }
                };
                if *pools.steps() == 0 {
                    // The finished scan stays cached: the next service
                    // advances with a paid step and zero new visits.
                    diagnosis.note_other();
                    return Ok(QuantumSealProgress::DeliveryReady);
                }
                let state = if awaits {
                    ConsumerState::Future
                } else {
                    // Acquisition verified every retained physical owner once.
                    // This negative-only frame cannot create a terminal, and
                    // preflight forbids a changed collection frontier. No H9
                    // head is being consumed and no positive result is minted.
                    ConsumerState::Delivered
                };
                *pools.steps() -= 1;
                self.advance_consumer(state);
                diagnosis.note_other();
                return Ok(self.progress());
            }
            // A truthful pending audit has no positive work to perform at an
            // unaffected target. Charge this visit without changing its
            // Pending history, so a later original negative is not stranded.
            // defer_pending_h3 alone may qualify all held originals Future.
            if self.active.is_none()
                && self
                    .failure
                    .as_ref()
                    .is_some_and(|failure| failure.gap == JournalGap::H3Pending)
                && *pools.steps() != 0
            {
                *pools.steps() -= 1;
                self.advance_pending_visit();
                diagnosis.note_other();
                return Ok(QuantumSealProgress::DeliveryReady);
            }
            diagnosis.note_other();
            return Ok(QuantumSealProgress::LocalPending);
        };
        diagnosis.note_failure_visit(audited.failure().gap);
        // Diagnostic-only (scope round): whether this delivery can end a
        // Joint feed with a void (read before delivery changes the mode).
        // Only a fenced failure is a void; only a Joint feed can end.
        // The fence is the maximum over the failures that apply: the
        // selected failure's rank need not carry it.
        let void_ending = audited.fence().is_some()
            && ports.read().0.joint_history_mode(&target) == Some(FeedMode::Joint);
        let (h3_clean, h3_clean_floor) = match audited.h3() {
            H3DispositionEvidence::Clean { pending_floor, .. } => (true, pending_floor.is_none()),
            H3DispositionEvidence::StagedLoss { .. } | H3DispositionEvidence::Exhausted => {
                (false, false)
            }
        };
        // A fenced void replays through the H8-aware fallback even
        // while H3 pends: admission failures are per process, and
        // the rows carry no key identity, so staged calls above the
        // floor may reduce before the pending call; consuming each
        // replayed head's H8 keeps the pending continuation's
        // census exact so the frame still retires after its void
        // delivers. Unfenced fallbacks still wait for clean H3.
        let fallback = audited.disposition() == SealFailureDisposition::Fallback
            && ports.read().0.joint_history_mode(&target) == Some(FeedMode::Joint)
            && h3_clean
            && (h3_clean_floor || audited.fence().is_some());
        // A retry replays this visit from the start next time, so what it
        // spends here is refunded below: it delivers nothing.
        let before = *pools.steps();
        // A parked consumer degrades instead of retrying: force the
        // fallback its feed would take under a fenced void. The flag
        // only alters retry deliveries: a genuine fallback or
        // history loss the seal observed after the park keeps its
        // original route (and its loss invalidation). The streak is
        // copied out here (the batch borrows the consumer below).
        let forced_disposition = (self.consumers[index].parked
            && audited.disposition() == SealFailureDisposition::Retry)
            .then_some(SealFailureDisposition::Fallback);
        let park_streak = self.consumers[index].stuck_streak;
        let process_ended = audited.failure().take_failed
            == Some(crate::attach::BirthObservationRefusal::CustodyLost)
            && ports
                .split()
                .2
                .get(target.caller())
                .is_some_and(|binding| binding.pin().ended_by_pidfd().is_some());
        #[cfg(test)]
        {
            let (_, owner, _, _, _) = ports.split();
            if owner.parts().0.take_replay_resource_failure_for_test() {
                self.consumers[index].failure.resource_failed = true;
            }
        }
        let mut batch = FailureBatchDelivery {
            audited,
            process_ended,
            cursor: &mut self.consumers[index].failure,
            forced_disposition,
        };
        let (registry, owner, _, _, _) = ports.split();
        let (adapter, model) = owner.parts();
        let outcome = if fallback {
            adapter.deliver_completed_fallback(
                AuditedDomainInput {
                    audit: &self.audit,
                    receipt: target.bootstrap(),
                    frontier: self.frontier,
                },
                &mut batch,
                &target,
                registry,
                model,
                pools.steps(),
            )?
        } else {
            registry.deliver_joint_failure(
                target.id(),
                &mut batch,
                model,
                adapter.ledger_mut(),
                pools.steps(),
            )
        };
        // The delivered failure's gap, copied out before the outcome
        // match (the batch borrows frame state the arms mutate).
        let stuck_gap = batch.audited().failure().gap;
        let ended_take = batch
            .audited()
            .failure()
            .take_failed
            .filter(|refusal| refusal.capture_ended());
        let forced = batch.forced_disposition();
        let take_was_cut = batch.audited().failure().take_failed
            == Some(crate::attach::BirthObservationRefusal::TakeDeadline);
        match outcome {
            FailureBatchProgress::NegativeDelivered(completed) => {
                if !completed.matches(&batch) {
                    return Err(RawQuantumRefusal::DispositionMismatch);
                }
                self.active = None;
                self.advance_consumer(ConsumerState::LossDelivered);
                diagnosis.note_failure_cleared();
                Ok(self.progress())
            }
            FailureBatchProgress::Complete(
                FailureApplyOutcome::Degraded { .. } | FailureApplyOutcome::FellBack { .. },
            ) => {
                if batch.negative_delivered().is_none() {
                    return Err(RawQuantumRefusal::DispositionMismatch);
                }
                // A close that ended this history for good fences its key at
                // the close's frontier and creates the successor there
                // (ruling R10), instead of dooming every
                // later same-domain birth until some later void fences
                // the dead key. The adapter decides; the close names the
                // decision and the calls it disposed in one gap. A
                // capture-ended close names its calls in its own gap
                // below instead: no successor can follow an ended
                // capture, and one loss is never named twice.
                if let Some(end) = registry.take_unfenced_end(&target)
                    && ended_take.is_none()
                    && !batch.ended_without_loss()
                {
                    let calls = Some(batch.delivered_units() as u64);
                    fence_ended_key(registry, adapter, &target, self.frontier, calls, end);
                }
                // A take refused because the capture ended (stop at
                // Finish, spent authority, failed coverage) is final:
                // the consumer fell back at once, and its calls land in
                // one named capture-ended gap with their exact count.
                if let Some(refusal) = ended_take {
                    let units = batch.delivered_units();
                    // N5: a consumer that lost nothing gets no row (a
                    // zero row is noise); a loss of 1 or more always
                    // gets exactly one row.
                    if units != 0 {
                        registry.record_gap(crate::discovery::caller_registry::RegistryGap {
                            caller: Some(target.caller()),
                            module: None,
                            pid: None,
                            subject: CAPTURE_ENDED_SUBJECT.to_string(),
                            reason: capture_ended_reason(refusal, units),
                            budget: None,
                            units: Some(units as u64),
                        });
                    }
                    // B2: unattributed stop-loss: unclaimed opens this
                    // delivery disposed that no single consumer owns.
                    // One caller-less row per delivery (a delivery only
                    // ever sees its own key's image); N5 applies here
                    // too.
                    let unattributed = batch.delivered_unattributed();
                    if unattributed != 0 {
                        let image = target.bootstrap().proof().key_image();
                        registry.record_gap(crate::discovery::caller_registry::RegistryGap {
                            caller: None,
                            module: None,
                            pid: None,
                            subject: STOP_LOSS_UNATTRIBUTED_SUBJECT.to_string(),
                            reason: stop_loss_unattributed_reason(refusal, image, unattributed),
                            budget: None,
                            units: Some(unattributed as u64),
                        });
                    }
                }
                // A parked consumer's forced fallback lands its named
                // park gap here, with exact loss counts: the watchdog
                // parked it past its retry stall instead of tripping.
                // Every head degraded across all delivery slices counts,
                // replayed or disposed — not just the terminal slice's.
                if forced.is_some() {
                    let units = batch.delivered_units();
                    registry.record_gap(crate::discovery::caller_registry::RegistryGap {
                        caller: Some(target.caller()),
                        module: None,
                        pid: None,
                        subject: PARKED_CONSUMER_SUBJECT.to_string(),
                        reason: format!(
                            "consumer parked after {} stuck delivery visits ({}); degraded with counted loss ({} calls)",
                            park_streak,
                            stuck_gap.label(),
                            units,
                        ),
                        budget: None,
                        units: None,
                    });
                }
                // Diagnostic-only (scope round): the void above ended a
                // Joint feed. One void fanning out to many feeds counts
                // once (deduped by fence and gap).
                if void_ending {
                    // Dedup by the void's own (fence, gap): the
                    // selected failure's rank need not carry the
                    // fence, so keying on the selection would count
                    // one void twice across feeds.
                    let audited = batch.audited();
                    let key = (
                        audited.fence(),
                        audited.fenced_gap().expect("a void ending carries a fence"),
                    );
                    if !self.void_feed_ends_counted.contains(&Some(key)) {
                        // Four slots always suffice (see the field);
                        // a full set still counts the ending rather
                        // than dropping a void that ended a feed.
                        if let Some(free) = self
                            .void_feed_ends_counted
                            .iter_mut()
                            .find(|slot| slot.is_none())
                        {
                            *free = Some(key);
                        }
                        adapter.note_void_ended_joint_feed();
                    }
                }
                self.active = None;
                self.advance_consumer(ConsumerState::LossDelivered);
                diagnosis.note_failure_cleared();
                Ok(self.progress())
            }
            FailureBatchProgress::Complete(FailureApplyOutcome::Retried) => {
                self.active = None;
                self.consumers[index].failure = FailureReplayCursor::default();
                if take_was_cut && index == self.cursor {
                    // One read is spent and counted, so this cannot go on
                    // for ever; the visit is charged like any other.
                    let alone = self.pending == 1;
                    self.postpone_cut_take();
                    *pools.steps() = before.saturating_sub(1);
                    diagnosis.note_failure_retried();
                    return Ok(if alone {
                        QuantumSealProgress::LocalPending
                    } else {
                        QuantumSealProgress::DeliveryReady
                    });
                }
                // Nothing was delivered and the next visit replays the
                // same spans: no progress, so the running Audited bound
                // can end a seal that only ever retries. Record the
                // streak for the watchdog park.
                self.consumers[index].stuck_streak =
                    self.consumers[index].stuck_streak.saturating_add(1);
                self.consumers[index].last_stuck_gap = Some(stuck_gap);
                *pools.steps() = before;
                diagnosis.note_failure_retried();
                Ok(QuantumSealProgress::LocalPending)
            }
            FailureBatchProgress::Complete(FailureApplyOutcome::HeldForCompleteness) => {
                if self.active.is_none()
                    && self
                        .failure
                        .as_ref()
                        .is_some_and(|failure| failure.gap == JournalGap::H3Pending)
                    && batch.effects_complete()
                    && *pools.steps() != 0
                {
                    // This target's negative spans are done, but its H8/H9
                    // history stays Pending. Charge the visit, then allow
                    // later affected consumers their original spans too.
                    *pools.steps() -= 1;
                    self.advance_pending_visit();
                    diagnosis.note_failure_progress();
                    Ok(QuantumSealProgress::DeliveryReady)
                } else {
                    self.consumers[index].stuck_streak =
                        self.consumers[index].stuck_streak.saturating_add(1);
                    self.consumers[index].last_stuck_gap = Some(stuck_gap);
                    diagnosis.note_failure_stuck();
                    Ok(QuantumSealProgress::LocalPending)
                }
            }
            FailureBatchProgress::Held => {
                self.consumers[index].stuck_streak =
                    self.consumers[index].stuck_streak.saturating_add(1);
                self.consumers[index].last_stuck_gap = Some(stuck_gap);
                diagnosis.note_failure_stuck();
                Ok(QuantumSealProgress::LocalPending)
            }
            #[cfg(test)]
            FailureBatchProgress::Complete(FailureApplyOutcome::Ignored) => {
                self.consumers[index].stuck_streak =
                    self.consumers[index].stuck_streak.saturating_add(1);
                self.consumers[index].last_stuck_gap = Some(stuck_gap);
                diagnosis.note_failure_stuck();
                Ok(QuantumSealProgress::LocalPending)
            }
            FailureBatchProgress::Yielded => {
                if failure_yielded_is_progress(before, *pools.steps()) {
                    // Spent budget on this delivery, so its persistent
                    // cursor advanced (effect spans, loss invalidation,
                    // census, or one staged head disposed/replayed with
                    // more remaining): the per-pass bound resumes next
                    // visit. Progress resets the streak (like any
                    // advance) so the watchdog does not park a feed
                    // that is draining.
                    self.consumers[index].stuck_streak = 0;
                    self.consumers[index].last_stuck_gap = None;
                    self.reset_park();
                    diagnosis.note_failure_progress();
                } else {
                    diagnosis.note_failure_stuck();
                }
                Ok(QuantumSealProgress::DeliveryReady)
            }
        }
    }
}

/// Fence the key of a segment that ended for good, and name the decision with
/// the calls passed without their keys (`calls`, or those since the doubt) and
/// the unknown call that ended it, if one did. Once per key.
pub(super) fn fence_ended_key(
    registry: &mut crate::discovery::caller_registry::CallerRegistry,
    adapter: &mut JournalAdapter,
    target: &crate::discovery::caller_registry::instance_input::JointFeedTarget,
    frontier: ConsumptionOrdinal,
    calls: Option<u64>,
    end: crate::semantics_key_use::UnfencedEnd,
) {
    let proof = target.bootstrap().proof();
    if let Some(decision) = adapter.fence_destroyed_proof(&proof, frontier.0) {
        let since_doubt = end.doubt.as_ref().map_or(0, |doubt| doubt.calls);
        let mut reason = decision.gap_reason(calls.unwrap_or(since_doubt));
        if let Some(doubt) = end.doubt {
            let (function, since) = (doubt.function, doubt.since_ns);
            reason += &format!(" unknown_call={function} keys_unknown_since_ns={since}");
        }
        registry.record_gap(crate::discovery::caller_registry::RegistryGap {
            caller: Some(target.caller()),
            module: None,
            pid: None,
            subject: FALLBACK_FENCED_SUBJECT.to_string(),
            reason,
            budget: None,
            units: None,
        });
    }
}
