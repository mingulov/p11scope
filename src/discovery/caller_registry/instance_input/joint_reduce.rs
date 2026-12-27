//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry/instance_input.rs

use super::*;

impl CallerRegistry {
    /// Reduce one call on the guarded Joint path (N1): Joint feeds
    /// stage against the shared H8 ledger for seal replay; S1Only
    /// siblings (and Joint staging fallbacks) reduce direct, teeing
    /// effects into the shared key-use reducer. When staging cannot
    /// hold the order (Full, missing ledger, unsealable with queued
    /// calls), queued calls fall back in order first (C4) — reducing
    /// a later fact direct would overtake them. Unreached before the
    /// first Joint registration activates capture-wide accounting.
    pub(super) fn reduce_with_joint_path(
        &mut self,
        id: RegistryInstanceId,
        input: &mut AdmittedInstanceCall,
        mut ledger: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) -> Result<u64, crate::semantics_edge::resources::SemanticResourceRefusal> {
        // An admission whose retained original could not be certified
        // is observed history that cannot name a Joint subject: it
        // reduces as plain S1 (keeping its return) beside the feed's
        // normal calls, never as a Joint stage whose H8 the next
        // delivery would refuse. `apply_instance_call` records its one
        // counted gap once the reduction succeeds, naming this caller
        // and the exact cause.
        let plain_s1 = input.plain_s1_cause();
        let mut joint = plain_s1.is_none()
            && self
                .instance_state
                .semantics
                .get(&id)
                .expect("retained edge")
                .feed
                .mode()
                == FeedMode::Joint;
        if !joint
            && plain_s1.is_none()
            && ledger.is_some()
            && crate::semantics_key_use::is_clean_point(&input.facts.function)
        {
            // Clean point after a closed segment: a feed that fell
            // back or lost authority resumes Joint for the segment
            // this call opens; the closed segment stays counted. A
            // resume refused below the recorded void fence names one
            // counted per-feed reason (I2) instead of refusing
            // silently; the feed takes it once per fence.
            let resumed = self
                .instance_state
                .semantics
                .get_mut(&id)
                .expect("retained edge")
                .feed
                .resume_joint();
            if resumed {
                joint = true;
                self.joint_feed.feed_opened();
            } else {
                let (caller, deferred) = {
                    let state = self
                        .instance_state
                        .semantics
                        .get_mut(&id)
                        .expect("retained edge");
                    (state.caller, state.feed.take_below_fence_deferral())
                };
                if deferred {
                    self.record_gap(RegistryGap {
                        caller: Some(caller),
                        module: None,
                        pid: None,
                        subject: crate::inventory_present::JOINT_RETAINED_S1_SUBJECT.into(),
                        reason: "joint_resume_deferred_below_fence".into(),
                        budget: None,
                        units: None,
                    });
                }
            }
        }
        let mut fallback_refused = 0u64;
        // True when staging already counted this call (the
        // unsealable shape that triggered an ordered fallback
        // counts once as `unmodelled_call_shape` at stage time):
        // the direct reduction below must not count it again.
        let mut direct_counted_in_stage = false;
        if joint {
            if let Some(ledger) = ledger.as_deref_mut() {
                let origin = EffectOrigin::from(&input.facts);
                // The stage attempt borrows the feed; the fallback
                // below reborrows the registry, so decide first.
                enum StageAction {
                    Staged,
                    CarveOut,
                    FallbackUncounted,
                    FallbackCounted,
                    Drop,
                }
                let action = {
                    let state = self
                        .instance_state
                        .semantics
                        .get_mut(&id)
                        .expect("retained edge");
                    match state.feed.stage_collected(
                        input.facts.clone(),
                        origin,
                        input.position.ordinal,
                        input.position.domain,
                        input.joint_resource,
                        &mut *ledger,
                    ) {
                        Ok(()) => StageAction::Staged,
                        // By-design carve-out, but ordered (C4): with
                        // queued calls an affecting completion must not
                        // overtake its original — fall back in order
                        // first, then reduce direct below. A
                        // proved-irrelevant call (the frozen endpoint
                        // table: info and session-state reads) touches
                        // nothing the proof relies on and completes no
                        // operation: it reduces direct and the feed
                        // stays Joint, queued calls still waiting for
                        // their seals. Its answer may say that the
                        // library or session is gone; that must not
                        // overtake them, so it is only counted
                        // (`count_ahead_of_queue`). Anything else
                        // unsealable (negative-only, unlisted, unknown)
                        // stays fail-closed on the ordered fallback.
                        Err(StagingRefusal::Unsealable) => {
                            let irrelevant = crate::kinds::function_id(&input.facts.function)
                                .and_then(crate::semantics_objects::journal::endpoint_class)
                                == Some(
                                    crate::semantics_objects::journal::EndpointClass::ProvedIrrelevant,
                                );
                            if irrelevant || state.feed.staged_len() == 0 {
                                StageAction::CarveOut
                            } else {
                                StageAction::FallbackUncounted
                            }
                        }
                        Err(StagingRefusal::Full) => StageAction::FallbackCounted,
                        // NotJoint contradicts the mode branch;
                        // ReplayRefused contradicts the
                        // OutOfOrderReturn guard above (frontier can
                        // only trail staged ordinals): drop, never
                        // double-reduce — counted, never silent.
                        // (Dropped, not reduced: no overtake.)
                        Err(_) => StageAction::Drop,
                    }
                };
                // Staging may dispose below the barrier (releases
                // pend without a ledger here): kindle the flush.
                self.note_release_pending(id);
                match action {
                    StageAction::Staged => {
                        self.note_quantum_touch(id);
                        self.note_feed_changed(id);
                        return Ok(0);
                    }
                    // The refused stage may still have closed the
                    // segment (failure batches close on empty
                    // staging): sync the queues for the feed the
                    // stage attempt just changed.
                    StageAction::CarveOut => {
                        self.note_feed_changed(id);
                    }
                    StageAction::FallbackUncounted => {
                        direct_counted_in_stage = true;
                        fallback_refused = self.fallback_joint_for_order(
                            id,
                            input.caller,
                            "unsealable",
                            Some(ledger),
                        );
                    }
                    StageAction::FallbackCounted => {
                        self.joint_reduce.joint_direct_fallback =
                            self.joint_reduce.joint_direct_fallback.saturating_add(1);
                        fallback_refused = self.fallback_joint_for_order(
                            id,
                            input.caller,
                            "staging_full",
                            Some(ledger),
                        );
                    }
                    StageAction::Drop => {
                        self.joint_reduce.joint_direct_fallback =
                            self.joint_reduce.joint_direct_fallback.saturating_add(1);
                        self.note_feed_changed(id);
                        return Ok(0);
                    }
                }
            } else {
                // No H8 owner, no staging: S1 preserved direct,
                // Joint evidence absent for this call. With queued
                // calls, fall back in order first (C4, releases
                // pend until the next ledger contact).
                self.joint_reduce.joint_direct_fallback =
                    self.joint_reduce.joint_direct_fallback.saturating_add(1);
                let queued = self
                    .instance_state
                    .semantics
                    .get(&id)
                    .expect("retained edge")
                    .feed
                    .staged_len()
                    > 0;
                if queued {
                    fallback_refused =
                        self.fallback_joint_for_order(id, input.caller, "no_owner", None);
                }
            }
        }
        if plain_s1.is_some() {
            // Counted once as a call reduced S1-direct without Joint
            // evidence. A later plain-S1 call must not overtake calls
            // still awaiting their seals: fall back in order first
            // (counted and named), then reduce this call direct below.
            self.joint_reduce.joint_direct_fallback =
                self.joint_reduce.joint_direct_fallback.saturating_add(1);
            let queued = self
                .instance_state
                .semantics
                .get(&id)
                .expect("retained edge")
                .feed
                .mode()
                == FeedMode::Joint
                && self
                    .instance_state
                    .semantics
                    .get(&id)
                    .expect("retained edge")
                    .feed
                    .staged_len()
                    > 0;
            if queued {
                fallback_refused = self.fallback_joint_for_order(
                    id,
                    input.caller,
                    "stashed_admission",
                    ledger.as_deref_mut(),
                );
            }
        }
        // S1Only-direct reduction with effects into the shared
        // reducer (no outer consumer: the committed projection
        // carries S1 facts downstream).
        let origin = EffectOrigin::from(&input.facts);
        let state = self
            .instance_state
            .semantics
            .get_mut(&id)
            .expect("retained edge");
        // Count the direct reduction once, under the one reason
        // that kept it from attribution (no witnessed birth, or
        // the ended segment's reason in the degraded window);
        // proved-irrelevant calls never count, and a call staging
        // already counted is never counted twice.
        if direct_counted_in_stage || state.feed.note_direct_reduction(&input.facts.function) {
            input.lose_details(CallLoss::HistoryEnded);
        }
        // Only a call that changes no key leaves others waiting here.
        let overtakes = state.feed.mode() == FeedMode::Joint && state.feed.staged_len() > 0;
        let reducer = state.semantics.as_mut().expect("materialized above");
        if overtakes && reducer.count_ahead_of_queue(&input.facts) {
            return Ok(fallback_refused);
        }
        let mut outer = NoSink;
        let mut tee = KeyUseTee::new(
            &mut outer,
            &mut self.joint_reduce.joint_keyuse,
            id,
            ledger,
            Some(&mut self.joint_reduce.assoc_fallback),
        );
        let refused =
            reducer.observe_with_resources_and_effects(&input.facts, &origin, &mut tee)?;
        // The one counted retained-S1 gap is recorded by the caller
        // (`apply_instance_call`) after this reduction succeeds, on both
        // the Joint-accounting and S1-direct paths.
        Ok(fallback_refused.saturating_add(refused))
    }

    /// Ordered fallback for one Joint feed (C4): replay queued calls
    /// S1-direct in original order, degrade to S1Only, decrement the
    /// Joint count. Capture-wide accounting stays active for terminals.
    /// Fail-visible: the ending is named for `caller` as
    /// `joint_fallback_<cause>` (`unsealable`, `staging_full`,
    /// `no_owner`), so its `proof_refused_fallback` never stands without
    /// a cause. Returns fallback per-edge bound refusals.
    pub(super) fn fallback_joint_for_order(
        &mut self,
        id: RegistryInstanceId,
        caller: CallerId,
        cause: &'static str,
        ledger: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) -> u64 {
        let mut outer = NoSink;
        let record = self
            .instance_state
            .semantics
            .get_mut(&id)
            .expect("retained edge");
        debug_assert_eq!(record.feed.mode(), FeedMode::Joint);
        let queued = record.feed.staged_len() as u64;
        let (feed, reducer_slot) = (&mut record.feed, &mut record.semantics);
        let reducer = reducer_slot.as_mut().expect("materialized above");
        let (_, refused) = feed.ordered_fallback(
            reducer,
            &mut self.joint_reduce.joint_keyuse,
            id,
            &mut outer,
            ledger,
            Some(&mut self.joint_reduce.assoc_fallback),
        );
        debug_assert_eq!(feed.mode(), FeedMode::S1Only);
        self.joint_feed.feed_closed();
        self.count_lost_staged_calls(id, queued, CallLoss::HistoryEnded);
        self.record_gap(joint_ended_gap(caller, format!("joint_fallback_{cause}")));
        // The replay releases each drained head, and without a ledger
        // (the no-owner and stashed-admission callers) the releases
        // pend: kindle the flush so the next ledger contact drains
        // them.
        self.note_release_pending(id);
        // The fallback replayed (drained) staging and closed the
        // segment: both arms may have opened.
        self.note_feed_changed(id);
        refused
    }

    pub(super) fn refuse_instance_resource(
        &mut self,
        id: RegistryInstanceId,
        input: &AdmittedInstanceCall,
        module: ModuleId,
        refusal: crate::semantics_edge::resources::SemanticResourceRefusal,
        shared: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) {
        self.instance_state.semantic_refused =
            self.instance_state.semantic_refused.saturating_add(1);
        self.invalidate_instance(
            id,
            Some(input.position.ordinal),
            InstanceReason::SemanticResourceCapacity,
            false,
            shared,
        );
        self.instance_gap(
            Some(input.caller),
            Some(module),
            InstanceReason::SemanticResourceCapacity,
            Some(BudgetRefusal {
                resource: "semantic_resource",
                limit: refusal.limit_bytes,
                requested: refusal.requested_bytes,
            }),
        );
    }
}
