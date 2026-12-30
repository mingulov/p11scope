//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry/instance_input.rs

use super::*;

impl CallerRegistry {
    /// The seal of this history waits until a running call has returned.
    pub(crate) fn note_running_call(&mut self, target: &JointFeedTarget) {
        if let Some(record) = self.instance_state.semantics.get_mut(&target.id) {
            record.feed.note_running_call();
        }
    }

    /// See [`crate::semantics_key_use::JointStaging::take_unfenced_end`].
    pub(crate) fn take_unfenced_end(
        &mut self,
        target: &JointFeedTarget,
    ) -> Option<crate::semantics_key_use::UnfencedEnd> {
        let record = self.instance_state.semantics.get_mut(&target.id)?;
        record.feed.take_unfenced_end()
    }

    /// Borrow both original failures before the feed can change mode. The
    /// bounded dispatcher consumes at most one head, allowing the journal to
    /// commit only that exact completed H8 original after successful fallback.
    pub(crate) fn deliver_joint_failure(
        &mut self,
        id: RegistryInstanceId,
        batch: &mut crate::semantics_objects::journal::joint_audit::FailureBatchDelivery<'_>,
        model: &crate::semantics_objects::ObjectSemantics,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
        remaining: &mut usize,
    ) -> crate::semantics_key_use::FailureBatchProgress {
        use crate::semantics_key_use::FailureBatchProgress;
        let Some(record) = self.instance_state.semantics.get_mut(&id) else {
            return FailureBatchProgress::Held;
        };
        if !record.feed.accepts_failure(batch.audited().failure()) {
            return FailureBatchProgress::Held;
        }
        let was_joint = record.feed.mode() == FeedMode::Joint;
        let caller = record.caller;
        let gap = batch.audited().failure().gap;
        let take_failed = batch.audited().failure().take_failed;
        // An instance whose calls were all counted without details has no
        // reducer and nothing staged, but its journal history still ends
        // here. Holding it would block the commit of every process.
        let mut unused;
        let reducer = match record.semantics.as_mut() {
            Some(reducer) => reducer,
            None if record.feed.staged_len() == 0 => {
                unused = crate::semantics_edge::EdgeSemantics::default();
                &mut unused
            }
            None => return FailureBatchProgress::Held,
        };
        let mut outer = NoSink;
        let (outcome, refused) = record.feed.apply_failure_batch(
            batch,
            model,
            ledger,
            reducer,
            &mut self.joint_reduce.joint_keyuse,
            id,
            &mut outer,
            Some(&mut self.joint_reduce.assoc_fallback),
            remaining,
        );
        self.instance_state.semantic_refused =
            self.instance_state.semantic_refused.saturating_add(refused);
        // Failures dispose heads and close segments — even a Held
        // batch may have made partial progress — so refresh both
        // Births queues however the delivery lands.
        self.note_feed_changed(id);
        if matches!(
            &outcome,
            FailureBatchProgress::Complete(_) | FailureBatchProgress::NegativeDelivered(_)
        ) {
            self.after_joint_delivery(id, was_joint, model);
            if was_joint
                && let FailureBatchProgress::Complete(applied) = &outcome
                && let Some(class) = match applied {
                    crate::semantics_key_use::FailureApplyOutcome::Degraded { .. } => {
                        Some("history_loss")
                    }
                    crate::semantics_key_use::FailureApplyOutcome::FellBack { .. } => {
                        Some("fallback")
                    }
                    _ => None,
                }
            {
                // Fail-visible: the seal failure that ended this Joint
                // feed is named. With the ordered staging fallback named
                // in `fallback_joint_for_order`, every Joint ending
                // carries a cause, so the section's `authority_lost` or
                // `proof_refused_fallback` never stands without one.
                if !batch.ended_without_loss() {
                    self.record_gap(joint_ended_gap(caller, joint_seal_reason(gap, class)));
                }
                // The calls that waited for the refused proof are counted,
                // and that is all: name their process. A capture that ended
                // names them in its own row.
                let calls = batch.delivered_units() as u64;
                if calls != 0 && !take_failed.is_some_and(|refusal| refusal.capture_ended()) {
                    self.count_lost_staged_calls(id, calls, CallLoss::ProofFailed);
                }
                // A fenced void ending this feed queues one reseed birth
                // for its image; an unfenced take-failure ending queues
                // one bounded take reseed instead (its birth is dead,
                // so no clean-point resume can recover it); other
                // unfenced endings resume without one.
                if batch.audited().fence().is_some() {
                    let image = self.instance_state.records[&id].key.image;
                    if self.grants.joint_reseed_queue.len()
                        < crate::discovery::instances::MAX_PENDING
                    {
                        self.push_joint_reseed(image);
                    }
                } else {
                    let key = self.instance_state.records[&id].key.clone();
                    self.maybe_queue_take_reseed(&key, key.image, take_failed, false);
                }
            }
            if !was_joint && matches!(&outcome, FailureBatchProgress::NegativeDelivered(_)) {
                // A negative-only history still publishes the canonical
                // model's completed loss, once per actual delivery.
                self.joint_reduce.key_projection = Some(model.project());
            }
        }
        outcome
    }
}
