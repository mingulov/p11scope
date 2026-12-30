//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry/instance_input.rs

use super::*;

impl CallerRegistry {
    /// Test-only fenced void-ending pose for one feed: the end
    /// state a fenced void delivery leaves (mode, window, fence,
    /// Joint count and one queued reseed birth), without retiring
    /// the test image the way a stream break does — the live
    /// scoped-void shape a rebirth twin needs, which borrowing
    /// (model plus ledger plus registry) keeps the direct delivery
    /// from posing. Projection, gaps and refused counts stay
    /// untouched (irrelevant to the birth path under test).
    #[cfg(test)]
    pub(crate) fn pose_void_ended_feed_for_test(&mut self, key: &InstanceKey, fence: u64) {
        let Some(id) = self.instance_state.by_key.get(key).copied() else {
            return;
        };
        let Some(record) = self.instance_state.semantics.get_mut(&id) else {
            return;
        };
        let was_joint = record.feed.mode() == FeedMode::Joint;
        record.feed.pose_void_ended_for_test(fence);
        // Poses simulate hooked production transitions: queue the
        // work the pose kindled, so posed fixtures drain like live.
        self.note_feed_changed(id);
        if !was_joint {
            return;
        }
        self.joint_feed.feed_closed();
        let Some(image) = self
            .instance_state
            .records
            .get(&id)
            .map(|record| record.key.image)
        else {
            return;
        };
        if self.grants.joint_reseed_queue.len() < crate::discovery::instances::MAX_PENDING {
            self.push_joint_reseed(image);
        }
    }

    /// Test-only S1 touch pose: the exact record writes an S1-direct
    /// reduction leaves (a counted return plus its ordinal), so the
    /// row reads touched exactly as after a real staged S1 call. Feed
    /// staging is untouched (drained, as after publish).
    #[cfg(test)]
    pub(crate) fn pose_s1_touched_for_test(&mut self, key: &InstanceKey, ordinal: u64) {
        let Some(id) = self.instance_state.by_key.get(key).copied() else {
            return;
        };
        let Some(record) = self.instance_state.semantics.get_mut(&id) else {
            return;
        };
        let previous = record.api_returns.unwrap_or(0);
        record.api_returns = Some(previous.saturating_add(1));
        record.last_reduced = Some(
            record
                .last_reduced
                .map_or(ordinal, |last| last.max(ordinal)),
        );
    }

    /// Test-only identity-exhaustion pose: the global flag a
    /// next-id overflow sets (see the registration drain). The
    /// overflow itself (one registration per u32 id space) is not
    /// drivable; the flag steady state is what twins need.
    #[cfg(test)]
    pub(crate) fn pose_identity_exhausted_for_test(&mut self) {
        self.instance_state.identity_exhausted = true;
    }

    /// Test-only health trip pose: the counter value a stuck-session
    /// abandon leaves (see the discard trip). The direct association
    /// twin cannot run a real discard (model plus ledger plus
    /// registry borrowing); the trip itself is pinned at registry
    /// level, where the ledger is available.
    #[cfg(test)]
    pub(crate) fn pose_session_unhealthy_for_test(&mut self) {
        self.disposal.session_abandoned();
    }

    /// Tests-only fallback segment pose for one applied key's feed.
    #[cfg(test)]
    pub(crate) fn pose_fallback_segment_for_test(
        &mut self,
        key: &InstanceKey,
        resumable: bool,
        receipt: crate::semantics_objects::journal::BootstrapReceipt,
    ) {
        let Some(id) = self.instance_state.by_key.get(key).copied() else {
            return;
        };
        if let Some(record) = self.instance_state.semantics.get_mut(&id) {
            record
                .feed
                .pose_fallback_segment_for_test(resumable, receipt);
        }
        self.note_feed_changed(id);
    }

    /// Tests-only stuck-bar pose for one applied key's feed, beside
    /// the fallback pose above.
    #[cfg(test)]
    pub(crate) fn pose_stuck_bar_for_test(&mut self, key: &InstanceKey) {
        let Some(id) = self.instance_state.by_key.get(key).copied() else {
            return;
        };
        if let Some(record) = self.instance_state.semantics.get_mut(&id) {
            record.feed.pose_stuck_bar_for_test();
        }
        self.note_feed_changed(id);
    }

    pub(crate) fn joint_staged_count(&self, target: &JointFeedTarget) -> Option<usize> {
        let record = self.instance_state.semantics.get(&target.id)?;
        (record.caller == target.caller
            && record.feed.selected_receipt()?.domain() == target.bootstrap.domain())
        .then_some(record.feed.staged_len())
    }

    /// How many of the waiting calls the journal does not have.
    pub(crate) fn joint_staged_without_beginning(&self, target: &JointFeedTarget) -> Option<usize> {
        self.joint_staged_count(target)?;
        let record = self.instance_state.semantics.get(&target.id)?;
        Some(record.feed.staged_without_beginning())
    }

    pub(crate) fn joint_staged_resource(
        &self,
        target: &JointFeedTarget,
        position: u64,
    ) -> Option<&crate::semantics_objects::journal::StagedResourceOrigin> {
        let record = self.instance_state.semantics.get(&target.id)?;
        if record.caller != target.caller
            || record.feed.mode() != FeedMode::Joint
            || record.feed.selected_receipt()?.domain() != target.bootstrap.domain()
        {
            return None;
        }
        record.feed.staged_resource(position)
    }

    pub(crate) fn joint_staged_head_original(
        &self,
        target: &JointFeedTarget,
    ) -> Option<(u64, Option<(u64, u64)>)> {
        let record = self.instance_state.semantics.get(&target.id)?;
        if record.caller != target.caller
            || record.feed.selected_receipt()?.domain() != target.bootstrap.domain()
        {
            return None;
        }
        record.feed.staged_head_original()
    }

    pub(crate) fn joint_staged_original_at(
        &self,
        target: &JointFeedTarget,
        index: usize,
    ) -> Option<(u64, (u64, u64))> {
        let record = self.instance_state.semantics.get(&target.id)?;
        if record.caller != target.caller
            || record.feed.mode() != FeedMode::Joint
            || record.feed.selected_receipt()?.domain() != target.bootstrap.domain()
        {
            return None;
        }
        record.feed.staged_original_at(index)
    }

    /// Count one attributed stop-loss disposal on one feed's typed
    /// history counter (N1: every cursor `disposed`++ outside the
    /// shared tail pairs with one of these, so the feed counter and
    /// the gap text never disagree). Missing feeds stay silent: the
    /// fallback preflight already qualified this target.
    pub(crate) fn note_history_disposed(&mut self, target: &JointFeedTarget) {
        let Some(record) = self.instance_state.semantics.get_mut(&target.id) else {
            return;
        };
        if record.caller != target.caller
            || record
                .feed
                .selected_receipt()
                .is_none_or(|receipt| receipt.domain() != target.bootstrap.domain())
        {
            return;
        }
        record.feed.bump_history_disposed();
    }

    /// Tests-only native-less head: clear one feed's staged head
    /// invocation, so the stop-loss twin drives a staged head with no
    /// native original while its open entry stays retained.
    #[cfg(test)]
    pub(crate) fn clear_joint_staged_head_invocation_for_test(
        &mut self,
        target: &JointFeedTarget,
    ) -> bool {
        let Some(record) = self.instance_state.semantics.get_mut(&target.id) else {
            return false;
        };
        if record.caller != target.caller
            || record.feed.mode() != FeedMode::Joint
            || record
                .feed
                .selected_receipt()
                .is_none_or(|receipt| receipt.domain() != target.bootstrap.domain())
        {
            return false;
        }
        record.feed.clear_staged_head_invocation_for_test()
    }

    /// Tests-only feed-mode read (N1): the feed an instance's
    /// registration selected.
    #[cfg(test)]
    pub(crate) fn feed_mode_for_test(
        &self,
        id: RegistryInstanceId,
    ) -> Option<crate::semantics_key_use::FeedMode> {
        self.instance_state
            .semantics
            .get(&id)
            .map(|record| record.feed.mode())
    }

    /// Tests-only lifecycle read (N1): the row's current lifecycle
    /// (observed, uncertain, retired).
    #[cfg(test)]
    pub(crate) fn instance_lifecycle_for_test(
        &self,
        id: RegistryInstanceId,
    ) -> Option<InstanceLifecycle> {
        self.instance_state
            .records
            .get(&id)
            .map(|record| record.state)
    }

    /// Tests-only: whether one feed's fresh reseeds are stuck-barred.
    #[cfg(test)]
    pub(crate) fn feed_stuck_barred_for_test(&self, id: RegistryInstanceId) -> Option<bool> {
        self.instance_state
            .semantics
            .get(&id)
            .map(|record| record.feed.fresh_reseed_barred_for_test())
    }

    /// Tests-only: pose one feed's mode (a disjoint S1-only history
    /// beside a deferred negative).
    #[cfg(test)]
    pub(crate) fn pose_feed_mode_for_test(
        &mut self,
        id: RegistryInstanceId,
        mode: crate::semantics_key_use::FeedMode,
    ) {
        self.instance_state
            .semantics
            .get_mut(&id)
            .expect("registered feed")
            .feed
            .pose_mode_for_test(mode);
        self.note_feed_changed(id);
    }

    /// Tests-only fallback-segment pose for one feed: S1Only with
    /// the ended receipt kept (resumable or not), without retiring
    /// anything — the stuck-backlog backstop twin poses shape B
    /// directly, the doomed twin its open-armed sibling (driving a
    /// real seal stall needs machine choreography).
    #[cfg(test)]
    pub(crate) fn pose_fallback_feed_for_test(
        &mut self,
        key: &InstanceKey,
        resumable: bool,
        receipt: crate::semantics_objects::journal::BootstrapReceipt,
    ) {
        let Some(id) = self.instance_state.by_key.get(key).copied() else {
            return;
        };
        let Some(record) = self.instance_state.semantics.get_mut(&id) else {
            return;
        };
        record
            .feed
            .pose_fallback_segment_for_test(resumable, receipt);
        self.note_feed_changed(id);
    }

    /// Tests-only staged-head pose: push one head seals never
    /// consume, for the stuck-backlog backstop twins (driving a
    /// real seal stall needs machine choreography). No ledger
    /// charge; disposal pends the release.
    #[cfg(test)]
    pub(crate) fn pose_staged_head_for_test(&mut self, key: &InstanceKey, position: u64) {
        if let Some(id) = self.instance_state.by_key.get(key).copied() {
            self.pose_waiting_call_for_test(id, position);
        }
    }

    #[cfg(test)]
    pub(crate) fn pose_waiting_call_for_test(&mut self, id: RegistryInstanceId, position: u64) {
        let Some(record) = self.instance_state.semantics.get_mut(&id) else {
            return;
        };
        record.feed.push_staged_head_for_test(
            SemanticCall {
                function: "C_Sign".into(),
                ..SemanticCall::default()
            },
            EffectOrigin {
                function: "C_Sign".into(),
                session: 7,
                ts_ns: 0,
            },
            position,
        );
        self.note_feed_changed(id);
    }

    /// Tests-only replay-frontier read: a late Joint selection must
    /// leave it alone (it counts H0 positions, not journal cuts).
    #[cfg(test)]
    pub(crate) fn feed_frontier_for_test(&self, id: RegistryInstanceId) -> Option<u64> {
        self.instance_state
            .semantics
            .get(&id)
            .map(|record| record.feed.frontier_for_test())
    }

    /// Tests-only backlog-stuck read: drain twins count per-feed
    /// ticks through the stuck streak (first tick arms zero, each
    /// further tick adds one).
    #[cfg(test)]
    pub(crate) fn backlog_head_stuck_for_test(&self, id: RegistryInstanceId) -> Option<u32> {
        self.instance_state
            .semantics
            .get(&id)
            .map(|record| record.feed.backlog_head_stuck())
    }

    /// Tests-only staged-depth read: a retried failure must keep
    /// staging intact.
    #[cfg(test)]
    pub(crate) fn feed_staged_len_for_test(&self, id: RegistryInstanceId) -> Option<usize> {
        self.instance_state
            .semantics
            .get(&id)
            .map(|record| record.feed.staged_len())
    }

    /// Tests-only pending-release read: the flush pin asserts a
    /// tripped feed pends, then delivers on ledger contact.
    #[cfg(test)]
    pub(crate) fn feed_has_pending_releases_for_test(
        &self,
        id: RegistryInstanceId,
    ) -> Option<bool> {
        self.instance_state
            .semantics
            .get(&id)
            .map(|record| record.feed.has_pending_releases_for_test())
    }

    /// Inspect accounting without granting publication authority.
    #[cfg(test)]
    pub(crate) fn keyuse_for_test(&self) -> &crate::semantics_key_use::KeyUseReducer {
        &self.joint_reduce.joint_keyuse
    }

    /// Tests-only: replace the capture-wide key reducer with a
    /// small-capacity one (N/N+1 twins): the production bound stays
    /// `KEY_OP_ROW_CAPACITY`.
    #[cfg(test)]
    pub(crate) fn set_joint_keyuse_capacity_for_test(&mut self, capacity: usize) {
        self.joint_reduce.joint_keyuse =
            crate::semantics_key_use::KeyUseReducer::with_capacity(capacity);
    }

    /// Joint calls reduced S1Only-direct for lack of H8 staging.
    #[cfg(test)]
    pub(crate) fn joint_direct_fallback(&self) -> u64 {
        self.joint_reduce.joint_direct_fallback
    }
}
