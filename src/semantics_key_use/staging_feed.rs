//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_key_use.rs

use super::*;

impl JointStaging {
    /// Calls replayed through the one reducer (seal or fallback).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn reduced(&self) -> u64 {
        self.reduced
    }

    /// Retained payloads disposed once as history-only.
    pub(crate) fn history_disposed(&self) -> u64 {
        self.history_disposed
    }

    /// Disposed payloads since the last clean resume: the
    /// `authority_lost` latch input. A clean resume baselines the
    /// closed segment away; new disposal latches again.
    pub(crate) fn history_disposed_since_resume(&self) -> u64 {
        self.history_disposed
            .saturating_sub(self.history_disposed_baseline)
    }

    /// Staged calls a fallback replayed S1-direct without proof.
    pub(crate) fn fallback_replayed(&self) -> u64 {
        self.fallback_replayed
    }

    /// Affecting unsealable calls reduced S1-direct.
    pub(crate) fn unsealable_direct(&self) -> u64 {
        self.unsealable_direct
    }

    /// Direct reductions counted against an unwitnessed birth.
    pub(crate) fn pre_attach_direct(&self) -> u64 {
        self.pre_attach_direct
    }

    /// Direct reductions in the degraded window after a fallback.
    pub(crate) fn degraded_fallback_direct(&self) -> u64 {
        self.degraded_fallback_direct
    }

    /// Direct reductions in the degraded window after real loss.
    pub(crate) fn degraded_loss_direct(&self) -> u64 {
        self.degraded_loss_direct
    }

    /// Staged calls counted under the watchdog reason at the trip.
    pub(crate) fn watchdog_unsealed(&self) -> u64 {
        self.watchdog_unsealed
    }

    /// Note the no-progress watchdog trip for this feed, exactly
    /// once: take every staged call out (history-only, like loss
    /// disposal: never reduced, never replayed, releases pended to
    /// the next ledger contact) and count each once as
    /// `watchdog_no_progress`. The segment closes for good: no later
    /// seal, loss or replay can count those calls again, nothing new
    /// stages, and later direct key calls count under the watchdog
    /// reason too. Returns whether this call left Joint mode.
    pub(crate) fn note_watchdog_trip(&mut self) -> bool {
        if self.watchdog_tripped {
            return false;
        }
        self.watchdog_tripped = true;
        while let Some(head) = self.staged.take_unproved() {
            self.release_popped(None, head);
            self.watchdog_unsealed = self.watchdog_unsealed.saturating_add(1);
        }
        let was_joint = self.mode == FeedMode::Joint;
        self.leave_joint();
        if was_joint || self.selected_receipt.is_some() {
            self.segment_resumable = false;
            self.degraded_window = Some(DegradedWindow::Watchdog);
        }
        was_joint
    }

    /// Whether the no-progress watchdog tripped on this feed.
    pub(crate) fn watchdog_tripped(&self) -> bool {
        self.watchdog_tripped
    }

    /// Dispose every staged call without delivery (running-rearm
    /// recovery): the abandoned quantum's staged calls can never
    /// reduce — the void fenced their history and dropped staged
    /// custody — so the recovery verifies against exactly its own
    /// history. Releases each head's ledger charge, advances the
    /// frontier and counts each once as disposed history
    /// (`record_lost`), exactly like loss disposal: staged Joint
    /// calls are unreduced by construction, so dropping them
    /// uncounted would lose calls. Never reduces or replays. The
    /// segment stays open: the recovery's own seals stage, then
    /// replay as unknown-key rows when the fenced void delivers
    /// (fallback, never Joint-certified).
    pub(crate) fn drop_abandoned_staged(
        &mut self,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
    ) {
        self.dispose_pure_below_barrier(None, Some(ledger));
    }

    /// Record a void fence as a running maximum: a later void raises
    /// the bound, while a fenceless ending (local fallback, proof-only
    /// refusal) never lowers or clears it. Only a clean resume clears.
    /// A void also opens a new era for fresh-proof reseeds: it lifts
    /// the stuck bar (the audits get a clean slate to prove on).
    pub(super) fn record_fence(&mut self, fence: Option<u64>) {
        if let Some(next) = fence {
            self.segment_fence = Some(self.segment_fence.map_or(next, |kept| kept.max(next)));
            self.fresh_reseed_barred = false;
        }
    }

    /// Every end of a segment passes here, so what belongs to one segment
    /// never reaches the next.
    fn leave_joint(&mut self) {
        self.mode = FeedMode::S1Only;
        self.reseeded_segment = false;
        self.reseeded_stuck_streak = 0;
    }

    /// End the current Joint segment: degrade to S1Only and open
    /// the degraded window in which direct reductions count under
    /// this ending's reason until the next clean point resumes. The
    /// ending failure's void fence (if any) joins the running maximum:
    /// a below-fence receipt never resumes onto it. Nor does any receipt of
    /// this birth once a call may have changed what its handles name.
    pub(super) fn close_segment(&mut self, loss: bool, resumable: bool, fence: Option<u64>) {
        self.leave_joint();
        let handles_proved = self.staged.doubt().is_none();
        self.segment_resumable = resumable && handles_proved;
        // The void behind a loss fences the key itself.
        self.unfenced_end |= !self.segment_resumable && (!loss || !handles_proved);
        self.record_fence(fence);
        if loss {
            self.degraded_loss = true;
            self.degraded_window = Some(DegradedWindow::Loss);
        } else {
            self.fell_back = true;
            self.degraded_window = Some(DegradedWindow::Fallback);
        }
    }

    /// A call without its beginning was read. If it does not wait here, it was
    /// reduced at once or refused, and ends the history like one that waited.
    /// A void has ended it before and left no handle to doubt.
    pub(crate) fn note_lost_beginning(&mut self, facts: &SemanticCall, position: u64) {
        let waits = self
            .staged
            .back()
            .is_some_and(|call| call.position == position);
        let voided =
            self.mode != FeedMode::Joint && !self.segment_resumable && self.segment_fence.is_some();
        if waits || voided || self.selected_receipt.is_none() {
            return;
        }
        self.staged.note_lost_beginning(facts);
        if self.staged.doubt().is_some() && std::mem::take(&mut self.segment_resumable) {
            self.unfenced_end = true;
        }
    }

    pub(crate) fn staged_without_beginning(&self) -> usize {
        self.staged.without_beginning()
    }

    /// Whether no receipt of the same birth can open this history again.
    pub(super) fn history_over(&self) -> bool {
        self.staged.doubt().is_some()
            || (matches!(self.degraded_window, Some(DegradedWindow::Fallback))
                && !self.segment_resumable)
    }

    /// Once for a history that ended for good: its key must be fenced, so that
    /// the next history gets a new one.
    pub(crate) fn take_unfenced_end(&mut self) -> Option<UnfencedEnd> {
        std::mem::take(&mut self.unfenced_end).then(|| UnfencedEnd {
            doubt: self.staged.doubt().cloned(),
        })
    }

    /// Count one S1-direct reduction on this feed, under the one
    /// reason that kept it from attribution. Proved-irrelevant
    /// calls are not key operations and never count. Without a
    /// selected birth receipt the call started before attach; on
    /// a receipt-holding feed whose last segment ended and has
    /// not yet resumed, it counts under that segment's reason.
    /// Returns whether the call lost the details its key history would
    /// have given it: the segment had ended before it.
    pub(crate) fn note_direct_reduction(&mut self, function: &str) -> bool {
        if proved_irrelevant(function) {
            return false;
        }
        if self.selected_receipt.is_none() {
            self.pre_attach_direct = self.pre_attach_direct.saturating_add(1);
            return false;
        }
        self.staged.note_passed(function);
        match self.degraded_window {
            Some(DegradedWindow::Fallback) => {
                self.degraded_fallback_direct = self.degraded_fallback_direct.saturating_add(1);
            }
            Some(DegradedWindow::Loss) => {
                self.degraded_loss_direct = self.degraded_loss_direct.saturating_add(1);
            }
            Some(DegradedWindow::Watchdog) => {
                self.watchdog_unsealed = self.watchdog_unsealed.saturating_add(1);
            }
            None => return false,
        }
        true
    }

    /// Seal quanta refused for correlation (multi-call seals H9 does
    /// not batch, exact-match failure, repeated seals, or
    /// settled-but-never-staged).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn correlation_refusals(&self) -> u64 {
        self.correlation_refusals
    }

    /// Currently staged (unsettled) payloads.
    pub(crate) fn staged_len(&self) -> usize {
        self.staged.len()
    }

    /// Ledger releases pended for the next ledger contact.
    #[cfg(test)]
    pub(crate) fn pending_releases_for_test(&self) -> usize {
        self.pending_releases.len()
    }

    /// Test-only bump of the staged-queue read counter: one per
    /// budgeted-disposal peek/pop, at the actual access.
    #[cfg(test)]
    pub(super) fn bump_feed_read_for_test(&self) {
        self.test_feed_reads.set(self.test_feed_reads.get() + 1);
    }

    /// Test-only read of the staged-queue read counter.
    #[cfg(test)]
    pub(crate) fn test_feed_reads_for_test(&self) -> usize {
        self.test_feed_reads.get()
    }

    /// Test-only reset of the staged-queue read counter.
    #[cfg(test)]
    pub(crate) fn reset_test_feed_reads_for_test(&self) {
        self.test_feed_reads.set(0);
    }

    /// Charge-then-peek the staged head for budgeted disposal: grants
    /// one unit before reading. `Yield` returns WITHOUT reading when
    /// the credit is exhausted (caller yields); `Empty` reports an
    /// empty queue (the lookup still consumed its unit); `Head`
    /// retains the head's facts for classification (cloned: the head
    /// stays staged until its work commits).
    pub(crate) fn peek_head_charged(
        &self,
        gate: &mut crate::semantics_objects::journal::LeafBudget,
    ) -> StagedPeek {
        if !gate.try_charge() {
            return StagedPeek::Yield;
        }
        #[cfg(test)]
        self.bump_feed_read_for_test();
        match self.staged.front() {
            None => StagedPeek::Empty,
            Some(head) => StagedPeek::Head {
                position: head.position,
                native: head.resource_native,
                facts: head.facts.clone(),
                origin: head.origin.clone(),
            },
        }
    }

    /// Charge-then-pop the staged head for budgeted disposal: grants
    /// one unit before reading. Returns `None` WITHOUT popping when
    /// the credit is exhausted (caller yields with the head retained).
    /// A popped head is disposed history: the frontier moves past it.
    pub(crate) fn pop_head_charged(
        &mut self,
        expected: u64,
        gate: &mut crate::semantics_objects::journal::LeafBudget,
    ) -> Option<PoppedHead> {
        if !gate.try_charge() {
            return None;
        }
        #[cfg(test)]
        self.bump_feed_read_for_test();
        let head = self.staged.take_unproved().expect("pending head retained");
        assert_eq!(
            head.position, expected,
            "the disposal holds its head across credits"
        );
        self.frontier = self.frontier.max(head.position);
        self.history_disposed = self.history_disposed.saturating_add(1);
        Some(PoppedHead {
            facts: head.facts,
            origin: head.origin,
        })
    }

    /// Read the original retained membership, without copying its payload or
    /// changing replay state. Admission positions strictly increase on stage.
    pub(crate) fn staged_resource(
        &self,
        position: u64,
    ) -> Option<&crate::semantics_objects::journal::StagedResourceOrigin> {
        let mut lower = 0;
        let mut upper = self.staged.len();
        while lower < upper {
            let middle = lower + (upper - lower) / 2;
            let head = self.staged.get(middle)?;
            match head.position.cmp(&position) {
                std::cmp::Ordering::Less => lower = middle + 1,
                std::cmp::Ordering::Greater => upper = middle,
                std::cmp::Ordering::Equal => return head.resource_origin.as_ref(),
            }
        }
        None
    }

    pub(crate) fn staged_head_original(&self) -> Option<(u64, Option<(u64, u64)>)> {
        self.staged
            .front()
            .map(|head| (head.position, head.original_invocation))
    }

    /// Test-only charged bytes of the staged head, if any: lets a
    /// shared-pool twin prove the freed H9 room alone fits the
    /// association, so only lease retention can refuse the mint.
    #[cfg(test)]
    pub(crate) fn staged_head_charged_bytes_for_test(&self) -> Option<u64> {
        self.staged.front().map(|head| head.charged_bytes())
    }

    /// Count one attributed stop-loss disposal outside the shared
    /// tail (N1: paired with the cursor's `disposed`++).
    pub(crate) fn bump_history_disposed(&mut self) {
        self.history_disposed = self.history_disposed.saturating_add(1);
    }

    /// Tests-only native-less head: clear the staged head invocation.
    #[cfg(test)]
    pub(crate) fn clear_staged_head_invocation_for_test(&mut self) -> bool {
        let Some(head) = self.staged.front_mut() else {
            return false;
        };
        head.original_invocation = None;
        true
    }

    /// Borrow the existing FIFO by index during one continuation preflight;
    /// no copied queue or scalar admission can create this native identity.
    pub(crate) fn staged_original_at(&self, index: usize) -> Option<(u64, (u64, u64))> {
        let original = self.staged.get(index)?;
        Some((original.position, original.original_invocation?))
    }

    /// Whether real loss ended this feed's object authority.
    pub(crate) fn degraded_loss(&self) -> bool {
        self.degraded_loss
    }

    /// Whether proof-only refusal fell back to S1Only.
    pub(crate) fn fell_back(&self) -> bool {
        self.fell_back
    }

    /// A seal waits until a call that is running has returned.
    pub(crate) fn note_running_call(&mut self) {
        self.waits_for_running_call = true;
    }

    /// Whether calls since the last delivered seal have no key because one
    /// of the program's calls was running at every attempt.
    pub(crate) fn waits_for_running_call(&self) -> bool {
        self.waits_for_running_call
    }

    /// Stage one H3-admitted payload in admission order. Positions
    /// must strictly exceed both the consumed frontier and the staged
    /// tail: H0 tokens are unique per admission, so anything else is
    /// a forbidden replay or a caller-ordering bug. Only H8-modelable
    /// calls stage: anything the frozen endpoint table leaves
    /// negative-only or irrelevant (async completions, encapsulate,
    /// info calls) can never settle — ingesting one would taint the
    /// image — so the driver reduces those S1Only-direct instead. The
    /// payload's ticket and duplicate bytes charge to the shared H8
    /// ledger before the entry lands (refused staging never holds a
    /// ticket); replay, fallback and loss disposal release.
    #[cfg_attr(not(test), allow(dead_code))] // Staged Joint path: exercised by the key-operation tests; production still reduces S1Only.
    pub(crate) fn stage(
        &mut self,
        facts: SemanticCall,
        origin: EffectOrigin,
        position: u64,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
    ) -> Result<(), StagingRefusal> {
        self.stage_inner(facts, origin, position, None, None, ledger)
    }

    #[allow(clippy::too_many_arguments)] // Opaque resource provenance accompanies the existing admitted payload.
    pub(crate) fn stage_collected(
        &mut self,
        facts: SemanticCall,
        origin: EffectOrigin,
        position: u64,
        native: crate::attach::capture::NativeDomainId,
        resource: Option<crate::semantics_objects::journal::joint_driver::JointResourceOrigin>,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
    ) -> Result<(), StagingRefusal> {
        self.stage_inner(facts, origin, position, Some(native), resource, ledger)
    }

    #[allow(clippy::too_many_arguments)] // Marked legacy fixtures and the collected path share all replay checks.
    pub(super) fn stage_inner(
        &mut self,
        facts: SemanticCall,
        origin: EffectOrigin,
        position: u64,
        native: Option<crate::attach::capture::NativeDomainId>,
        resource: Option<crate::semantics_objects::journal::joint_driver::JointResourceOrigin>,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
    ) -> Result<(), StagingRefusal> {
        // Ledger contact flushes pended releases first (C4).
        self.flush_pending_releases(ledger);
        if self.mode != FeedMode::Joint {
            return Err(StagingRefusal::NotJoint);
        }
        let class = crate::kinds::function_id(&facts.function)
            .and_then(crate::semantics_objects::journal::endpoint_class);
        let sealable =
            class == Some(crate::semantics_objects::journal::EndpointClass::ModeledAffecting);
        if !sealable {
            // Affecting shapes we cannot seal count as not
            // attributed; proved-irrelevant calls are not key
            // operations and count nothing.
            if class != Some(crate::semantics_objects::journal::EndpointClass::ProvedIrrelevant) {
                self.unsealable_direct = self.unsealable_direct.saturating_add(1);
            }
            return Err(StagingRefusal::Unsealable);
        }
        if position <= self.frontier
            || self
                .staged
                .back()
                .is_some_and(|tail| position <= tail.position)
        {
            return Err(StagingRefusal::ReplayRefused);
        }
        if self.staged.len() >= JOINT_STAGING_CAPACITY {
            return Err(StagingRefusal::Full);
        }
        let mut staged = StagedCall {
            facts,
            origin,
            position,
            resource_native: native,
            resource_origin: None,
            original_invocation: resource.as_ref().map(|origin| origin.invocation()),
        };
        let charged = match native {
            Some(native) => ledger
                .charge_collected(native, position, staged.charged_bytes(), resource.as_ref())
                .map(Some),
            None => ledger
                .charge(position, staged.charged_bytes())
                .map(|_| None),
        };
        staged.resource_origin = charged.map_err(|refusal| {
            use crate::semantics_objects::journal::LedgerRefusal::*;
            match refusal {
                Full => StagingRefusal::Full,
                ReplayRefused => StagingRefusal::ReplayRefused,
            }
        })?;
        self.staged.push_back(staged);
        Ok(())
    }

    /// Replay one exact-matched staged head through the edge with
    /// the reducer teed. `internal` seal evidence is recomputed from
    /// this head's effect span on every call (never threaded through
    /// from the caller), so the single and batch tee sites cannot
    /// route the same span differently. Returns `(replayed,
    /// refused)`: on H3 resource refusal (N14) the live S1 is
    /// invalidated with terminals teed (opens close as Unknown, like
    /// S1Only exhaustion) and the head counts as disposed history
    /// (its claim was already consumed above).
    #[allow(clippy::too_many_arguments)] // One replay needs the exact head, span, reducer, sink and ledgers.
    pub(crate) fn replay_staged_head<S: OperationSink>(
        &mut self,
        reducer: &mut EdgeSemantics,
        facts: &SemanticCall,
        origin: &EffectOrigin,
        source: Option<&crate::semantics_objects::journal::StagedResourceOrigin>,
        receipts: &[KeyReceipt],
        effects: &[ObjectEffect],
        call: &SealedCall,
        keyuse: &mut KeyUseReducer,
        instance: RegistryInstanceId,
        sink: &mut S,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
        fallback: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) -> (bool, u64) {
        let completion = KeyUseReducer::completion_evidence_for_effects(effects, call);
        let internal = KeyUseReducer::is_same_thread_nested(effects, call);
        let mut tee = KeyUseTee {
            outer: sink,
            keyuse,
            instance,
            shared: Some(ledger),
            fallback,
            source,
        };
        match reducer.observe_joint_with_resources(
            facts,
            origin,
            receipts,
            &completion,
            internal,
            &mut tee,
        ) {
            Ok(refused) => {
                self.reduced = self.reduced.saturating_add(1);
                (true, refused)
            }
            Err(_) => {
                reducer.invalidate_with_effects(&mut tee);
                self.history_disposed = self.history_disposed.saturating_add(1);
                (false, 0)
            }
        }
    }
}
