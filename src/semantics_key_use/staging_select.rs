//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_key_use.rs

use super::*;

impl JointStaging {
    /// Select S1Only at registration: no receipt, no staging, no
    /// bootstrap-wait queue. Permanent once the instance has returned
    /// a call; an untouched feed may still select Joint once
    /// ([`Self::upgrade_to_joint`]).
    pub(crate) fn select_s1_only() -> Self {
        Self {
            mode: FeedMode::S1Only,
            selected_receipt: None,
            staged: WaitingCalls::default(),
            frontier: 0,
            redeemed: 0,
            reduced: 0,
            history_disposed: 0,
            history_disposed_baseline: 0,
            unproved: 0,
            unfenced_end: false,
            fallback_replayed: 0,
            unsealable_direct: 0,
            pre_attach_direct: 0,
            degraded_fallback_direct: 0,
            degraded_loss_direct: 0,
            degraded_window: None,
            watchdog_unsealed: 0,
            watchdog_tripped: false,
            correlation_refusals: 0,
            degraded_loss: false,
            fell_back: false,
            segment_resumable: false,
            segment_fence: None,
            resume_deferral_disclosed: None,
            pending_releases: Vec::new(),
            #[cfg(test)]
            test_feed_reads: std::cell::Cell::new(0),
            start_not_before_capture: false,
            reseeded_segment: false,
            reseeded_stuck_streak: 0,
            reseeded_last_stuck_ns: 0,
            reseeded_cooldown: 0,
            fresh_reseed_barred: false,
            backlog_head_position: None,
            backlog_head_stuck_passes: 0,
        }
    }

    /// Select Joint at registration: only with the current H8
    /// birth/closure receipt already present. Without it, S1Only
    /// immediately — never a bootstrap-wait queue. A pristine
    /// never-Joint feed may still upgrade once on a retry birth's
    /// valid receipt ([`Self::upgrade_to_joint`]); refused, fallen
    /// back, degraded and tripped feeds never do. The receipt
    /// evidences selection only; every seal still verifies birth
    /// independently.
    pub(crate) fn select_joint(receipt: Option<&BootstrapReceipt>) -> Self {
        let mut staging = Self::select_s1_only();
        if let Some(receipt) = receipt {
            staging.mode = FeedMode::Joint;
            staging.selected_receipt = Some(*receipt);
        }
        staging
    }

    /// Test-only Joint feed without a selection receipt: the disposal
    /// twins' feed shape for registry-seam tests outside this module
    /// (disposal drains staged heads without consulting receipts).
    #[cfg(test)]
    pub(crate) fn select_joint_for_test() -> Self {
        let mut staging = Self::select_s1_only();
        staging.mode = FeedMode::Joint;
        staging
    }

    /// The registry says the caller is not known to predate the capture.
    pub(crate) fn note_start_not_before_capture(&mut self) {
        self.start_not_before_capture = true;
    }

    /// The calls without a birth, split by reason: (started before
    /// attach, not in key tracking).
    pub(crate) fn direct_without_birth(&self) -> (u64, u64) {
        if self.start_not_before_capture {
            (0, self.pre_attach_direct)
        } else {
            (self.pre_attach_direct, 0)
        }
    }

    /// The original selection remains retained even after a feed degrades.
    /// A later broad loss may still invalidate this incarnation's history.
    pub(crate) fn selected_receipt(&self) -> Option<&BootstrapReceipt> {
        self.selected_receipt.as_ref()
    }

    pub(crate) fn accepts_seal(&self, seal: &SealSuccess) -> bool {
        self.selected_receipt.as_ref().map(BootstrapReceipt::domain) == Some(seal.prefix.domain())
    }

    pub(crate) fn accepts_failure(&self, failure: &SealFailure) -> bool {
        self.selected_receipt
            .as_ref()
            .is_some_and(|receipt| failure.affects_domain(receipt.domain()))
    }

    pub(crate) fn mode(&self) -> FeedMode {
        self.mode
    }

    /// Calls passed without a key since the last look, for their named gap.
    pub(crate) fn take_unproved(&mut self) -> u64 {
        std::mem::take(&mut self.unproved)
    }

    /// Consumed-H0-position frontier for replay tests.
    #[cfg(test)]
    pub(crate) fn frontier_for_test(&self) -> u64 {
        self.frontier
    }

    /// Stuck-bar flag for bar tests.
    #[cfg(test)]
    pub(crate) fn fresh_reseed_barred_for_test(&self) -> bool {
        self.fresh_reseed_barred
    }

    /// Recorded void fence for fence tests.
    #[cfg(test)]
    pub(crate) fn segment_fence_for_test(&self) -> Option<u64> {
        self.segment_fence
    }

    /// Record a void fence for re-arm tests (running maximum, like
    /// frame delivery does for a later void on a degraded feed).
    #[cfg(test)]
    pub(crate) fn record_fence_for_test(&mut self, fence: Option<u64>) {
        self.record_fence(fence);
    }

    /// Pose a feed mode for tests. Production flows never stage onto
    /// an S1Only feed ("S1Only never owns a staged suffix"), so the
    /// reseed twin poses Joint to stage a remainder, then poses
    /// S1Only back to pin the drained-staging arm alone.
    #[cfg(test)]
    pub(crate) fn pose_mode_for_test(&mut self, mode: FeedMode) {
        self.mode = mode;
    }

    /// Re-enter Joint at a clean point after a fallback or loss
    /// ended the previous segment. Only a feed that was selected
    /// Joint at registration (retained receipt), actually left it,
    /// and holds no staged remainder may resume — and never onto a
    /// receipt cut below the recorded segment fence (see
    /// [`Self::receipt_below_recorded_fence`]). A clean resume clears
    /// the loss/fallback latches and baselines disposed history:
    /// current tracking is healthy again, so the reason clears, while
    /// the retained counters keep counting the closed segment beside
    /// it. Returns whether the mode changed.
    pub(crate) fn resume_joint(&mut self) -> bool {
        if self.mode == FeedMode::S1Only
            && !self.watchdog_tripped
            && self.selected_receipt.is_some()
            && self.segment_resumable
            && self.staged.is_empty()
            && !self.receipt_below_recorded_fence()
        {
            self.mode = FeedMode::Joint;
            self.segment_resumable = false;
            self.segment_fence = None;
            self.resume_deferral_disclosed = None;
            self.degraded_window = None;
            self.degraded_loss = false;
            self.fell_back = false;
            self.history_disposed_baseline = self.history_disposed;
            true
        } else {
            false
        }
    }

    /// Whether the retained receipt cuts below the recorded segment
    /// fence: such a receipt can never seal again (the seal and
    /// attestation checks refuse it), so resuming onto it would only
    /// end the next segment as `BootstrapMismatch`. Only a fresh
    /// receipt at or above the fence (re-selection) resumes.
    pub(super) fn receipt_below_recorded_fence(&self) -> bool {
        self.selected_receipt.as_ref().is_some_and(|receipt| {
            self.segment_fence
                .is_some_and(|fence| receipt.birth_cut() < fence)
        })
    }

    /// Take the below-fence deferral for disclosure (I2): true once per
    /// recorded fence while the retained receipt cuts below it, so the
    /// Task-1→3 interim (a voided but resumable feed that can only wait
    /// for re-selection) names one counted per-feed reason instead of
    /// refusing silently. Only a resumable segment defers — a
    /// never-resumable ending already names its own seal gap, and
    /// calling its refusal "deferred" would promise a re-selection
    /// that cannot land before Task 3. A new void re-arms it; a clean
    /// resume clears it.
    pub(crate) fn take_below_fence_deferral(&mut self) -> bool {
        if self.segment_resumable
            && self.receipt_below_recorded_fence()
            && self.resume_deferral_disclosed != self.segment_fence
        {
            self.resume_deferral_disclosed = self.segment_fence;
            true
        } else {
            false
        }
    }

    /// Whether a later birth may still select Joint for this feed: it
    /// was registered S1Only only because its sighting pass carried no
    /// birth, and nothing has touched it since (no selection, segment,
    /// fallback, loss or trip history, nothing staged, nothing
    /// reduced, no pre-birth direct call). The registry also requires
    /// that the instance never returned a call.
    pub(crate) fn upgrade_eligible(&self) -> bool {
        self.upgrade_block().is_none()
    }

    /// Why a late Joint selection is refused (`None`: eligible), as a
    /// gap reason: calls the feed already carried, or its own
    /// fallback, loss or trip history.
    pub(crate) fn upgrade_block(&self) -> Option<&'static str> {
        if self.mode != FeedMode::S1Only || self.selected_receipt.is_some() {
            Some("joint_birth_feed_selected")
        } else if !self.staged.is_empty() || self.reduced != 0 || self.pre_attach_direct != 0 {
            Some("joint_birth_after_calls")
        } else if self.fell_back || self.degraded_loss || self.watchdog_tripped {
            Some("joint_birth_feed_degraded")
        } else {
            None
        }
    }

    /// Select Joint late for an untouched S1Only feed, exactly as
    /// [`Self::select_joint`] would have at registration: the replay
    /// frontier is left alone (it counts H0 positions; a birth cut
    /// counts journal consumption and is verified by every seal).
    /// There is no pre-birth call to fence: the feed never saw one.
    /// One-shot: the retained receipt makes a second upgrade refuse.
    /// Returns whether the mode changed.
    pub(crate) fn upgrade_to_joint(
        &mut self,
        receipt: &crate::semantics_objects::journal::BootstrapReceipt,
    ) -> bool {
        if !self.upgrade_eligible() {
            return false;
        }
        self.mode = FeedMode::Joint;
        self.selected_receipt = Some(*receipt);
        true
    }

    /// Whether this degraded feed may reseed onto a fresh receipt: it
    /// ended a Joint segment (fallback or loss, fenced or not), still
    /// holds its old receipt, drained its staging, never tripped the
    /// watchdog, and serves no stuck-degrade cooldown. The fresh
    /// receipt itself (same incarnation, cut above the old cut and
    /// at/above the recorded fence) is checked at
    /// [`Self::reselect_joint`]; this gate needs no receipt.
    pub(crate) fn reseed_eligible(&self) -> bool {
        self.mode == FeedMode::S1Only
            && self.selected_receipt.is_some()
            && self.degraded_window.is_some()
            && self.staged.is_empty()
            && !self.watchdog_tripped
            && self.reseeded_cooldown == 0
    }

    /// Whether this fallback-doomed feed awaits a mint although its
    /// staging never drained: S1Only with its ended receipt, a
    /// non-resumable fallback window, no watchdog trip, no cooldown,
    /// no stuck bar — [`Self::reseed_eligible`] minus drained
    /// staging. Seals never cover a receiptless feed, so its staging
    /// cannot drain by sealing; without this arm the reseed queue,
    /// the doom probe and the reserve bypass all strand it once the
    /// fence backlog refills, and offers stop with no recovery (the
    /// joint wedge). Barred feeds wait for their void/health lift,
    /// not offers, so they never qualify here. The reseed that
    /// follows disposes the staged backlog first, counted under the
    /// segment's reason (see [`Self::dispose_doomed_staged_for_reseed`]).
    pub(crate) fn reseed_doomed_awaiting(&self) -> bool {
        self.mode == FeedMode::S1Only
            && self.selected_receipt.is_some()
            && matches!(self.degraded_window, Some(DegradedWindow::Fallback))
            && !self.segment_resumable
            && !self.staged.is_empty()
            && !self.watchdog_tripped
            && self.reseeded_cooldown == 0
            && !self.fresh_reseed_barred
    }

    /// Dispose every staged call of a doomed-awaiting feed as S1-direct
    /// under its segment's reason, ahead of the reseed about to
    /// install: the fallback-doomed segment will never seal them (no
    /// receipt, no coverage), and the reseed must not inherit them.
    /// Mirrors the watchdog trip's disposal (pop all, release each
    /// ledger charge, advance the frontier, count each once) but
    /// counts under the segment's degraded reason (fallback-direct)
    /// instead of the watchdog, and latches nothing: the feed
    /// reseeds immediately after. Returns the disposed count.
    pub(crate) fn dispose_doomed_staged_for_reseed(&mut self) -> u64 {
        let mut disposed = 0u64;
        while let Some(head) = self.staged.take_unproved() {
            let bytes = head.charged_bytes();
            let (position, native) = (head.position, head.resource_native);
            let function = head.facts.function.clone();
            drop(head);
            self.release_or_pend(None, position, bytes, native);
            self.frontier = self.frontier.max(position);
            self.note_direct_reduction(&function);
            disposed = disposed.saturating_add(1);
        }
        disposed
    }

    /// Note one stuck pass on a reseeded segment (the commit lane
    /// re-armed with this feed's staged calls unsettled): streaks
    /// within [`RESEED_STUCK_STREAK_GAP_NS`] chain, longer gaps
    /// restart at one. At [`RESEED_STUCK_DEGRADE_STREAK`] the
    /// segment degrades to S1 (loss, non-resumable: its proof made
    /// no progress) with a [`RESEED_COOLDOWN_PASSES`]-quantum
    /// cooldown, and the caller names the degrade. Pristine feeds
    /// never take part. Returns whether this note degraded.
    pub(crate) fn note_reseeded_stuck_pass(&mut self, now_ns: u64) -> bool {
        if !self.reseeded_segment {
            return false;
        }
        if self.reseeded_stuck_streak > 0 && now_ns == self.reseeded_last_stuck_ns {
            return false;
        }
        if now_ns.saturating_sub(self.reseeded_last_stuck_ns) <= RESEED_STUCK_STREAK_GAP_NS {
            self.reseeded_stuck_streak = self.reseeded_stuck_streak.saturating_add(1);
        } else {
            self.reseeded_stuck_streak = 1;
        }
        self.reseeded_last_stuck_ns = now_ns;
        if self.reseeded_stuck_streak < RESEED_STUCK_DEGRADE_STREAK {
            return false;
        }
        self.close_segment(true, false, None);
        self.reseeded_cooldown = RESEED_COOLDOWN_PASSES;
        self.fresh_reseed_barred = true;
        true
    }

    /// Tick one quantum off the stuck-degrade cooldown, if any.
    pub(crate) fn tick_reseed_cooldown(&mut self) {
        self.reseeded_cooldown = self.reseeded_cooldown.saturating_sub(1);
    }

    /// Tick one Births phase of backlog-head stuck time: drained
    /// staging and a changed head reset the streak (flowing heads
    /// are progress), while the same head still staged marches
    /// toward [`BACKLOG_HEAD_STUCK_TTL_PASSES`], past which the
    /// registry expires it with a named gap — but only while
    /// every birth arm stands closed (see
    /// [`crate::discovery::caller_registry::CallerRegistry::tick_reseed_cooldowns`]).
    pub(crate) fn tick_backlog_stuck(&mut self) {
        match self.staged.front().map(|head| head.position) {
            None => {
                self.backlog_head_position = None;
                self.backlog_head_stuck_passes = 0;
            }
            Some(position) if Some(position) != self.backlog_head_position => {
                self.backlog_head_position = Some(position);
                self.backlog_head_stuck_passes = 0;
            }
            _ => {
                self.backlog_head_stuck_passes = self.backlog_head_stuck_passes.saturating_add(1);
            }
        }
    }

    /// Consecutive Births phases the current staged head sat
    /// unconsumed (see [`Self::tick_backlog_stuck`]).
    pub(crate) fn backlog_head_stuck(&self) -> u32 {
        self.backlog_head_stuck_passes
    }

    /// Expire one stale backlog head past its TTL: pop it
    /// history-only (never reduced, never replayed — mirrors the
    /// watchdog trip's disposal), advance the frontier past it,
    /// and count it as disposed history. Returns the head's
    /// position and stuck age for the named gap row, or `None`
    /// when the head is still within its TTL (or staging
    /// drained). The next head inherits a fresh TTL: the tick's
    /// change detection resets the streak on the new position.
    pub(crate) fn take_expired_backlog_head(&mut self) -> Option<(u64, u32)> {
        if self.backlog_head_stuck_passes <= BACKLOG_HEAD_STUCK_TTL_PASSES {
            return None;
        }
        let head = self.staged.take_unproved()?;
        let (position, bytes, native) = (head.position, head.charged_bytes(), head.resource_native);
        drop(head);
        self.release_or_pend(None, position, bytes, native);
        self.frontier = self.frontier.max(position);
        self.history_disposed = self.history_disposed.saturating_add(1);
        Some((position, self.backlog_head_stuck_passes))
    }

    /// Lift the stuck bar on fresh proof of health, without waiting for
    /// a void (owner rule: recover from fresh proof and continue): once
    /// the stuck-degrade cooldown is served and the session has
    /// published a full health window since its last stuck-session
    /// abandon, the audits that proved stuck have since proved
    /// auditable again, so a fresh incarnation may reseed. Live, a feed
    /// stuck-degraded after a busy-host void stayed barred for the rest
    /// of the run (no later void reached the S1Only feed) and refused
    /// every later fresh birth as stuck-barred. The duty bound is unchanged: each stuck
    /// episode still costs at most [`RESEED_STUCK_DEGRADE_STREAK`]
    /// passes plus a [`RESEED_COOLDOWN_PASSES`]-quantum cooldown, and the
    /// health gate keeps every reseed out of an unhealthy window.
    /// Returns whether this call lifted the bar.
    pub(crate) fn lift_settled_stuck_bar(&mut self, session_healthy: bool) -> bool {
        if self.fresh_reseed_barred && self.reseeded_cooldown == 0 && session_healthy {
            self.fresh_reseed_barred = false;
            true
        } else {
            false
        }
    }

    /// Whether a Births-phase tick could change this feed: a live
    /// cooldown to serve, a stuck bar to lift (kept queued even
    /// while the session is unhealthy, so the flip healthy lifts
    /// it with no re-queue hook), staged heads to track, or
    /// backlog-track residue to clear. When false the whole
    /// per-feed tick body (both tick fns, the bar lift and the
    /// backlog-head backstop) is a proven no-op: the cooldown
    /// saturates at zero, the lift's gate is closed, the
    /// backlog tracker rewrites its cleared state, and the
    /// backstop's stuck age reads zero. The registry's tick
    /// drain consults this instead of scanning: kindling
    /// transitions queue the feed, each pass drains at most
    /// 64 queued feeds, and a tick that proves boring drops the
    /// feed until the next kindling.
    /// (`reseeded_stuck_streak` is transition-maintained — no
    /// tick fn reads or writes it — so it is not a leg here.)
    pub(crate) fn needs_tick(&self) -> bool {
        self.reseeded_cooldown > 0
            || self.fresh_reseed_barred
            || !self.staged.is_empty()
            || self.backlog_head_stuck_passes > 0
            || self.backlog_head_position.is_some()
    }

    /// Reseed a voided feed onto a fresh birth receipt at or above its
    /// recorded fence (Task 3 re-selection): the old below-fence receipt
    /// never resumes, but a fresh receipt for the same incarnation with
    /// a strictly newer cut starts a new Joint segment. A fresh
    /// incarnation's domain reseeds too when its proof supersedes the
    /// old proof (same binding, strictly newer incarnation): the
    /// adapter minted it only because the old incarnation is dead and
    /// void-fenced, and its birth was attested at/above the fence. A
    /// sibling instance's receipt never reseeds (another router or
    /// caller names another feed). Only a feed that ended a segment
    /// (fallback or loss), drained its staging, and never tripped may
    /// reseed — and never onto a foreign receipt (wrong-key), a cut
    /// at/below the old cut (no progress), or a cut below the recorded
    /// fence (would certify voided history). A proof-destroyed segment
    /// (fallback plus non-resumable) never reseeds onto the same proof:
    /// its seals would fall back forever, so the armed segment could
    /// never audit and would stage into a stuck session until the lane
    /// stops; loss endings (even fault-epoch loss, whose fresh receipt
    /// carries the new epoch) and transient ordered fallbacks still
    /// reseed, as does any superseding fresh incarnation. A clean
    /// reseed clears the loss/fallback latches and baselines disposed
    /// history like [`Self::resume_joint`]: the closed segment stays
    /// counted, new disposal latches again. Returns whether the mode
    /// changed.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn reselect_joint(
        &mut self,
        receipt: &crate::semantics_objects::journal::BootstrapReceipt,
    ) -> bool {
        self.try_reselect_joint(receipt).is_ok()
    }

    /// [`Self::reselect_joint`] with the refusal cause for gap naming.
    /// Whether the drain would refuse a reseed onto this feed as
    /// segment-unresumable for a birth carrying this proof: a
    /// fallback-closed proof-destroyed segment with the same domain
    /// lineage. The birth association consults this before native
    /// consume so drain-doomed births refuse early instead of
    /// installing grants and retaining witnesses no staging can ever
    /// consume. Mirrors [`Self::try_reselect_joint`]'s segment gate
    /// exactly (same inputs, same verdict): superseding
    /// incarnations, foreign lineages, loss-closed or resumable
    /// segments, feeds without a selected receipt, and feeds that
    /// are not reseedable yet all proceed to the drain's own
    /// decision — except a doomed-awaiting feed (staged backlog that
    /// seals never cover): it probes doomed so the birth refuses
    /// early and named instead of installing a grant no staging can
    /// ever consume. Read-only: the drain still decides.
    pub(crate) fn reselect_segment_doomed(
        &self,
        new_proof: &crate::semantics_objects::journal::JournalDomainProof,
    ) -> bool {
        let Some(old) = self.selected_receipt.as_ref() else {
            return false;
        };
        if !self.reseed_eligible() && !self.reseed_doomed_awaiting() {
            return false;
        }
        if !self.history_over() {
            return false;
        }
        let same_domain = new_proof.object_domain() == old.domain();
        let superseding = !same_domain && new_proof.reseed_supersedes(&old.proof());
        same_domain && !superseding
    }

    /// Whether the reseed arm would refuse a birth carrying this proof
    /// as stuck-barred: a superseding fresh incarnation onto a feed
    /// whose audits stuck-degraded without an intervening void. The
    /// birth association consults this before native consume so
    /// barred reseeds refuse early instead of installing grants and
    /// retaining witnesses no staging can ever consume (live: 4,066
    /// installed-then-barred reseeds filled the witness table and
    /// stopped the lane on provider storage). Mirrors
    /// [`Self::try_reselect_joint`]'s bar gate and its prefix
    /// (eligibility, lineage, segment doom): same-proof retries,
    /// unbarred feeds, foreign lineages and segment-doomed births
    /// all proceed to the arm's own decision. The arm's cut checks
    /// (NoProgress, BelowFence) are deliberately omitted: the birth
    /// cut is not available pre-consume, and the bar blocks the arm
    /// however stale the cut is — in that double-blocked corner the
    /// probe names the bar where the arm would name the cut, and
    /// both blockers are real. Read-only: the arm still decides.
    pub(crate) fn reseed_stuck_barred(
        &self,
        new_proof: &crate::semantics_objects::journal::JournalDomainProof,
    ) -> bool {
        let Some(old) = self.selected_receipt.as_ref() else {
            return false;
        };
        if !self.reseed_eligible() {
            return false;
        }
        let same_domain = new_proof.object_domain() == old.domain();
        let superseding = !same_domain && new_proof.reseed_supersedes(&old.proof());
        if !same_domain && !superseding {
            return false;
        }
        if !superseding && self.history_over() {
            return false;
        }
        superseding && self.fresh_reseed_barred
    }

    /// Test-only fenced void-ending pose: the end state a fenced
    /// void delivery leaves (S1Only with the retained receipt, a
    /// recorded fence, no trip, no cooldown), via the production
    /// close. The reseed queue and Joint count move at the registry
    /// pose beside this one.
    #[cfg(test)]
    pub(crate) fn pose_void_ended_for_test(&mut self, fence: u64) {
        self.close_segment(true, false, Some(fence));
    }

    /// Tests-only fallback segment pose: the association's
    /// drain-doom integration test dooms a feed directly (driving a
    /// real seal-failure doom needs machine choreography). Replicates
    /// a fallback close: S1Only with the ended receipt kept.
    pub(crate) fn pose_fallback_segment_for_test(
        &mut self,
        resumable: bool,
        receipt: crate::semantics_objects::journal::BootstrapReceipt,
    ) {
        self.mode = FeedMode::S1Only;
        self.selected_receipt = Some(receipt);
        self.degraded_window = Some(DegradedWindow::Fallback);
        self.segment_resumable = resumable;
        self.reseeded_segment = false;
        self.reseeded_stuck_streak = 0;
    }

    /// Tests-only stuck-bar pose: the association's stuck-bar pressure
    /// cell bars a feed directly (driving four stuck passes needs a
    /// reseeded segment the two-quantum fixture never builds). Mirrors
    /// the stuck-degrade outcome: fresh reseeds barred until a void or
    /// a served cooldown in a healthy session lifts it.
    #[cfg(test)]
    pub(crate) fn pose_stuck_bar_for_test(&mut self) {
        self.fresh_reseed_barred = true;
    }

    /// Tests-only staged-head pose: push one head seals never
    /// consume, for the stuck-backlog backstop twins (driving a
    /// real seal stall needs machine choreography). No ledger
    /// charge (the pose never stages through the ledger);
    /// disposal pends the release like a ledger-less fallback.
    #[cfg(test)]
    pub(crate) fn push_staged_head_for_test(
        &mut self,
        facts: crate::semantics_edge::SemanticCall,
        origin: crate::semantics_edge::EffectOrigin,
        position: u64,
    ) {
        self.staged.push_back(StagedCall {
            facts,
            origin,
            position,
            resource_native: None,
            resource_origin: None,
            original_invocation: None,
        });
    }

    /// Why [`Self::try_reselect_joint`] would refuse this receipt
    /// (`None`: it would reseed), without changing the feed. The staging
    /// predicate asks it so an original staged in the reseed's own pass
    /// is never disposed as an S1-only subject of the key the reseed is
    /// about to seal. A doomed-awaiting feed answers past its staged
    /// backlog: the reseed disposes it first (counted under the
    /// segment's reason), so staging alone never blocks the decision.
    pub(crate) fn reselect_refusal(
        &self,
        receipt: &crate::semantics_objects::journal::BootstrapReceipt,
    ) -> Option<ReselectRefusal> {
        let Some(old) = self.selected_receipt.as_ref() else {
            return Some(ReselectRefusal::NoSegment);
        };
        let same_domain = receipt.domain() == old.domain();
        let superseding = !same_domain && receipt.proof().reseed_supersedes(&old.proof());
        // The stuck bar names itself before any staging gate: a barred
        // feed waits for its void/health lift, and staging (present or
        // not) is not the blocker.
        if superseding && self.fresh_reseed_barred {
            return Some(ReselectRefusal::StuckBarred);
        }
        if !self.reseed_eligible() && !self.reseed_doomed_awaiting() {
            return Some(ReselectRefusal::NoSegment);
        }
        if !same_domain && !superseding {
            return Some(ReselectRefusal::ForeignReceipt);
        }
        if !superseding && self.history_over() {
            return Some(ReselectRefusal::SegmentUnresumable);
        }
        if receipt.birth_cut() <= old.birth_cut() {
            return Some(ReselectRefusal::NoProgress);
        }
        if self
            .segment_fence
            .is_some_and(|fence| receipt.birth_cut() < fence)
        {
            return Some(ReselectRefusal::BelowFence);
        }
        None
    }

    pub(crate) fn try_reselect_joint(
        &mut self,
        receipt: &crate::semantics_objects::journal::BootstrapReceipt,
    ) -> Result<(), ReselectRefusal> {
        if let Some(refusal) = self.reselect_refusal(receipt) {
            return Err(refusal);
        }
        // A doomed-awaiting reseed inherits no backlog: dispose the
        // staged calls the dead segment never sealed first, counted
        // under the segment's reason, so the fresh segment starts
        // clean and no call is lost silently.
        if self.reseed_doomed_awaiting() {
            self.dispose_doomed_staged_for_reseed();
        }
        self.staged.begin_history();
        self.unfenced_end = false;
        self.mode = FeedMode::Joint;
        self.selected_receipt = Some(*receipt);
        self.segment_resumable = false;
        self.segment_fence = None;
        self.resume_deferral_disclosed = None;
        self.degraded_window = None;
        self.degraded_loss = false;
        self.fell_back = false;
        self.history_disposed_baseline = self.history_disposed;
        self.reseeded_segment = true;
        self.reseeded_stuck_streak = 0;
        Ok(())
    }
}
