//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/semantics/joint/machine.rs

use super::*;

impl LiveJointMachine {
    /// The latched shapes a running re-arm admits: an `Unavailable`
    /// refusal at the audit step or while staging, outside any Finish
    /// and without a finish no-progress trip — at Audited with the
    /// retained frame still held, at Auditing (the audit refused
    /// before it ran, holding the ingested quantum and its untaken
    /// H3 disposition), or at Staging (the same ingested quantum
    /// plus the prepared batch mid-staging). A running audit trip
    /// admits too: the stuck frame is abandoned with counted named
    /// gaps and the lane re-arms for new frames (owner
    /// partial-not-stop), bounded by the re-arm rate window like any
    /// other interruption. The re-arm disposes exactly that custody
    /// in full (the frame through
    /// `abandon_unfinished_joint_publication`, which also drains a
    /// stranded prepared batch S1; the unaudited quantum by taking
    /// its H3 slot as the audit would and dropping it); every other
    /// phase keeps Raw/H8/report custody no running path may drop
    /// or replay.
    pub(super) fn running_rearm_shape(&self, reason: SemanticRefusal) -> bool {
        self.running_rearm_shape_refusal(reason).is_none()
    }

    /// The first latched-shape check a running re-arm fails, in the
    /// gate's order: `None` exactly when
    /// [`Self::running_rearm_shape`] admits.
    pub(super) fn running_rearm_shape_refusal(
        &self,
        reason: SemanticRefusal,
    ) -> Option<RunningRearmRefusal> {
        if reason != SemanticRefusal::Unavailable {
            return Some(RunningRearmRefusal::NotTransient);
        }
        if self.finish.is_some() || self.finish_original.is_some() {
            return Some(RunningRearmRefusal::FinishActive);
        }
        if self.finish_no_progress_trip.is_some() {
            return Some(RunningRearmRefusal::WatchdogTripped);
        }
        match self.phase {
            Some(Phase::Audited { frame: Some(_), .. }) => None,
            Some(Phase::Audited { .. }) => Some(RunningRearmRefusal::FrameMissing),
            Some(Phase::Auditing { .. }) => None,
            Some(Phase::Staging { .. }) => None,
            _ => Some(RunningRearmRefusal::WrongPhase),
        }
    }

    /// Re-arm a running machine past one transient refusal or running
    /// audit trip ("partial, never stop"): abandon only the refused
    /// quantum through the same named abandon the exit hold uses
    /// (which also drains a Staging latch's stranded prepared batch
    /// S1), discard exactly the feeds that staged this quantum, and
    /// record a scoped break so the next Idle collect voids the stuck
    /// session's history (named) while healthy sessions keep staged
    /// proof and re-prove above their own fences — then resume at
    /// Idle. The refused phase is never re-run and its frame never
    /// resumes. Admitted latches: Auditing, Audited with its frame,
    /// and Staging (same ingested custody as Auditing, plus the
    /// prepared batch the abandon drains). `None` admits no re-arm
    /// and changes nothing: the latch stands for the driver's hold
    /// (any other latched shape, a Finish, a finish no-progress
    /// trip, the rate bound, a lane no longer live, or a lane whose
    /// next collect cannot re-sync). A running audit trip re-arms:
    /// its stuck frame is the abandoned quantum.
    /// A frame abandon that still leaves a publication standing also
    /// returns `None`; the hold's own abandon then finds it exactly as
    /// it would have. `Some(true)` when the abandoned publication was
    /// the bound commit demand's (an applied abandon published its
    /// work; an unapplied one cancelled its registry phase but kept
    /// the staged facts, which publish one pass late), `Some(false)`
    /// otherwise (an unbound demand is kept).
    pub(crate) fn rearm_after_running_refusal(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        reason: &str,
    ) -> Option<bool> {
        let RunState::DispositionRequired(latched) = self.state else {
            return None;
        };
        // Every refusal below records its cause for the stop gap;
        // the gate order is unchanged, only named.
        if !self.rearm_eligible {
            // The latch-time shape failed, a previous attempt spent
            // the flag, or the refusal came from outside the audited
            // pass (the unlinked discovery reader stops the lane
            // without an eligibility check): the current shape still
            // fails, so it names the cause; a passing shape here is
            // that outside refusal at the audit step.
            let refusal = self
                .running_rearm_shape_refusal(latched)
                .unwrap_or(RunningRearmRefusal::Consumed);
            self.rearm_refusal = Some(refusal);
            return None;
        }
        if let Some(refusal) = self.running_rearm_shape_refusal(latched) {
            self.rearm_refusal = Some(refusal);
            return None;
        }
        // An unreadable clock fails closed: without a stamp the
        // window cannot bound, so the lane stops, named for the
        // clock — never as the spent bound, which no re-arm spent.
        let Some(now) = self.rearm_now() else {
            self.rearm_refusal = Some(RunningRearmRefusal::ClockUnread);
            return None;
        };
        self.prune_rearm_window(now);
        if self.rearm_window.iter().all(Option::is_some) {
            self.rearm_refusal = Some(RunningRearmRefusal::BoundSpent);
            return None;
        }
        if !lane.is_live()
            || lane.is_finished()
            || lane.exit_retained
            || lane.domain() != self.producers.native_domain()
        {
            self.rearm_refusal = Some(RunningRearmRefusal::LaneNotLive);
            return None;
        }
        // A lane whose next collect cannot re-sync (a stopped adapter,
        // or a spent frontier on a linked lane) stops at once: the
        // void-and-fence recovery the re-arm relies on refuses there,
        // so spending the bound on it only delays the named stop.
        if !coordinator
            .joint_capture()
            .adapter()
            .lost_quantum_can_resync(self.producers.journal_linked())
        {
            self.rearm_refusal = Some(RunningRearmRefusal::CannotResync);
            return None;
        }
        self.rearm_eligible = false;
        // Preserve the retained frame's stuck provenance before the
        // abandon consumes the frame: proven-stuck consumers (streak,
        // park or failure) narrow the discard — and the void scope
        // after it — to their feeds, so touched-but-healthy sessions
        // keep their fresh and carried work for retry. An ambiguous
        // frame (no provenance) keeps the touched-set scope.
        let proven_stuck = match self.phase.as_ref() {
            Some(Phase::Audited {
                frame: Some(frame), ..
            }) => frame.provenance_stuck_feed_ids(),
            _ => Vec::new(),
        };
        // Preserve the Staging sub-exit for the counted gap before
        // the phase resets below: only a Staging latch names its
        // cause (a stale detail from an older Staging pass must
        // never leak into another phase's re-arm).
        let staging_cause = match self.phase {
            Some(Phase::Staging { .. }) => self.staging_detail,
            _ => None,
        };
        let frame = self.take_abandoned_frame();
        coordinator.abandon_unfinished_joint_publication(lane, frame, reason.to_string());
        if coordinator.publication_pending() {
            self.rearm_refusal = Some(RunningRearmRefusal::PublicationPending);
            return None;
        }
        // An applied abandon strands staged-but-unreduced calls whose
        // history the void will fence; discard exactly the stuck
        // session's feeds (pure disposal: custody released exactly,
        // no reduction, no preservation, no replay) and count them as
        // the stuck session's named loss, so the recovery verifies
        // against exactly its own history. Provenance narrows the set
        // to proven-stuck feeds and spares touched-but-healthy ones
        // for retry; without provenance every feed that staged this
        // quantum is the stuck session. An unapplied abandon staged
        // nothing, so this discards zero there.
        let (stuck_feeds, discarded_calls, discarded_feeds) = if proven_stuck.is_empty() {
            coordinator.discard_stuck_session_staged()
        } else {
            coordinator.discard_proven_stuck_session(&proven_stuck)
        };
        // Reseeded-segment liveness: a reseed arm that stages into
        // stuck audits degrades back to S1 after a short streak
        // (with a cooldown and a counted gap) instead of spending
        // the re-arm bound until the lane stops. Pristine feeds
        // never take part.
        coordinator.note_reseeded_stuck_passes(&stuck_feeds, now);
        // A refusal at Auditing or Staging came before the audit ran:
        // the machine still holds the ingested quantum, and the
        // coordinator its untaken H3 disposition. Take that slot
        // exactly as the audit would have, so the finalizer matches
        // an Audited re-arm's dropped frame; the ingested quantum
        // drops with the phase below. Its calls stay counted (the
        // cancelled publication kept their staged registry facts,
        // and the abandon drained the stranded prepared batch S1)
        // and its journal custody is voided, named, by the next
        // collect, like any abandoned quantum. An Audited frame
        // already took its slot. A slot held for another producer
        // stops the re-arm instead, named: the next preparation
        // would refuse it anyway, and the hold then finds the
        // abandoned publication as-is.
        if matches!(
            self.phase,
            Some(Phase::Auditing { .. } | Phase::Staging { .. })
        ) {
            match coordinator.take_unaudited_joint_h3(&self.producers) {
                UnauditedH3Take::Taken | UnauditedH3Take::NothingPending => {}
                UnauditedH3Take::ForeignHeld => {
                    self.rearm_refusal = Some(RunningRearmRefusal::H3SlotHeld);
                    return None;
                }
            }
        }
        if self.producers.journal_linked() {
            coordinator.record_scoped_watchdog_break(&stuck_feeds);
        }
        let published = matches!(self.demand, Some(Demand::Bound { .. }));
        if published {
            self.demand = None;
        }
        self.phase = Some(Phase::Idle);
        self.state = RunState::Runnable;
        self.latched_at_step = false;
        // A re-armed Idle episode re-scans absence from scratch (the
        // refusal discarded stuck feeds and recorded a break; covers the
        // latch-at-Idle case where no non-Idle poll cleared the flag).
        self.absence_done = false;
        self.audit_no_progress_polls = 0;
        self.finish_no_progress_polls = 0;
        self.finish_no_progress_since = None;
        // The re-arm consumed the stuck frame the audit trip named; a
        // later stop must not report this trip again. (A finish trip
        // never reaches here: the shape gate refuses it.)
        self.audit_no_progress_trip = None;
        self.unpaid_void_yields = 0;
        // The window bounds; the total only counts, so it saturates, never wraps.
        self.running_rearms = self.running_rearms.saturating_add(1);
        // Diagnostic-only: later audit refusals count as after re-arm.
        coordinator.note_joint_running_rearm();
        let slot = self
            .rearm_window
            .iter_mut()
            .find(|slot| slot.is_none())
            .expect("the rate gate left a free window slot");
        *slot = Some(now);
        self.rearm_refusal = None;
        // The re-arm consumed the latch; a later stop must not show its code.
        self.audit_refusal = None;
        self.audit_refusal_detail = None;
        let call_word = if discarded_calls == 1 {
            "call"
        } else {
            "calls"
        };
        let feed_word = if discarded_feeds == 1 {
            "feed"
        } else {
            "feeds"
        };
        let staging_suffix = staging_cause.map_or(String::new(), |detail| {
            format!("; staging refused at {detail}")
        });
        coordinator.note_scope_gap(
            RUNNING_REARM_SUBJECT.to_string(),
            format!(
                "{reason}; discarded {discarded_calls} staged {call_word} from {discarded_feeds} {feed_word} of the stuck session; per-key attribution unknown for those calls; healthy sessions keep staged proof and continue exact; processes started later are tracked{staging_suffix}"
            ),
        );
        Some(published)
    }

    /// Take the retained audit frame for the exit-hold abandon, if
    /// the machine holds one: only the Audited phase carries a
    /// finished audit frame. Anything else leaves the phase
    /// untouched and yields None (the unapplied abandon needs no
    /// frame).
    pub(crate) fn take_abandoned_frame(
        &mut self,
    ) -> Option<crate::semantics_objects::journal::joint_audit::IngestedJointQuantum> {
        match self.phase.as_mut() {
            Some(Phase::Audited { frame, .. }) => frame.take(),
            _ => None,
        }
    }

    pub(crate) fn begin_commit(&mut self, engine_changed: bool) -> Result<(), JointCommitRefusal> {
        if self.finish.is_some() {
            return Err(JointCommitRefusal::OutstandingRequest);
        }
        if matches!(self.state, RunState::DispositionRequired(_)) {
            return Err(JointCommitRefusal::DispositionRequired);
        }
        if self.demand.is_some() {
            return Err(JointCommitRefusal::OutstandingRequest);
        }
        self.demand = Some(Demand::Requested { engine_changed });
        Ok(())
    }

    /// Latch a refusal from stepping the retained phase through an
    /// advance wrapper (finish or running): the phase names the refusal
    /// for the terminal fold's overload cause. Both wrappers share this
    /// one arming; PendingQ resolve/merge latches assign state directly
    /// (PendingQ never arms a cause), as do all early latches.
    pub(super) fn latch_step(&mut self, reason: SemanticRefusal) {
        self.state = RunState::DispositionRequired(reason);
        self.latched_at_step = true;
    }

    /// Keep the first Finish refusal. A state already latched at its site
    /// keeps its reason; a retryable `ProviderStorage` refusal counts
    /// toward the per-Finish bound instead of latching at once.
    pub(super) fn latch_finish(&mut self, reason: SemanticRefusal) {
        if matches!(self.state, RunState::DispositionRequired(_)) {
            return;
        }
        if reason == SemanticRefusal::ProviderStorage {
            self.finish_storage_retries = self.finish_storage_retries.saturating_add(1);
            if self.finish_storage_retries < JOINT_FINISH_STORAGE_RETRIES {
                return;
            }
        }
        self.state = RunState::DispositionRequired(reason);
    }

    /// Whether this Finish latched a disposition refusal.
    pub(crate) fn finish_disposition_required(&self) -> bool {
        matches!(self.state, RunState::DispositionRequired(_))
    }

    /// The latched disposition refusal, if the machine latched one.
    /// The commit-path hold names it in its stop gap so the trigger
    /// stays diagnosable without a diagnostic build.
    pub(crate) fn disposition_reason(&self) -> Option<SemanticRefusal> {
        if let RunState::DispositionRequired(reason) = self.state {
            Some(reason)
        } else {
            None
        }
    }
}
