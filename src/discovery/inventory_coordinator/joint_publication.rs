//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;

owned_state! {
    /// What the joint stop has already disclosed.
    pub(crate) struct JointDisclosure {
        /// Audit voids already disclosed as counted scope gaps, per
        /// audit-void sub-cause in `AUDIT_VOID_GAPS` order (scope round):
        /// the drain notes one gap per void above this baseline, so
        /// retries and owner replacement neither repeat nor lose a void.
        audit_voids_disclosed: [u64; 7],
        /// The last lane-release snapshot of the retained EVENTS
        /// decoder's malformed total (`None` means unknown: never
        /// snapshotted, or the released lane had no readable drain).
        /// The verbose tails fall back to it once the healthy
        /// wound-down path has handed the live session away; each
        /// release overwrites, so the value always names the last
        /// released lane, never an earlier one.
        retained_decoder_malformed: Option<u64>,
        /// Calls into `note_joint_watchdog_trip` (test count): the exit
        /// hold's two trip arms are pinned through it.
        #[cfg(test)]
        joint_watchdog_notes: u64,
        /// Whether the run's first kept Joint hold error came from a typed
        /// no-progress overload trip (the finish or audit watchdog): the
        /// only Joint stop the terminal fold may degrade to counted gaps.
        joint_first_overload: bool,
    }
}

impl JointDisclosure {
    pub(crate) fn new() -> Self {
        Self {
            audit_voids_disclosed: [0; 7],
            retained_decoder_malformed: None,
            #[cfg(test)]
            joint_watchdog_notes: 0,
            joint_first_overload: false,
        }
    }

    /// The decoder's malformed total as of the last released lane.
    pub(crate) fn released_decoder_malformed(&self) -> Option<u64> {
        self.retained_decoder_malformed
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JointCommitProgress {
    Pending,
    Published(BatchReceipt),
}

/// The abandoning caller's frame, classified against the retained
/// phase: none, the phase's own original, or a frame of some other
/// publication. Each variant owns its frame, so the abandon's match
/// names every case and needs no catch-all.
pub(super) enum JointFrameSource {
    Missing,
    Matching(crate::semantics_objects::journal::joint_audit::IngestedJointQuantum),
    Foreign(crate::semantics_objects::journal::joint_audit::IngestedJointQuantum),
}

impl JointFrameSource {
    #[deny(clippy::wildcard_enum_match_arm)]
    pub(super) fn evidence(&self) -> JointFrameEvidence {
        match self {
            JointFrameSource::Missing => JointFrameEvidence::Missing,
            JointFrameSource::Matching(_) => JointFrameEvidence::Matching,
            JointFrameSource::Foreign(_) => JointFrameEvidence::Foreign,
        }
    }
}

/// The standing Joint publication: whether the coordinator holds the
/// publication context, and the registry half's phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct JointPublicationPhase {
    pub(crate) context: bool,
    pub(crate) registry: RegistryJointPhase,
}

/// What one abandon did, by arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JointAbandonOutcome {
    /// Nothing was pending.
    NothingPending,
    /// Only the coordinator's publication context stood; released.
    ContextReleased,
    /// An unapplied registry phase; cancelled.
    CancelledUnapplied,
    /// An applied, target-bound phase finished through its own
    /// original frame's abandon disposal.
    FinishedThroughFrame,
    /// An applied phase finished from the registry's own record.
    FinishedFromRecord,
}

/// The typed record of one abandon: the phase it met, the frame it
/// was handed, whether a lane resolved stranded batches, and the arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct JointAbandonRecord {
    pub(crate) phase: JointPublicationPhase,
    pub(crate) evidence: JointFrameEvidence,
    pub(crate) lane_owned: bool,
    pub(crate) outcome: JointAbandonOutcome,
}

pub(crate) struct PendingJointPublication {
    pub(super) completion: PublicationCompletion,
    pub(super) cut_barrier: Option<u64>,
    pub(super) finish:
        Option<crate::semantics_objects::journal::joint_driver::CollectedFinishAssociation>,
    // Moved cgroup allocations keep their original collection/work bounds.
    // Charge this additional retained inline wrapper before preparation.
    pub(super) _storage: crate::semantics_edge::resources::ResourceLease,
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Whether the run's first kept Joint hold error carries a typed
    /// overload cause ([`Self::set_joint_first_overload`]).
    pub(crate) fn joint_first_overload(&self) -> bool {
        self.joint_disclosure.joint_first_overload
    }

    /// Note the no-progress watchdog trip on every retained Joint
    /// feed, so staged calls left unsealed count once as
    /// `watchdog_no_progress` in the next publication.
    /// Record the typed cause of the run's first kept Joint hold error.
    pub(crate) fn set_joint_first_overload(&mut self, overload: bool) {
        self.joint_disclosure.joint_first_overload = overload;
    }

    pub(crate) fn note_joint_watchdog_trip(&mut self) {
        #[cfg(test)]
        {
            self.joint_disclosure.joint_watchdog_notes =
                self.joint_disclosure.joint_watchdog_notes.saturating_add(1);
        }
        self.registry.note_joint_watchdog_trip();
    }

    #[cfg(test)]
    pub(crate) fn joint_watchdog_notes_for_test(&self) -> u64 {
        self.joint_disclosure.joint_watchdog_notes
    }

    /// Snapshot the released lane's retained-decoder total for the
    /// verbose tails: call while the lane's drain still reads, before
    /// the handoff takes the live session away. Each release
    /// overwrites, so the retained value always names the last
    /// released lane.
    pub(crate) fn note_joint_decoder_malformed(&mut self, total: Option<u64>) {
        self.joint_disclosure.retained_decoder_malformed = total;
    }

    /// Disclose audit voids as counted scope gaps (scope round): one
    /// `joint_void_<subcause>_history_loss` gap per void since the last
    /// drain, like ingest-break voids. Scope-wide (not per process).
    /// Linked lanes only: S1-only lanes still count audit voids from
    /// S1 sheds; those name no Joint history loss and S1's own shed
    /// gaps already disclose them, so unlinked lanes advance the
    /// baseline without emitting a gap. With zero feeds there is no
    /// Joint history to lose, the quiet cells fail on any `loss`
    /// reason, and swallowing those counters ensures a later linked
    /// void discloses only itself.
    /// Idempotent: the baseline tracks the adapter's run-global
    /// counters, which retirement carries, so retries and repeated
    /// stop disclosures neither repeat nor lose a void. A replaced
    /// owner must carry its counters over: one that recounts from
    /// zero re-baselines instead, and the difference stays
    /// undisclosed.
    pub(crate) fn disclose_audit_void_gaps(&mut self) {
        use crate::semantics_objects::journal::{AUDIT_VOID_GAPS, JournalGap};
        let linked = self.registry.journal_linked();
        let split = self.joint_capture.adapter().joint_void_counts();
        for (index, gap) in AUDIT_VOID_GAPS.into_iter().enumerate() {
            // Gap-level disclosure: the two FaultChanged site buckets
            // merge into the one fault_changed gap.
            let total = match gap {
                JournalGap::FaultChanged => split
                    .audit_fault_changed_chain
                    .saturating_add(split.audit_fault_changed_reread),
                JournalGap::H3Loss => split.audit_h3_loss,
                JournalGap::Discarded => split.audit_discarded,
                JournalGap::Malformed => split.audit_malformed,
                JournalGap::CounterUnprovable => split.audit_counter_unprovable,
                JournalGap::FaultUnreadable => split.audit_fault_unreadable,
                JournalGap::ResourceUnavailable => split.audit_resource_unavailable,
                _ => 0,
            };
            let disclosed = &mut self.joint_disclosure.audit_voids_disclosed[index];
            let new = total.saturating_sub(*disclosed);
            *disclosed = total;
            if !linked {
                continue;
            }
            for _ in 0..new {
                self.note_scope_gap(
                    crate::inventory_present::JOINT_RETAINED_S1_SUBJECT.to_string(),
                    format!("joint_void_{}_history_loss", gap.label()),
                );
            }
        }
    }

    /// Record that a running re-arm happened (diagnostics): later
    /// audit refusals count as after the first re-arm. Called by the
    /// machine on every re-arm success; instrumentation only.
    pub(crate) fn note_joint_running_rearm(&mut self) {
        self.joint_audit.rearmed_while_running();
    }

    /// Note one stuck pass on reseeded feeds (see the registry:
    /// streaks degrade with a cooldown and a counted gap).
    pub(crate) fn note_reseeded_stuck_passes(
        &mut self,
        ids: &[crate::discovery::caller_registry::instance_input::RegistryInstanceId],
        now_ns: u64,
    ) {
        self.registry.note_reseeded_stuck_passes(ids, now_ns)
    }

    /// Disclose the unlinked journal once per lane at machine init
    /// (O0): idempotent with the Births and stray-receipt sites, so
    /// the lane records exactly one `joint_journal_unavailable` row
    /// however many quanta run unlinked.
    pub(crate) fn disclose_joint_journal_unavailable_once(&mut self) {
        self.registry.disclose_joint_journal_unavailable_once();
    }

    /// Refuse the final receiver only after its actual disposal is retained.
    #[cfg(test)]
    pub(crate) fn reference_refuse_joint_finish_publication_once(&mut self) {
        self.joint_commit.refuse_joint_finish_publication_once = true;
    }

    /// The standing Joint publication as one value: whether the
    /// coordinator holds its publication context, and the registry
    /// half's phase.
    pub(crate) fn joint_publication_phase(&self) -> JointPublicationPhase {
        JointPublicationPhase {
            context: self.joint_commit.pending().is_some(),
            registry: self.registry.joint_phase(),
        }
    }

    /// Abandon an unfinished Joint publication the driver can no
    /// longer resume (its machine latched after preparing, or a
    /// terminal path holds its lane), so the exit-hold abandon
    /// commit and every later plain commit proceed past it.
    /// Stranded semantic batches resolve first (a Prepared batch
    /// drains S1-direct and mints its H3; a Collected batch drops
    /// through the audited path). Total over every phase (see
    /// [`Self::abandon_joint_publication_inner`]): afterwards nothing
    /// is pending. The abandon stages its named loss gap; nothing
    /// pending is a quiet no-op.
    pub(crate) fn abandon_unfinished_joint_publication(
        &mut self,
        lane: &mut AttestedSemanticLane,
        frame: Option<crate::semantics_objects::journal::joint_audit::IngestedJointQuantum>,
        reason: String,
    ) -> JointAbandonRecord {
        self.abandon_joint_publication_inner(Some(lane), frame, reason)
    }

    /// The same total abandon for a standing publication no lane owns
    /// any more (the terminal owner's last arm): no lane can resolve
    /// stranded semantic batches, so they stay for the plain
    /// finalizer, and the record says so.
    pub(crate) fn abandon_ownerless_joint_publication(
        &mut self,
        reason: String,
    ) -> JointAbandonRecord {
        self.abandon_joint_publication_inner(None, None, reason)
    }

    /// The one abandon over every phase combination, with no
    /// wildcard arm:
    /// - nothing pending: a quiet no-op;
    /// - the publication context alone: released with nothing applied;
    /// - an unapplied registry phase (either target flag): cancelled;
    /// - an applied phase whose targets bound, with its own original
    ///   frame: finished through that frame's abandon disposal;
    /// - any other applied phase (targets never bound because the
    ///   binding allocation refused, or no frame, or a foreign one):
    ///   finished from the registry's own record
    ///   ([`CallerRegistry::finish_abandoned_joint_publication`]).
    ///   Rolling the apply back is not possible without losing or
    ///   misattributing what it applied, and binding targets at
    ///   teardown would retry the very allocation that refused.
    ///
    /// Every arm that resolves something stages the named gap; the
    /// reason gains a clause for the shapes the old abandon left
    /// standing, so the loss names its state.
    #[deny(clippy::wildcard_enum_match_arm)]
    fn abandon_joint_publication_inner(
        &mut self,
        lane: Option<&mut AttestedSemanticLane>,
        frame: Option<crate::semantics_objects::journal::joint_audit::IngestedJointQuantum>,
        reason: String,
    ) -> JointAbandonRecord {
        let mut frame = frame;
        if let Some(void) = frame.as_mut().and_then(|frame| frame.take_untold_void()) {
            self.joint_capture.carry_pending_void(void);
        }
        // The journal has ended the histories at this loss already. Unless the
        // finalizer hears of it, it reports the same loss again and again, and
        // no history begins for the rest of the run.
        if let Some(ended) = frame.as_ref().and_then(|frame| frame.ended_at_h3_loss())
            && let Some(lane) = lane.as_deref()
            && let Some(state) = self.semantic_finalizer.as_mut()
            && state.domain == lane.domain()
        {
            state.h3_acked_below = state.h3_acked_below.max(ended);
        }
        let lane_owned = lane.is_some();
        // Stranded batches resolve first: the phase and the frame
        // evidence are read after the drain, so the match below acts
        // on the state the drain left.
        if self.publication_pending()
            && let Some(lane) = lane
        {
            self.abandon_stranded_semantic_batches(lane);
        }
        let phase = self.joint_publication_phase();
        let source = match frame {
            None => JointFrameSource::Missing,
            Some(frame) => match self.registry.joint_frame_matches(&frame) {
                true => JointFrameSource::Matching(frame),
                false => JointFrameSource::Foreign(frame),
            },
        };
        let evidence = source.evidence();
        let (outcome, applied, clause) = match phase.registry {
            RegistryJointPhase::Absent => {
                drop(source);
                match phase.context {
                    false => {
                        return JointAbandonRecord {
                            phase,
                            evidence,
                            lane_owned,
                            outcome: JointAbandonOutcome::NothingPending,
                        };
                    }
                    true => (JointAbandonOutcome::ContextReleased, 0, None),
                }
            }
            RegistryJointPhase::UnappliedUnbound | RegistryJointPhase::UnappliedBound => {
                drop(source);
                self.registry.cancel_unapplied_joint_publication();
                (JointAbandonOutcome::CancelledUnapplied, 0, None)
            }
            RegistryJointPhase::AppliedBound => match source {
                JointFrameSource::Matching(frame) => {
                    let disposed = frame.abandon_unfinished();
                    match self
                        .registry
                        .finish_joint_publication(&mut self.joint_capture, &disposed)
                    {
                        Ok(applied) => (JointAbandonOutcome::FinishedThroughFrame, applied, None),
                        Err(refusal) => {
                            drop(refusal);
                            (
                                JointAbandonOutcome::FinishedFromRecord,
                                self.registry
                                    .finish_abandoned_joint_publication(&mut self.joint_capture),
                                Some("its frame finish refused"),
                            )
                        }
                    }
                }
                JointFrameSource::Foreign(frame) => {
                    drop(frame);
                    (
                        JointAbandonOutcome::FinishedFromRecord,
                        self.registry
                            .finish_abandoned_joint_publication(&mut self.joint_capture),
                        Some("its frame did not match"),
                    )
                }
                JointFrameSource::Missing => (
                    JointAbandonOutcome::FinishedFromRecord,
                    self.registry
                        .finish_abandoned_joint_publication(&mut self.joint_capture),
                    Some("its frame was not retained"),
                ),
            },
            RegistryJointPhase::AppliedUnbound => {
                drop(source);
                (
                    JointAbandonOutcome::FinishedFromRecord,
                    self.registry
                        .finish_abandoned_joint_publication(&mut self.joint_capture),
                    Some("it applied before its seal targets bound"),
                )
            }
        };
        if let Some(pending) = self.joint_commit.take_pending() {
            let _ = self.finish_publication_context(pending.completion, applied);
            drop(pending._storage);
        }
        let reason = match clause {
            Some(clause) => format!("{reason}; {clause}"),
            None => reason,
        };
        let (calls, processes) = self.registry.waiting_calls();
        let reason = if calls == 0 {
            reason
        } else {
            format!("{reason}; {calls} assigned calls of {processes} processes waited for it")
        };
        self.note_scope_gap("unfinished joint publication abandoned".to_string(), reason);
        debug_assert!(
            !self.publication_pending(),
            "the total abandon leaves nothing pending"
        );
        JointAbandonRecord {
            phase,
            evidence,
            lane_owned,
            outcome,
        }
    }

    /// Complete a posed coordinator-half publication the way a
    /// finish completes its context (a scripted publishing finish
    /// poll's stand-in). Returns whether one stood.
    #[cfg(test)]
    pub(crate) fn complete_posed_joint_publication_for_test(&mut self) -> bool {
        match self.joint_commit.take_pending() {
            Some(pending) => {
                let _ = self.finish_publication_context(pending.completion, 0);
                true
            }
            None => false,
        }
    }

    /// Pose a coordinator-half pending Joint publication (no registry
    /// phase): the hold twin's wedge stand-in. Real registry-pending
    /// shapes are driven by the joint fixtures instead.
    #[cfg(test)]
    pub(crate) fn pose_pending_joint_publication_for_test(&mut self) {
        let storage = self
            .registry
            .reserve_semantic_storage(std::mem::size_of::<PendingJointPublication>())
            .expect("the test publication lease fits its budget");
        self.joint_commit.joint_publication = Some(PendingJointPublication {
            completion: PublicationCompletion {
                cgroup: None,
                events: Vec::new(),
                admitted: 0,
                scan_callers: 0,
            },
            cut_barrier: None,
            finish: None,
            _storage: storage,
        });
    }

    /// Take queued reseed images for fresh births, clearing the queue
    /// (tests only: the Births tail pops bounded work items).
    #[cfg(test)]
    pub(crate) fn drain_joint_reseed_queue(&mut self) -> Vec<p11scope_ebpf_common::ImageIdentity> {
        self.registry.drain_joint_reseed_queue()
    }

    /// Deliver one H8 seal to an instance's Joint feed through the
    /// capture owner's ledger: the test-side seal tick, borrowing the
    /// registry and the owner disjointly exactly like publication.
    /// Production has no grants until the joint seal tick lands.
    #[cfg(test)]
    pub(crate) fn deliver_joint_seal_through_owner(
        &mut self,
        id: crate::discovery::caller_registry::instance_input::RegistryInstanceId,
        seal: &crate::semantics_objects::journal::SealSuccess,
        model: &crate::semantics_objects::ObjectSemantics,
    ) -> crate::semantics_key_use::SealApplyOutcome {
        let ledger = self.joint_capture.ledger_mut();
        self.registry
            .deliver_joint_algorithm_seal_for_test(id, seal, model, ledger)
    }
}
