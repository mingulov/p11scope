//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/semantics/joint/machine.rs
//! The audited phase: commit the ingested frame and publish its receipt.
use super::*;

impl LiveJointMachine {
    #[allow(clippy::result_large_err)]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn advance_audited<I: JointMachineIo>(
        &mut self,
        mut frame: Option<IngestedJointQuantum>,
        identity: RawQuantumIdentity,
        base: u64,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        io: &mut I,
        budget: &mut JointWorkBudget,
        q: Option<&CollectedFinishQ>,
    ) -> (Phase, Result<Step, SemanticRefusal>) {
        // A try that found newer mappings of a process asked for one new look
        // at it, and cannot succeed before. The look goes first, or a pass
        // with room for one step would only ever try. It has one turn, so it
        // cannot hold the try either.
        if self.watch.take_look_turn() {
            lane.service_take_refresh_sweep(&mut budget.remaining_actions, budget.deadline);
            if !budget.available() {
                return (
                    Phase::Audited {
                        frame,
                        identity,
                        base,
                    },
                    Ok(Step::Yield),
                );
            }
        }
        // Measured behind the look: only the try itself is progress.
        let before = budget.remaining_actions;
        let deadline = budget.deadline;
        let final_original = self.finish.is_final_original(identity);
        #[cfg(test)]
        let wedged = self.posed.no_progress_poll();
        #[cfg(not(test))]
        let wedged = false;
        let result = if wedged {
            Ok(Ok(JointCommitProgress::Pending))
        } else {
            native_for_phase(io, lane, &self.births, q, |io| {
                if final_original {
                    let (disposed, completed) = self.finish.commit_outputs();
                    coordinator.commit_joint_finish_batch_with_io(
                        io,
                        &self.producers,
                        &mut frame,
                        disposed,
                        completed,
                        budget,
                    )
                } else {
                    coordinator.commit_joint_batch_with_io(
                        io,
                        &self.producers,
                        &mut frame,
                        &mut budget.remaining_actions,
                        deadline,
                    )
                }
            })
        };
        // No-progress signal for the finish bound, measured before
        // the yield below forces its own action spend.
        let progressed = budget.remaining_actions != before;
        if !progressed {
            budget.spend(1);
        }
        match result {
            Ok(Ok(JointCommitProgress::Published(receipt))) => {
                self.watch.progressed();
                // The EVENTS ring-loss and length-stash polls
                // move to the post-publish phase: they are
                // native counter reads, so each runs only
                // against its own budgeted action instead of
                // past an exhausted slice. The counters are
                // cumulative, so a deferred rise discloses on
                // the next budgeted pass, never silently.
                (
                    Phase::PublishedLossPoll {
                        receipt,
                        identity,
                        base,
                        final_original,
                        ring_polled: false,
                        stash_insert_polled: false,
                        stash_mismatch_polled: false,
                    },
                    Ok(Step::Continue),
                )
            }
            Ok(Ok(JointCommitProgress::Pending)) => {
                // Wall-time no-progress bound, finish and
                // running alike: a wedged audit spends nothing
                // and publishes nothing, forever. Spending and
                // publication reset the stall clock; the bound
                // records a named gap, latches the trip cause
                // for the re-arm's counted gaps (or the exit
                // hold's stderr disclosure when the re-arm is
                // refused), and refuses, keeping the retained
                // frame and its audit tags for the abandon and
                // diagnosis. The two modes share the clock but
                // count separately; a mode flip restarts it, so
                // a running stall and a finish stall never fuse
                // into one trip.
                if !progressed {
                    if q.is_some() {
                        let stalled = self.watch.count_finish_stall();
                        if stalled >= JOINT_FINISH_NO_PROGRESS_TIMEOUT {
                            let watermarks = frame
                                .as_ref()
                                .map(IngestedJointQuantum::no_progress_watermarks);
                            let polls = self.watch.trip_finish(stalled);
                            coordinator.note_scope_gap(
                                "joint finish made no progress".to_string(),
                                format!(
                                    "{}s without progress across {} consecutive finish polls in \
                                             Audited; abandoning the finish for exit; \
                                             h0_below={:?}, staged_max={:?}, floor={:?}",
                                    stalled.as_secs(),
                                    polls,
                                    watermarks.map(|bounds| bounds.0),
                                    watermarks.and_then(|bounds| bounds.1),
                                    watermarks.and_then(|bounds| bounds.2),
                                ),
                            );
                            return (
                                Phase::Audited {
                                    frame,
                                    identity,
                                    base,
                                },
                                Err(SemanticRefusal::Unavailable),
                            );
                        }
                    } else {
                        let stalled = self.watch.count_audit_stall();
                        if stalled >= JOINT_FINISH_NO_PROGRESS_TIMEOUT {
                            // Watchdog park (partial, never stop):
                            // delivery-stuck consumers degrade
                            // with counted loss and the frame
                            // continues past them; only a frame
                            // no park can unblock trips into
                            // abandon and re-arm. A seal
                            // barrier skips the park: its
                            // stuck consumers trip into re-arm
                            // and scoped void (which sheds the
                            // barrier) instead of degrading
                            // every frame behind it. A fresh
                            // stall clock covers the resumed
                            // frame (forced-fallback deliveries
                            // take budgeted polls). The barrier
                            // scan and the park run bounded
                            // (one stride per tick) on a small
                            // watchdog reserve, not the tick's
                            // remaining budget, so a tight tick
                            // never starves the trip decision;
                            // either may still yield and resume
                            // next tick on huge tables (the
                            // stall clock keeps running, so a
                            // genuinely wedged frame still
                            // trips). A completed barrier
                            // decision is retained while the
                            // same frame and frontier stand,
                            // so a scan that consumed its
                            // whole reserve still leaves the
                            // next tick's reserve to the park.
                            let mut watchdog_budget =
                                crate::semantics_objects::journal::SCOPED_RECOVERY_SLICE;
                            // Reuse the retained barrier decision
                            // while the same frame and frontier
                            // stand: a clear scan that consumed
                            // its whole reserve hands this
                            // tick's reserve to the park
                            // instead of rescanning. A changed
                            // frame or frontier rescans.
                            let frontier =
                                coordinator.joint_capture().adapter().consumed_frontier();
                            let barrier = match self.watch.barrier_for(identity, frontier) {
                                Some(barrier) => barrier,
                                None => {
                                    let mut scan_budget = watchdog_budget;
                                    let barrier = match coordinator
                                                .joint_capture_mut()
                                                .adapter_mut()
                                                .has_seal_barrier_bounded(&mut scan_budget)
                                            {
                                                crate::semantics_objects::journal::BarrierCheck::Barrier => {
                                                    true
                                                }
                                                crate::semantics_objects::journal::BarrierCheck::Clear => {
                                                    false
                                                }
                                                crate::semantics_objects::journal::BarrierCheck::BirthMismatch => {
                                                    // The watchdog park check scans barrier
                                                    // only, never birth coverage.
                                                    unreachable!(
                                                        "watchdog barrier scan never reports birth mismatch"
                                                    )
                                                }
                                                crate::semantics_objects::journal::BarrierCheck::Yielded => {
                                                    return (
                                                        Phase::Audited {
                                                            frame,
                                                            identity,
                                                            base,
                                                        },
                                                        Ok(Step::Yield),
                                                    );
                                                }
                                            };
                                    watchdog_budget = scan_budget;
                                    self.watch.retain_barrier(WatchdogBarrierDecision {
                                        identity,
                                        frontier,
                                        barrier,
                                    });
                                    barrier
                                }
                            };
                            let parked = if barrier {
                                0
                            } else {
                                match frame.as_mut().map(|frame| {
                                            frame.park_stuck_consumers_bounded(&mut watchdog_budget)
                                        }) {
                                            None | Some(
                                                crate::semantics_objects::journal::joint_audit::ParkProgress::Done(
                                                    0,
                                                ),
                                            ) => 0,
                                            Some(
                                                crate::semantics_objects::journal::joint_audit::ParkProgress::Done(
                                                    parked,
                                                ),
                                            ) => parked,
                                            Some(
                                                crate::semantics_objects::journal::joint_audit::ParkProgress::Yielded,
                                            ) => {
                                                return (
                                                    Phase::Audited {
                                                        frame,
                                                        identity,
                                                        base,
                                                    },
                                                    Ok(Step::Yield),
                                                );
                                            }
                                        }
                            };
                            if parked > 0 {
                                self.watch.progressed();
                                return (
                                    Phase::Audited {
                                        frame,
                                        identity,
                                        base,
                                    },
                                    Ok(Step::Yield),
                                );
                            }
                            let watermarks = frame
                                .as_ref()
                                .map(IngestedJointQuantum::no_progress_watermarks);
                            let polls = self.watch.trip_audit(stalled);
                            coordinator.note_scope_gap(
                                "joint audit made no progress".to_string(),
                                format!(
                                    "{}s without progress across {} consecutive commit polls in \
                                             Audited; abandoning the stuck frame; \
                                             h0_below={:?}, staged_max={:?}, floor={:?}",
                                    stalled.as_secs(),
                                    polls,
                                    watermarks.map(|bounds| bounds.0),
                                    watermarks.and_then(|bounds| bounds.1),
                                    watermarks.and_then(|bounds| bounds.2),
                                ),
                            );
                            return (
                                Phase::Audited {
                                    frame,
                                    identity,
                                    base,
                                },
                                Err(SemanticRefusal::Unavailable),
                            );
                        }
                    }
                } else {
                    self.watch.progressed();
                }
                self.watch.give_look_turn();
                (
                    Phase::Audited {
                        frame,
                        identity,
                        base,
                    },
                    Ok(Step::Yield),
                )
            }
            Ok(Err(_)) => (
                Phase::Audited {
                    frame,
                    identity,
                    base,
                },
                Err(SemanticRefusal::Unavailable),
            ),
            Err(reason) => (
                Phase::Audited {
                    frame,
                    identity,
                    base,
                },
                Err(reason),
            ),
        }
    }
}
