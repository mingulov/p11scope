//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/semantics/joint/machine.rs
//! The idle phase (absence scan, stream void, first collection) and the two
//! resumable void phases that follow it.
use super::*;

impl LiveJointMachine {
    #[allow(clippy::result_large_err)]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn advance_idle<I: JointMachineIo>(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        io: &mut I,
        budget: &mut JointWorkBudget,
        q: Option<&CollectedFinishQ>,
    ) -> (Phase, Result<Step, SemanticRefusal>) {
        let reserve = coordinator.registry().semantic_storage_reserver();
        // A direct binder can admit between Idle polls without
        // staging EVENTS or entering a non-Idle phase. Any move in
        // the admission revision or required-target count since the
        // last Idle poll invalidates the completed flag and restarts
        // a partial scan from scratch, so the new caller is examined
        // before collection. Unchanged inputs keep skipping.
        let cur_revision = coordinator.semantic_absence_revision();
        let cur_required = lane.subset().required().len();
        let inputs_moved = self.absence.observe_inputs(cur_revision, cur_required);
        // No collection, binder or New can precede this scan. One
        // accepted current image is paired with one real attached
        // target per action; no Mapped-only selector/cross-product.
        // A sliced recovery that just completed continues its
        // pre-void visit below (void check, then collection on
        // the honest remainder) instead of restarting the
        // scan: the next visit scans normally. The skip never
        // skips new inputs: when the revision or required set
        // moved (an admission during the drain), the rescan
        // runs before any collection.
        let skip_absence = self.absence.take_skip() && !inputs_moved;
        // An Idle episode whose absence scan already completed
        // skips the re-scan and runs the void every poll.
        let scan_open = !skip_absence
            && q.is_none()
            && self.binding.grant().is_some()
            && !self.absence.is_done();
        if scan_open
            && let Some((binding, adapter)) =
                coordinator.joint_absence_parts(self.absence.binding_index())
        {
            let target = match self.absence.after() {
                Some(after) => lane
                    .subset()
                    .required()
                    .range((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded))
                    .next(),
                None => lane.subset().required().iter().next(),
            }
            .map(|(object, slots)| (*object, slots.first().copied()));
            budget.spend(1);
            let Some((object, slot)) = target else {
                self.absence.next_binding();
                return (Phase::Idle, Ok(Step::Continue));
            };
            if !binding.scope_current() || binding.domain() != lane.domain() {
                self.absence.target_done(object);
                return (Phase::Idle, Ok(Step::Continue));
            }
            // The retained table is inspected one entry per shared
            // action. A budget-one retry resumes its exact position,
            // rather than rescanning every prior witness/negative.
            if let Some(matches) = self.births.subject_at(
                self.absence.entry_index(),
                binding,
                lane.subset().pins(),
                object,
            ) {
                if matches {
                    self.absence.target_done(object);
                } else {
                    self.absence.next_entry();
                }
                return (Phase::Idle, Ok(Step::Continue));
            }
            let Some(slot) = slot else {
                return (
                    Phase::Idle,
                    Err(SemanticRefusal::Attachment(
                        AttachmentSite::JointAbsenceSlot,
                    )),
                );
            };
            let Some(nested) = lane
                .subset()
                .pins()
                .retained_target_copy_allocation_charge(object)
            else {
                return (Phase::Idle, Err(SemanticRefusal::ProviderStorage));
            };
            let Some(query_bytes) = io.absence_query_storage_bytes(lane, object, nested) else {
                return (Phase::Idle, Err(SemanticRefusal::ProviderStorage));
            };
            let slot_storage = match self.births.reserve_for(&reserve, nested) {
                Ok(storage) => storage,
                Err(()) => return (Phase::Idle, Err(SemanticRefusal::ProviderStorage)),
            };
            let query_storage = match reserve.reserve(query_bytes) {
                Ok(storage) => storage,
                Err(_) => return (Phase::Idle, Err(SemanticRefusal::ProviderStorage)),
            };
            let acquired = io.acquire_absence(lane, binding, slot, adapter);
            // Native maps/parsed paths/confirmation/watch temporaries
            // have dropped. The returned negative's original watched
            // copy remains covered by slot_storage's nested lease.
            drop(query_storage);
            match acquired {
                Ok(negative) => {
                    if !negative.matches_binding_target(binding, lane.subset().pins(), object)
                        || slot_storage.retain_absence(negative).is_err()
                    {
                        return (Phase::Idle, Err(SemanticRefusal::Unavailable));
                    }
                    self.absence.target_done(object);
                    return (Phase::Idle, Ok(Step::Yield));
                }
                Err(_) => {
                    // No absence authority was acquired. The actual
                    // later New may still choose only its real Exec
                    // path; this does not manufacture a negative.
                    self.absence.target_done(object);
                    return (Phase::Idle, Ok(Step::Continue));
                }
            }
        } else if scan_open {
            // The scan ran out of bindings: mark it complete for
            // this Idle episode and reset the cursors for the next
            // episode's fresh scan.
            self.absence.complete();
        }
        // A Joint fault never stops S1: a linked stream broken
        // while ingesting fences the consumed history and
        // re-syncs above it on this collect, refusing no key.
        // The void returns no seal failure, so it names its own
        // ending here; the break quantum's seal gap and the
        // fenced keys' later seals are disclosed separately.
        // A void the semantic pool cannot pay for yet is retried on
        // later running Idle ticks (it is idempotent and
        // all-or-nothing): the tick yields instead of refusing, so
        // a briefly short pool never takes the disposition gate.
        // The wait is bounded: the pool may be full of the very
        // custody the void would free, and collection waits behind
        // it, so after MAX_UNPAID_VOID_YIELDS consecutive yields
        // the void takes the named disposition path as before. A
        // finish keeps the refusal, so a stop never waits on the
        // pool.
        //
        // A started void with reservation sweep work holds the
        // machine in Phase::Voiding (at most 64 leaf units per
        // credit, INV-2), deferring the drop, gap disclosure and
        // collection below until the sweep completes. Small voids
        // finish inside the start and take the immediate path.
        if coordinator.joint_capture().void_cleanup_pending() {
            return (Phase::Voiding, Ok(Step::Continue));
        }
        let skipped = io.reach_skipped_hooks(lane);
        if self.producers.journal_linked() {
            // Key histories end where hooks were skipped, also when
            // no call was lost there.
            if skipped {
                let adapter = coordinator.joint_capture_mut().adapter_mut();
                adapter.break_at_fault_move();
                self.closing_histories = true;
            }
            // The void runs sliced through resumable phases:
            // the start only begins it, and sweep or recovery
            // slices run in Phase::Voiding (progressing, not
            // unpaid) before disposal and collection.
            let started = match coordinator.joint_capture_mut().start_void_ingest_break() {
                Ok(started) => {
                    self.watch.note_void_paid();
                    started
                }
                Err(RawQuantumRefusal::Resource(_))
                    if q.is_none() && self.watch.may_wait_for_void() =>
                {
                    self.watch.note_unpaid_void_yield();
                    return (Phase::Idle, Ok(Step::Yield));
                }
                Err(_) => return (Phase::Idle, Err(SemanticRefusal::Unavailable)),
            };
            if started && coordinator.joint_capture().void_cleanup_pending() {
                // The transition credit pays the stream void's
                // synchronous start work; a begun scoped
                // recovery charges exactly per entry in its
                // slices, so it takes no credit here.
                if !coordinator.joint_capture().scoped_recovery_pending() {
                    budget.spend(1);
                }
                return (Phase::Voiding, Ok(Step::Continue));
            }
            if started {
                // An idle void strands staged-but-unreduced
                // calls: a Joint feed's seal can wait
                // (BoundNotReady) behind a long call from the
                // same process that is still running, so its
                // completed calls stay staged while the frame
                // finishes normally — no failure, no floor.
                // The void wipes their H8 and claims, and the
                // next frame's fallback verification would
                // trip over them, so dispose them as counted
                // history, preserving their observed
                // completions, in the resumable staged phase
                // below (at most 64 leaf units per credit).
                // A no-op unless calls were staged. Pinned by
                // the held-call twin and the long-bucket twin.
                // (A stashed pre-void outcome is instead
                // retained as plain S1 with a counted gap and
                // the lane continues; see the N1 twin.) A
                // scoped void strands nothing more: the
                // re-arm already discarded the stuck session,
                // and healthy history survived the void
                // itself. One that published inside its start
                // files the void's gap here and collects
                // without the staged phase; a sliced recovery
                // takes the same skip at Voiding completion.
                let scoped = matches!(
                    coordinator.joint_capture_mut().take_last_void_scope(),
                    Some(crate::semantics_objects::journal::joint_driver::JointVoidScope::Scoped)
                );
                if scoped {
                    coordinator.note_scope_gap(
                        crate::inventory_present::JOINT_RETAINED_S1_SUBJECT.to_string(),
                        format!(
                            "joint_void_{}_history_loss",
                            crate::semantics_objects::journal::joint_driver::INGEST_BREAK_VOID_GAP
                                .label()
                        ),
                    );
                    // Stream voids return no seal failure, so no
                    // delivery queues their reseed: queue the live
                    // Joint feeds the void ends here, so the Births
                    // phase re-arms them for one more birth.
                    coordinator.queue_reseed_for_joint_feeds();
                } else {
                    coordinator.start_staged_disposal();
                    // Same reseed queue as the scoped path: the
                    // void ended feeds here too, and staged
                    // disposal does not re-arm them.
                    coordinator.queue_reseed_for_joint_feeds();
                    budget.spend(1);
                    return (Phase::VoidingStaged, Ok(Step::Continue));
                }
            }
        }
        // Recompute the collection allowance after recovery:
        // the void above spent from this same budget, so a
        // pre-recovery allowance is stale. A tick with no
        // budget left yields before I/O; collection resumes
        // next tick.
        let work = budget.remaining_actions.min(MAX_PENDING);
        if work == 0 {
            return (Phase::Idle, Ok(Step::Yield));
        }
        let collected = match q {
            Some(q) => io.collect_raw_at_q(
                lane,
                coordinator.joint_capture_mut().adapter_mut(),
                &reserve,
                q,
                RAW_CAPACITY,
                work,
            ),
            None => io.collect_raw(
                lane,
                coordinator.joint_capture_mut().adapter_mut(),
                &reserve,
                RAW_CAPACITY,
                work,
            ),
        };
        let (raw, poll) = retain_on_refusal!(Phase::Idle, collected);
        let poll = poll.expect("positive initial work actually polls the original cursor");
        budget.spend(poll.attempted.max(1));
        let Some(ledger) = raw.ledger_binding() else {
            return (
                Phase::Collecting(Collected {
                    raw,
                    attempted: poll.attempted,
                    poll,
                    reports: None,
                    request_pulled: false,
                    h0_idle_passes: 0,
                    h0_guard_trip: None,
                    pregrant_first_poll: Some(crate::clock::now()),
                }),
                Err(SemanticRefusal::Unavailable),
            );
        };
        self.binding.note_ledger(ledger);
        (
            Phase::Collecting(Collected {
                raw,
                attempted: poll.attempted,
                poll,
                reports: None,
                request_pulled: false,
                h0_idle_passes: 0,
                h0_guard_trip: None,
                pregrant_first_poll: Some(crate::clock::now()),
            }),
            Ok(Step::Continue),
        )
    }

    /// The step of the phases before an audit while key histories still have to
    /// end at a lost call; `None` when nothing is left.
    pub(super) fn end_at_lost_calls(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        budget: &mut JointWorkBudget,
    ) -> Option<Result<Step, SemanticRefusal>> {
        if !coordinator.joint_capture().lost_calls_open() {
            return None;
        }
        if !budget.available() {
            return Some(Ok(Step::Yield));
        }
        let units = budget.remaining_actions.min(64);
        let ended = coordinator.joint_capture_mut().poll_lost_call_ends(units);
        Some(match ended {
            Ok((_, spent)) => {
                budget.spend(spent);
                Ok(Step::Continue)
            }
            Err(_) => Err(SemanticRefusal::Unavailable),
        })
    }

    #[allow(clippy::result_large_err)]
    pub(super) fn advance_voiding(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        budget: &mut JointWorkBudget,
    ) -> (Phase, Result<Step, SemanticRefusal>) {
        // One resumable void credit: at most 64 leaf units of
        // slot/link sweep, debiting one action — or one scoped
        // recovery slice, debiting exactly what it drove (per
        // entry, like the bounded seam, so collection behind
        // it sees the honest remainder; an empty completion
        // spends nothing but still needs the live budget).
        // Collection and publication stay deferred until the
        // sweep completes and the owner publishes the fenced
        // void. Shared by running and Finish (both arrive here
        // from Idle).
        if !budget.available() {
            return (Phase::Voiding, Ok(Step::Yield));
        }
        let scoped = coordinator.joint_capture().scoped_recovery_pending();
        let units = if scoped {
            budget.remaining_actions.min(64)
        } else {
            64
        };
        let (done, spent) = coordinator.joint_capture_mut().poll_void_cleanup(units);
        budget.spend(if scoped { spent } else { 1 });
        if !done {
            return (Phase::Voiding, Ok(Step::Continue));
        }
        // Sweep/recovery complete: the owner published the
        // fenced void. A scoped void strands nothing more
        // (the re-arm already discarded the stuck session),
        // so it files the void's gap and returns to Idle to
        // collect, skipping the staged phase; a stream void
        // starts the resumable staged disposal below,
        // retaining the failure and exact per-feed reduction
        // state while deferring gap disclosure and collection
        // until disposal completes, then back to Idle to
        // collect above the fence. Pinned by the held-call
        // twin and the long-bucket twin.
        let scope = coordinator.joint_capture_mut().take_last_void_scope();
        let Some(scope) = scope else {
            // Work of a thrown away frame: its consumers hear of it from the
            // next one.
            return (Phase::Idle, Ok(Step::Continue));
        };
        use crate::semantics_objects::journal::joint_driver::JointVoidScope;
        if scope == JointVoidScope::Scoped {
            coordinator.note_scope_gap(
                crate::inventory_present::JOINT_RETAINED_S1_SUBJECT.to_string(),
                format!(
                    "joint_void_{}_history_loss",
                    crate::semantics_objects::journal::joint_driver::INGEST_BREAK_VOID_GAP.label()
                ),
            );
            // Stream voids return no seal failure, so no
            // delivery queues their reseed: queue the live
            // Joint feeds the void ends here, so the Births
            // phase re-arms them for one more birth. Same call
            // as the synchronous Idle completion above; a void
            // completes in exactly one of the two places.
            coordinator.queue_reseed_for_joint_feeds();
            self.absence.skip_next_visit();
            return (Phase::Idle, Ok(Step::Continue));
        }
        coordinator.start_staged_disposal();
        // Same reseed queue as the scoped path, before staged
        // disposal drains: the void ended feeds here, and the
        // disposal never re-arms them.
        coordinator.queue_reseed_for_joint_feeds();
        (Phase::VoidingStaged, Ok(Step::Continue))
    }

    #[allow(clippy::result_large_err)]
    pub(super) fn advance_voiding_staged(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        budget: &mut JointWorkBudget,
    ) -> (Phase, Result<Step, SemanticRefusal>) {
        // One resumable disposal credit: at most 64 leaf units
        // of feed visits, staged heads and link walks, debiting
        // one action. The published fenced failure and per-feed
        // reduction state stay retained; collection and gap
        // disclosure wait until disposal completes. Shared by
        // running and Finish (both arrive here from Voiding or
        // Idle's immediate path).
        if !budget.available() {
            return (Phase::VoidingStaged, Ok(Step::Yield));
        }
        let (done, _spent) = coordinator.poll_staged_disposal(64);
        budget.spend(1);
        if !done {
            return (Phase::VoidingStaged, Ok(Step::Continue));
        }
        coordinator.note_scope_gap(
            crate::inventory_present::JOINT_RETAINED_S1_SUBJECT.to_string(),
            format!(
                "joint_void_{}_history_loss",
                crate::semantics_objects::journal::joint_driver::INGEST_BREAK_VOID_GAP.label()
            ),
        );
        (Phase::Idle, Ok(Step::Continue))
    }
}
