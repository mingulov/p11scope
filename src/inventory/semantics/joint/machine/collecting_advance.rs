//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/semantics/joint/machine.rs
//! The collecting phase: grow the raw quantum until it closes.
use super::*;

impl LiveJointMachine {
    #[allow(clippy::result_large_err)]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn advance_collecting<I: JointMachineIo>(
        &mut self,
        mut original: Collected,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        io: &mut I,
        budget: &mut JointWorkBudget,
        q: Option<&CollectedFinishQ>,
    ) -> (Phase, Result<Step, SemanticRefusal>) {
        // An empty quantum of its own ends the histories, so that the
        // first calls behind the skip begin new ones.
        // One that waits for calls when hooks are skipped ends too:
        // those calls belong behind the skip.
        let closing = std::mem::take(&mut self.closing_histories);
        if original.attempted == 0 && (closing || io.stands_at_skipped_hooks(lane)) {
            budget.spend(1);
            return (Phase::Binding(original), Ok(Step::Continue));
        }
        // The H0 leaf accepts at most MAX_PENDING ordinary records.
        // Total wire capacity and actual ordinary/H0 room are
        // independent. BEGIN-only prefixes may cross wire1024.
        // While reservations outside this quantum share the
        // ledger's table, a backlog closes at the table's room: its
        // later records wait on the wire for the next quantum,
        // never refused for want of a reservation.
        let shared_full = original
            .raw
            .shared_intake_room(coordinator.joint_capture().ledger())
            == Some(0);
        if !original.poll.backlog
            || original.attempted >= RAW_CAPACITY
            || original.raw.pending_h0_records() >= MAX_PENDING
            || shared_full
        {
            let failed = retain_on_refusal!(
                Phase::Collecting(original),
                original.raw.h0_input(lane.domain(), MAX_PENDING)
            )
            .1;
            let requested = q.is_some() || self.demand.requested();
            let unrequested_empty = original.attempted == 0 && !requested;
            let needs_first_end = original.attempted != 0
                && original.raw.pending_h0_records() == 0
                && self.binding.grant().is_none()
                && !failed
                && !requested
                && original.attempted < RAW_CAPACITY
                && !shared_full;
            // Pre-grant extension on a linked lane: a quantum with
            // an in-flight journaled START, or with only count-only
            // setup calls among its H0 records, stays open for the
            // late rows — within the capacity, table and wall-time
            // bounds, and never past a failed collection, a
            // request, or Q.
            #[cfg(test)]
            let posed_pregrant_timeout = self.posed.pregrant_close_timeout();
            #[cfg(not(test))]
            let posed_pregrant_timeout = false;
            let pregrant_timed_out = || {
                posed_pregrant_timeout
                    || original.pregrant_first_poll.is_none_or(|since| {
                        crate::clock::now().duration_since(since) >= PREGRANT_CLOSE_TIMEOUT
                    })
            };
            // Short-circuit: the expensive inputs (the
            // open-START and count-only scans, the wall-time
            // read) evaluate only behind the cheap gate, so
            // unlinked, post-grant, failed and requested lanes
            // pay nothing here. The inputs are retained for
            // the close-reason counter below.
            let pre_grant = self.binding.grant().is_none();
            let journal_linked = self.producers.journal_linked();
            let cheap_open = pre_grant && journal_linked && !failed && !requested;
            let pregrant_inputs = cheap_open.then(|| PregrantExtendInputs {
                pre_grant,
                journal_linked,
                failed,
                requested,
                attempted: original.attempted,
                pending_h0: original.raw.pending_h0_records(),
                begin_table_full_or_refused: original.raw.begin_table_full_or_refused()
                    || shared_full,
                hold_open: original.raw.has_open_affecting_start()
                    || original.raw.h0_records_all_count_only(lane.subset().plan()),
                timed_out: pregrant_timed_out(),
            });
            let pregrant_extend = pregrant_inputs.is_some_and(should_extend);
            if !unrequested_empty && !needs_first_end && !pregrant_extend {
                // A requested transaction must not bind on a stale
                // no-backlog poll: rows may have landed since idle
                // services last pulled. The finish's first advance
                // is requested too (it carries Q), so it takes the
                // same one fresh pull past the begin; the flag keeps
                // the quiet case to a single wasted pull per
                // transaction.
                if requested && original.attempted == 0 && !original.request_pulled {
                    original.request_pulled = true;
                } else {
                    // F4: count the pre-grant linked close under
                    // its first failing conjunct. Behind the
                    // cheap gate the retained inputs name it;
                    // before the gate only the cheap facts can
                    // have failed.
                    if pre_grant && journal_linked {
                        let reason = match pregrant_inputs {
                            Some(inputs) => pregrant_close_reason(inputs, q.is_some())
                                .expect("a declined extension names its cause"),
                            None if failed => PregrantCloseReason::Custody,
                            None => {
                                debug_assert!(requested, "the cheap gate names its cause");
                                if q.is_some() {
                                    PregrantCloseReason::Q
                                } else {
                                    PregrantCloseReason::Request
                                }
                            }
                        };
                        self.tallies.note_pregrant_close(reason);
                    }
                    budget.spend(1);
                    return (Phase::Binding(original), Ok(Step::Continue));
                }
            }
        }
        let work = budget
            .remaining_actions
            .min(MAX_PENDING)
            .min(RAW_CAPACITY - original.attempted)
            .min(MAX_PENDING - original.raw.pending_h0_records());
        if work == 0 {
            return (Phase::Collecting(original), Ok(Step::Yield));
        }
        let continued = match q {
            Some(q) => io.continue_raw_at_q(
                lane,
                &mut original.raw,
                coordinator.joint_capture_mut().adapter_mut(),
                q,
                work,
            ),
            None => io.continue_raw(
                lane,
                &mut original.raw,
                coordinator.joint_capture_mut().adapter_mut(),
                work,
            ),
        };
        let poll = retain_on_refusal!(Phase::Collecting(original), continued);
        original.attempted += poll.attempted;
        original.poll = poll;
        budget.spend(poll.attempted.max(1));
        let step = if poll.attempted == 0 {
            Step::Yield
        } else {
            Step::Continue
        };
        (Phase::Collecting(original), Ok(step))
    }
}
