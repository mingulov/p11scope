//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/records.rs

use super::*;

impl Engine {
    /// Renew the capture work interval at a pass boundary
    /// (controller ruling 11:38): the work ceiling is a renewing
    /// budget, never a capture-lifetime sticky stop. When the
    /// previous interval exhausted it, file the one deduped named
    /// gap; the new interval retries with a fresh allowance.
    pub(in crate::discovery::engine) fn renew_pass_allowance(&mut self) {
        if self.budget.pass_owner().end_pass().is_some() {
            self.note_object_skips(vec![Skipped {
                subject: WORK_INTERVAL_GAP_SUBJECT.into(),
                reason: WORK_INTERVAL_GAP_REASON.into(),
            }]);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply_discovery_batch_with(
        &mut self,
        session: &mut dyn EngineSession,
        records: Vec<DiscoveryRecord>,
        malformed: u64,
        additions_allowed: bool,
        terminal_dispatch: bool,
        collect: &mut DiscoveryCollector<'_>,
        deadline: Option<u64>,
    ) -> Result<DiscoveryBatchOutcome> {
        self.note_graph_inputs_mutated();
        self.intake.begin_batch();
        // A new pass restores the refresh relief sweep.
        self.refresh_queue.begin_pass();
        self.renew_pass_allowance();
        self.inputs.look_at_named_paths();
        self.budget.set_deadline(deadline);
        let result = self.apply_discovery_batch_inner(
            session,
            records,
            malformed,
            additions_allowed,
            terminal_dispatch,
            collect,
        );
        self.budget.set_deadline(None);
        result
    }
    pub(in crate::discovery::engine) fn apply_discovery_batch_inner(
        &mut self,
        session: &mut dyn EngineSession,
        records: Vec<DiscoveryRecord>,
        malformed: u64,
        additions_allowed: bool,
        terminal_dispatch: bool,
        collect: &mut DiscoveryCollector<'_>,
    ) -> Result<DiscoveryBatchOutcome> {
        // One shared teardown-deferral budget for this batch: the record
        // and loader phases below scan before the inventory tick's own
        // window (which is also conditional on the tick running), so the
        // pass owns its budget here or loader scans inherit the previous
        // tick's spent budget and file false loud gaps on busy hosts.
        self.begin_teardown_pass();
        self.charge_discovery_drain(records.len(), malformed);
        let held = if self.owned_run.is_paused_batch() {
            records.iter().map(held_record_key).collect()
        } else {
            BTreeSet::new()
        };
        self.frame.hold_records(held);
        let mut queued = self.intake.take_all();
        queued.extend(records.into_iter().map(|record| QueuedDiscoveryRecord {
            record,
            terminal_owner: None,
            terminal_exports: Vec::new(),
        }));
        self.retire_exit_order_at_ring_proof(session, &queued);
        self.record_malformed_discovery(malformed);
        let queued = match begin_discovery_batch(queued, self.update_counter_snapshot(session)) {
            Ok(records) => records,
            Err((error, records)) => {
                self.intake.put_back(records);
                if terminal_dispatch {
                    let mut no_additions = false;
                    let mut terminal_closure = PauseClosure::new(false);
                    self.retry_terminal_predispatch_failure(
                        &mut no_additions,
                        &mut terminal_closure,
                    );
                }
                return Err(error);
            }
        };
        if self.poll_global_retirement_barrier(session).is_some() {
            self.intake.put_back(queued);
            self.frame.release_held_records();
            self.publish_batch_tail(false)?;
            return Ok(DiscoveryBatchOutcome {
                changed: false,
                required_complete: false,
            });
        }
        // Only an actual ordinary frame can discharge the owed frame; a
        // backlog poll and consuming the run hint cannot make it disappear.
        self.retire.discharge_frame();
        // Before anything else is hooked or scanned. At the end of the capture
        // no hook is changed any more.
        let may_unhook = !session.mutation_stopped() && !self.graph.finishing();
        if self.module_only_active() {
            let mut changed = may_unhook && self.leave_rewritten_files(session);
            // Listed files without hooks are asked again every batch
            // (R19): this branch leaves before any refresh, so the retry
            // runs here, through the same candidate apply as elsewhere.
            // The batch owns no discovery work for any record, so the
            // apply's retirements settle locally, like the main path's.
            let mut additions_allowed = additions_allowed;
            let mut pending_views = PendingViewRetirements::new();
            changed |= self.retry_unhooked_staged_files(
                session,
                &mut additions_allowed,
                &mut pending_views,
            )?;
            if !pending_views.is_empty() {
                let mut closure = PauseClosure::new(additions_allowed && malformed == 0);
                changed |= self.process_discovery_records(
                    session,
                    &mut Vec::new(),
                    &mut pending_views,
                    &mut additions_allowed,
                    collect,
                    &mut closure,
                )?;
            }
            // Module-only: discovery records are drained (above) and
            // dropped. No record processing, loader scan, scope walk or
            // newcomer admission runs; file uprobes on the listed inodes
            // already cover every later mapper through EVENTS alone.
            // Leader exits are lifecycle transport, not a scan: tap
            // them (pending queue first, then fresh, in queue order)
            // for the semantic retire path before the drop.
            for queued in &queued {
                self.note_module_only_leader_exit(&queued.record);
            }
            self.loader.clear_scans();
            self.frame.release_held_records();
            self.publish_batch_tail(changed)?;
            // Required-complete by definition: module-only owes no
            // discovery work for any record (the pins attached before
            // release), so an owned run's pause gate confirms on the
            // armed pins instead of waiting for a scan that never runs.
            return Ok(DiscoveryBatchOutcome {
                changed,
                required_complete: true,
            });
        }
        if may_unhook {
            self.take_hooks_off_rewritten_files();
        }
        let fallback_due = self.loader.due_scans();
        let loader_arm_due = self.loader.due_arm_scans();
        let mut records = queued;
        let retained_pids: BTreeSet<_> = self
            .view_table
            .views()
            .iter()
            .map(ProcessView::pid)
            .collect();
        self.prune_group_last_records(&retained_pids);
        self.note_session_probe_scope(session);
        // hg#2: seed the full in-hand vec before the extraction below
        // splits it; inline retained-pid exits never join the deferred
        // subset, so seeding after the split would miss them.
        self.preseed_exit_order_ledger(&records);
        let mut deferred_exits = Vec::new();
        if self.admits_generations() {
            // Move-only: the deferred exits move out in encounter order;
            // both sides keep their original relative order.
            // 6.14 Option A: kind 7 defers like kind 6, so admission
            // and coalescing see it in the same pass.
            deferred_exits.extend(records.extract_if(.., |queued| {
                let record = &queued.record;
                matches!(
                    record.kind,
                    DISCOVERY_KIND_LEADER_EXIT | DISCOVERY_KIND_LEADER_EXIT_MAPPINGS
                ) && !retained_pids.contains(&((record.pid_tgid >> 32) as u32))
            }));
        }
        let mut additions_allowed = additions_allowed;
        let mut closure = PauseClosure::new(additions_allowed && malformed == 0);
        let mut pending_views = PendingViewRetirements::new();
        let leader_exit_assessments = self.leader_exit.pending().clone();
        self.settle_leader_exit_assessments(
            &leader_exit_assessments,
            &mut pending_views,
            &mut additions_allowed,
            &mut closure,
        );
        let mut changed = self.process_discovery_records(
            session,
            &mut records,
            &mut pending_views,
            &mut additions_allowed,
            collect,
            &mut closure,
        )?;
        records.extend(deferred_exits);
        if self.retire.barrier_pending() {
            self.intake.queue(records);
            self.publish_batch_tail(changed)?;
            return Ok(DiscoveryBatchOutcome {
                changed,
                required_complete: false,
            });
        }
        if terminal_dispatch
            && let Some(terminal_changed) = self.continue_terminal_batch(
                session,
                &mut additions_allowed,
                &mut pending_views,
                collect,
                &mut closure,
            )?
        {
            changed |= terminal_changed;
        }
        // Typed choke (fix2): per-process failures gap inside the service;
        // only a typed observer-fatal `?`s into the batch channel (no
        // `.context(...)`: the loop boundary downcasts it back).
        let fallback = self.service_pending_loader_scans(
            fallback_due,
            session,
            &mut additions_allowed,
            &mut pending_views,
        )?;
        changed |= fallback.changed();
        if !fallback.required_complete() {
            closure.fail();
        }
        if !pending_views.is_empty() {
            changed |= self.process_discovery_records(
                session,
                &mut Vec::new(),
                &mut pending_views,
                &mut additions_allowed,
                collect,
                &mut closure,
            )?;
        }
        if self.frame.is_live() && !terminal_dispatch && !self.owned_run.is_paused_batch() {
            let catchup = self.service_loader_arm_scans(
                loader_arm_due,
                session,
                &mut additions_allowed,
                &mut pending_views,
                !records.is_empty(),
            )?;
            changed |= catchup.changed();
            if !catchup.required_complete() {
                closure.fail();
            }
        }
        // A frame that deferred records runs no inventory pass: the next
        // frame dispatches them first, then refreshes (H-1). A head
        // episode awaiting another rotation opportunity likewise runs no
        // ordinary whole-scope tick behind its parked prefix: the next
        // opportunity services the next snapshot entry first.
        // Starvation bound: after `MAX_DEFERRED_LIVE_FRAMES` consecutive
        // deferring live frames (deferred records, or a tick that deferred
        // its own arming or export attach), this frame's tick runs anyway
        // and to completion, past the spent frame budget (its own deep-scan
        // quantum and admission bound still apply), with every view a
        // queued record names shielded. Queued records keep their ring
        // order for the next frame.
        let live_frame = self.frame.is_live()
            && !terminal_dispatch
            && !self.owned_run.is_paused_batch()
            && !self.graph.finishing();
        let tick_blocked = self.frame.is_deferred() || self.pressure.head_parked();
        let starved = live_frame && self.frame.is_starved();
        // The cleanup after an exit or a rejected file goes before the look at
        // all processes. At the end of the capture nothing is attached or
        // detached any more, so that cleanup stays queued for good and the last
        // look goes ahead. It changes no hook and names the processes with a
        // provider that it found too late.
        let cleanup_first = !(self.retire.queued().is_empty()
            && self.retire.rejected_keys().is_empty())
            && !(self.tick.final_look_is_due() && session.mutation_stopped());
        if !cleanup_first && (!tick_blocked || starved) {
            let mut tick_now = crate::attach::monotonic_ns;
            if starved {
                let protection = self.pressure_protection_for(&records, &[]);
                let saved_protection = self.pressure.widen_protection(protection);

                // Keep the operator-stop check; lift only the time budget.
                let saved_deadline = self.frame.begin_starvation_tick();
                let result = self.refresh_inventory(
                    session,
                    &mut additions_allowed,
                    &mut records,
                    &mut pending_views,
                    collect,
                    &mut closure,
                    &mut tick_now,
                );
                self.frame.end_starvation_tick(saved_deadline);
                self.pressure.restore_protection(saved_protection);

                changed |= result?;
            } else {
                changed |= self.refresh_inventory(
                    session,
                    &mut additions_allowed,
                    &mut records,
                    &mut pending_views,
                    collect,
                    &mut closure,
                    &mut tick_now,
                )?;
            }
        }
        if !records.is_empty() {
            changed |= self.process_discovery_records(
                session,
                &mut records,
                &mut pending_views,
                &mut additions_allowed,
                collect,
                &mut closure,
            )?;
        }
        if live_frame && !starved {
            // Count the block this frame actually suffered, not only the
            // state the tail record pass leaves behind: that pass resets
            // `pressure_rotation_pending` at its start, so a small batch
            // whose first pass parked a head (blocking the tick) and
            // whose tail pass then ran clean would otherwise reset the
            // starvation counter every frame and the bound would never
            // fire — under sustained churn the inventory tick then runs
            // ~never while newcomers wait unboundedly.
            self.frame
                .note_live_frame(tick_blocked || self.pressure.head_parked());
        }
        self.publish_batch_tail(changed)?;
        Ok(DiscoveryBatchOutcome {
            changed,
            required_complete: closure.required_complete() && additions_allowed,
        })
    }
}
