//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/retire.rs

use super::*;

/// One ended loader origin (R-1): the pid, admission time and pin of a
/// view removed as ExpectedRemoval. The pin holds the original task.
pub(in crate::discovery::engine) struct EndedLoaderOrigin {
    pub(in crate::discovery::engine) pid: u32,
    pub(in crate::discovery::engine) admitted_ns: u64,
    pub(in crate::discovery::engine) pin: Arc<PidPin>,
}

/// Bound for the ended-loader-origin ledger: one suffices for Pid
/// scope; cgroup/system churn evicts oldest first (fail-closed: a
/// late record without its origin stays a real loss).
pub(in crate::discovery::engine) const MAX_ENDED_LOADER_ORIGINS: usize = 32;

impl Engine {
    /// Whether no thread of `view`'s program can run again: its pidfd says
    /// so, every thread is past its last instruction, or the one thread left
    /// is in `do_exit`. The leader-exit record comes from there, so the pidfd
    /// is often not ready yet; no link is lost. Records can still come: this
    /// is not the question of who fences them out.
    pub(in crate::discovery::engine) fn group_is_over(
        &self,
        view: ProcessViewId,
    ) -> Result<bool, String> {
        let exited = self.view_table.view(view).map_or_else(
            || Err("retained process view is no longer available".to_string()),
            ProcessView::original_exited,
        );
        match exited {
            Ok(false) if self.original_ending(view) || self.program_is_leaving(view) => Ok(true),
            answer => answer,
        }
    }

    /// The program of `view` runs no more, although the kernel has not let go
    /// of it: it can make no further call, and records can still come.
    fn program_is_leaving(&self, view: ProcessViewId) -> bool {
        let mut work = crate::process::leader_exit::LeaderExitReadBudget::for_final_exit_proof(
            self.frame.deadline(),
        );
        self.view_table
            .view(view)
            .is_some_and(|view| view.sole_thread_is_leaving(&mut work))
    }

    /// Retires every selection binding that `context`'s hooks own: their
    /// coverage fails closed (a naturally closed one stays closed). The hooks
    /// of a program that has ended saw every call that it made, so theirs
    /// close naturally first: some callers come here during the run, before
    /// the capture end that would close them. A call that a counter has and
    /// no hook saw still leaves the library uncovered.
    pub(in crate::discovery::engine) fn retire_context_bindings(
        &mut self,
        context: LoaderContextId,
    ) {
        self.close_coverage_of_ended(context);
        self.selection.retire_context(context);
    }

    /// Takes `context`'s hooks away and retires its selection bindings.
    /// Whether their program has ended is asked while the hooks are on: one
    /// that ends during the detach may have called with no hook left to see.
    pub(in crate::discovery::engine) fn detach_and_retire_context(
        &mut self,
        context: LoaderContextId,
        session: &mut dyn EngineSession,
    ) -> (Vec<DynamicExportIdentity>, bool) {
        self.close_coverage_of_ended(context);
        let detached = session.detach_dynamic_context(context);
        self.selection.retire_context(context);
        detached
    }

    fn close_coverage_of_ended(&mut self, context: LoaderContextId) {
        let bindings = self.selection.bindings().values();
        let views: BTreeSet<_> = bindings
            .filter(|binding| binding.context == context)
            .map(|binding| binding.view)
            .collect();
        for view in views {
            if self.group_is_over(view) == Ok(true) && !self.became_another_program(view) {
                self.close_owned_selection_for_view(view);
            }
        }
    }

    /// Whether an `exec` of `view`'s process is on the books: the hooks did
    /// not watch the program that it became, however that one ended.
    fn became_another_program(&self, view: ProcessViewId) -> bool {
        let pid = self.view_table.view(view).map(ProcessView::pid);
        self.view_table.exec_rearm_views().contains_key(&view)
            || self.intake.pending().iter().any(|queued| {
                queued.record.kind == DISCOVERY_KIND_EXEC
                    && Some((queued.record.pid_tgid >> 32) as u32) == pid
            })
    }

    // The persistent view intent and original terminal journal retain the
    // decision across bounded Finish calls. Ordinary retirement still visits
    // the complete context set; Finish touches at most one context here.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::discovery::engine) fn retire_loader_contexts(
        &mut self,
        view: ProcessViewId,
        terminal_selection_handoffs: &mut TerminalSelectionHandoffs,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
        collect: &mut DiscoveryCollector<'_>,
        closure: &mut PauseClosure,
    ) -> Result<(bool, bool)> {
        // May mutate loader contexts below; selection retainment re-derives.
        self.publish.note_plan_moved();
        self.owned_run.doubt_initial_exec_of(view);
        let mut changed = false;
        // A pending journal owns this retirement pass: advance it once before
        // any other context of this view is touched, and never start a second
        // authority while it survives.
        if self.terminal.draining() {
            match self.continue_terminal_batch(
                session,
                additions_allowed,
                pending_views,
                collect,
                closure,
            ) {
                Ok(terminal_changed) => changed |= terminal_changed.unwrap_or(false),
                Err(error) if error.is::<IncompleteTerminalDrain>() => {
                    closure.fail();
                    self.mark_live_loss(TERMINAL_DRAIN_SUBJECT, TERMINAL_DRAIN_RETRY_REASON);
                    return Ok((changed, false));
                }
                // H5 pressure: the journal survives the episode untouched;
                // its continuation retries after the parked prefix dispatch.
                Err(error) if error.is::<PressureOrderingBlocked>() => {
                    closure.fail();
                    return Ok((changed, false));
                }
                Err(error) => return Err(error),
            }
            if self.terminal.draining() {
                return Ok((changed, false));
            }
        }
        self.retire_view_getter_context(view, session, additions_allowed, closure);
        let collected_finish = self.graph.finishing();
        for context_id in self
            .loader_registry
            .ids_for_view(view)
            .into_iter()
            .take(if collected_finish { 1 } else { usize::MAX })
        {
            self.loader.forget_context(view, context_id);
            let Some(context) = self.loader_registry.context(context_id).cloned() else {
                continue;
            };
            if self.loader_registry.is_tombstoned(context_id) {
                // A prior one-shot retirement reached its terminal state but
                // could not remove the registry entry. Never detach it twice.
            } else if context.was_attached {
                if self.terminal.draining() {
                    bail!("terminal loader drain authority is already pending");
                }
                let detach_retire_dynamic_start = crate::attach::monotonic_ns();
                let (terminal_exports, detach_failed) =
                    self.detach_and_retire_context(context_id, session);
                self.stage_timings.span(
                    crate::timing::StageKind::Attach,
                    "detach_dynamic_context",
                    detach_retire_dynamic_start,
                    crate::attach::monotonic_ns(),
                );
                if detach_failed {
                    closure.fail();
                    *additions_allowed = false;
                    self.mark_partial(
                        "live loader detach",
                        "a one-shot dynamic detach failed; replacement was blocked for this cycle",
                    );
                }
                // This action performed the original native context detach.
                // Collection and dispatch resume as separate opportunities;
                // a work yield is never an observed empty drain or a loss.
                let terminal_drain =
                    self.begin_terminal_drain(context_id, terminal_exports, || {
                        if collected_finish {
                            Err(IncompleteTerminalDrain::backlog(Vec::new(), 0).into())
                        } else {
                            collect(session)
                        }
                    });
                if terminal_drain.is_ok()
                    && let Some(records) = terminal_selection_handoffs.remove(&context_id.get())
                    && !records.is_empty()
                {
                    // Move-only: the handoff moves the records, so ownership
                    // is checked before the move; only a failed check keeps
                    // the originals for rejection.
                    let owner_ok = self
                        .terminal
                        .batch()
                        .is_some_and(|batch| batch.authority.owner == context_id);
                    if !owner_ok {
                        let error = if self.terminal.batch().is_none() {
                            anyhow!("terminal loader drain batch is missing")
                        } else {
                            anyhow!("terminal selection handoff named the wrong loader owner")
                        };
                        self.reject_terminal_selection_handoffs(records, closure);
                        return Err(error);
                    }
                    self.handoff_precharged_terminal_records(context_id, records)?;
                }
                match terminal_drain {
                    Ok(Ok((owned, malformed))) => {
                        if malformed != 0 {
                            closure.fail();
                        }
                        self.retain_terminal_batch(owned, true, malformed)?;
                        match self.dispatch_terminal_batch(
                            session,
                            additions_allowed,
                            pending_views,
                            closure,
                        )? {
                            Some(terminal_changed) => changed |= terminal_changed,
                            None => return Ok((changed, false)),
                        }
                    }
                    Ok(Err(error)) if error.is::<DeferredDiscoveryItem>() => {
                        let mut deferred = error.downcast::<DeferredDiscoveryItem>()?;
                        deferred.terminal_batch = Some(self.take_terminal_batch_for_deferred()?);
                        return Err(deferred.into());
                    }
                    // H5 pressure: the tombstoned context keeps its pending
                    // journal; no loss is marked for an episode block.
                    Ok(Err(error)) if error.is::<PressureOrderingBlocked>() => {
                        closure.fail();
                        return Ok((changed, false));
                    }
                    Ok(Err(error)) => {
                        let mut work_backlog = false;
                        if let Ok(incomplete) = error.downcast::<IncompleteTerminalDrain>() {
                            work_backlog = incomplete.backlog;
                            self.account_unvalidated_discovery(incomplete.unvalidated_records);
                            self.retain_terminal_batch(
                                incomplete.records,
                                false,
                                incomplete.malformed,
                            )?;
                        }
                        closure.fail();
                        if !work_backlog {
                            self.mark_live_loss(
                                TERMINAL_DRAIN_SUBJECT,
                                TERMINAL_DRAIN_RETRY_REASON,
                            );
                        }
                        return Ok((changed, false));
                    }
                    Err(_) => {
                        if let Some(records) = terminal_selection_handoffs.remove(&context_id.get())
                        {
                            self.reject_terminal_selection_handoffs(records, closure);
                        }
                        closure.fail();
                        *additions_allowed = false;
                        self.mark_partial(
                            "live loader retirement",
                            "an attached loader context could not enter its terminal tombstone state",
                        );
                        return Ok((changed, false));
                    }
                }
            } else if self.loader_registry.cancel_prepared(context_id).is_err() {
                *additions_allowed = false;
                self.mark_partial(
                    "live loader retirement",
                    "a prepared loader context could not be cancelled",
                );
                return Ok((changed, false));
            }
            if self.terminal_owner() == Some(context_id) {
                return Ok((changed, false));
            }
            self.settle_pending_loader_scan(
                PendingLoaderScanKey {
                    view,
                    context: context_id,
                },
                "a deferred loader memory scan was unresolved at loader context retirement",
                false,
            );
            // A context its own terminal dispatch already removed was removed
            // exactly once; only one still registered can fail to be removed.
            if self.loader_registry.context(context_id).is_some()
                && self.loader_registry.remove(context_id).is_err()
            {
                *additions_allowed = false;
                self.mark_partial(
                    "live loader retirement",
                    "a tombstoned loader context could not be removed",
                );
                return Ok((changed, false));
            }
        }
        Ok((
            changed,
            !collected_finish || self.loader_registry.ids_for_view(view).is_empty(),
        ))
    }

    /// Retains one ended loader origin (R-1): called with a view being
    /// removed as ExpectedRemoval. Only in `Scope::Pid`, and only when
    /// the pin still proves exit; anything else stays unrecorded
    /// (fail-closed). Bounded FIFO: an evicted origin's late records
    /// stay real losses.
    pub(in crate::discovery::engine) fn note_ended_loader_origin(&mut self, view: &ProcessView) {
        if !matches!(self.inputs.scope(), Scope::Pid(_)) {
            return;
        }
        if view.original_exited() != Ok(true) {
            return;
        }
        if self.retire.ended_loader_origins.len() >= MAX_ENDED_LOADER_ORIGINS {
            self.retire.ended_loader_origins.pop_front();
        }
        self.retire
            .ended_loader_origins
            .push_back(EndedLoaderOrigin {
                pid: view.pid(),
                admitted_ns: view.admitted_ns(),
                pin: view.retained_pin_arc().clone(),
            });
    }

    /// Whether a loader record with no retained view belongs to a
    /// recorded, proven-ended original (R-1): some retained origin
    /// matches by pid **and** `hook_ts_ns >= admitted_ns`, with its
    /// pin still proving exit. Never pid alone (reuse): a hook from
    /// before admission, or from a live generation, matches nothing.
    /// Uses the live pin only (no test script): twins use genuinely
    /// dead or live children.
    pub(in crate::discovery::engine) fn late_loader_record_ended(
        &self,
        pid: u32,
        hook_ts_ns: u64,
    ) -> bool {
        self.retire.ended_loader_origins.iter().any(|origin| {
            origin.pid == pid
                && hook_ts_ns >= origin.admitted_ns
                && origin.pin.original_exited() == Ok(true)
        })
    }
}
