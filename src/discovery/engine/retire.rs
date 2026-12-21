//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

impl Engine {
    /// True once a named target's expected exit has been fully finalized:
    /// its view, links, and pending work are all released. Never true for a
    /// cgroup capture, which continues when one member exits.
    pub fn expected_target_exit(&self) -> bool {
        self.expected_target_exit
    }
    /// Module-only `--pid` target-exit detection: with every discovery
    /// record dropped, retirement-driven exit arming can never fire, so
    /// the capture-end check polls the retained named view's pin
    /// directly. Generation-safe (the view's pidfd names one
    /// generation); false in every other mode and scope.
    pub(crate) fn named_target_exited(&self) -> bool {
        if !self.module_only_active() {
            return false;
        }
        let Scope::Pid(pid) = &self.scope else {
            return false;
        };
        self.views
            .iter()
            .any(|view| view.pid() == *pid && view.original_exited() == Ok(true))
    }
    /// True once the expected-target-exit wait tripped its no-progress
    /// bound: the target exited but its cleanup never drained. False on
    /// the ordinary all-clear path and when the wait never armed.
    pub fn expected_target_exit_tripped(&self) -> bool {
        self.expected_target_exit_tripped
    }
    /// Feeds the tracker's exit call tallies to the held exit-rescan
    /// records and settles each new record's coverage against what is
    /// attached now (a provider file with an attached table or slot).
    /// Called by the run loop after each exit-tap transfer and at the
    /// terminal reap.
    pub(crate) fn settle_exit_rescans(&mut self, tallies: Vec<crate::history::ExitCallTally>) {
        // Loader records still parked count as witnesses too: their loads
        // happened whether or not dispatch reached them yet.
        let parked: Vec<(u32, u64)> = self
            .pending_discovery_records
            .iter()
            .filter(|queued| loader_record_may_map(&queued.record))
            .map(|queued| {
                (
                    (queued.record.pid_tgid >> 32) as u32,
                    queued.record.hook_ts_ns,
                )
            })
            .collect();
        let witnesses_complete = self.counter_snapshot.ring_loss == 0;
        let plan = &self.plan;
        let ledger = self.budget.exit_rescans_mut();
        for (pid, hook_ts_ns) in parked {
            ledger.note_loader_witness(pid, hook_ts_ns);
        }
        ledger.note_tallies(tallies);
        ledger.settle_coverage(|key| plan_covers_file(plan, key), witnesses_complete);
    }
    /// A process held for its failed memory re-scan is decided when its
    /// view retires as an expected removal: exited (proven now) or left
    /// the scope alive (the latch stays).
    pub(super) fn settle_exit_rescan_at_removal(&mut self, owner: &ProcessView) {
        let proven = process::whole_group_proven_exited(owner);
        self.budget.exit_rescans_mut().settle_retired(
            owner.id(),
            owner.pid(),
            owner.start_time(),
            proven,
        );
    }
    /// Capture end: one bounded final exit proof for every record still
    /// pending (its view never retired as an expected removal), then the
    /// final settle. A view still held proves through its pin; a view
    /// already gone proves only by its pid naming no live process of the
    /// retained start time. Unproven, the latch stays.
    pub(crate) fn finalize_exit_rescans(&mut self, tallies: Vec<crate::history::ExitCallTally>) {
        let views = &self.views;
        self.budget.exit_rescans_mut().settle_unretired(|record| {
            // The record's own view only: an unreleased id of the same
            // pid and start time (a released id may name another process).
            match views.iter().find(|view| {
                !record.view_released
                    && view.id() == record.view
                    && view.pid() == record.pid
                    && view.start_time() == record.start_time
            }) {
                Some(view) => process::whole_group_proven_exited(view),
                None => record.start_time.is_some_and(|start_time| {
                    process::pid_generation_ended(record.pid, start_time)
                }),
            }
        });
        self.settle_exit_rescans(tallies);
    }
    /// The EVENTS ring lost records: every exit-rescan count reads
    /// unknown (a lost CALL reached no tally).
    pub(crate) fn forget_exit_rescan_counts(&mut self) {
        self.budget.exit_rescans_mut().forget_counts();
    }
    /// The owed exit-rescan records, as internal skips (pid order).
    pub(crate) fn exit_rescan_skips(&self) -> Vec<Skipped> {
        self.budget.exit_rescans().owed()
    }
    /// The public exit-rescan counts: proven-exited processes owed a
    /// record, and their captured calls (`None` when any count is unknown).
    pub(crate) fn exit_rescan_evidence(&self) -> render::ExitRescanEvidence {
        use crate::discovery::exit_rescan::{ExitCalls, ExitProof};
        let mut evidence = render::ExitRescanEvidence::default();
        let mut owed: Vec<_> = self
            .budget
            .exit_rescans()
            .records()
            .iter()
            .filter(|record| !record.silent() && record.proof == ExitProof::Proven)
            .collect();
        owed.sort_by_key(|record| (record.pid, record.admitted_ns));
        for record in owed {
            let calls = match record.calls {
                ExitCalls::Known(calls) => Some(calls),
                ExitCalls::Awaiting | ExitCalls::Unknown => None,
            };
            evidence.processes = evidence.processes.saturating_add(1);
            evidence.calls = evidence
                .calls
                .zip(calls)
                .map(|(sum, calls)| sum.saturating_add(calls));
            if evidence.list.len() < render::EXIT_RESCAN_LIST_LIMIT {
                // The path the view sampled while the group was live;
                // an exiting process is never re-read for one, so an
                // absent sample stays unknown, typed.
                let (executable, executable_unknown) = match &record.executable {
                    Some(Some(path)) => (Some(path.clone()), None),
                    Some(None) => (None, Some(render::EXIT_RESCAN_EXECUTABLE_UNREADABLE)),
                    None => (None, Some(render::EXIT_RESCAN_EXECUTABLE_NOT_RETAINED)),
                };
                evidence.list.push(render::ExitRescanEntry {
                    pid: record.pid,
                    start_time: record.start_time,
                    executable,
                    executable_unknown,
                    calls,
                    unscanned_mapping: record.covered != Some(true),
                });
            } else {
                evidence.list_dropped = evidence.list_dropped.saturating_add(1);
            }
        }
        evidence
    }
    /// Distinct live attached counting endpoints retired mid-capture
    /// with possible loss (scope, never a missed-call count): repeated
    /// retire/re-attach cycles of one endpoint count it once, and a
    /// parked zero-mapper retire counts nothing until it is promoted.
    pub(crate) fn coverage_retired_slots(&self) -> u64 {
        self.coverage_retire.retired_slots()
    }
    #[cfg(test)]
    pub(crate) fn coverage_retire_windows(
        &self,
    ) -> Vec<crate::discovery::coverage_retire::CoverageRetireWindowView> {
        self.coverage_retire.views()
    }
    #[cfg(test)]
    pub(crate) fn coverage_retire_parked(&self) -> BTreeSet<plan::ModuleId> {
        self.coverage_retire.parked_modules()
    }
    /// Snapshot the live attached cover `selected` is about to detach:
    /// one entry per session-proven attached committed slot, pairing the
    /// original index with the committed endpoint key and module ids.
    /// Attached means a retained attach-complete stamp, so retiring
    /// plan-active cover that never attached (a rejected key's slots, a
    /// conservative replay of an unattached plan) snapshots nothing and
    /// files no phantom window. Keys and module ids read from the
    /// committed plan by original index, never from the proposed
    /// replacements: a same-index rebuild can reuse the endpoint with a
    /// different stable module id. The proposed replacements ride
    /// separately as attempts by original index; each open point matches
    /// their outcomes to the original endpoints. The snapshot judges no
    /// reattach exclusion itself: the same-apply reattach is judged on
    /// outcome at each open point (early, pending, post-replace
    /// follow-up), since a planned reattach can still fail or void.
    /// `None` when the retire is not live-global (the ended arm, or an
    /// owned arm composed with same-apply reattach), on empty cover, no
    /// proven attach, or an unreadable clock. Call before any arm mutates
    /// the plan; the caller opens it once the detach commits.
    pub(super) fn coverage_retire_snapshot(
        &self,
        session: &dyn EngineSession,
        candidate: &LiveCandidate,
        selected: &[plan::Slot],
        live_global: bool,
        start_ns: Option<u64>,
        exit_proven: Option<&BTreeSet<plan::ModuleId>>,
    ) -> Option<CoverageRetireSnapshot> {
        if !live_global {
            return None;
        }
        let start_ns = start_ns?;
        let mut seen = BTreeSet::new();
        let mut attached = Vec::new();
        for slot in selected {
            if !seen.insert(slot.index) {
                continue;
            }
            let Some(committed) = self.plan.slots.get(slot.index as usize) else {
                continue;
            };
            if !self.plan.is_active(committed.index) {
                continue;
            }
            if session.slot_attached_at(committed.index).is_none() {
                continue;
            }
            let endpoint = match self.pinned.owned_timing_key(committed.object) {
                Some(object) => crate::discovery::coverage_retire::RetiredEndpoint::Keyed {
                    object,
                    file_offset: committed.file_offset,
                },
                None => crate::discovery::coverage_retire::RetiredEndpoint::Pinned {
                    object: committed.object,
                    file_offset: committed.file_offset,
                },
            };
            attached.push(RetireEntry {
                index: committed.index,
                key: plan::AttachKey::of(committed),
                modules: committed.module_ids.iter().copied().collect(),
                endpoint,
            });
        }
        if attached.is_empty() {
            return None;
        }
        let replace_attempts = candidate
            .delta
            .replace
            .iter()
            .map(|slot| slot.index)
            .collect();
        Some(CoverageRetireSnapshot {
            attached,
            replace_attempts,
            start_ns,
            exit_proven: exit_proven.cloned().unwrap_or_default(),
            remaining: {
                // A mapper remains only where a scan the candidate keeps
                // maps the object. A plan listing alone (a manifest-held
                // object whose last mapper exited) is no mapper.
                let mapped: BTreeSet<PinnedObjectId> = candidate
                    .modules
                    .iter()
                    .map(|module| module.object)
                    .collect();
                candidate
                    .plan
                    .modules
                    .iter()
                    .filter(|module| mapped.contains(&module.object))
                    .map(|module| module.id)
                    .collect()
            },
        })
    }
    /// File the retired endpoints one open point covers. A proof-backed
    /// zero-mapper endpoint parks (no window, no row, no count: no
    /// process can call into it); every other endpoint opens its
    /// modules' lossy windows and files the paired finite gap row.
    /// Empty cover files nothing; `mark_partial` dedupes the row when the
    /// early and follow-up opens of one apply both fire.
    pub(super) fn file_coverage_retire<'a>(
        &mut self,
        snapshot: &'a CoverageRetireSnapshot,
        entries: impl Iterator<Item = &'a RetireEntry>,
    ) {
        let mut lossy = false;
        for entry in entries {
            if entry.modules.is_empty() {
                continue;
            }
            if snapshot.zero_mapper_proven(entry) {
                self.coverage_retire.park(
                    &entry.modules,
                    entry.endpoint.clone(),
                    snapshot.start_ns,
                );
            } else {
                self.coverage_retire.open(
                    &entry.modules,
                    entry.endpoint.clone(),
                    snapshot.start_ns,
                );
                lossy = true;
            }
        }
        if lossy {
            self.mark_coverage_retired();
        }
    }

    pub(super) fn mark_coverage_retired(&mut self) {
        self.mark_partial(
            crate::render::COVERAGE_RETIRED_SUBJECT,
            crate::render::COVERAGE_RETIRED_REASON,
        );
    }
    /// A parked zero-mapper retire whose module is mapped again turns
    /// into a lossy window from its detach instant, so the new mapper's
    /// calls before the re-attach are disclosed. Mapped again means the
    /// committed plan lists the module and a committed scan of a live
    /// tracked view maps its object; the exited views a pending retire
    /// has not yet dropped never count. Returns whether any parked
    /// retire was promoted.
    pub(super) fn promote_remapped_coverage_retires(&mut self) -> bool {
        if !self.coverage_retire.has_parked() {
            return false;
        }
        let parked = self.coverage_retire.parked_ids();
        let listed: Vec<(plan::ModuleId, PinnedObjectId)> = self
            .plan
            .modules
            .iter()
            .filter(|module| parked.contains(&module.id))
            .map(|module| (module.id, module.object))
            .collect();
        if listed.is_empty() {
            return false;
        }
        let live_views: BTreeSet<ProcessViewId> = self.views.iter().map(ProcessView::id).collect();
        let live_objects: BTreeSet<PinnedObjectId> = self
            .modules
            .iter()
            .filter(|module| live_views.contains(&module.scanned.view))
            .map(|module| module.object)
            .collect();
        let mapped: BTreeSet<plan::ModuleId> = listed
            .into_iter()
            .filter(|(_, object)| live_objects.contains(object))
            .map(|(id, _)| id)
            .collect();
        if self
            .coverage_retire
            .promote_seen(|module| mapped.contains(&module))
            == 0
        {
            return false;
        }
        self.mark_coverage_retired();
        true
    }
    /// Close the open coverage-retire window of every module with live
    /// cover again (any plan slot of the module active). Windows are per
    /// module, so a partial revival closes only the revived module's
    /// window: the still-dark modules' records keep theirs open, never
    /// silently un-disclosing their tail loss. Runs at the end of every
    /// apply that reaches it; a window opened earlier in the same apply
    /// closes here when its module kept a plan-active slot — the
    /// partial-module retire, or a same-module mixed retire whose
    /// sibling re-attached. The slot count still forces PARTIAL, so only
    /// the window tail (never the disclosure) is cut. An unreadable
    /// clock leaves windows open (fail closed: the projection reads them
    /// open-ended instead of fabricating an end).
    pub(super) fn close_revived_coverage_windows(&mut self) {
        if !self.coverage_retire.has_open() {
            return;
        }
        let Some(now) = crate::attach::monotonic_ns() else {
            return;
        };
        let active: BTreeSet<plan::ModuleId> = self
            .plan
            .slots
            .iter()
            .filter(|slot| self.plan.is_active(slot.index))
            .flat_map(|slot| slot.module_ids.iter().copied())
            .collect();
        self.coverage_retire.close_revived(&active, now);
    }
    /// Per-process degradation for a failed first tick candidate: when the
    /// pass builds without this tick's newcomers (as a full rebuild, never
    /// the unchanged-tick fast path, so the baseline and the trials take
    /// the same path), each newcomer is tried alone, and every newcomer
    /// whose own data breaks the candidate is held back (released,
    /// counted, one named gap) while the pass commits the rest. Trials
    /// are charged to the pass time budget: at least one runs, then
    /// untried newcomers are deferred under the pending-newcomer gap.
    /// `saved_keys` is the pending rejected-key set from before the first
    /// build, restored so trial builds never leak rejections;
    /// `saved_superseded` is the pending superseded-key set likewise.
    /// Returns `None` when the failure is not attributable to single
    /// newcomers (the caller drops the pass as before). Runs only on
    /// the failure path.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn isolate_broken_newcomers(
        &mut self,
        removed: &BTreeSet<ProcessViewId>,
        refreshed: &[(ProcessViewId, Vec<ScannedModule>, PinnedObjects)],
        new_views: &mut Vec<InventoryNewView>,
        skipped: &mut Vec<Skipped>,
        declined: &BTreeSet<ProcessViewId>,
        saved_keys: BTreeSet<ObjectKey>,
        saved_superseded: BTreeSet<ObjectKey>,
        tick_now: &mut TickClock<'_>,
    ) -> Option<NewcomerIsolation> {
        if new_views.is_empty() {
            return None;
        }
        self.pending_rejected_keys = saved_keys.clone();
        self.pending_superseded_keys = saved_superseded.clone();
        self.force_full_candidate = true;
        let baseline = self.inventory_candidate(removed, refreshed, &[], skipped.clone(), declined);
        self.force_full_candidate = false;
        let baseline = baseline.ok()?;
        let baseline_keys = self.pending_rejected_keys.clone();
        let baseline_superseded = self.pending_superseded_keys.clone();
        let mut broken = Vec::new();
        let mut tried = 0;
        for index in 0..new_views.len() {
            if index > 0 && self.isolation_budget_spent(index, &mut *tick_now) {
                break;
            }
            tried += 1;
            if self
                .inventory_candidate(
                    removed,
                    refreshed,
                    &new_views[index..=index],
                    skipped.clone(),
                    declined,
                )
                .is_err()
            {
                broken.push(index);
            }
        }
        if broken.is_empty() && tried == new_views.len() {
            // The caller drops the pass: keep the baseline's fail-closed
            // rejections for refreshed views queued, as the failed first
            // build had them, without any trial's.
            self.pending_rejected_keys = baseline_keys;
            self.pending_superseded_keys = baseline_superseded;
            return None;
        }
        let pass = self.inventory_passes;
        let mut held = BTreeSet::new();
        let mut released = Vec::with_capacity(new_views.len() - tried + broken.len());
        let untried = new_views.split_off(tried);
        let deferred: BTreeSet<u32> = untried.iter().map(|(view, _, _)| view.pid()).collect();
        released.extend(untried);
        for index in broken.into_iter().rev() {
            let entry = new_views.remove(index);
            let pid = entry.0.pid();
            held.insert(pid);
            let start_time = entry.0.start_time();
            let hold = self.held_back.entry(pid).or_insert(HeldBack {
                strikes: 0,
                retry_pass: 0,
                start_time,
            });
            if hold.strikes == 0 {
                self.held_back_total = self.held_back_total.saturating_add(1);
            }
            hold.strikes = hold.strikes.saturating_add(1);
            hold.start_time = start_time;
            hold.retry_pass =
                pass.saturating_add(HELD_BACK_RETRY_BASE_PASSES << (hold.strikes - 1).min(6));
            released.push(entry);
        }
        self.release_unadmitted_views(released);
        if !held.is_empty() {
            self.mark_partial(HELD_BACK_SUBJECT, HELD_BACK_REASON);
        }
        if !deferred.is_empty() {
            skipped.push(
                skip_dedup::DeferralReason::NewcomerIsolation {
                    pending: tried + deferred.len(),
                    admitted: new_views.len(),
                    limit: self.scheduler.max_new_views_per_tick(),
                }
                .skipped("live discovery tick"),
            );
        }
        let candidate = if new_views.is_empty() && deferred.is_empty() {
            // Every newcomer was broken: the baseline is the final candidate.
            self.pending_rejected_keys = baseline_keys;
            self.pending_superseded_keys = baseline_superseded;
            baseline
        } else {
            self.pending_rejected_keys = saved_keys;
            self.pending_superseded_keys = saved_superseded;
            self.inventory_candidate(removed, refreshed, new_views, skipped.clone(), declined)
                .ok()?
        };
        Some(NewcomerIsolation {
            candidate,
            held,
            deferred,
        })
    }
    /// A retained generation changed under an operation that needed it. Loss —
    /// unless the retained original pin *proves* the process simply ended, the
    /// same authority `queue_retirement` and the live-record rule already use:
    /// a `--cgroup` capture of a workload that forks per unit of work loses a
    /// generation mid-arm every time one of its subprocesses finishes, and that
    /// is the ordinary end of a process. Timing proof goes either way.
    #[track_caller]
    pub(super) fn mark_generation_change(
        &mut self,
        view: ProcessViewId,
        subject: &str,
        reason: &str,
    ) {
        // A group in its final exit has ended too: it can never call or
        // load again, even before its pin reports the exit.
        if self.original_exited(view) || self.original_ending(view) {
            self.invalidate_causal_timing();
            return;
        }
        self.mark_live_loss(subject, reason);
    }
    #[track_caller]
    pub(super) fn mark_live_loss(&mut self, subject: &str, reason: &str) {
        self.owned_initial_exec = None;
        self.invalidate_causal_timing();
        self.mark_partial(subject, reason);
    }
    /// The retirement justification for one view's committed pins
    /// (admission owner 3): liveness-derived, one place. `None`
    /// means the generation is unreadable — fail closed (keep pins
    /// + named gap) instead of retiring it.
    pub(crate) fn retirement_proof_for(&self, view: ProcessViewId) -> Option<RetirementProof> {
        let Some(live) = self.views.iter().find(|held| held.id() == view) else {
            return classify_retirement(false, Err("untracked".to_string()));
        };
        classify_retirement(true, live.original_generation_state())
    }
    /// The ONE exit-proof decider for loader-work consequences: every
    /// loader scan/record failure settlement (catch-up arms, deferred
    /// fallback, announced/zero-state records, missing-mapping reject,
    /// unreadable-view precheck) and every silent discard consults this
    /// function, never the bare predicate directly, so the proven-exit
    /// consequence can never diverge between arms. The predicate stays
    /// bare and honest (only `Ok(true)` proves); only the consequence
    /// is decided here. Non-loader lifecycle/retirement readers keep
    /// the bare predicate (different question, tabled in the report).
    pub(super) fn exit_proven(&self, view: ProcessViewId) -> bool {
        self.original_exited(view)
    }

    /// Retires every selection binding that `context`'s hooks own: their
    /// coverage fails closed (a naturally closed one stays closed).
    pub(super) fn retire_context_bindings(&mut self, context: LoaderContextId) {
        for binding in self.selection_bindings.values_mut() {
            if binding.context == context {
                binding.retired = true;
                binding.coverage.retire();
            }
        }
    }

    // The persistent view intent and original terminal journal retain the
    // decision across bounded Finish calls. Ordinary retirement still visits
    // the complete context set; Finish touches at most one context here.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn retire_loader_contexts(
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
        self.plan_rebuild_stable = false;
        if self
            .owned_initial_exec
            .is_some_and(|initial| initial.view == view)
        {
            self.owned_initial_exec = None;
        }
        let mut changed = false;
        // A pending journal owns this retirement pass: advance it once before
        // any other context of this view is touched, and never start a second
        // authority while it survives.
        if self.terminal_journal.is_some() {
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
            if self.terminal_journal.is_some() {
                return Ok((changed, false));
            }
        }
        self.retire_view_getter_context(view, session, additions_allowed, closure);
        let collected_finish = self.collected_finish_actions.is_some();
        for context_id in self
            .loader_registry
            .ids_for_view(view)
            .into_iter()
            .take(if collected_finish { 1 } else { usize::MAX })
        {
            self.pending_loader_arm_scans.remove(&PendingLoaderScanKey {
                view,
                context: context_id,
            });
            let Some(context) = self.loader_registry.context(context_id).cloned() else {
                continue;
            };
            if self.loader_registry.is_tombstoned(context_id) {
                // A prior one-shot retirement reached its terminal state but
                // could not remove the registry entry. Never detach it twice.
            } else if context.was_attached {
                if self.terminal_journal.is_some() {
                    bail!("terminal loader drain authority is already pending");
                }
                let detach_retire_dynamic_start = crate::attach::monotonic_ns();
                let (terminal_exports, detach_failed) = session.detach_dynamic_context(context_id);
                self.stage_timings.span(
                    crate::timing::StageKind::Attach,
                    "detach_dynamic_context",
                    detach_retire_dynamic_start,
                    crate::attach::monotonic_ns(),
                );
                for binding in self.selection_bindings.values_mut() {
                    if binding.context == context_id {
                        binding.retired = true;
                        binding.coverage.retire();
                    }
                }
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
                        .terminal_batch
                        .as_ref()
                        .is_some_and(|batch| batch.authority.owner == context_id);
                    if !owner_ok {
                        let error = if self.terminal_batch.is_none() {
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

    /// Whether an inventory preflight's stale views include a generation
    /// that was *lost*, not one that merely ended. A newly opened view is
    /// counted as before; a retained view whose original pin proves it exited
    /// is the process ending, which `queue_retirement` turns into an expected
    /// removal — and for a named target, the ordinary end of the capture.
    /// Asked before the retirement drops the view, while the pin is still held.
    pub(super) fn inventory_preflight_lost_generation(
        &self,
        retained_stale: &BTreeSet<ProcessViewId>,
        stale: &BTreeSet<ProcessViewId>,
    ) -> bool {
        self.retained_generation_lost(retained_stale)
            || stale.iter().any(|view| !retained_stale.contains(view))
    }

    /// Whether any of these retained views changed generation other than by
    /// a provable exit of its original process.
    pub(super) fn retained_generation_lost(
        &self,
        retained_stale: &BTreeSet<ProcessViewId>,
    ) -> bool {
        retained_stale
            .iter()
            .any(|view| !self.original_exited(*view))
    }

    pub(super) fn queue_inventory_retirements(
        &mut self,
        retirement_views: &BTreeSet<ProcessViewId>,
        stale: &BTreeSet<ProcessViewId>,
        departed: &BTreeSet<ProcessViewId>,
        pending_views: &mut PendingViewRetirements,
    ) {
        // One final-exit read budget for the whole batch.
        let mut work = crate::process::leader_exit::LeaderExitReadBudget::for_final_exit_proof();
        for view in retirement_views {
            let cause = if stale.contains(view) {
                RetirementCause::GenerationLost
            } else if departed.contains(view) {
                self.ready_expected_removals.insert(*view);
                RetirementCause::ExpectedRemoval
            } else {
                RetirementCause::ExecRefresh
            };
            self.queue_retirement_within(*view, cause, pending_views, &mut work);
        }
    }

    /// The one place every retirement intent is recorded, and therefore the one
    /// place that decides whether a generation that is no longer current was
    /// *lost* or simply *ended*. `still_the_same()` is false for both, so every
    /// caller that only asks that question hands this an incoming
    /// `GenerationLost`; the retained original pin is the stronger authority and
    /// `run` already treats it as definitive (`should_finish`, src/run.rs). A
    /// pin that proves the original exited names the ordinary leader-exit
    /// transition, so the capture ends instead of failing — the `LEADER_EXIT`
    /// record is still in the ring when the pidfd is already readable, and a
    /// short-lived target loses that race almost every time. A loss report
    /// the pin contradicts (it re-reads Current) or cannot judge (its
    /// observation failed, or no view is retained) is declined with a
    /// partial mark — never recorded, never sticky — and the next pass
    /// re-checks: a real exit is persistent, so deferral cannot hide one,
    /// while recording loss without positive evidence of change aborted
    /// live captures (E17 midfinal: an unprovable pin for a live caller
    /// skipped every terminal COUNT/EVIDENCE record). The exit verdict is
    /// observed once per call: a positive proof is reused below, so a later
    /// observation failure cannot overwrite it with fatal loss. An
    /// already-recorded loss stays sticky: only the incoming cause is
    /// reclassified.
    #[track_caller]
    pub(super) fn queue_retirement(
        &mut self,
        view: ProcessViewId,
        cause: RetirementCause,
        pending_views: &mut PendingViewRetirements,
    ) {
        self.queue_retirement_within(
            view,
            cause,
            pending_views,
            &mut crate::process::leader_exit::LeaderExitReadBudget::for_final_exit_proof(),
        );
    }

    /// [`Self::queue_retirement`] charging its final-exit proof to a
    /// caller-owned budget, so batch callers share one bound. It tracks
    /// its caller, so the loss witness names the real enqueue site.
    #[track_caller]
    pub(super) fn queue_retirement_within(
        &mut self,
        view: ProcessViewId,
        mut cause: RetirementCause,
        pending_views: &mut PendingViewRetirements,
        work: &mut crate::process::leader_exit::LeaderExitReadBudget,
    ) {
        #[cfg(test)]
        {
            self.last_retirement_caller_line_for_test = Some(std::panic::Location::caller().line());
        }
        // One exit observation per call: a positive proof below must
        // survive a later observation failure instead of becoming fatal
        // loss, so the merge reuses this verdict and never re-reads.
        let proven_exited = cause == RetirementCause::GenerationLost && self.original_exited(view);
        // A declined report has no side effects at all: re-verify before
        // clearing exec state, merging causes, or settling loader scans.
        if cause == RetirementCause::GenerationLost && !proven_exited {
            match self.retained_generation_state(view) {
                // A group in its final exit has ended even while its pidfd
                // is not ready yet: retire it as an expected end, like a
                // proven exit, instead of deferring with a gap.
                Some(Ok(OriginalGenerationState::Current))
                    if self.original_ending_within(view, work) =>
                {
                    cause = RetirementCause::ExpectedRemoval;
                }
                Some(Ok(OriginalGenerationState::Current)) | Some(Err(_)) | None => {
                    self.mark_partial(
                        "live discovery generation",
                        "a stale generation report was contradicted or unprovable on pin recheck; retirement deferred",
                    );
                    return;
                }
                // The exit/reuse won the race after the stale report (or
                // after the first exit check): retire as an expected end,
                // mapped directly without a third pin read.
                Some(Ok(OriginalGenerationState::Exited | OriginalGenerationState::Reused)) => {
                    cause = RetirementCause::ExpectedRemoval;
                }
            }
        }
        if self
            .owned_initial_exec
            .is_some_and(|initial| initial.view == view)
        {
            self.owned_initial_exec = None;
        }
        let incoming = cause;
        let previous = self.retirement_intents.get(&view).copied();
        let cause = if cause == RetirementCause::GenerationLost && proven_exited {
            RetirementCause::ExpectedRemoval
        } else {
            cause
        };
        let cause = previous.map_or(cause, |current| current.merge(cause));
        if cause != RetirementCause::ExpectedRemoval
            && self
                .ended_pid_retirement
                .as_ref()
                .is_some_and(|ended| ended.owner.id() == view)
        {
            self.ended_pid_retirement = None;
        }
        let pending_reason = match cause {
            RetirementCause::ExpectedRemoval => {
                "a deferred loader memory scan was unresolved at expected process exit"
            }
            RetirementCause::ExecRefresh | RetirementCause::GenerationLost => {
                "a deferred loader memory scan was unresolved at loader context retirement"
            }
        };
        self.settle_pending_loader_scans_for_view(
            view,
            pending_reason,
            cause == RetirementCause::ExpectedRemoval,
        );
        if cause != RetirementCause::ExpectedRemoval {
            self.ready_expected_removals.remove(&view);
        }
        self.retirement_intents.insert(view, cause);
        pending_views
            .entry(view)
            .and_modify(|current| *current = current.merge(cause))
            .or_insert(cause);

        if let Some(pid) = self
            .views
            .iter()
            .find(|candidate| candidate.id() == view)
            .map(ProcessView::pid)
        {
            match cause {
                RetirementCause::ExpectedRemoval => {
                    self.clear_refresh_for_view(view, pid);
                    // The view is leaving, so its pending poll dies with it:
                    // no rescan will settle it, and the removal evidence is
                    // its publication (F1).
                    self.polled_pids.remove(&pid);
                }
                RetirementCause::ExecRefresh | RetirementCause::GenerationLost => {
                    self.request_refresh(pid, crate::attach::monotonic_ns());
                }
            }
        }
        if cause == RetirementCause::GenerationLost
            && previous != Some(RetirementCause::GenerationLost)
        {
            let reason =
                "a retained process generation changed and was scheduled for conservative cleanup";
            if matches!(self.scope, Scope::Pid(_)) {
                // The first named-generation loss terminates this capture:
                // one bounded witness, without per-record/per-PID history in
                // multi-process captures. This is a later observation, not a
                // replacement for the check that originally refused authority.
                let retained = self.views.iter().find(|candidate| candidate.id() == view);
                let pid = retained.map_or(0, ProcessView::pid);
                let original = match retained.map(ProcessView::original_generation_state) {
                    Some(Ok(OriginalGenerationState::Current)) => "Current",
                    Some(Ok(OriginalGenerationState::Exited)) => "Exited",
                    Some(Ok(OriginalGenerationState::Reused)) => "Reused",
                    Some(Err(_)) => "Unproven",
                    None => "Missing",
                };
                self.mark_live_loss(
                    "live discovery generation",
                    &format!(
                        "{reason}; view={} pid={pid} enqueue_line={} incoming={incoming:?} previous={previous:?} original={original} cancel_at_enqueue={}",
                        view.0,
                        std::panic::Location::caller().line(),
                        self.cancellation_requested(),
                    ),
                );
            } else {
                self.mark_live_loss("live discovery generation", reason);
            }
        }
    }

    /// Retains one ended loader origin (R-1): called with a view being
    /// removed as ExpectedRemoval. Only in `Scope::Pid`, and only when
    /// the pin still proves exit; anything else stays unrecorded
    /// (fail-closed). Bounded FIFO: an evicted origin's late records
    /// stay real losses.
    pub(super) fn note_ended_loader_origin(&mut self, view: &ProcessView) {
        if !matches!(self.scope, Scope::Pid(_)) {
            return;
        }
        if view.original_exited() != Ok(true) {
            return;
        }
        if self.ended_loader_origins.len() >= MAX_ENDED_LOADER_ORIGINS {
            self.ended_loader_origins.pop_front();
        }
        self.ended_loader_origins.push_back(EndedLoaderOrigin {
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
    pub(super) fn late_loader_record_ended(&self, pid: u32, hook_ts_ns: u64) -> bool {
        self.ended_loader_origins.iter().any(|origin| {
            origin.pid == pid
                && hook_ts_ns >= origin.admitted_ns
                && origin.pin.original_exited() == Ok(true)
        })
    }

    /// Whether `view`'s original thread group has exited or is in its
    /// final exit, so it can never run user code again: no further
    /// provider call and no further load can come from it. A per-process
    /// arm or hook that failed on such a group loses nothing a success at
    /// the same moment would have covered. Unlike `original_exited`, it
    /// never consumes a scripted pin answer.
    pub(super) fn original_ending(&self, view: ProcessViewId) -> bool {
        self.original_ending_within(
            view,
            &mut crate::process::leader_exit::LeaderExitReadBudget::for_final_exit_proof(),
        )
    }

    /// [`Self::original_ending`] charged to a caller-owned budget, so a
    /// loop over many views shares one bound; exhaustion answers false.
    pub(super) fn original_ending_within(
        &self,
        view: ProcessViewId,
        work: &mut crate::process::leader_exit::LeaderExitReadBudget,
    ) -> bool {
        // The test override still charges the shared budget, so a test can
        // show a batch running out of it.
        #[cfg(test)]
        if self.final_exit_views_for_test.contains(&view) {
            return work.spend(1);
        }
        self.views
            .iter()
            .find(|candidate| candidate.id() == view)
            .is_some_and(|retained| retained.final_exit_in_progress_within(work))
    }

    #[cfg(test)]
    pub(crate) fn set_final_exit_for_test(&mut self, view: ProcessViewId) {
        self.final_exit_views_for_test.insert(view);
    }

    /// Whether a tick stopped by queued retirements postpones only the
    /// cleanup of ended groups: no newcomer, no refreshed live view, no
    /// rejected retry, and every queued retirement on a gone generation.
    /// Only a leaving retirement (a proven exit, an accepted generation
    /// loss, or a ready intake proof) queues a view that is no longer
    /// retained, so a released view is a gone generation; a retained one
    /// — an unscanned live context — counts only while its group is
    /// ending.
    pub(crate) fn postpones_only_ending_cleanup(
        &self,
        no_new_views: bool,
        no_refreshed_views: bool,
    ) -> bool {
        // One bound for the whole batch: a large retirement set spends at
        // most one proof's budget, and a spent budget keeps the gap.
        self.postpones_only_ending_cleanup_within(
            no_new_views,
            no_refreshed_views,
            &mut crate::process::leader_exit::LeaderExitReadBudget::for_final_exit_proof(),
        )
    }

    /// [`Self::postpones_only_ending_cleanup`] charging every retained
    /// view's final-exit proof to one caller-owned budget.
    pub(super) fn postpones_only_ending_cleanup_within(
        &self,
        no_new_views: bool,
        no_refreshed_views: bool,
        work: &mut crate::process::leader_exit::LeaderExitReadBudget,
    ) -> bool {
        no_new_views
            && no_refreshed_views
            && self.pending_rejected_keys.is_empty()
            && self.pending_retirements.iter().all(|view| {
                !self.views.iter().any(|retained| retained.id() == *view)
                    || self.original_ending_within(*view, work)
            })
    }

    /// Whether this view's retained original pin *proves* its process exited.
    /// A poll failure or a dropped view is not exit evidence and stays false,
    /// so an unprovable loss is never downgraded.
    pub(super) fn original_exited(&self, view: ProcessViewId) -> bool {
        #[cfg(test)]
        if let Some(answer) = self.pop_pin_probe_exited() {
            return answer == Ok(true);
        }
        self.views
            .iter()
            .find(|candidate| candidate.id() == view)
            .is_some_and(|retained| retained.original_exited() == Ok(true))
    }

    /// The retained pin's generation verdict for `view`: `None` when no
    /// view is retained. The one place `queue_retirement` re-verifies a
    /// loss report, so tests script the race there instead of in the pin.
    pub(super) fn retained_generation_state(
        &self,
        view: ProcessViewId,
    ) -> Option<Result<OriginalGenerationState, String>> {
        #[cfg(test)]
        if let Some(answer) = self.pop_pin_probe_state() {
            return answer;
        }
        self.views
            .iter()
            .find(|candidate| candidate.id() == view)
            .map(|retained| retained.original_generation_state())
    }

    #[track_caller]
    pub(super) fn queue_apply_outcome(
        &mut self,
        outcome: &ApplyOutcome,
        pending_views: &mut PendingViewRetirements,
    ) {
        // Both an accepted candidate and a conservative cleanup consumed the
        // retry intent they were built from. Refusal and worker deferral retain it.
        if outcome.retains_intent() {
            self.pending_rejected_keys
                .extend(outcome.newly_rejected_keys.iter().copied());
        } else {
            self.pending_rejected_keys
                .retain(|key| !outcome.newly_rejected_keys.contains(key));
        }
        for context_id in &outcome.missing_contexts {
            let Some(context) = self.loader_registry.context(*context_id) else {
                continue;
            };
            let view = context.spec.view;
            self.queue_retirement(view, RetirementCause::ExecRefresh, pending_views);
        }
        self.queue_stale_views(&outcome.stale_views, pending_views);
    }

    /// Only a *named* target's expected removal can end a capture: a cgroup
    /// capture continues when one member exits and stops only by its normal
    /// capture policy. One place decides that, so the two scopes cannot drift.
    pub(super) fn arm_expected_target_exit(&mut self, view: ProcessViewId) {
        if matches!(self.scope, Scope::Pid(_)) {
            let blocked = self.snapshot_expected_target_exit_blocked(view);
            self.expected_target_exit_pending = Some(view);
            self.expected_target_exit_since = Some(std::time::Instant::now());
            self.expected_target_exit_blocked = Some(blocked);
        }
    }

    /// Snapshots the blocking set behind the expected-target-exit wait:
    /// the same conjuncts `finalize_expected_target_exit` needs empty
    /// for its all-clear.
    pub(super) fn snapshot_expected_target_exit_blocked(
        &self,
        view: ProcessViewId,
    ) -> ExpectedTargetExitBlocked {
        ExpectedTargetExitBlocked {
            views: self.views.len(),
            intents: self.retirement_intents.len(),
            retirements: self.pending_retirements.len(),
            ended: self.ended_pid_retirement.is_some(),
            rejected: self.pending_rejected_keys.len(),
            loader_ids: self.loader_registry.ids_for_view(view).len(),
            journal: self.terminal_journal.is_some(),
            batch: self.terminal_batch.is_some(),
            records: self.pending_discovery_records.len(),
        }
    }

    pub(super) fn finalize_expected_target_exit(&mut self) {
        let Some(view) = self.expected_target_exit_pending else {
            return;
        };
        let blocked = self.snapshot_expected_target_exit_blocked(view);
        if blocked == ExpectedTargetExitBlocked::CLEAR {
            self.expected_target_exit_pending = None;
            self.expected_target_exit_blocked = None;
            self.expected_target_exit = true;
            return;
        }
        if self.expected_target_exit {
            // Already latched — owned `run` settlement, or an all-clear
            // behind a re-armed pending: no wait is outstanding, so there
            // is nothing to bound and no PARTIAL mark to add. `run`
            // behaviour is unchanged.
            return;
        }
        // Drain progress restarts the no-progress clock: a retirement
        // settled, a loader id cleared, or a parked record finalized (see
        // `ExpectedTargetExitBlocked`). Progress drops below the low-water
        // marks and sets them to the current snapshot; a stall leaves the
        // marks alone, so an out-and-back cycle cannot keep resetting the
        // clock. Only a stall with no progress trips the bound below.
        let now = std::time::Instant::now();
        match self.expected_target_exit_blocked {
            Some(previous) if blocked.drained_since(&previous) => {
                self.expected_target_exit_since = Some(now);
                self.expected_target_exit_blocked = Some(blocked);
            }
            None => {
                self.expected_target_exit_blocked = Some(blocked);
            }
            Some(_) => {}
        }
        // The trip is suppressed after an operator stop and during the
        // collected finish: once the operator asked the capture to stop, or
        // the collected finish has started, no trip mark is added. A stop
        // at `--duration` expiry sets no cancel flag, so it can still
        // trip: the target really exited and the stall is real. The
        // all-clear latch above still runs everywhere.
        if self.cancellation_requested() || self.collected_finish_actions.is_some() {
            return;
        }
        // A retirement cleanup that stays queued must not hold a
        // `profile --pid` capture open past its target's exit forever:
        // when the armed wait makes no drain progress for the whole
        // no-progress bound, end the wait with a named PARTIAL reason and
        // keep the calls collected so far. The arm proves the target
        // exited, so the bound can only trip after the exit — never while
        // the target is alive.
        let since = *self.expected_target_exit_since.get_or_insert(now);
        let stalled = since.elapsed();
        if stalled >= EXPECTED_TARGET_EXIT_NO_PROGRESS_TIMEOUT {
            self.mark_partial(
                "live discovery transaction",
                &format!(
                    "the named target exited but its cleanup was still pending after {}s; \
                     the capture ends with the calls collected so far",
                    stalled.as_secs()
                ),
            );
            self.expected_target_exit_pending = None;
            self.expected_target_exit_blocked = None;
            self.expected_target_exit = true;
            self.expected_target_exit_tripped = true;
        }
    }

    pub(super) fn queue_conservative_outcome(
        &mut self,
        outcome: &ApplyOutcome,
        retirements: &BTreeSet<ProcessViewId>,
        rejected_keys: &BTreeSet<ObjectKey>,
        pending_views: &mut PendingViewRetirements,
    ) -> bool {
        self.queue_apply_outcome(outcome, pending_views);
        if !outcome.retains_intent() {
            self.pending_retirements
                .retain(|view| !retirements.contains(view));
            self.pending_rejected_keys
                .retain(|key| !rejected_keys.contains(key));
        }
        outcome.changed
    }

    pub(super) fn replay_pending_conservative(
        &mut self,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
    ) -> ApplyOutcome {
        self.freshen_newcomer_marks();
        let retirements = self.pending_retirements.clone();
        let keys = self.pending_rejected_keys.clone();
        let exit_proven = self.exit_proven_retire_modules(&retirements, &keys);
        let candidate = match self.conservative_candidate(&retirements, &keys) {
            Ok(candidate) => candidate,
            Err(_) => {
                *additions_allowed = false;
                self.mark_partial(
                    "live discovery transaction",
                    "a pending conservative candidate could not be rebuilt and remains queued",
                );
                return ApplyOutcome::default();
            }
        };
        let mut no_additions = false;
        let ended = self.ended_pid_retirement.take();
        let outcome = match self.apply_candidate_with_ended(
            session,
            candidate,
            &mut no_additions,
            false,
            &[],
            ended
                .as_ref()
                .filter(|ended| retirements.contains(&ended.owner.id())),
            Some(&exit_proven),
        ) {
            Ok(outcome) => outcome,
            Err(_) => {
                self.ended_pid_retirement = ended;
                *additions_allowed = false;
                self.mark_partial(
                    "live discovery transaction",
                    "a pending conservative candidate could not be applied and remains queued",
                );
                return ApplyOutcome::default();
            }
        };
        // The apply's own detach flag, not growth of the session's detach
        // failures: a detach that fails before any link mutation records no
        // failure there but still blocked additions (PD-T3-1).
        if !outcome.accepted() || outcome.detach_failed {
            *additions_allowed = false;
        }
        if outcome.retains_intent() {
            self.ended_pid_retirement = ended;
        }
        self.record_apply_timing(&outcome);
        self.queue_conservative_outcome(&outcome, &retirements, &keys, pending_views);
        let pending = &self.pending_retirements;
        self.exit_proven_views.retain(|view| pending.contains(view));
        outcome
    }

    /// Committed modules whose every mapper this conservative replay
    /// retires was proven exited by its original-process pin (an
    /// ExpectedRemoval that dropped the view). A module also mapped by a
    /// retiring view without that proof (a lost generation, an unproven
    /// removal) is not proven; nor is anything when the replay also
    /// retries rejected keys (a rejected object's mappers stay alive).
    /// Whether a mapper remains outside the retirements is judged per
    /// endpoint against the candidate at the open point.
    pub(super) fn exit_proven_retire_modules(
        &self,
        retirements: &BTreeSet<ProcessViewId>,
        keys: &BTreeSet<ObjectKey>,
    ) -> BTreeSet<plan::ModuleId> {
        if !keys.is_empty() || retirements.is_empty() {
            return BTreeSet::new();
        }
        let live: BTreeSet<ProcessViewId> = self.views.iter().map(ProcessView::id).collect();
        let proven: BTreeSet<ProcessViewId> = retirements
            .iter()
            .copied()
            .filter(|view| self.exit_proven_views.contains(view) && !live.contains(view))
            .collect();
        self.zero_mapper_modules(&proven)
    }

    /// Committed modules whose every committed mapper is one of
    /// `proven_gone` (views whose generation provably left the scope).
    /// Any other committed scan of the same object — a retained,
    /// refreshed or unproven view, or a stale entry whose view is not in
    /// the set — keeps the object unproven, so the retire stays lossy.
    /// Whether the candidate still plans a mapper is judged per endpoint
    /// at the open point.
    pub(super) fn zero_mapper_modules(
        &self,
        proven_gone: &BTreeSet<ProcessViewId>,
    ) -> BTreeSet<plan::ModuleId> {
        if proven_gone.is_empty() {
            return BTreeSet::new();
        }
        let mut proven = BTreeSet::new();
        let mut unproven = BTreeSet::new();
        for module in &self.modules {
            if proven_gone.contains(&module.scanned.view) {
                proven.insert(module.object);
            } else {
                unproven.insert(module.object);
            }
        }
        self.plan
            .modules
            .iter()
            .filter(|module| proven.contains(&module.object) && !unproven.contains(&module.object))
            .map(|module| module.id)
            .collect()
    }

    /// No candidate or native application is necessary if this exact retired
    /// owner is already absent from every graph input. Other IDs and rejected
    /// keys remain owned. In particular an ended-pid native proof is not
    /// discarded as if it had been applied.
    pub(super) fn settle_unreferenced_collected_retirement(&mut self) -> bool {
        let Some(view) = self.pending_retirements.first().copied() else {
            return false;
        };
        if self.names_view_bounded(view) {
            return false;
        }
        self.pending_retirements.remove(&view);
        self.finalize_expected_target_exit();
        true
    }

    /// Poll only the current Session allocation's ticket. Ordinary live work
    /// stays blocked on both pending and refused ownership. Carry the actual
    /// verdict so collected Finish can end incompletely on refusal while
    /// retaining the quarantine. Only settlement owes an ordinary scoped frame.
    pub(super) fn poll_global_retirement_barrier(
        &mut self,
        session: &mut dyn EngineSession,
    ) -> Option<(RetirementPoll, BacklogOutcome)> {
        let ticket = self.pending_global_retirement.as_ref()?;
        let poll = session.poll_global_retirement(ticket);
        let settled = match poll {
            RetirementPoll::Pending => false,
            RetirementPoll::Refused => {
                if !self.counters.object_skips.iter().any(|skip| skip.subject == "global native retirement" && skip.reason == "original static ownership remains uncertain; replacement admission is blocked") {
                    self.mark_partial(
                    "global native retirement",
                    "original static ownership remains uncertain; replacement admission is blocked",
                    );
                }
                false
            }
            RetirementPoll::Settled => {
                self.pending_global_retirement = None;
                if !self.cancellation_requested() && !session.mutation_stopped() {
                    self.immediate_exec_recovery_frame = true;
                    self.global_retirement_frame_owed = true;
                }
                true
            }
        };
        Some((
            poll,
            BacklogOutcome {
                changed: false,
                progressed: settled,
                pending: self.discovery_backlog_pending(session.staged_discovery_len()),
            },
        ))
    }

    /// Recomputes which retired targets the next rebuild may revive onto
    /// their old indices: Detailed policy only, no pending retirement,
    /// observed physically detached on two consecutive refreshes, and
    /// counts proved final. Runs after every candidate application, so
    /// the merge it feeds always reads fresh session truth.
    pub(super) fn refresh_revivable(&mut self, session: &dyn EngineSession) {
        let retired = self.plan.retired_slots();
        self.revival_finalized
            .retain(|slot| retired.contains(&(*slot as usize)));
        self.revival_observed_detached
            .retain(|slot| retired.contains(&(*slot as usize)));
        let detailed = matches!(
            self.plan.admission_policy(),
            plan::AdmissionPolicy::Detailed(_)
        );
        let mut detached_now = if detailed {
            session.revival_detached(self.plan.retired_slots())
        } else {
            BTreeSet::new()
        };
        // Worker-owned links read detached in the registry while their
        // probes are still live: never observe ticket-covered slots, and
        // clear nothing while a ticket is pending at all.
        let pending = self.pending_global_retirement.is_some();
        if let Some(ticket) = &self.pending_global_retirement {
            for index in ticket.retired_slots() {
                detached_now.remove(index);
            }
        }
        let mut revivable = BTreeMap::new();
        if detailed && !pending {
            for (key, remembered) in self.plan.retired_keys() {
                for semantic in [true, false] {
                    let Some(position) = remembered.get(semantic) else {
                        continue;
                    };
                    let slot = position as u32;
                    if !detached_now.contains(&slot)
                        || !self.revival_observed_detached.contains(&slot)
                    {
                        continue;
                    }
                    if !self.revival_finalized.contains(&slot) && session.revival_finalized(slot) {
                        self.revival_finalized.insert(slot);
                    }
                    if self.revival_finalized.contains(&slot) {
                        plan::remember_retired(&mut revivable, *key, position, semantic);
                    }
                }
            }
            // View-collapse fix8 F1: withheld cells the post-attach
            // excision could not safely reclaim retry in place. Re-clear
            // each seed whose key is still retired at its remembered
            // position with the same slot — the key reoccupies its own
            // retired index after clean detach, so the clearance is
            // sound without the two-tick proof. Anything else fails
            // closed (and prunes below). A withheld seed re-clears
            // with its remembered generation's shape — exhaustion
            // withholds whatever shape failed, semantic included —
            // cross-checked against the retired slot, so the clearance
            // can never disagree with the retirement memory.
            for (key, position) in &self.withheld_revivable {
                let shape = self.plan.retired_keys().get(key).and_then(|remembered| {
                    if remembered.get(true) == Some(*position) {
                        Some(true)
                    } else if remembered.get(false) == Some(*position) {
                        Some(false)
                    } else {
                        None
                    }
                });
                let Some(semantic) = shape else {
                    continue;
                };
                if self.plan.retired_slots().contains(position)
                    && self.plan.slots.get(*position).is_some_and(|slot| {
                        plan::AttachKey::of(slot) == *key
                            && (slot.descriptor_index != 0) == semantic
                    })
                {
                    plan::remember_retired(&mut revivable, *key, *position, semantic);
                }
            }
        }
        // Seeds that no longer name a retired cell (revived, withdrawn,
        // or superseded) leave with it: bounded by the retired set.
        self.withheld_revivable.retain(|key, position| {
            self.plan
                .retired_keys()
                .get(key)
                .is_some_and(|remembered| remembered.contains(*position))
                && self.plan.retired_slots().contains(position)
                && self
                    .plan
                    .slots
                    .get(*position)
                    .is_some_and(|slot| plan::AttachKey::of(slot) == *key)
        });
        self.revival_observed_detached = detached_now;
        self.plan.set_revivable(revivable);
    }

    pub(super) fn promote_stale_execs(&mut self, pending_views: &mut PendingViewRetirements) {
        let stale_execs: Vec<_> = pending_views
            .iter()
            .filter_map(|(view, cause)| {
                let original_current = self
                    .views
                    .iter()
                    .find(|candidate| candidate.id() == *view)
                    .is_some_and(ProcessView::still_the_same);
                (*cause == RetirementCause::ExecRefresh
                    && finalize_batch_retirement_cause(*cause, original_current)
                        == RetirementCause::GenerationLost)
                    .then_some(*view)
            })
            .collect();
        for view in stale_execs {
            self.queue_retirement(view, RetirementCause::GenerationLost, pending_views);
        }
    }

    /// Closes up to `max` retired graph files (§1.8); `true` when the
    /// chain is empty. The retired-file debt lives beyond the graph on
    /// the Engine chain so no synchronous close joins a graph credit.
    pub(crate) fn close_retired_files(&mut self, max: usize) -> bool {
        match self.retired_files.as_mut() {
            Some(handoff) => handoff.close_some(max),
            None => true,
        }
    }

    /// Applies one Intake readiness verdict (§1.4): ready joins
    /// `pending_retirements` with its intent kept for Consume; unready or
    /// failed proofs are disposed once with an OD-7 disclosure. Factored so
    /// the `Err` arm (a live pin failure no test can stage) stays covered.
    pub(super) fn settle_intake_ready(
        &mut self,
        graph: &mut CollectedGraph,
        view: ProcessViewId,
        ready: Result<bool, String>,
    ) {
        match ready {
            Ok(true) => {
                self.pending_retirements.insert(view);
            }
            Ok(false) => {
                self.retirement_intents.remove(&view);
                graph.unproven = graph.unproven.saturating_add(1);
            }
            Err(error) => {
                self.retirement_intents.remove(&view);
                graph.unproven = graph.unproven.saturating_add(1);
                self.mark_live_loss(
                    "live discovery lifecycle",
                    &format!(
                        "the original process pin could not prove expected exit; retirement remains queued: {error}"
                    ),
                );
            }
        }
    }

    /// A settled native ticket owed a future ORDINARY admission frame. Finish
    /// cancels only that scheduling hint; the original {pid, serial, owner,
    /// exec binding} request and its existing pending/unserved disclosure stay
    /// unchanged. This is neither a served/admitted credit nor a native receipt.
    pub(super) fn dispose_collected_finish_recovery_hint(&mut self) {
        debug_assert!(self.pending_global_retirement.is_none());
        self.global_retirement_frame_owed = false;
        self.immediate_exec_recovery_frame = false;
    }

    /// Deactivates the plan slots of prematurely ended watches
    /// (`object_changed`, `health_loss`, `scope_uncertain`, `attached`):
    /// no probe for them attaches after their `until_ns`, and the ordinary
    /// `is_active` machinery agrees. Natural closes (`scope_end`, `stop`)
    /// end the capture itself, so their slots stay untouched.
    pub(super) fn retire_prematurely_ended_watch_slots(&mut self) {
        use crate::render::PrearmWatchEnd::*;
        let premature: BTreeSet<plan::AttachKey> = self
            .prearm
            .watches()
            .values()
            .filter(|watch| {
                matches!(
                    watch.ended_by(),
                    Some(ObjectChanged) | Some(HealthLoss) | Some(ScopeUncertain) | Some(Attached)
                )
            })
            .flat_map(|watch| watch.declared().iter().copied())
            .collect();
        let indices: Vec<u32> = premature
            .iter()
            .filter_map(|key| self.plan.slot_index_for_key(*key))
            .collect();
        if !indices.is_empty() {
            self.plan_rebuild_stable = false;
        }
        for index in indices {
            self.plan.deactivate(index);
        }
    }
}

/// Named gap for processes held back from admission: fixed text, so the
/// published output keeps one entry however many processes are held.
pub(super) const HELD_BACK_SUBJECT: &str = "live process admission";

pub(super) const HELD_BACK_REASON: &str =
    "a process whose data broke the inventory pass is held back from admission and retried later";

/// Retry delay for a held-back process, in inventory passes; doubles per
/// repeated isolation up to `HELD_BACK_RETRY_BASE_PASSES << 6`.
pub(super) const HELD_BACK_RETRY_BASE_PASSES: u64 = 8;

/// One held-back process: how often it was isolated and the inventory
/// pass from which admission retries it.
pub(super) struct HeldBack {
    pub(super) strikes: u32,
    pub(super) retry_pass: u64,
    /// The held generation's `/proc` start time: a reused pid with a
    /// different start time does not inherit the hold.
    pub(super) start_time: Option<u64>,
}

/// What newcomer isolation decided for one failing pass.
pub(super) struct NewcomerIsolation {
    pub(super) candidate: LiveCandidate,
    pub(super) held: BTreeSet<u32>,
    pub(super) deferred: BTreeSet<u32>,
}

/// One snapshotted attached endpoint a global detach may retire: the
/// committed original index, endpoint key, module ids and the endpoint's
/// stable identity (for distinct slot counting across re-pins).
pub(super) struct RetireEntry {
    pub(super) index: u32,
    pub(super) key: plan::AttachKey,
    pub(super) modules: BTreeSet<plan::ModuleId>,
    pub(super) endpoint: crate::discovery::coverage_retire::RetiredEndpoint,
}

/// The live attached cover a global detach is about to retire: one entry
/// per session-proven attached committed slot (original index, endpoint
/// key and module ids), the proposed replacement attempts kept separately
/// by original index, plus the detach-decision instant. Keys and module
/// ids always read from the committed plan: a same-index rebuild can reuse
/// the endpoint with a different stable module id, and the window must
/// attribute to the retired owner, not the proposal. Each open point
/// aggregates the entries its outcome covers (pending: all; early: minus
/// the planned new keys and the replace attempts; follow-up: only the
/// original endpoints whose replace attempt stranded), so no endpoint
/// files twice within one apply.
pub(super) struct CoverageRetireSnapshot {
    pub(super) attached: Vec<RetireEntry>,
    pub(super) replace_attempts: BTreeSet<u32>,
    pub(super) start_ns: u64,
    /// Modules whose every retiring mapper provably exited (the
    /// conservative replay's exit proof); empty without one.
    pub(super) exit_proven: BTreeSet<plan::ModuleId>,
    /// Modules a scan the candidate keeps still maps: a mapper remains.
    pub(super) remaining: BTreeSet<plan::ModuleId>,
}

impl CoverageRetireSnapshot {
    /// The original endpoints the caller's outcome covers.
    pub(super) fn cover(
        &self,
        mut keep: impl FnMut(u32, &plan::AttachKey) -> bool,
    ) -> impl Iterator<Item = &RetireEntry> {
        self.attached
            .iter()
            .filter(move |entry| keep(entry.index, &entry.key))
    }

    /// A retire loses nothing only when every module of the endpoint
    /// had all its retiring mappers proven exited and the candidate
    /// keeps no mapper of it: no process can call into it until a
    /// mapper is seen again.
    pub(super) fn zero_mapper_proven(&self, entry: &RetireEntry) -> bool {
        !entry.modules.is_empty()
            && entry
                .modules
                .iter()
                .all(|module| self.exit_proven.contains(module) && !self.remaining.contains(module))
    }
}

/// One ended loader origin (R-1): the pid, admission time and pin of a
/// view removed as ExpectedRemoval. The pin holds the original task.
pub(super) struct EndedLoaderOrigin {
    pub(super) pid: u32,
    pub(super) admitted_ns: u64,
    pub(super) pin: Arc<PidPin>,
}

/// Bound for the ended-loader-origin ledger: one suffices for Pid
/// scope; cgroup/system churn evicts oldest first (fail-closed: a
/// late record without its origin stays a real loss).
pub(super) const MAX_ENDED_LOADER_ORIGINS: usize = 32;

/// Exactly the `Session` surface the discovery/pause path already uses. It
/// exists so the Engine/coordinator lifecycle can be driven without loading a
/// BPF object; `Session` is the only production implementation and every method
/// is a plain delegation to the existing inherent one.
pub(crate) trait EngineSession {
    #[cfg(feature = "h6-reexec-diagnostic")]
    fn reexec_diagnostic(&self) -> Option<crate::attach::reexec_diagnostic::Diagnostic> {
        None
    }
    fn has_slot_link(&self, _: u32) -> bool {
        false
    }
    /// Retired slots whose probes are provably gone: the Multi backend,
    /// no owned link covers them, no retained static target or group
    /// deferral names them, and no native retirement is pending or
    /// uncertain. Fail-closed default: unknown sessions detach nothing.
    fn revival_detached(&self, _: &BTreeSet<usize>) -> BTreeSet<u32> {
        BTreeSet::new()
    }
    /// Whether a detached slot's counts are final and nothing is in
    /// flight: its STATS entered equals returned on every CPU and no
    /// START or OBJECT_START row names it. Fail-closed default.
    fn revival_finalized(&self, _: u32) -> bool {
        false
    }
    /// The session's retained attach-complete instant for one slot, if it
    /// ever attached (packet 6.13, R2-D1-5). Scripted sessions override.
    fn slot_attached_at(&self, _: u32) -> Option<u64> {
        None
    }
    /// The session's first attach (begin instant, completion stamp) for
    /// one attach point over every slot that ever held it.
    fn key_first_attach(&self, _: plan::AttachKey) -> Option<(Option<u64>, u64)> {
        None
    }
    fn physical_gap_summary(&self) -> crate::attach::PhysicalGapSummary {
        crate::attach::PhysicalGapSummary::default()
    }
    fn prepare_ended_pid_retirement(
        &self,
        _: &ProcessView,
        _: &[plan::Slot],
    ) -> Option<crate::attach::EndedPidRetirement> {
        None
    }
    fn mutation_stopped(&self) -> bool {
        false
    }
    /// 6.14 Option A: whether the session's instance-continuity hooks
    /// are refused (or were never wanted), so an empty exit summary is
    /// `unknown`, never a watched-provider negative. Fail-closed
    /// default: sessions that cannot prove live hooks classify every
    /// kind-7 summary as hooks-refused unknown.
    fn instance_hooks_refused(&self) -> bool {
        true
    }
    /// Whether the session's static probes fire for every process in
    /// scope, rather than being bound to one pid's task. Fail-closed
    /// default: unknown sessions are treated as pid-bound.
    fn static_probes_process_wide(&self) -> bool {
        false
    }
    fn bind_exec(
        &self,
        _: &ProcessView,
        _: u64,
        _: &DiscoveryRecord,
    ) -> Option<crate::attach::ExecBinding> {
        None
    }
    fn prepare_preservation(
        &mut self,
        _: &crate::attach::ExecBinding,
        _: &ProcessView,
        _: u64,
        _: &[plan::Slot],
        _: &[plan::Slot],
        _: &PinnedObjects,
    ) -> Option<crate::attach::PreservationReceipt> {
        None
    }
    fn validate_preservation(
        &mut self,
        _: &crate::attach::PreservationReceipt,
        _: &crate::attach::ExecBinding,
        _: &ProcessView,
        _: u64,
        _: &PinnedObjects,
    ) -> bool {
        false
    }
    fn prepare_completed_rearm(
        &mut self,
        _: &crate::attach::ExecBinding,
        _: &ProcessView,
        _: u64,
        _: &[plan::Slot],
        _: &[plan::Slot],
        _: &PinnedObjects,
    ) -> Option<crate::attach::CompletedRearmReceipt> {
        None
    }
    fn validate_completed_rearm(
        &mut self,
        _: &crate::attach::CompletedRearmReceipt,
        _: &crate::attach::ExecBinding,
        _: &ProcessView,
        _: u64,
        _: &PinnedObjects,
    ) -> bool {
        false
    }
    fn capture_policy(&self) -> CapturePolicy;
    fn discovery_dequeue(&mut self) -> Result<Option<crate::events::DiscoveryItem>>;
    /// The DISCOVERY ring-drain state for the exit-order ring proof:
    /// `consumed` counts every item taken off the ring, malformed ones
    /// included; `drained_at` is the consumed count at the last
    /// truly-empty read (`None` when no read has observed the ring
    /// empty). `None` when the session has no DISCOVERY consumer at
    /// all. No default body: every session type states its drain
    /// explicitly.
    #[allow(dead_code)] // The ring-proof mint calls from C4.
    fn discovery_ring_state(&self) -> Option<crate::attach::DiscoveryRingState>;
    /// Moves up to `quantum` DISCOVERY items off the kernel ring into the
    /// session's FIFO without applying any (RB-2), without letting staged
    /// plus `engine_held` exceed the shared 4,096-item allowance.
    /// `discovery_dequeue` serves that FIFO first, so ring order is kept.
    fn stage_discovery(
        &mut self,
        quantum: usize,
        engine_held: usize,
    ) -> Result<crate::attach::DiscoveryStageOutcome>;
    /// DISCOVERY items currently held in the session FIFO: staged items
    /// hold shared-allowance credits until a dequeue transfers them.
    fn staged_discovery_len(&self) -> usize;
    /// One DISCOVERY quantum bounded by the Q `stop` position: the
    /// collected records, the malformed count, and the
    /// `(post_q_record, backlog)` contract of the bounded drains.
    fn collect_discovery_to_position(
        &mut self,
        stop: usize,
        quantum: usize,
    ) -> Result<(Vec<DiscoveryRecord>, u64, bool, bool)>;

    /// Only the actual Session implementation can expose its original
    /// Q-bounded drain here. Other native leaves refuse by default.
    fn collect_collected_finish_discovery(
        &mut self,
        _q: &crate::attach::CollectedFinishQ,
        _quantum: usize,
    ) -> Result<(Vec<DiscoveryRecord>, u64, bool, bool)> {
        bail!("this native leaf has no original Q-bounded discovery drain")
    }
    fn prepare_collected_static_retirement(
        &mut self,
        _q: Option<&CollectedFinishQ>,
        _input: &mut Option<RetainedRetirementInput>,
        _reserve: &SemanticResourceReserver,
        _work: usize,
    ) -> Result<RetirementProgress> {
        bail!("this native leaf has no collected carrier")
    }
    fn begin_collected_static_retirement(
        &mut self,
        _q: Option<&CollectedFinishQ>,
        _ticket: &CollectedRetirementTicket,
        _work: usize,
    ) -> Result<RetirementProgress> {
        bail!("this native leaf has no collected carrier")
    }
    fn poll_collected_static_retirement(
        &mut self,
        _q: Option<&CollectedFinishQ>,
        _ticket: &CollectedRetirementTicket,
        _work: usize,
    ) -> Result<RetirementProgress> {
        bail!("this native leaf has no collected carrier")
    }
    fn cancel_collected_static_retirement(
        &mut self,
        _input: Option<&RetainedRetirementInput>,
        _ticket: Option<&CollectedRetirementTicket>,
        _work: usize,
    ) -> Result<RetirementProgress> {
        bail!("this native leaf has no collected carrier")
    }
    fn defer_collected_partial_groups(
        &mut self,
        _q: Option<&CollectedFinishQ>,
        _input: &mut Option<RetainedRetirementInput>,
        _reserve: &SemanticResourceReserver,
        _work: usize,
    ) -> Result<DeferralProgress> {
        bail!("this native leaf has no collected carrier")
    }
    // T3's carrier predicate; consumed by T4b (G24).
    #[allow(dead_code)]
    fn collected_retirement_is_physical(&self) -> bool {
        true
    }
    fn counter_snapshot(&self) -> Result<CounterSnapshot>;
    /// The session's EVENTS domain, for first-use loss sampling across the
    /// startup split (startup T3): the sampler takes the trait now that the
    /// arming stages run against `&mut dyn EngineSession` past the ready
    /// line. The scripted session answers a test stand-in.
    #[cfg(test)]
    fn events_domain(&self) -> crate::events::EventsDomain;
    fn process_creation_tracking_unavailable(&self) -> Option<&str>;
    fn read_selection_table(
        &mut self,
        view: &ProcessView,
        address: u64,
        layout: LinuxLayout,
        budget: &mut CaptureWorkBudget,
    ) -> std::result::Result<(MapEntry, ScannedTable), ()>;
    fn detach_failures(&self) -> &[String];
    fn lifecycle_tracking_unavailable(&self) -> Option<&str>;
    fn preflight_targets(&self, targets: &[plan::Slot], objects: &PinnedObjects) -> Result<()>;
    fn attach_targets(
        &mut self,
        targets: &[plan::Slot],
        objects: &PinnedObjects,
        ended: &BTreeSet<plan::AttachKey>,
    ) -> Result<TargetAttachResult>;
    /// Slots the latest `attach_targets` call left unfinished by fd
    /// exhaustion (fix6 A3), overwritten per call: the engine withholds
    /// exactly these for a next-tick retry instead of deactivating them.
    /// Fail-closed default: sessions that cannot report exhaustion keep
    /// today's deactivate-every-failure behavior.
    fn attach_exhausted_slots(&self) -> BTreeSet<u32> {
        BTreeSet::new()
    }
    /// Counter growth staging for this candidate plan. Sessions without
    /// banks refuse; scripted sessions record and replay.
    fn stage_counter_growth(
        &mut self,
        plan: &mut plan::AttachPlan,
        objects: &PinnedObjects,
        reserve: &SemanticResourceReserver,
    ) -> BankPublication {
        let _ = (plan, objects, reserve);
        BankPublication::Refused(BankRefusal::Shape(BankShapeCause::StagedWithoutBanks))
    }
    /// Check name for the last counter staging call when it refused a bare
    /// `Topology`, `None` otherwise. Real sessions report the recorded
    /// check; scripted sessions report their scripted name.
    fn last_counter_stage_check(&self) -> Option<&'static str> {
        None
    }
    fn replace_targets(
        &mut self,
        plan: &mut plan::AttachPlan,
        replace: &[plan::Slot],
        objects: &PinnedObjects,
    ) -> Result<ReplacementOutcome>;
    fn detach_slots(&mut self, slots: &[plan::Slot]) -> Result<DetachOutcome>;
    fn begin_global_static_retirement(
        &mut self,
        _: &[plan::Slot],
    ) -> Result<Option<RetirementTicket>> {
        Ok(None)
    }
    /// Whether a global native retirement is already pending or
    /// uncertain. Fail-closed default: sessions without a retirement
    /// worker keep the ordinary async global path.
    fn global_retirement_blocking(&self) -> bool {
        true
    }
    fn poll_global_retirement(&mut self, _: &RetirementTicket) -> RetirementPoll {
        RetirementPoll::Refused
    }
    fn detach_failed_slots(&mut self, slots: &[plan::Slot]) -> Result<DetachOutcome> {
        self.detach_slots(slots)
    }
    fn detach_ended_pid_slots(
        &mut self,
        slots: &[plan::Slot],
        _: &ProcessView,
        _: &crate::attach::EndedPidRetirement,
    ) -> Result<DetachOutcome> {
        self.detach_slots(slots)
    }
    fn has_dynamic_loader(
        &self,
        context: LoaderContextId,
        object: PinnedObjectId,
        file_offset: u64,
        cookie: u64,
    ) -> bool;
    fn has_dynamic_export(
        &self,
        context: LoaderContextId,
        target: (PinnedObjectId, u64),
        cookie: u64,
        abi: HookAbi,
    ) -> bool;
    fn attach_dynamic_export(
        &mut self,
        context: LoaderContextId,
        pid: u32,
        target: (PinnedObjectId, u64),
        cookie: u64,
        abi: HookAbi,
        objects: &PinnedObjects,
    ) -> Result<(bool, Option<u64>)>;
    fn attach_dynamic_loader(
        &mut self,
        context: LoaderContextId,
        pid: u32,
        object: PinnedObjectId,
        file_offset: u64,
        cookie: u64,
        objects: &PinnedObjects,
    ) -> std::result::Result<bool, DynamicLoaderAttachFailure>;
    fn detach_dynamic_context(
        &mut self,
        context: LoaderContextId,
    ) -> (Vec<DynamicExportIdentity>, bool);
    fn arm_pause(&mut self) -> Result<()>;
    fn pause_state(&self) -> Result<Option<u64>>;
    fn remove_pause(&mut self) -> Result<Option<u64>>;
}

pub(super) fn require_original_q(q: Option<&CollectedFinishQ>) -> Result<&CollectedFinishQ> {
    q.context("collected retirement needs the original Q")
}

impl EngineSession for Session {
    #[cfg(feature = "h6-reexec-diagnostic")]
    fn reexec_diagnostic(&self) -> Option<crate::attach::reexec_diagnostic::Diagnostic> {
        Session::reexec_diagnostic(self)
    }
    fn has_slot_link(&self, slot: u32) -> bool {
        Session::has_slot_link(self, slot)
    }
    fn revival_detached(&self, retired: &BTreeSet<usize>) -> BTreeSet<u32> {
        Session::revival_detached(self, retired)
    }
    fn revival_finalized(&self, slot: u32) -> bool {
        Session::revival_finalized(self, slot)
    }
    fn slot_attached_at(&self, slot: u32) -> Option<u64> {
        Session::slot_attached_at(self, slot)
    }
    fn key_first_attach(&self, key: plan::AttachKey) -> Option<(Option<u64>, u64)> {
        Session::key_first_attach(self, key)
    }
    fn physical_gap_summary(&self) -> crate::attach::PhysicalGapSummary {
        Session::physical_gap_summary(self)
    }
    fn prepare_ended_pid_retirement(
        &self,
        view: &ProcessView,
        slots: &[plan::Slot],
    ) -> Option<crate::attach::EndedPidRetirement> {
        Session::prepare_ended_pid_retirement(self, view, slots)
    }
    fn mutation_stopped(&self) -> bool {
        Session::mutation_stopped(self)
    }
    fn instance_hooks_refused(&self) -> bool {
        Session::instance_tracking(self).refused().is_some()
    }
    fn static_probes_process_wide(&self) -> bool {
        Session::scope_filter(self).is_none()
    }
    fn bind_exec(
        &self,
        view: &ProcessView,
        serial: u64,
        record: &DiscoveryRecord,
    ) -> Option<crate::attach::ExecBinding> {
        Session::bind_exec(self, view, serial, record)
    }
    fn prepare_preservation(
        &mut self,
        binding: &crate::attach::ExecBinding,
        view: &ProcessView,
        serial: u64,
        slots: &[plan::Slot],
        ordinary: &[plan::Slot],
        objects: &PinnedObjects,
    ) -> Option<crate::attach::PreservationReceipt> {
        Session::prepare_preservation(self, binding, view, serial, slots, ordinary, objects)
    }
    fn validate_preservation(
        &mut self,
        receipt: &crate::attach::PreservationReceipt,
        binding: &crate::attach::ExecBinding,
        view: &ProcessView,
        serial: u64,
        objects: &PinnedObjects,
    ) -> bool {
        Session::validate_preservation(self, receipt, binding, view, serial, objects)
    }
    fn prepare_completed_rearm(
        &mut self,
        binding: &crate::attach::ExecBinding,
        view: &ProcessView,
        serial: u64,
        slots: &[plan::Slot],
        ordinary: &[plan::Slot],
        objects: &PinnedObjects,
    ) -> Option<crate::attach::CompletedRearmReceipt> {
        Session::prepare_completed_rearm(self, binding, view, serial, slots, ordinary, objects)
    }
    fn validate_completed_rearm(
        &mut self,
        receipt: &crate::attach::CompletedRearmReceipt,
        binding: &crate::attach::ExecBinding,
        view: &ProcessView,
        serial: u64,
        objects: &PinnedObjects,
    ) -> bool {
        Session::validate_completed_rearm(self, receipt, binding, view, serial, objects)
    }
    fn capture_policy(&self) -> CapturePolicy {
        Session::capture_policy(self)
    }

    fn discovery_dequeue(&mut self) -> Result<Option<crate::events::DiscoveryItem>> {
        Session::discovery_dequeue(self)
    }

    fn discovery_ring_state(&self) -> Option<crate::attach::DiscoveryRingState> {
        Session::discovery_ring_state(self)
    }

    fn stage_discovery(
        &mut self,
        quantum: usize,
        engine_held: usize,
    ) -> Result<crate::attach::DiscoveryStageOutcome> {
        Session::stage_discovery(self, quantum, engine_held)
    }

    fn staged_discovery_len(&self) -> usize {
        Session::staged_discovery_len(self)
    }

    fn collect_discovery_to_position(
        &mut self,
        stop: usize,
        quantum: usize,
    ) -> Result<(Vec<DiscoveryRecord>, u64, bool, bool)> {
        Session::collect_discovery_to_position(self, stop, quantum)
    }

    fn collect_collected_finish_discovery(
        &mut self,
        q: &crate::attach::CollectedFinishQ,
        quantum: usize,
    ) -> Result<(Vec<DiscoveryRecord>, u64, bool, bool)> {
        self.collected_finish_discovery_domain(q)?;
        self.collect_discovery_to_position(q.discovery_stop(), quantum)
    }

    fn prepare_collected_static_retirement(
        &mut self,
        q: Option<&CollectedFinishQ>,
        input: &mut Option<RetainedRetirementInput>,
        reserve: &SemanticResourceReserver,
        work: usize,
    ) -> Result<RetirementProgress> {
        let q = require_original_q(q)?;
        Session::prepare_collected_static_retirement(self, q, input, reserve, work)
    }

    fn begin_collected_static_retirement(
        &mut self,
        q: Option<&CollectedFinishQ>,
        ticket: &CollectedRetirementTicket,
        work: usize,
    ) -> Result<RetirementProgress> {
        let q = require_original_q(q)?;
        Session::begin_collected_static_retirement(self, q, ticket, work)
    }

    fn poll_collected_static_retirement(
        &mut self,
        q: Option<&CollectedFinishQ>,
        ticket: &CollectedRetirementTicket,
        work: usize,
    ) -> Result<RetirementProgress> {
        let q = require_original_q(q)?;
        Session::poll_collected_static_retirement(self, q, ticket, work)
    }

    fn cancel_collected_static_retirement(
        &mut self,
        input: Option<&RetainedRetirementInput>,
        ticket: Option<&CollectedRetirementTicket>,
        work: usize,
    ) -> Result<RetirementProgress> {
        Session::cancel_collected_static_retirement(self, input, ticket, work)
    }

    fn defer_collected_partial_groups(
        &mut self,
        q: Option<&CollectedFinishQ>,
        input: &mut Option<RetainedRetirementInput>,
        reserve: &SemanticResourceReserver,
        work: usize,
    ) -> Result<DeferralProgress> {
        let q = require_original_q(q)?;
        Session::defer_collected_partial_groups(self, q, input, reserve, work)
    }

    fn collected_retirement_is_physical(&self) -> bool {
        Session::collected_retirement_is_physical(self)
    }

    fn counter_snapshot(&self) -> Result<CounterSnapshot> {
        Session::counter_snapshot(self)
    }

    #[cfg(test)]
    fn events_domain(&self) -> crate::events::EventsDomain {
        Session::events_domain(self)
    }

    fn process_creation_tracking_unavailable(&self) -> Option<&str> {
        Session::process_creation_tracking_unavailable(self)
    }

    fn read_selection_table(
        &mut self,
        view: &ProcessView,
        address: u64,
        layout: LinuxLayout,
        budget: &mut CaptureWorkBudget,
    ) -> std::result::Result<(MapEntry, ScannedTable), ()> {
        Engine::read_selection_table(view, address, layout, budget)
    }

    fn detach_failures(&self) -> &[String] {
        Session::detach_failures(self)
    }

    fn lifecycle_tracking_unavailable(&self) -> Option<&str> {
        Session::lifecycle_tracking_unavailable(self)
    }

    fn preflight_targets(&self, targets: &[plan::Slot], objects: &PinnedObjects) -> Result<()> {
        Session::preflight_targets(self, targets, objects)
    }

    fn attach_targets(
        &mut self,
        targets: &[plan::Slot],
        objects: &PinnedObjects,
        ended: &BTreeSet<plan::AttachKey>,
    ) -> Result<TargetAttachResult> {
        Session::attach_targets(self, targets, objects, ended)
    }

    fn attach_exhausted_slots(&self) -> BTreeSet<u32> {
        Session::attach_exhausted_slots(self)
    }

    fn stage_counter_growth(
        &mut self,
        plan: &mut plan::AttachPlan,
        objects: &PinnedObjects,
        reserve: &SemanticResourceReserver,
    ) -> BankPublication {
        Session::stage_counter_growth(self, plan, objects, reserve)
    }

    fn last_counter_stage_check(&self) -> Option<&'static str> {
        Session::last_counter_stage_check(self)
    }

    fn replace_targets(
        &mut self,
        plan: &mut plan::AttachPlan,
        replace: &[plan::Slot],
        objects: &PinnedObjects,
    ) -> Result<ReplacementOutcome> {
        Session::replace_targets(self, plan, replace, objects)
    }

    fn detach_slots(&mut self, slots: &[plan::Slot]) -> Result<DetachOutcome> {
        Session::detach_slots(self, slots)
    }
    fn begin_global_static_retirement(
        &mut self,
        slots: &[plan::Slot],
    ) -> Result<Option<RetirementTicket>> {
        Session::begin_global_static_retirement(self, slots)
    }
    fn global_retirement_blocking(&self) -> bool {
        Session::global_retirement_blocking(self)
    }
    fn poll_global_retirement(&mut self, ticket: &RetirementTicket) -> RetirementPoll {
        Session::poll_global_retirement(self, ticket)
    }
    fn detach_failed_slots(&mut self, slots: &[plan::Slot]) -> Result<DetachOutcome> {
        Session::detach_failed_slots(self, slots)
    }
    fn detach_ended_pid_slots(
        &mut self,
        slots: &[plan::Slot],
        owner: &ProcessView,
        ended: &crate::attach::EndedPidRetirement,
    ) -> Result<DetachOutcome> {
        Session::detach_ended_pid_slots(self, slots, owner, ended)
    }

    fn has_dynamic_loader(
        &self,
        context: LoaderContextId,
        object: PinnedObjectId,
        file_offset: u64,
        cookie: u64,
    ) -> bool {
        Session::has_dynamic_link(self, context, "dl_debug_state", object, file_offset, cookie)
    }

    fn has_dynamic_export(
        &self,
        context: LoaderContextId,
        target: (PinnedObjectId, u64),
        cookie: u64,
        abi: HookAbi,
    ) -> bool {
        Session::has_dynamic_export(self, context, target, cookie, abi)
    }

    fn attach_dynamic_export(
        &mut self,
        context: LoaderContextId,
        pid: u32,
        target: (PinnedObjectId, u64),
        cookie: u64,
        abi: HookAbi,
        objects: &PinnedObjects,
    ) -> Result<(bool, Option<u64>)> {
        Session::attach_dynamic_export(self, context, pid, target, cookie, abi, objects)
    }

    fn attach_dynamic_loader(
        &mut self,
        context: LoaderContextId,
        pid: u32,
        object: PinnedObjectId,
        file_offset: u64,
        cookie: u64,
        objects: &PinnedObjects,
    ) -> std::result::Result<bool, DynamicLoaderAttachFailure> {
        Session::attach_dynamic_loader(self, context, pid, object, file_offset, cookie, objects)
    }

    fn detach_dynamic_context(
        &mut self,
        context: LoaderContextId,
    ) -> (Vec<DynamicExportIdentity>, bool) {
        Session::detach_dynamic_context(self, context)
    }

    fn arm_pause(&mut self) -> Result<()> {
        Session::arm_pause(self)
    }

    fn pause_state(&self) -> Result<Option<u64>> {
        Session::pause_state(self)
    }

    fn remove_pause(&mut self) -> Result<Option<u64>> {
        Session::remove_pause(self)
    }
}

/// Wall-time bound on the expected-target-exit wait: after the named
/// target's exit is proven and the latch arms
/// (`arm_expected_target_exit`), the capture ends when pending retirement
/// cleanup drains — but a cleanup that stays queued (a conservative
/// candidate that never applies, loader ids that never drain) must not
/// hold a `profile --pid` capture open until Ctrl-C. When the armed wait
/// makes no drain progress for this long, the latch trips with a named
/// PARTIAL reason and keeps the calls collected so far. Mirrors
/// `JOINT_FINISH_NO_PROGRESS_TIMEOUT`: the same 6 s value, kept equal so
/// every terminal no-progress wait in the stop path ends on the one
/// established wedge horizon instead of inventing a second magic number.
/// Engine-local because the joint constant lives behind private inventory
/// modules this file cannot name.
pub(super) const EXPECTED_TARGET_EXIT_NO_PROGRESS_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(6);

/// Blocking-set fingerprint behind the expected-target-exit no-progress
/// clock: one entry per all-clear conjunct in
/// `finalize_expected_target_exit`. The stored snapshot is a per-field
/// low-water mark kept since the last clock reset: any entry dropping
/// below its mark is drain progress and restarts the clock with the marks
/// set to the current snapshot. An out-and-back cycle that never drops
/// below its marks is a stall and trips. The three progress signals are:
/// a retirement settled (`views`, `retirement_intents` or
/// `pending_retirements` shrank, or `ended_pid_retirement` cleared); a
/// loader id cleared (`loader_registry.ids_for_view` shrank); a parked
/// record finalized (`pending_rejected_keys` or
/// `pending_discovery_records` shrank, or
/// `terminal_journal`/`terminal_batch` cleared).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ExpectedTargetExitBlocked {
    pub(super) views: usize,
    pub(super) intents: usize,
    pub(super) retirements: usize,
    pub(super) ended: bool,
    pub(super) rejected: usize,
    pub(super) loader_ids: usize,
    pub(super) journal: bool,
    pub(super) batch: bool,
    pub(super) records: usize,
}

impl ExpectedTargetExitBlocked {
    /// The empty blocking set: every all-clear conjunct clear. The
    /// all-clear compares the snapshot against this, so the two lists
    /// cannot drift apart.
    pub(super) const CLEAR: Self = Self {
        views: 0,
        intents: 0,
        retirements: 0,
        ended: false,
        rejected: 0,
        loader_ids: 0,
        journal: false,
        batch: false,
        records: 0,
    };

    /// True when any blocking entry dropped below its low-water mark in
    /// `previous`: the drain moved, even if another entry grew (newly
    /// queued work never erases observed progress).
    pub(super) fn drained_since(&self, previous: &Self) -> bool {
        self.views < previous.views
            || self.intents < previous.intents
            || self.retirements < previous.retirements
            || (previous.ended && !self.ended)
            || self.rejected < previous.rejected
            || self.loader_ids < previous.loader_ids
            || (previous.journal && !self.journal)
            || (previous.batch && !self.batch)
            || self.records < previous.records
    }
}

/// View/batch retirement cursor for Consume (§1.7). `row` stays reserved
/// (the retire loop repeats across credits until its row completes).
pub(super) struct ConsumeCursor {
    pub(super) step: u8,
    pub(super) after_view: Option<ProcessViewId>,
    pub(super) after_binding: Option<u64>,
    pub(super) after_key: Option<ObjectKey>,
    #[allow(dead_code)] // Reserved: the retire loop repeats across credits.
    pub(super) row: u8,
    pub(super) pending_views: PendingViewRetirements,
}

impl ConsumeCursor {
    pub(super) fn new() -> Self {
        Self {
            step: 0,
            after_view: None,
            after_binding: None,
            after_key: None,
            row: 0,
            pending_views: PendingViewRetirements::new(),
        }
    }
}

/// Whether the plan attaches `key`'s provider file: a module of that file
/// with a table, or a slot in its object. An exited process whose every
/// listed provider file passes left nothing unscanned.
pub(super) fn plan_covers_file(plan: &plan::AttachPlan, key: &ObjectKey) -> bool {
    plan.modules.iter().any(|module| {
        module.key == *key
            && (!module.tables.is_empty()
                || plan.slots.iter().any(|slot| slot.object == module.object))
    })
}

/// The overflow reason for an explicit allowance: the production
/// caller passes `MAX_LIVE_TABLES_PER_MODULE`; tests pass other
/// values to prove the number is rendered, not a literal.
pub(super) fn merge_live_overflow_reason_for(limit: usize) -> String {
    format!(
        "a live-returned table past the {limit}-live-tables per-module allowance was dropped; its calls are not counted"
    )
}

#[cfg(test)]
pub(super) fn begin_attached_retirement_with<T>(
    registry: &mut LoaderRegistry,
    context: LoaderContextId,
    drain: impl FnOnce() -> Result<T>,
) -> Result<Result<T>> {
    registry.tombstone(context).map_err(anyhow::Error::msg)?;
    Ok(drain())
}

pub(super) fn process_view_is_current(
    views: &[ProcessView],
    extra_views: &[&ProcessView],
    id: ProcessViewId,
) -> bool {
    views
        .iter()
        .chain(extra_views.iter().copied())
        .find(|view| view.id() == id)
        .is_some_and(ProcessView::still_the_same)
}

pub(super) fn finalize_batch_retirement_cause(
    cause: RetirementCause,
    original_current: bool,
) -> RetirementCause {
    if cause == RetirementCause::ExecRefresh && !original_current {
        RetirementCause::GenerationLost
    } else {
        cause
    }
}

pub(super) fn retirement_ready_with(
    cause: RetirementCause,
    original_exited: impl FnOnce() -> Result<bool, String>,
) -> Result<bool, String> {
    if cause == RetirementCause::ExpectedRemoval {
        original_exited()
    } else {
        Ok(true)
    }
}

/// True when the plan module names a stale view among its reconciled
/// scan owners — or when no scan claims it (fail-closed: an unknown
/// owner keeps the mark).
pub(super) fn delta_module_owned_by_stale_view(
    module: plan::ModuleId,
    stale: &BTreeSet<ProcessViewId>,
    candidate: &LiveCandidate,
) -> bool {
    let Some(summary) = candidate
        .plan
        .modules
        .iter()
        .find(|summary| summary.id == module)
    else {
        return true;
    };
    let mut known = false;
    for owner in candidate
        .modules
        .iter()
        .filter(|reconciled| reconciled.object == summary.object)
        .map(|reconciled| reconciled.scanned.view)
    {
        known = true;
        if stale.contains(&owner) {
            return true;
        }
    }
    !known
}
