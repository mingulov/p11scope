//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

impl Engine {
    /// Cached classification count, for the prune tests.
    #[cfg(test)]
    pub(crate) fn pid_class_cache_len_for_test(&self) -> usize {
        self.pid_class_cache.len()
    }

    /// Publishes a gap the owned pause could not cover. It is a coverage gap,
    /// not a lost record: the causal timing still measures it.
    pub(crate) fn note_owned_pause_gap(&mut self, reason: &str) {
        self.mark_partial("owned pause", reason);
    }

    /// Publishes the run first-map stop's unavailability: descendants
    /// mapped without stopping for provider attach. The row names the
    /// missing protection, never a guessed call count.
    pub(crate) fn note_member_stop_unavailable(&mut self) {
        self.mark_partial(
            crate::render::MEMBER_STOP_SKIP_SUBJECT,
            crate::render::MEMBER_STOP_UNAVAILABLE_REASON,
        );
    }

    /// Publishes a run-tree coverage gap: the command's descendants a
    /// degraded or ended run did not follow. A measured survivor count
    /// lands beside the skip; degradations and unread memberships
    /// measure nothing and leave the zero behind.
    pub(crate) fn note_run_tree_gap(&mut self, reason: &str, handed_back: Option<u64>) {
        if let Some(measured) = handed_back {
            self.run_tree_handed_back = measured;
        }
        self.mark_partial("run process tree", reason);
    }

    /// Whether the running live frame must stop taking on work items (H-1):
    /// its work budget is spent, or the operator asked the capture to stop.
    /// Always false outside a live frame.
    pub(super) fn frame_work_exhausted(&self) -> bool {
        let Some(deadline) = self.frame_deadline_ns else {
            return false;
        };
        // Collected Finish is already admission-gated. An operator stop must
        // not strand its owned prefix; its explicit action/time bounds still
        // apply, while ordinary frames retain the cancellation check.
        self.cancel_flag.as_ref().is_some_and(|flag| {
            self.collected_finish_actions.is_none()
                && flag.load(std::sync::atomic::Ordering::Relaxed)
        }) || crate::attach::monotonic_ns().is_some_and(|now| now >= deadline)
    }

    /// A pause cycle for `pid` did not confirm: nothing about its views can
    /// be called pause-protected.
    pub(crate) fn note_unprotected_owned(&mut self, pid: u32) {
        let views: Vec<_> = self
            .views
            .iter()
            .filter(|view| view.pid() == pid)
            .map(ProcessView::id)
            .collect();
        self.unpaused_loader_views.extend(views);
    }

    /// Books whether a publishing record (a loader hit or an export return)
    /// was held by a pause stop: only a record this pause-owned batch was
    /// handed is. Every other one — an ordinary frame, a carried-over or a
    /// nested-collected record — ran while the child was running.
    pub(super) fn note_record_protection(&mut self, record: &DiscoveryRecord) {
        if !matches!(
            record.kind,
            DISCOVERY_KIND_LOADER
                | DISCOVERY_KIND_FUNCTION_LIST_RETURN
                | DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN
                | DISCOVERY_KIND_INTERFACE_RETURN
        ) {
            return;
        }
        let pid = (record.pid_tgid >> 32) as u32;
        let held = self.held_records.contains(&held_record_key(record));
        let views: Vec<_> = self
            .views
            .iter()
            .filter(|view| view.pid() == pid)
            .map(ProcessView::id)
            .collect();
        for view in views {
            if !held {
                self.unpaused_loader_views.insert(view);
            } else if record.kind == DISCOVERY_KIND_LOADER {
                self.paused_loader_views.insert(view);
            }
        }
    }

    /// Books a terminal-drain record as never pause-held. Terminal batches
    /// are collected at detach/Finish, never handed to a pause stop, so no
    /// stale pause proof from an earlier held batch may exonerate them. This
    /// deliberately does not consult `held_records`: even inside a
    /// pause-owned batch the terminal records arrived via the installed
    /// batch, not via the held handoff.
    pub(super) fn note_terminal_record_unheld(&mut self, record: &DiscoveryRecord) {
        if !matches!(
            record.kind,
            DISCOVERY_KIND_LOADER
                | DISCOVERY_KIND_FUNCTION_LIST_RETURN
                | DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN
                | DISCOVERY_KIND_INTERFACE_RETURN
        ) {
            return;
        }
        let pid = (record.pid_tgid >> 32) as u32;
        let views: Vec<_> = self
            .views
            .iter()
            .filter(|view| view.pid() == pid)
            .map(ProcessView::id)
            .collect();
        self.unpaused_loader_views.extend(views);
    }

    pub(crate) fn discovery_deferrals(&self) -> u64 {
        self.frame_deferrals
    }

    /// The one immutable public view of capture facts (plan Task 8 Step 2).
    /// Every field is boundary-safe: no pins, views, files, timing keys, or
    /// loader/pause identity crosses it. Most fields are the projected
    /// discovery evidence and finite aggregates and stay fixed once accepted,
    /// but `table_entries`, `slots`, and `active_slots` are read live off the
    /// engine's own `plan`, not sourced from `self.discovery` — and unlike
    /// the other two, `active_slots` is not capture-lifetime history: it is
    /// the plan's current active set and can shrink or reach zero while the
    /// rest of this snapshot stays exactly what the capture accepted (see
    /// `AttachPlan::active_slot_count`).
    /// Stashes the session's ring readings (kernel submitted totals,
    /// userspace consumed totals, ring positions) for the per-ring
    /// cross-check. The capture loop calls this from the live drains
    /// before it reads [`Self::capture_facts`]; until the first note
    /// every reading is unknown. Produced totals replace monotonically:
    /// a regressing read retains the entire prior triple and files the
    /// live cross-check stale, like the counters.
    pub(crate) fn note_ring_reading(
        &mut self,
        produced: ProducedSnapshot,
        consumed: crate::ring_accounting::RingConsumed,
        positions: crate::ring_accounting::RingPositions,
    ) {
        if !self.stash_ring_reading(produced, consumed, positions) {
            self.mark_partial(
                "live ring accounting",
                "a produced counter decreased; the prior ring reading was retained",
            );
        }
    }

    /// A live produced-counter read failed: the stash keeps the prior
    /// triple, and the live cross-check is filed stale instead of
    /// silently keeping the old numbers.
    pub(crate) fn note_ring_reading_failed(&mut self) {
        self.mark_partial(
            "live ring accounting",
            "the produced-counter read failed; the prior ring reading was retained",
        );
    }

    /// Stashes the terminal ring reading and reports whether the
    /// produced snapshot was accepted. A regressing terminal read keeps
    /// the entire prior triple — rejected produced is never mixed with
    /// new consumed or positions — and the seal files the stale
    /// cross-check instead of certifying it.
    pub(crate) fn note_terminal_ring_reading(
        &mut self,
        produced: ProducedSnapshot,
        consumed: crate::ring_accounting::RingConsumed,
        positions: crate::ring_accounting::RingPositions,
    ) -> bool {
        self.stash_ring_reading(produced, consumed, positions)
    }

    pub(crate) fn multi_rebuild_gaps(&self) -> u64 {
        self.multi_rebuild_gaps
    }

    /// One record's exit on the order ledger, through the same function
    /// the dispatch tap calls. Shared by the vec-level preseed and the
    /// single-record retain paths, so every acquisition boundary seeds
    /// through one predicate.
    pub(super) fn note_exit_order_record(&mut self, record: &DiscoveryRecord) {
        if matches!(
            record.kind,
            DISCOVERY_KIND_LEADER_EXIT | DISCOVERY_KIND_LEADER_EXIT_MAPPINGS
        ) {
            self.record_all_leader_exit((record.pid_tgid >> 32) as u32, record.hook_ts_ns);
        }
    }

    #[track_caller]
    pub(super) fn mark_partial(&mut self, subject: &str, reason: &str) {
        let skipped = Skipped {
            subject: subject.into(),
            reason: reason.into(),
        };
        attribution::note(&skipped);
        skip_dedup::object_skips_upsert(&mut self.counters.object_skips, skipped);
        // The batch-tail merge folds `object_skips` into the published
        // history: any marker (even a dedup hit after a real mutation, like
        // a repeated eviction message) dirties the publication inputs.
        self.note_facts_mutated();
    }

    /// Whether newcomer isolation must stop before trial `index`: the
    /// pass's deep-scan time budget is spent.
    pub(super) fn isolation_budget_spent(
        &self,
        index: usize,
        tick_now: &mut TickClock<'_>,
    ) -> bool {
        #[cfg(test)]
        if let Some(budget) = self.isolation_trial_budget_for_test {
            return index >= budget;
        }
        let _ = index;
        self.scheduler.tick_expired(tick_now())
    }

    pub(super) fn record_selection_loss(&mut self, reason: &str) {
        self.capture_facts.record_selection_loss(reason);
        self.invalidate_silent_selection_coverage();
        // Selection history feeds the merge: recording dirties the
        // publication inputs like any other merge-input mutation.
        self.note_facts_mutated();
    }

    pub(super) fn record_selection_loss_for(&mut self, id: u64, reason: &str) {
        self.capture_facts.record_selection_loss(reason);
        self.invalidate_selection_coverage(id);
        self.note_facts_mutated();
    }

    pub(super) fn record_lifecycle_tracking_unavailable(&mut self, fact: Option<&str>) {
        if let Some(fact) = fact {
            self.mark_partial("live lifecycle tracking", fact);
        }
    }

    pub(super) fn invalidate_causal_timing(&mut self) {
        self.timings.invalidate();
    }

    pub(super) fn observe_causal_timing(
        &mut self,
        modules: &BTreeSet<PinnedTimingKey>,
        timestamp_ns: u64,
    ) {
        for module in modules {
            self.timings.observe(module, timestamp_ns);
        }
    }

    pub(super) fn complete_causal_timing(
        &mut self,
        modules: &BTreeSet<PinnedTimingKey>,
        completed: Option<u64>,
    ) {
        for module in modules {
            if completed.is_none() {
                self.timings.lose(module);
            } else if let Some(completed) = completed {
                self.timings.complete(module, completed);
            }
        }
        if completed.is_none() && !modules.is_empty() {
            self.mark_partial(
                "live discovery timing",
                "the monotonic post-attach timestamp was unavailable",
            );
        }
    }

    pub(super) fn sync_physical_gap(&mut self, session: &dyn EngineSession) {
        self.sync_physical_gap_summary(session.physical_gap_summary());
    }

    pub(super) fn sync_physical_gap_summary(&mut self, next: crate::attach::PhysicalGapSummary) {
        if next == self.physical_gap {
            return;
        }
        self.physical_gap = next;
        if next.episodes != 0 || next.open || next.unknown {
            self.mark_partial("physical static probe gap", if next.open || next.unknown {
                "an actual static detach opened a physical coverage interval whose final exact pairs or clock remain incomplete"
            } else { "static probes detached and final exact pairs reattached; the physical coverage interval remains in history" });
        }
    }

    pub(super) fn record_apply_timing(&mut self, outcome: &ApplyOutcome) {
        // Freeze owner eligibility before any slot completion updates it. A
        // newly incomplete owner needs every slot's completion (including a
        // missing timestamp); later physical recovery of an already complete
        // owner must not extend its initial interval through healthy time.
        let initial_owners: BTreeSet<_> = outcome
            .static_completions
            .iter()
            .flat_map(|(modules, _)| modules)
            .filter(|module| {
                (self.physical_gap.episodes == 0
                    && !self.physical_gap.open
                    && !self.physical_gap.unknown)
                    || self
                        .timings
                        .modules
                        .get(*module)
                        .is_none_or(|timing| timing.attach_complete_ns.is_none())
            })
            .cloned()
            .collect();
        for (modules, completed) in &outcome.static_completions {
            let initial: BTreeSet<_> = modules.intersection(&initial_owners).cloned().collect();
            self.complete_causal_timing(&initial, *completed);
        }
        for module in &outcome.static_failures {
            self.timings.lose(module);
        }
    }

    pub(super) fn record_malformed_discovery(&mut self, malformed: u64) {
        if malformed == 0 {
            return;
        }
        self.owned_initial_exec = None;
        self.malformed_discovery = self.malformed_discovery.saturating_add(malformed);
        self.invalidate_silent_selection_coverage();
        self.invalidate_causal_timing();
        self.mark_partial(
            "live discovery transport",
            "one or more malformed private discovery records were discarded",
        );
    }

    /// Bumps the publication-input revision: every live-batch mutation of
    /// the batch-tail merge inputs calls this, so the tail skip gate sees
    /// it. Unconditional by design — a dedup-hit marker (an eviction message
    /// identical to an earlier one) still follows a real mutation.
    pub(super) fn note_facts_mutated(&mut self) {
        self.loader_plan_cache = None;
        self.facts_revision = self.facts_revision.saturating_add(1);
    }

    pub(super) fn record_pending_loader_scan_loss(&mut self, reason: &str) {
        self.discovery_truncated = self.discovery_truncated.saturating_add(1);
        self.mark_live_loss("live loader memory discovery", reason);
    }

    /// A deferred scan whose process provably exited before the scan
    /// resolved. It stays a counted truncation (GT-4: the scan's table
    /// was never published), but not a causal-timing loss: the exit
    /// ended the loader observation the scan belonged to, so no later
    /// timing proof can still need it. Exit is read at settle time —
    /// the process may well have run (a short `run` child signs and
    /// exits; only its scan outlived it) — and each such truncation is
    /// also counted apart as exit-only, so K0's truncation-growth rule
    /// can ignore growth the exiting process explains without hiding
    /// real discovery loss.
    pub(super) fn record_pending_loader_scan_end(&mut self, reason: &str) {
        self.discovery_truncated = self.discovery_truncated.saturating_add(1);
        self.exit_ended_truncations = self.exit_ended_truncations.saturating_add(1);
        self.exit_ended_by_route[0] = self.exit_ended_by_route[0].saturating_add(1);
        self.mark_partial("live loader memory discovery", reason);
    }

    /// A zero-state scan whose process provably exited before the scan
    /// resolved (R-1): counted exit-only like the deferred-scan end
    /// above, but the live loss is kept — the RT_CONSISTENT code may
    /// have run, so causal timing stays unproven.
    pub(super) fn record_pending_loader_scan_end_with_live_loss(&mut self, reason: &str) {
        self.discovery_truncated = self.discovery_truncated.saturating_add(1);
        self.exit_ended_truncations = self.exit_ended_truncations.saturating_add(1);
        self.exit_ended_by_route[2] = self.exit_ended_by_route[2].saturating_add(1);
        self.mark_live_loss("live loader memory discovery", reason);
    }

    /// Records the capture's object skips into the committed plan, reporting
    /// whether the plan's skip list changed. Deferred publication shares
    /// this with the full path: a changed list means the merge would fold
    /// newly visible loss, so the commit must publish.
    pub(super) fn record_publication_skips(&mut self) -> bool {
        let skips_start = crate::attach::monotonic_ns();
        let before = self.plan.skipped.clone();
        record_object_skips(
            &mut self.plan,
            &self.counters.object_skips,
            &mut self.capture_facts.visible_history_mut().scan_gap_tombstones,
        );
        self.stage_timings.span(
            crate::timing::StageKind::Projection,
            "record_publication_skips",
            skips_start,
            crate::attach::monotonic_ns(),
        );
        self.plan.skipped != before
    }

    pub(super) fn update_counter_snapshot(&mut self, session: &dyn EngineSession) -> Result<()> {
        let next = session.counter_snapshot().inspect_err(|_| {
            self.owned_initial_exec = None;
        })?;
        // Under collected Finish the five sticky scalars invalidate once:
        // later credits run a sticky branch only when one of its scalars
        // grew (§1.3).
        let sticky_before = self.collected_finish_actions.is_some().then_some((
            self.counter_snapshot.ring_loss,
            self.counter_snapshot.export_state_failures,
            self.counter_snapshot.export_bounded_read_failures,
            self.counter_snapshot.abi_refusals,
            self.counter_snapshot.loader_state_read_failures,
        ));
        let grown = |before: u64, now: u64| sticky_before.is_none_or(|_| now > before);
        let (ring_was, export_was, bounded_was, abi_was, loader_was) =
            sticky_before.unwrap_or((0, 0, 0, 0, 0));
        if !self.counter_snapshot.replace_with(next) {
            self.owned_initial_exec = None;
            self.invalidate_silent_selection_coverage();
            self.invalidate_causal_timing();
            self.mark_partial(
                "live discovery counters",
                "a producer counter decreased; the prior absolute snapshot was retained",
            );
            return Ok(());
        }
        if self.counter_snapshot.ring_loss > 0 && grown(ring_was, self.counter_snapshot.ring_loss) {
            self.owned_initial_exec = None;
            self.invalidate_silent_selection_coverage();
            self.invalidate_causal_timing();
            self.mark_partial(
                "live discovery transport",
                "the kernel could not reserve one or more private discovery records",
            );
        }
        if (self.counter_snapshot.export_state_failures > 0
            || self.counter_snapshot.export_bounded_read_failures > 0
            || self.counter_snapshot.abi_refusals > 0)
            && (grown(export_was, self.counter_snapshot.export_state_failures)
                || grown(
                    bounded_was,
                    self.counter_snapshot.export_bounded_read_failures,
                )
                || grown(abi_was, self.counter_snapshot.abi_refusals))
        {
            self.invalidate_silent_selection_coverage();
            self.invalidate_causal_timing();
            self.mark_partial(
                "live export discovery",
                "the kernel reported export state, bounded-read, or target ABI failures",
            );
        }
        if self.counter_snapshot.loader_state_read_failures > 0
            && grown(loader_was, self.counter_snapshot.loader_state_read_failures)
        {
            self.invalidate_causal_timing();
            self.mark_partial(
                "live loader discovery",
                "the kernel reported loader-state read failures",
            );
        }
        Ok(())
    }

    pub(super) fn note_unowned_publication(&mut self, subject: &str, table: &ScannedTable) {
        self.mark_partial(subject, &format!(
            "acquired table observation retained with uncertain provider ownership: version {}.{}, {} observed positions, {} NULL, {} usable targets, {} unusable targets",
            table.version.0, table.version.1, table.decoded_slot_count(), table.null_entries.len(), table.entries.len(), table.unpinned.len(),
        ));
    }

    pub(super) fn note_publication_availability(
        &mut self,
        subject: &str,
        record: &DiscoveryRecord,
        observed_version: (u8, u8),
        header_available: bool,
    ) {
        let failed = record.status_flags & p11scope_ebpf_common::DISCOVERY_STATUS_READ_FAILURE != 0;
        let uncertain = failed
            && (record_prefix_version(record) == Some((0, 0))
                || (record.kind == DISCOVERY_KIND_INTERFACE_RETURN
                    && record.selection_version_class == DISCOVERY_VERSION_UNREADABLE));
        if failed {
            self.mark_partial(subject, &format!(
            "table acquisition reported a read failure after {} completed positions; uncaptured words were unavailable, not observed NULL",
            record.completed_prefix,
        ));
        }
        if uncertain {
            self.mark_partial(subject,
                "captured table version metadata was unavailable or uncertain; 0.0 is only a placeholder when no fresh metadata can be read");
        }
        if !header_available {
            self.mark_partial(subject, if record_prefix_version(record).is_none() || uncertain {
                "table header metadata was unreadable during validation; displayed 0.0 is an unavailable-metadata placeholder"
            } else {
                "table header metadata was unreadable during validation; the displayed version retains the captured metadata"
            });
        }
        if !uncertain
            && let Some(captured) = record_prefix_version(record)
            && captured != observed_version
        {
            self.mark_partial(subject, &format!(
                "published table version metadata changed from {}.{} to {}.{}; all carried function words were revalidated unchanged",
                captured.0, captured.1, observed_version.0, observed_version.1,
            ));
        }
    }

    /// One learned-pin operator line on the diagnostics channel,
    /// through the non-blocking diagnostic sink: like every other
    /// learned and run-learned line it prints under `-v` or
    /// `P11SCOPE_CAPTURE_DIAGNOSTICS=1`, and stays silent under
    /// default, quiet and JSON-shaped runs. Returns whether it
    /// printed, so tests assert the gate decision through the
    /// production drives.
    pub(super) fn note_learned_pin_line(line: String) -> bool {
        if !crate::run::capture_diagnostics_on() {
            return false;
        }
        let _ = crate::sink::try_stderr_line(&line);
        true
    }

    pub(super) fn record_selection_occurrences(
        &mut self,
        module: plan::ModuleId,
        provider: PinnedTimingKey,
        table: &ScannedTable,
    ) {
        let Some(table_file_offset) = table.file_offset else {
            return;
        };
        let mut invalidates = false;
        {
            let history = self.capture_facts.visible_history_mut();
            let mut record = |name: &'static str, object: Option<(PinnedTimingKey, u64)>| {
                let Some(ordinal) =
                    crate::kinds::function_id(name).and_then(|ordinal| u16::try_from(ordinal).ok())
                else {
                    history.selection_truncated = true;
                    insert_selection_loss(
                        history,
                        "a selection table contained an unknown canonical function name",
                    );
                    invalidates = true;
                    return;
                };
                history.decoded.insert(DecodedOccurrence::Selection {
                    module,
                    provider: provider.clone(),
                    table_file_offset,
                    version: table.version,
                    ordinal,
                    name,
                    object,
                });
            };
            for name in &table.null_entries {
                record(name, None);
            }
            for entry in &table.entries {
                record(entry.name, Some((provider.clone(), entry.file_offset)));
            }
        }
        // Recording mutates merge-input history unconditionally (a
        // re-recorded occurrence still re-inserts), so it dirties.
        self.note_facts_mutated();
        if invalidates {
            self.invalidate_selection_provider_coverage(module);
        }
    }

    /// Attaches one view's dynamic export work. Returns
    /// `(retire, complete, skipped, attached)`: `skipped` is true only when
    /// closed additions skipped unattached work, distinguishing it from an
    /// ordinary open-tick failure, which leaves `complete` false with
    /// `skipped` false; `attached` is true when at least one hook newly
    /// attached, so the startup completion can tell whether it added
    /// coverage.
    ///
    /// An attach that linked also receipts itself on stderr under
    /// `P11SCOPE_CAPTURE_DIAGNOSTICS=1` only
    /// ([`Self::note_dynamic_export_attached`]): committed, or
    /// generation-lost-but-linked, including idempotent re-attaches. The
    /// getter cells set that switch and gate their programs on those
    /// per-offset lines, since an fdinfo small-cookie count cannot tell a
    /// count-only static slot from the getter hook at the same offset.
    ///
    /// No identity rides the line: the ABI plus the file offset cannot
    /// name a process, a path, or a proof.
    pub(super) fn note_dynamic_export_attached(work: &DynamicExportWork) {
        if crate::run::capture_diagnostics_env_on() {
            eprintln!(
                "p11scope: dynamic export attached file_offset={:#x} abi={:?}",
                work.file_offset, work.abi,
            );
        }
    }

    /// Books one view's refreshed-export attach for the skipped-view
    /// retry, shared by startup and tick attach. Stale views queue for
    /// retirement, any incomplete view fails the closure, and only views
    /// whose work closed additions skipped join the retry set — an ordinary
    /// open-tick failure was attempted, not skipped.
    pub(super) fn note_export_attach_outcome(
        &mut self,
        view: ProcessViewId,
        outcome: (bool, bool, bool, bool),
        pending_views: &mut PendingViewRetirements,
        closure: &mut PauseClosure,
        incomplete: &mut BTreeSet<ProcessViewId>,
    ) {
        let (retire, complete, skipped, _) = outcome;
        if retire {
            self.queue_stale_views(&[view].into_iter().collect(), pending_views);
        }
        if !complete {
            closure.fail();
            if skipped {
                incomplete.insert(view);
            }
        }
    }

    /// Records that `view` now attaches under a unique loader context (or
    /// its view-owned getter owner) for one subject: that subject's
    /// transient filings have landed. Ambiguity filings are never cleared:
    /// a later collapse does not rewrite the permanent row. Subjects
    /// settle independently: one subject's attach never withdraws
    /// another subject's row.
    pub(super) fn note_loader_context_attached(
        &mut self,
        view: ProcessViewId,
        subject: LoaderContextGapSubject,
    ) {
        let admission = self
            .views
            .iter()
            .find(|candidate| candidate.id() == view)
            .map(ProcessView::view_admission);
        if let Some(admission) = admission {
            self.loader_context_gap_views.retain(|owed| {
                !(owed.view == view
                    && owed.subject == subject
                    && owed.admission.same_allocation(&admission)
                    && owed.cause == LoaderContextGapCause::MissingContext)
            });
        }
    }

    /// Names a startup view whose hooked manifest getter never returned
    /// while it was watched: a table it fetched before the capture is
    /// called without any record the observer could read.
    pub(super) fn note_getter_unreturned(&mut self, view: ProcessViewId) {
        if self.getter_unreturned.remove(&view) && !self.view_scan_holds_getter_table(view) {
            self.mark_partial("live manifest getter hook", GETTER_NO_RETURN);
        }
    }

    /// Whether the generation a record came from has *ended*. A record is
    /// resolved against the address space that produced it, so one whose
    /// process exited first cannot be resolved at all — the ordinary end of a
    /// process, not a discovery loss. Same authority `queue_retirement` uses,
    /// asked about a record instead of a retirement; loss stays loss whenever
    /// exit cannot be proven.
    pub(super) fn record_generation_ended(&self, pid: u32) -> bool {
        self.views
            .iter()
            .filter(|view| view.pid() == pid)
            .any(|view| view.original_exited() == Ok(true))
    }

    /// The owner deliberately reaped the named PID-scope target during
    /// settlement (SIGKILL after signal-forwarding grace): its absence
    /// from later terminal passes is expected, not a lost generation.
    /// Observation-driven arming cannot cover this ordering — the exit
    /// record is still fresh when the terminal pass runs — so settlement
    /// marks it directly. PID scope only; other scopes never name one
    /// generation.
    pub(crate) fn note_owned_target_reaped(&mut self) {
        if matches!(self.scope, Scope::Pid(_)) {
            self.expected_target_exit = true;
        }
    }

    /// Whether dispatching this queued record would consume a refresh-request
    /// map entry for a pid that has none. Renewing an already-pending pid is
    /// free. Every arm mirrors the exact dispatch condition that calls
    /// `request_refresh_consumed`, without charging loader acceptance,
    /// emitting rejection evidence or reading provider memory. The selection
    /// arm is conservative: it predicts that lowering will need the entry
    /// whenever the record is lowerable and its generation is gone, even
    /// though attribution itself may still reject the record first.
    pub(super) fn record_needs_new_request(&self, queued: &QueuedDiscoveryRecord) -> bool {
        if self.refresh_queue.len() < MAX_PENDING_REFRESH {
            return false;
        }
        let record = &queued.record;
        let pid = (record.pid_tgid >> 32) as u32;
        if self.refresh_queue.contains_key(&pid) {
            return false;
        }
        match record.kind {
            DISCOVERY_KIND_EXEC => {
                if let Some((view, cause)) = self.admitted_lifecycle_match(record) {
                    cause == RetirementCause::ExecRefresh
                        && !self.owned_initial_exec_would_acknowledge(view)
                } else {
                    unmatched_exec_requests_refresh(&self.views, pid)
                }
            }
            DISCOVERY_KIND_FUNCTION_LIST_RETURN | DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN => {
                !self.views.iter().any(|view| view.pid() == pid)
            }
            DISCOVERY_KIND_LOADER => {
                self.loader_records_accepted < self.counter_snapshot.loader_hits
                    && !self.views.iter().any(|view| view.pid() == pid)
            }
            DISCOVERY_KIND_INTERFACE_RETURN => {
                queued.terminal_owner.is_none()
                    && record.return_rv == 0
                    && record.table_ptr != 0
                    && self
                        .selection_bindings
                        .get(&record.binding_id)
                        .is_some_and(|binding| {
                            !self.views.iter().any(|view| {
                                view.id() == binding.view
                                    && view.pid() == pid
                                    && view.still_the_same()
                            })
                        })
            }
            _ => false,
        }
    }

    /// Disables exit-tap intake for captures that never transfer taps
    /// (metrics policies): without a consumer the queue would only fill
    /// to its bound and then cost a scan per exit. Idempotent.
    pub(crate) fn disable_exit_taps(&mut self) {
        self.exit_taps_enabled = false;
        // No tally either: exit-rescan records cannot be judged, so the
        // v0.7.2 mem-`gone` rule stands (see `scan_and_pin_with_proof`).
        self.budget.exit_rescans_mut().switch_off();
    }

    /// Taps one `LEADER_EXIT`/`_MAPPINGS` record for the process-exit
    /// retire path: the tracker frees the exiting process's semantic
    /// rows once the EVENTS drain reads past the tap-time producer
    /// position. A no-op when intake is disabled (no consumer). Past
    /// [`crate::history::EXIT_TAP_QUEUE_LIMIT`] an incoming tap for an
    /// already-queued pid evicts that pid's oldest tap and is kept —
    /// the later hook matches both generations, so nothing is lost and
    /// nothing is counted; otherwise the incoming tap drops and
    /// `exit_tap_overflow` counts it — the process keeps its rows,
    /// never silently.
    pub(crate) fn note_exit_tap(&mut self, pid: u32, hook_ts_ns: u64) {
        if !self.exit_taps_enabled {
            return;
        }
        if self.exit_taps.len() >= crate::history::EXIT_TAP_QUEUE_LIMIT {
            // Keep the newest generation for a reused pid: the later hook
            // matches every generation the evicted older hook matched, so
            // nothing leaks for that pid. New pids still drop incoming.
            if let Some(index) = self.exit_taps.iter().position(|tap| tap.pid == pid) {
                self.exit_taps.remove(index);
            } else {
                self.exit_tap_overflow = self.exit_tap_overflow.saturating_add(1);
                return;
            }
        }
        self.exit_taps
            .push_back(crate::history::ExitTap { pid, hook_ts_ns });
    }

    /// Takes up to `max` tapped exits, oldest first, for transfer to
    /// the process tracker. The caller passes the tracker's free
    /// space, so the tracker queue never overflows.
    pub(crate) fn take_exit_taps(&mut self, max: usize) -> Vec<crate::history::ExitTap> {
        let take = max.min(self.exit_taps.len());
        self.exit_taps.drain(..take).collect()
    }

    /// `(queued taps, overflow drops)` for the A0 sampler.
    pub(crate) fn exit_tap_stats(&self) -> (usize, u64) {
        (self.exit_taps.len(), self.exit_tap_overflow)
    }

    /// `(queued taps, overflow drops)` for tests.
    #[cfg(test)]
    pub(crate) fn exit_taps_for_test(&self) -> (usize, u64) {
        self.exit_tap_stats()
    }

    /// Records that `record`'s thread group ran in a kernel hook at its
    /// stamp. Any kind counts except the group's own leader-exit hooks: a
    /// later stamp proves a member executed after the leader exited.
    pub(super) fn note_group_record(&mut self, record: &DiscoveryRecord) {
        if matches!(
            record.kind,
            DISCOVERY_KIND_LEADER_EXIT | DISCOVERY_KIND_LEADER_EXIT_MAPPINGS
        ) {
            return;
        }
        let pid = (record.pid_tgid >> 32) as u32;
        let stamp = if record.hook_ts_ns == 0 {
            u64::MAX
        } else {
            record.hook_ts_ns
        };
        let latest = self.group_last_record_ns.entry(pid).or_insert(stamp);
        *latest = (*latest).max(stamp);
    }

    /// The live-tail library-handle wait gap: one counted row per
    /// capture (never per record, never per deferral). Live tails share
    /// the live budget reason: the operative clause — budget exhausted,
    /// deferred to the next tick — is what the retry honors. Routed
    /// through `note_object_skips`, which dedupes by exact row and
    /// dirties the publication inputs only when the row is new, so a
    /// full table over many ticks neither grows the gap list nor forces
    /// a republish.
    pub(super) fn file_handles_wait_gap(&mut self) {
        self.note_object_skips(vec![Skipped {
            subject: crate::fd_budget::LIBRARY_HANDLE_BUDGET_SUBJECT.into(),
            reason: crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LIVE.into(),
        }]);
    }

    /// Whether the unchanged-tick candidate fast path is disabled. Tests
    /// only: production always takes the fast path on empty inputs. The
    /// per-engine flag drives the equivalence twin; the process-wide
    /// environment variable reruns whole suites against the full path.
    #[cfg(test)]
    pub(super) fn empty_tick_fast_path_disabled(&self) -> bool {
        static DISABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *DISABLED
            .get_or_init(|| std::env::var_os("P11SCOPE_DISABLE_EMPTY_TICK_FAST_PATH").is_some())
            || self.disable_empty_tick_fast_path_for_test
    }

    #[cfg(test)]
    pub(crate) fn set_disable_empty_tick_fast_path_for_test(&mut self, disabled: bool) {
        self.disable_empty_tick_fast_path_for_test = disabled;
    }

    #[cfg(test)]
    pub(crate) fn set_latch_pinned_changed_between_builds_for_test(&mut self, enabled: bool) {
        self.latch_pinned_changed_between_builds_for_test = enabled;
    }

    #[cfg(test)]
    pub(crate) fn set_restage_deferral_between_builds_for_test(
        &mut self,
        subject: &str,
        reason: skip_dedup::DeferralReason,
    ) {
        self.restage_deferral_between_builds_for_test = Some((subject.to_string(), reason));
    }

    /// Records object skips into the capture counters, once per
    /// dedup key and newest text per enrolled shape (the merge's
    /// skip-recording side effect, shared by the full, unchanged
    /// and reused candidate paths).
    pub(super) fn note_object_skips(&mut self, skipped: Vec<Skipped>) {
        attribution::note_all(&skipped);
        for skip in skipped {
            if skip_dedup::object_skips_upsert(&mut self.counters.object_skips, skip) {
                self.note_facts_mutated();
            }
        }
    }

    /// Marks the view dirty when a scan (or a live record application)
    /// observed modules for it. Every scan-result observation site calls
    /// this — initial discovery, refresh rescans, new-view admissions,
    /// loader rescans, live lowering — so the dirty set is complete by
    /// construction within this file, and eviction never needs `scan.rs`
    /// internals to prove an ID evidence-free.
    pub(super) fn note_scan_observed(
        &mut self,
        view: ProcessViewId,
        admission: ViewAdmission,
        modules: &[ScannedModule],
    ) {
        // A rescan may have found a newly mapped getter object.
        self.getter_sites_settled.remove(&view);
        if !modules.is_empty() {
            self.exploratory_dirty.insert(view);
        }
        if modules.iter().any(|module| module.view == view) {
            // Current, unmerged discovery association for this allocation.
            // The token holds no descriptor and confers no executable proof.
            self.trace_provider_views.insert(view, admission);
        } else {
            self.trace_provider_views.remove(&view);
        }
    }

    /// Mark a pid deferred for handles (fix7, owner 21:10): a
    /// reserve/budget/wait deferral that owes a handles-first retry in
    /// the next round. Stamped with the production mono clock for the
    /// retry-delay measurement (`None` when that read fails: ordering
    /// unaffected, delay unmeasured). Re-deferral restamps: the delay
    /// always measures the latest deferral.
    pub(super) fn note_handles_deferred(&mut self, pid: u32) {
        self.handles_deferred
            .insert(pid, crate::attach::monotonic_ns());
    }

    /// Ordinary discovery records this Engine currently holds in userspace:
    /// pending records plus the terminal batch. Measured at tick boundaries
    /// (no batch locals outstanding) it is exact; the run loop uses it to
    /// size staging quanta and readiness against the shared allowance.
    pub(crate) fn discovery_held_len(&self) -> usize {
        self.pending_discovery_records
            .len()
            .saturating_add(self.terminal_batch.as_ref().map_or(0, TerminalBatch::len))
    }

    /// A0 lens (R6): every `CaptureHistory` per-ever set of the visible
    /// history. Read-only; O(structures).
    pub(crate) fn memory_history_lens(&self) -> crate::memory_counters::HistoryLens {
        use crate::memory_counters::{
            HEAP_HISTORY_VALUE, HEAP_MAP_ENTRY, HistoryLens, HistoryRows, counter_row,
        };
        use std::mem::size_of;
        let history = self.capture_facts.visible_history();
        HistoryLens {
            rows: HistoryRows {
                modules: counter_row(
                    history.modules.len(),
                    size_of::<(plan::ModuleId, render::DiscoveredModule)>(),
                    HEAP_HISTORY_VALUE,
                ),
                decoded: counter_row(
                    history.decoded.len(),
                    size_of::<DecodedOccurrence>(),
                    HEAP_MAP_ENTRY,
                ),
                surfaces: counter_row(
                    history.surfaces.len(),
                    size_of::<(SurfaceOccurrence, plan::SurfaceSummary)>(),
                    HEAP_HISTORY_VALUE,
                ),
                tables: counter_row(
                    history.tables.len(),
                    size_of::<(TableOccurrence, plan::TableSummary)>(),
                    HEAP_HISTORY_VALUE,
                ),
                skips: counter_row(
                    history.skips.len(),
                    size_of::<(DecodedOccurrence, Skipped)>(),
                    HEAP_HISTORY_VALUE,
                ),
                losses: counter_row(
                    history.losses.len(),
                    size_of::<((String, String), Skipped)>(),
                    HEAP_HISTORY_VALUE,
                ),
                refusals: counter_row(
                    history.refusals.len(),
                    size_of::<(plan::ModuleId, (Skipped, plan::RefusalKind))>(),
                    HEAP_HISTORY_VALUE,
                ),
                lowerings: counter_row(
                    history.lowerings.len(),
                    size_of::<(plan::ModuleId, Skipped)>(),
                    HEAP_HISTORY_VALUE,
                ),
                fallbacks: counter_row(
                    history.fallbacks.len(),
                    size_of::<((u32, u32), render::ManifestObjectFallback)>(),
                    HEAP_HISTORY_VALUE,
                ),
                recorroborated: counter_row(
                    history.recorroborated.len(),
                    size_of::<(plan::ModuleId, Corroboration)>(),
                    HEAP_MAP_ENTRY,
                ),
                conflicted: counter_row(
                    history.conflicted.len(),
                    size_of::<plan::ModuleId>(),
                    HEAP_MAP_ENTRY,
                ),
                scan_gap_tombstones: counter_row(
                    history.scan_gap_tombstones.len(),
                    size_of::<(String, String)>(),
                    HEAP_MAP_ENTRY,
                ),
                corroboration_tombstones: counter_row(
                    history.corroboration_tombstones.len(),
                    size_of::<plan::ModuleId>(),
                    HEAP_MAP_ENTRY,
                ),
                fallback_tombstones: counter_row(
                    history.fallback_tombstones.len(),
                    size_of::<(u32, u32)>(),
                    HEAP_MAP_ENTRY,
                ),
                selection_inventory: counter_row(
                    history.selection_inventory.len(),
                    size_of::<(ExactSelectionTable, Vec<InventorySurfaceKey>)>(),
                    HEAP_HISTORY_VALUE,
                ),
                selection_surfaces: counter_row(
                    history.selection_surfaces.len(),
                    size_of::<InventorySurfaceKey>(),
                    HEAP_MAP_ENTRY,
                ),
                manifest_selection_ordinals: counter_row(
                    history.manifest_selection_ordinals.len(),
                    size_of::<u32>(),
                    0,
                ),
                selections: counter_row(
                    history.selections.len(),
                    size_of::<LiveSelectionTuple>(),
                    HEAP_HISTORY_VALUE,
                ),
                standard_exports: counter_row(
                    history.standard_exports.len(),
                    size_of::<(plan::ModuleId, BTreeSet<StandardExportFact>)>(),
                    HEAP_MAP_ENTRY,
                ),
            },
        }
    }

    /// Userspace-owned discovery items outside the caller's batch locals:
    /// the session FIFO plus Engine pending and terminal holdings. Every
    /// fresh acquisition stops before exceeding the shared allowance minus
    /// this. Staged malformed items hold credits like staged records until
    /// a dequeue transfers them to their accounting boundary.
    pub(super) fn shared_discovery_held(&self, session: &dyn EngineSession) -> usize {
        session
            .staged_discovery_len()
            .saturating_add(self.discovery_held_len())
    }

    /// Shared-allowance room for fresh acquisition beside `local` already
    /// pulled batch-local items: the allowance minus staged, Engine-held
    /// and local items. Malformed items pulled into the local batch count
    /// like records until they are accounted.
    pub(super) fn shared_allowance_remaining(
        &self,
        session: &dyn EngineSession,
        local: usize,
    ) -> usize {
        DISCOVERY_HELD_CAP
            .saturating_sub(self.shared_discovery_held(session))
            .saturating_sub(local)
    }

    /// Whether retained discovery work waits between frames: pending or
    /// staged records, a re-parked pressure rotation, or a frame collect
    /// that stopped at the shared allowance. Schedules backlog service
    /// instead of a full sleep.
    pub(crate) fn discovery_backlog_pending(&self, staged_len: usize) -> bool {
        self.pending_global_retirement.is_some()
            || self.global_retirement_frame_owed
            || self.frame_fresh_blocked
            || self.pressure_rotation_pending
            || !self.pending_discovery_records.is_empty()
            || staged_len > 0
    }

    /// Reservation handle on the Engine's dedicated counter pool. Each
    /// counter capture mints its preparation, stage and read reservers
    /// here; no counter lease comes from another pool.
    pub(crate) fn counter_reserver(&self) -> SemanticResourceReserver {
        self.counter_pool.reserver()
    }

    /// Records quiescence staging hitting the shared discovery allowance
    /// with records still unread in the ring: at least one unit of terminal
    /// work is unfinished. The count is an explicit lower bound — the
    /// remainder stays unread, so it cannot be inventoried — and the strict
    /// lossless verdict must fail on it.
    pub(crate) fn note_quiesced_discovery_overflow(&mut self) {
        self.discovery_truncated = self.discovery_truncated.saturating_add(1);
        self.mark_live_loss(
            "terminal discovery quiescence",
            "quiescence staging reached the shared discovery allowance with at least one record still unread; terminal work is unfinished",
        );
    }

    /// Names a capture loop that failed before its stop: the report
    /// still seals what was captured, so the loss is a named gap and
    /// no causal claim spans the failure.
    pub(crate) fn note_capture_loop_failure(&mut self) {
        self.mark_live_loss(
            "capture loop",
            "the live capture loop failed before the stop; the report holds what was captured up to the failure",
        );
    }

    /// Names an owned startup step that failed after probes attached: no
    /// capture loop ever ran, so the loss records the failed step and the
    /// partial report still seals what was captured, with no causal claim
    /// spanning the failure. The caller owns the sentence (profile and
    /// trace seals word it differently); the engine files it verbatim.
    pub(crate) fn note_handoff_failure(&mut self, step: &'static str, reason: &str) {
        self.mark_live_loss(step, reason);
    }

    /// A terminal discovery drain that failed at any stop files
    /// unfinished work and keeps the committed plan: the seal proceeds
    /// from partial state instead of suppressing the report.
    pub(crate) fn note_terminal_discovery_failure(&mut self) {
        self.discovery_truncated = self.discovery_truncated.saturating_add(1);
        self.mark_live_loss(
            "terminal discovery drain",
            "the terminal discovery batch could not be published; terminal work is unfinished",
        );
    }

    /// Name a deferred terminal observer-fatal in the report: the fatal's
    /// identity rides a live-loss row so the sealed partial report names
    /// what ended the run nonzero. The failure itself is counted once by
    /// the accompanying terminal-discovery-failure row; this adds naming,
    /// not a second count.
    pub(crate) fn note_terminal_observer_fatal(&mut self, fatal: &ObserverFatal) {
        self.mark_live_loss(
            "terminal discovery drain",
            &format!("terminal observer fatal, report sealed from partial state: {fatal:#}"),
        );
    }

    /// A terminal events drain that failed at any stop files unfinished
    /// work and keeps what was captured: the seal proceeds from partial
    /// state and the caller fails after publication, so the report names
    /// the gap and the run still exits nonzero.
    pub(crate) fn note_terminal_events_drain_failure(&mut self) {
        self.mark_live_loss(
            "terminal events drain",
            "the terminal events drain failed; the report holds what was captured up to the failure",
        );
    }

    /// A terminal original-root tail drain that failed at any stop files
    /// unfinished work: the seal proceeds with no completed tail and the
    /// caller fails after publication.
    pub(crate) fn note_terminal_original_root_drain_failure(&mut self) {
        self.mark_live_loss(
            "terminal original-root drain",
            "the terminal original-root tail drain failed; the report holds what was captured up to the failure",
        );
    }

    /// An unusable capture stdout the run degraded around (a closed sink
    /// from the start): the other transports still publish, and the
    /// terminal fails after publication so the degraded run exits
    /// nonzero. Transport-only — no observation is lost — so causal
    /// timing stands and only the gap is filed.
    pub(crate) fn note_stdout_unavailable(&mut self) {
        self.mark_partial(
            "capture stdout",
            "capture stdout was unusable; the run continued without it and the report holds what the other transports published",
        );
    }

    /// A terminal provider-identity revalidation whose `fstat` itself
    /// failed: fail closed (the provider counts as changed), file the
    /// unfinished revalidation, and let the caller fail after publication.
    pub(crate) fn note_terminal_identity_check_failed(&mut self) {
        self.pinned().note_check_failed();
        self.mark_partial(
            "provider identity revalidation",
            "the terminal held-fd identity check failed; the provider is treated as changed",
        );
    }

    #[cfg(test)]
    pub(crate) fn discovery_held_high_water_for_test(&self) -> usize {
        self.discovery_held_high_water
    }

    /// Builds R2-D1-6 pause-gate proofs for pre-armed objects whose whole
    /// `[hold_start_ns, declared-set attach]` window the barrier covered.
    /// The attach instant applies the same rule as assembly (every declared
    /// member's real stamp, never a subset maximum); the capture must own
    /// its child, the hold must be continuous, clocked on both bounds,
    /// sane, and reach the attach instant, and every declared first-stamp
    /// must precede the barrier release — the child may run its command
    /// before the first *verified* pause stop, so a post-release stamp is
    /// outside any proven hold. Anything else emits no proof, and assembly still
    /// exact-matches each emitted interval against the would-be window, so
    /// a mismatched hold fails closed there too.
    pub(super) fn pause_gate_exactness_proofs(
        watches: &BTreeMap<PinnedObjectId, crate::prearm_module::PrearmWatch>,
        plan: &plan::AttachPlan,
        stamps: &BTreeMap<u32, u64>,
        hold: Option<crate::discovery::pause::PauseGateHold>,
        owned_run: bool,
        release_ns: Option<u64>,
    ) -> BTreeMap<PinnedObjectId, crate::prearm_module::ExactnessProof> {
        if !owned_run {
            return BTreeMap::new();
        }
        let Some(release) = release_ns else {
            return BTreeMap::new();
        };
        let Some(hold) = hold.filter(|hold| hold.continuous) else {
            return BTreeMap::new();
        };
        let (Some(start), Some(end)) = (hold.start_ns, hold.end_ns) else {
            return BTreeMap::new();
        };
        if start > end {
            return BTreeMap::new();
        }
        let mut proofs = BTreeMap::new();
        for (object, watch) in watches {
            let mut latest: Option<u64> = None;
            for key in watch.declared() {
                let Some(stamped_at) = plan
                    .slot_index_for_key(*key)
                    .and_then(|index| stamps.get(&index).copied())
                else {
                    latest = None;
                    break;
                };
                latest = Some(latest.map_or(stamped_at, |known| known.max(stamped_at)));
            }
            let Some(attached_at) = latest else {
                continue;
            };
            if attached_at > release {
                continue;
            }
            if end >= attached_at {
                proofs.insert(
                    *object,
                    crate::prearm_module::ExactnessProof {
                        interval_start_ns: start,
                        interval_end_ns: attached_at,
                        kind: crate::prearm_module::ExactnessProofKind::PauseGateHeld,
                    },
                );
            }
        }
        proofs
    }

    /// Ordering-evidence proofs (WU-13 P-C phase 2, §6.2): per-object
    /// OrderingEvidence when the finalized witness verdict is Clear and
    /// conditions 3-5 (ordering, pin identity, stamps) all agree.
    /// Anything else yields no proof (today's window stays).
    pub(super) fn ordering_evidence_exactness_proofs(
        watches: &BTreeMap<PinnedObjectId, crate::prearm_module::PrearmWatch>,
        plan: &plan::AttachPlan,
        stamps: &BTreeMap<u32, u64>,
        verdict: &Option<BTreeMap<PinnedObjectId, WitnessProof>>,
        scope_start: Option<u64>,
        pins: &PinnedObjects,
    ) -> BTreeMap<PinnedObjectId, crate::prearm_module::ExactnessProof> {
        let mut proofs = BTreeMap::new();
        let (Some(verdict), Some(scope_start)) = (verdict.as_ref(), scope_start) else {
            return proofs;
        };
        for (object, watch) in watches {
            let Some(input) = verdict.get(object) else {
                continue;
            };
            if input.verdict != crate::attach::prearm_witness::FileVerdict::Clear {
                continue;
            }
            // Condition 3: active strictly before the scope start, and the
            // engine's scope start still equals the recorded stamp.
            if input.active_ns >= scope_start {
                continue;
            }
            if input.scope_start_ns != Some(scope_start) {
                continue;
            }
            if !Self::witness_pin_matches(input.fd_dev, input.fd_ino, input.pin, *object, pins) {
                continue;
            }
            // Declared-set attached_at, the same rule as `assemble`.
            let mut latest: Option<u64> = None;
            for key in watch.declared() {
                let Some(stamped_at) = plan
                    .slot_index_for_key(*key)
                    .and_then(|index| stamps.get(&index).copied())
                else {
                    latest = None;
                    break;
                };
                latest = Some(latest.map_or(stamped_at, |known| known.max(stamped_at)));
            }
            let Some(attached_at) = latest else {
                continue;
            };
            if input.walk_started_ns <= attached_at {
                continue;
            }
            proofs.insert(
                *object,
                crate::prearm_module::ExactnessProof {
                    interval_start_ns: scope_start,
                    interval_end_ns: attached_at,
                    kind: crate::prearm_module::ExactnessProofKind::OrderingEvidence,
                },
            );
        }
        proofs
    }

    /// Condition 4: the witness fd's `(st_dev, st_ino)` equals the pin's
    /// own held fd identity, and the witness fd's open-time
    /// `(ino, size, ctime)` equals the pin's held baseline.
    /// Same-domain by construction: raw keys are maps-visible
    /// identities, which live in a different device domain than fd
    /// stats on split filesystems (btrfs: fd `0:37` vs maps `00:23`
    /// for the same file), so comparing the witness fd against raw
    /// keys would refuse every proof there. The pin half closes the
    /// copy-up race: a copy-up between the witness start and the
    /// pre-arm pin keeps the overlay `(dev, ino)` stable while
    /// rewriting ctime (size is preserved), so the proof relies on
    /// ctime — the fd identity alone would join the lower watch to
    /// the copied-up pin.
    pub(crate) fn witness_pin_matches(
        fd_dev: u64,
        fd_ino: u64,
        witness_pin: Pin,
        object: PinnedObjectId,
        pins: &PinnedObjects,
    ) -> bool {
        use std::os::unix::fs::MetadataExt as _;
        pins.file_for(object).is_some_and(|file| {
            file.metadata()
                .is_ok_and(|meta| meta.dev() == fd_dev && meta.ino() == fd_ino)
        }) && pins
            .pin_for(object)
            .is_some_and(|baseline| baseline == witness_pin)
    }

    /// Keys a driver verdict's input-ordered slots to watched objects by
    /// pin identity (condition 4): a slot names every object whose pin's
    /// held fd has the witness fd's `(st_dev, st_ino)` and whose held
    /// baseline equals the witness fd's open-time pin. Identities no
    /// object pins are dropped, never attributed.
    pub(super) fn map_verdict_slots_to_objects(
        watches: &BTreeMap<PinnedObjectId, crate::prearm_module::PrearmWatch>,
        pins: &PinnedObjects,
        verdict: &crate::attach::prearm_witness::WitnessVerdict,
    ) -> BTreeMap<PinnedObjectId, WitnessProof> {
        let mut map = BTreeMap::new();
        for slot in &verdict.slots {
            for object in watches.keys() {
                if Self::witness_pin_matches(slot.fd_dev, slot.fd_ino, slot.pin, *object, pins) {
                    map.insert(
                        *object,
                        WitnessProof {
                            verdict: slot.verdict,
                            active_ns: verdict.active_ns,
                            scope_start_ns: verdict.scope_start_ns,
                            walk_started_ns: verdict.walk_started_ns,
                            fd_dev: slot.fd_dev,
                            fd_ino: slot.fd_ino,
                            pin: slot.pin,
                        },
                    );
                }
            }
        }
        map
    }

    /// Per-stage wall-time accumulation (Phase 2 measurement API): totals,
    /// invocation counts, and the longest indivisible operation.
    pub fn stage_timings(&self) -> &crate::timing::StageTimings {
        &self.stage_timings
    }

    pub(crate) fn tail_stats(&self) -> (u64, u64) {
        (self.tail_publishes, self.tail_skips)
    }

    /// Task 3.2 (S1): flush live-accumulated discovery noise as per-class
    /// summaries. Called once at capture end; initial noise was already
    /// reported and cleared by `discover_plan`, so this covers live only.
    /// Diagnostics: default stderr keeps readiness and warnings only.
    pub fn report_discovery_noise(&mut self) {
        if crate::run::capture_diagnostics_on() {
            self.counters.noise.report();
        }
        self.noise_totals.merge(&self.counters.noise);
        self.counters.noise.clear();
    }

    /// Complete per-class discovery retry counts (initial + live): the
    /// cumulative totals plus whatever the live accumulator still holds.
    /// Keyed by the stable noise label; only nonzero classes appear, so
    /// the report omits the key entirely when discovery never retried.
    pub fn discovery_retry_classes(&self) -> BTreeMap<String, u64> {
        let mut totals = self.noise_totals.clone();
        totals.merge(&self.counters.noise);
        totals
            .counts_by_label()
            .into_iter()
            .map(|(label, count)| (label.to_string(), count))
            .collect()
    }

    /// Counter spec for this start: `None` for every non-counter policy,
    /// a sized production spec for `Counter` modes. Sizing charges nothing;
    /// preparation inside the start chain funds the charges.
    pub(super) fn counter_spec_for_startup(
        policy: CapturePolicy,
        cpus: usize,
        reserve: SemanticResourceReserver,
    ) -> Result<Option<CounterSpec>> {
        let Some(mode) = policy.counter_mode() else {
            return Ok(None);
        };
        CounterSpec::for_production(mode, cpus, reserve)
            .map(Some)
            .map_err(|refusal| anyhow!("counter capture refused: {refusal:?}"))
    }

    /// Counter start budget: the affordable endpoint ceiling for the mode
    /// at these CPUs, from the existing preparation sizing (never a
    /// hand-written constant).
    pub(super) fn counter_start_budget(mode: CounterMode, cpus: usize) -> Result<CounterBudget> {
        let ceiling = crate::attach::counter_banks::counter_affordable_endpoints(mode, cpus)
            .map_err(|refusal| anyhow!("counter capture refused: {refusal:?}"))?;
        let ceiling =
            u64::try_from(ceiling).map_err(|_| anyhow!("counter ceiling does not fit u64"))?;
        CounterBudget::new(ceiling).map_err(|refusal| anyhow!("{refusal}"))
    }

    /// Re-admit the retained plan under the counter start budget after the
    /// attach-preparation retain loop. Stale-view removal rebuilds the plan
    /// from the surviving views' scan inputs, which always lowers a Detailed
    /// plan; without this the session holds prepared counter banks while the
    /// Engine plan — and therefore the capture's counter owner inputs —
    /// silently leaves the Counters policy.
    pub(super) fn restore_counters_policy_after_retain(
        &mut self,
        budget: CounterBudget,
    ) -> Result<()> {
        if matches!(
            self.plan.admission_policy(),
            plan::AdmissionPolicy::Counters(kept) if kept == budget
        ) {
            return Ok(());
        }
        // Rebuilds lower Detailed plans, so a manifest-authorized
        // slot would refuse the Counters policy below. The shared
        // helper sheds that authority counters never use, keeping
        // every slot's identity and names; the budget refuses
        // before any mutation, so a refusal leaves the plan
        // untouched.
        self.plan
            .admit_counters_under_budget(budget)
            .map_err(|refusal| anyhow!("{refusal}"))?;
        self.plan_rebuild_stable = false;
        Ok(())
    }

    /// CPU count behind the counter preflight: the test seam when set,
    /// otherwise the host topology.
    pub(super) fn counter_preflight_cpus(&self) -> usize {
        #[cfg(test)]
        if let Some(cpus) = self.counter_cpus_override {
            return cpus;
        }
        aya::util::nr_cpus().unwrap_or(0)
    }

    /// Memory preflight for a counter start: the requested endpoint count
    /// must fit the kernel-map ceiling before any Session exists.
    pub(super) fn preflight_counter_start(
        &self,
        mode: CounterMode,
        requested_endpoints: usize,
    ) -> Result<()> {
        let cpus = self.counter_preflight_cpus();
        check_counter_endpoints_fit(mode, cpus, requested_endpoints)
            .map_err(|refusal| anyhow!("{refusal}"))
    }

    /// Initial bank staging for counter captures, beside Detailed initial
    /// attach. Refusals fail the start; the attempt restore drops the
    /// session and its links.
    pub(super) fn stage_counter_initial(&mut self, session: &mut Session) -> Result<()> {
        if self.plan.counter_consumed_end() as usize == self.plan.slots.len() {
            // Nothing fresh: an empty capture proceeds unstaged.
            return Ok(());
        }
        let reserve = self.counter_reserver();
        match session.stage_counter_growth(&mut self.plan, &self.pinned, &reserve) {
            BankPublication::Published { .. } => Ok(()),
            publication => Err(anyhow!(
                "{}",
                counter_staging_refusal_text(&publication, session.last_counter_stage_check())
            )),
        }
    }

    /// Test-only state injection for Engine-driven counter cells: a
    /// discovery-shaped Engine (scope, views, plan, pins, modules) without
    /// running discovery. Production builds discovery through
    /// `discover_plan`, which derives the plan FROM the modules; the seam
    /// enforces the same invariant: every plan key must be re-observable
    /// from an owning module entry, or the first loader-arming rebuild
    /// legitimately retires it and counter staging refuses Topology on the
    /// all-inactive plan.
    #[cfg(test)]
    pub(crate) fn inject_counter_start_state_for_test(
        &mut self,
        scope: Scope,
        views: Vec<ProcessView>,
        mut plan: plan::AttachPlan,
        pinned: PinnedObjects,
        modules: Vec<ReconciledModule>,
    ) {
        let owned: BTreeSet<(PinnedObjectId, u64)> = modules
            .iter()
            .flat_map(|module| {
                module
                    .scanned
                    .tables
                    .iter()
                    .zip(module.entry_objects.iter())
                    .flat_map(|(table, ids)| {
                        table
                            .entries
                            .iter()
                            .zip(ids.iter())
                            .map(|(entry, object)| (*object, entry.file_offset))
                    })
            })
            .collect();
        for slot in &plan.slots {
            assert!(
                owned.contains(&(slot.object, slot.file_offset)),
                "injected counter plan slot {} ({:?}@0x{:x}) has no owning module entry; \
                 loader arming would retire it",
                slot.index,
                slot.object,
                slot.file_offset
            );
        }
        // Discovery allocates stable module IDs during admission; the seam
        // must too, or capture-facts publication cannot resolve them.
        let losses = self
            .capture_facts
            .bind_plan_module_ids(&mut plan, &modules, &self.manifests, &pinned)
            .expect("injected counter modules bind stable module IDs");
        assert!(
            losses.is_empty(),
            "injected counter plans are consistent by construction"
        );
        self.scope = scope;
        self.views = views;
        self.plan = plan;
        self.pinned = pinned;
        self.modules = modules;
        self.refresh_held_view_ids();
        self.plan_rebuild_stable = false;
    }

    /// Test-only counter growth step through the production apply path:
    /// builds the candidate for these fresh slots and applies it. Returns
    /// completions, static failures, and the cumulative counter PARTIAL
    /// reasons.
    #[cfg(test)]
    pub(crate) fn apply_counter_growth_for_test(
        &mut self,
        session: &mut dyn EngineSession,
        plan: plan::AttachPlan,
        new: Vec<plan::Slot>,
        pinned: PinnedObjects,
    ) -> Result<(usize, usize, Vec<String>)> {
        // Production candidates evolve from committed pins (absorb), so
        // loader contexts always resolve; bare fresh pins would trip the
        // missing-contexts admission and stage nothing.
        let mut candidate_pins = self.pinned.clone();
        for skip in candidate_pins.absorb(pinned) {
            self.mark_partial(&skip.subject, &skip.reason);
        }
        let candidate = LiveCandidate {
            pinned: candidate_pins,
            modules: Vec::new(),
            plan,
            delta: plan::AttachDelta {
                new,
                replace: Vec::new(),
                retire: Vec::new(),
            },
            views: BTreeSet::new(),
            corroboration: Vec::new(),
            manifest_fallbacks: Vec::new(),
            selection_claims: BTreeMap::new(),
            selection_tables: BTreeMap::new(),
            selection_admission: None,
            manifest_selection_admissions: Vec::new(),
            manifest_inventory_slots: BTreeMap::new(),
            loader_plan_proof: None,
            exec_preservations: Vec::new(),
            exec_completions: Vec::new(),
            built_by_full_rebuild: false,
            modules_unchanged: false,
        };
        let mut additions_allowed = true;
        let outcome =
            self.apply_candidate(session, candidate, &mut additions_allowed, false, &[])?;
        let partials = self
            .counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject.contains("counter"))
            .map(|skip| skip.reason.clone())
            .collect();
        Ok((
            outcome.static_completions.len(),
            outcome.static_failures.len(),
            partials,
        ))
    }
}

#[cfg(test)]
impl Engine {
    pub(super) fn record_view_log(
        &mut self,
        kind: ViewLogKind,
        view: ProcessViewId,
        pid: Option<u32>,
    ) {
        let ordinal = self.view_log.len() + 1;
        let owner = self.view_log_owner(view);
        let armed = self.view_log_armed(view);
        self.view_log.push(ViewLogEntry {
            ordinal,
            kind,
            view,
            pid,
            owner,
            armed,
        });
    }

    pub(super) fn record_arm_outcome(
        &mut self,
        view: ProcessViewId,
        pid: Option<u32>,
        kind: ArmOutcomeKind,
    ) {
        let ordinal = self.arm_outcomes.len() + 1;
        self.arm_outcomes.push(ArmOutcomeRecord {
            ordinal,
            view,
            pid,
            kind,
        });
    }

    /// The filed object skips, for cross-module tests pinning named gaps.
    pub(crate) fn object_skips_for_test(&self) -> &[crate::discovery::scan::Skipped] {
        &self.counters.object_skips
    }

    /// Charges the capture budget from cross-module tests: work charges
    /// are observed exactly through the ceiling itself.
    pub(crate) fn budget_charge_for_test(&mut self, units: u64) -> bool {
        self.budget.charge(units)
    }
}

/// One finalized witness proof input (WU-13 P-C phase 2, §6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WitnessProof {
    pub(crate) verdict: crate::attach::prearm_witness::FileVerdict,
    pub(crate) active_ns: u64,
    /// The scope-start stamp the witness preceded, recorded by the engine
    /// right after `set_scope_start_ns` (§6.2). A later override (run)
    /// fails condition 3.
    pub(crate) scope_start_ns: Option<u64>,
    pub(crate) walk_started_ns: u64,
    pub(crate) fd_dev: u64,
    pub(crate) fd_ino: u64,
    /// The witness fd's open-time pin, for the condition-4 baseline join.
    pub(crate) pin: Pin,
}

impl TableOccurrence {
    pub(super) fn module(&self) -> plan::ModuleId {
        match self {
            Self::Scan { module, .. } | Self::Manifest { module, .. } => *module,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum SurfaceOccurrence {
    Scan {
        module: plan::ModuleId,
        version: (u8, u8),
        walk: String,
        functions: usize,
        occurrence: usize,
    },
    Interface {
        module: plan::ModuleId,
        index: usize,
        name_class: &'static str,
        version: (u8, u8),
        walk: String,
        functions: usize,
    },
    Manifest {
        module: plan::ModuleId,
        manifest: u32,
        surface: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum TableOccurrence {
    Scan {
        module: plan::ModuleId,
        version: (u8, u8),
        entries: usize,
        occurrence: usize,
    },
    Manifest {
        module: plan::ModuleId,
        manifest: u32,
        surface: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum StandardExportFact {
    Present,
    Absent,
    Outside,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct InventorySurfaceKey {
    pub(super) base: InventorySurfaceBase,
    pub(super) duplicate: u16,
}

/// Frame-budget deferral (H-1) delays work, it does not drop it (F4): it is
/// counted in `scheduling.discovery_deferrals`. Only work the terminal drain
/// still left undone is a loss.
/// A process already running when the capture started never called its
/// hooked manifest getter while watched.
pub(crate) const GETTER_NO_RETURN: &str = "a process running before the capture never called its hooked manifest getter; calls through a function table it fetched before the capture, if any, were not counted";

/// The one published record for scope members discovery could not read.
/// Deduplication is per exact `(subject, reason)` pair, so the pid, the view
/// and the error text are diagnostics and must stay out of both: carrying them
/// there gave a `--cgroup` capture one public record per short-lived
/// subprocess, a count that tracks the workload's fork rate and no loss.
pub(super) const UNREADABLE_MEMBER_SUBJECT: &str = "process view";

pub(super) const UNREADABLE_MEMBER_REASON: &str = "a process in scope could not be retained or scanned before it changed; a provider \
     only that generation mapped was never discovered";

/// Pinned by `scan_pin_diagnostics_escape_target_controls`. Production stderr
/// now aggregates through `DiscoveryNoiseAggregator` (Task 3.2); this format
/// survives only as the oracle for the escaping contract.
#[cfg(test)]
pub(super) fn format_discovery_skip(subject: &str, reason: &str) -> String {
    format!(
        "p11scope: discovery skipped {} - {}",
        render::escape_controls(subject),
        render::escape_controls(reason)
    )
}

/// Pinned by `unreadable_member_diagnostics_escape_target_controls`.
/// Production no longer prints per-pid lines (Task 3.2 aggregates scrubbed).
#[cfg(test)]
pub(super) fn format_unreadable_member(pid: u32, detail: &str) -> String {
    format!(
        "p11scope: discovery skipped pid {pid}: {}",
        render::escape_controls(detail)
    )
}

pub(super) fn manifest_object_key(manifest: &Manifest, object: u32) -> Option<(ObjectKey, &str)> {
    let object = manifest.objects.iter().find(|record| record.id == object)?;
    let provenance = &manifest.provenance_objects[plan::provenance_of(manifest, object)?];
    Some((
        ObjectKey {
            device: p11scope_manifest::maps::Device {
                major: provenance.device_major,
                minor: provenance.device_minor,
            },
            inode: provenance.inode,
        },
        provenance.path.as_str(),
    ))
}

/// The operator-facing message when a named `--pid` has no retained
/// process generation at attach time: either the process is gone (it
/// exited, or the PID never named one), or it is alive but unscannable
/// and its modules stay unknown rather than absent.
pub(super) fn missing_named_process_message(pid: u32) -> String {
    if crate::process::generation_gone(pid) {
        crate::process::MissingNamedProcess { pid }.to_string()
    } else {
        format!("process with PID {pid} could not be scanned; its modules are unknown, not absent")
    }
}

/// Shared counter bank refusal core: the endpoint-ceiling budget
/// refusal renders in plain words with its counts; every other
/// publication keeps the token plus the failing check when the refusal
/// named one. Unnamed refusals keep their exact historical token text.
/// Staging and growth share this arm so the two paths cannot diverge.
pub(super) fn counter_bank_refusal_core_text(
    publication: &BankPublication,
    check: Option<&str>,
) -> String {
    if let BankPublication::Refused(BankRefusal::BudgetExhausted {
        resource,
        needed,
        available,
    }) = publication
        && *resource == COUNTER_ENDPOINT_CEILING_RESOURCE
    {
        let text = format!("{needed} endpoints exceed the {available} counter ceiling");
        return match check {
            Some(check) => format!("{text} ({check})"),
            None => text,
        };
    }
    match check {
        Some(check) => format!("{publication:?} ({check})"),
        None => format!("{publication:?}"),
    }
}
