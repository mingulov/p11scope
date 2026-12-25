//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/telemetry.rs

use super::*;

impl Engine {
    pub(in crate::discovery::engine) fn record_selection_loss(&mut self, reason: &str) {
        self.publish.record_selection_loss(reason);
        self.invalidate_silent_selection_coverage();
        // Selection history feeds the merge: recording dirties the
        // publication inputs like any other merge-input mutation.
        self.note_facts_mutated();
    }

    pub(in crate::discovery::engine) fn record_selection_loss_for(
        &mut self,
        id: u64,
        reason: &str,
    ) {
        self.publish.record_selection_loss(reason);
        self.invalidate_selection_coverage(id);
        self.note_facts_mutated();
    }

    pub(in crate::discovery::engine) fn invalidate_causal_timing(&mut self) {
        self.timings.invalidate();
    }

    pub(in crate::discovery::engine) fn observe_causal_timing(
        &mut self,
        modules: &BTreeSet<PinnedTimingKey>,
        timestamp_ns: u64,
    ) {
        for module in modules {
            self.timings.observe(module, timestamp_ns);
        }
    }

    pub(in crate::discovery::engine) fn complete_causal_timing(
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

    pub(in crate::discovery::engine) fn sync_physical_gap(&mut self, session: &dyn EngineSession) {
        self.sync_physical_gap_summary(session.physical_gap_summary());
    }

    pub(in crate::discovery::engine) fn sync_physical_gap_summary(
        &mut self,
        next: crate::attach::PhysicalGapSummary,
    ) {
        if !self.intake.update_physical_gap(next) {
            return;
        }
        if next.episodes != 0 || next.open || next.unknown {
            self.mark_partial("physical static probe gap", if next.open || next.unknown {
                "an actual static detach opened a physical coverage interval whose final exact pairs or clock remain incomplete"
            } else { "static probes detached and final exact pairs reattached; the physical coverage interval remains in history" });
        }
    }

    pub(in crate::discovery::engine) fn record_apply_timing(&mut self, outcome: &ApplyOutcome) {
        // Freeze owner eligibility before any slot completion updates it. A
        // newly incomplete owner needs every slot's completion (including a
        // missing timestamp); later physical recovery of an already complete
        // owner must not extend its initial interval through healthy time.
        let initial_owners: BTreeSet<_> = outcome
            .static_completions
            .iter()
            .flat_map(|(modules, _)| modules)
            .filter(|module| {
                (self.intake.physical_gap().episodes == 0
                    && !self.intake.physical_gap().open
                    && !self.intake.physical_gap().unknown)
                    || !self.timings.is_complete(module)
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

    /// Times the hooks that a call at `reported_ns` brought to its provider.
    /// A hook that failed or has no time leaves the interval unknown. The
    /// caller asks for no time while hooks wait for a free descriptor.
    pub(in crate::discovery::engine) fn record_reported_timing(
        &mut self,
        outcome: &ApplyOutcome,
        provider: &BTreeSet<PinnedTimingKey>,
        reported_ns: u64,
    ) {
        if !outcome.static_failures.is_disjoint(provider) {
            return;
        }
        let hooked: Option<Vec<u64>> = outcome
            .static_completions
            .iter()
            .filter(|(modules, _)| !modules.is_disjoint(provider))
            .map(|(_, hooked_ns)| *hooked_ns)
            .collect();
        if let Some(last) = hooked.and_then(|hooked| hooked.into_iter().max()) {
            self.timings.note_reported(reported_ns, last);
        }
    }

    pub(in crate::discovery::engine) fn record_malformed_discovery(&mut self, malformed: u64) {
        if malformed == 0 {
            return;
        }
        self.owned_run.doubt_initial_exec();
        self.intake.note_malformed(malformed);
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
    pub(in crate::discovery::engine) fn note_facts_mutated(&mut self) {
        self.publish.note_mutation();
    }

    pub(in crate::discovery::engine) fn record_pending_loader_scan_loss(&mut self, reason: &str) {
        self.intake.note_truncated(1);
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
    pub(in crate::discovery::engine) fn record_pending_loader_scan_end(&mut self, reason: &str) {
        self.intake.note_truncated(1);
        self.loader.note_exit_ended(0);
        self.mark_partial("live loader memory discovery", reason);
    }

    /// A zero-state scan whose process provably exited before the scan
    /// resolved (R-1): counted exit-only like the deferred-scan end
    /// above, but the live loss is kept — the RT_CONSISTENT code may
    /// have run, so causal timing stays unproven.
    pub(in crate::discovery::engine) fn record_pending_loader_scan_end_with_live_loss(
        &mut self,
        reason: &str,
    ) {
        self.intake.note_truncated(1);
        self.loader.note_exit_ended(2);
        self.mark_live_loss("live loader memory discovery", reason);
    }

    /// Records the capture's object skips into the committed plan, reporting
    /// whether the plan's skip list changed. Deferred publication shares
    /// this with the full path: a changed list means the merge would fold
    /// newly visible loss, so the commit must publish.
    pub(in crate::discovery::engine) fn record_publication_skips(&mut self) -> bool {
        let skips_start = crate::attach::monotonic_ns();
        let changed = self.publish.fold_skips();
        self.stage_timings.span(
            crate::timing::StageKind::Projection,
            "record_publication_skips",
            skips_start,
            crate::attach::monotonic_ns(),
        );
        changed
    }

    pub(in crate::discovery::engine) fn update_counter_snapshot(
        &mut self,
        session: &dyn EngineSession,
    ) -> Result<()> {
        let next = session.counter_snapshot().inspect_err(|_| {
            self.owned_run.doubt_initial_exec();
        })?;
        // Under collected Finish the five sticky scalars invalidate once:
        // later credits run a sticky branch only when one of its scalars
        // grew (§1.3).
        let sticky_before = self.graph.finishing().then_some((
            self.publish.counters().ring_loss,
            self.publish.counters().export_state_failures,
            self.publish.counters().export_bounded_read_failures,
            self.publish.counters().abi_refusals,
            self.publish.counters().loader_state_read_failures,
        ));
        let grown = |before: u64, now: u64| sticky_before.is_none_or(|_| now > before);
        let (ring_was, export_was, bounded_was, abi_was, loader_was) =
            sticky_before.unwrap_or((0, 0, 0, 0, 0));
        let losses_before = ClaimLosses::of(self.publish.counters());
        let absorbed = self.publish.absorb_counters(next);
        self.selection.note_claim_losses(
            losses_before,
            absorbed.then(|| ClaimLosses::of(self.publish.counters())),
            crate::attach::monotonic_ns(),
        );
        if !absorbed {
            self.owned_run.doubt_initial_exec();
            self.invalidate_silent_selection_coverage();
            self.invalidate_causal_timing();
            self.mark_partial(
                "live discovery counters",
                "a producer counter decreased; the prior absolute snapshot was retained",
            );
            return Ok(());
        }
        if self.publish.counters().ring_loss > 0
            && grown(ring_was, self.publish.counters().ring_loss)
        {
            self.owned_run.doubt_initial_exec();
            self.invalidate_silent_selection_coverage();
            self.invalidate_causal_timing();
            self.mark_partial(
                "live discovery transport",
                "the kernel could not reserve one or more private discovery records",
            );
        }
        if (self.publish.counters().export_state_failures > 0
            || self.publish.counters().export_bounded_read_failures > 0
            || self.publish.counters().abi_refusals > 0)
            && (grown(export_was, self.publish.counters().export_state_failures)
                || grown(
                    bounded_was,
                    self.publish.counters().export_bounded_read_failures,
                )
                || grown(abi_was, self.publish.counters().abi_refusals))
        {
            self.invalidate_silent_selection_coverage();
            self.invalidate_causal_timing();
            self.mark_partial(
                "live export discovery",
                "the kernel reported export state, bounded-read, or target ABI failures",
            );
        }
        if self.publish.counters().loader_state_read_failures > 0
            && grown(
                loader_was,
                self.publish.counters().loader_state_read_failures,
            )
        {
            self.invalidate_causal_timing();
            self.mark_partial(
                "live loader discovery",
                "the kernel reported loader-state read failures",
            );
        }
        Ok(())
    }

    pub(in crate::discovery::engine) fn note_unowned_publication(
        &mut self,
        subject: &str,
        table: &ScannedTable,
    ) {
        self.mark_partial(subject, &format!(
            "acquired table observation retained with uncertain provider ownership: version {}.{}, {} observed positions, {} NULL, {} usable targets, {} unusable targets",
            table.version.0, table.version.1, table.decoded_slot_count(), table.null_entries.len(), table.entries.len(), table.unpinned.len(),
        ));
    }

    pub(in crate::discovery::engine) fn note_publication_availability(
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
    pub(in crate::discovery::engine) fn note_learned_pin_line(line: String) -> bool {
        if !crate::run::capture_diagnostics_on() {
            return false;
        }
        let _ = crate::sink::try_stderr_line(&line);
        true
    }

    pub(in crate::discovery::engine) fn record_selection_occurrences(
        &mut self,
        module: plan::ModuleId,
        provider: PinnedTimingKey,
        table: &ScannedTable,
    ) {
        if self
            .publish
            .record_selection_occurrences(module, provider, table)
        {
            self.invalidate_selection_provider_coverage(module);
        }
    }

    /// Attaches one view's dynamic export work. Returns `(retire, complete, skipped, attached)`:
    /// `skipped` is true only when closed additions skipped unattached work, distinguishing it from
    /// an ordinary open-tick failure, which leaves `complete` false with `skipped` false;
    /// `attached` is true when at least one hook newly attached, so the startup completion can tell
    /// whether it added coverage.
    ///
    /// An attach that linked also receipts itself on stderr under `P11SCOPE_CAPTURE_DIAGNOSTICS=1`
    /// only ([`Self::note_dynamic_export_attached`]): committed, or generation-lost-but-linked,
    /// including idempotent re-attaches. The getter cells set that switch and gate their programs
    /// on those per-offset lines, since an fdinfo small-cookie count cannot tell a count-only
    /// static slot from the getter hook at the same offset.
    ///
    /// No identity rides the line: the ABI plus the file offset cannot name a process, a path, or a
    /// proof.
    pub(in crate::discovery::engine) fn note_dynamic_export_attached(work: &DynamicExportWork) {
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
    pub(in crate::discovery::engine) fn note_export_attach_outcome(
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
    pub(in crate::discovery::engine) fn note_loader_context_attached(
        &mut self,
        view: ProcessViewId,
        subject: LoaderContextGapSubject,
    ) {
        let admission = self
            .view_table
            .views()
            .iter()
            .find(|candidate| candidate.id() == view)
            .map(ProcessView::view_admission);
        if let Some(admission) = admission {
            self.getter.close_context_gap(view, subject, &admission);
        }
    }

    /// Names a startup view whose hooked manifest getter never returned
    /// while it was watched: a table it fetched before the capture is
    /// called without any record the observer could read.
    pub(in crate::discovery::engine) fn note_getter_unreturned(&mut self, view: ProcessViewId) {
        if self.getter.take_unreturned(view) && !self.view_scan_holds_getter_table(view) {
            self.mark_partial("live manifest getter hook", GETTER_NO_RETURN);
        }
    }

    /// Whether the generation a record came from has *ended*. A record is
    /// resolved against the address space that produced it, so one whose
    /// process exited first cannot be resolved at all — the ordinary end of a
    /// process, not a discovery loss. Same authority `queue_retirement` uses,
    /// asked about a record instead of a retirement; loss stays loss whenever
    /// exit cannot be proven.
    pub(in crate::discovery::engine) fn record_generation_ended(
        &self,
        pid: u32,
        hook_ts_ns: u64,
    ) -> bool {
        // A process that began after the record holds its number now, so the
        // one the record came from has ended.
        self.view_table.views().iter().any(|view| {
            view.pid() == pid
                && view.there_at(process::At::Record(hook_ts_ns)) == process::There::BornLater
        }) || self
            .view_table
            .views_for(pid, hook_ts_ns)
            .any(|(_, view)| view.original_exited() == Ok(true))
            || process::runs_no_more(pid)
    }

    /// Whether dispatching this queued record would consume a refresh-request
    /// map entry for a pid that has none. Renewing an already-pending pid is
    /// free. Every arm mirrors the exact dispatch condition that calls
    /// `request_refresh_consumed`, without charging loader acceptance,
    /// emitting rejection evidence or reading provider memory. The selection
    /// arm is conservative: it predicts that lowering will need the entry
    /// whenever the record is lowerable and its generation is gone, even
    /// though attribution itself may still reject the record first.
    pub(in crate::discovery::engine) fn record_needs_new_request(
        &self,
        queued: &QueuedDiscoveryRecord,
    ) -> bool {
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
                    unmatched_exec_requests_refresh(self.view_table.views(), pid)
                }
            }
            DISCOVERY_KIND_FUNCTION_LIST_RETURN | DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN => {
                self.view_table
                    .position_for(pid, record.hook_ts_ns)
                    .is_none()
            }
            DISCOVERY_KIND_LOADER => {
                self.loader.records_accepted() < self.publish.counters().loader_hits
                    && self
                        .view_table
                        .position_for(pid, record.hook_ts_ns)
                        .is_none()
            }
            DISCOVERY_KIND_INTERFACE_RETURN => {
                queued.terminal_owner.is_none()
                    && record.return_rv == 0
                    && record.table_ptr != 0
                    && self
                        .selection
                        .bindings()
                        .get(&record.binding_id)
                        .is_some_and(|binding| {
                            !self.view_table.views().iter().any(|view| {
                                view.id() == binding.view
                                    && view.pid() == pid
                                    && view.still_the_same()
                            })
                        })
            }
            _ => false,
        }
    }
}
