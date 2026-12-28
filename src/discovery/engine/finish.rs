//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine.rs

use super::*;

mod terminal_drain;

owned_state! {
    pub(in crate::discovery::engine) struct TerminalState {
        terminal_batch: Option<TerminalBatch>,
        terminal_journal: Option<TerminalJournal>,
        /// Terminal-drain quanta that stopped at the shared allowance with
        /// terminal work unfinished. Sticky evidence, like quiescence
        /// overflow: a terminal drain that ends here never claims complete.
        terminal_capacity_backlog: u64,
    }
}

impl TerminalState {
    /// A terminal loader drain is under way: its journal owns the pass.
    pub(in crate::discovery::engine) fn draining(&self) -> bool {
        self.terminal_journal.is_some()
    }

    /// The loader context whose terminal drain is under way.
    pub(in crate::discovery::engine) fn drain_owner(&self) -> Option<LoaderContextId> {
        self.terminal_journal.map(|journal| journal.owner)
    }

    /// The retained terminal batch.
    pub(in crate::discovery::engine) fn batch(&self) -> Option<&TerminalBatch> {
        self.terminal_batch.as_ref()
    }

    /// Neither a journal nor a batch is retained.
    pub(in crate::discovery::engine) fn is_clear(&self) -> bool {
        self.terminal_batch.is_none() && self.terminal_journal.is_none()
    }

    /// How much the retained batch holds and whether it is complete.
    pub(in crate::discovery::engine) fn batch_progress(&self) -> Option<(usize, bool)> {
        self.terminal_batch
            .as_ref()
            .map(|batch| (batch.len(), batch.complete))
    }

    /// The state of a capture that has not started.
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            terminal_batch: None,
            terminal_journal: None,
            terminal_capacity_backlog: 0,
        }
    }
}
impl Engine {
    /// True when the stashed triple shows negative conservation on a
    /// measured ring (userspace consumed plus queued above kernel
    /// produced): counter skew, filed apart from a positive unexplained
    /// count. Live sampling stays provisional; only the terminal seal
    /// probes this, over a quiescent triple.
    pub(crate) fn terminal_ring_skewed(&self) -> bool {
        let readings = self.stashed_ring_readings();
        [readings.discovery, readings.events]
            .into_iter()
            .any(|reading| match (reading.consumed, reading.queued) {
                (Some(consumed), Some(queued)) => {
                    consumed.saturating_add(queued) > reading.produced
                }
                _ => false,
            })
    }

    pub(crate) fn finish_owned_selection_coverage(&mut self, natural_exit: bool) {
        self.selection.close_owned(natural_exit);
    }

    pub(super) fn begin_terminal_drain<T>(
        &mut self,
        owner: LoaderContextId,
        exports: Vec<DynamicExportIdentity>,
        drain: impl FnOnce() -> Result<T>,
    ) -> Result<Result<T>> {
        if self.terminal.terminal_journal.is_some() {
            bail!("terminal loader drain authority is already pending");
        }
        self.loader_registry
            .tombstone(owner)
            .map_err(anyhow::Error::msg)?;
        self.open_terminal_journal(owner, exports)?;
        Ok(drain())
    }

    /// Opens the single authority batch plus lifecycle journal for an
    /// already-tombstoned owner. Every terminal detach route shares it.
    pub(super) fn open_terminal_journal(
        &mut self,
        owner: LoaderContextId,
        exports: Vec<DynamicExportIdentity>,
    ) -> Result<()> {
        if self.terminal.terminal_journal.is_some() {
            bail!("terminal loader drain authority is already pending");
        }
        self.terminal.terminal_batch =
            Some(TerminalBatch::empty(TerminalAuthority { owner, exports }));
        self.terminal.terminal_journal = Some(TerminalJournal {
            owner,
            dispatch_started: false,
            retry_used: false,
        });
        Ok(())
    }

    pub(super) fn terminal_owner(&self) -> Option<LoaderContextId> {
        self.terminal.terminal_journal.map(|journal| journal.owner)
    }

    pub(super) fn handoff_precharged_terminal_records(
        &mut self,
        owner: LoaderContextId,
        records: Vec<DiscoveryRecord>,
    ) -> Result<()> {
        if records.is_empty() {
            return Ok(());
        }
        let batch = self
            .terminal
            .terminal_batch
            .as_mut()
            .ok_or_else(|| anyhow!("terminal loader drain batch is missing"))?;
        if batch.authority.owner != owner {
            bail!("terminal selection handoff named the wrong loader owner");
        }
        batch.extend(records);
        Ok(())
    }

    pub(super) fn reject_terminal_selection_handoffs(
        &mut self,
        records: impl IntoIterator<Item = DiscoveryRecord>,
        closure: &mut PauseClosure,
    ) {
        for record in records {
            self.reject_selection_attribution(record.binding_id);
            closure.fail();
        }
    }

    pub(super) fn retain_terminal_batch(
        &mut self,
        records: impl IntoIterator<Item = DiscoveryRecord>,
        complete: bool,
        malformed: u64,
    ) -> Result<()> {
        // F1: retained records are in hand across passes (an incomplete
        // batch waits for its journal), so their exits seed the order
        // ledger at retain time, before any interim refusal is judged.
        // Dispatch re-records idempotently through the tap.
        let records: Vec<DiscoveryRecord> = records.into_iter().collect();
        for record in &records {
            self.note_exit_order_record(record);
        }
        let batch = self
            .terminal
            .terminal_batch
            .as_mut()
            .ok_or_else(|| anyhow!("terminal loader drain batch is missing"))?;
        let before = batch.records.len();
        batch.extend(records);
        batch.complete = complete;
        let added = batch.records.len() - before;
        self.charge_discovery_drain(added, malformed);
        if malformed != 0 {
            self.record_malformed_discovery(malformed);
        }
        Ok(())
    }

    pub(super) fn collect_terminal_batch(
        &mut self,
        session: &mut dyn EngineSession,
        collect: &mut DiscoveryCollector<'_>,
    ) -> Result<Result<(), anyhow::Error>> {
        match collect(session) {
            Ok((records, malformed)) => {
                self.retain_terminal_batch(records, true, malformed)?;
                Ok(Ok(()))
            }
            // H5 pressure: the collector diverted fresh records behind the
            // parked prefix; the nested operation stays incomplete for this
            // episode. Never loss, never complete.
            Err(error) if error.is::<PressureOrderingBlocked>() => Ok(Err(error)),
            Err(error) => match error.downcast::<IncompleteTerminalDrain>() {
                Ok(incomplete) => {
                    self.account_unvalidated_discovery(incomplete.unvalidated_records);
                    // Move-only: the batch takes the prefix, and the signal
                    // back up keeps the retained count for its diagnostic
                    // without a second owned copy.
                    let mut incomplete = incomplete;
                    let prefix = std::mem::take(&mut incomplete.records);
                    incomplete.moved_to_batch = prefix.len();
                    let malformed = incomplete.malformed;
                    self.retain_terminal_batch(prefix, false, malformed)?;
                    Ok(Err(incomplete.into()))
                }
                Err(error) => Ok(Err(error)),
            },
        }
    }

    pub(super) fn retry_terminal_predispatch_failure(
        &mut self,
        additions_allowed: &mut bool,
        closure: &mut PauseClosure,
    ) {
        // May mutate loader contexts below; selection retainment re-derives.
        self.publish.note_plan_moved();
        let Some(journal) = self.terminal.terminal_journal.as_mut() else {
            return;
        };
        if journal.dispatch_started {
            return;
        }
        if !journal.retry_used {
            journal.retry_used = true;
            self.mark_live_loss(
                "live discovery counters",
                "the post-detach producer snapshot could not be read; the exact terminal batch remains queued",
            );
            return;
        }
        let owner = journal.owner;
        journal.dispatch_started = true;
        self.terminal.terminal_batch = None;
        if self.loader_registry.remove(owner).is_ok() {
            self.terminal.terminal_journal = None;
        }
        *additions_allowed = false;
        closure.fail();
        self.invalidate_silent_selection_coverage();
        self.mark_live_loss(
            "live discovery counters",
            "the terminal batch exhausted its one predispatch retry and was cleaned without replay",
        );
    }

    /// Whether `install_terminal_batch` would accept this batch: the
    /// journal exists and names its owner, dispatch has not started, and the
    /// engine holds no competing batch. Move-only callers precheck before
    /// moving ownership, so a refusal never needs the batch back.
    pub(crate) fn terminal_batch_installable(&self, batch: &TerminalBatch) -> Result<()> {
        let Some(journal) = self.terminal.terminal_journal else {
            bail!("terminal loader drain journal is missing");
        };
        if journal.owner != batch.authority.owner
            || journal.dispatch_started
            || self.terminal.terminal_batch.is_some()
        {
            bail!("terminal loader drain batch cannot be restored");
        }
        Ok(())
    }

    pub(crate) fn install_terminal_batch(
        &mut self,
        mut batch: TerminalBatch,
        records: impl IntoIterator<Item = DiscoveryRecord>,
    ) -> Result<()> {
        let Some(journal) = self.terminal.terminal_journal else {
            bail!("terminal loader drain journal is missing");
        };
        if journal.owner != batch.authority.owner
            || journal.dispatch_started
            || self.terminal.terminal_batch.is_some()
        {
            bail!("terminal loader drain batch cannot be restored");
        }
        // Restored records are in hand across the pause boundary (the
        // batch waits for terminal dispatch), so their exits seed the
        // order ledger at install time, before any interim refusal is
        // judged — like `retain_terminal_batch` seeds at retain time.
        // Dispatch re-records idempotently through the tap.
        let records: Vec<DiscoveryRecord> = records.into_iter().collect();
        for record in &records {
            self.note_exit_order_record(record);
        }
        // The pause's own prefix enters the engine here for the first time; a
        // deferred reinstall brings no records.
        let before = batch.records.len();
        batch.extend(records);
        self.charge_discovery_drain(batch.records.len() - before, 0);
        self.terminal.terminal_batch = Some(batch);
        Ok(())
    }

    pub(crate) fn take_terminal_batch_for_deferred(&mut self) -> Result<TerminalBatch> {
        self.terminal
            .terminal_batch
            .take()
            .ok_or_else(|| anyhow!("terminal loader drain batch is missing"))
    }

    pub(crate) fn reconcile_terminal_authority(
        &mut self,
        returned: &mut Option<TerminalBatch>,
    ) -> Result<()> {
        let Some(journal) = self.terminal.terminal_journal else {
            if self.terminal.terminal_batch.is_some() || returned.is_some() {
                bail!("terminal loader drain authority has no journal");
            }
            return Ok(());
        };
        if journal.dispatch_started {
            if self.terminal.terminal_batch.is_some() || returned.is_some() {
                bail!("dispatched terminal authority still has a replayable batch");
            }
            return Ok(());
        }
        match (self.terminal.terminal_batch.take(), returned.as_ref()) {
            (Some(batch), None) => *returned = Some(batch),
            (None, Some(batch)) if batch.authority.owner == journal.owner => {}
            (Some(batch), Some(_)) => {
                self.terminal.terminal_batch = Some(batch);
                bail!("terminal loader drain authority has two batch owners");
            }
            (None, Some(_)) => bail!("returned terminal batch does not match its journal"),
            (None, None) => bail!("undispatched terminal authority has no batch owner"),
        }
        Ok(())
    }

    pub(crate) fn terminal_authority_pending(&self) -> bool {
        self.terminal.terminal_journal.is_some()
    }

    pub(crate) fn cleanup_started_terminal_journal(&mut self) -> Result<()> {
        let journal = self
            .terminal
            .terminal_journal
            .ok_or_else(|| anyhow!("terminal loader drain journal is missing"))?;
        if !journal.dispatch_started || self.terminal.terminal_batch.is_some() {
            bail!("terminal loader drain journal is not cleanup-only");
        }
        self.loader_registry
            .remove(journal.owner)
            .map_err(anyhow::Error::msg)?;
        self.terminal.terminal_journal = None;
        Ok(())
    }

    pub(crate) fn cleanup_terminal_batch_without_replay(
        &mut self,
        returned: &mut Option<TerminalBatch>,
    ) -> Result<()> {
        let batch = returned
            .as_ref()
            .ok_or_else(|| anyhow!("returned terminal batch is missing"))?;
        let journal = self
            .terminal
            .terminal_journal
            .ok_or_else(|| anyhow!("terminal loader drain journal is missing"))?;
        if journal.dispatch_started || journal.owner != batch.authority.owner {
            bail!("returned terminal batch does not match the undispatched journal");
        }
        if self.terminal.terminal_batch.as_ref().is_some() {
            bail!("engine still owns an undispatched terminal batch");
        }
        self.terminal
            .terminal_journal
            .as_mut()
            .expect("journal checked above")
            .dispatch_started = true;
        returned.take();
        self.invalidate_silent_selection_coverage();
        self.mark_live_loss(
            TERMINAL_DRAIN_SUBJECT,
            "the bounded terminal cleanup retry failed; its undispatched batch was discarded without replay",
        );
        self.loader_registry
            .remove(journal.owner)
            .map_err(anyhow::Error::msg)?;
        self.terminal.terminal_journal = None;
        Ok(())
    }

    pub(super) fn dispatch_terminal_batch(
        &mut self,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
        closure: &mut PauseClosure,
    ) -> Result<Option<bool>> {
        // May mutate loader contexts below; selection retainment re-derives.
        self.publish.note_plan_moved();
        let Some(mut batch) = self.terminal.terminal_batch.take() else {
            let Some(journal) = self.terminal.terminal_journal else {
                return Ok(Some(false));
            };
            if !journal.dispatch_started || !self.take_collected_finish_action() {
                return Ok(Some(false));
            }
            if self.loader_registry.remove(journal.owner).is_err() {
                *additions_allowed = false;
                self.mark_partial(
                    "live loader retirement",
                    "a dispatched tombstoned loader context could not be removed",
                );
                return Ok(Some(false));
            }
            self.terminal.terminal_journal = None;
            return Ok(Some(false));
        };
        if !batch.complete {
            self.terminal.terminal_batch = Some(batch);
            return Ok(None);
        }
        let Some(journal) = self.terminal.terminal_journal else {
            self.terminal.terminal_batch = Some(batch);
            bail!("terminal loader drain journal is missing");
        };
        if journal.owner != batch.authority.owner
            || journal.dispatch_started != batch.dispatch.is_some()
        {
            self.terminal.terminal_batch = Some(batch);
            bail!("terminal loader drain batch does not match its dispatch journal");
        }
        let owner = journal.owner;
        // Keep the original vector and its dispatch accumulators on counter
        // refusal. Once dispatch has started it is never a predispatch retry.
        if self.update_counter_snapshot(session).is_err() {
            self.terminal.terminal_batch = Some(batch);
            self.retry_terminal_predispatch_failure(additions_allowed, closure);
            return Ok(Some(false));
        }
        let mut dispatch = batch.dispatch.take().unwrap_or_default();
        self.terminal
            .terminal_journal
            .as_mut()
            .expect("journal checked above")
            .dispatch_started = true;
        let mut changed = false;
        while !batch.records.is_empty() && self.take_collected_finish_action() {
            // The physical prefix leaves its only dispatchable owner before
            // the handler runs. A retry retains exactly the untouched suffix.
            let queued = batch.records.remove(0);
            let origin = (queued.record.pid_tgid >> 32) as u32;
            let hooked_ns = queued.record.hook_ts_ns;
            self.note_terminal_record_unheld(&queued.record);
            match self.dispatch_discovery_record(
                queued,
                session,
                additions_allowed,
                pending_views,
                &mut dispatch.exec_refresh_views,
                &mut dispatch.deferred_mismatches,
            ) {
                Ok(outcome) => {
                    changed |= outcome.changed();
                    if !outcome.required_complete() {
                        closure.fail();
                    }
                }
                // A typed observer-fatal is never a terminal record gap:
                // re-raise it (the fatal arm already sealed its evidence
                // at the site). The undispatched suffix restores exactly
                // (the predispatch-retry shape) so no terminal record is
                // silently dropped; the terminal pipeline seals from
                // partial state and returns the fatal after publication.
                // Every other dispatch error settles below exactly as
                // before.
                Err(error) if error.is::<ObserverFatal>() => {
                    batch.dispatch = Some(dispatch);
                    self.terminal.terminal_batch = Some(batch);
                    return Err(error);
                }
                Err(_) => {
                    closure.fail();
                    if self.record_generation_ended(origin, hooked_ns) {
                        self.invalidate_causal_timing();
                    } else {
                        self.mark_live_loss(
                            "live discovery record",
                            "a structurally valid private terminal record failed exact live resolution",
                        );
                    }
                }
            }
        }
        // Mismatch classification waits for ALL original records, including
        // a later EXEC. Each subsequent classification is itself one action.
        while batch.records.is_empty()
            && !dispatch.deferred_mismatches.is_empty()
            && self.take_collected_finish_action()
        {
            let view = dispatch.deferred_mismatches.remove(0);
            self.settle_deferred_loader_mismatch(view, &dispatch.exec_refresh_views);
        }
        if !batch.records.is_empty()
            || !dispatch.deferred_mismatches.is_empty()
            || !self.take_collected_finish_action()
        {
            batch.dispatch = Some(dispatch);
            self.terminal.terminal_batch = Some(batch);
            return Ok(Some(changed));
        }
        if self.loader_registry.remove(owner).is_err() {
            // No replayable record or deferred mismatch remains. Keep the
            // original cleanup-only journal, as in ordinary dispatch.
            *additions_allowed = false;
            self.mark_partial(
                "live loader retirement",
                "a dispatched tombstoned loader context could not be removed",
            );
            return Ok(Some(changed));
        }
        self.terminal.terminal_journal = None;
        Ok(Some(changed))
    }

    /// The one authority-specific continuation. It advances an incomplete
    /// terminal batch by exactly one collection attempt, then hands the journal
    /// to `dispatch_terminal_batch`. Bounded dispatch retains its exact suffix
    /// and cross-record state; cleanup-only retries repeat no originals.
    /// Generic records never reach it.
    pub(super) fn continue_terminal_batch(
        &mut self,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
        collect: &mut DiscoveryCollector<'_>,
        closure: &mut PauseClosure,
    ) -> Result<Option<bool>> {
        if self
            .terminal
            .terminal_batch
            .as_ref()
            .is_some_and(|batch| !batch.complete)
        {
            match self.collect_terminal_batch(session, collect)? {
                Ok(()) => {}
                Err(error) if error.is::<DeferredDiscoveryItem>() => {
                    let mut deferred = error.downcast::<DeferredDiscoveryItem>()?;
                    deferred.terminal_batch = Some(self.take_terminal_batch_for_deferred()?);
                    return Err(deferred.into());
                }
                Err(error) => return Err(error),
            }
        }
        self.dispatch_terminal_batch(session, additions_allowed, pending_views, closure)
    }

    /// Whether Q-bounded transport must wait: only Engine-held records, an
    /// open terminal journal/batch, or a live graph block it. Assessments
    /// and retirement debt never do (system scale, §1.1).
    pub(crate) fn collected_finish_transport_blocked(&self) -> bool {
        self.discovery_backlog_pending(0)
            || self.terminal.terminal_batch.is_some()
            || self.terminal.terminal_journal.is_some()
            || self.graph.is_live()
    }

    /// Records a terminal drain stopping at the shared allowance with
    /// terminal work unfinished: 4,096 items are held and unsettled while
    /// the queue was never observed empty. The count is sticky evidence
    /// and the strict lossless verdict must fail on it; the drain returns
    /// without settling deferrals and never claims complete.
    pub(super) fn note_terminal_capacity_backlog(&mut self) {
        self.terminal.terminal_capacity_backlog =
            self.terminal.terminal_capacity_backlog.saturating_add(1);
        self.intake.note_truncated(1);
        self.mark_live_loss(
            "terminal discovery drain",
            "the terminal drain stopped at the shared discovery allowance with 4,096 items held unsettled and the queue never observed empty; terminal work is unfinished",
        );
    }

    #[cfg(test)]
    pub(crate) fn terminal_capacity_backlog_for_test(&self) -> u64 {
        self.terminal.terminal_capacity_backlog
    }

    /// Cancels every pre-arm watch at scope end (packet 6.13, R2-D1-7):
    /// each open watch closes with `until_ns` and `ended_by: scope_end`,
    /// exactly once. A natural close preserves an earned `armed_idle`
    /// claim with its closed bounds; every other watch reads `ended`.
    pub fn end_prearm_watches(&mut self) {
        self.end_prearm_watches_at(
            crate::render::PrearmWatchEnd::ScopeEnd,
            crate::attach::monotonic_ns(),
        );
    }
}

#[cfg(test)]
impl Engine {
    pub(crate) fn terminal_batch_for_test(&self) -> Option<&TerminalBatch> {
        self.terminal.terminal_batch.as_ref()
    }

    pub(crate) fn start_cleanup_only_terminal_journal_for_test(&mut self, owner: LoaderContextId) {
        self.retire.retirement_intents.clear();
        self.terminal.terminal_batch = None;
        self.terminal.terminal_journal = Some(TerminalJournal {
            owner,
            dispatch_started: true,
            retry_used: true,
        });
    }

    pub(crate) fn finish_discovery_head_for_test(&self) -> Option<(u32, u64, u8)> {
        self.intake.pending_discovery_records.first().map(|queued| {
            (
                (queued.record.pid_tgid >> 32) as u32,
                queued.record.hook_ts_ns,
                queued.record.kind,
            )
        })
    }

    /// Observe the real handler preconditions, not a ready/completion flag.
    pub(crate) fn finish_exit_subject_for_test(&self, pid: u32, at: u64) -> (bool, bool, bool) {
        (
            self.admits_generations(),
            self.view_table.views.iter().any(|view| view.pid() == pid),
            self.cgroup.admitted_cgroup_views.values().any(|admission| {
                admission.pid == pid
                    && at >= admission.admitted_ns
                    && admission.closed_ns.is_none_or(|closed| at <= closed)
            }),
        )
    }

    /// `(owner, dispatch_started, retry_used)` of the private lifecycle journal.
    pub(crate) fn terminal_journal_for_test(&self) -> Option<(LoaderContextId, bool, bool)> {
        self.terminal
            .terminal_journal
            .map(|journal| (journal.owner, journal.dispatch_started, journal.retry_used))
    }
}

#[derive(Default)]
pub(super) struct TerminalDispatch {
    pub(super) exec_refresh_views: BTreeSet<ProcessViewId>,
    pub(super) deferred_mismatches: Vec<ProcessViewId>,
}

#[derive(Clone, Copy)]
pub(super) struct TerminalJournal {
    pub(super) owner: LoaderContextId,
    pub(super) dispatch_started: bool,
    pub(super) retry_used: bool,
}
