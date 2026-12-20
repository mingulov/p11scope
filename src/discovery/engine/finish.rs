//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;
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
        for binding in self.selection_bindings.values_mut() {
            if natural_exit {
                binding.coverage.close_naturally();
            } else {
                binding.coverage.invalidate();
            }
        }
    }

    pub(super) fn begin_terminal_drain<T>(
        &mut self,
        owner: LoaderContextId,
        exports: Vec<DynamicExportIdentity>,
        drain: impl FnOnce() -> Result<T>,
    ) -> Result<Result<T>> {
        if self.terminal_journal.is_some() {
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
        if self.terminal_journal.is_some() {
            bail!("terminal loader drain authority is already pending");
        }
        self.terminal_batch = Some(TerminalBatch::empty(TerminalAuthority { owner, exports }));
        self.terminal_journal = Some(TerminalJournal {
            owner,
            dispatch_started: false,
            retry_used: false,
        });
        Ok(())
    }

    pub(super) fn terminal_owner(&self) -> Option<LoaderContextId> {
        self.terminal_journal.map(|journal| journal.owner)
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
        // F2: the retained vector is in hand across its taps; its pids
        // pin the ledger until the batch below joins the terminal
        // container's scan.
        let pids: Vec<u32> = records
            .iter()
            .map(|record| (record.pid_tgid >> 32) as u32)
            .collect();
        self.pin_exit_order_records(&pids);
        for record in &records {
            self.note_exit_order_record(record);
        }
        self.unpin_exit_order_records(&pids);
        let batch = self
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
        self.plan_rebuild_stable = false;
        let Some(journal) = self.terminal_journal.as_mut() else {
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
        self.terminal_batch = None;
        if self.loader_registry.remove(owner).is_ok() {
            self.terminal_journal = None;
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
        let Some(journal) = self.terminal_journal else {
            bail!("terminal loader drain journal is missing");
        };
        if journal.owner != batch.authority.owner
            || journal.dispatch_started
            || self.terminal_batch.is_some()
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
        let Some(journal) = self.terminal_journal else {
            bail!("terminal loader drain journal is missing");
        };
        if journal.owner != batch.authority.owner
            || journal.dispatch_started
            || self.terminal_batch.is_some()
        {
            bail!("terminal loader drain batch cannot be restored");
        }
        // Restored records are in hand across the pause boundary (the
        // batch waits for terminal dispatch), so their exits seed the
        // order ledger at install time, before any interim refusal is
        // judged — like `retain_terminal_batch` seeds at retain time.
        // Dispatch re-records idempotently through the tap.
        let records: Vec<DiscoveryRecord> = records.into_iter().collect();
        // F2: like retain, the installed vector pins across its taps.
        let pids: Vec<u32> = records
            .iter()
            .map(|record| (record.pid_tgid >> 32) as u32)
            .collect();
        self.pin_exit_order_records(&pids);
        for record in &records {
            self.note_exit_order_record(record);
        }
        self.unpin_exit_order_records(&pids);
        batch.extend(records);
        self.terminal_batch = Some(batch);
        Ok(())
    }

    pub(crate) fn take_terminal_batch_for_deferred(&mut self) -> Result<TerminalBatch> {
        self.terminal_batch
            .take()
            .ok_or_else(|| anyhow!("terminal loader drain batch is missing"))
    }

    pub(crate) fn reconcile_terminal_authority(
        &mut self,
        returned: &mut Option<TerminalBatch>,
    ) -> Result<()> {
        let Some(journal) = self.terminal_journal else {
            if self.terminal_batch.is_some() || returned.is_some() {
                bail!("terminal loader drain authority has no journal");
            }
            return Ok(());
        };
        if journal.dispatch_started {
            if self.terminal_batch.is_some() || returned.is_some() {
                bail!("dispatched terminal authority still has a replayable batch");
            }
            return Ok(());
        }
        match (self.terminal_batch.take(), returned.as_ref()) {
            (Some(batch), None) => *returned = Some(batch),
            (None, Some(batch)) if batch.authority.owner == journal.owner => {}
            (Some(batch), Some(_)) => {
                self.terminal_batch = Some(batch);
                bail!("terminal loader drain authority has two batch owners");
            }
            (None, Some(_)) => bail!("returned terminal batch does not match its journal"),
            (None, None) => bail!("undispatched terminal authority has no batch owner"),
        }
        Ok(())
    }

    pub(crate) fn terminal_authority_pending(&self) -> bool {
        self.terminal_journal.is_some()
    }

    pub(crate) fn cleanup_started_terminal_journal(&mut self) -> Result<()> {
        let journal = self
            .terminal_journal
            .ok_or_else(|| anyhow!("terminal loader drain journal is missing"))?;
        if !journal.dispatch_started || self.terminal_batch.is_some() {
            bail!("terminal loader drain journal is not cleanup-only");
        }
        self.loader_registry
            .remove(journal.owner)
            .map_err(anyhow::Error::msg)?;
        self.terminal_journal = None;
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
            .terminal_journal
            .ok_or_else(|| anyhow!("terminal loader drain journal is missing"))?;
        if journal.dispatch_started || journal.owner != batch.authority.owner {
            bail!("returned terminal batch does not match the undispatched journal");
        }
        if self.terminal_batch.as_ref().is_some() {
            bail!("engine still owns an undispatched terminal batch");
        }
        self.terminal_journal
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
        self.terminal_journal = None;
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
        self.plan_rebuild_stable = false;
        let Some(mut batch) = self.terminal_batch.take() else {
            let Some(journal) = self.terminal_journal else {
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
            self.terminal_journal = None;
            return Ok(Some(false));
        };
        if !batch.complete {
            self.terminal_batch = Some(batch);
            return Ok(None);
        }
        let Some(journal) = self.terminal_journal else {
            self.terminal_batch = Some(batch);
            bail!("terminal loader drain journal is missing");
        };
        if journal.owner != batch.authority.owner
            || journal.dispatch_started != batch.dispatch.is_some()
        {
            self.terminal_batch = Some(batch);
            bail!("terminal loader drain batch does not match its dispatch journal");
        }
        let owner = journal.owner;
        // Keep the original vector and its dispatch accumulators on counter
        // refusal. Once dispatch has started it is never a predispatch retry.
        if self.update_counter_snapshot(session).is_err() {
            self.terminal_batch = Some(batch);
            self.retry_terminal_predispatch_failure(additions_allowed, closure);
            return Ok(Some(false));
        }
        let dispatch = batch.dispatch.take().unwrap_or_default();
        self.terminal_journal
            .as_mut()
            .expect("journal checked above")
            .dispatch_started = true;
        // F2: the taken batch leaves its only scanned container for the
        // dispatch below (singular dispatch, no wrapper pin), so its
        // pids pin the ledger across it. Single funnel: the records
        // below cannot return early (the fatal rides as a value), so
        // one pin and one unpin pair every path.
        let pids: Vec<u32> = batch
            .records
            .iter()
            .map(|queued| (queued.record.pid_tgid >> 32) as u32)
            .collect();
        self.pin_exit_order_records(&pids);
        let done = self.dispatch_terminal_batch_records(
            session,
            additions_allowed,
            pending_views,
            closure,
            batch,
            dispatch,
        );
        self.unpin_exit_order_records(&pids);
        match done {
            TerminalRecordsDone::Fatal {
                mut batch,
                dispatch,
                error,
            } => {
                batch.dispatch = Some(dispatch);
                self.terminal_batch = Some(batch);
                return Err(error);
            }
            TerminalRecordsDone::Suspended {
                mut batch,
                dispatch,
                changed,
            } => {
                batch.dispatch = Some(dispatch);
                self.terminal_batch = Some(batch);
                return Ok(Some(changed));
            }
            TerminalRecordsDone::Drained { changed } => {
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
                self.terminal_journal = None;
                return Ok(Some(changed));
            }
        }
    }

    /// Dispatches one taken terminal batch's records and deferred
    /// mismatches. Split from [`Self::dispatch_terminal_batch`] so the
    /// outer funnel can pin the taken batch across it with one pair:
    /// every continuation rides as a value (never an early return),
    /// restoring the batch above on fatal/suspended paths.
    fn dispatch_terminal_batch_records(
        &mut self,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
        closure: &mut PauseClosure,
        mut batch: TerminalBatch,
        mut dispatch: TerminalDispatch,
    ) -> TerminalRecordsDone {
        let mut changed = false;
        while !batch.records.is_empty() && self.take_collected_finish_action() {
            // The physical prefix leaves its only dispatchable owner before
            // the handler runs. A retry retains exactly the untouched suffix.
            let queued = batch.records.remove(0);
            let origin = (queued.record.pid_tgid >> 32) as u32;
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
                // at the site). The outer funnel restores the undispatched
                // suffix exactly (the predispatch-retry shape) so no
                // terminal record is silently dropped; the terminal
                // pipeline seals from partial state and returns the fatal
                // after publication. Every other dispatch error settles
                // below exactly as before.
                Err(error) if error.is::<ObserverFatal>() => {
                    return TerminalRecordsDone::Fatal {
                        batch,
                        dispatch,
                        error,
                    };
                }
                Err(_) => {
                    closure.fail();
                    if self.record_generation_ended(origin) {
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
            return TerminalRecordsDone::Suspended {
                batch,
                dispatch,
                changed,
            };
        }
        TerminalRecordsDone::Drained { changed }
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

    /// Drains the detached discovery ring to an observed empty read. Every
    /// quantum is applied before collecting the next one, so each exact prefix
    /// remains accounted for and producer counters are refreshed per batch.
    pub fn drain_discovery_terminal(&mut self, session: &mut Session) -> Result<bool> {
        self.note_graph_inputs_mutated();
        self.drain_discovery_terminal_from(session)
    }

    /// Drains one discovery quantum after a failed producer detach. The exact
    /// prefix is applied without admitting new static or dynamic producers;
    /// any remaining records stay queued for bounded terminal evidence.
    /// Test-only since quiesce-then-publish detached after publication: the
    /// terminal drain takes the full or Q-bounded path instead.
    #[cfg(test)]
    pub(crate) fn drain_discovery_terminal_bounded_from(
        &mut self,
        session: &mut dyn EngineSession,
    ) -> Result<bool> {
        self.note_graph_inputs_mutated();
        let nested_budget = Cell::new(self.shared_allowance_remaining(session, 0));
        let (records, malformed, failure) = match Self::collect_discovery_records_budgeted(
            session,
            &nested_budget,
            LIVE_DISCOVERY_DRAIN_QUANTUM,
        ) {
            Ok((records, malformed, _)) => (records, malformed, None),
            Err(error) => {
                let incomplete = error.downcast::<IncompleteTerminalDrain>()?;
                self.account_unvalidated_discovery(incomplete.unvalidated_records);
                (
                    incomplete.records,
                    incomplete.malformed,
                    Some(anyhow::Error::msg(incomplete.cause)),
                )
            }
        };
        let mut collect =
            |session: &mut dyn EngineSession| Self::nested_pull_capped(session, &nested_budget);
        let outcome = self.apply_discovery_batch_with(
            session,
            records,
            malformed,
            false,
            false,
            &mut collect,
            None,
        )?;
        if let Some(failure) = failure {
            return Err(failure);
        }
        Ok(outcome.changed)
    }

    /// Drains the discovery ring to the producer `stop` position read at
    /// Q, in bounded quanta, applying each exact prefix without admitting
    /// producers. Sets `post_q_record` when the producer moved past `stop` —
    /// the post-Q invariant violation.
    pub(crate) fn drain_discovery_terminal_to_position(
        &mut self,
        session: &mut dyn EngineSession,
        stop: usize,
        post_q_record: &mut bool,
    ) -> Result<bool> {
        self.drain_discovery_terminal_to_position_observed(
            session,
            stop,
            post_q_record,
            &mut |_: &DiscoveryRecord| {},
            &mut |_: u64| {},
        )
    }

    /// The Q-bounded terminal drain with K0 tail observation: the outer
    /// Q-bounded records ride to the observer, as do the follow-up
    /// nested pulls. The outer malformed count rides too — the
    /// Q-bounded poll bypasses the PID tap, so the tail is its only
    /// witness — as does nested malformed.
    pub(crate) fn drain_discovery_terminal_to_position_observed<F, G>(
        &mut self,
        session: &mut dyn EngineSession,
        stop: usize,
        post_q_record: &mut bool,
        mut observe_record: F,
        mut observe_malformed: G,
    ) -> Result<bool>
    where
        F: FnMut(&DiscoveryRecord),
        G: FnMut(u64),
    {
        self.note_graph_inputs_mutated();
        let wall_start = crate::attach::monotonic_ns();
        let totals_before = self.stage_timings.totals_ns();
        let result = self.drain_discovery_terminal_to_position_inner(
            session,
            stop,
            post_q_record,
            &mut observe_record,
            &mut observe_malformed,
        );
        self.span_terminal_overhead("terminal_q_overhead", wall_start, &totals_before);
        result
    }

    pub(super) fn drain_discovery_terminal_to_position_inner<F, G>(
        &mut self,
        session: &mut dyn EngineSession,
        stop: usize,
        post_q_record: &mut bool,
        observe_record: &mut F,
        observe_malformed: &mut G,
    ) -> Result<bool>
    where
        F: FnMut(&DiscoveryRecord),
        G: FnMut(u64),
    {
        let mut changed = false;
        loop {
            // Bounded by the shared allowance: each quantum pulls staged
            // transfers (free) plus fresh room, one work quantum at most.
            // Pulling nothing with the Q unreached is the stuck state —
            // nothing staged to transfer, no room to read — recorded with
            // explicit unfinished evidence instead of spinning past it.
            let remaining = self.shared_allowance_remaining(session, 0);
            let staged_before = session.staged_discovery_len();
            let quantum = staged_before
                .saturating_add(remaining)
                .min(LIVE_DISCOVERY_DRAIN_QUANTUM);
            let (records, malformed, post_q, backlog) =
                session.collect_discovery_to_position(stop, quantum)?;
            *post_q_record |= post_q;
            for record in &records {
                observe_record(record);
            }
            if malformed > 0 {
                observe_malformed(malformed);
            }
            if backlog && records.is_empty() && malformed == 0 {
                debug_assert_eq!(quantum, 0, "only a zero quantum pulls nothing with backlog");
                self.note_terminal_capacity_backlog();
                return Ok(changed);
            }
            // Staged pops are credit transfers, not fresh acquisitions:
            // only ring reads consume the nested pulls' share.
            let transfers = staged_before.saturating_sub(session.staged_discovery_len());
            let fresh = records
                .len()
                .saturating_add(malformed as usize)
                .saturating_sub(transfers);
            let nested_budget = Cell::new(remaining.saturating_sub(fresh));
            let mut collect = |session: &mut dyn EngineSession| {
                Self::nested_pull_capped_observed(
                    session,
                    &nested_budget,
                    observe_record,
                    observe_malformed,
                )
            };
            let outcome = self.apply_discovery_batch_with(
                &mut *session,
                records,
                malformed,
                false,
                false,
                &mut collect,
                None,
            )?;
            changed |= outcome.changed;
            if !backlog {
                self.settle_frame_deferrals_at_capture_end();
                return Ok(changed);
            }
        }
    }

    pub(crate) fn drain_discovery_terminal_from(
        &mut self,
        session: &mut dyn EngineSession,
    ) -> Result<bool> {
        self.note_graph_inputs_mutated();
        let wall_start = crate::attach::monotonic_ns();
        let totals_before = self.stage_timings.totals_ns();
        let result = self.drain_discovery_terminal_from_inner(session);
        self.span_terminal_overhead("terminal_overhead", wall_start, &totals_before);
        result
    }

    pub(super) fn drain_discovery_terminal_from_inner(
        &mut self,
        session: &mut dyn EngineSession,
    ) -> Result<bool> {
        let mut changed = false;
        loop {
            // Bounded by the shared allowance: staged transfers are free
            // and fresh reads share one budget per quantum. Pulling
            // nothing without observing empty is the stuck state —
            // nothing staged to transfer, no room to read — recorded with
            // explicit unfinished evidence instead of spinning past it.
            let remaining = self.shared_allowance_remaining(session, 0);
            let nested_budget = Cell::new(remaining);
            let (records, malformed, complete, failure) =
                match Self::collect_discovery_records_budgeted(
                    session,
                    &nested_budget,
                    LIVE_DISCOVERY_DRAIN_QUANTUM,
                ) {
                    Ok((records, malformed, true)) => (records, malformed, true, None),
                    Ok((records, malformed, false)) => (records, malformed, false, None),
                    Err(error) => {
                        let incomplete = error.downcast::<IncompleteTerminalDrain>()?;
                        self.account_unvalidated_discovery(incomplete.unvalidated_records);
                        (
                            incomplete.records,
                            incomplete.malformed,
                            true,
                            Some(anyhow::Error::msg(incomplete.cause)),
                        )
                    }
                };
            if !complete && records.is_empty() && malformed == 0 {
                self.note_terminal_capacity_backlog();
                return Ok(changed);
            }
            let mut collect =
                |session: &mut dyn EngineSession| Self::nested_pull_capped(session, &nested_budget);
            let outcome = self.apply_discovery_batch_with(
                session,
                records,
                malformed,
                false,
                false,
                &mut collect,
                None,
            )?;
            changed |= outcome.changed;
            if let Some(failure) = failure {
                return Err(failure);
            }
            if complete {
                self.settle_frame_deferrals_at_capture_end();
                return Ok(changed);
            }
        }
    }

    /// Records the terminal dispatch's *exclusive* cleanup span: wall time
    /// minus the scan/pin/bind/plan/merge/projection/attach spans the
    /// terminal batches recorded inside it. Exclusive, so stages never
    /// overlap; the per-stage totals stay complete (terminal work included).
    pub(super) fn span_terminal_overhead(
        &mut self,
        op: &'static str,
        wall_start: Option<u64>,
        totals_before: &[u64; crate::timing::STAGE_COUNT],
    ) {
        let wall = match (wall_start, crate::attach::monotonic_ns()) {
            (Some(start), Some(end)) => end.saturating_sub(start),
            _ => {
                self.stage_timings
                    .span_known(crate::timing::StageKind::Cleanup, op, None);
                return;
            }
        };
        let totals_after = self.stage_timings.totals_ns();
        let mut inner = 0u64;
        for (slot, before) in totals_before.iter().enumerate() {
            inner = inner.saturating_add(totals_after[slot].saturating_sub(*before));
        }
        self.stage_timings.span_known(
            crate::timing::StageKind::Cleanup,
            op,
            Some(wall.saturating_sub(inner)),
        );
    }

    /// Whether Q-bounded transport must wait: only Engine-held records, an
    /// open terminal journal/batch, or a live graph block it. Assessments
    /// and retirement debt never do (system scale, §1.1).
    pub(crate) fn collected_finish_transport_blocked(&self) -> bool {
        self.discovery_backlog_pending(0)
            || self.terminal_batch.is_some()
            || self.terminal_journal.is_some()
            || self.collected_graph.is_some()
    }

    /// Records a terminal drain stopping at the shared allowance with
    /// terminal work unfinished: 4,096 items are held and unsettled while
    /// the queue was never observed empty. The count is sticky evidence
    /// and the strict lossless verdict must fail on it; the drain returns
    /// without settling deferrals and never claims complete.
    pub(super) fn note_terminal_capacity_backlog(&mut self) {
        self.terminal_capacity_backlog = self.terminal_capacity_backlog.saturating_add(1);
        self.discovery_truncated = self.discovery_truncated.saturating_add(1);
        self.mark_live_loss(
            "terminal discovery drain",
            "the terminal drain stopped at the shared discovery allowance with 4,096 items held unsettled and the queue never observed empty; terminal work is unfinished",
        );
    }

    #[cfg(test)]
    pub(crate) fn terminal_capacity_backlog_for_test(&self) -> u64 {
        self.terminal_capacity_backlog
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

    /// Ends every pre-arm watch's tracking for an explicit cause, exactly
    /// once per watch, and re-renders the discovery records.
    pub(crate) fn end_prearm_watches_at(
        &mut self,
        cause: crate::render::PrearmWatchEnd,
        now: Option<u64>,
    ) {
        if self.prearm.is_empty() {
            return;
        }
        self.prearm.end_all(cause, now);
        self.retire_prematurely_ended_watch_slots();
        self.rerender_prearm_watches();
    }

    /// Closes the capture for every pre-arm watch (packet 6.13, R2-D1-4/5/7):
    /// final link evaluation, idle qualification over the closed interval
    /// (armed + clean terminal observation/scope/link health + no observed
    /// use), the end for `cause`, and the evidence-assembly merge of attach
    /// keys from real session stamps. `used` names modules with observed
    /// calls, or is absent when the terminal read cannot prove no use.
    /// `attach_failures` are the session's `(slot, reason)` failures
    /// for per-module health; `kernel`/`malformed_records` are the terminal
    /// call-observation health the run path sampled beside the reports.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn finish_prearm_capture(
        &mut self,
        session: &impl EngineSession,
        cause: crate::render::PrearmWatchEnd,
        used: Option<&BTreeSet<plan::ModuleId>>,
        attach_failures: &[(u32, String)],
        now: Option<u64>,
        kernel: &crate::metrics::KernelEvidence,
        malformed_records: u64,
        hold: Option<crate::discovery::pause::PauseGateHold>,
        owned_run: bool,
        release_ns: Option<u64>,
    ) {
        // Shut down learning before assembly: the drain joins first so
        // no send is in flight, everything it sent stages now, and a
        // lost tail files loudly instead of vanishing silently.
        self.shutdown_file_learning();
        // Generic attach/window assembly is independent of the optional
        // pre-arm watch transitions below: a capture without pre-arm
        // watches still gets its late-discovery windows assembled.
        if !self.prearm.is_empty() {
            // F2: terminal health is computed before any link verification,
            // so a final link-only snapshot cannot advance the proven-clean
            // bound when the counters already show loss. Identity is
            // rechecked first for the same reason: a watched object whose
            // held-fd recheck fails has unproven identity, which gates its
            // bound, its idle claim and its end cause.
            let identity = self.recheck_prearm_identity();
            let link_gap = self.physical_gap.open
                || self.physical_gap.unknown
                || self.physical_gap.episodes > 0
                || self.task_uprobe_link_losses > 0
                || self.multi_rebuild_gaps > 0;
            let objects: BTreeMap<plan::ModuleId, PinnedObjectId> = self
                .plan
                .modules
                .iter()
                .map(|module| (module.id, module.object))
                .collect();
            let mut module_of: BTreeMap<PinnedObjectId, plan::ModuleId> = BTreeMap::new();
            for (id, object) in &objects {
                module_of.insert(*object, *id);
            }
            let global_health = crate::prearm_module::PrearmHealth {
                discovery_ring_loss: self.counter_snapshot.ring_loss,
                discovery_state_failures: self.counter_snapshot.export_state_failures,
                discovery_read_failures: self.counter_snapshot.export_bounded_read_failures,
                discovery_truncated: self.discovery_truncated,
                malformed_discovery: self.malformed_discovery,
                discovery_abi_refusals: self.counter_snapshot.abi_refusals,
                kernel: *kernel,
                use_counts_known: used.is_some(),
                malformed_records,
                link_gap,
                own_attach_failures: false,
                identity_unproven: false,
            };
            let health_by_object = self.prearm_health_by_object(
                &global_health,
                attach_failures,
                &module_of,
                &identity,
            );
            let gate: BTreeMap<PinnedObjectId, bool> = health_by_object
                .iter()
                .map(|(object, health)| (*object, crate::prearm_module::idle_health_clean(health)))
                .collect();
            let global_clean = crate::prearm_module::idle_health_clean(&global_health);
            self.refresh_prearm_liveness_gated(session, now, &gate, global_clean, &identity);
            for (object, watch) in self.prearm.watches_mut() {
                // Use the same gate for verification and truncation.
                let health = health_by_object
                    .get(object)
                    .copied()
                    .unwrap_or(global_health);
                let clean = crate::prearm_module::idle_health_clean(&health);
                if let Some(module) = module_of.get(object) {
                    watch.evaluate_idle(used.is_some_and(|ids| ids.contains(module)), clean);
                }
                if !clean && watch.render().state == crate::render::PrearmWatchState::Armed {
                    watch.end(crate::prearm_module::prearm_loss_cause(&health), now);
                }
            }
            self.prearm.end_all(cause, now);
            // F3: a change detected after the stop must not extend the
            // published bound past it.
            self.prearm.clamp_all_to_stop(now);
            self.rerender_prearm_watches();
        }
        let stamps: BTreeMap<u32, u64> = self
            .plan
            .slots
            .iter()
            .filter_map(|slot| {
                session
                    .slot_attached_at(slot.index)
                    .map(|stamp| (slot.index, stamp))
            })
            .collect();
        // R2-D1-6 proofs behind explicitly empty windows: the pause-gate
        // producer for owned `run` holds; later producers extend this map.
        let mut proofs = BTreeMap::new();
        proofs.extend(Self::pause_gate_exactness_proofs(
            self.prearm.watches(),
            &self.plan,
            &stamps,
            hold,
            owned_run,
            release_ns,
        ));
        // Owned `run` sessions never see ordering proofs, even with a
        // planted verdict: the witness is dropped at finalize (§3 guard),
        // and the call site withholds the verdict independently.
        let verdict = if owned_run {
            &None
        } else {
            &self.prearm_witness
        };
        proofs.extend(Self::ordering_evidence_exactness_proofs(
            self.prearm.watches(),
            &self.plan,
            &stamps,
            verdict,
            self.prearm.scope_start_ns(),
            &self.pinned,
        ));
        let first_stamps: BTreeMap<plan::AttachKey, (Option<u64>, u64)> = self
            .plan
            .slots
            .iter()
            .filter_map(|slot| {
                let key = plan::AttachKey::of(slot);
                session.key_first_attach(key).map(|first| (key, first))
            })
            .collect();
        self.prearm.assemble(
            &mut self.discovery.modules,
            &self.plan,
            &stamps,
            &first_stamps,
            &proofs,
        );
        super::module_only::file_unproven_module_only_gaps(self);
        self.publish_terminal_learned_records();
        if !self.prearm.is_empty() {
            // Retire after assembly: deactivation unresolves declared keys,
            // and the stamps are historical facts the assembly must still read.
            self.retire_prematurely_ended_watch_slots();
        }
    }
}

#[cfg(test)]
impl Engine {
    pub(crate) fn terminal_batch_for_test(&self) -> Option<&TerminalBatch> {
        self.terminal_batch.as_ref()
    }

    pub(crate) fn start_cleanup_only_terminal_journal_for_test(&mut self, owner: LoaderContextId) {
        self.retirement_intents.clear();
        self.terminal_batch = None;
        self.terminal_journal = Some(TerminalJournal {
            owner,
            dispatch_started: true,
            retry_used: true,
        });
    }

    pub(crate) fn finish_discovery_head_for_test(&self) -> Option<(u32, u64, u8)> {
        self.pending_discovery_records.first().map(|queued| {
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
            self.views.iter().any(|view| view.pid() == pid),
            self.admitted_cgroup_views
                .values()
                .any(|admission| admission.covers(at, pid)),
        )
    }

    /// `(owner, dispatch_started, retry_used)` of the private lifecycle journal.
    pub(crate) fn terminal_journal_for_test(&self) -> Option<(LoaderContextId, bool, bool)> {
        self.terminal_journal
            .map(|journal| (journal.owner, journal.dispatch_started, journal.retry_used))
    }
}

#[derive(Default)]
pub(super) struct TerminalDispatch {
    pub(super) exec_refresh_views: BTreeSet<ProcessViewId>,
    pub(super) deferred_mismatches: Vec<ProcessViewId>,
}

/// Where [`Engine::dispatch_terminal_batch_records`] stopped. The
/// outer funnel restores the batch on fatal/suspended paths and
/// continues to loader removal on the drained path; every
/// continuation rides as a value so the outer pin/unpin pair spans
/// the whole dispatch.
enum TerminalRecordsDone {
    Fatal {
        batch: TerminalBatch,
        dispatch: TerminalDispatch,
        error: anyhow::Error,
    },
    Suspended {
        batch: TerminalBatch,
        dispatch: TerminalDispatch,
        changed: bool,
    },
    Drained {
        changed: bool,
    },
}

#[derive(Clone, Copy)]
pub(super) struct TerminalJournal {
    pub(super) owner: LoaderContextId,
    pub(super) dispatch_started: bool,
    pub(super) retry_used: bool,
}
