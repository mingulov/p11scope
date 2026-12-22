//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

owned_state! {
    pub(in crate::discovery::engine) struct PressureState {
        /// Set while a pressure service pass runs inside record dispatch. Nested
        /// record passes observe it and dispatch normally instead of starting a
        /// second service pass, and retirement paths shield the protected pids.
        pressure_service_active: bool,
        /// The single queued request a pressure service pass may complete. Set
        /// only while `pressure_service_active` holds; the tick scopes every
        /// retirement, rescan, admission and completion set to this pid and
        /// retains every other request with its serial and age.
        pressure_selected: Option<PressureSelection>,
        /// What a pressure service pass must leave untouched: pids named by
        /// undispatched owned records (parked, pending, diverted, terminal and
        /// pause-held), plus the owner views of loader contexts, terminal
        /// owners and selection bindings those records name. Meaningful while
        /// `pressure_service_active` or `pressure_rotation_pending` holds. When
        /// an owned record's ownership cannot be narrowed, `block_all` shields
        /// every retained context instead of guessing an owner from PID alone.
        pressure_protection: PressureProtection,
        /// The held head's service episode: its request snapshot and the
        /// entries one bounded rotation already ruled out. Discarded when the
        /// head settles (dispatch or refusal); a new head starts a new episode.
        pressure_episode: Option<PressureEpisode>,
        /// Set when a head episode re-parks its prefix for another rotation
        /// opportunity: the ordinary tick behind it is suppressed, and
        /// retirement stays shielded until the head settles. Cleared at every
        /// record-pass entry and whenever the head settles.
        pressure_rotation_pending: bool,
        /// Selected-request service passes run (including deferrals): the
        /// rotation instrument. H1 fairness cursors are checkpointed around
        /// each pass, so this — not an H1 counter — measures service.
        pressure_service_passes: u64,
        /// Service passes that ran a real attempt: a scan, an arm, an admission
        /// or a completion with a working clock. Quantum/clock deferrals and
        /// absent candidates advance no attempt.
        pressure_attempts: u64,
    }
}

impl PressureState {
    /// A pressure service pass is running.
    pub(in crate::discovery::engine) fn in_service(&self) -> bool {
        self.pressure_service_active
    }

    /// A pressure head is parked for another rotation opportunity.
    pub(in crate::discovery::engine) fn head_parked(&self) -> bool {
        self.pressure_rotation_pending
    }

    /// The request the running pass was started for.
    pub(in crate::discovery::engine) fn selected(&self) -> Option<PressureSelection> {
        self.pressure_selected
    }

    /// Service passes run so far.
    pub(in crate::discovery::engine) fn passes(&self) -> u64 {
        self.pressure_service_passes
    }

    /// Nothing is serviced, parked, tracked or shielded.
    pub(in crate::discovery::engine) fn is_idle(&self) -> bool {
        !self.pressure_service_active
            && !self.pressure_rotation_pending
            && self.pressure_episode.is_none()
            && !self.pressure_protection.block_all
            && self.pressure_protection.pids.is_empty()
    }

    /// A record pass starts: a rotation parked by an earlier pass never
    /// leaks into it.
    pub(in crate::discovery::engine) fn begin_record_pass(&mut self) {
        self.pressure_rotation_pending = false;
    }

    /// The head stays parked for the next opportunity.
    pub(in crate::discovery::engine) fn park_head(&mut self) {
        self.pressure_rotation_pending = true;
    }

    /// The current episode never selects `pid` again.
    pub(in crate::discovery::engine) fn rule_out(&mut self, pid: u32) {
        if let Some(episode) = self.pressure_episode.as_mut() {
            episode.ruled_out.insert(pid);
        }
    }

    /// A service pass ran a real attempt.
    pub(in crate::discovery::engine) fn note_attempt(&mut self) {
        self.pressure_attempts = self.pressure_attempts.saturating_add(1);
    }

    /// A starvation tick starts: `protection` joins the standing shield.
    /// Returns the standing shield, for [`Self::restore_protection`].
    pub(in crate::discovery::engine) fn widen_protection(
        &mut self,
        protection: PressureProtection,
    ) -> PressureProtection {
        let mut widened = protection;
        widened
            .pids
            .extend(self.pressure_protection.pids.iter().copied());
        widened.block_all |= self.pressure_protection.block_all;
        std::mem::replace(&mut self.pressure_protection, widened)
    }

    /// The starvation tick ended: the earlier shield stands again.
    pub(in crate::discovery::engine) fn restore_protection(&mut self, saved: PressureProtection) {
        self.pressure_protection = saved;
    }

    /// The state of a capture that has not started.
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            pressure_service_active: false,
            pressure_selected: None,
            pressure_protection: PressureProtection::default(),
            pressure_episode: None,
            pressure_rotation_pending: false,
            pressure_service_passes: 0,
            pressure_attempts: 0,
        }
    }
}

impl Engine {
    /// Whether this record is a pressure head: the request map is full, the
    /// record would need a new entry, and this pass is allowed to service
    /// pressure. Pause-owned batches keep their bounded timing, and a tick's
    /// own leftover passes dispatch normally, so a service pass can never
    /// nest inside the tick it is servicing.
    pub(super) fn pressure_head_pending(&self, queued: &QueuedDiscoveryRecord) -> bool {
        if self.owned_run.is_paused_batch() || self.tick.is_running() {
            return false;
        }
        self.record_needs_new_request(queued)
    }

    /// What a pressure service pass must leave untouched, built from every
    /// already-owned undispatched record: the parked prefix, the pending
    /// queue, the fresh records diverted behind the prefix this episode,
    /// the terminal batch and journal authority, and pause-held records.
    /// Each record protects its pid plus the owner views of the loader
    /// context, terminal owner and selection binding it names. Ownership
    /// that cannot be narrowed — an unresolvable loader context, terminal
    /// owner, journal authority or selection binding — blocks every
    /// retained context instead of guessing an owner from PID alone.
    pub(super) fn pressure_protection_for(
        &self,
        parked: &[QueuedDiscoveryRecord],
        diverted: &[QueuedDiscoveryRecord],
    ) -> PressureProtection {
        let mut protection = PressureProtection::default();
        for queued in parked
            .iter()
            .chain(self.intake.pending().iter())
            .chain(diverted.iter())
        {
            self.protect_queued_record(queued, &mut protection);
        }
        if let Some(batch) = self.terminal.batch() {
            for queued in batch.records.iter() {
                self.protect_queued_record(queued, &mut protection);
            }
            if !self.protect_loader_owner(batch.authority.owner, &mut protection.pids) {
                protection.block_all = true;
            }
        }
        if let Some(owner) = self.terminal.drain_owner()
            && !self.protect_loader_owner(owner, &mut protection.pids)
        {
            protection.block_all = true;
        }
        for (pid_tgid, _, _) in self.frame.held_records().iter() {
            protection.pids.insert((pid_tgid >> 32) as u32);
        }
        protection
    }

    /// Begins (or continues) the held head's service episode. A newly seen
    /// head snapshots at most 256 `(pid, serial, owner)` request candidates
    /// in pid order; the same head keeps its snapshot and ruled-out set so
    /// one bounded rotation spans its service opportunities.
    pub(super) fn pressure_episode_begin(&mut self, head: &QueuedDiscoveryRecord) {
        let record = &head.record;
        let key = PressureHeadKey {
            pid_tgid: record.pid_tgid,
            kind: record.kind,
            case_id: record.case_id,
            hook_ts_ns: record.hook_ts_ns,
        };
        if self
            .pressure
            .pressure_episode
            .as_ref()
            .is_some_and(|episode| episode.head == key)
        {
            return;
        }
        self.pressure.pressure_episode = Some(PressureEpisode {
            head: key,
            snapshot: self
                .refresh_queue
                .iter()
                .map(|(pid, request)| (*pid, (request.serial, request.owner)))
                .collect(),
            ruled_out: BTreeSet::new(),
        });
    }

    /// Discards the held head's episode when the head settles (dispatch or
    /// refusal): its rotation, protection and re-park state end with it.
    pub(super) fn pressure_episode_clear(&mut self) {
        self.pressure.pressure_episode = None;
        self.pressure.pressure_protection = PressureProtection::default();
        self.pressure.pressure_rotation_pending = false;
    }

    /// The next request this episode may attempt: the lowest snapshot pid
    /// not yet ruled out whose live request still carries the snapshot
    /// serial and passes the safe-service subset. Absent or renewed
    /// candidates are skipped without an attempt and never selected.
    pub(super) fn pressure_select_next(
        &self,
        protection: &PressureProtection,
    ) -> Option<PressureSelection> {
        let episode = self.pressure.pressure_episode.as_ref()?;
        episode
            .snapshot
            .iter()
            .filter(|(pid, _)| !episode.ruled_out.contains(pid))
            .filter(|(pid, (serial, _))| {
                self.refresh_queue
                    .get(pid)
                    .is_some_and(|live| live.serial == *serial)
            })
            .filter(|(pid, _)| {
                self.refresh_queue
                    .get(pid)
                    .is_some_and(|live| self.pressure_request_eligible(**pid, live, protection))
            })
            .map(|(pid, (serial, _))| PressureSelection {
                pid: *pid,
                serial: *serial,
            })
            .next()
    }

    /// Whether a queued request is safe to service while the head is held:
    /// its pid and its owner's view are outside the protected set, and it
    /// falls in the conservative service subset — provably stale with no
    /// live context obligation, or a retained owner whose old contexts are
    /// already fully retired so setup finishes without dispatching later
    /// records. A live old context, selection handoff or incomplete
    /// terminal journal blocks the request for this pressure episode. Under
    /// block-all protection only provably context-free stale requests —
    /// no views at all — stay eligible.
    pub(super) fn pressure_request_eligible(
        &self,
        pid: u32,
        request: &RefreshRequest,
        protection: &PressureProtection,
    ) -> bool {
        if protection.pids.contains(&pid) {
            return false;
        }
        if let Some(view) = request.owner.and_then(|owner| {
            self.view_table
                .views()
                .iter()
                .find(|view| view.id() == owner)
        }) && protection.pids.contains(&view.pid())
        {
            return false;
        }
        if protection.block_all {
            return !self.view_table.views().iter().any(|view| view.pid() == pid)
                && request.owner.is_none_or(|owner| {
                    !self
                        .view_table
                        .views()
                        .iter()
                        .any(|view| view.id() == owner)
                });
        }
        let mut views: Vec<ProcessViewId> = self
            .view_table
            .views()
            .iter()
            .filter(|view| view.pid() == pid)
            .map(ProcessView::id)
            .collect();
        if let Some(owner) = request.owner
            && !views.contains(&owner)
            && self
                .view_table
                .views()
                .iter()
                .any(|view| view.id() == owner)
        {
            views.push(owner);
        }
        for view in views {
            if !self.loader_registry.ids_for_view(view).is_empty() {
                return false;
            }
            if self
                .selection
                .bindings()
                .values()
                .any(|binding| binding.view == view)
            {
                return false;
            }
            if self.terminal.drain_owner().is_some_and(|owner| {
                self.loader_registry
                    .context(owner)
                    .is_some_and(|context| context.spec.view == view)
            }) {
                return false;
            }
        }
        true
    }

    /// Whether a pressure service pass must leave this pid's views alone:
    /// while the pass runs, and while its head episode still holds the
    /// parked prefix for another rotation opportunity.
    pub(super) fn pressure_view_shielded(&self, pid: u32) -> bool {
        (self.pressure.pressure_service_active
            || self.pressure.pressure_rotation_pending
            || self.frame.in_starvation_tick())
            && (self.pressure.pressure_protection.block_all
                || self.pressure.pressure_protection.pids.contains(&pid))
    }

    /// Runs one selected-request service transaction with the parked
    /// prefix withheld, to free a request-map slot for a pressure head. The
    /// transaction serves only `selection`: every other request is retained
    /// with its serial and age on every exit path. Protected views are
    /// neither refreshed nor retired. The tick's collector diverts any fresh
    /// session records into `diverted` (oldest first) instead of dispatching
    /// them ahead of the parked prefix, and reports the nested operation
    /// blocked for this episode. Diverted records are charged and counted
    /// exactly once, at their first Engine accounting boundary. H1 fairness
    /// cursors are checkpointed around the transaction and restored on every
    /// exit path, fatal or not: the selected attempt is recorded in the
    /// pressure episode's own counters, never in H1 shares.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn pressure_service_pass(
        &mut self,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
        collect: &mut DiscoveryCollector<'_>,
        closure: &mut PauseClosure,
        protection: &PressureProtection,
        selection: PressureSelection,
        parked_len: usize,
        diverted: &mut Vec<QueuedDiscoveryRecord>,
    ) -> Result<PressureServiceOutcome> {
        let held = self
            .intake
            .pending()
            .len()
            .saturating_add(parked_len)
            .saturating_add(diverted.len());
        let allowance = DISCOVERY_HELD_CAP
            .saturating_sub(held)
            .saturating_sub(LIVE_DISCOVERY_DRAIN_QUANTUM);
        let diverted_base = diverted.len();
        let mut diverted_malformed = 0u64;
        let fairness = self.scheduler.fairness_checkpoint();
        let scans_before = self.turnover.deep_scans();
        let arms_before = self.loader.arms();
        self.pressure.pressure_service_active = true;
        self.pressure.pressure_protection.clone_from(protection);
        self.pressure.pressure_selected = Some(selection);
        self.pressure.pressure_service_passes =
            self.pressure.pressure_service_passes.saturating_add(1);
        let collect_inner = &mut *collect;
        let mut service_collect =
            |session: &mut dyn EngineSession| -> Result<(Vec<DiscoveryRecord>, u64)> {
                let diverted_now =
                    diverted.len().saturating_sub(diverted_base) as u64 + diverted_malformed;
                // Once this episode has diverted anything, later nested collects
                // block without pulling: the pending journal must see its whole
                // drain, and its completion waits for the post-service
                // continuation that observes the ring directly. At capacity the
                // pass likewise blocks without pulling: claiming empty would be
                // fabricated, and pulling past the shared allowance would
                // over-admit. Every nested operation retries after the parked
                // prefix is dispatched.
                if diverted_now > 0 || diverted_now >= allowance as u64 {
                    return Err(PressureOrderingBlocked.into());
                }
                match collect_inner(session) {
                    Ok((records, malformed)) if records.is_empty() && malformed == 0 => {
                        Ok((records, malformed))
                    }
                    Ok((records, malformed)) => {
                        diverted.extend(records.into_iter().map(|record| QueuedDiscoveryRecord {
                            record,
                            terminal_owner: None,
                            terminal_exports: Vec::new(),
                        }));
                        diverted_malformed = diverted_malformed.saturating_add(malformed);
                        Err(PressureOrderingBlocked.into())
                    }
                    Err(error) => match error.downcast::<IncompleteTerminalDrain>() {
                        Ok(incomplete) if incomplete.backlog || incomplete.capacity_blocked => {
                            // A genuine quantum or storage stop: the pulled
                            // prefix is consumed, so it joins the diverted
                            // stash and the nested operation stays incomplete
                            // for this episode.
                            diverted.extend(incomplete.records.into_iter().map(|record| {
                                QueuedDiscoveryRecord {
                                    record,
                                    terminal_owner: None,
                                    terminal_exports: Vec::new(),
                                }
                            }));
                            diverted_malformed =
                                diverted_malformed.saturating_add(incomplete.malformed);
                            Err(PressureOrderingBlocked.into())
                        }
                        Ok(incomplete) => Err(incomplete.into()),
                        Err(error) => Err(error),
                    },
                }
            };
        let mut empty_records = Vec::new();
        let mut tick_now = crate::attach::monotonic_ns;
        let outcome = self.refresh_inventory(
            session,
            additions_allowed,
            &mut empty_records,
            pending_views,
            &mut service_collect,
            closure,
            &mut tick_now,
        );
        self.pressure.pressure_service_active = false;
        self.pressure.pressure_selected = None;
        self.scheduler.restore_fairness(fairness);
        // Every nested pull during the pass belonged to a terminal drain, so
        // the diverted slice keeps its terminal validation: records matching
        // the pending authority dispatch as terminal hits after the parked
        // prefix instead of rejecting as ordinary records.
        if let Some(batch) = self.terminal.batch() {
            batch.authority.tag_matching(&mut diverted[diverted_base..]);
        }
        // F1: every nested pull this pass diverted is an order fact in
        // hand. Seed the ledger from the diverted slice before any
        // subsequently refused head is judged: dispatch re-records
        // idempotently when the stash rejoins and dispatches.
        self.preseed_exit_order_ledger(&diverted[diverted_base..]);
        let fresh = diverted.len().saturating_sub(diverted_base);
        self.charge_discovery_drain(fresh, diverted_malformed);
        self.record_malformed_discovery(diverted_malformed);
        if diverted_malformed != 0 {
            closure.fail();
        }
        let changed = outcome?;
        // A real attempt ran a scan, an arm or an admission, or it settled
        // the selected request (completed, or completed-then-renewed with a
        // newer serial). A quantum deferral settles nothing and scans
        // nothing; the episode rules the entry out without an attempt.
        let completed = self
            .refresh_queue
            .get(&selection.pid)
            .is_none_or(|live| live.serial != selection.serial);
        let attempted = completed
            || self.turnover.deep_scans() != scans_before
            || self.loader.arms() != arms_before;
        Ok(PressureServiceOutcome { changed, attempted })
    }
}

/// The single queued request a pressure service pass may complete: its pid
/// and the snapshot serial the pass revalidates before completing. A
/// renewed serial keeps its newer work; the pass never completes a serial
/// it did not select.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct PressureSelection {
    pub(super) pid: u32,
    pub(super) serial: u64,
}

/// Identifies a parked pressure head across service opportunities, so one
/// bounded rotation belongs to exactly one held head. A new head starts a
/// new episode; the episode is discarded when the head settles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct PressureHeadKey {
    pub(super) pid_tgid: u64,
    pub(super) kind: u8,
    pub(super) case_id: u8,
    pub(super) hook_ts_ns: u64,
}

/// One held head's service episode: the request snapshot taken when the
/// head parked (at most 256 entries, pid order) and the entries one
/// bounded rotation already ruled out. Entries are ruled out when their
/// selected transaction frees no slot — failed, deferred or absent — so
/// no entry is retried within the episode and rotation ends after at most
/// one pass over the snapshot with an honest head refusal.
#[derive(Debug, Clone)]
pub(super) struct PressureEpisode {
    pub(super) head: PressureHeadKey,
    pub(super) snapshot: BTreeMap<u32, (u64, Option<ProcessViewId>)>,
    pub(super) ruled_out: BTreeSet<u32>,
}

/// What one selected-request service transaction did: whether anything
/// changed, and whether it ran a real attempt (a scan, an arm, an
/// admission or a completion with a working clock). A quantum/clock
/// deferral changes nothing and attempts nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct PressureServiceOutcome {
    pub(super) changed: bool,
    pub(super) attempted: bool,
}
