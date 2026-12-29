//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;

owned_state! {
    /// Health readings of the native witness.
    pub(crate) struct NativeWitness {
        /// COOKIE_CTL identity refusals latched from witness health (slice
        /// 1, issue 9): cumulative per capture, so the maximum stands. A
        /// nonzero count means caller images that never got an identity —
        /// the unidentified-caller count misses them.
        identity_unavailable_refused: u64,
        /// The identity ticket budget spent itself (sticky).
        identity_budget_exhausted: bool,
        /// The run's lifecycle-ring high-water: the maximum fill any staged
        /// drain reported. Timings telemetry only (the stage-timings pass
        /// lines), never schema.
        lifecycle_high_water_bytes: Option<u64>,
        diagnostic_health: Option<u16>,
    }
}

impl NativeWitness {
    pub(crate) fn new() -> Self {
        Self {
            identity_unavailable_refused: 0,
            identity_budget_exhausted: false,
            lifecycle_high_water_bytes: None,
            diagnostic_health: None,
        }
    }
}

/// The binder's caller lookup with the retained-identity fallback
/// gated: live incarnations always resolve; retained history resolves
/// only while the fallback is allowed (PID scope, held custody or a
/// clean exit proof, comparable exit clocks). The gate is evaluated
/// once per witness batch, at absorption.
pub(super) struct RetainedGate<'a, Source: ProcessSource> {
    pub(super) adapter: &'a CallerAdapter<Source>,
    pub(super) allowed: bool,
    /// Kernel leader-exit stamps per proven incarnation: a row inside
    /// `[leader proven alive, leader exit)` resolves to that incarnation
    /// in system scope (see `InventoryCoordinator::leader_exit_witness`).
    pub(super) exit_witness: &'a HashMap<CallerId, u64>,
    pub(super) exit_allowed: bool,
    /// The staging's holder-scan pool: every scan below pre-charges
    /// its whole per-PID list and defers past it.
    pub(super) pool: &'a HolderScanBudget,
    /// Queued and dropped exit hooks: resolutions hold for a pid
    /// with queued hooks and fail closed for a blinded one.
    pub(super) hooks: &'a DeferredExitHooks,
}

impl<'a, Source: ProcessSource> CallerLookup<Source::Pin> for RetainedGate<'a, Source> {
    fn live_caller(&self, pid: u32) -> Option<LiveCaller<'_, Source::Pin>> {
        CallerLookup::live_caller(self.adapter, pid)
    }

    fn retained_callers(&self, pid: u32) -> Vec<RetainedCaller> {
        if self.allowed {
            CallerLookup::retained_callers(self.adapter, pid)
        } else {
            Vec::new()
        }
    }

    fn try_exit_witnessed_caller(&self, pid: u32, event_ns: u64) -> HolderScan<RetainedCaller> {
        if !self.exit_allowed {
            return HolderScan::Absent;
        }
        match self.hooks.hook_state(pid) {
            // Hooks were dropped for this pid: the stamps can never
            // complete, so the row fails closed with no snapshot under
            // the named loss gap (never a partial-scan verdict).
            ExitHookState::Blinded => return HolderScan::Absent,
            // Hooks still queued: the stamps are incomplete and an
            // out-of-order hook could shrink them, so the row holds
            // for the drain that stamps them.
            ExitHookState::Deferred => {
                self.pool.note_queued_hold();
                return HolderScan::Deferred;
            }
            ExitHookState::Ready => {}
        }
        if !self.pool.try_charge(self.adapter.proven_count(pid)) {
            return HolderScan::Deferred;
        }
        // Exactly one proven interval may contain the event: hooks can
        // drain out of order, so an older holder's transiently wide
        // interval can overlap a younger holder's. Overlapping holders
        // refuse with no snapshot, never the oldest.
        let mut containing = self
            .adapter
            .leader_proven(pid)
            .filter_map(|(id, alive_ns)| Some((id, alive_ns, *self.exit_witness.get(&id)?)))
            .filter(|&(_, alive_ns, exit_ns)| alive_ns <= event_ns && event_ns < exit_ns);
        let Some((id, alive_ns, exit_ns)) = containing.next() else {
            return HolderScan::Absent;
        };
        if containing.next().is_some() {
            return HolderScan::Absent;
        }
        let Some(record) = self.adapter.record(id) else {
            return HolderScan::Absent;
        };
        HolderScan::Found(RetainedCaller {
            id,
            // The proven interval, never the scan-window stamps.
            first_seen_ns: alive_ns,
            last_seen_ns: exit_ns,
            retired: true,
            start_time: record.start_time,
            exe_present: record.exe.is_some(),
            exec_observed: record.exec_observed,
            lifecycle: record.lifecycle,
        })
    }
}

impl<Source: ProcessSource> ExitWitnessValidator for RetainedGate<'_, Source> {
    fn try_current_holder(&self, pid: u32, event_ns: u64) -> HolderScan<CallerId> {
        // Decide-time revalidation: the same exactly-one containment
        // as the resolve path, against the current stamps, without
        // the batch health gate (the row carries the health of the
        // read that produced it). A shrunk exit or a later
        // overlapping holder refuses here; a scan past the pool
        // holds the row instead of deciding on a partial scan. The
        // charge spends past the held front's reservation, which the
        // staging set aside for exactly this scan.
        match self.hooks.hook_state(pid) {
            ExitHookState::Blinded => return HolderScan::Absent,
            ExitHookState::Deferred => {
                self.pool.note_queued_hold();
                return HolderScan::Deferred;
            }
            ExitHookState::Ready => {}
        }
        if !self.pool.try_charge_front(self.adapter.proven_count(pid)) {
            return HolderScan::Deferred;
        }
        let mut containing = self
            .adapter
            .leader_proven(pid)
            .filter_map(|(id, alive_ns)| Some((id, alive_ns, *self.exit_witness.get(&id)?)))
            .filter(|&(_, alive_ns, exit_ns)| alive_ns <= event_ns && event_ns < exit_ns);
        let Some((id, _, _)) = containing.next() else {
            return HolderScan::Absent;
        };
        if containing.next().is_some() {
            return HolderScan::Absent;
        }
        HolderScan::Found(id)
    }
}

/// One native input for `stage_native` (plan §3.6). S2/S3 add an object
/// fact variant here.
#[cfg_attr(not(test), allow(dead_code))] // Task 6 C5 constructs them.
pub(crate) enum NativeBatch {
    /// One witness read of a capture domain (rows, health, custody).
    Witness(Box<WitnessBatch>),
    /// One lifecycle quantum, tagged by the facade with the domain it was
    /// drained from and stamped with its own drain instants (the binder
    /// orders evidence by those stamps, never by call order).
    Lifecycle(DiscoveryBatch),
    /// No later lifecycle or health evidence will arrive for `domain` (its
    /// capture retired): every row of that domain still waiting is decided
    /// unbound. Pass the retired facade's `domain()`.
    Finish { domain: NativeDomainId },
    /// One owned lane batch (H0 outcomes, current-partition receipts and
    /// lane negatives) queued for finalization after the commit tail.
    /// Test-only constructed until the H0 lane stages in production.
    #[cfg_attr(not(test), allow(dead_code))]
    Semantic(SemanticBatch),
    /// Keymeta Task 7 (spec §17.5): one INFO quantum drained from a
    /// capture domain, decoded and resolved into the join here.
    Info(crate::attach::capture::InfoBatch),
}

/// What one `stage_native` call did.
#[derive(Debug, Default)]
#[cfg_attr(not(test), allow(dead_code))] // Task 6 C5 reads it.
pub(crate) struct NativeReceipt {
    /// Incarnation changes the native lane made (exec transitions), for the
    /// event stream; already staged in the registry.
    pub events: Vec<CallerEvent>,
    /// Rows decided by this call.
    pub decided: usize,
    /// The staged domain still owes re-sight attempts: the stop machine
    /// reads on while this holds instead of finishing at the first
    /// exact refresh. Always false for semantic batches.
    pub resight_owed: bool,
    /// The staged domain still owes a covered exit decision: a front
    /// row's validation deferred past the holder pool and holds for a
    /// budgeted retry. The stop machine reads on while this holds,
    /// like `resight_owed`. Always false for semantic batches.
    pub decision_owed: bool,
}

pub(super) struct TaggedCountRead {
    pub(super) scan: Arc<OwnershipScan>,
    pub(super) read: PairCount,
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// The run's lifecycle-ring high-water so far, for the stage-timings
    /// pass lines. `None` until a native drain stages (the scan lane).
    pub(crate) fn lifecycle_high_water_bytes(&self) -> Option<u64> {
        self.native_witness.lifecycle_high_water_bytes
    }

    /// COOKIE_CTL identity refusals latched from witness health.
    pub(crate) fn identity_unavailable_refused(&self) -> u64 {
        self.native_witness.identity_unavailable_refused
    }

    /// Whether the identity ticket budget spent itself.
    pub(crate) fn identity_budget_exhausted(&self) -> bool {
        self.native_witness.identity_budget_exhausted
    }

    /// One witness read's integrity rows: never bound, never dropped
    /// silently — one gap per read that had any.
    fn record_witness_integrity(&mut self, batch: &WitnessBatch) {
        let Some(first) = batch.integrity.first() else {
            return;
        };
        self.registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "native witness rows failed validation".into(),
            reason: format!(
                "{} CALLER_USE row(s) failed validation in this read (first: {}); {} so far \
                 this capture; they are integrity evidence and never bind",
                batch.integrity.len(),
                first.reason,
                batch.integrity_total
            ),
            budget: None,
            units: None,
        });
    }

    /// Release native-discovery bookkeeping that belongs to processes
    /// that are gone. A capture-lifetime map keyed by process generation
    /// otherwise grows with every short-lived process until its hard
    /// limit: rows for a gone generation can no longer bind to a live
    /// caller, so their exec stashes and ordering instants only cost
    /// memory. Retained caller incarnations are the exception: their
    /// exec and image evidence is the veto a late row is decided by, so
    /// it survives until that caller record retires. The hard limits and
    /// live entries are untouched.
    pub(super) fn prune_departed_native_state(&mut self, now_ns: u64) {
        let source = self.adapter.source();
        // A retired caller record still carries the post-exit fallback
        // and its Rule 4/5 vetoes. Keep the pid's evidence while any
        // incarnation for it is retained (the coordinator cannot tell a
        // per-domain cookie, so pid is the conservative key).
        let retained_pids: HashSet<u32> = self.adapter.records().map(|record| record.pid).collect();
        if let Some(capture) = self.coverage.capture_mut() {
            // Existing bounded stash: entries for gone pids (or a pid
            // reused by another process) can never matter again.
            capture.preadmission.prune(source);
        }
        // One `/proc` liveness read per pid per pass, shared by the
        // binder, the EXEC stash and the pair-tombstone age drain, plus
        // one start-time read per pid per pass for tombstone rows that
        // carry an expected start; cheap retained/pending checks run
        // first.
        let mut gone_memo: HashMap<u32, bool> = HashMap::new();
        let mut start_memo: HashMap<u32, Option<u64>> = HashMap::new();
        let mut gone = |pid: u32| *gone_memo.entry(pid).or_insert_with(|| source.gone(pid));
        self.binder.prune_departed(
            &mut gone,
            |pid| retained_pids.contains(&pid),
            now_ns,
            EXEC_STATE_GRACE_NS,
        );
        let pruned =
            self.exec_stash
                .take_departed(|pid| retained_pids.contains(&pid), &mut gone, now_ns);
        for cookie in pruned {
            self.note_exec_pruned(cookie, now_ns);
        }
        // H0 image proofs are read only for a live binding ticket:
        // dropping proofs whose ticket no longer has a binding keeps the
        // map bounded by live tickets instead of every scanned image.
        let bindings = &self.semantic_bindings;
        self.semantic_tail
            .retain_image_proofs(|domain, cookie| bindings.has_ticket(domain, cookie));
        self.prune_dropped_pair_targets(now_ns, &mut gone_memo, &mut start_memo);
    }

    /// The one native staging call (plan §3.6): witness reads, lifecycle
    /// quanta and the final flush all enter here, before `commit_batch`.
    /// Whether this witness batch may feed the retained-identity
    /// fallback (v0.7.0: PID scope only). The kernel binds PID-scope
    /// entry probes to the original task, so a row recorded while the
    /// original task lived still names it even if the pid is reused
    /// later; in cgroup/system scope probes attach to all processes and
    /// the same row is ambiguous. The fallback also needs held custody
    /// (or a clean exit proof: a link acquired after the original exited
    /// may name a reused pid) and comparable exit clocks. The batch's own
    /// custody is read here because it folds into capture coverage only
    /// after absorption; a previously folded clean exit proof also
    /// qualifies.
    fn retained_fallback_allowed(&self, batch: &WitnessBatch) -> bool {
        if !matches!(self.engine.inputs.scope(), Scope::Pid(_)) {
            return false;
        }
        if !self.leader_exit.clocks_comparable() {
            return false;
        }
        match &batch.custody {
            ScopeCustody::PidHeld => true,
            ScopeCustody::PidExited { proof, .. } => self.coverage.capture().is_some_and(|capture| {
                matches!(capture.scope, CaptureScopeCoverage::Pid(scope) if scope == proof.scope())
                    || capture.original_pid_exit.is_some()
            }),
            _ => false,
        }
    }

    /// A witness read also forwards its health and custody to capture
    /// coverage (`note_witness_batch`); after `end_capture_coverage` that
    /// half stages nothing, while witnessed use — a positive fact — still
    /// binds and stages. Rows are decided by the binder (§3.3); decided
    /// rows stage as edge witnesses or module-level unbound use, and a
    /// proven exec transition retires its incarnation and admits the
    /// successor (the receipt carries those events). The binder census is
    /// staged with every call.
    pub(crate) fn stage_native(
        &mut self,
        batch: NativeBatch,
        identity: &mut dyn NativeIdentity<Source::Pin>,
        now_ns: u64,
    ) -> NativeReceipt {
        crate::discovery::unbound_exe::begin_probe_pass();
        // Every staged batch syncs the binder's clock comparability first,
        // so absorption and every decision it triggers see the current
        // value.
        self.binder
            .set_exit_clocks_comparable(self.leader_exit.clocks_comparable());
        // A completed witness sweep proves no older row for its domain is
        // still in flight; a Finish means no later evidence at all. Both
        // release departed tombstones only after this batch's decisions
        // are staged below. The sweep's beginning is read before staging
        // (staging clears it on completion): only tombstones pruned
        // before it began expire, and only on a gap-free sweep.
        let tombstone_cleanup = match &batch {
            NativeBatch::Witness(batch) if batch.sweep_completed => Some((
                batch.domain,
                false,
                self.coverage
                    .capture()
                    .and_then(|capture| capture.sweep_began_ns)
                    .unwrap_or(batch.health_read_ns),
                !batch.sweep_gaps,
            )),
            NativeBatch::Finish { domain } => Some((*domain, true, 0, true)),
            _ => None,
        };
        // The domain this batch stages (semantic batches stage none):
        // the receipt reports its owed re-sight work below.
        let resight_domain = match &batch {
            NativeBatch::Witness(batch) => Some(batch.domain),
            NativeBatch::Lifecycle(batch) => Some(batch.domain),
            NativeBatch::Finish { domain } => Some(*domain),
            NativeBatch::Semantic(_) => None,
            // An INFO quantum stages its drained domain like any
            // evidence batch: the receipt reports that domain's owed
            // re-sight work so the stop machine cannot finish past it.
            NativeBatch::Info(batch) => Some(batch.domain),
        };
        let mut hook_events = Vec::new();
        match batch {
            NativeBatch::Witness(batch) => {
                // The binder absorbs before the batch's health is noted:
                // the clean-read decision must see this batch's undecided
                // rows (a stamped pending row withholds the proven-clean
                // instant). Absorption stages no registry mutation, so
                // staging order is unchanged.
                self.leader_exit.refill_holder_pool();
                self.reserve_held_front(batch.domain);
                // Terminal refreshes are witness-only: drain the queued
                // hooks here once stopped, or no lifecycle staging
                // remains to stamp them. Active capture drains on its
                // lifecycle batches instead, leaving witness stagings
                // to their rows.
                if self.stop.is_stopped() {
                    self.drain_deferred_hooks();
                }
                let gate = self.leader_exit.gate(
                    &self.adapter,
                    self.retained_fallback_allowed(&batch),
                    self.exit_witness_allowed(&batch),
                );
                // An incomplete re-sight pass resumes on the next
                // witness batch (the owed attempts persist in the
                // binder); the receipt below reports whether any
                // remain, so the stop machine can read on for them.
                // The gate doubles as the decide-time validator, so
                // exit snapshots revalidate against these same stamps.
                let _resight = self.binder.absorb_witnesses_with_validator(
                    &batch,
                    &gate,
                    &mut *identity,
                    Some(&gate),
                );
                self.record_holder_pool_exhaustion();
                self.note_witness_batch(&batch);
                self.record_witness_integrity(&batch);
                // Counts merge before the binder's decisions stage, so a
                // row that binds in this batch stages with its refresh.
                self.absorb_pair_counts(&batch);
                // Latch EXEC evidence loss (discovery ring loss rides
                // the witness health) before decisions stage, so rows
                // staged below resolve against the current latch.
                self.note_exec_loss_from_binder(batch.domain);
            }
            NativeBatch::Lifecycle(batch) => {
                // One shared teardown-deferral window for this staging
                // pass, like the discovery entries: the coordinator
                // engine's budget otherwise depletes monotonically
                // across the capture.
                self.engine.begin_teardown_pass();
                self.native_witness.lifecycle_high_water_bytes = self
                    .native_witness
                    .lifecycle_high_water_bytes
                    .max(batch.drain_high_water_bytes);
                // Leader exits note before absorption: the decisions
                // absorption releases revalidate against the current
                // witness, which includes this batch's own hooks.
                // (Absorption reads only EXEC records, horizons and
                // failures, so the order is otherwise unobservable.)
                // Stamping and the absorption below share one fresh
                // holder pool, the deferred hooks draining first. The
                // held front's scan is reserved before the drain so it
                // progresses even while the drain stays busy.
                self.leader_exit.refill_holder_pool();
                self.reserve_held_front(batch.domain);
                self.note_leader_exits(&batch);
                let gate = self.leader_exit.gate(&self.adapter, false, false);
                self.binder
                    .absorb_lifecycle_with_validator(&batch, Some(&gate));
                self.record_holder_pool_exhaustion();
                // Stash EXEC exe identities before the hook loop (the
                // join is numbering-independent: domain and ticket,
                // never the pid) and latch any lifecycle loss first,
                // so rows staged below resolve against it.
                self.stash_exec_exes(&batch);
                self.programs.note_batch(&batch);
                self.note_exec_loss_from_binder(batch.domain);
                // Exec hooks for callers the binder never held mint through
                // the hook path (the lost race); held callers stay the
                // row-proven path's. Runs after absorption so a row the
                // exec's own decide-ready bound already owns its caller.
                let domain = batch.domain;
                for record in &batch.records {
                    if record.kind != DISCOVERY_KIND_EXEC {
                        continue;
                    }
                    hook_events.extend(self.apply_exec_hook(
                        domain,
                        record,
                        identity,
                        now_ns,
                        &mut crate::attach::monotonic_ns,
                    ));
                }
            }
            NativeBatch::Finish { domain } => {
                self.binder.finish(domain);
                self.disclose_info_deferred_fold();
                self.disclose_info_cut_at_finish();
                // No settled-aggregate staging here: every terminal
                // path discloses through the one shared finish
                // function at the final tails instead, so late
                // accumulation (semantic stop drains landing after a
                // native Finish) still folds into the single
                // disclosure instead of fragmenting across two.
            }
            NativeBatch::Semantic(batch) => self.stage_semantic_batch(batch),
            // Keymeta Task 7 (spec §17.5): decode, resolve and join
            // one INFO quantum; degradation notes registry gaps.
            NativeBatch::Info(batch) => self.ingest_info_batch(&batch),
        }
        let mut receipt = self.stage_binder_output(identity, now_ns);
        receipt.events.extend(hook_events);
        if let Some(domain) = resight_domain {
            receipt.resight_owed = self.binder.resight_owed(domain);
            receipt.decision_owed = self.binder.decision_owed(domain);
        }
        self.reconcile_count_eligibility(identity, &mut RecoveryWorkBudget::new());
        if let Some((domain, finished, began_ns, gap_free)) = tombstone_cleanup {
            self.expire_exec_tombstones(domain, began_ns, gap_free);
            if finished {
                self.finish_native_domain(domain);
            }
        }
        receipt
    }

    /// The domain will produce no more evidence: drop its departed
    /// tombstone maps (both would otherwise live for the whole capture)
    /// and its EXEC-loss latch. Pair totals stay: they are the exact
    /// counted aggregate, not per-pair revival state.
    fn finish_native_domain(&mut self, domain: NativeDomainId) {
        self.name_calls_after_refusal(|key| key.image.domain() == domain);
        self.name_calls_of_changed_files(|key| key.image.domain() == domain);
        self.exec_stash.domain_finished(domain);
        self.pruned_pairs.domain_finished(domain);
        self.folded_pairs.domain_finished(domain);
    }

    /// Whether this witness batch may resolve rows through a witnessed
    /// leader exit: system scope, comparable exit clocks and a healthy
    /// read (a poisoned owner drops lifecycle records before the ring,
    /// so an unhealthy capture cannot prove a hook was not missed).
    fn exit_witness_allowed(&self, batch: &WitnessBatch) -> bool {
        matches!(self.engine.inputs.scope(), Scope::System)
            && self.leader_exit.clocks_comparable()
            && batch.health.failures.is_empty()
            && batch.health_unproven.is_none()
            && batch.health_regression.is_none()
    }

    /// Reserve the held front's validator scan before this staging's
    /// other phases spend the pool. Zero when no covered exit row
    /// waits at the front (the common case: no reservation).
    fn reserve_held_front(&self, domain: NativeDomainId) {
        let units = self
            .binder
            .covered_exit_retry_pid(domain)
            .map(|pid| self.adapter.proven_count(pid))
            .unwrap_or(0);
        self.leader_exit.reserve_holder_scans(units);
    }

    pub(super) fn stage_binder_output(
        &mut self,
        identity: &mut dyn NativeIdentity<Source::Pin>,
        now_ns: u64,
    ) -> NativeReceipt {
        let decisions = self.binder.take_decisions();
        let decided = decisions.len();
        let mut unresolved: Vec<String> = Vec::new();
        // Scan-learned exe identities, built at most once per call
        // and only when an unbound image stages.
        let mut learned: Option<LearnedExeMaps> = None;
        for decision in decisions {
            if let Err(reason) = self.stage_witness(decision, &mut learned) {
                self.registry.note_unresolved_witness();
                unresolved.push(reason);
            }
        }
        if let Some(first) = unresolved.first() {
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "native witness without a module".into(),
                reason: format!(
                    "{} witness row(s) named no admitted module this batch (first: {first}); \
                     their use is object-level only and is not shown",
                    unresolved.len()
                ),
                budget: None,
                units: None,
            });
        }
        let mut events = Vec::new();
        for transition in self.binder.take_transitions() {
            events.extend(self.apply_exec_transition(
                transition,
                &mut *identity,
                now_ns,
                &mut crate::attach::monotonic_ns,
            ));
        }
        self.apply_reconcile_events(&events, now_ns);
        self.registry
            .note_witness_census(self.binder.census().clone());
        NativeReceipt {
            events,
            decided,
            resight_owed: false,
            decision_owed: false,
        }
    }

    /// Stages one decided row against the modules its witness endpoint is
    /// admitted for. `Err` names a row whose endpoint resolves to no
    /// module.
    fn stage_witness(
        &mut self,
        decision: Decision,
        learned: &mut Option<LearnedExeMaps>,
    ) -> Result<(), String> {
        let Decision {
            row,
            binding,
            instead_of,
        } = decision;
        if let Some(reason) = instead_of {
            self.take_back_unidentified_pair(&PairKey::of(&row), reason);
        }
        let modules = match self.witness_modules(&row) {
            Ok(modules) => modules,
            Err(reason) => {
                self.refuse_pair_without_provider(&PairKey::of(&row));
                self.drop_pair_count(&row, DiagnosticReason::NotAdmitted);
                if let Binding::Unbound(unbound) = binding {
                    self.note_preadmission(row.host_tgid, &[None], unbound, row.recorded_at_ns);
                }
                return Err(reason);
            }
        };
        match binding {
            Binding::Bound(caller) => {
                self.bind_pair_count(&row, caller, &modules);
                self.registry
                    .note_bound_witness(caller, modules, row.recorded_at_ns)
            }
            Binding::Unbound(reason) => {
                // The dropped absolute folds into the single module's
                // lower bound: the pair never publishes, but its held
                // entries are a positive module-level fact.
                let folded = self.drop_pair_count(&row, diagnostic_binding_reason(reason));
                if let [module] = modules.as_slice() {
                    self.note_unidentified_pair(&row, module.clone(), folded);
                }
                let keys: Vec<Option<ModuleKey>> = modules.iter().cloned().map(Some).collect();
                self.note_preadmission(row.host_tgid, &keys, reason, row.recorded_at_ns);
                let cookie = row.cookie();
                // The EXEC join is the exact typed pair: the row's
                // domain-tagged cookie against the EXEC's ticket in
                // the same domain. An arrival resolves now; without
                // one, latched domain loss reads lost, else the
                // image stays provisionally unjoined (a later EXEC
                // backfills it, later loss flips it).
                let exe = match self.exec_stash.exec_of(&cookie).copied() {
                    // A re-exec keeps the ticket: an exec after the first
                    // call names a program that did not make it.
                    Some(stashed) if stashed.hook_ts_ns <= row.recorded_at_ns => {
                        let (learned, all_learned) =
                            learned.get_or_insert_with(|| self.learned_exe_candidates());
                        self.resolve_unbound_exe(stashed, learned, all_learned)
                    }
                    _ if self.exec_stash.exec_was_pruned(&cookie)
                        || self.exec_evidence_lost(cookie.domain()) =>
                    {
                        UnboundExe {
                            id: scopekit_identity::KernelExeId::from_record(0, 0),
                            path: None,
                            resolution: ExeResolution::ExecRecordLost,
                            identity_candidates: Vec::new(),
                        }
                    }
                    _ => UnboundExe {
                        id: scopekit_identity::KernelExeId::from_record(0, 0),
                        path: None,
                        resolution: ExeResolution::NoExecRecord,
                        identity_candidates: Vec::new(),
                    },
                };
                let image = UnboundImage {
                    cookie,
                    pid_host: row.host_tgid,
                    first_call_ns: row.recorded_at_ns,
                    calls: folded,
                    exe,
                };
                self.registry.note_unbound_witness_with_image(
                    modules,
                    row.recorded_at_ns,
                    reason,
                    folded,
                    Some(image),
                )
            }
        }
        Ok(())
    }

    /// Latch COOKIE_CTL identity strain (slice 1, issue 9): the
    /// refusals are cumulative per capture, so the maximum stands;
    /// the spent flag uses the metrics seam's predicate. Sticky; runs
    /// for every witness batch, including terminal refreshes after
    /// stop.
    fn note_identity_unavailable(&mut self, batch: &WitnessBatch) {
        let Some(control) = &batch.health.caller_control else {
            return;
        };
        self.native_witness.identity_unavailable_refused = self
            .native_witness
            .identity_unavailable_refused
            .max(control.unavailable);
        if control.next_ticket >= control.limit.max(1) {
            self.native_witness.identity_budget_exhausted = true;
        }
    }

    /// Absorbs one witness batch's health and custody: a counter rise
    /// demotes every watch (dated at the batch's health baseline, the
    /// earliest instant of the drop) and lets a new watch start only from
    /// the detecting read on; an unproven health withholds watches until a
    /// batch proves it again; changed objects make their modules unknown
    /// from now on. The pair precondition (`pair_precondition_failure`,
    /// sticky) withholds every watch without demoting one. A batch that
    /// completes a gap-free CALLER_USE sweep with proven health, the pair
    /// precondition intact, no rise, and held custody is the latest
    /// proven-clean instant: the `health_read_ns` of the batch that sweep
    /// began in, but never past its custody proof (`custody_proven_ns`, the
    /// last held poll) or its lifecycle drain horizon (`lifecycle_proven_ns`:
    /// any lifecycle loss found later dates at or after it, so it never
    /// falls inside an interval — what makes "nothing after stop" sound).
    /// A system-scope lifecycle loss is a sticky demotion (C5.2 D4): see
    /// `note_lifecycle_loss`; a batch carrying one is never clean.
    /// A batch that leaves a stamped row pending is never clean either:
    /// the row's use is undecided, so the proven-clean instant is not
    /// extended over it (DR-LIVE-LABEL-LAG). `stage_native` absorbs the
    /// batch before this runs, so this batch's rows are already pending.
    /// After stop the watch half stages nothing (forward the terminal
    /// read before `end_capture_coverage`), but count freshness still
    /// consumes: the post-stop terminal refresh stages through this
    /// same call, and a failure beginning there demotes the retained
    /// counts exactly like a live one (P1-5 terminal-first).
    pub(crate) fn note_witness_batch(&mut self, batch: &WitnessBatch) {
        if let Some(recorder) = self.diag.recorder() {
            let health = u16::from(batch.health_unproven.is_some())
                | (u16::from(batch.health_regression.is_some()) << 1)
                | (u16::from(!batch.read_failures.is_empty()) << 2)
                | (u16::from(batch.refresh_sweep_gaps) << 3)
                | (u16::from(batch.refresh_deadline_reached) << 4)
                | (u16::from(batch.lifecycle_loss.is_some()) << 5)
                | (u16::from(!batch.changed_objects.is_empty()) << 6)
                | (u16::from(!batch.health.failures.is_empty()) << 7)
                | (u16::from(batch.health.malformed_discovery != 0) << 8)
                | (u16::from(batch.health.pin_check_failures != 0) << 9)
                | (u16::from(batch.health.caller_evidence.is_some_and(|counters| {
                    counters[CallerEvidence::PairInsertFailure.counter_index() as usize] != 0
                })) << 10)
                | (u16::from(batch.sweep_gaps) << 11);
            if self.native_witness.diagnostic_health != Some(health) {
                let mut record = DiagnosticRecord::new(DiagnosticKind::CaptureHealth);
                record.reason = (health != 0).then_some(DiagnosticReason::CaptureLoss);
                record.pre = Some(batch.health_baseline_ns);
                record.post = Some(batch.health_read_ns);
                recorder.record(record);
                self.native_witness.diagnostic_health = Some(health);
            } else if health != 0 {
                recorder.note_reason(DiagnosticReason::CaptureLoss);
            }
        }
        self.note_count_freshness(batch);
        self.note_identity_unavailable(batch);
        let Some(capture) = self
            .coverage
            .capture_mut()
            .filter(|capture| !capture.stopped)
        else {
            return;
        };
        // Sticky first loss for pre-arm truncation: the first batch carrying
        // a counter rise, unreadable health, or lifecycle loss latches its
        // baseline and the last clean read before it. First wins; a later
        // clean sweep must not wash the loss away.
        if capture.prearm_first_loss.is_none()
            && (batch.health_regression.is_some()
                || batch.health_unproven.is_some()
                || batch.lifecycle_loss.is_some())
        {
            let mut baseline = batch.health_baseline_ns;
            let mut cause = crate::render::PrearmWatchEnd::HealthLoss;
            if let Some(loss) = &batch.lifecycle_loss {
                baseline = baseline.min(loss.at_ns);
                cause = crate::render::PrearmWatchEnd::ScopeUncertain;
            }
            capture.prearm_first_loss = Some(PrearmFirstLoss {
                cause,
                baseline_ns: baseline,
                clean_before_ns: capture.last_clean_ns,
            });
        }
        capture.health_unproven = batch.health_unproven.clone();
        if capture.pairs_unproven.is_none() {
            capture.pairs_unproven = pair_precondition_failure(batch);
        }
        // C7 C4: a pair insert failure is sticky evidence that some
        // pair has use but no row. First sight only: the map never
        // deletes, so the first failure voids no-use for the capture.
        let uncounted_new = capture.pairs_uncounted.is_none();
        if uncounted_new && let Some(evidence) = batch.health.caller_evidence {
            let index = CallerEvidence::PairInsertFailure.counter_index() as usize;
            if let Some(&failed) = evidence.get(index)
                && failed > 0
            {
                capture.pairs_uncounted = Some(
                    format!(
                        "CALLER_EVIDENCE[{index}] PairInsertFailure showed {failed} failed pair insert(s)"
                    )
                    .into(),
                );
            }
        }
        capture
            .changed_objects
            .extend(batch.changed_objects.iter().copied());
        capture
            .unread_objects
            .extend(batch.files.unread.iter().copied());
        let custody_held = matches!(
            batch.custody,
            ScopeCustody::System | ScopeCustody::PidHeld | ScopeCustody::CgroupHeld
        );
        // Only a completed, gap-free CALLER_USE sweep has visited every row
        // present when it began, so it proves that sweep's first health
        // read; a bounded read that stopped mid-sweep proves nothing.
        let sweep_began_ns = *capture.sweep_began_ns.get_or_insert(batch.health_read_ns);
        if batch.sweep_completed {
            capture.sweep_began_ns = None;
        }
        if batch.counts_read_ns != 0 {
            capture.counters_last_ns = Some(batch.counts_read_ns);
        }
        let counters_began_ns = *capture
            .counters_began_ns
            .get_or_insert(batch.counts_read_ns);
        if counters_began_ns == 0 {
            // This read never came to the counters.
            capture.counters_began_ns = None;
        } else if batch.refresh_sweep_completed {
            capture.counters_began_ns = None;
            // Calls of a file that is being read again are still to come.
            if !batch.refresh_sweep_gaps && !batch.files.waiting {
                capture.counters_read_ns = Some(counters_began_ns);
            }
        }
        if batch.sweep_completed
            && !batch.sweep_gaps
            && batch.health_unproven.is_none()
            && capture.pairs_unproven.is_none()
            && batch.health_regression.is_none()
            && custody_held
            && batch.lifecycle_loss.is_none()
            && capture.unproven.is_none()
            && !self.binder.has_stamped_pending()
        {
            let clean_ns = sweep_began_ns
                .min(batch.custody_proven_ns.unwrap_or(u64::MAX))
                .min(batch.lifecycle_proven_ns);
            capture.last_clean_ns = Some(
                capture
                    .last_clean_ns
                    .map_or(clean_ns, |last| last.max(clean_ns)),
            );
        }
        // The pair evidence demotes before the coincident loss demotion
        // (a PairInsertFailure rise is a watch-counter rise): demotions
        // only touch ongoing watches, so the first reason wins and
        // `uncounted` stands while both gaps stay recorded.
        if uncounted_new && let Some(reason) = capture.pairs_uncounted.clone() {
            self.registry
                .note_pairs_uncounted(reason, batch.health_baseline_ns);
        }
        if let Some(reason) = &batch.health_regression {
            self.registry.note_health_regression(
                reason.clone(),
                batch.health_baseline_ns,
                batch.health_read_ns,
            );
        }
        if let Some(loss) = &batch.lifecycle_loss {
            self.note_lifecycle_loss(loss);
        }
        self.note_capture_custody(&batch.custody);
    }

    /// Consumes one witness batch's count freshness (C7 C4 refresh
    /// loss): the batch's refresh failures, a completed-with-gaps
    /// refresh sweep, and a deadline-starved refresh sweep are count
    /// freshness, never silent: observed counts stand as lower bounds
    /// while every counted column reads lossy, withholding quiet.
    /// Bounded: one reason per batch (the first failure plus the
    /// count), memoized into gap repeats by the registry. Runs before
    /// AND after stop: a terminal-first failure demotes exactly like a
    /// live one (P1-5).
    fn note_count_freshness(&mut self, batch: &WitnessBatch) {
        let refresh_failures: Vec<&String> = batch
            .read_failures
            .iter()
            .filter(|failure| crate::attach::capture::is_refresh_failure(failure))
            .collect();
        // F1: a starved refresh (the window deadline hit before the
        // sweep completed) leaves tracked rows unvisited with no
        // failures or gaps — their counts may be stale, so quiet is
        // withheld exactly like a failed read.
        let starved = batch.refresh_deadline_reached && !batch.refresh_sweep_completed;
        if !refresh_failures.is_empty() || batch.refresh_sweep_gaps || starved {
            let mut reason = match refresh_failures.as_slice() {
                [] if starved && !batch.refresh_sweep_gaps => {
                    "the count-refresh sweep was starved by the window deadline before completing; \
                     tracked rows went unvisited and their counts may be stale"
                        .to_string()
                }
                [] => "a count-refresh sweep skipped a tracked row".to_string(),
                [first] => format!("1 count-refresh read failure: {first}"),
                [first, ..] => format!(
                    "{} count-refresh read failures (first: {first})",
                    refresh_failures.len()
                ),
            };
            if batch.refresh_sweep_gaps && !refresh_failures.is_empty() {
                reason.push_str("; the sweep skipped a tracked row");
            }
            if starved && (!refresh_failures.is_empty() || batch.refresh_sweep_gaps) {
                reason.push_str("; the refresh sweep was also starved by the window deadline");
            }
            self.registry.note_refresh_loss(reason);
        }
    }
}
