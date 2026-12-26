//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;

pub(super) fn inventory_config(
    endpoint_budget: InventoryBudget,
) -> Result<InventoryDiscoveryConfig> {
    let window = InventoryWindowLimits::new(INVENTORY_WINDOW_IO_BYTES, 1 << 20, 4096, 32768, 4096)
        .map_err(anyhow::Error::msg)?;
    let retained = InventoryRetainedLimits::new(8192, 32768, 8192, 128, 128, 16 << 20)
        .map_err(anyhow::Error::msg)?;
    let work =
        InventoryDiscoveryLimits::new(8 << 20, window, retained).map_err(anyhow::Error::msg)?;
    Ok(InventoryDiscoveryConfig::new(
        work,
        InventoryOwnerLimits::new(1024, 8, 32768).map_err(anyhow::Error::msg)?,
        endpoint_budget,
    ))
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    // Retain the default constructor for existing internal harness callers;
    // the public runtime always supplies its already-resolved budget.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn new(
        scope: Scope,
        hooks: HookRegistry,
        hints: Vec<PathBuf>,
        excludes: Vec<PathBuf>,
        source: Source,
        registry_limits: RegistryLimits,
    ) -> Result<Self> {
        Self::new_with_budget(
            scope,
            hooks,
            hints,
            excludes,
            source,
            registry_limits,
            crate::capacity::inventory_endpoint_budget(None).map_err(anyhow::Error::msg)?,
        )
    }

    /// One immutable endpoint policy for engine admission, catalog lowering,
    /// the append-only attach set, and subsequent native preparation.
    pub(crate) fn new_with_budget(
        scope: Scope,
        hooks: HookRegistry,
        hints: Vec<PathBuf>,
        excludes: Vec<PathBuf>,
        source: Source,
        registry_limits: RegistryLimits,
        endpoint_budget: InventoryBudget,
    ) -> Result<Self> {
        let registry = CallerRegistry::new(registry_limits);
        let joint_capture = crate::semantics_objects::journal::joint_driver::JointCaptureOwner::new(
            crate::semantics_objects::journal::JournalLimits::policy(),
            registry.semantic_storage_reserver(),
        );
        let mut adapter = CallerAdapter::new(source, registry.semantic_storage_reserver());
        // One caller budget, enforced where incarnations are minted; the
        // registry's caller cap stands behind it as a backstop.
        adapter.set_max_callers(registry_limits.max_callers);
        let mut engine = Engine::inventory(
            inventory_config(endpoint_budget)?,
            scope,
            hooks,
            hints,
            excludes,
        )?;
        // The engine keeps its views across passes: their parked
        // mount-table reads are charged to the registry's pool.
        engine.set_mount_park_reserver(registry.semantic_storage_reserver());
        Ok(Self {
            engine,
            finish_drain: finish_drain::FinishDrain::new(),
            memory_line: memory_line::MemoryLine::new(),
            joint_commit: semantics::JointCommit::new(),
            joint_disclosure: joint_publication::JointDisclosure::new(),
            joint_births: semantics::JointBirths::new(),
            scan_mint: scan_mint::ScanMint::new(),
            count_manifests: Vec::new(),
            info: info::InfoLane::new(),
            prearm_watch: prearm_watch::PrearmWatch::new(),
            pairs: counts::PairCounts::new(registry_limits),
            adapter,
            registry,
            admission: admission::Admission::default(),
            attach_set: InventoryAttachSet::new(endpoint_budget),
            scan_pass: scan_pass::ScanPass::new(),
            looked_rows: looked_rows::LookedRows::new(),
            coverage: coverage::CoverageState::new(),
            deferral: coverage::DeferralFolds::new(),
            binder: NativeBinder::new(BinderLimits::default()),
            semantic_bindings: semantics::SemanticBindingSet::new(),
            semantic_finalizer: None,
            joint_capture,
            joint_audit: semantics::JointAuditCounts::new(),
            birth_reoffer: semantics::BirthReofferState::new(),
            joint_loss_window: semantics::JointLossWindow::default(),
            caller_metadata: None,
            joint_domain: semantics::JointDomains::new(),
            semantic_tail: semantics::SemanticTail::new(),
            exec_stash: exec_stash::ExecStash::new(),
            programs: Default::default(),
            pruned_pairs: counts::PrunedPairs::new(),
            folded_pairs: counts::FoldedPairs::new(),
            placement: counts::CountPlacement::new(),
            recovery: counts::PairRecoveries::new(),
            #[cfg(test)]
            fold_edges: fold::FoldEdgeVisits::new(),
            fold: fold::CallerFold::new(),
            native_owners: native_owner::NativeOwners::new(),
            successor: successor::ExecSuccessors::new(),
            leader_exit: leader_exit::LeaderExits::new(),
            native_witness: native_witness::NativeWitness::new(),
            stop: stop::StopState::new(),
            newcomers: newcomers::Newcomers::new(),
            cgroup_pass: cgroup_pass::CgroupPass::new(),
            diag: diagnostics::DiagnosticsState::new(),
            #[cfg(test)]
            join_refusals: Default::default(),
        })
    }

    pub(crate) fn set_manifests(&mut self, manifests: Vec<PathBuf>) {
        self.count_manifests = manifests.clone();
        // A replaced input set returns its unfiled share first, so
        // repeated setters never strand reservation rows.
        let old = self.scan_mint.inputs_mut().take_reserved_rows();
        self.engine.release_trusted_rows(old);
        // Count the trusted reservation rows (manifests parsed without
        // views, no opens) and hold them aside for the memoized load,
        // which releases its share when it files.
        let reserved = self
            .engine
            .reserve_trusted_rows(count_trusted_reservation_rows(&manifests, &[]));
        self.scan_mint.replace_inputs(manifests, reserved);
        // A fresh input set keeps the retained pre-arm charge whatever the
        // setter order is.
        let (objects, bytes) = self.prearm_watch.charged();
        self.scan_mint.inputs_mut().set_prearm_prior(objects, bytes);
    }

    /// Whether the run carries manifests (the same inputs the
    /// semantic-lane gate reads at run setup).
    pub(crate) fn has_manifests(&self) -> bool {
        !self.count_manifests.is_empty()
    }

    pub(crate) fn adapter(&self) -> &CallerAdapter<Source> {
        &self.adapter
    }

    /// Mutable adapter access for the workload harness (scripted
    /// reconciles over programmed pids) and tests. The production
    /// command never mutates the adapter except through `scan_pass`.
    // Test-only seam: the cfg(test) harness and unit tests pin it.
    #[cfg(test)]
    pub(crate) fn adapter_mut(&mut self) -> &mut CallerAdapter<Source> {
        &mut self.adapter
    }

    pub(crate) fn registry(&self) -> &CallerRegistry {
        &self.registry
    }

    /// The capture's `--exclude-module` report rows plus the inputs that
    /// matched nothing, aggregated from the engine budget's per-(pid, file)
    /// records. A declared operator choice, never a loss.
    pub(crate) fn excluded_snapshot(&self) -> (Vec<crate::render::ExcludedOut>, Vec<String>) {
        let (records, unused) = self.engine.budget_excluded_snapshot();
        crate::render::aggregate_excluded(records, &unused)
    }

    /// What the scans saw of the files the options name.
    pub(crate) fn module_sightings(&self) -> &crate::discovery::named_files::Sightings {
        self.engine.module_sightings()
    }

    /// The capture's `--module` inputs for evidence-time matching
    /// against mapped files.
    pub(crate) fn module_inputs(&self) -> &[std::path::PathBuf] {
        self.engine.module_inputs()
    }

    /// What to do about key tracking when no `--module` file was used;
    /// nothing before the first pass.
    pub(crate) fn module_next_step(&self) -> Option<String> {
        if self.passes() == 0 {
            return None;
        }
        self.engine.module_next_step()
    }

    /// The summary's lines for inputs no process used; nothing before the
    /// first pass, which proves nothing about them.
    pub(crate) fn module_summary_notes(&self, unmatched: &[String]) -> Vec<(String, String)> {
        if self.passes() == 0 {
            return Vec::new();
        }
        self.engine.module_summary_notes(unmatched)
    }

    /// One stderr line for each input no process was seen to use.
    pub(crate) fn module_waiting_lines(&self) -> Vec<String> {
        self.engine.module_waiting_lines()
    }

    /// Observe the actual engine tail attempts without adding counters or
    /// changing the publication path.
    #[cfg(test)]
    pub(crate) fn reference_engine_tail_stats(&self) -> (u64, u64) {
        self.engine.tail_stats()
    }

    /// Test read of the Engine's graph-input generation (§1.3).
    #[cfg(test)]
    #[allow(dead_code)] // Consumed by T14.
    pub(crate) fn graph_inputs_epoch_for_test(&self) -> u64 {
        self.engine.graph_inputs_epoch_for_test()
    }

    #[cfg(test)]
    pub(crate) fn scan_freshness_for_test(&self) -> BTreeSet<(u32, Option<u64>)> {
        self.engine
            .budget
            .pass_owner_ref()
            .cursor()
            .examined_for_test()
    }

    /// Snapshot of the pass-owned state the demand step must not
    /// touch: pass clock, priors, freshness inputs and
    /// accumulators. Demand admission owns only its queue, the
    /// caller record, the edge and the gaps it files; everything
    /// here reads identical before and after (T6). The binder
    /// fairness cursor is covered separately (T8); held native
    /// batches live in the capture, which the demand call site never
    /// receives.
    #[cfg(test)]
    pub(crate) fn pass_state_snapshot_for_test(&self) -> PassStateSnapshot {
        PassStateSnapshot {
            passes: self.scan_pass.number(),
            maps_prior: self.scan_pass.maps_prior.clone(),
            mapper_groups_prior: self.scan_pass.mapper_groups_prior.clone(),
            ever_enumerated: self.newcomers.ever_enumerated.clone(),
            post_pass_exec_newcomers: self
                .newcomers
                .post_pass_exec_newcomers
                .keys()
                .copied()
                .collect(),
            pending_exec_newcomers: self.newcomers.pending_exec_newcomers.clone(),
            short_lived_never_scanned: self.newcomers.short_lived_never_scanned,
            short_lived_untracked: self.newcomers.short_lived_untracked,
            last_scan_progress: self.cgroup_pass.last_scan_progress,
            scanned_owners: self.native_owners.scanned_owners.clone(),
            churned_owners: self.native_owners.churned_owners.clone(),
            completed_scan_pass: self.newcomers.completed_scan_pass,
            walk_incomplete_passes: self.cgroup_pass.walk_incomplete_passes,
            scan_freshness: self.scan_freshness_for_test(),
        }
    }

    #[cfg(test)]
    pub(crate) fn budget_stop_streaks_for_test(&self) -> BTreeMap<(u32, Option<u64>), u32> {
        self.engine
            .budget
            .pass_owner_ref()
            .cursor()
            .streaks_for_test()
    }

    // Test seam: production stages only through `scan_pass` (and, from
    // Task 6 C5, the native staging call).
    #[cfg(test)]
    pub(crate) fn registry_mut(&mut self) -> &mut CallerRegistry {
        &mut self.registry
    }

    /// Accepted semantic bindings (H3 Task 3): the tick window borrows
    /// from here; tests observe stable custody through it.
    #[cfg(test)]
    pub(crate) fn semantic_bindings(&self) -> &semantics::SemanticBindingSet {
        &self.semantic_bindings
    }

    /// The bindings one tick serves, from the fair cursor.
    pub(crate) fn semantic_bindings_for_tick(&mut self) -> &[semantics::SemanticCallerBinding] {
        self.semantic_bindings.bindings_for_tick()
    }

    /// Accepted semantic bindings so far.
    pub(crate) fn semantic_binding_count(&self) -> usize {
        self.semantic_bindings.len()
    }

    /// Test-only: direct access to the binding set.
    #[cfg(test)]
    pub(crate) fn semantic_bindings_mut(&mut self) -> &mut semantics::SemanticBindingSet {
        &mut self.semantic_bindings
    }

    /// Test seam: stage one provisional marker the way cgroup collection
    /// does, so the tail adjudicator's genuine arm fires without a full
    /// scoped pass.
    #[cfg(test)]
    pub(crate) fn reference_stage_adjudication(&mut self, caller: CallerId, pid: u32) {
        self.semantic_tail.adjudicate_later(caller, pid);
    }

    /// Test seam: retained proven-image count, bounded by live bindings.
    #[cfg(test)]
    pub(crate) fn proven_image_count(&self) -> usize {
        self.semantic_tail.proven_images.len()
    }

    /// Test seam: script the binder's current-binding clock so scripted
    /// horizons can cover scripted sightings.
    #[cfg(test)]
    pub(crate) fn set_semantic_binding_clock(&mut self, clock: fn() -> Option<u64>) {
        self.binder.set_current_binding_clock(clock);
    }

    /// The run's attach set (read side): presentation reports its
    /// endpoint budget and occupancy.
    pub(crate) fn attach_set(&self) -> &InventoryAttachSet {
        &self.attach_set
    }

    /// The run's engine scope, cloned for driver twins that must
    /// mirror the run's attach scope without running the constructor.
    #[cfg(test)]
    pub(crate) fn engine_scope_for_test(&self) -> Scope {
        self.engine.inputs.scope.clone()
    }

    /// The capture-owned handle table, shared: per-pass diagnostics
    /// render [`HandleTable::diagnostic_line`] through here.
    pub(crate) fn handle_table(&self) -> &crate::discovery::handle_table::HandleTable {
        self.engine.handle_table()
    }

    /// Applied Joint-mode feeds (diagnostics).
    pub(crate) fn joint_feeds(&self) -> usize {
        self.registry.joint_feeds()
    }

    /// Enable or disable the diagnostic settlement-latency
    /// histogram on the registry. Default off; the run path enables
    /// it from the diagnostic env toggle.
    pub(crate) fn set_diagnostic_settlement_latency(&mut self, on: bool) {
        self.registry.set_diagnostic_settlement_latency(on);
    }

    /// The cumulative settlement-latency summary, when enabled.
    pub(crate) fn settlement_latency_summary(
        &self,
    ) -> Option<crate::discovery::caller_registry::SettlementLatencySummary> {
        self.registry.settlement_latency_summary()
    }

    /// Latch the lane's journal linkage from its drain producers at
    /// machine init: the label reads `bootstrap_unavailable` instead
    /// of `journal_unavailable` on linked lanes before the first
    /// birth. The per-quantum birth-path latch stays as is.
    pub(crate) fn note_journal_linked(&mut self, linked: bool) {
        self.registry.note_journal_linked(linked);
    }

    /// The reason an edge no coverage note reached reads (`scan_only` by
    /// default; the native lane sets `not_attached`).
    pub(crate) fn set_uncovered_reason(&mut self, reason: UnknownReason) {
        self.registry.set_uncovered_reason(reason);
    }

    /// Queue reseed images for live Joint feeds after a voided
    /// collect. Returns how many images were queued.
    pub(crate) fn queue_reseed_for_joint_feeds(&mut self) -> usize {
        self.registry.queue_reseed_for_joint_feeds()
    }

    /// Queue reseed images for feeds waiting on a rebirth. Returns
    /// how many images were queued.
    pub(crate) fn queue_reseed_for_awaiting_feeds(&mut self) -> usize {
        self.registry.queue_reseed_for_awaiting_feeds()
    }

    /// Tick one quantum off every queued feed's stuck-degrade
    /// cooldown. Returns popped tick-queue entries.
    pub(crate) fn tick_reseed_cooldowns(&mut self) -> usize {
        self.registry.tick_reseed_cooldowns()
    }

    /// Borrow the canonical capture owner without changing its model or
    /// ledger. Collected refresh checks original raw custody through this
    /// same ledger while independently reserving provider storage.
    pub(crate) fn joint_capture(
        &self,
    ) -> &crate::semantics_objects::journal::joint_driver::JointCaptureOwner {
        &self.joint_capture
    }

    /// Borrow the canonical capture owner for raw custody and publication,
    /// preserving its model history and reservation ledger.
    #[cfg_attr(not(test), allow(dead_code))] // Staged collection port; ordinary Joint is inactive.
    pub(crate) fn joint_capture_mut(
        &mut self,
    ) -> &mut crate::semantics_objects::journal::joint_driver::JointCaptureOwner {
        &mut self.joint_capture
    }
}
