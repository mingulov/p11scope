//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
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
            collected_finish_progressed: false,
            promotion_finish: false,
            promotion_records_discarded: 0,
            memory_cadence: crate::memory_counters::MemoryCadence::new(),
            // Gated on diagnostics (Minor 1): the default path pays no
            // `/proc/self/status` read at construction.
            memory_baseline_rss_kb: crate::memory_counters::baseline_rss_if_diagnostics(
                crate::run::capture_diagnostics_on(),
            ),
            seal_diagnosis: semantics::SealDiagnosis::default(),
            audit_voids_disclosed: [0; 7],
            retained_decoder_malformed: None,
            #[cfg(test)]
            engine_collected_finish_calls: 0,
            #[cfg(test)]
            joint_watchdog_notes: 0,
            #[cfg(test)]
            test_force_prepare_refusal: None,
            joint_first_overload: false,
            semantic_inputs: semantics::SemanticInputs::new(Vec::new()),
            scan_mint_requested: false,
            scan_mint_sources: None,
            scan_mint_fresh: false,
            scan_mint_admission: None,
            scan_mint_missing: BTreeSet::new(),
            count_manifests: Vec::new(),
            key_operations_requested: false,
            key_sizes_requested: false,
            provider_info_requested: false,
            prearm: None,
            prearm_prior: (0, 0),
            prearm_state: crate::prearm_module::PrearmState::empty(),
            prearm_scope_start_ns: None,
            prearm_endpoints: BTreeMap::new(),
            setup_endpoints: BTreeSet::new(),
            prearm_stop: None,
            adapter,
            registry,
            admission: admission::Admission::default(),
            attach_set: InventoryAttachSet::new(endpoint_budget),
            info_join: crate::inventory_provider_info::InfoJoin::new(),
            last_pass_decisions: DecisionLog::default(),
            pending_targets: TargetDelta::default(),
            info_revoked: BTreeSet::new(),
            info_attribution_probes: 0,
            info_evidence_totals: [0; 6],
            info_fold_deferred_disclosed: false,
            info_last_cut: None,
            info_observed_any: false,
            info_cut_disclosed: false,
            info_last_cut_terminal: false,
            terminal_phase_entered: false,
            info_stop_evidence_rows: 0,
            capture: None,
            deferral_folds: BTreeMap::new(),
            folded_deferral_ids: BTreeSet::new(),
            stop_backlog_pending: Vec::new(),
            stop_reprojection: BTreeMap::new(),
            binder: NativeBinder::new(BinderLimits::default()),
            semantic_bindings: semantics::SemanticBindingSet::new(),
            semantic_finalizer: None,
            joint_capture,
            joint_publication: None,
            joint_subject_marks: 0,
            joint_subject_audits: 0,
            joint_subject_refusals_before_rearm: 0,
            joint_subject_refusals_after_rearm: 0,
            joint_first_rearm_seen: false,
            joint_birth_funnel: semantics::JointBirthFunnel::default(),
            joint_births_installed: 0,
            birth_decline_streak: HashMap::new(),
            births_reoffer_queue: VecDeque::new(),
            #[cfg(test)]
            last_births_tail: None,
            joint_loss_window: semantics::JointLossWindow::default(),
            #[cfg(test)]
            refuse_joint_finish_publication_once: false,
            caller_metadata: None,
            refused_semantic_domains: HashSet::new(),
            pending_adjudication: BTreeMap::new(),
            tail_uncertain: BTreeSet::new(),
            complete_scanned: BTreeSet::new(),
            proven_images: HashMap::new(),
            exec_exe: HashMap::new(),
            exec_exe_cap: DEFAULT_MAX_EXEC_EXE_STASH,
            exec_exe_shed: 0,
            exec_pruned: HashMap::new(),
            exec_pruned_cap: MAX_PRUNED_EXEC_TOMBSTONES,
            exec_pruned_overflow: 0,
            exec_loss_domains: HashSet::new(),
            exe_resolver: ExeResolver::new(),
            exe_probe_cache: HashMap::new(),
            timens_boottime_ok: None,
            pair_counts: HashMap::new(),
            pair_targets: HashMap::new(),
            pair_dropped_tombstones: HashMap::new(),
            pair_drain_cursor: None,
            pair_folded: HashMap::new(),
            pair_fold_lost: HashSet::new(),
            pair_fold_lost_overflow: HashSet::new(),
            pair_fold_lost_poisoned: HashSet::new(),
            pair_fold_memory_overflow: 0,
            pair_evict_cursor: None,
            pair_fold_evict_cursor: None,
            pair_dropped_totals: HashMap::new(),
            pair_prune_overflow: 0,
            pair_prune_cap: MAX_PRUNED_PAIR_TOMBSTONES,
            pending_ids: HashMap::new(),
            placement_generations: HashMap::new(),
            count_ownership: CountOwnership::new(registry_limits),
            recoveries: HashMap::new(),
            recovery_order: Vec::new(),
            recovery_cursor: 0,
            #[cfg(test)]
            fold_pair_target_visits: 0,
            #[cfg(test)]
            fold_pair_recovery_visits: 0,
            #[cfg(test)]
            recovery_order_search_visits: 0,
            #[cfg(test)]
            fold_edge_commit_visits: 0,
            #[cfg(test)]
            fold_instance_commit_visits: 0,
            #[cfg(test)]
            fold_pair_drop_visits: 0,
            #[cfg(test)]
            fold_pair_settle_visits: 0,
            #[cfg(test)]
            fold_commit_identity_inserts: 0,
            #[cfg(test)]
            fold_identity_insert_marks: Vec::new(),
            #[cfg(test)]
            fold_edge_sizing_visits: std::cell::Cell::new(0),
            #[cfg(test)]
            fold_summary_sizing_visits: std::cell::Cell::new(0),
            #[cfg(test)]
            fold_identity_unpaced_writes: std::cell::Cell::new(0),
            #[cfg(test)]
            forwarding_match_visits: std::cell::Cell::new(0),
            next_pending_id: 0,
            owners: BTreeMap::new(),
            pending_owners: BTreeMap::new(),
            rendered_callers: BTreeSet::new(),
            pending_close_queue: Vec::new(),
            pass_reclaim: crate::inventory::PassReclaim::new(),
            retired_caller_rows: 0,
            retired_with_calls: 0,
            pending_successors: BTreeMap::new(),
            leader_link_loss_noted: BTreeSet::new(),
            leader_exit_witness: HashMap::new(),
            holder_pool: HolderScanBudget::new(),
            deferred_hooks: DeferredExitHooks::new(),
            pending_leader_exits: BTreeMap::new(),
            leader_exit_cursor: None,
            exit_clocks_comparable: exit_clocks_comparable(),
            exit_clock_gap_noted: false,
            identity_unavailable_refused: 0,
            identity_budget_exhausted: false,
            staged_retirements: BTreeSet::new(),
            stopped: false,
            stop_source: None,
            post_pass_exec_newcomers: BTreeSet::new(),
            maps_prior: BTreeMap::new(),
            mapper_groups_prior: BTreeMap::new(),
            ever_enumerated: BTreeSet::new(),
            stop_diff_done: false,
            pending_exec_newcomers: BTreeMap::new(),
            short_lived_never_scanned: 0,
            short_lived_untracked: 0,
            completed_scan_pass: false,
            cgroup_fence: CgroupFence::default(),
            pending_cgroup: None,
            completed_cgroup: None,
            cgroup_file_facts: crate::discovery::scan::RetainedFileFacts::default(),
            history_refusals: 0,
            walk_incomplete_passes: 0,
            last_scan_progress: None,
            scanned_owners: BTreeSet::new(),
            churned_owners: BTreeSet::new(),
            next_window: 0,
            passes: 0,
            authority_gap_recorded: false,
            lifecycle_high_water_bytes: None,
            diagnostics: None,
            diagnostic_health: None,
            diagnostic_refresh_loss: false,
            diagnostic_native_unavailable: false,
            capture_failed: false,
            attach_ticks: None,
        })
    }

    pub(crate) fn set_manifests(&mut self, manifests: Vec<PathBuf>) {
        self.count_manifests = manifests.clone();
        // A replaced input set returns its unfiled share first, so
        // repeated setters never strand reservation rows.
        let old = self.semantic_inputs.take_reserved_rows();
        self.engine.handle_table_mut().release_rows(old);
        // Count the trusted reservation rows (manifests parsed without
        // views, no opens) and hold them aside for the memoized load,
        // which releases its share when it files.
        let reserved = count_trusted_reservation_rows(&manifests, &[])
            .min(self.engine.handle_table_mut().cap());
        self.engine.handle_table_mut().reserve_rows(reserved);
        self.semantic_inputs = semantics::SemanticInputs::new(manifests);
        self.semantic_inputs.set_reserved_rows(reserved);
        // A fresh input set keeps the retained pre-arm charge whatever the
        // setter order is.
        let (objects, bytes) = self.prearm_prior;
        self.semantic_inputs.set_prearm_prior(objects, bytes);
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
        let (records, excludes) = self.engine.budget_excluded_snapshot();
        crate::render::aggregate_excluded(records, excludes)
    }

    /// Set the capture's `--forwarding-module` inputs after construction
    /// (a setter, not a constructor parameter, so the 78 existing
    /// construction sites keep their shape). Read once at presentation
    /// build to mark declared layers; unlike excludes it filters nothing.
    pub(crate) fn set_forwarding(&mut self, forwarding: Vec<std::path::PathBuf>) {
        self.engine.set_forwarding(forwarding);
    }

    /// The capture's `--forwarding-module` inputs for evidence-time
    /// matching against mapped files.
    pub(crate) fn forwarding_inputs(&self) -> &[std::path::PathBuf] {
        self.engine.forwarding_inputs()
    }

    /// The capture's `--module` inputs for evidence-time matching
    /// against mapped files.
    pub(crate) fn module_inputs(&self) -> &[std::path::PathBuf] {
        self.engine.module_inputs()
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
            passes: self.passes,
            maps_prior: self.maps_prior.clone(),
            mapper_groups_prior: self.mapper_groups_prior.clone(),
            ever_enumerated: self.ever_enumerated.clone(),
            post_pass_exec_newcomers: self.post_pass_exec_newcomers.clone(),
            pending_exec_newcomers: self.pending_exec_newcomers.clone(),
            short_lived_never_scanned: self.short_lived_never_scanned,
            short_lived_untracked: self.short_lived_untracked,
            last_scan_progress: self.last_scan_progress,
            scanned_owners: self.scanned_owners.clone(),
            churned_owners: self.churned_owners.clone(),
            completed_scan_pass: self.completed_scan_pass,
            walk_incomplete_passes: self.walk_incomplete_passes,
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

    /// Mutable binding-set access for the tick window and tests.
    pub(crate) fn semantic_bindings_mut(&mut self) -> &mut semantics::SemanticBindingSet {
        &mut self.semantic_bindings
    }

    /// Test seam: stage one provisional marker the way cgroup collection
    /// does, so the tail adjudicator's genuine arm fires without a full
    /// scoped pass.
    #[cfg(test)]
    pub(crate) fn reference_stage_adjudication(&mut self, caller: CallerId, pid: u32) {
        self.pending_adjudication.insert(caller, pid);
    }

    /// Test seam: retained proven-image count, bounded by live bindings.
    #[cfg(test)]
    pub(crate) fn proven_image_count(&self) -> usize {
        self.proven_images.len()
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
        self.engine.scope.clone()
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
