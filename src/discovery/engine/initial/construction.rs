//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/initial.rs

use super::*;

impl Engine {
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            return_probe_admission: None,
            plan: plan::build_from_reconciled_modules(&[]),
            pinned: PinnedObjects::empty(),
            discovery: render::DiscoveryEvidence::default(),
            slot_sizing: None,
            capture_facts: CaptureFacts::default(),
            views: Vec::new(),
            trace: TraceState {
                trace_seeds: BTreeMap::new(),
                trace_by_view: BTreeMap::new(),
                trace_owner: None,
                trace_active: None,
                trace_frame_deadline_ns: None,
                trace_terminal: None,
                trace_phase: TracePhase::Arming,
                trace_phase_visits: 0,
                trace_arm_cursor: None,
                trace_settle_cursor: None,
                trace_view_cursor: 0,
                trace_provider_views: BTreeMap::new(),
                trace_provider_cursor: None,
                trace_provider_turn: true,
                trace_needs_health: false,
                trace_health_seed: None,
            },
            modules: Vec::new(),
            manifests: Vec::new(),
            manifest_ordinals: Vec::new(),
            counters: DiscoveryCounters::default(),
            identity_mismatches: 0,
            scan_inputs: BTreeMap::new(),
            manifest_inputs: Vec::new(),
            prearm_input: None,
            handles: HandleState {
                handle_table: HandleTable::new(crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES),
                handles_deferred: BTreeMap::new(),
                handles_last_retry_delay_ns: None,
                handles_freed_frame_owed: false,
            },
            learn: LearnState {
                file_learner: None,
                learned_rx: None,
                learned_notes: BTreeMap::new(),
                learned_load_tally: BTreeMap::new(),
                learned_settled: BTreeSet::new(),
                learned_waited: BTreeMap::new(),
                learned_pin_retries: BTreeMap::new(),
                learned_finalize: false,
                pending_learned: Vec::new(),
                run_learned_modules: Vec::new(),
                run_learned_alias_refused: 0,
                learned_staged_files: 0,
                learned_event_loss: 0,
                learned_cap_skipped: 0,
                learned_proof_gaps: 0,
                owned_learned_staged: BTreeSet::new(),
                #[cfg(test)]
                owned_learn_file_probes_for_test: 0,
                #[cfg(test)]
                owned_learn_stage_attempts_for_test: 0,
                owned_learn_cursor: 0,
                owned_learn_deferred: VecDeque::new(),
                #[cfg(test)]
                owned_learn_naming_for_test: 0,
                #[cfg(test)]
                fail_learned_stage_clone_for_test: false,
                #[cfg(test)]
                fail_learned_stage_stat_for_test: false,
                merge_tables_dropped: 0,
                learned_frame_owed: false,
                learned_unapplied: false,
                learned_close_expected: false,
                #[cfg(test)]
                learned_unlink_before_pin_for_test: None,
            },
            carried: CarriedState {
                #[cfg(test)]
                carried_drop_computations_for_test: 0,
                #[cfg(test)]
                carried_drop_cache_hits_for_test: 0,
                #[cfg(test)]
                carrier_pins_reclaimed_for_test: 0,
                carrier_reclaim_pending: BTreeSet::new(),
                last_selection_deferred_any: false,
                last_scope_walk_complete: true,
                carried_drop_cache: None,
            },
            publish: PublishState {
                #[cfg(test)]
                held_refresh_skipped_for_test: 0,
                plan_rebuild_stable: false,
                counter_snapshot: CounterSnapshot::default(),
                facts_revision: 1,
                published_facts_revision: 0,
                loader_plan_cache: None,
                tail_publishes: 0,
                tail_skips: 0,
                #[cfg(test)]
                fail_next_live_candidate_for_test: false,
                #[cfg(test)]
                fail_next_live_candidate_reason_for_test: None,
            },
            owned_watch: OwnedWatchState {
                #[cfg(test)]
                owned_learn_proofs_built_for_test: 0,
                owned_watch_unproven: BTreeMap::new(),
                owned_incomplete_scans: BTreeMap::new(),
                owned_table_gap_scans: BTreeMap::new(),
                owned_watch_seen: BTreeMap::new(),
                owned_watch_last_ns: None,
                owned_watch_cursor: None,
                owned_watch_run_budget_ns: OWNED_WATCH_RUN_BUDGET_NS,
                owned_watch_cheap_scan_bytes: OWNED_WATCH_CHEAP_SCAN_BYTES,
            },
            merge_live_tables_dropped: 0,
            tick: TickState {
                inventory_tick_serial: 0,
                child_priority_spared: BTreeSet::new(),
                #[cfg(test)]
                disable_empty_tick_fast_path_for_test: false,
                #[cfg(test)]
                latch_pinned_changed_between_builds_for_test: false,
                in_refresh_tick: false,
                quantum_deferred_views: Vec::new(),
                quantum_deferral_unsettled: false,
                quantum_deferral_records: Vec::new(),
                #[cfg(test)]
                skip_tick_arm_for_test: false,
            },
            member_stops: member_stop::MemberStopState::default(),
            prearm_watch: EnginePrearmState {
                prearm: crate::prearm_module::PrearmState::empty(),
                prearm_witness: None,
                prearm_witness_live: None,
            },
            cgroup: EngineCgroupState {
                base_counters: DiscoveryCounters::default(),
                pid_descendant_gaps: 0,
                pid_descendant_gaps_admitted: 0,
                admitted_cgroup_views: BTreeMap::new(),
                admitted_cgroup_pid_counts: BTreeMap::new(),
            },
            noise_totals: DiscoveryNoiseAggregator::default(),
            budget: CaptureWorkBudget::default(),
            inventory: None,
            view_ids: ViewNumbers {
                next_view_id: 0,
                retired_view_ids: Vec::new(),
                held_view_ids: BTreeSet::new(),
                named_view_ids: BTreeSet::new(),
            },
            turnover: TurnoverState {
                max_scan_pids: MAX_SCAN_PIDS,
                polling_rescans_queued: 0,
                polled_pids: BTreeSet::new(),
                exploratory_dirty: BTreeSet::new(),
                deep_scans: 0,
                deep_scan_selection: None,
                exploratory_evictions: 0,
                probationary_completions: 0,
            },
            loader_registry: LoaderRegistry::default(),
            owned_initial_exec: None,
            owned_run_pid: None,
            terminal: TerminalState {
                terminal_batch: None,
                terminal_journal: None,
                terminal_capacity_backlog: 0,
            },
            pending_discovery_records: Vec::new(),
            graph: GraphState {
                collected_finish_actions: None,
                collected_finish_assessment_after: None,
                collected_assessment_lap: AssessmentLap::default(),
                graph_inputs_epoch: 0,
                collected_graph_requested: false,
                collected_graph: None,
                collected_graph_pool: SemanticResourcePool::with_limit(COLLECTED_GRAPH_POOL_BYTES),
                graph_backing: None,
                retired_files: None,
                collected_graph_refusal: None,
                collected_graph_reclaim_forgotten: 0,
                #[cfg(test)]
                collected_graphs_created: 0,
                #[cfg(test)]
                collected_intake_intents: 0,
                #[cfg(test)]
                graph_authority_visits: 0,
                #[cfg(test)]
                collected_test_pool: SemanticResourcePool::with_limit(COLLECTED_GRAPH_POOL_BYTES),
                #[cfg(test)]
                collected_test_transport_pending: false,
            },
            mount_park_reserver: None,
            counter_pool: SemanticResourcePool::with_limit(COUNTER_POOL_BYTES),
            #[cfg(test)]
            counter_cpus_override: None,
            #[cfg(test)]
            disable_publish_deferral_for_test: false,
            #[cfg(test)]
            candidate_reuse_for_test: None,
            apply_knobs: ApplyTestKnobs {
                #[cfg(test)]
                restage_deferral_between_builds_for_test: None,
                #[cfg(test)]
                fail_next_apply_for_test: false,
                #[cfg(test)]
                fail_next_apply_reason_for_test: None,
                #[cfg(test)]
                capture_candidates_for_test: false,
                #[cfg(test)]
                captured_candidates_for_test: Vec::new(),
                #[cfg(test)]
                inventory_candidate_calls_for_test: 0,
                #[cfg(test)]
                fail_inventory_candidate_call_for_test: None,
                #[cfg(test)]
                fail_candidate_with_pid_for_test: None,
                #[cfg(test)]
                fail_candidate_with_pid_after_bind_for_test: None,
                #[cfg(test)]
                fail_full_candidate_rebuild_for_test: false,
            },
            pause_owned_batch: false,
            pressure: PressureState {
                pressure_service_active: false,
                pressure_selected: None,
                pressure_protection: PressureProtection::default(),
                pressure_episode: None,
                pressure_rotation_pending: false,
                pressure_service_passes: 0,
                pressure_attempts: 0,
            },
            frame: FrameState {
                frame_fresh_blocked: false,
                discovery_held_high_water: 0,
                held_records: BTreeSet::new(),
                frame_work_budget_ns: if cfg!(test) {
                    u64::MAX
                } else {
                    LIVE_FRAME_WORK_BUDGET_NS
                },
                frame_deadline_ns: None,
                frame_deferred: false,
                frame_deferrals: 0,
                deferred_live_frames: 0,
                starvation_ticks: 0,
                starvation_tick_active: false,
                produced: ProducedSnapshot::default(),
                ring_consumed: crate::ring_accounting::RingConsumed::default(),
                ring_positions: crate::ring_accounting::RingPositions::default(),
            },
            leader_exit: LeaderExitState {
                immediate_exec_recovery_frame: false,
                pending_leader_exit_views: BTreeSet::new(),
                pending_leader_exit_order: BTreeMap::new(),
                counted_leader_exit_views: BTreeSet::new(),
                leader_exit_hook_ns: BTreeMap::new(),
                group_last_record_ns: BTreeMap::new(),
                exited_removed_leader_exit_views: BTreeMap::new(),
                released_leader_exit_proofs: Vec::new(),
                static_probes_process_wide: None,
                unmatched_leader_exit_events: BTreeSet::new(),
                consumed_leader_exit_events: BTreeSet::new(),
                cgroup_ingress_overflow: false,
                all_leader_exit_events: BTreeSet::new(),
                exit_order_overflow: false,
                exit_map: ExitMappingState::default(),
                task_uprobe_link_losses: 0,
            },
            retire: RetireState {
                pending_global_retirement: None,
                revival_observed_detached: BTreeSet::new(),
                revival_finalized: BTreeSet::new(),
                withheld_revivable: BTreeMap::new(),
                global_retirement_frame_owed: false,
                pending_rejected_keys: BTreeSet::new(),
                pending_superseded_keys: BTreeSet::new(),
                pending_retirements: BTreeSet::new(),
                retirement_intents: PendingViewRetirements::new(),
                ready_expected_removals: BTreeSet::new(),
                ended_pid_retirement: None,
                ended_loader_origins: VecDeque::new(),
                coverage_retire: Default::default(),
                exit_proven_views: BTreeSet::new(),
                #[cfg(test)]
                final_exit_views_for_test: BTreeSet::new(),
                #[cfg(test)]
                last_retirement_caller_line_for_test: None,
                #[cfg(test)]
                names_inspected: Cell::new(0),
            },
            loader: LoaderState {
                paused_loader_views: BTreeSet::new(),
                unpaused_loader_views: BTreeSet::new(),
                loader_records_accepted: 0,
                loader_benign_hits: 0,
                exit_ended_truncations: 0,
                exit_ended_by_route: [0, 0, 0],
                pending_loader_scans: BTreeMap::new(),
                pending_loader_arm_scans: BTreeSet::new(),
                loader_arms: 0,
                initial_arming_pending: false,
                #[cfg(test)]
                loader_memory_scan_attempts: 0,
                #[cfg(test)]
                fail_next_loader_memory_scan: false,
                #[cfg(test)]
                loader_arm_scan_after_scan: None,
                #[cfg(test)]
                loader_arm_scan_teardown_remaining_for_test: None,
                #[cfg(test)]
                loader_record_scan_after_scan: None,
                #[cfg(test)]
                kill_pid_before_loader_scan_for_test: None,
                #[cfg(test)]
                inject_loader_scan_counters_for_test: None,
                #[cfg(test)]
                fail_loader_scan_result_for_test: false,
                #[cfg(test)]
                fail_loader_scan_result_reason_for_test: None,
                #[cfg(test)]
                kill_pid_between_revalidate_and_repin_for_test: None,
                #[cfg(test)]
                loader_record_scan_teardown_remaining_for_test: None,
                #[cfg(test)]
                loader_force_record_scan_incomplete: false,
                #[cfg(test)]
                fail_next_loader_arm_authority: false,
                #[cfg(test)]
                fail_next_loader_arm_authority_reason_for_test: None,
                #[cfg(test)]
                fail_authority_pins_for_test: false,
                #[cfg(test)]
                fail_authority_snapshot_for_test: false,
                #[cfg(test)]
                authority_entered_for_test: None,
                #[cfg(test)]
                pin_probe_script: RefCell::new(VecDeque::new()),
                #[cfg(test)]
                fail_next_loader_locate_for_test: false,
                #[cfg(test)]
                fail_next_loader_locate_reason_for_test: None,
                #[cfg(test)]
                inject_loader_pin_skip_for_test: None,
                #[cfg(test)]
                lose_generation_after_arm_for_test: false,
            },
            // Ordinary tests exercise discovery semantics, not wall-clock
            // bounds, on loaded CI hosts; the H-1 tests opt in explicitly.
            cancel_flag: None,
            teardown_deferral: TeardownDeferralBudget::new(),
            scope: Scope::Pid(std::process::id()),
            hooks: HookRegistry::builtin(),
            module_hints: Vec::new(),
            module_only: Vec::new(),
            malformed_discovery: 0,
            refresh_queue: RefreshQueue::new(),
            scheduler: DiscoveryScheduler::new(),
            timings: CausalTimings::default(),
            physical_gap: crate::attach::PhysicalGapSummary::default(),
            continuity_deferred: false,
            stage_timings: crate::timing::StageTimings::new(),
            newcomer: NewcomerState {
                newcomer_first_seen: BTreeMap::new(),
                newcomer_counted: BTreeMap::new(),
                newcomer_gap_pids: BTreeSet::new(),
                newcomer_gap_overflow: false,
                scope_listed_since: BTreeMap::new(),
                last_scope_walk: None,
                known_kernel_threads: BTreeMap::new(),
                departed_kernel_threads: BTreeSet::new(),
                newcomer_ages: crate::timing::NewcomerStats::new(),
                inventory_passes: 0,
                dropped_pass_gaps: BTreeMap::new(),
                dropped_pass_gap: None,
                held_back: BTreeMap::new(),
                held_back_total: 0,
                force_full_candidate: false,
                consecutive_dropped_passes: 0,
                #[cfg(test)]
                isolation_trial_budget_for_test: None,
            },
            proc_root: PathBuf::from("/proc"),
            pid_class: PidClassCache {
                pid_class_cache: BTreeMap::new(),
                pid_cache_hits: 0,
                pid_cache_misses: 0,
            },
            // A fresh engine owes its first tail publication: the revision
            // starts dirty so the first batch tail publishes unconditionally,
            // exactly like the un-gated tail it replaces.
            discovery_truncated: 0,
            getter: GetterState {
                loader_context_gap_views: Vec::new(),
                loader_context_gap_unsettled: BTreeSet::new(),
                view_getter_contexts: BTreeMap::new(),
                next_view_getter_context: 0,
                orphaned_getter_contexts: Vec::new(),
                getter_sites_settled: BTreeSet::new(),
                getter_loader_views: BTreeSet::new(),
                startup_views: BTreeSet::new(),
                getter_unreturned: BTreeSet::new(),
                getter_pass_owed: BTreeSet::new(),
                loader_contexts: BTreeMap::new(),
                #[cfg(test)]
                stamp_units_spent_for_test: 0,
                #[cfg(test)]
                stamp_stride_for_test: None,
                startup_arms_attempted: BTreeSet::new(),
            },
            expected_exit: ExpectedExitState {
                expected_target_exit_pending: None,
                expected_target_exit: false,
                expected_target_exit_since: None,
                expected_target_exit_blocked: None,
                expected_target_exit_tripped: false,
            },
            exec_rearm_views: BTreeMap::new(),
            run_tree_handed_back: 0,
            multi_rebuild_gaps: 0,
            extensive: elf_needed::ExtensiveState::new(),
            extensive_owned: None,
            selection: SelectionState {
                next_selection_binding_id: Some(1),
                selection_bindings: BTreeMap::new(),
                selection_claims: BTreeMap::new(),
                selection_tables: BTreeMap::new(),
                broad_admit: false,
                counter_hint: false,
            },
            attach_debt: AttachDebtState {
                closed_skip_debt: BTreeMap::new(),
            },
            resume_arm: ResumeArmLedger {
                resume_arms: ResumeArmState::default(),
                #[cfg(test)]
                lose_frame_after_arm_for_test: false,
                #[cfg(test)]
                fail_stride_arm_for_test: false,
            },
            #[cfg(test)]
            view_log: Vec::new(),
            #[cfg(test)]
            arm_outcomes: Vec::new(),
            #[cfg(test)]
            initial_arming_window_ms_for_test: None,
            taps: ExitTapState {
                exit_taps: VecDeque::new(),
                exit_tap_overflow: 0,
                exit_taps_enabled: true,
            },
        }
    }

    pub(in crate::discovery::engine) fn finish_start_capture_attempt<T>(
        &mut self,
        snapshot: StartPublicationSnapshot,
        result: Result<T>,
    ) -> Result<T> {
        match result {
            Ok(value) => {
                self.capture_facts.commit_stage()?;
                self.project_capture_facts();
                self.publish.published_facts_revision = self.publish.facts_revision;
                Ok(value)
            }
            Err(error) => {
                self.capture_facts.rollback_stage();
                self.restore_start_publication(snapshot);
                self.owned_initial_exec = None;
                self.settle_all_pending_loader_scans(
                    "a deferred loader memory scan was unresolved when capture start was cancelled",
                );
                record_object_skips(
                    &mut self.plan,
                    &self.counters.object_skips,
                    &mut self.capture_facts.visible_history_mut().scan_gap_tombstones,
                );
                Err(error)
            }
        }
    }

    /// Performs the existing one-shot initial discovery pass.
    pub fn discover(
        args: &CaptureArgs,
        scope: &Scope,
        named_view: Option<ProcessView>,
    ) -> Result<Self> {
        discover_plan(args, scope, named_view, None)
    }

    /// [`Self::discover`] with the operator stop flag: teardown waits break
    /// early when it is set, so Ctrl-C during a busy-host discovery pass
    /// does not wait out the deferral budget.
    pub fn discover_with_cancel(
        args: &CaptureArgs,
        scope: &Scope,
        named_view: Option<ProcessView>,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<Self> {
        discover_plan(args, scope, named_view, Some(cancel))
    }
}
