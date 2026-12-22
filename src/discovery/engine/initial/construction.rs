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
            trace: TraceState::empty(),
            modules: Vec::new(),
            manifests: Vec::new(),
            manifest_ordinals: Vec::new(),
            counters: DiscoveryCounters::default(),
            identity_mismatches: 0,
            scan_inputs: BTreeMap::new(),
            manifest_inputs: Vec::new(),
            prearm_input: None,
            handles: HandleState::empty(),
            learn: LearnState::empty(),
            carried: CarriedState::empty(),
            publish: PublishState::empty(),
            owned_watch: OwnedWatchState::empty(),
            merge_live_tables_dropped: 0,
            tick: TickState::empty(),
            member_stops: member_stop::MemberStopState::default(),
            prearm_watch: EnginePrearmState::empty(),
            cgroup: EngineCgroupState::empty(),
            noise_totals: DiscoveryNoiseAggregator::default(),
            budget: CaptureWorkBudget::default(),
            inventory: None,
            view_ids: ViewNumbers::empty(),
            turnover: TurnoverState::empty(),
            loader_registry: LoaderRegistry::default(),
            owned_initial_exec: None,
            owned_run_pid: None,
            terminal: TerminalState::empty(),
            pending_discovery_records: Vec::new(),
            graph: GraphState::empty(),
            mount_park_reserver: None,
            counter_pool: SemanticResourcePool::with_limit(COUNTER_POOL_BYTES),
            #[cfg(test)]
            counter_cpus_override: None,
            #[cfg(test)]
            disable_publish_deferral_for_test: false,
            #[cfg(test)]
            candidate_reuse_for_test: None,
            #[cfg(test)]
            apply_knobs: ApplyTestKnobs::empty(),
            pause_owned_batch: false,
            pressure: PressureState::empty(),
            frame: FrameState::empty(),
            leader_exit: LeaderExitState::empty(),
            retire: RetireState::empty(),
            loader: LoaderState::empty(),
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
            newcomer: NewcomerState::empty(),
            proc_root: PathBuf::from("/proc"),
            pid_class: PidClassCache::empty(),
            // A fresh engine owes its first tail publication: the revision
            // starts dirty so the first batch tail publishes unconditionally,
            // exactly like the un-gated tail it replaces.
            discovery_truncated: 0,
            getter: GetterState::empty(),
            expected_exit: ExpectedExitState::empty(),
            exec_rearm_views: BTreeMap::new(),
            run_tree_handed_back: 0,
            multi_rebuild_gaps: 0,
            extensive: elf_needed::ExtensiveState::new(),
            extensive_owned: None,
            selection: SelectionState::empty(),
            attach_debt: AttachDebtState::empty(),
            resume_arm: ResumeArmLedger::empty(),
            #[cfg(test)]
            view_log: Vec::new(),
            #[cfg(test)]
            arm_outcomes: Vec::new(),
            #[cfg(test)]
            initial_arming_window_ms_for_test: None,
            taps: ExitTapState::empty(),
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
                self.publish.mark_published();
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
