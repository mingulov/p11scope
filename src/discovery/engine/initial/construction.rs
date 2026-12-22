//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/initial.rs

use super::*;

impl Engine {
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            trace: TraceState::empty(),
            handles: HandleState::empty(),
            learn: LearnState::empty(),
            carried: CarriedState::empty(),
            publish: PublishState::empty(),
            owned_watch: OwnedWatchState::empty(),
            tick: TickState::empty(),
            member_stops: member_stop::MemberStopState::default(),
            prearm_watch: EnginePrearmState::empty(),
            cgroup: EngineCgroupState::empty(),
            budget: CaptureWorkBudget::default(),
            inventory: None,
            view_table: ViewTable::empty(),
            turnover: TurnoverState::empty(),
            loader_registry: LoaderRegistry::default(),
            terminal: TerminalState::empty(),
            graph: GraphState::empty(),
            #[cfg(test)]
            apply_knobs: ApplyTestKnobs::empty(),
            pressure: PressureState::empty(),
            frame: FrameState::empty(),
            leader_exit: LeaderExitState::empty(),
            retire: RetireState::empty(),
            loader: LoaderState::empty(),
            teardown_deferral: TeardownDeferralBudget::new(),
            refresh_queue: RefreshQueue::new(),
            scheduler: DiscoveryScheduler::new(),
            timings: CausalTimings::default(),
            stage_timings: crate::timing::StageTimings::new(),
            newcomer: NewcomerState::empty(),
            pid_class: PidClassCache::empty(),
            getter: GetterState::empty(),
            expected_exit: ExpectedExitState::empty(),
            extensive: elf_needed::ExtensiveState::new(),
            selection: SelectionState::empty(),
            attach_debt: AttachDebtState::empty(),
            resume_arm: ResumeArmLedger::empty(),
            taps: ExitTapState::empty(),
            inputs: CaptureInputs::empty(),
            intake: DiscoveryIntake::empty(),
            owned_run: OwnedRunState::empty(),
            losses: LossTallies::empty(),
        }
    }

    pub(in crate::discovery::engine) fn finish_start_capture_attempt<T>(
        &mut self,
        snapshot: StartPublicationSnapshot,
        result: Result<T>,
    ) -> Result<T> {
        match result {
            Ok(value) => {
                self.publish.capture_facts.commit_stage()?;
                self.project_capture_facts();
                self.publish.mark_published();
                Ok(value)
            }
            Err(error) => {
                self.publish.capture_facts.rollback_stage();
                self.restore_start_publication(snapshot);
                self.owned_run.owned_initial_exec = None;
                self.settle_all_pending_loader_scans(
                    "a deferred loader memory scan was unresolved when capture start was cancelled",
                );
                record_object_skips(
                    &mut self.publish.plan,
                    &self.publish.counters.object_skips,
                    &mut self
                        .publish
                        .capture_facts
                        .visible_history_mut()
                        .scan_gap_tombstones,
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
