//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine.rs

use super::*;

pub(super) use self::broad_pool::*;
pub(super) use self::elf_facts::*;
pub(super) use self::loader_arm::*;

mod broad_pool;
mod elf_facts;
pub(super) mod loader_arm;
mod loader_plan;
mod loader_records;
mod pending_loader;
#[cfg(test)]
mod pin_probe;
mod retained_scan;
#[cfg(test)]
pub(crate) use pin_probe::PinProbeAnswer;

/// Whose turn it is when looks and the inventory tick want the same frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::discovery::engine) enum LookTurn {
    Free,
    /// Looks took more than their share of this frame.
    Spent,
    /// This frame made no looks, so its tick has all of it.
    Ticks,
    /// The capture ends: no tick follows that would wait behind the looks.
    Last,
}

/// How long the looks that are still owed may take when a capture ends.
const LAST_LOOKS_NS: u64 = 1_000_000_000;

owned_state! {
    pub(in crate::discovery::engine) struct LoaderState {
        /// Views with at least one loader hit held by a pause stop, and views
        /// where a loader hit, export return, deferred scan or static attach
        /// happened while the child ran. A bound loader context is
        /// pause-protected only in the first set and not in the second.
        paused_loader_views: BTreeSet<ProcessViewId>,
        unpaused_loader_views: BTreeSet<ProcessViewId>,
        loader_records_accepted: u64,
        /// Loader hits whose records resolved benignly (accepted, scan
        /// complete, no new provider, no suspicious close) or under pause
        /// proof. At most one per accepted record scan, so never above
        /// `counter_snapshot.loader_hits` by construction; the checker
        /// refuses the report when it is.
        loader_benign_hits: u64,
        /// Loader scans and loader rejects settled at a proven process
        /// exit (a subset of `discovery_truncated`). K0's
        /// truncation-growth rule subtracts this from the total, so a
        /// short child that exits before its provider load is processed
        /// leaves no voiding growth. In cgroup and system scopes a scope
        /// departure settles here too, but K0 refuses those scopes by
        /// name, so no consumer reads it there.
        exit_ended_truncations: u64,
        /// The exit-only total above, split by route for the K0 debug
        /// line: [deferred-scan ends (fallback, RT_ADD settle, retirement
        /// sweep), loader rejects (missing-mapping, no-retained-view),
        /// zero-state ends]. The buckets always sum to the total.
        exit_ended_by_route: [u64; 3],
        /// Deferred loader memory scans: the hook timestamp plus the deferring
        /// announcement (RT_ADD or RT_DELETE), so the resolving scan can tell
        /// a close completing from an open completing.
        pending_loader_scans: BTreeMap<PendingLoaderScanKey, (u64, u32)>,
        /// One noncausal catch-up owed by each newly armed live PID context.
        /// Context retirement bounds and prunes this independently of RT_ADD work.
        pending_loader_arm_scans: BTreeSet<PendingLoaderScanKey>,
        /// Whether the next frame may make looks.
        look_turn: LookTurn,
        /// The look that found the handle table full, how many did so in a
        /// row, and the frames since the last one.
        look_shortage: Option<(PendingLoaderScanKey, u32, u32)>,
        /// The last look that a used-up allowance ended: the next looks begin
        /// after it.
        last_cut_look: Option<PendingLoaderScanKey>,
        /// Loader-arm attempts driven by inventory (`arm_loader_or_partial`
        /// calls) — the hook half of the same oracle.
        loader_arms: u64,
        /// Startup T3: initial loader arming (plus the first exports attach,
        /// backlog drain and capture-facts publication) is still owed past
        /// session return. Set only by a non-owned start;
        /// `complete_initial_arming` clears it first, so a second completion
        /// is a no-op, and owned starts never set it (barrier semantics).
        initial_arming_pending: bool,
        #[cfg(test)]
        loader_memory_scan_attempts: usize,
        /// Test-only one-shot: the next `Memory` loader scan fails without
        /// touching the target. Production reaches a failing resolving scan
        /// only through a live exit race (a dead child fails earlier at maps
        /// validation), so the zero-state negative twin forces the failure
        /// and drives the real branch, predicate and settlement past it.
        #[cfg(test)]
        fail_next_loader_memory_scan: bool,
        #[cfg(test)]
        loader_arm_scan_after_scan: Option<fn(&mut Engine)>,
        /// Test-only: teardown-deferral budget remaining observed by the last
        /// loader-arm `after_scan` probe, so the batch-entry reset twin pins
        /// what the loader phase saw without a real teardown wait.
        #[cfg(test)]
        loader_arm_scan_teardown_remaining_for_test: Option<std::time::Duration>,
        /// Test-only one-shot: observe the teardown budget a record-path
        /// loader scan saw. The arm probe above fires only on the catch-up
        /// path; backlog and finish passes dispatch loader records, so
        /// their entry twins need their own observation point.
        #[cfg(test)]
        loader_record_scan_after_scan: Option<fn(&mut Engine)>,
        /// Test-only one-shot: SIGKILL this pid and reap it immediately
        /// before the next validated loader scan runs, modelling a member
        /// that exits after its record validated but before its scan runs.
        /// Consumed on use. Drives view-to-scan race coverage deterministically.
        #[cfg(test)]
        kill_pid_before_loader_scan_for_test: Option<u32>,
        /// Test-only: replace the next validated scan's counters with these
        /// (models partial evidence collected before a hard mid-scan failure).
        /// Consumed on use; pairs with `fail_loader_scan_result_for_test`.
        #[cfg(test)]
        inject_loader_scan_counters_for_test: Option<DiscoveryCounters>,
        /// Test-only: fail the next validated scan's result after it ran
        /// (models a hard mid-scan failure with partial evidence already
        /// collected). Consumed on use.
        #[cfg(test)]
        fail_loader_scan_result_for_test: bool,
        /// Replaces the injected scan-result failure's text when set.
        #[cfg(test)]
        fail_loader_scan_result_reason_for_test: Option<&'static str>,
        /// Test-only one-shot: SIGKILL this pid and reap it immediately
        /// before the next loader re-pin runs (after revalidation), modelling
        /// a member that exits between the revalidation check and the re-pin.
        /// Consumed on use. Drives re-pin race coverage deterministically.
        #[cfg(test)]
        kill_pid_between_revalidate_and_repin_for_test: Option<u32>,
        /// Test-only: teardown-deferral budget remaining observed by the last
        /// record-path `after_scan` probe.
        #[cfg(test)]
        loader_record_scan_teardown_remaining_for_test: Option<std::time::Duration>,
        /// Test-only one-shot: force the next record-path loader scan to
        /// report incomplete, pinning the `found_complete` plumbing from
        /// the record-path scan to the loader-timing classifier.
        #[cfg(test)]
        loader_force_record_scan_incomplete: bool,
        /// Test-only one-shot: the next loader-arm catch-up authority
        /// re-proof fails, driving the `Err` skip-recording branch past it.
        #[cfg(test)]
        fail_next_loader_arm_authority: bool,
        /// Replaces the injected authority failure's text when set (fail-closed
        /// coverage for resource/internal authority errors).
        #[cfg(test)]
        fail_next_loader_arm_authority_reason_for_test: Option<&'static str>,
        /// Test-only: fail the authority pin-revalidation check with an fstat
        /// error instead of reading pins (covers the validation-error arm).
        #[cfg(test)]
        fail_authority_pins_for_test: bool,
        /// Test-only: fail the authority interpreter-snapshot read instead of
        /// stating the held file (covers the validation-error arm).
        #[cfg(test)]
        fail_authority_snapshot_for_test: bool,
        /// Test-only: one-shot side effect at authority re-proof entry
        /// (production observations still run after it). Drives mid-proof
        /// state flips a live fixture cannot schedule deterministically,
        /// e.g. spending the frame inside the re-proof window.
        #[cfg(test)]
        authority_entered_for_test: Option<AuthorityEnteredEffect>,
        /// Scripted pin-probe answers, consumed in order by the next matching
        /// probe. Test-only: live pins re-observe the kernel on every call, so
        /// a race between two reads (exit proof, then observation failure)
        /// cannot be produced deterministically with live pins.
        #[cfg(test)]
        pin_probe_script: RefCell<VecDeque<PinProbeAnswer>>,
        /// Fails the next loader locate with the `ENOENT` an exiting group's
        /// executable or mappings return.
        #[cfg(test)]
        fail_next_loader_locate_for_test: bool,
        /// Replaces the injected locate failure's text when set.
        #[cfg(test)]
        fail_next_loader_locate_reason_for_test: Option<&'static str>,
        #[cfg(test)]
        inject_loader_pin_skip_for_test: Option<Skipped>,
        #[cfg(test)]
        lose_generation_after_arm_for_test: bool,
    }
}

impl LoaderState {
    /// A frame asks to make its looks. No, once earlier ones took more than
    /// their share, until an inventory tick had a frame without looks.
    fn take_look_turn(&mut self) -> bool {
        if matches!(self.look_turn, LookTurn::Free | LookTurn::Last) {
            return true;
        }
        self.look_turn = LookTurn::Ticks;
        false
    }

    pub(in crate::discovery::engine) fn note_look_shortage(&mut self, key: PendingLoaderScanKey) {
        let failures = self.look_shortage.map_or(0, |(_, failures, _)| failures) + 1;
        self.look_shortage = Some((key, failures, 0));
    }

    /// Whether looks may ask for handles again. Each look that found the table
    /// full doubles the frames until the next one.
    pub(in crate::discovery::engine) fn look_shortage_waits(&mut self) -> bool {
        self.look_shortage
            .as_mut()
            .is_some_and(|(_, failures, frames)| {
                *frames += 1;
                *frames < 1 << (*failures - 1).min(4)
            })
    }

    /// These looks, beginning after the process that found the table full or
    /// whose look was cut last, so that it cannot keep the others waiting.
    pub(in crate::discovery::engine) fn looks_in_turn(
        &self,
        due: BTreeSet<PendingLoaderScanKey>,
    ) -> Vec<PendingLoaderScanKey> {
        let mut looks: Vec<_> = due.into_iter().collect();
        let short = self.look_shortage.map(|(last, ..)| last);
        if let Some(last) = short.or(self.last_cut_look) {
            let next = looks.partition_point(|key| *key <= last);
            looks.rotate_left(next);
        }
        looks
    }

    /// An inventory tick starts.
    pub(in crate::discovery::engine) fn note_tick_turn(&mut self) {
        if self.look_turn == LookTurn::Ticks {
            self.look_turn = LookTurn::Free;
        }
    }

    /// Some process still waits for the look after its arm.
    pub(in crate::discovery::engine) fn arm_scans_pending(&self) -> bool {
        !self.pending_loader_arm_scans.is_empty()
    }

    /// Part of this view's loads happened outside a confirmed pause.
    pub(in crate::discovery::engine) fn ran_unpaused(&self, view: ProcessViewId) -> bool {
        self.unpaused_loader_views.contains(&view)
    }

    /// The arm scans nobody will serve any more.
    fn take_arm_scans(&mut self) -> BTreeSet<PendingLoaderScanKey> {
        std::mem::take(&mut self.pending_loader_arm_scans)
    }

    /// Every owed scan is moot.
    pub(in crate::discovery::engine) fn clear_scans(&mut self) {
        self.pending_loader_scans.clear();
        self.pending_loader_arm_scans.clear();
    }

    /// The view number was released.
    pub(in crate::discovery::engine) fn forget_view(&mut self, view: ProcessViewId) {
        self.pending_loader_arm_scans.retain(|key| key.view != view);
    }

    /// The context was retired: its arm scan is moot.
    pub(in crate::discovery::engine) fn forget_context(
        &mut self,
        view: ProcessViewId,
        context: LoaderContextId,
    ) {
        self.pending_loader_arm_scans
            .remove(&PendingLoaderScanKey { view, context });
    }

    /// Some loader record still waits for its scan.
    pub(in crate::discovery::engine) fn scans_pending(&self) -> bool {
        !self.pending_loader_scans.is_empty()
    }

    /// Views a loader record still waits to scan.
    pub(in crate::discovery::engine) fn scan_views(
        &self,
    ) -> impl Iterator<Item = ProcessViewId> + '_ {
        self.pending_loader_scans.keys().map(|key| key.view)
    }

    /// The scans due now, before this batch adds its own.
    pub(in crate::discovery::engine) fn due_scans(&self) -> BTreeSet<PendingLoaderScanKey> {
        self.pending_loader_scans.keys().copied().collect()
    }

    /// The arm scans due now, before this batch adds its own.
    pub(in crate::discovery::engine) fn due_arm_scans(&self) -> BTreeSet<PendingLoaderScanKey> {
        self.pending_loader_arm_scans.clone()
    }

    /// Loader arms attempted so far.
    pub(in crate::discovery::engine) fn arms(&self) -> u64 {
        self.loader_arms
    }

    /// Loader arms of the startup set are deferred past the ready line.
    pub(in crate::discovery::engine) fn defer_initial_arming(&mut self) {
        self.initial_arming_pending = true;
    }

    /// Takes the deferred startup arming; `false` when none is owed.
    pub(in crate::discovery::engine) fn take_initial_arming(&mut self) -> bool {
        std::mem::take(&mut self.initial_arming_pending)
    }

    /// Truncations a proven exit explains, in total and by route.
    pub(in crate::discovery::engine) fn exit_ended(&self) -> (u64, [u64; 3]) {
        (self.exit_ended_truncations, self.exit_ended_by_route)
    }

    /// A pending scan ended with its process, by `route`.
    pub(in crate::discovery::engine) fn note_exit_ended(&mut self, route: usize) {
        self.exit_ended_truncations = self.exit_ended_truncations.saturating_add(1);
        self.exit_ended_by_route[route] = self.exit_ended_by_route[route].saturating_add(1);
    }

    /// Loader records accepted for a retained view.
    pub(in crate::discovery::engine) fn records_accepted(&self) -> u64 {
        self.loader_records_accepted
    }

    /// Something `views` published was not covered by a pause stop.
    pub(in crate::discovery::engine) fn note_unpaused(
        &mut self,
        views: impl IntoIterator<Item = ProcessViewId>,
    ) {
        self.unpaused_loader_views.extend(views);
    }

    /// A loader hit of `view` was held by a pause stop.
    pub(in crate::discovery::engine) fn note_paused(&mut self, view: ProcessViewId) {
        self.paused_loader_views.insert(view);
    }

    /// Whether every loader hit of `view` was held by a stop, and nothing it
    /// published was handled while the process ran.
    pub(in crate::discovery::engine) fn is_pause_protected(&self, view: ProcessViewId) -> bool {
        self.paused_loader_views.contains(&view) && !self.unpaused_loader_views.contains(&view)
    }

    /// The state of a capture that has not started.
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            paused_loader_views: BTreeSet::new(),
            unpaused_loader_views: BTreeSet::new(),
            loader_records_accepted: 0,
            loader_benign_hits: 0,
            exit_ended_truncations: 0,
            exit_ended_by_route: [0, 0, 0],
            pending_loader_scans: BTreeMap::new(),
            pending_loader_arm_scans: BTreeSet::new(),
            look_turn: LookTurn::Free,
            look_shortage: None,
            last_cut_look: None,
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
        }
    }
}

impl Engine {
    /// The looks a run with an armed pause owes. Its batches are no live
    /// frames, so they get one here, while the child runs.
    pub(crate) fn look_after_arms(
        &mut self,
        session: &mut dyn EngineSession,
        malformed: u64,
        collect: &mut DiscoveryCollector<'_>,
    ) -> Result<DiscoveryBatchOutcome> {
        self.with_live_frame(|engine| {
            engine.apply_discovery_batch_with(
                session,
                Vec::new(),
                malformed,
                true,
                false,
                collect,
                None,
            )
        })
    }

    /// The capture ends and may still attach. Makes the looks that no frame
    /// will make any more, while they go on and their time is not over.
    /// Returns whether the plan changed.
    pub(crate) fn look_before_the_end(&mut self, session: &mut dyn EngineSession) -> Result<bool> {
        let ends = crate::attach::monotonic_ns().map_or(0, |now| now.saturating_add(LAST_LOOKS_NS));
        let mut changed = false;
        let mut pending_views = PendingViewRetirements::new();
        let mut additions_allowed = true;
        loop {
            let due = self.loader.due_arm_scans();
            let owed = due.len();
            if owed == 0
                || self.cancellation_requested()
                || crate::attach::monotonic_ns().is_none_or(|now| now >= ends)
            {
                break;
            }
            // No look is made while hooks are being removed.
            match self.poll_global_retirement_barrier(session) {
                Some((RetirementPoll::Pending, _)) => {
                    crate::clock::sleep(std::time::Duration::from_millis(1));
                    continue;
                }
                Some((RetirementPoll::Refused, _)) => break,
                Some((RetirementPoll::Settled, _)) | None => {}
            }
            // Each round is a pass of its own: the last frame, or a look that
            // was cut, may have used the allowance up.
            self.renew_pass_allowance();
            self.begin_teardown_pass();
            self.loader.look_turn = LookTurn::Last;
            additions_allowed = true;
            let (looked, out_of_time) = self.with_live_frame(|engine| {
                let looked = engine
                    .service_loader_arm_scans(
                        due,
                        &mut *session,
                        &mut additions_allowed,
                        &mut pending_views,
                        false,
                    )
                    .map_err(anyhow::Error::from)?;
                Ok((looked, engine.frame_work_exhausted()))
            })?;
            changed |= looked.changed();
            let cut = out_of_time
                || self.budget.waits_for_next_pass()
                || self.retire.barrier_pending()
                || matches!(looked, DiscoveryRecordOutcome::LoaderScanCut { .. });
            if !cut && self.loader.due_arm_scans().len() >= owed {
                break;
            }
        }
        if !pending_views.is_empty() {
            let nested_budget = Cell::new(self.shared_allowance_remaining(&*session, 0));
            let mut collect =
                |session: &mut dyn EngineSession| Self::nested_pull_capped(session, &nested_budget);
            changed |= self.process_discovery_records(
                session,
                &mut Vec::new(),
                &mut pending_views,
                &mut additions_allowed,
                &mut collect,
                &mut PauseClosure::new(true),
            )?;
        }
        Ok(changed)
    }

    /// Whether an armed pause that waits for its next stop has to make a pass:
    /// it runs none of its own.
    pub(crate) fn owes_a_look(&self) -> bool {
        self.loader.arm_scans_pending() || self.a_rewritten_file_is_due()
    }

    /// The capture ends: a live process whose look after its last arm never
    /// ran may have loaded a library nobody saw.
    pub(in crate::discovery::engine) fn name_owed_arm_scans(&mut self) {
        let owed = self.loader.take_arm_scans();
        if owed.iter().any(|key| !self.exit_proven(key.view)) {
            self.mark_partial(
                "post-arm provider discovery",
                "the capture ended before the one-shot loader-arm catch-up scan",
            );
        }
    }

    /// Whether any loader context for `view` is still live (present and not
    /// tombstoned): `record_loader_arm` below stays bound exactly then.
    pub(super) fn loader_view_has_live_context(&self, view: ProcessViewId) -> bool {
        self.loader_registry
            .ids_for_view(view)
            .into_iter()
            .any(|id| !self.loader_registry.is_tombstoned(id))
    }

    /// The always-present finite live-loader aggregate (design §9.2). The two
    /// BPF-owned counters come only from the producer counter snapshot; the
    /// classification groups come only from the deduplicated context set.
    /// Received-record counts feed neither.
    pub fn loader_discovery(&self) -> render::LoaderDiscovery {
        let mut aggregate = render::LoaderDiscovery {
            hits: self.publish.counters().loader_hits,
            benign_hits: self.loader.loader_benign_hits,
            state_read_failures: self.publish.counters().loader_state_read_failures,
            ..render::LoaderDiscovery::default()
        };
        for ((view, _, _), class) in self.getter.contexts() {
            // Pause-protected: every loader hit of this view was held by a
            // pause stop, nothing it published was scanned or attached while
            // the child ran, and every cycle confirmed. That needs no loader
            // timing catalog: the child was stopped at each hit and at each
            // table publication until its probes were attached.
            let protected = class.bound && self.loader.is_pause_protected(*view);
            let timing = if class.initial_set {
                // Exactly one initial-set context per owned run, and the empty
                // catalog can never make it eligible (D3 amendment §3).
                if protected {
                    aggregate.initial_set_capture.pause_protected = aggregate
                        .initial_set_capture
                        .pause_protected
                        .saturating_add(1);
                } else {
                    aggregate.initial_set_capture.none =
                        aggregate.initial_set_capture.none.saturating_add(1);
                }
                &mut aggregate.initial_set_timing
            } else {
                &mut aggregate.dlopen_timing
            };
            if class.bound {
                if protected {
                    timing.pause_protected = timing.pause_protected.saturating_add(1);
                } else {
                    timing.unproven = timing.unproven.saturating_add(1);
                }
                aggregate.strategies.debug_state_every_hit =
                    aggregate.strategies.debug_state_every_hit.saturating_add(1);
            } else {
                timing.none = timing.none.saturating_add(1);
                aggregate.strategies.unavailable =
                    aggregate.strategies.unavailable.saturating_add(1);
            }
        }
        aggregate
    }

    pub(crate) fn gap_exe_hints(&self) -> Option<&elf_needed::GapExeHints> {
        self.extensive
            .gap_active()
            .then_some(self.extensive.hints())
    }

    /// 7.10b PID-scope target-exec split, present only when the PID
    /// consumer armed. Like the gap counter it never moves calls or
    /// attribution; unlike it, the subpopulation is validated target
    /// execs, and the split is `None` (key omitted) unless armed
    /// under exact-`--pid` scope.
    pub(crate) fn target_exec_hints(&self) -> Option<elf_needed::GapExeHints> {
        self.extensive
            .pid_active()
            .then_some(*self.extensive.target_hints())
    }

    /// 7.10b: classify one validated target EXEC under exact-PID
    /// scope (profile `--pid`) or for the owned direct child (`run`,
    /// including under the run-tree cgroup scope). Validation is the
    /// existing lifecycle match (record to retained view) plus a
    /// live-generation check, since PID-scope EXEC records carry no
    /// kernel ticket; an owned run classifies only its direct child's
    /// EXECs, never descendants'. At validation the observer learns
    /// the target's exe path with the same bracketed read the scans
    /// use, then runs the shared analysis on the recorded pair.
    /// Unvalidated EXECs carry no hint — not even `unknown`.
    pub(super) fn classify_pid_target_exec(
        &mut self,
        record: &DiscoveryRecord,
        view: ProcessViewId,
    ) {
        if !self.extensive.pid_active() {
            return;
        }
        let pid = (record.pid_tgid >> 32) as u32;
        match (self.owned_run.extensive_child(), self.inputs.scope()) {
            (Some(owned), _) if pid != owned => return,
            (None, Scope::Pid(_)) => {}
            (Some(_), _) => {}
            (None, _) => return,
        }
        let Some(retained) = self
            .view_table
            .views()
            .iter()
            .find(|candidate| candidate.id() == view)
        else {
            return;
        };
        if !retained.still_the_same() {
            return;
        }
        elf_needed::learn_view_exe(&mut self.extensive, retained);
        self.extensive
            .classify_target_exec(scopekit_identity::KernelExeId::from_record(
                record.pointers[0],
                record.pointers[1],
            ));
    }

    /// Whether an `exec` explains why this armed context can no longer resolve
    /// a hit. Any of three proofs, all of them "the image this context was
    /// armed on is gone and a rescan of the same live generation is already
    /// owed": the refresh is queued for this exact view; an exec record for
    /// this pid has already asked for one; or the mapping the context was
    /// armed on is absent from the current image, which only `exec` does — and
    /// `sched_process_exec` is attached unconditionally, so the refresh is on
    /// its way even when its record sits behind this hit in the same ring
    /// batch. The hit is still rejected — it cannot be resolved against a
    /// context that no longer describes anything — but the refresh rescans
    /// that view whole and re-arms it, so nothing goes unobserved. Another
    /// view's context, or a live image that still holds the armed mapping, is
    /// loss, unchanged.
    pub(super) fn exec_replaced_the_armed_image(
        &self,
        context: &LoaderContextSpec,
        view: ProcessViewId,
        pid: u32,
        maps: &[MapEntry],
        pending_views: &PendingViewRetirements,
    ) -> bool {
        if context.view != view {
            return false;
        }
        if pending_views.get(&view) == Some(&RetirementCause::ExecRefresh) {
            return true;
        }
        match &context.mapping {
            // The mapping the context was armed on is gone from a live image.
            // Only `exec` replaces an address space wholesale, so this is the
            // proof; an image that still holds it is loss.
            Some(armed) => !maps.iter().any(|mapping| mapping == armed),
            // The owned pre-exec prearm is armed on the interpreter of an
            // executable the child has not exec'd yet, so it has no mapping to
            // judge by and the only signal left is a refresh this capture
            // already owes for this pid. That is weaker — `refresh_requested`
            // is also set by `GenerationLost` and is retained for pids whose
            // refresh failed — so it is confined to the one context shape that
            // has no alternative, never used for a context that carries a
            // mapping of its own.
            None => self.refresh_queue.contains_key(&pid),
        }
    }

    pub(super) fn loader_locator(
        view: &ProcessView,
        budget: &mut CaptureWorkBudget,
    ) -> Result<Option<LoaderLocator>> {
        // One mount-table read serves every identity below (H-3).
        let mut mounts = crate::process::MountTableCache::default();
        let before_maps = Self::read_maps(view, budget)?;
        let (executable, before_executable) =
            open_view_executable_cached(view, &mut mounts, budget).map_err(anyhow::Error::msg)?;
        let before_file = FileSnapshot::read(&executable).map_err(anyhow::Error::msg)?;
        let (interpreter, executable_abi) =
            read_bounded_interpreter(&executable, before_file.size())
                .map_err(anyhow::Error::msg)?;
        let after_file = FileSnapshot::read(&executable).map_err(anyhow::Error::msg)?;
        if before_file != after_file {
            bail!("retained executable changed during bounded PT_INTERP discovery");
        }
        let retained_executable =
            retained_object_key_cached(view, &executable, &mut mounts, budget)
                .map_err(anyhow::Error::msg)?;

        let interpreter_file = if let Some(interpreter) = &interpreter {
            let (file, key) =
                open_view_rooted_object_cached(view, Path::new(interpreter), &mut mounts, budget)
                    .map_err(anyhow::Error::msg)?;
            let (object, _) = loader_elf_facts(&file, budget).map_err(anyhow::Error::msg)?;
            if object.abi != executable_abi {
                bail!("retained executable and PT_INTERP have different target ABIs");
            }
            let snapshot = FileSnapshot::read(&file).map_err(anyhow::Error::msg)?;
            Some((snapshot, key, file))
        } else {
            None
        };

        let after_maps = Self::read_maps(view, budget)?;
        let after_executable = open_view_executable_cached(view, &mut mounts, budget)
            .map_err(anyhow::Error::msg)?
            .1;
        if before_executable != retained_executable || retained_executable != after_executable {
            bail!("retained executable identity changed during PT_INTERP discovery");
        }
        let before_index =
            index_maps_or_refuse(&before_maps, budget).map_err(anyhow::Error::msg)?;
        let after_index = index_maps_or_refuse(&after_maps, budget).map_err(anyhow::Error::msg)?;
        let before_executable_maps = executable_snapshot_for_fd(
            &before_index,
            &executable,
            retained_executable,
            budget,
            &KernelSelfMappingProbe,
        )
        .map_err(anyhow::Error::msg)?;
        let after_executable_maps = executable_snapshot_for_fd(
            &after_index,
            &executable,
            retained_executable,
            budget,
            &KernelSelfMappingProbe,
        )
        .map_err(anyhow::Error::msg)?;
        if before_executable_maps != after_executable_maps {
            bail!("retained executable mappings changed during PT_INTERP discovery");
        }
        let Some(interpreter) = interpreter else {
            return Ok(None);
        };
        let (interpreter_file, loader_key, loader_file) =
            interpreter_file.expect("a PT_INTERP snapshot has its retained file identity");
        let (before_loader_path, before_loader_maps) = loader_snapshot_for_fd(
            &before_index,
            &loader_file,
            loader_key,
            budget,
            &KernelSelfMappingProbe,
        )
        .map_err(anyhow::Error::msg)?;
        let (loader_path, loader_maps) = loader_snapshot_for_fd(
            &after_index,
            &loader_file,
            loader_key,
            budget,
            &KernelSelfMappingProbe,
        )
        .map_err(anyhow::Error::msg)?;
        if before_loader_path != loader_path || before_loader_maps != loader_maps {
            bail!("retained loader mappings changed during PT_INTERP discovery");
        }
        Ok(Some(LoaderLocator {
            authority: LoaderAuthority {
                executable_file: before_file,
                executable_key: retained_executable,
                executable_maps: after_executable_maps,
                executable_abi,
                interpreter,
                interpreter_file,
                loader_key,
                loader_path,
                loader_maps,
            },
            maps: after_maps,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    /// Test-only kill-hook workhorse: SIGKILL `pid` and reap it (bounded
    /// wait), modelling a member exit at an exact seam. The caller takes
    /// the one-shot field; the test's `Child` handle tolerates the taken
    /// wait status.
    #[cfg(test)]
    pub(super) fn reap_pid_for_test_hook(pid: u32) {
        // SAFETY: pid names the test's own fixture child, alive until
        // this kill; the reap below owns its wait status.
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGKILL);
        }
        let mut status = 0;
        for _ in 0..500 {
            // SAFETY: pid is the killed fixture child; WNOHANG never
            // blocks and the status slot is a valid output.
            let waited = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
            if waited == pid as libc::pid_t {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }
}

#[cfg(test)]
impl Engine {
    pub(crate) fn arm_outcomes(&self) -> &[ArmOutcomeRecord] {
        &self.apply_knobs.arm_outcomes
    }

    /// Maps a decided arm outcome to its trace kind. Exhaustive: a new
    /// outcome variant fails compilation here until it is classified.
    pub(super) fn arm_outcome_kind(outcome: &LoaderArmOutcome) -> ArmOutcomeKind {
        match outcome {
            LoaderArmOutcome::Changed(_) => ArmOutcomeKind::Changed,
            LoaderArmOutcome::Deferred { site, .. } => ArmOutcomeKind::Deferred { site: *site },
            LoaderArmOutcome::NotArmable => ArmOutcomeKind::NotArmable,
            LoaderArmOutcome::OrdinaryFailure(_) => ArmOutcomeKind::OrdinaryFailure,
            LoaderArmOutcome::GenerationLost { .. } => ArmOutcomeKind::GenerationLost,
            LoaderArmOutcome::Invariant(_) => ArmOutcomeKind::Invariant,
        }
    }

    /// Loader records that passed the real producer-counter gate, i.e. the
    /// number of records the Engine actually dispatched.
    pub(crate) fn dispatched_loader_records(&self) -> u64 {
        self.loader.loader_records_accepted
    }

    pub(crate) fn loader_context_state_for_test(
        &self,
        context: LoaderContextId,
    ) -> Option<&'static str> {
        self.loader_registry.context(context).map(|_| {
            if self.loader_registry.is_tombstoned(context) {
                "tombstoned"
            } else {
                "live"
            }
        })
    }
}

/// Shared floor for synthetic test PIDs: above the 64-bit PID_MAX_LIMIT
/// (4,194,304), so no real process ID can ever collide with the fake
/// range no matter where the host PID allocator sits.
#[cfg(test)]
pub(crate) const FAKE_PID_FLOOR: u32 = 5_000_000;

/// Made-up programs of the tests that need a few. A number that a real process
/// can hold makes a test depend on what else runs: the code under test reads
/// `/proc`. They lie far above the ranges that tests fill from the floor.
#[cfg(test)]
pub(crate) const FAKE_PID: u32 = FAKE_PID_FLOOR + 3_000_001;
#[cfg(test)]
pub(crate) const FAKE_PID_2: u32 = FAKE_PID_FLOOR + 3_000_002;
#[cfg(test)]
pub(crate) const FAKE_PID_3: u32 = FAKE_PID_FLOOR + 3_000_003;
#[cfg(test)]
pub(crate) const FAKE_PID_4: u32 = FAKE_PID_FLOOR + 3_000_004;

#[cfg(test)]
pub(super) fn exact_executable_mapping<'a>(
    maps: &MapIndex<'a>,
    identity: ObjectKey,
) -> Option<(&'a MapEntry, PathBuf)> {
    maps.entries()
        .iter()
        .filter(|mapping| mapping.permissions[2] == b'x' && ObjectKey::of(mapping) == identity)
        .find_map(|mapping| usable_path(maps, mapping).map(|path| (mapping, path)))
}

#[cfg(test)]
pub(super) const ELF_HEADER_BYTES: usize = 64;

#[cfg(test)]
pub(super) const ELF_PROGRAM_HEADER_BYTES: usize = 56;
