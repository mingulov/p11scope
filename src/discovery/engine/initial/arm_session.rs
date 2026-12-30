//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/initial.rs

use super::*;

impl Engine {
    pub(in crate::discovery::engine) fn start_session_with(
        &mut self,
        policy: CapturePolicy,
        owned_child: Option<&OwnedChild>,
        ring_bytes: Option<u32>,
        backend: BackendSelection,
    ) -> Result<Session> {
        if let Some(mode) = policy.counter_mode() {
            self.preflight_counter_start(mode, self.publish.plan().slots.len())?;
        }
        self.seed_initial_cgroup_views();
        let snapshot = self.begin_start_capture_attempt()?;
        // Counter captures re-admit the discovery plan under the endpoint
        // budget and prepare banks through the standard start chain; a
        // failure below restores the pre-attempt plan.
        let counter = Self::counter_spec_for_startup(
            policy,
            self.counter_preflight_cpus(),
            self.counter_reserver(),
        )?;
        let counter_budget = if counter.is_some() {
            let mode = policy
                .counter_mode()
                .expect("counter spec implies counter policy");
            let budget = Self::counter_start_budget(mode, self.counter_preflight_cpus())?;
            // Discovery lowers a Detailed plan, so manifest inputs
            // arrive with argument-read authority the Counters
            // policy refuses. The shared helper sheds that
            // authority counters never use, keeping identities and
            // names; the budget refuses before any mutation, so a
            // refusal leaves the plan untouched.
            self.publish.admit_counters(budget)?;
            Some(budget)
        } else {
            None
        };
        let retained_scope = self.inputs.scope().clone();
        let named = matches!(retained_scope, Scope::Pid(_));
        let scope = &retained_scope;
        let admission = self.inputs.return_probe_admission().cloned();
        // 6.14 Option B: the kernel exe-identity read arms exactly when
        // the engine armed extensive mode under a Detailed policy;
        // a counter policy never forwards the bit even if the engine
        // was armed. Hoisted: the closure below cannot borrow `self`
        // while `start_retained_with` holds it.
        let track_short_lived = self.extensive.enabled() && policy.allows_track_short_lived();
        let stop = self.inputs.cancel_flag().cloned();
        let session_start_ns = crate::attach::monotonic_ns();
        let mut session =
            match start_retained_with(self, named, process::stale_view_ids, |plan, pinned| {
                Session::start_for_capture(
                    plan,
                    scope,
                    pinned,
                    policy,
                    owned_child.map(OwnedPauseGeneration::from_owned_child),
                    ring_bytes,
                    owned_child,
                    backend,
                    counter.as_ref(),
                    admission.clone(),
                    track_short_lived,
                    stop.as_deref(),
                )
            }) {
                Ok(session) => session,
                Err(error) => {
                    return self.finish_start_capture_attempt(snapshot, Err(error));
                }
            };
        // Session-start wall is dominated by BPF program loading, so it is
        // named by the segment marker only: charging it to a stage span
        // would mis-attribute load time to the discovery-batch totals.
        Self::print_startup_segment("session_start", session_start_ns);
        // No hook, no arming: the caller's loop sees the stop at once and
        // writes the report about what was found.
        if session.stopped_before_attach() {
            self.prearm_watch.drop_live_witness();
            let _ = crate::sink::try_stderr_line(&format!(
                "p11scope: {}",
                crate::report_reasons::STOPPED_BEFORE_ATTACH_REASON
            ));
            self.mark_partial(
                crate::render::CAPTURE_START_SUBJECT,
                crate::report_reasons::STOPPED_BEFORE_ATTACH_REASON,
            );
            return self.finish_start_capture_attempt(snapshot, Ok(session));
        }
        if let Some(budget) = counter_budget
            && let Err(error) = self.restore_counters_policy_after_retain(budget)
        {
            return self.finish_start_capture_attempt(snapshot, Err(error));
        }
        self.hold_back_unhooked_at_start(&mut session);
        let result = self
            .finish_start(&mut session, owned_child)
            .map(|()| session);
        let session = match self.finish_start_capture_attempt(snapshot, result) {
            Ok(session) => session,
            // A failed start drops the witness: no verdict, and no stale
            // live witness survives for a later retry.
            Err(error) => {
                self.prearm_watch.drop_live_witness();
                return Err(error);
            }
        };
        // P-C phase 2 (§6.2): finalize after attach, before the return
        // (hence before the ready line). Owned `run` drops it inert.
        let finalize_start = crate::attach::monotonic_ns();
        self.finalize_prearm_witness(owned_child.is_some());
        Self::print_startup_segment("finalize_prearm", finalize_start);
        Ok(session)
    }

    /// The part of the start after the session is there. The program that `run`
    /// holds gets its hooks here, before anything can release it. Programs that
    /// run already wait for [`Self::complete_initial_arming`], so that the
    /// `capturing:` line of a wide scope can come before hundreds of them.
    pub(in crate::discovery::engine) fn finish_start(
        &mut self,
        session: &mut dyn EngineSession,
        held: Option<&OwnedChild>,
    ) -> Result<()> {
        // The hooks for starts and ends of processes are live since the load,
        // and attaching the first plan can take seconds: take what they
        // recorded before the arming adds more.
        let stage_start = crate::attach::monotonic_ns();
        self.stage_start_records(session, held)?;
        Self::print_startup_segment("initial_stage", stage_start);
        // A counter session counts nothing without its banks, so a refusal
        // ends the start.
        if session.capture_policy().counter_mode().is_some() {
            self.stage_counter_initial(session)?;
        }
        match held {
            Some(child) => self.arm_first_programs(session, FirstPrograms::Held(child)),
            None => {
                self.loader.defer_initial_arming();
                Ok(())
            }
        }
    }

    /// Finishes the start of a capture of programs that run already. Asks
    /// `stop_requested` before each program. Does nothing for
    /// `run`, whose program is armed in the start, and nothing when called
    /// again. The callers then read the plan anew: the arming can change it
    /// without a tick that says so.
    pub(crate) fn complete_initial_arming(
        &mut self,
        session: &mut dyn EngineSession,
        stop_requested: &dyn Fn() -> bool,
    ) -> Result<()> {
        if !self.loader.take_initial_arming() {
            return Ok(());
        }
        self.arm_first_programs(session, FirstPrograms::Running { stop_requested })?;
        #[cfg(test)]
        if let Some(plan) = self.apply_knobs.initial_arming_finds_for_test.take() {
            self.publish.plan = plan;
        }
        Ok(())
    }

    /// Sets the loader hooks of the first programs, then those of their
    /// exports, applies what was recorded meanwhile and publishes the result.
    /// An error goes to [`Self::note_arming_error`].
    fn arm_first_programs(
        &mut self,
        session: &mut dyn EngineSession,
        programs: FirstPrograms<'_>,
    ) -> Result<()> {
        let held = programs.held();
        // Only a wide scope can say `capturing:` before this ends. A hook set from now
        // on was not counting the calls made since then.
        let slots_before = (held.is_none() && !matches!(self.inputs.scope(), Scope::Pid(_)))
            .then(|| self.plan_slot_keys());
        let mut additions_allowed = true;
        let mut records = Vec::new();
        let mut pending_views = PendingViewRetirements::new();
        let mut closure = PauseClosure::new(true);

        let arming_start = crate::attach::monotonic_ns();
        let (failed, counts) = match programs {
            FirstPrograms::Running { stop_requested } => self.arm_initial_views(
                session,
                &mut additions_allowed,
                &mut pending_views,
                stop_requested,
            ),
            FirstPrograms::Held(child) => {
                self.arm_held_program(child, session, &mut additions_allowed, &mut pending_views)
            }
        };
        if crate::run::capture_diagnostics_on() {
            eprintln!(
                "{}",
                Self::startup_arming_line(
                    elapsed_ms(arming_start, crate::attach::monotonic_ns()),
                    counts.views,
                    counts.gated,
                    counts.attempted,
                    counts.attached
                )
            );
        }

        // When every hook of the first programs was set.
        let mut armed_ns = None;
        if let Some(error) = failed {
            self.note_arming_error(held, error)?;
        } else {
            let exports_start = crate::attach::monotonic_ns();
            self.attach_initial_exports(
                session,
                &mut additions_allowed,
                &mut pending_views,
                &mut closure,
            );
            armed_ns = crate::attach::monotonic_ns();
            // Take what was recorded meanwhile; the batch below applies it in
            // ring order. What exceeds the shared allowance waits in the ring.
            self.stage_start_records(session, held)?;
            if let Some(child) = held
                && counts.attached > 0
            {
                self.mark_owned_selection_pending(child.generation());
            }
            Self::print_startup_segment("initial_exports", exports_start);
        }

        // The pulls of the cleanup pass share one budget, taken from the
        // shared allowance now that nothing more is staged.
        let nested_budget = Cell::new(self.shared_allowance_remaining(session, records.len()));
        let mut collect =
            |session: &mut dyn EngineSession| Self::nested_pull_capped(session, &nested_budget);
        let backlog_start = crate::attach::monotonic_ns();
        if let Err(error) = self.process_discovery_records(
            session,
            &mut records,
            &mut pending_views,
            &mut additions_allowed,
            &mut collect,
            &mut closure,
        ) {
            self.note_arming_error(held, error)?;
        }
        if let Some(slots_before) = slots_before
            && armed_ns.is_some()
        {
            self.note_late_first_hooks(&slots_before, elapsed_ms(arming_start, armed_ns));
        }
        self.publish.fold_skips();
        if let Err(error) = self.publish_current_capture_facts() {
            self.note_arming_error(held, error)?;
        }
        Self::print_startup_segment("initial_backlog", backlog_start);
        Ok(())
    }

    /// Takes what the ring holds now, within the shared allowance.
    fn stage_start_records(
        &mut self,
        session: &mut dyn EngineSession,
        held: Option<&OwnedChild>,
    ) -> Result<()> {
        let engine_held = self.discovery_held_len();
        match session.stage_discovery(LIVE_DISCOVERY_DRAIN_QUANTUM, engine_held) {
            Ok(_) => Ok(()),
            Err(error) => self.note_arming_error(held, error),
        }
    }

    /// An error while the first programs are armed is a named gap: the
    /// functions found so far are hooked and count, and the next ticks go on
    /// looking. Only when the program that `run` holds is gone, or is no
    /// longer the one that was checked, is there nothing to observe; then the
    /// start ends and the program is never released.
    fn note_arming_error(&mut self, held: Option<&OwnedChild>, error: anyhow::Error) -> Result<()> {
        if held.is_some_and(|child| !self.still_holds(child)) {
            return Err(error);
        }
        self.mark_partial(INITIAL_ARMING_SUBJECT, &format!("{error:#}"));
        Ok(())
    }

    /// Whether the program that `run` started still waits for its release, in
    /// the scope of this capture and with the file that was checked.
    fn still_holds(&self, child: &OwnedChild) -> bool {
        child.pin().still_the_same()
            && self
                .view_table
                .views()
                .iter()
                .any(|view| view.pid() == child.pid() && view.still_the_same())
            && crate::scope::scope_names_child(self.inputs.scope(), child.pid()).is_ok()
            && child
                .prepared_executable()
                .is_none_or(|program| program.unchanged().unwrap_or(false))
    }

    fn plan_slot_keys(&self) -> BTreeSet<(u32, PinnedObjectId, u64)> {
        self.publish
            .plan()
            .slots
            .iter()
            .map(|slot| (slot.index, slot.object, slot.file_offset))
            .collect()
    }

    /// Names the time between the `capturing:` line and the last first hook,
    /// but only when a function was hooked in it: its earlier calls were not
    /// counted. A new export hook alone counts no calls, so it is no gap. An
    /// error or a stop has already named the arming; then this adds nothing.
    fn note_late_first_hooks(
        &mut self,
        slots_before: &BTreeSet<(u32, PinnedObjectId, u64)>,
        window_ms: Option<u64>,
    ) {
        #[cfg(test)]
        let window_ms = self
            .apply_knobs
            .initial_arming_window_ms_for_test
            .or(window_ms);
        let Some(window_ms) = window_ms.filter(|window| *window > 0) else {
            return;
        };
        let already_named = self
            .publish
            .scan_counters()
            .object_skips
            .iter()
            .any(|skip| skip.subject == INITIAL_ARMING_SUBJECT);
        if already_named || self.plan_slot_keys().is_subset(slots_before) {
            return;
        }
        self.mark_partial(
            INITIAL_ARMING_SUBJECT,
            &format!(
                "initial loader arming finished {window_ms}ms after the capturing: line; calls made before a provider armed were not counted"
            ),
        );
        if crate::run::capture_diagnostics_on() {
            eprintln!("{}", Self::startup_post_ready_window_line(window_ms));
        }
    }
}
