//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/initial.rs

use super::*;

impl Engine {
    pub(in crate::discovery::engine) fn start_session_with(
        &mut self,
        policy: CapturePolicy,
        mut pause_generation: Option<OwnedPauseGeneration>,
        owned_child: Option<&OwnedChild>,
        ring_bytes: Option<u32>,
        backend: BackendSelection,
    ) -> Result<Session> {
        if let Some(mode) = policy.counter_mode() {
            self.preflight_counter_start(mode, self.publish.plan.slots.len())?;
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
            self.publish
                .plan
                .admit_counters_under_budget(budget)
                .map_err(|refusal| anyhow!("{refusal}"))?;
            self.publish.note_plan_moved();
            Some(budget)
        } else {
            None
        };
        let retained_scope = self.inputs.scope.clone();
        let named = matches!(retained_scope, Scope::Pid(_));
        let scope = &retained_scope;
        let admission = self.inputs.return_probe_admission.clone();
        // 6.14 Option B: the kernel exe-identity read arms exactly when
        // the engine armed extensive mode under a Detailed policy;
        // a counter policy never forwards the bit even if the engine
        // was armed. Hoisted: the closure below cannot borrow `self`
        // while `start_retained_with` holds it.
        let track_short_lived = self.extensive.enabled() && policy.allows_track_short_lived();
        // Startup markers (T1): one clock-difference closure for the
        // segment lines below; missing samples render as `n/a` there.
        let ms = |start: Option<u64>, end: Option<u64>| match (start, end) {
            (Some(start), Some(end)) => Some(end.saturating_sub(start) / 1_000_000),
            _ => None,
        };
        let session_start_ns = crate::attach::monotonic_ns();
        let mut session =
            match start_retained_with(self, named, process::stale_view_ids, |plan, pinned| {
                Session::start_for_capture(
                    plan,
                    scope,
                    pinned,
                    policy,
                    pause_generation.take(),
                    ring_bytes,
                    owned_child,
                    backend,
                    counter.as_ref(),
                    admission.clone(),
                    track_short_lived,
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
        if crate::run::capture_diagnostics_on() {
            eprintln!(
                "{}",
                Self::startup_segment_line(
                    "session_start",
                    ms(session_start_ns, crate::attach::monotonic_ns())
                )
            );
        }
        if let Some(budget) = counter_budget
            && let Err(error) = self.restore_counters_policy_after_retain(budget)
        {
            return self.finish_start_capture_attempt(snapshot, Err(error));
        }
        self.record_session_lifecycle_tracking(&session);
        let result = (|| {
            // Lifecycle producers have been live since the load, and the
            // static attach can take seconds: stage what they produced
            // before the per-view phases add more (RB-2), within the
            // shared allowance the Engine still holds nothing of.
            let held = self.discovery_held_len();
            let initial_stage_start = crate::attach::monotonic_ns();
            session.stage_discovery(LIVE_DISCOVERY_DRAIN_QUANTUM, held)?;
            if crate::run::capture_diagnostics_on() {
                eprintln!(
                    "{}",
                    Self::startup_segment_line(
                        "initial_stage",
                        ms(initial_stage_start, crate::attach::monotonic_ns())
                    )
                );
            }
            // Startup T3: a non-owned start returns here, with the loader
            // arming, exports, backlog drain and first publication pending
            // past the ready line (`complete_initial_arming`, called by the
            // capture loops). Owned starts keep everything below inline:
            // the pre-exec arming must finish before the barrier releases.
            if owned_child.is_none() {
                // Counter bank staging stays in the start: the counter
                // session refuses to run without it, and it is not
                // per-view work.
                if policy.counter_mode().is_some() {
                    self.stage_counter_initial(&mut session)?;
                }
                self.loader.defer_initial_arming();
                return Ok(session);
            }
            let mut additions_allowed = true;
            let mut records = Vec::new();
            let mut pending_views = PendingViewRetirements::new();
            let mut closure = PauseClosure::new(true);
            let owned_generation = owned_child.map(OwnedChild::generation);
            let arming_start = crate::attach::monotonic_ns();
            let Some(child) = owned_child else {
                unreachable!("non-owned starts return before loader arming");
            };
            let owned_prearmed = matches!(
                self.arm_owned_loader_before_release(
                    child,
                    &mut session,
                    &mut additions_allowed,
                    &mut pending_views,
                )?,
                OwnedLoaderPrearmOutcome::Armed
            );
            // One initial-set context per owned run, armed or not —
            // except module-only, which never arms the owned loader and
            // records no initial-set context for it.
            if !self.module_only_active()
                && let Some(view) = self
                    .view_table
                    .views
                    .iter()
                    .find(|view| view.pid() == child.pid())
                    .map(ProcessView::id)
            {
                self.record_loader_arm(view, true);
            }
            // The initial set's timing gap is stated once, by
            // `loader_discovery.initial_set_capture`: publishing it as a
            // "discovery unavailable" skip too counted one fact twice and
            // named nothing that was unavailable.
            let arming_counts = InitialArmCounts {
                views: 1,
                gated: u64::from(self.module_only_active()),
                attempted: u64::from(!self.module_only_active()),
                attached: u64::from(owned_prearmed),
            };
            if crate::run::capture_diagnostics_on() {
                eprintln!(
                    "{}",
                    Self::startup_arming_line(
                        ms(arming_start, crate::attach::monotonic_ns()),
                        arming_counts.views,
                        arming_counts.gated,
                        arming_counts.attempted,
                        arming_counts.attached
                    )
                );
            }
            #[cfg(test)]
            crate::first_use_probe::discovery_loss(
                crate::first_use_probe::DiscoveryStage::LoaderArmingFinished,
                &session,
            );
            let exports_start = crate::attach::monotonic_ns();
            // The owned prearm presented exactly the owned child; every
            // other current view skipped arming and is a stamp candidate.
            self.getter.begin_arming();
            if let Some(view) = self
                .view_table
                .views
                .iter()
                .find(|view| view.pid() == child.pid())
            {
                self.getter.note_arm_presented(view.id());
            }
            self.attach_initial_exports(
                &mut session,
                &mut additions_allowed,
                &mut pending_views,
                &mut closure,
            );
            // Counter captures stage banks where Detailed flows attach
            // initial exports (inert for counter policies).
            if policy.counter_mode().is_some() {
                self.stage_counter_initial(&mut session)?;
            }
            // Stage what the export attach let accumulate; the first
            // batch applies it in ring order (RB-2). Anything past the
            // shared allowance waits in the ring for the next staging
            // call after that batch.
            let held = self.discovery_held_len();
            session.stage_discovery(LIVE_DISCOVERY_DRAIN_QUANTUM, held)?;
            if owned_prearmed && let Some(generation) = owned_generation {
                self.mark_owned_selection_pending(generation);
            }
            // No stage span here: the export attach records its own
            // Attach spans inside, and stages never overlap.
            if crate::run::capture_diagnostics_on() {
                eprintln!(
                    "{}",
                    Self::startup_segment_line(
                        "initial_exports",
                        ms(exports_start, crate::attach::monotonic_ns())
                    )
                );
            }
            #[cfg(test)]
            crate::first_use_probe::discovery_loss(
                crate::first_use_probe::DiscoveryStage::InitialExportsFinished,
                &session,
            );
            // The cleanup pass's nested pulls share one budget seeded
            // from the shared allowance after all staging settled.
            let nested_budget = Cell::new(self.shared_allowance_remaining(&session, records.len()));
            let mut collect =
                |session: &mut dyn EngineSession| Self::nested_pull_capped(session, &nested_budget);
            let backlog_start = crate::attach::monotonic_ns();
            self.process_discovery_records(
                &mut session,
                &mut records,
                &mut pending_views,
                &mut additions_allowed,
                &mut collect,
                &mut closure,
            )?;
            record_object_skips(
                &mut self.publish.plan,
                &self.publish.counters.object_skips,
                &mut self
                    .publish
                    .capture_facts
                    .visible_history_mut()
                    .scan_gap_tombstones,
            );
            self.publish_current_capture_facts()?;
            // No stage span here: the batch records its own spans inside,
            // and stages never overlap.
            if crate::run::capture_diagnostics_on() {
                eprintln!(
                    "{}",
                    Self::startup_segment_line(
                        "initial_backlog",
                        ms(backlog_start, crate::attach::monotonic_ns())
                    )
                );
            }
            Ok(session)
        })();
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
        if crate::run::capture_diagnostics_on() {
            eprintln!(
                "{}",
                Self::startup_segment_line(
                    "finalize_prearm",
                    ms(finalize_start, crate::attach::monotonic_ns())
                )
            );
        }
        Ok(session)
    }

    /// Startup T3: finishes a non-owned start. Wide scopes (`--system`,
    /// `--cgroup`) call this after the ready line; `--pid` calls it before
    /// the ready line, so it has no post-ready window. Runs exactly the
    /// moved start block — initial loader arming, the initial exports
    /// attach, the second discovery staging, the backlog cleanup pass and
    /// the first publication — with three semantic conversions: a fatal
    /// arm error or any other `Err` from the block degrades to a named
    /// `initial loader arming` PARTIAL gap instead of failing the capture,
    /// a stop between views ends the arming early with the unvisited
    /// remainder as a counted gap, and a clean wide-scope completion
    /// names its post-ready arming window as a counted gap only when the
    /// window measures above zero milliseconds and the completion added
    /// counting coverage (a new plan slot), whose calls before it attached
    /// were not counted. No-op
    /// unless a non-owned start pended (owned starts arm inline and
    /// never pend). The capture loops call this around the ready line
    /// and before the first tick, then re-sync their plan consumers: the
    /// cleanup pass can change the plan silently, with no plan-changed
    /// tick to carry it.
    pub(crate) fn complete_initial_arming(
        &mut self,
        session: &mut dyn EngineSession,
        stop_requested: &dyn Fn() -> bool,
    ) -> Result<()> {
        if !self.loader.take_initial_arming() {
            return Ok(());
        }

        // Startup markers (T1): the same clock-difference shape as the
        // start; missing samples render as `n/a` there.
        let ms = |start: Option<u64>, end: Option<u64>| match (start, end) {
            (Some(start), Some(end)) => Some(end.saturating_sub(start) / 1_000_000),
            _ => None,
        };
        // Coverage added by the completion is judged against the plan as
        // it stands now: a slot appearing only during the completion was
        // not counting calls before it appeared.
        let slots_before: BTreeSet<(u32, PinnedObjectId, u64)> = self
            .publish
            .plan
            .slots
            .iter()
            .map(|slot| (slot.index, slot.object, slot.file_offset))
            .collect();
        let mut additions_allowed = true;
        let mut records = Vec::new();
        let mut pending_views = PendingViewRetirements::new();
        // `PauseClosure` lives exactly here, as it did inside the start's
        // result closure: nothing outside this block consumes it (the
        // start's owned half keeps its own, and the tick paths build
        // theirs per pass).
        let mut closure = PauseClosure::new(true);
        let arming_start = crate::attach::monotonic_ns();
        let (fatal, arming_counts) = self.arm_initial_views(
            &mut *session,
            &mut additions_allowed,
            &mut pending_views,
            stop_requested,
        );
        if crate::run::capture_diagnostics_on() {
            eprintln!(
                "{}",
                Self::startup_arming_line(
                    ms(arming_start, crate::attach::monotonic_ns()),
                    arming_counts.views,
                    arming_counts.gated,
                    arming_counts.attempted,
                    arming_counts.attached
                )
            );
        }
        #[cfg(test)]
        crate::first_use_probe::discovery_loss(
            crate::first_use_probe::DiscoveryStage::LoaderArmingFinished,
            &*session,
        );
        // The fatal arm moves out of `fatal` below; the window gap needs
        // the outcome afterwards.
        let arm_failed = fatal.is_some();
        // The arming window ends when the export attach settles: after that
        // every initial provider's hooks are live. The discovery staging
        // below is bookkeeping a provider call cannot race, so it stays
        // outside the window. Stays `None` on the fatal path, which files
        // its own gap instead.
        let mut armed_ns: Option<u64> = None;
        if fatal.is_none() {
            let exports_start = crate::attach::monotonic_ns();
            // The return (whether any hook newly attached) does not gate
            // the B4 window gap below: export hooks detect publication,
            // they count no calls, so only an added plan slot names it.
            self.attach_initial_exports(
                &mut *session,
                &mut additions_allowed,
                &mut pending_views,
                &mut closure,
            );
            armed_ns = crate::attach::monotonic_ns();
            // Stage what the export attach let accumulate; the first
            // batch applies it in ring order (RB-2). Anything past the
            // shared allowance waits in the ring for the next staging
            // call after that batch.
            let held = self.discovery_held_len();
            if let Err(error) = session.stage_discovery(LIVE_DISCOVERY_DRAIN_QUANTUM, held) {
                self.mark_partial(INITIAL_ARMING_SUBJECT, &format!("{error:#}"));
            }
            // No stage span here: the export attach records its own
            // Attach spans inside, and stages never overlap.
            if crate::run::capture_diagnostics_on() {
                eprintln!(
                    "{}",
                    Self::startup_segment_line(
                        "initial_exports",
                        ms(exports_start, crate::attach::monotonic_ns())
                    )
                );
            }
        } else if let Some(error) = fatal {
            self.mark_partial(INITIAL_ARMING_SUBJECT, &format!("{error:#}"));
        }
        #[cfg(test)]
        crate::first_use_probe::discovery_loss(
            crate::first_use_probe::DiscoveryStage::InitialExportsFinished,
            &*session,
        );
        // The cleanup pass's nested pulls share one budget seeded
        // from the shared allowance after all staging settled.
        let nested_budget = Cell::new(self.shared_allowance_remaining(session, records.len()));
        let mut collect =
            |session: &mut dyn EngineSession| Self::nested_pull_capped(session, &nested_budget);
        let backlog_start = crate::attach::monotonic_ns();
        if let Err(error) = self.process_discovery_records(
            &mut *session,
            &mut records,
            &mut pending_views,
            &mut additions_allowed,
            &mut collect,
            &mut closure,
        ) {
            self.mark_partial(INITIAL_ARMING_SUBJECT, &format!("{error:#}"));
        }
        // Startup B4: a clean wide-scope post-ready completion names its
        // arming window as a counted gap only when the completion added
        // counting coverage — a plan slot that appeared during it —
        // because calls reaching that slot before it attached were not
        // counted. Newly attached dynamic export hooks alone file no gap:
        // they detect provider publication, they count no calls, and every
        // counting probe was already live since session start — demanding
        // a gap for them marked every quiet wide-scope capture PARTIAL
        // over calls that were all counted. A completion that added no
        // slot (the common quiet case: every provider already counted
        // from the start) files no gap. Pid scope completes before the
        // ready line, so it has no window. Judged here, after the
        // backlog, so slots the cleanup pass added count too; a stop,
        // staging or backlog failure already filed this subject above, so
        // the window stays unfiled then.
        if !arm_failed && !matches!(self.inputs.scope, Scope::Pid(_)) {
            #[cfg(test)]
            let window_ms = self
                .apply_knobs
                .initial_arming_window_ms_for_test
                .or_else(|| ms(arming_start, armed_ns))
                .filter(|window| *window > 0);
            #[cfg(not(test))]
            let window_ms = ms(arming_start, armed_ns).filter(|window| *window > 0);
            let slot_added =
                self.publish.plan.slots.iter().any(|slot| {
                    !slots_before.contains(&(slot.index, slot.object, slot.file_offset))
                });
            if slot_added
                && let Some(window_ms) = window_ms
                && !self
                    .publish
                    .counters
                    .object_skips
                    .iter()
                    .any(|skip| skip.subject == INITIAL_ARMING_SUBJECT)
            {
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
        record_object_skips(
            &mut self.publish.plan,
            &self.publish.counters.object_skips,
            &mut self
                .publish
                .capture_facts
                .visible_history_mut()
                .scan_gap_tombstones,
        );
        if let Err(error) = self.publish_current_capture_facts() {
            self.mark_partial(INITIAL_ARMING_SUBJECT, &format!("{error:#}"));
        }
        // No stage span here: the batch records its own spans inside,
        // and stages never overlap.
        if crate::run::capture_diagnostics_on() {
            eprintln!(
                "{}",
                Self::startup_segment_line(
                    "initial_backlog",
                    ms(backlog_start, crate::attach::monotonic_ns())
                )
            );
        }
        Ok(())
    }
}
