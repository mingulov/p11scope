//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run/child.rs

use super::*;

/// The owned child and the coordinator that protects its live windows, plus
/// the settled child disposition the final evidence reports. Crate-private:
/// nothing here is reachable from outside the library.
///
/// Fields drop in this order, and it matters for an end without cleanup (an
/// early error, a panic): the coordinator goes first and removes a pause key
/// it still holds, then the child's drop resumes the child. The other way
/// round a hook could stop the child after its last resume.
pub(in crate::run) struct Owned {
    pub(in crate::run) coordinator: PauseCoordinator,
    pub(in crate::run) child: Option<OwnedChild>,
    pub(in crate::run) pending_handoff: Option<OwnedChild>,
    pub(in crate::run) policy: cli::PausePolicy,
    pub(in crate::run) kill_on_timeout: bool,
    pub(in crate::run) pid: u32,
    pub(in crate::run) exit_code: Option<i32>,
    pub(in crate::run) requested_kill: bool,
    pub(in crate::run) still_running: bool,
    /// Settlement failed after capture: the child's final disposition is
    /// unknown. The terminal still seals the report (with
    /// `child_still_running` absent and a named gap) instead of
    /// suppressing it; the run returns the settlement error to exit
    /// nonzero.
    pub(in crate::run) settlement_unknown: bool,
    /// The terminal handoff note the settlement returned when it
    /// committed a handoff: the terminal path prints it once, so the
    /// operator reads the true reason, never a reworded guess.
    pub(in crate::run) handoff_note: Option<String>,
    /// A capture error ended the run and its live child was handed back:
    /// the observer failed, so the run exits 1 even though the child
    /// survives.
    pub(in crate::run) error_handoff: bool,
    /// The run's own pre-spawn scope start: the claim start the terminal
    /// pre-arm hold composes with the coordinator's proven segment.
    pub(in crate::run) prearm_scope_start_ns: Option<u64>,
    /// Barrier-release instant bounding pre-release attach stamps: the
    /// terminal proof requires every declared first-stamp at or before it.
    /// Copied from the child after a proven release; `None` (unreleased or
    /// clock failure) withholds every proof.
    pub(in crate::run) prearm_release_ns: Option<u64>,
    /// The run's dedicated cgroup (`None` on the degraded exact-PID
    /// path): held to the run's end so members stay in scope, then
    /// removed best-effort. A nonempty directory (handed-back
    /// survivors) survives the removal and is disclosed, never forced.
    pub(in crate::run) run_cgroup: Option<crate::scope::RunCgroup>,
    /// A degraded run's retired group, held for cleanup-only: it still
    /// holds the placed child, so it drops after the reap (when the
    /// directory is empty again) instead of leaking. Never a scope and
    /// never a survivor source; the active group above reports those.
    /// Never read: the `Drop` removal is the whole point.
    #[allow(dead_code)]
    pub(in crate::run) run_cgroup_retired: Option<crate::scope::RunCgroup>,
    /// Run-tree first-map stop (`None` unless the run holds its own
    /// cgroup scope): members stop at their first map of an uncleared
    /// executable file until its provider probes attach. Independent of
    /// the pause policy: the pause chain holds the owned child, this
    /// holds its descendants. Dropping it resumes every member it
    /// still holds.
    pub(in crate::run) member_stops: Option<crate::attach::member_stop::MemberStopHooks>,
}

/// Non-cloneable terminal authority: exact original reap AND that owner's
/// successful loader acknowledgement. The original child stays owned until
/// reduction completes or this optional retirement is explicitly abandoned.
pub(crate) struct OriginalRootExit {
    pub(in crate::run) _child: OwnedChild,
    pub(in crate::run) seed: crate::attach::RootSeed,
}

impl OriginalRootExit {
    pub(in crate::run) fn take(
        child: &mut Option<OwnedChild>,
        seed: &mut Option<crate::attach::RootSeed>,
    ) -> Result<Option<Self>> {
        let (Some(owner), Some(ack)) = (child.as_ref(), seed.as_ref()) else {
            return Ok(None);
        };
        anyhow::ensure!(
            ack.acknowledges(owner),
            "root seed acknowledges a different original owner"
        );
        owner.pin().pidfd()?;
        if !owner.is_reaped() || owner.handed_off {
            return Ok(None);
        }
        Ok(Some(Self {
            _child: child.take().unwrap(),
            seed: seed.take().unwrap(),
        }))
    }
    pub(crate) fn domain(&self) -> &crate::events::EventsDomain {
        self.seed.domain()
    }
    #[cfg(test)]
    pub(crate) fn test_reaped(domain: crate::events::EventsDomain) -> Self {
        // A controlled fresh child and actual P_PIDFD reap; only the map/seed
        // acknowledgement is synthetic, never kernel qualification.
        let mut child = OwnedChild::spawn("/bin/true".into(), vec![]).unwrap();
        let ack = crate::attach::RootSeed::test_acknowledgement(&child, domain);
        child.release().unwrap();
        child.terminate_and_reap().unwrap();
        Self::take(&mut Some(child), &mut Some(ack))
            .unwrap()
            .unwrap()
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        // An error return that skipped settlement (a settlement step that
        // failed before its handoff committed) leaves a started command
        // running: `OwnedChild`'s drop resumes it and lets it live, so the
        // operator must still learn its PID.
        for note in self.notes_left() {
            emit_capture_diagnostic(&note);
        }
    }
}

impl Owned {
    /// What the operator has not been told yet when the run's state ends:
    /// a committed handoff's note that no path printed, and a child left
    /// running without any settlement.
    pub(in crate::run) fn notes_left(&mut self) -> Vec<String> {
        take_committed_handoff_note(&self.pending_handoff, &mut self.handoff_note)
            .into_iter()
            .chain(self.child.as_ref().and_then(unsettled_child_note))
            .collect()
    }

    /// Ends the run-member stops: the hook switches off and detaches,
    /// every held or pending member resumes, and the watchdog ends in
    /// order. Runs at the capture loop's end, before the terminal
    /// quiesce, so no member is stopped while no stop service runs.
    /// Idempotent.
    pub(in crate::run) fn end_member_stops(&mut self, engine: &mut Engine) {
        if let Some(mut hooks) = self.member_stops.take() {
            engine.release_member_stops(&mut hooks);
        }
    }

    /// Closes the pause epoch and settles the child, *before* any terminal
    /// evidence is built: `child_still_running` is a fact the final document
    /// reports, never a guess made after it was written. Resume comes first,
    /// so a child still held by an accepted stop is never waited on.
    pub(in crate::run) fn finish(
        &mut self,
        engine: &mut Engine,
        session: &mut Session,
        end: CaptureEnd,
        signals: &SignalState,
    ) -> Result<()> {
        // Handed-back survivors first: tree members still present when
        // the run ends are disclosed by count (never PIDs) before any
        // settlement below reaps the direct child. The count rides in
        // the gap reason; `None` (degraded exact-PID path) discloses
        // nothing on top of the degradation gap.
        // No member stays stopped past the capture: new stops switch
        // off and every held member resumes before settlement (already
        // done at the loop's end; this covers the paths that skip it).
        self.end_member_stops(engine);
        if let Some(group) = self.run_cgroup.as_ref() {
            let (count, gap) = run_tree_survivors_gap(group.survivors_excluding(self.pid));
            if let Some(reason) = gap {
                engine.note_run_tree_gap(&reason, count);
            }
        }
        let Some(child) = self.child.as_ref() else {
            return Ok(());
        };
        let natural_exit = finish_observation_natural_exit(end, child.pin().original_exited());
        engine.finish_owned_selection_coverage(natural_exit);
        // Request the stop gate before pause cleanup instead of detaching
        // there: the links move to the background cleanup worker after
        // publication, once the held child is resumed.
        session.stop_gate().request_stop();
        let cleanup = {
            let marker = marker_never_seen();
            let cancelled = cancelled_by(signals);
            let mut io = SessionPauseIo::new(engine, session, child, &marker, &cancelled);
            self.coordinator.cleanup(&mut io)
        };
        let settled = settle_owned_child(
            &mut self.child,
            end,
            cleanup.is_ok(),
            self.kill_on_timeout,
            signals,
            &mut self.pending_handoff,
            &mut self.exit_code,
            &mut self.requested_kill,
            &mut self.still_running,
        )
        .map(|note| {
            self.error_handoff = end == CaptureEnd::Error && note.is_some();
            self.handoff_note = note;
        });
        if settled.is_err() {
            // The child's disposition could not be settled: the terminal
            // still seals with status unknown (see `settlement_unknown`).
            self.settlement_unknown = true;
        }
        // A reaped child is an expected target exit: without the mark, a
        // terminal pass that runs after the release bails on the empty
        // PID scope instead of sealing the report. A handed-back (living)
        // child keeps no mark — it is still running.
        if self.exit_code.is_some() {
            engine.note_owned_target_reaped();
        }
        // Both outcomes are retained: a cleanup failure must not be lost
        // behind a reap failure, or the other way round (design §10.3).
        // The exit observation is not combined here: an unreadable pin
        // already invalidated the coverage above, and must not veto the
        // settlement — or the report the settlement publishes — behind it.
        combine_finish_errors(cleanup.map_err(pause_failure), settled)
    }
}

/// Settles the owned child for one capture end. Returns the terminal
/// handoff note when a handoff was committed — `None` for every end that
/// reaps or kills instead. A `--duration` handoff is staged here and
/// committed by the caller, but its note is already exact.
#[allow(clippy::too_many_arguments)]
pub(in crate::run) fn settle_owned_child(
    retained: &mut Option<OwnedChild>,
    end: CaptureEnd,
    cleanup_ok: bool,
    kill_on_timeout: bool,
    signals: &SignalState,
    pending: &mut Option<OwnedChild>,
    exit_code: &mut Option<i32>,
    requested_kill: &mut bool,
    still_running: &mut bool,
) -> Result<Option<String>> {
    *requested_kill = false;
    let end = if end == CaptureEnd::DurationExpired && signals.interrupted() {
        CaptureEnd::Signal
    } else {
        end
    };
    // Observer-side ends never kill: a capture error or an exhausted event
    // budget hands a live child back running (reaping only a natural exit),
    // so the observed program outlives the failed capture. A failed pause
    // cleanup is an observer failure too: without --kill-on-timeout, an
    // expired duration then settles the same way (resumed, handed back
    // live, never killed); its handoff claim keeps a racing stop signal
    // on the signal path.
    let observer_end = matches!(end, CaptureEnd::Error | CaptureEnd::LimitReached)
        || (end == CaptureEnd::DurationExpired
            && !cleanup_ok
            && !kill_on_timeout
            && signals.claim_handoff());
    if observer_end {
        return settle_observer_end_without_kill(
            retained,
            end,
            signals,
            pending,
            exit_code,
            requested_kill,
            still_running,
        );
    }
    // An expired `--duration` with a clean pause cleanup stages its
    // handoff for the outer commit.
    let can_hand_off = cleanup_ok && end.allows_handoff(kill_on_timeout) && signals.claim_handoff();
    if can_hand_off {
        let outcome = stage_handoff(retained, pending)?;
        match outcome {
            ChildOutcome::Exited(code) => {
                *exit_code = Some(code);
                *still_running = false;
                return Ok(None);
            }
            ChildOutcome::TimedOutRunning => {
                let pid = pending
                    .as_ref()
                    .map(|child| child.pid())
                    .context("owned child missing during settlement")?;
                *exit_code = None;
                *still_running = true;
                return Ok(Some(format_handoff_note(pid)));
            }
        }
    }
    let child = retained
        .as_mut()
        .context("owned child missing during settlement")?;
    // A requested timeout kill of a live child is a normal end. Probe
    // liveness before the reap: a child that already exited keeps its
    // own status unmarked. Only a death by the observer's own signal
    // counts as our kill: a voluntary exit (however high its code)
    // and a spontaneous signal death before our signal was sent both
    // propagate unmarked.
    let requested = end == CaptureEnd::DurationExpired && kill_on_timeout;
    let was_alive = requested && child.still_running();
    let settled: Result<ChildOutcome> =
        if (end == CaptureEnd::Signal || signals.interrupted()) && child.still_running() {
            settle_after_signal(child, signals)
        } else {
            child
                .terminate_and_reap()
                .map(ChildOutcome::Exited)
                .map_err(|error| anyhow!("run: reaping the owned child: {error}"))
        };
    if let Ok(ChildOutcome::Exited(code)) = &settled {
        let signalled = child.reaped_signalled == Some(true);
        let term_kill = *code == 128 + libc::SIGTERM && child.sent_term;
        let kill_kill = *code == 128 + libc::SIGKILL && child.sent_kill;
        *requested_kill = was_alive && signalled && (term_kill || kill_kill);
    }
    record_settlement_result(child, settled, exit_code, still_running).map(|()| None)
}

pub(in crate::run) fn observe_fork(
    domain: u64,
    tracker: &mut process::Tracker,
    state: &mut semantics::State,
    scope: &Scope,
    ev: &p11scope_ebpf_common::Event,
) -> bool {
    use p11scope_ebpf_common::event_type;
    if !matches!(
        ev.event_type,
        event_type::FORK | event_type::FORK_INTO_CGROUP
    ) {
        return false;
    }
    // System scope admits fork children exactly like cgroup scope: the whole
    // machine is in scope, so no destination check can fail.
    let multi_scope = matches!(scope, Scope::Cgroup { .. } | Scope::System);
    if ev.root_affiliation == 0 && (ev.event_type == event_type::FORK_INTO_CGROUP || !multi_scope) {
        return true;
    }
    let parent_pid = (ev.pid_tgid >> 32) as u32;
    if !state.accepts_domain(domain)
        || parent_pid == 0
        || ev.session == 0
        || ev.session > u64::from(u32::MAX)
        || ev.session as u32 == parent_pid
        || ev.image.task_cookie == 0
        || ev.child_image.task_cookie == 0
        || ev.image.task_cookie == ev.child_image.task_cookie
    {
        state.reject_history(ev);
        return true;
    }
    let (parent, retired, reseed_parent) =
        tracker.admit_history(domain, (ev.pid_tgid >> 32) as u32, ev.image, ev.ts_ns);
    // Batch retire, as in `identify_tracked`: a FORK can be the first
    // post-exec event, and its superseded generation must free R10 too.
    // No tombstones, as in `identify_tracked`.
    if !retired.is_empty() {
        state.retire_processes_for_exec(&retired.into_iter().collect::<BTreeSet<_>>());
    }
    if let Some(parent) = parent {
        tracker.history_root(parent, ev.root_affiliation);
        if reseed_parent {
            reseed_reopened_pseudonym(tracker, state, parent);
        }
    }
    if ev.event_type == event_type::FORK_INTO_CGROUP || !multi_scope {
        return true;
    }
    let (child, retired, reseed_child) =
        tracker.admit_history(domain, ev.session as u32, ev.child_image, ev.ts_ns);
    // Batch retire, as in `identify_tracked`: the child side of a FORK
    // can equally carry an exec bump. No tombstones, as in
    // `identify_tracked`.
    if !retired.is_empty() {
        state.retire_processes_for_exec(&retired.into_iter().collect::<BTreeSet<_>>());
    }
    if let Some(child) = child
        && reseed_child
    {
        reseed_reopened_pseudonym(tracker, state, child);
    }
    if let (Some(parent), Some(child)) = (parent, child)
        && tracker.history_birth(parent, child)
    {
        if state.fork_process(parent, child) {
            stash_pseudonym_counter(tracker, state, child);
        }
        return true;
    }
    state.reject_history(ev);
    true
}
