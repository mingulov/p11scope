//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/initial.rs

use super::*;

/// Named gap for the startup initial loader arming (T3): every completion
/// path — a fatal arm, a stop, a staging/backlog/publish failure, and the
/// clean post-ready window — files under this one subject.
pub(in crate::discovery::engine) const INITIAL_ARMING_SUBJECT: &str = "initial loader arming";

/// Minimum spacing between discovery batches serviced between initial
/// loader arms: a late provider arriving during post-ready arming is
/// admitted within about this long of its record instead of waiting for
/// the whole initial set, while one arm's fixed costs stay amortized
/// between batches. Provisional — ratify by measurement.
pub(in crate::discovery::engine) const INITIAL_ARMING_YIELD_INTERVAL_NS: u64 = 250_000_000;

/// Minimum initial views visited between discovery batches serviced
/// during initial arming (the first batch is unrationed): bounds how far
/// ambient churn can stretch the arming window — at the 256-view cap at
/// most 32 batches interleave — while a late provider still waits at
/// most a few arms. Provisional — ratify by measurement.
pub(in crate::discovery::engine) const INITIAL_ARMING_YIELD_VIEWS: u64 = 8;

/// Per-arm aggregate counts for the startup `loader_arming` marker.
pub(in crate::discovery::engine) struct InitialArmCounts {
    pub(in crate::discovery::engine) views: u64,
    pub(in crate::discovery::engine) gated: u64,
    pub(in crate::discovery::engine) attempted: u64,
    pub(in crate::discovery::engine) attached: u64,
}

/// The programs whose loader hooks are set at the start.
pub(in crate::discovery::engine) enum FirstPrograms<'a> {
    /// They run already; a stop ends the pass between two of them.
    Running {
        stop_requested: &'a dyn Fn() -> bool,
    },
    /// The one program of `run`, held before its exec until its hooks are set.
    Held(&'a OwnedChild),
}

impl<'a> FirstPrograms<'a> {
    pub(in crate::discovery::engine) fn held(&self) -> Option<&'a OwnedChild> {
        match self {
            Self::Running { .. } => None,
            Self::Held(child) => Some(child),
        }
    }
}

/// Whole milliseconds between two clock readings; `None` when one is missing.
pub(in crate::discovery::engine) fn elapsed_ms(
    start: Option<u64>,
    end: Option<u64>,
) -> Option<u64> {
    Some(end?.saturating_sub(start?) / 1_000_000)
}

impl Engine {
    pub fn start_session(
        &mut self,
        policy: CapturePolicy,
        ring_bytes: Option<u32>,
        backend: BackendSelection,
    ) -> Result<Session> {
        self.note_graph_inputs_mutated();
        self.start_session_with(policy, None, ring_bytes, backend)
    }

    pub(crate) fn start_owned_session(
        &mut self,
        policy: CapturePolicy,
        child: &mut OwnedChild,
        ring_bytes: Option<u32>,
        backend: BackendSelection,
    ) -> Result<Session> {
        self.note_graph_inputs_mutated();
        self.owned_run.begin(child.pid());
        self.start_session_with(policy, Some(child), ring_bytes, backend)
    }

    /// Arms every retained view's loader at capture start, staging the
    /// DISCOVERY ring after each view so the per-view locator scans, plan
    /// rebuilds and attaches never let it overflow (RB-2). Returns the first
    /// fatal arming error; the caller still runs its cleanup pass. A stop
    /// between views ends the pass early with the unvisited remainder as a
    /// named gap (not a fatal): staging already done persists for the drain.
    pub(in crate::discovery::engine) fn arm_initial_views(
        &mut self,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
        stop_requested: &dyn Fn() -> bool,
    ) -> (Option<anyhow::Error>, InitialArmCounts) {
        // The initial set is the views retained when arming starts, by ID:
        // servicing discovery between arms (below) can admit and retire
        // views, so positions are re-derived per view instead of walked.
        let initial_ids: Vec<ProcessViewId> = self
            .view_table
            .views()
            .iter()
            .map(ProcessView::id)
            .collect();
        self.getter.begin_arming();
        let views = initial_ids.len() as u64;
        if self.module_only_active() {
            // Module-only attaches by pinned file identity, before any
            // mapping: arming a retained view's loader would scan its
            // mappings for a settlement this mode never performs, and
            // arm contexts no live tick will service.
            return (
                None,
                InitialArmCounts {
                    views,
                    gated: views,
                    attempted: 0,
                    attached: 0,
                },
            );
        }
        let mut stale = 0u64;
        let mut attached = 0u64;
        let arms_before = self.loader.arms();
        let mut last_yield_ns: Option<u64> = None;
        let mut yielded_once = false;
        let mut visited_since_yield = 0u64;
        for (index, view_id) in initial_ids.iter().copied().enumerate() {
            if stop_requested() {
                let done = index as u64;
                let remaining = views.saturating_sub(done);
                self.mark_partial(
                    INITIAL_ARMING_SUBJECT,
                    &format!(
                        "capture stop arrived during initial loader arming after {done} of {views} views; {remaining} views not visited"
                    ),
                );
                return (
                    None,
                    self.initial_arm_counts(views, stale, arms_before, attached),
                );
            }
            let Some(position) = self.view_table.position(view_id) else {
                stale = stale.saturating_add(1);
                continue;
            };
            if !self.view_table.views()[position].still_the_same() {
                stale = stale.saturating_add(1);
                continue;
            }
            // Presented to the arm phase, whatever the outcome: the export
            // attach must treat this view as attempted (a failed arm keeps
            // its honest gap) and stamp only the never-presented remainder.
            self.getter.note_arm_presented(view_id);
            match self.arm_loader_or_partial(position, session, additions_allowed, pending_views) {
                Err(error) => {
                    return (
                        Some(error),
                        self.initial_arm_counts(views, stale, arms_before, attached),
                    );
                }
                Ok(changed) => {
                    if changed {
                        attached = attached.saturating_add(1);
                    }
                }
            }
            // Staged plus Engine-held never exceeds the shared allowance;
            // whatever does not fit waits in the ring for the next staging
            // call after the first batch (producer ring loss counts a real
            // ring overflow meanwhile).
            let held = self.discovery_held_len();
            if let Err(error) = session.stage_discovery(LIVE_DISCOVERY_DRAIN_QUANTUM, held) {
                return (
                    Some(error),
                    self.initial_arm_counts(views, stale, arms_before, attached),
                );
            }
            visited_since_yield = visited_since_yield.saturating_add(1);
            // Arming every initial view can take seconds on a busy host;
            // a program that execs during that window must not wait for
            // the last arm. Between arms, service staged discovery with
            // one ordinary batch (records, loader scans, one inventory
            // tick); the remaining initial arms then continue. Exports
            // still attach only after every initial arm, in the caller's
            // order. Yields are rationed by visited views and wall time
            // so ambient churn cannot stretch arming without bound: at
            // the 256-view cap at most 32 batches interleave.
            let work_waiting = session.staged_discovery_len() > 0
                || !self.intake.pending().is_empty()
                || !self.refresh_queue.is_empty()
                || self.loader.scans_pending();
            if work_waiting && !stop_requested() {
                let now_ns = crate::attach::monotonic_ns();
                let interval_due = match (last_yield_ns, now_ns) {
                    (Some(last), Some(now)) => {
                        now.saturating_sub(last) >= INITIAL_ARMING_YIELD_INTERVAL_NS
                    }
                    _ => true,
                };
                if !yielded_once
                    || (visited_since_yield >= INITIAL_ARMING_YIELD_VIEWS && interval_due)
                {
                    last_yield_ns = now_ns;
                    yielded_once = true;
                    visited_since_yield = 0;
                    if let Err(error) = self.service_discovery_during_initial_arming(session) {
                        return (
                            Some(error),
                            self.initial_arm_counts(views, stale, arms_before, attached),
                        );
                    }
                }
            }
        }
        (
            None,
            self.initial_arm_counts(views, stale, arms_before, attached),
        )
    }

    /// Sets the loader hook of the program that `run` holds before its exec.
    /// Returns the error that stopped it, like [`Self::arm_initial_views`].
    pub(in crate::discovery::engine) fn arm_held_program(
        &mut self,
        child: &OwnedChild,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
    ) -> (Option<anyhow::Error>, InitialArmCounts) {
        let outcome =
            self.arm_owned_loader_before_release(child, session, additions_allowed, pending_views);
        let gated = self.module_only_active();
        // Only this program was presented to the arming; the export attach
        // asks for a later arming of every other one.
        self.getter.begin_arming();
        let view = self
            .view_table
            .views()
            .iter()
            .find(|view| view.pid() == child.pid())
            .map(ProcessView::id);
        if let Some(view) = view {
            // Counted once per run, armed or not. With `--module-only` no
            // loader hook is wanted, so there is nothing to count.
            if !gated {
                self.record_loader_arm(view, true);
            }
            self.getter.note_arm_presented(view);
        }
        let counts = InitialArmCounts {
            views: 1,
            gated: u64::from(gated),
            attempted: u64::from(!gated),
            attached: u64::from(matches!(outcome, Ok(OwnedLoaderPrearmOutcome::Armed))),
        };
        (outcome.err(), counts)
    }

    /// One ordinary discovery batch serviced between initial loader arms:
    /// pull one bounded quantum within the shared allowance and apply it
    /// exactly like a live frame batch (dispatch, deferred loader scans,
    /// one inventory tick). A transport failure applies the pulled prefix
    /// with a gap instead of aborting the arming, like a backlog pass.
    pub(in crate::discovery::engine) fn service_discovery_during_initial_arming(
        &mut self,
        session: &mut dyn EngineSession,
    ) -> Result<()> {
        let budget = Cell::new(self.shared_allowance_remaining(session, 0));
        let (records, malformed) = match Self::collect_discovery_records_budgeted(
            session,
            &budget,
            LIVE_DISCOVERY_DRAIN_QUANTUM,
        ) {
            Ok((records, malformed, _)) => (records, malformed),
            Err(error) => {
                let incomplete = error.downcast::<IncompleteTerminalDrain>()?;
                let pulled = incomplete.records;
                let pulled_malformed = incomplete.malformed;
                self.mark_deferral(
                    "live discovery transport",
                    skip_dedup::DeferralReason::TransportUnavailable {
                        records: pulled.len(),
                        malformed: pulled_malformed,
                    },
                );
                (pulled, pulled_malformed)
            }
        };
        // A live frame, like the capture loops run: the frame budget and
        // its starvation bound apply, so a full refresh queue parked
        // behind pressure rotation cannot block the inventory tick for
        // the whole arming window the way an unframed batch would
        // (tick_blocked with no starved escape outside a live frame).
        self.with_live_frame(|engine| engine.apply_discovery_batch(session, records, malformed))?;
        Ok(())
    }

    /// Aggregate the initial-arm counts: attempted arms are the
    /// `loader_arms` delta (gated views never increment it), so gated
    /// views are the remainder after stale and attempted ones, with those
    /// that a tick armed meanwhile.
    pub(in crate::discovery::engine) fn initial_arm_counts(
        &self,
        views: u64,
        stale: u64,
        arms_before: u64,
        attached: u64,
    ) -> InitialArmCounts {
        let attempted = self.loader.arms().saturating_sub(arms_before);
        let gated = views.saturating_sub(stale).saturating_sub(attempted);
        InitialArmCounts {
            views,
            gated,
            attempted,
            attached,
        }
    }

    /// `p11scope: timing: startup …` marker lines (startup T1): one
    /// `-v`-only line per initial-start segment, so the silent middle is
    /// named. Missing clock samples render as `n/a`, never zero.
    pub(in crate::discovery::engine) fn startup_segment_line(
        segment: &'static str,
        elapsed_ms: Option<u64>,
    ) -> String {
        match elapsed_ms {
            Some(ms) => format!("p11scope: timing: startup {segment}={ms}ms"),
            None => format!("p11scope: timing: startup {segment}=n/a"),
        }
    }

    /// Prints the segment that began at `start` and ends now, with `-v` only.
    pub(in crate::discovery::engine) fn print_startup_segment(
        segment: &'static str,
        start: Option<u64>,
    ) {
        if crate::run::capture_diagnostics_on() {
            eprintln!(
                "{}",
                Self::startup_segment_line(
                    segment,
                    elapsed_ms(start, crate::attach::monotonic_ns())
                )
            );
        }
    }

    /// The loader-arming marker with per-arm aggregate counts.
    pub(in crate::discovery::engine) fn startup_arming_line(
        elapsed_ms: Option<u64>,
        views: u64,
        gated: u64,
        attempted: u64,
        attached: u64,
    ) -> String {
        let ms = match elapsed_ms {
            Some(ms) => format!("{ms}ms"),
            None => "n/a".to_string(),
        };
        format!(
            "p11scope: timing: startup loader_arming={ms} views={views} gated={gated} attempted={attempted} attached={attached}"
        )
    }

    /// The post-ready arming-window line (startup B4, `-v`-only): names the
    /// window between the `capturing:` line and the end of initial arming,
    /// with the measured milliseconds and the uncounted-calls disclosure.
    /// The JSON report carries the same window as its counted
    /// `initial loader arming` gap (projected to the closed
    /// `discovery unavailable` reason); this line keeps the milliseconds.
    pub(in crate::discovery::engine) fn startup_post_ready_window_line(window_ms: u64) -> String {
        format!(
            "p11scope: post-ready arming window: initial loader arming finished {window_ms}ms after capturing:; calls made before a provider armed were not counted"
        )
    }
}
