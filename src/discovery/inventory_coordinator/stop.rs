//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;

owned_state! {
    /// Whether the run is stopping, and the signal counter that says so.
    pub(crate) struct StopState {
        /// Coordinator stop (H6 slice 2): set once, never cleared. No new scan,
        /// attach, successor/name admission, or retry starts afterwards; staged
        /// facts still drain through `commit_batch`.
        stopped: bool,
        /// The operator's live signal counter (the run's `StopFlag` source):
        /// the departed-caller fold paces its planning strides against it,
        /// so a stop delivered mid-fold aborts the plan within one stride
        /// instead of waiting out whole-table scans. `None` (tests and
        /// stagings without a run) leaves the local `stopped` flag as the
        /// only source.
        stop_source: Option<Arc<AtomicUsize>>,
    }
}

impl StopState {
    pub(crate) fn new() -> Self {
        Self {
            stopped: false,
            stop_source: None,
        }
    }

    /// Set once; from then on no scan, attach, admission or retry starts.
    pub(crate) fn is_stopped(&self) -> bool {
        self.stopped
    }
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Wire the operator's live signal counter (the run's `StopFlag`
    /// source) so the fold's planning strides observe a stop
    /// delivered mid-call. The run setup calls this once; stagings
    /// without a run keep `None` and the local flag stays the only
    /// source.
    pub(crate) fn set_stop_source(&mut self, source: Arc<AtomicUsize>) {
        self.stop.stop_source = Some(source);
    }

    /// An owned stop query over the current sources: the local
    /// flag's current value plus the live counter, if wired. The
    /// streaming wrapper paces its terminal certification against
    /// the same query before the fold runs.
    pub(crate) fn stop_query(&self) -> Arc<dyn Fn() -> bool> {
        let stopped = self.stop.stopped;
        let source = self.stop.stop_source.clone();
        Arc::new(move || {
            stopped
                || source
                    .as_ref()
                    .is_some_and(|count| count.load(Ordering::SeqCst) > 0)
        })
    }

    /// Retire the callers whose process ended after the last scan pass, so
    /// the final view does not show a finished process as still running.
    /// Returns whether anything changed.
    pub(crate) fn retire_ended_callers(&mut self, now_ns: u64) -> bool {
        let events = self.adapter.retire_ended(now_ns);
        self.apply_reconcile_events(&events, now_ns);
        !events.is_empty()
    }

    /// Stop the coordinator (H6 slice 2): no new scan, attach,
    /// successor/name admission, or retry starts afterwards. Held exec
    /// handoffs release their custody now; staged facts still drain
    /// through `commit_batch`. The classic loop calls this exactly
    /// once per run through `LaneHost::stop_coordinator`.
    #[cfg_attr(not(test), allow(dead_code))] // Reached via `LaneHost::stop_coordinator` on every stop path.
    pub(crate) fn stop(&mut self) {
        if self.stop.stopped {
            return;
        }
        self.stop.stopped = true;
        self.stop_pending_leader_exits();
        let held = self.successor.release_all();
        self.semantic_bindings.release_unused_successors();
        if held > 0 {
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "held exec handoffs released at stop".into(),
                reason: format!(
                    "{held} held exec handoff(s) released their custody at stop; \
                     no successor commits and no retry is scheduled"
                ),
                budget: None,
                units: None,
            });
        }
    }
}
