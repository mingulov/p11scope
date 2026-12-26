//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;

owned_state! {
    /// Whether the coordinator stopped.
    pub(crate) struct StopState {
        /// Coordinator stop (H6 slice 2): set once, never cleared. No new scan,
        /// attach, successor/name admission, or retry starts afterwards; staged
        /// facts still drain through `commit_batch`.
        stopped: bool,
        /// The user's stop, as given to the engine.
        asked: Option<crate::run::StopToken>,
    }
}

impl StopState {
    pub(crate) fn new() -> Self {
        Self {
            stopped: false,
            asked: None,
        }
    }

    /// Set once; from then on no scan, attach, admission or retry starts.
    pub(crate) fn is_stopped(&self) -> bool {
        self.stopped
    }

    /// The user's stop for a scan of the machine: the first scan of a run
    /// may go on for a moment after it.
    pub(crate) fn for_scan(&self, first_scan: bool) -> Option<crate::discovery::scan::ScanStop> {
        self.asked
            .clone()
            .map(|stop| crate::discovery::scan::ScanStop::new(stop, first_scan))
    }
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Give the engine the user's stop. The run setup calls this once;
    /// from then on every scan and the fold's planning strides see a stop
    /// that arrives while they run. Without it only [`Self::stop`] counts.
    pub(crate) fn set_stop_token(&mut self, stop: crate::run::StopToken) {
        self.engine.set_cancel_flag(stop.clone());
        self.stop.asked = Some(stop);
    }

    /// An owned stop query: whether the coordinator stopped by now, or
    /// the user asked for a stop at the time of the question. The
    /// streaming wrapper paces its terminal certification against
    /// the same query before the fold runs.
    pub(crate) fn stop_query(&self) -> Arc<dyn Fn() -> bool> {
        let stopped = self.stop.stopped;
        let asked = self.stop.asked.clone();
        Arc::new(move || {
            stopped
                || asked
                    .as_ref()
                    .is_some_and(crate::run::StopToken::is_stopped)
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
