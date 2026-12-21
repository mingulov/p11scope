//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Wire the operator's live signal counter (the run's `StopFlag`
    /// source) so the fold's planning strides observe a stop
    /// delivered mid-call. The run setup calls this once; stagings
    /// without a run keep `None` and the local flag stays the only
    /// source.
    pub(crate) fn set_stop_source(&mut self, source: Arc<AtomicUsize>) {
        self.stop_source = Some(source);
    }

    /// An owned stop query over the current sources: the local
    /// flag's current value plus the live counter, if wired. The
    /// streaming wrapper paces its terminal certification against
    /// the same query before the fold runs.
    pub(crate) fn stop_query(&self) -> Arc<dyn Fn() -> bool> {
        let stopped = self.stopped;
        let source = self.stop_source.clone();
        Arc::new(move || {
            stopped
                || source
                    .as_ref()
                    .is_some_and(|count| count.load(Ordering::SeqCst) > 0)
        })
    }

    /// Stop the coordinator (H6 slice 2): no new scan, attach,
    /// successor/name admission, or retry starts afterwards. Held exec
    /// handoffs release their custody now; staged facts still drain
    /// through `commit_batch`. The classic loop calls this exactly
    /// once per run through `LaneHost::stop_coordinator`.
    #[cfg_attr(not(test), allow(dead_code))] // Reached via `LaneHost::stop_coordinator` on every stop path.
    pub(crate) fn stop(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        self.stop_pending_leader_exits();
        let held = self.pending_successors.len();
        self.pending_successors.clear();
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
