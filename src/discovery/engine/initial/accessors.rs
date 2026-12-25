//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/initial.rs

use super::*;

impl Engine {
    /// Starts one dispatch entry's shared teardown-deferral window.
    ///
    /// The single owner of the per-window budget: every dispatch pass
    /// that can scan calls this exactly once at its entry, before any
    /// scan — a discovery batch (`apply_discovery_batch_inner`, covering
    /// its record, pending-loader, arm-catch-up and terminal phases), a
    /// backlog quantum (`service_backlog_quantum_inner`), a
    /// collected-finish pass (`service_collected_finish_records_inner`,
    /// covering its record and terminal-batch drains), an inventory tick
    /// (`refresh_inventory`, which reseeds its own window even nested in
    /// a batch), an owned-tree watch run (`owned_tree_watch`), a
    /// coordinator staging pass (the `Lifecycle` arm of
    /// `InventoryCoordinator::stage_native`), a coordinator
    /// physical-publication pass
    /// (`InventoryCoordinator::prepare_physical_publication`, covering
    /// its owner and refresh scans), and a coordinator catalog pass
    /// (`InventoryCoordinator::apply_catalog`, covering `scan_pass`
    /// too). The initial discover pass (`discover_plan`) keeps its
    /// equivalent inline reset: source-needle tests pin its exact text.
    /// Scans share the window budget through the field; the next
    /// entry's call discards the leftover, so no pass inherits a spent
    /// budget and files false loud gaps. Each entry opens its own
    /// window, so the cap is per window, not per outermost batch.
    pub(crate) fn begin_teardown_pass(&mut self) {
        self.teardown_deferral = TeardownDeferralBudget::new();
    }

    pub(in crate::discovery::engine) fn cancellation_requested(&self) -> bool {
        self.inputs
            .cancel_flag()
            .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// Marks the batches a pause cycle applies while the owned child is
    /// stopped: its records were held by that stop, and whatever they
    /// publish is attached before the child resumes.
    pub(crate) fn set_pause_owned_batch(&mut self, owned: bool) {
        self.owned_run.set_paused_batch(owned);
    }

    /// The capture's operator-stop flag: a live frame that sees it set
    /// defers its remaining work so the loop can end sooner (H-1).
    pub(crate) fn set_cancel_flag(&mut self, stop: crate::run::StopToken) {
        self.inputs.set_cancel_flag(stop.into_inner());
    }

    /// Grants this engine's retained views (current and later admitted)
    /// the right to park their mount-table reads across passes, charged
    /// to `reserver`'s pool. Transient views (watch scans, probationary
    /// probes) are opened fresh per scan and never get the grant.
    pub(crate) fn set_mount_park_reserver(&mut self, reserver: SemanticResourceReserver) {
        for view in self.view_table.views() {
            view.grant_mount_table_parking(reserver.share());
        }
        self.inputs.grant_mount_parking(reserver);
    }

    /// Whether the coordinator wired a mount-table park reserver into
    /// this engine (test seam for the N3 wiring).
    #[cfg(test)]
    pub(crate) fn mount_park_reserver_for_test(&self) -> bool {
        self.inputs.mount_park_reserver.is_some()
    }

    pub fn plan(&self) -> &plan::AttachPlan {
        self.publish.plan()
    }

    pub fn pinned(&self) -> &PinnedObjects {
        self.publish.pinned()
    }

    pub fn discovery(&self) -> &render::DiscoveryEvidence {
        self.publish.discovery()
    }

    /// The capture's `--exclude-module` records and inputs, for inventory
    /// presentation (which renders from the coordinator, not from this
    /// engine's projected `DiscoveryEvidence`).
    pub(crate) fn budget_excluded_snapshot(
        &self,
    ) -> (
        &[crate::discovery::scan::ExcludedRecord],
        &[std::path::PathBuf],
    ) {
        (self.budget.excluded(), self.budget.excludes())
    }

    /// The capture's `--module` inputs for evidence-time matching
    /// against mapped files.
    pub(crate) fn module_inputs(&self) -> &[std::path::PathBuf] {
        self.inputs.module_hints()
    }

    pub(crate) fn module_sightings(&self) -> &crate::discovery::module_input::Sightings {
        self.budget.module_sightings()
    }

    /// What to do about key tracking when no `--module` file was used.
    pub(crate) fn module_next_step(&self) -> Option<String> {
        let hints = self.inputs.module_hints();
        if hints.is_empty() || !self.inputs.module_only().is_empty() {
            return None;
        }
        let unused = self.module_sightings().unused(hints);
        (unused.len() == hints.len()).then(|| crate::discovery::module_input::next_step(&unused))
    }

    /// The summary's first lines: see [`module_input::summary_notes`].
    ///
    /// [`module_input::summary_notes`]: crate::discovery::module_input::summary_notes
    pub(crate) fn module_summary_notes(&self, unmatched: &[String]) -> Vec<(String, String)> {
        if !self.inputs.module_only().is_empty() {
            return Vec::new();
        }
        crate::discovery::module_input::summary_notes(
            self.module_sightings(),
            self.inputs.module_hints(),
            unmatched,
        )
    }

    /// One stderr line for each `--module` input that no process has been
    /// seen to use.
    pub(crate) fn module_waiting_lines(&self) -> Vec<String> {
        if !self.inputs.module_only().is_empty() {
            return Vec::new();
        }
        let unused = self.module_sightings().unused(self.inputs.module_hints());
        unused.iter().map(|one| one.waiting_line()).collect()
    }

    pub(crate) fn retain_return_probe_admission(
        &mut self,
        admission: crate::uretprobe_hazard::ReturnProbeAdmission,
    ) {
        self.inputs.allow_return_probes(admission);
    }
}
