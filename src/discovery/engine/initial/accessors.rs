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
            .cancel_flag
            .as_ref()
            .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// Marks the batches a pause cycle applies while the owned child is
    /// stopped: its records were held by that stop, and whatever they
    /// publish is attached before the child resumes.
    pub(crate) fn set_pause_owned_batch(&mut self, owned: bool) {
        self.owned_run.pause_owned_batch = owned;
    }

    /// The capture's operator-stop flag: a live frame that sees it set
    /// defers its remaining work so the loop can end sooner (H-1).
    pub(crate) fn set_cancel_flag(&mut self, stop: crate::run::StopToken) {
        self.inputs.cancel_flag = Some(stop.into_inner());
    }

    /// Grants this engine's retained views (current and later admitted)
    /// the right to park their mount-table reads across passes, charged
    /// to `reserver`'s pool. Transient views (watch scans, probationary
    /// probes) are opened fresh per scan and never get the grant.
    pub(crate) fn set_mount_park_reserver(&mut self, reserver: SemanticResourceReserver) {
        for view in &self.view_table.views {
            view.grant_mount_table_parking(reserver.share());
        }
        self.inputs.mount_park_reserver = Some(reserver);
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

    /// Set the capture's `--forwarding-module` inputs on the engine
    /// budget (inventory path; the capture path sets it in
    /// `discover_plan`).
    pub(crate) fn set_forwarding(&mut self, forwarding: Vec<std::path::PathBuf>) {
        self.budget.set_forwarding(forwarding);
    }

    /// The capture's `--forwarding-module` inputs for evidence-time
    /// matching against mapped files.
    pub(crate) fn forwarding_inputs(&self) -> &[std::path::PathBuf] {
        self.budget.forwarding()
    }

    /// The capture's `--module` inputs for evidence-time matching
    /// against mapped files.
    pub(crate) fn module_inputs(&self) -> &[std::path::PathBuf] {
        &self.inputs.module_hints
    }

    pub(crate) fn retain_return_probe_admission(
        &mut self,
        admission: crate::uretprobe_hazard::ReturnProbeAdmission,
    ) {
        self.inputs.return_probe_admission = Some(admission);
    }
}
