//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The places a `--manifest` proves on its own, for the plain call counts.

use super::*;
use crate::plan::{
    AdmissionPolicy, AdmissionScope, AttachPlan, build_from_sources_for_policy_scoped,
};

impl SemanticInputs {
    /// One plan of all manifests whose files are present and unchanged. The
    /// files are the ones key tracking holds, so nothing is read twice. They
    /// are joined with each other and with those `held` already before the plan
    /// is made: one file that two manifests name through two paths of an
    /// overlay gets one set of hooks. A manifest left out here is left to the
    /// scan, which also says what is wrong with it.
    pub(in crate::discovery::engine::inventory_coordinator) fn count_plan(
        &mut self,
        engine: &mut Engine,
        held: Option<&PinnedObjects>,
        policy: AdmissionPolicy,
    ) -> Option<(AttachPlan, PinnedObjects)> {
        let unchanged = |pins: &&PinnedObjects| pins.check_unchanged_soon() == Ok(true);
        let pins = held.filter(unchanged).cloned();
        let mut pins = pins.unwrap_or_else(PinnedObjects::empty);
        let mut manifests = Vec::new();
        for input in &self.retained_or_load(engine).inputs {
            // `inventory` refuses a manifest that names getters.
            if !input.stale.is_empty()
                || !input.manifest.getters.is_empty()
                || !unchanged(&&input.pins)
            {
                continue;
            }
            let mut joined = pins.clone();
            if !joined.absorb(input.pins.clone()).is_empty() {
                continue;
            }
            pins = joined;
            let mut manifest = input.manifest.clone();
            retarget_to_pins(&mut manifest, &[], &pins, &input.pins);
            manifests.push(manifest);
        }
        if manifests.is_empty() {
            return None;
        }
        // The scan joins the same files again and reports what it could not
        // compare.
        crate::discovery::identity::fold_named(&mut pins, engine.inputs.may_ask_kernel());
        let plan = build_from_sources_for_policy_scoped(
            &[],
            &manifests,
            &pins,
            policy,
            AdmissionScope::Shared,
        );
        Some((plan, pins))
    }
}

#[cfg(test)]
impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Opens the files of the manifests now and lets a test change what is
    /// known about them.
    pub(in crate::discovery::engine::inventory_coordinator) fn change_manifest_pins_for_test(
        &mut self,
        change: impl Fn(&mut PinnedObjects),
    ) {
        let inputs = self.scan_mint.inputs_mut();
        inputs.retained_or_load(&mut self.engine);
        for input in &mut inputs.retained.as_mut().unwrap().inputs {
            change(&mut input.pins);
        }
    }
}
