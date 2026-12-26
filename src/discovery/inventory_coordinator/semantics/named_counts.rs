//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The places a `--manifest` proves on its own, for the plain call counts.

use super::*;
use crate::plan::{
    AdmissionPolicy, AdmissionScope, AttachPlan, build_from_sources_for_policy_scoped,
};

impl SemanticInputs {
    /// One plan per manifest whose files are all present and unchanged. The
    /// files are the ones key tracking holds, so nothing is read twice. The
    /// rest is left to the scan, which also says what is wrong with it.
    pub(in crate::discovery::engine::inventory_coordinator) fn count_plans(
        &mut self,
        engine: &mut Engine,
        policy: AdmissionPolicy,
    ) -> Vec<(AttachPlan, PinnedObjects)> {
        self.retained_or_load(engine)
            .inputs
            .iter()
            // `inventory` refuses a manifest that names getters.
            .filter(|input| input.stale.is_empty() && input.manifest.getters.is_empty())
            .filter(|input| input.pins.check_unchanged() == Ok(true))
            .map(|input| {
                let manifests = std::slice::from_ref(&input.manifest);
                let plan = build_from_sources_for_policy_scoped(
                    &[],
                    manifests,
                    &input.pins,
                    policy,
                    AdmissionScope::Shared,
                );
                (plan, input.pins.clone())
            })
            .collect()
    }
}
