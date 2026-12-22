//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs
//! Owner of the pre-arm input's health and witness.

use super::*;

mod prearm_identity;
mod prearm_refresh;

pub(super) struct EnginePrearmState {
    pub(super) prearm: crate::prearm_module::PrearmState,
    /// Pre-arm witness verdicts (WU-13 P-C phase 2): None until a non-run
    /// start_session finalizes the witness; run sessions and failed
    /// startups leave it None (inert builder).
    pub(super) prearm_witness: Option<BTreeMap<PinnedObjectId, WitnessProof>>,
    /// Live pre-arm witness between `discover_plan` and `start_session`
    /// (WU-13 P-C phase 2, §6.2): started before the scope-start stamp,
    /// finalized after attach. None without `--prearm-module`, when
    /// startup is unavailable, or once finalized.
    pub(super) prearm_witness_live: Option<
        crate::attach::prearm_witness::StartupWitness<crate::attach::prearm_witness::LiveBackend>,
    >,
}
