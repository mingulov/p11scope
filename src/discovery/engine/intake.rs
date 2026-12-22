//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs
//! Owner of the discovery records not worked off yet and of what the intake lost.

// The moved state struct uses the engine's imports.
#[allow(unused_imports)]
use super::*;

pub(in crate::discovery::engine) struct DiscoveryIntake {
    pub(in crate::discovery::engine) pending_discovery_records: Vec<QueuedDiscoveryRecord>,
    pub(in crate::discovery::engine) malformed_discovery: u64,
    pub(in crate::discovery::engine) physical_gap: crate::attach::PhysicalGapSummary,
    pub(in crate::discovery::engine) continuity_deferred: bool,
    pub(in crate::discovery::engine) discovery_truncated: u64,
}

impl DiscoveryIntake {
    /// The state of a capture that has not started.
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            pending_discovery_records: Vec::new(),
            malformed_discovery: 0,
            physical_gap: crate::attach::PhysicalGapSummary::default(),
            continuity_deferred: false,
            // A fresh engine owes its first tail publication: the revision
            // starts dirty so the first batch tail publishes unconditionally,
            // exactly like the un-gated tail it replaces.
            discovery_truncated: 0,
        }
    }
}
