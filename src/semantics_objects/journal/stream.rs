//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

use super::*;

/// The consumed record stream: how far it was read, whether it is
/// broken or over, and up to where history is void.
pub(super) struct Stream {
    pub(super) consumed_through: u64,
    pub(super) stream_boundary: Option<crate::events::EventsConsumptionCut>,
    pub(super) stream_broken: bool,
    /// Consumption upper bound of explicitly voided history
    /// (inclusive): births naming a cut below it refuse, so a key
    /// created after a void cannot certify the voided interval.
    /// Monotone; every fence-voiding seal advances it.
    pub(super) voided_through: Tracked<u64>,
    pub(super) invalidated: bool,
    pub(super) stopped: bool,
}

impl Stream {
    pub(super) fn new() -> Self {
        Self {
            consumed_through: 0,
            stream_boundary: None,
            stream_broken: false,
            voided_through: Tracked::new(0),
            invalidated: false,
            stopped: false,
        }
    }
}
