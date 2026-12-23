//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach.rs
//! Which process tracking could not be set up, and why.

owned_state! {
    #[derive(Default)]
    pub(super) struct TrackingGaps {
        lifecycle_tracking_unavailable: Option<String>,
        process_creation_tracking_unavailable: Option<String>,
    }
}

impl TrackingGaps {
    pub(super) fn lifecycle(&self) -> Option<&str> {
        self.lifecycle_tracking_unavailable.as_deref()
    }

    pub(super) fn process_creation(&self) -> Option<&str> {
        self.process_creation_tracking_unavailable.as_deref()
    }
}
