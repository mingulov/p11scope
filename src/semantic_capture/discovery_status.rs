//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! What the DISCOVERY service has seen since the last collection.

use super::*;

owned_state! {
    /// A discovery-only live service can run while the previous H0 batch is
    /// retained. Keep failures until the next collection audits its real prefix.
    pub(super) struct DiscoveryStatus {
        pending: CollectionStatus,
    }
}

impl DiscoveryStatus {
    pub(super) fn new() -> Self {
        Self {
            pending: CollectionStatus::Complete,
        }
    }

    pub(super) fn note(&mut self, status: CollectionStatus) {
        self.pending = self.pending.combine(status);
    }

    /// The service was refused: a transport read error.
    pub(super) fn note_refused(&mut self) {
        self.pending = CollectionStatus::ReadError;
    }

    /// Hand the status to a collection, which audits its real prefix.
    pub(super) fn take(&mut self) -> CollectionStatus {
        std::mem::replace(&mut self.pending, CollectionStatus::Complete)
    }

    pub(super) fn get(&self) -> CollectionStatus {
        self.pending
    }

    pub(super) fn complete(&self) -> bool {
        self.pending == CollectionStatus::Complete
    }
}
