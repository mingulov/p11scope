//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Which joined partition of a tick is refreshed first.

owned_state! {
    /// Fairness among tick-local Joined partitions when Pending scans leave
    /// fewer scan slots than the later calls need. This carries no authority.
    pub(super) struct JoinedRotation {
        cursor: Option<(u64, u64, u32)>,
    }
}

impl JoinedRotation {
    pub(super) fn new() -> Self {
        Self { cursor: None }
    }

    /// Put sorted keys in sweep order: those after the cursor first.
    pub(super) fn order(&self, keys: &mut [(u64, u64, u32)]) {
        let split = self
            .cursor
            .map_or(0, |cursor| keys.partition_point(|key| *key <= cursor));
        keys.rotate_left(split);
    }

    pub(super) fn scanned(&mut self, key: (u64, u64, u32)) {
        self.cursor = Some(key);
    }
}
