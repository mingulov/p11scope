//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach.rs
//! Whether the thread-owner map this session prepared is still healthy.

use super::*;

owned_state! {
    pub(super) struct PidOwner {
        pid_health: pid_continuity::OwnerHealth,
        prepared_owner_limit: u64,
    }
}

impl PidOwner {
    pub(super) fn new(prepared_owner_limit: u64) -> Self {
        Self {
            pid_health: pid_continuity::OwnerHealth::default(),
            prepared_owner_limit,
        }
    }

    pub(super) fn terminal(&self) -> bool {
        self.pid_health.terminal()
    }

    /// One health read against the prepared limit.
    pub(super) fn read(
        &mut self,
        ebpf: &Ebpf,
        tap: &PidLifecycleTap,
    ) -> std::result::Result<u64, PidContinuityRefusal> {
        read_pid_health_with(ebpf, &mut self.pid_health, self.prepared_owner_limit, tap)
    }
}
