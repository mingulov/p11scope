//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan_pass.rs
//!
//! Scan pass owner: I/O charging and decode admission.

use super::*;

impl ScanPassOwner {
    /// Remaining I/O for this pass: the window remainder on
    /// Inventory, the per-pass allowance on Detailed.
    pub(crate) fn remaining_window_io(&self) -> Result<u64, String> {
        match self.policy {
            DiscoveryPolicy::DetailedLegacy => {
                Ok(self.limits.total_bytes.saturating_sub(self.pass_io_bytes))
            }
            DiscoveryPolicy::Inventory(_) => self
                .active_window
                .as_ref()
                .map(|window| window.limits.io_bytes.saturating_sub(window.io_bytes))
                .ok_or_else(|| "inventory discovery I/O requires an active window".into()),
        }
    }

    /// Charges an I/O read, naming a terminal stop when the allowance
    /// itself can never admit.
    #[cfg(test)]
    pub(crate) fn charge_io(&mut self, bytes: u64) -> ChargeOutcome {
        if self.scan_stop_reason.is_some() {
            let reason = self.scan_stop_reason.unwrap_or(IO_CEILING_REASON);
            return ChargeOutcome::Stopped {
                reason,
                terminal: self.latched_stop_is_terminal(reason),
            };
        }
        if !self.collection_checkpoint(bytes.div_ceil(32)) {
            return ChargeOutcome::Stopped {
                reason: COLLECTION_STOP_REASON,
                terminal: true,
            };
        }
        let allowance = self.io_allowance();
        if allowance == 0 {
            self.set_scan_stop(IO_CEILING_REASON);
            return ChargeOutcome::Stopped {
                reason: IO_CEILING_REASON,
                terminal: true,
            };
        }
        let left = self.remaining_window_io().unwrap_or(0);
        if bytes > left {
            self.set_scan_stop(IO_CEILING_REASON);
            return ChargeOutcome::Stopped {
                reason: IO_CEILING_REASON,
                terminal: false,
            };
        }
        self.record_io_inner(bytes as usize);
        ChargeOutcome::Admitted
    }

    pub(super) fn record_io_inner(&mut self, bytes: usize) {
        self.pass_io_bytes = self.pass_io_bytes.saturating_add(bytes as u64);
        self.attempted_io_bytes = self.attempted_io_bytes.saturating_add(bytes as u64);
        if let Some(window) = self.active_window.as_mut() {
            window.io_bytes = window.io_bytes.saturating_add(bytes as u64);
        }
    }

    /// Records read bytes (delegated by the budget): the capture
    /// total, the per-pass allowance, and the window when active.
    pub(crate) fn record_io(&mut self, bytes: usize) {
        // Bound input/parse amplification as well as decoded work. Existing
        // I/O ceilings remain independent. Checks cannot interrupt a read.
        self.collection_checkpoint((bytes as u64).div_ceil(32));
        self.record_io_inner(bytes);
    }

    /// Window-only I/O debit (delegated by the budget): the
    /// demand-paged table walk and the bounded ELF snapshot reader.
    pub(crate) fn record_window_io(&mut self, bytes: usize) {
        self.collection_checkpoint(0);
        self.record_io_inner(bytes);
    }

    /// Window-only allowance for identity hashing (delegated by the
    /// budget): a partial digest is never trusted, so the per-object
    /// leg must not refuse a large provider the window still admits.
    pub(crate) fn allowed_capture_io(&mut self, wanted: usize) -> usize {
        if !self.collection_checkpoint(1) {
            return 0;
        }
        if matches!(self.policy, DiscoveryPolicy::Inventory(_)) && self.active_scan.is_none() {
            return 0;
        }
        let allowed = self
            .remaining_window_io()
            .unwrap_or(0)
            .try_into()
            .map_or(usize::MAX, |left| wanted.min(left));
        if allowed == 0 && wanted != 0 && matches!(self.policy, DiscoveryPolicy::Inventory(_)) {
            self.set_scan_stop(IO_CEILING_REASON);
        }
        allowed
    }

    /// Admits one decoded table's entries against the window
    /// allowance: admitted, skipped (no window/scan/stop), or refused
    /// (ceiling/overflow, trips the stop). The budget tallies its own
    /// disclosure counters from the verdict.
    pub(crate) fn admit_table_decode(&mut self, entries: usize) -> DecodeVerdict {
        if self.scan_stopped() {
            return DecodeVerdict::Skipped;
        }
        if self.active_scan.is_none() {
            return DecodeVerdict::Skipped;
        }
        let Some(window) = self.active_window.as_mut() else {
            return DecodeVerdict::Skipped;
        };
        let Some(tables) = window.decoded_tables.checked_add(1) else {
            self.set_scan_stop(TABLE_WINDOW_CEILING_REASON);
            return DecodeVerdict::Refused;
        };
        let Some(decoded_entries) = window.decoded_entries.checked_add(entries) else {
            self.set_scan_stop(TABLE_WINDOW_CEILING_REASON);
            return DecodeVerdict::Refused;
        };
        if tables > window.limits.decoded_tables || decoded_entries > window.limits.decoded_entries
        {
            self.set_scan_stop(TABLE_WINDOW_CEILING_REASON);
            return DecodeVerdict::Refused;
        }
        window.decoded_tables = tables;
        window.decoded_entries = decoded_entries;
        DecodeVerdict::Admitted
    }

    /// Admits one decoded interface record against the window
    /// allowance (same verdict split as tables).
    pub(crate) fn admit_interface_decode(&mut self) -> DecodeVerdict {
        if self.scan_stopped() {
            return DecodeVerdict::Skipped;
        }
        if self.active_scan.is_none() {
            return DecodeVerdict::Skipped;
        }
        let Some(window) = self.active_window.as_mut() else {
            return DecodeVerdict::Skipped;
        };
        let Some(next) = window.interfaces.checked_add(1) else {
            self.set_scan_stop(INTERFACE_WINDOW_CEILING_REASON);
            return DecodeVerdict::Refused;
        };
        if next > window.limits.interfaces {
            self.set_scan_stop(INTERFACE_WINDOW_CEILING_REASON);
            return DecodeVerdict::Refused;
        }
        window.interfaces = next;
        DecodeVerdict::Admitted
    }
}

/// What a window decode admission decided (the budget tallies its
/// disclosure counters from the verdict).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DecodeVerdict {
    Admitted,
    Skipped,
    Refused,
}
