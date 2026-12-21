//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan_pass.rs
//!
//! Scan pass owner: windows, checkpoints and I/O allowance.

use super::*;

impl ScanPassOwner {
    pub fn begin_window(&mut self, id: WindowId, deadline_ns: u64) -> Result<WindowToken, String> {
        let DiscoveryPolicy::Inventory(limits) = self.policy else {
            return Err("renewable discovery windows require Inventory policy".into());
        };
        self.begin_window_with_limits(id, limits.window, deadline_ns)
    }

    pub fn begin_window_with_limits(
        &mut self,
        id: WindowId,
        window_limits: InventoryWindowLimits,
        deadline_ns: u64,
    ) -> Result<WindowToken, String> {
        let DiscoveryPolicy::Inventory(limits) = self.policy else {
            return Err("renewable discovery windows require Inventory policy".into());
        };
        if self.active_window.is_some() || self.active_scan.is_some() {
            return Err("cannot renew discovery work while a window or scan is active".into());
        }
        if self.last_window.is_some_and(|last| id <= last) {
            return Err("inventory discovery window ID is stale or repeated".into());
        }
        if window_limits.io_bytes > limits.window.io_bytes
            || window_limits.work_units > limits.window.work_units
            || window_limits.decoded_tables > limits.window.decoded_tables
            || window_limits.decoded_entries > limits.window.decoded_entries
            || window_limits.interfaces > limits.window.interfaces
        {
            return Err("adaptive inventory window exceeds its immutable policy maximum".into());
        }
        let token = WindowToken {
            domain: Arc::clone(
                self.domain
                    .as_ref()
                    .expect("Inventory policy owns a budget domain"),
            ),
            id,
        };
        self.active_window = Some(ActiveInventoryWindow {
            token: token.clone(),
            limits: window_limits,
            deadline_ns,
            io_bytes: 0,
            work_units: 0,
            decoded_tables: 0,
            decoded_entries: 0,
            interfaces: 0,
            stop_reason: None,
        });
        self.last_window = Some(id);
        self.deadline_ns = None;
        self.scan_stop_reason = None;
        self.scan_stop_reported = false;
        Ok(token)
    }

    pub fn checkpoint(&mut self, token: WindowToken) -> Result<ScanCheckpoint, String> {
        self.validate_window_token(&token)?;
        if self.active_scan.is_some() {
            return Err("inventory discovery scan is already active".into());
        }
        let serial = self
            .next_scan_serial
            .checked_add(1)
            .ok_or_else(|| "inventory discovery scan serial exhausted".to_string())?;
        self.next_scan_serial = serial;
        let checkpoint = ScanCheckpoint { token, serial };
        self.active_scan = Some(checkpoint.clone());
        Ok(checkpoint)
    }

    pub fn finish_scan(&mut self, checkpoint: ScanCheckpoint) -> Result<(), String> {
        if self.active_scan.as_ref() != Some(&checkpoint) {
            return Err("inventory discovery scan checkpoint is stale or missing".into());
        }
        self.validate_window_token(&checkpoint.token)?;
        self.active_scan = None;
        Ok(())
    }

    pub fn finish_window(&mut self, token: WindowToken) -> Result<WindowReceipt, String> {
        self.validate_window_token(&token)?;
        if self.active_scan.is_some() {
            return Err("cannot finish an inventory discovery window during a scan".into());
        }
        let window = self
            .active_window
            .take()
            .expect("validated inventory window exists");
        self.deadline_ns = None;
        self.scan_stop_reason = None;
        self.scan_stop_reported = false;
        Ok(WindowReceipt {
            id: token.id,
            io_bytes: window.io_bytes,
            work_units: window.work_units,
            stop_reason: window.stop_reason,
        })
    }

    pub(super) fn validate_window_token(&self, token: &WindowToken) -> Result<(), String> {
        match self.active_window.as_ref() {
            Some(window) if window.token == *token => Ok(()),
            Some(_) => Err("inventory discovery window token is stale".into()),
            None => Err("inventory discovery window token is missing".into()),
        }
    }

    pub(crate) fn inventory_limits(
        &self,
    ) -> Option<crate::discovery::scan::InventoryDiscoveryLimits> {
        match self.policy {
            DiscoveryPolicy::DetailedLegacy => None,
            DiscoveryPolicy::Inventory(limits) => Some(limits),
        }
    }

    pub(crate) fn may_mutate_retained_state(&self) -> bool {
        matches!(self.policy, DiscoveryPolicy::DetailedLegacy) || self.active_scan.is_some()
    }

    /// This owner's [`super::super::scan::MapsShadowBudget`], as it stands now.
    pub(crate) fn maps_shadow(&self) -> super::super::scan::MapsShadowBudget {
        let inventory = matches!(self.policy, DiscoveryPolicy::Inventory(_));
        let window_deadline = self.active_window.as_ref().map(|window| window.deadline_ns);
        let deadline = match (window_deadline, self.deadline_ns) {
            (Some(window), Some(transaction)) => Some(window.min(transaction)),
            (window, transaction) => window.or(transaction),
        };
        super::super::scan::MapsShadowBudget {
            inventory,
            no_active_scan: inventory && self.active_scan.is_none(),
            io_left: self.remaining_window_io().unwrap_or(0),
            deadline,
            has_deadline: self.has_deadline(),
            stop: self.scan_stop_reason,
            stop_reported: self.scan_stop_reported,
            // The owner carries no stall sink; CaptureWorkBudget attaches
            // its own when it hands out the shadow.
            progress: None,
        }
    }

    /// What this owner has spent and whether it is stopped: the state
    /// a confirmation's decisions depend on (C7 A5).
    pub(crate) fn confirm_mark(&self) -> super::super::scan::ConfirmMark {
        super::super::scan::ConfirmMark {
            io_bytes: self.attempted_io_bytes,
            work_units: self.work_units,
            window: self
                .active_window
                .as_ref()
                .map(|window| (window.io_bytes, window.work_units)),
            stopped: self.scan_stop_reason.is_some(),
        }
    }

    /// The state a confirmation can change, for serial-vs-sharded equality.
    #[cfg(test)]
    pub(crate) fn confirm_state_for_test(&self) -> (super::super::scan::MapsSweepBudgetState, u64) {
        (self.maps_sweep_state_for_test(), self.work_units)
    }

    /// The state a maps sweep can change, for serial-vs-sharded equality.
    #[cfg(test)]
    pub(crate) fn maps_sweep_state_for_test(&self) -> super::super::scan::MapsSweepBudgetState {
        super::super::scan::MapsSweepBudgetState {
            attempted_io_bytes: self.attempted_io_bytes,
            stop: self.scan_stop_reason,
            stop_reported: self.scan_stop_reported,
            window: self
                .active_window
                .as_ref()
                .map(|window| (window.io_bytes, window.stop_reason)),
            window_exhaustions: self.window_exhaustions,
        }
    }

    pub(crate) fn allowed_io(&mut self, operation_bytes: u64, wanted: usize) -> usize {
        if !self.collection_checkpoint(1) {
            return 0;
        }
        if matches!(self.policy, DiscoveryPolicy::Inventory(_)) && self.active_scan.is_none() {
            return 0;
        }
        let operation_left = self.limits.per_object_bytes.saturating_sub(operation_bytes);
        let capture_left = self.remaining_window_io().unwrap_or(0);
        let allowed = wanted.min(
            operation_left
                .min(capture_left)
                .try_into()
                .unwrap_or(usize::MAX),
        );
        // Only a spent window stops the pass: a per-object shortfall
        // refuses its own object (named by `io_shortfall_reason`) while
        // the window still admits the rest of the scan.
        if capture_left == 0 && wanted != 0 && matches!(self.policy, DiscoveryPolicy::Inventory(_))
        {
            self.set_scan_stop(IO_CEILING_REASON);
        }
        allowed
    }

    /// The named gap for a zero allowance at this operation position:
    /// the per-object reason when only the per-object leg is spent,
    /// else the capture I/O ceiling. Agrees with `allowed_io`'s stop:
    /// the ceiling stops the pass, the per-object shortfall never does.
    pub(crate) fn io_shortfall_reason(&self, operation_bytes: u64) -> &'static str {
        let operation_left = self.limits.per_object_bytes.saturating_sub(operation_bytes);
        let capture_left = self.remaining_window_io().unwrap_or(0);
        if operation_left == 0 && capture_left > 0 {
            super::super::scan::PER_OBJECT_ALLOWANCE_REASON
        } else {
            IO_CEILING_REASON
        }
    }

    /// A metadata reader could not obtain its complete proof within the
    /// allowance returned by allowed_io. Keep the actual resource refusal
    /// distinct from a target read/identity error, preserving any earlier stop.
    pub(crate) fn note_io_refusal(&mut self) {
        self.set_scan_stop(IO_CEILING_REASON);
    }

    /// The capture's stop, sticky reason first and otherwise one clock poll:
    /// the single question every live admission asks before doing more work.
    pub(crate) fn stopped_now(&mut self) -> Option<&'static str> {
        if let Some(reason) = self.scan_stop_reason {
            return Some(reason);
        }
        self.check_deadline_now()
    }

    #[cfg(test)]
    pub(crate) fn deadline_for_test(&self) -> Option<u64> {
        self.deadline_ns
    }

    /// The deadline most recently installed (a `Some` passed to
    /// `set_deadline`); the end-of-batch `None` clear leaves it in
    /// place. Tests only.
    #[cfg(test)]
    pub(crate) fn installed_deadline_for_test(&self) -> Option<u64> {
        self.last_installed_deadline
    }

    /// The existing deadline, without renewing a window or hiding the
    /// absence of one. Callers retain the normal stop/clock checks.
    pub(crate) fn effective_deadline_ns(&self) -> Option<u64> {
        let window = self.active_window.as_ref().map(|window| window.deadline_ns);
        match (window, self.deadline_ns) {
            (Some(window), Some(transaction)) => Some(window.min(transaction)),
            (Some(deadline), None) | (None, Some(deadline)) => Some(deadline),
            (None, None) => None,
        }
    }
}

/// Whether a generation verdict leaves the cursor's process live. Dead
/// or recycled pids sort their cursors as reclaimable: an unfinished
/// cursor for a dead pid can never resume, so keeping it ahead of live
/// work would stall churn under cap pressure. Only a proof reclaims (a
/// different start time, or no process holding the pid); an unknown
/// verdict sorts live (never evict on missing proof).
pub(super) fn generation_live_from(proof: crate::process::GenerationProof) -> bool {
    proof != crate::process::GenerationProof::Changed
}
