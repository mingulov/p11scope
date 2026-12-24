//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/driver.rs
//!
//! What tests may read and pose in the driver, and the counters they read.
//! None of it is in the shipped build.

use super::*;
use crate::inventory_promotion::PromotionEnd;

/// What a test run counts: terminal-sequence runs, reclaim takes with
/// their end (recorded after the take, never for a bare attempt),
/// finish-begin attempts, driver steps, joint commit polls,
/// promotion-work takes, held-install drives, caller metadata services,
/// classic commits.
#[derive(Default)]
pub(in crate::inventory) struct DriverSpies {
    pub(in crate::inventory) terminal_seq_calls: usize,
    pub(in crate::inventory) reclaim_calls: Vec<PromotionEnd>,
    pub(in crate::inventory) joint_begin_calls: usize,
    pub(in crate::inventory) joint_step_calls: usize,
    pub(in crate::inventory) joint_commit_polls: usize,
    pub(in crate::inventory) take_promotion_work_calls: usize,
    pub(in crate::inventory) drive_pending_install_calls: usize,
    pub(in crate::inventory) service_caller_metadata_calls: usize,
    pub(in crate::inventory) commit_calls: usize,
}

impl<'a> DriverSetup<'a> {
    /// The usual test run: this process by PID, no lane, no display, no
    /// deadline, nothing armed.
    pub(in crate::inventory) fn for_test(
        coordinator: &'a mut InventoryCoordinator<OsProcessSource>,
    ) -> Self {
        Self {
            coordinator,
            inventory_scope: None,
            scope: InventoryRunScope::Pid(std::process::id()),
            cgroup: None,
            max_scan_pids: None,
            deadline: None,
            attach_backend: crate::attach::BackendSelection::Auto,
            identity: None,
            display: None,
            lane: None,
            scan_seal: ScanSeal::new(
                Scope::Pid(std::process::id()),
                false,
                ScanSealSettle::default(),
            ),
            stop_probe: None,
            second_signal: None,
        }
    }
}

impl<'a> ClassicDriver<'a> {
    pub(in crate::inventory) fn inventory_scope_mut(&mut self) -> &mut Option<InventoryScope> {
        &mut self.inventory_scope
    }

    pub(in crate::inventory) fn scope_mut(&mut self) -> &mut InventoryRunScope {
        &mut self.scope
    }

    pub(in crate::inventory) fn cgroup(&self) -> &Option<CgroupDriverState> {
        &self.cgroup
    }

    pub(in crate::inventory) fn cgroup_mut(&mut self) -> &mut Option<CgroupDriverState> {
        &mut self.cgroup
    }

    pub(in crate::inventory) fn deadline_mut(&mut self) -> &mut Option<Instant> {
        &mut self.deadline
    }

    pub(in crate::inventory) fn display(&self) -> Option<&Display> {
        self.display.as_ref()
    }

    pub(in crate::inventory) fn set_display(&mut self, display: Option<Display>) {
        self.display = display;
    }

    pub(in crate::inventory) fn seat(&self) -> &LaneSeat {
        &self.seat
    }

    pub(in crate::inventory) fn seat_mut(&mut self) -> &mut LaneSeat {
        &mut self.seat
    }

    pub(in crate::inventory) fn scan_seal(&self) -> &ScanSeal {
        &self.scan_seal
    }

    pub(in crate::inventory) fn scan_seal_mut(&mut self) -> &mut ScanSeal {
        &mut self.scan_seal
    }

    pub(in crate::inventory) fn selected(&self) -> &SelectedLanes {
        &self.selected
    }

    pub(in crate::inventory) fn selected_mut(&mut self) -> &mut SelectedLanes {
        &mut self.selected
    }

    pub(in crate::inventory) fn stop(&self) -> &DriverStop<'a> {
        &self.stop
    }

    pub(in crate::inventory) fn stop_mut(&mut self) -> &mut DriverStop<'a> {
        &mut self.stop
    }

    pub(in crate::inventory) fn joint_first_error(&self) -> &FirstJointError {
        &self.joint_first_error
    }

    pub(in crate::inventory) fn joint_first_error_mut(&mut self) -> &mut FirstJointError {
        &mut self.joint_first_error
    }

    pub(in crate::inventory) fn spies(&self) -> &DriverSpies {
        &self.spies
    }

    /// The coordinator beside the display's place, for a warning sink
    /// over it.
    pub(in crate::inventory) fn coordinator_and_display_slot(
        &mut self,
    ) -> (
        &mut InventoryCoordinator<OsProcessSource>,
        &mut Option<Display>,
    ) {
        (self.coordinator, &mut self.display)
    }

    /// The selected lanes beside the coordinator they retire against.
    pub(in crate::inventory) fn selected_parts(
        &mut self,
    ) -> (
        &mut SelectedLanes,
        &mut InventoryCoordinator<OsProcessSource>,
    ) {
        (&mut self.selected, self.coordinator)
    }

    /// What one finish step works on, borrowed apart.
    pub(in crate::inventory) fn step_parts(
        &mut self,
    ) -> (
        &mut LaneSeat,
        &mut InventoryCoordinator<OsProcessSource>,
        &mut FirstJointError,
    ) {
        (
            &mut self.seat,
            self.coordinator,
            &mut self.joint_first_error,
        )
    }
}
