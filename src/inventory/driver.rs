//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/mod.rs

use super::*;

#[path = "driver/baseline_schedule.rs"]
mod baseline_schedule;
#[path = "driver/consume_run.rs"]
mod consume_run;
#[path = "driver/disclosures.rs"]
mod disclosures;
#[path = "driver/first_error.rs"]
mod first_error;
#[path = "driver/joint_finish.rs"]
mod joint_finish;
#[path = "driver/joint_hold.rs"]
mod joint_hold;
#[path = "driver/joint_winding.rs"]
mod joint_winding;
#[path = "driver/pass_driver.rs"]
mod pass_driver;
#[path = "driver/publication_owners.rs"]
mod publication_owners;
#[path = "driver/scan_seal.rs"]
mod scan_seal;
#[path = "driver/seat.rs"]
mod seat;
#[path = "driver/selected_lanes.rs"]
mod selected_lanes;
#[path = "driver/semantic_promotion.rs"]
mod semantic_promotion;
#[path = "driver/stop.rs"]
mod stop;
#[cfg(test)]
#[path = "driver/test_access.rs"]
mod test_access;
pub(super) use self::first_error::FirstJointError;
pub(super) use self::scan_seal::ScanSeal;
pub(super) use self::seat::{LaneEnd, LaneSeat};
#[cfg(test)]
pub(super) use self::selected_lanes::InstalledPromotion;
pub(super) use self::selected_lanes::{CompletionPoll, RetiringDomain, SelectedLanes, WindingLane};
pub(super) use self::stop::DriverStop;
#[cfg(test)]
pub(super) use self::test_access::DriverSpies;

/// The classic run's driver. Only this module and its files under
/// `driver/` reach its fields.
pub(super) struct ClassicDriver<'a> {
    coordinator: &'a mut InventoryCoordinator<OsProcessSource>,
    inventory_scope: Option<InventoryScope>,
    scope: InventoryRunScope,
    cgroup: Option<CgroupDriverState>,
    max_scan_pids: Option<usize>,
    guard: UnavailableImageGuard,
    deadline: Option<Instant>,
    /// The operator's `--attach-backend`: selected preparation honors
    /// the same backend selection as the manifest lane.
    attach_backend: crate::attach::BackendSelection,
    /// D3d capture-owned identity state (`--system` only): shared with
    /// each collection job, read for the final document after the loop.
    identity: Option<crate::inspect_system::IdentityShared>,
    /// The interactive dashboard's display (C5.3): it draws on the loop's
    /// service ticks and takes the pass warnings into its log tail.
    display: Option<Display>,
    /// The seat of the optional semantic lane: present when
    /// `--manifest` attested a subset or a later start seated one.
    /// Ticks drive H0; commits finalize beside the physical evidence;
    /// the stop path owns its terminal sequence.
    seat: LaneSeat,
    /// The deferred scan-seal lane start.
    scan_seal: ScanSeal,
    /// The promotion's selected lanes.
    selected: SelectedLanes,
    /// The end of the run: the stop requests and the suspension.
    stop: DriverStop<'a>,
    joint_first_error: FirstJointError,
    /// The `--module` files no process uses were named already.
    unused_modules_said: bool,
    #[cfg(test)]
    spies: DriverSpies,
}

/// What a run hands its driver.
pub(super) struct DriverSetup<'a> {
    pub(super) coordinator: &'a mut InventoryCoordinator<OsProcessSource>,
    pub(super) inventory_scope: Option<InventoryScope>,
    pub(super) scope: InventoryRunScope,
    pub(super) cgroup: Option<CgroupDriverState>,
    pub(super) max_scan_pids: Option<usize>,
    pub(super) deadline: Option<Instant>,
    pub(super) attach_backend: crate::attach::BackendSelection,
    pub(super) identity: Option<crate::inspect_system::IdentityShared>,
    pub(super) display: Option<Display>,
    /// The lane started with the run, when a manifest attested a subset.
    pub(super) lane: Option<crate::inventory_semantics::AttestedSemanticLane>,
    pub(super) scan_seal: ScanSeal,
    pub(super) stop_probe: Option<&'a dyn Fn() -> bool>,
    pub(super) second_signal: Option<&'a dyn Fn() -> bool>,
}

impl<'a> ClassicDriver<'a> {
    pub(super) fn new(setup: DriverSetup<'a>) -> Self {
        if let Some(lane) = &setup.lane {
            setup.coordinator.count_calls_of(lane);
        }
        Self {
            coordinator: setup.coordinator,
            inventory_scope: setup.inventory_scope,
            scope: setup.scope,
            cgroup: setup.cgroup,
            max_scan_pids: setup.max_scan_pids,
            guard: UnavailableImageGuard,
            deadline: setup.deadline,
            attach_backend: setup.attach_backend,
            identity: setup.identity,
            display: setup.display,
            seat: LaneSeat::new(setup.lane),
            scan_seal: setup.scan_seal,
            selected: SelectedLanes::new(),
            stop: DriverStop::new(setup.stop_probe, setup.second_signal),
            joint_first_error: FirstJointError::default(),
            unused_modules_said: false,
            #[cfg(test)]
            spies: DriverSpies::default(),
        }
    }
}

/// What the run outside `driver/` reads of the driver and takes back.
impl<'a> ClassicDriver<'a> {
    pub(super) fn coordinator(&self) -> &InventoryCoordinator<OsProcessSource> {
        self.coordinator
    }

    pub(super) fn coordinator_mut(&mut self) -> &mut InventoryCoordinator<OsProcessSource> {
        self.coordinator
    }

    pub(super) fn display_mut(&mut self) -> Option<&mut Display> {
        self.display.as_mut()
    }

    /// Retiring the rendered callers reads the lane while it writes the
    /// coordinator.
    pub(super) fn seat_and_coordinator(
        &mut self,
    ) -> (&LaneSeat, &mut InventoryCoordinator<OsProcessSource>) {
        (&self.seat, self.coordinator)
    }

    /// The dashboard draws from the coordinator while it writes its
    /// display.
    pub(super) fn display_and_coordinator(
        &mut self,
    ) -> (Option<&mut Display>, &InventoryCoordinator<OsProcessSource>) {
        (self.display.as_mut(), self.coordinator)
    }

    /// The display, for the run's end, after the loop is over.
    pub(super) fn take_display(&mut self) -> Option<Display> {
        self.display.take()
    }

    /// The lane, for the run's end, after the loop is over.
    pub(super) fn take_lane(&mut self) -> Option<crate::inventory_semantics::AttestedSemanticLane> {
        self.seat.unseat()
    }

    /// The dashboard's probe also reads its quit key, which exists only
    /// after the driver is built.
    pub(super) fn set_stop_probe(&mut self, probe: &'a dyn Fn() -> bool) {
        self.stop.set_probe(Some(probe));
    }
}

impl Drop for ClassicDriver<'_> {
    /// Teardown retention: a held install handoff reclaims into the
    /// service for genuine disposal, and the service's own drop
    /// retains it for process lifetime. A handoff the service will
    /// not take back (unreachable: install implies outstanding)
    /// retains its lane directly rather than stranding it. A
    /// promotion lane still winding down is held for exit the same
    /// way: no ticks follow the stop, so the detach would otherwise
    /// drop unjoined mid-cleanup; the stop path already recorded its
    /// gap and stop counts before the final commit.
    fn drop(&mut self) {
        // A publication still standing at teardown abandons (named
        // gap, no commit) before the holds below take its lane.
        self.own_terminal_joint_publications(TerminalPath::Drop);
        if let Some(winding) = self.selected.winding_mut() {
            let joined = winding.joined();
            if let Some(lane) = winding.unseat() {
                // Snapshot the winding lane's decoder total before the
                // exit hold takes it out of reach: the tails print after
                // this drop. An already-joined shell skips it: the join
                // stored the total while the drain still read, and the
                // shell now reads unknown.
                if !joined {
                    self.coordinator
                        .note_joint_decoder_malformed(lane.joint_decoder_malformed());
                }
                ExitRetention::hold(lane);
            }
        }
        self.selected.reclaim_at_teardown();
    }
}
