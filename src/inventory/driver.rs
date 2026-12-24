//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/mod.rs

use super::*;

#[path = "driver/baseline_schedule.rs"]
mod baseline_schedule;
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
pub(super) use self::first_error::FirstJointError;
pub(super) use self::scan_seal::ScanSeal;
pub(super) use self::seat::{LaneEnd, LaneSeat};
#[cfg(test)]
pub(super) use self::selected_lanes::InstalledPromotion;
pub(super) use self::selected_lanes::{CompletionPoll, RetiringDomain, SelectedLanes, WindingLane};
pub(super) use self::stop::DriverStop;

pub(super) struct ClassicDriver<'a> {
    pub(super) coordinator: &'a mut InventoryCoordinator<OsProcessSource>,
    pub(super) inventory_scope: Option<InventoryScope>,
    pub(super) scope: InventoryRunScope,
    pub(super) cgroup: Option<CgroupDriverState>,
    pub(super) max_scan_pids: Option<usize>,
    pub(super) guard: UnavailableImageGuard,
    pub(super) deadline: Option<Instant>,
    /// The operator's `--attach-backend`: selected preparation honors
    /// the same backend selection as the manifest lane.
    pub(super) attach_backend: crate::attach::BackendSelection,
    /// D3d capture-owned identity state (`--system` only): shared with
    /// each collection job, read for the final document after the loop.
    pub(super) identity: Option<crate::inspect_system::IdentityShared>,
    /// The interactive dashboard's display (C5.3): it draws on the loop's
    /// service ticks and takes the pass warnings into its log tail.
    pub(super) display: Option<Display>,
    /// The seat of the optional semantic lane: present when
    /// `--manifest` attested a subset or a later start seated one.
    /// Ticks drive H0; commits finalize beside the physical evidence;
    /// the stop path owns its terminal sequence.
    pub(super) seat: LaneSeat,
    /// The deferred scan-seal lane start.
    pub(super) scan_seal: ScanSeal,
    /// The promotion's selected lanes.
    pub(super) selected: SelectedLanes,
    /// The end of the run: the stop requests and the suspension.
    pub(super) stop: DriverStop<'a>,
    pub(super) joint_first_error: FirstJointError,
    /// Tests-only spies: terminal-sequence runs, reclaim takes with
    /// their end (recorded after the take, never for a bare attempt),
    /// finish-begin attempts, driver steps, joint commit polls,
    /// promotion-work takes, held-install drives, caller metadata
    /// services, classic commits.
    #[cfg(test)]
    pub(super) terminal_seq_calls: usize,
    #[cfg(test)]
    pub(super) reclaim_calls: Vec<crate::inventory_promotion::PromotionEnd>,
    #[cfg(test)]
    pub(super) joint_begin_calls: usize,
    #[cfg(test)]
    pub(super) joint_step_calls: usize,
    #[cfg(test)]
    pub(super) joint_commit_polls: usize,
    #[cfg(test)]
    pub(super) take_promotion_work_calls: usize,
    #[cfg(test)]
    pub(super) drive_pending_install_calls: usize,
    #[cfg(test)]
    pub(super) service_caller_metadata_calls: usize,
    #[cfg(test)]
    pub(super) commit_calls: usize,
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
            if let Some(lane) = winding.seat_mut().unseat() {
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
