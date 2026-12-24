//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/mod.rs

use super::*;

#[path = "driver/baseline_schedule.rs"]
mod baseline_schedule;
#[path = "driver/disclosures.rs"]
mod disclosures;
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
#[path = "driver/semantic_promotion.rs"]
mod semantic_promotion;
pub(super) use self::seat::{LaneEnd, LaneSeat};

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
    /// The run's attach scope for the deferred scan-seal lane
    /// start: `Scope::from(scope)` for PID/system runs, the run's
    /// `Scope::Cgroup` for cgroup runs (which `InventoryRunScope`
    /// cannot carry). The cgroup seal starts over this, so the
    /// lane's BPF membership gate matches the run.
    pub(super) seal_scope: Scope,
    /// DEMO-4 deferred scan seal: with `--key-operations` and no
    /// manifest, no subset exists before the first discovery pass,
    /// so the lane start retries after engine-changing passes until
    /// a scan-derived subset mints (then this clears). Never set
    /// when a manifest was given.
    pub(super) scan_seal_pending: bool,
    /// Deferred scan seal settle, per provider (see [`ScanSealSettle`]).
    pub(super) scan_seal_settle: ScanSealSettle,
    /// DR37 selected-lane lifecycle: the single-flight preparation
    /// worker service, polled every tick. Idle without promotion.
    pub(super) lifecycle: crate::inventory_promotion::lifecycle::SelectedLifecycleService,
    /// The native completion minter (DR37 A→B): polled for a wound-down
    /// domain's genuine disposal. `None` until the native lane lands
    /// it; without it, retiring domains hold (never forced).
    pub(super) completion_source:
        Option<Box<dyn crate::inventory_promotion::lifecycle::NativeCompletionSource>>,
    /// A proof-gated install handoff awaiting a free slot and a
    /// retired predecessor. Held across ticks; cancelled work is
    /// reclaimed into the service for genuine disposal, never dropped.
    pub(super) pending_install: Option<crate::inventory_promotion::lifecycle::PendingInstall>,
    /// The promotion that installed the live slot lane, for
    /// operator-cancel wind-down and genuine end confirmation.
    pub(super) installed_promotion: Option<InstalledPromotion>,
    /// A wound-down domain whose coordinator namespace still retires:
    /// its completion is polled every tick (a refused proof is
    /// retained for the retry) and the namespace retires before any
    /// held install runs.
    pub(super) retiring: Option<RetiringDomain>,
    /// A stop was already requested: the second stop escalates a
    /// begun-but-unfinished Joint finish to the typed exit instead of
    /// re-running the stop path.
    pub(super) stop_requested: bool,
    /// The operator-stop probe for pre-arm terminal cause (`stop` on the
    /// classic path, `ending` on the dashboard): sampled once at
    /// `on_stop_requested`, never re-read after retirement, so a Ctrl-C
    /// during detach cannot relabel a deadline end. `None` in tests that
    /// close watches directly.
    pub(super) prearm_stop_probe: Option<&'a dyn Fn() -> bool>,
    /// The frozen probe result from `on_stop_requested`: `Some(true)` is an
    /// operator stop (`Stop`), `Some(false)` a deadline/normal end
    /// (`ScopeEnd`), `None` when no probe was set (tests).
    pub(super) prearm_probe_stop: Option<bool>,
    /// The second operator signal probe: when it fires at the lane
    /// stop, a begun-but-unfinished Joint finish escalates to the
    /// typed exit instead of stepping on. `None` without a signal
    /// source.
    pub(super) second_signal: Option<&'a dyn Fn() -> bool>,
    /// The first Joint finish error, kept for the retained
    /// consumer's exit (§6.4): the abandon reason, the wound-down
    /// refusal, or the escalation note. Never overwritten by later
    /// best-effort work.
    pub(super) joint_first_error: Option<String>,
    /// The retained consumer owns this driver (§6.3): native service
    /// stops, ticks service only the display and the Joint finish,
    /// and no new work is admitted. Set by the suspension gate and
    /// by the consumer on retention; never cleared.
    pub(super) suspended: bool,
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
        if let Some(retiring) = self.retiring.as_mut()
            && let Some(winding) = retiring.winding.as_mut()
            && let Some(lane) = winding.seat.unseat()
        {
            // Snapshot the winding lane's decoder total before the
            // exit hold takes it out of reach: the tails print after
            // this drop. An already-joined shell skips it: the join
            // stored the total while the drain still read, and the
            // shell now reads unknown.
            if !winding.joined {
                self.coordinator
                    .note_joint_decoder_malformed(lane.joint_decoder_malformed());
            }
            ExitRetention::hold(lane);
        }
        let Some(pending) = self.pending_install.take() else {
            return;
        };
        if let Err(pending) = self.lifecycle.reclaim_install(
            pending,
            Some(crate::inventory_promotion::PromotionEnd::RunStopped),
        ) {
            let (_proof, lane, capacity) = pending.into_parts();
            drop(capacity);
            crate::inventory_promotion::lifecycle::SelectedLifecycleService::retain_lane_for_process_exit(
                lane,
            );
        }
    }
}
