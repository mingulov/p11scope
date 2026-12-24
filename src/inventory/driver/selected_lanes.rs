//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/driver.rs
//!
//! The promotion's selected lanes, from preparation to retirement: the
//! worker service, the handoff waiting to be seated, the promotion that
//! seated the live lane, the domain that still winds down and the source
//! of its completion proof.

use super::*;
use crate::attach::capture::NativeDomainId;
use crate::discovery::engine::inventory_coordinator::semantics::PromotionInstallCapacity;
use crate::inventory_promotion::lifecycle::{
    LifecycleEvent, NativeActivationSource, NativeCompletionSource, PendingInstall,
    PreparationOutcome, SelectedLifecycleService, SessionNativeCompletion,
};
use crate::inventory_promotion::{
    PromotionEnd, PromotionPair, PromotionRefusal, PromotionRequest, PromotionStatusUpdate,
};

/// The promotion that installed the live slot lane: the capture and
/// request the end confirmation names, and the exact pair installed.
#[derive(Debug, Clone, Copy)]
pub(in crate::inventory) struct InstalledPromotion {
    pub(in crate::inventory) capture: crate::inventory_promotion::CaptureId,
    pub(in crate::inventory) request: crate::inventory_promotion::RequestId,
    pub(in crate::inventory) pair: PromotionPair,
}

/// A promotion lane winding down inside its retiring domain (§8.6):
/// the whole lane stays owned across ticks while its detach reaps
/// (legacy) or its finish steps (Joint).
pub(in crate::inventory) struct WindingLane {
    /// The winding lane with all its state, A's promotion finish
    /// included; empty after the typed exit held the lane.
    seat: LaneSeat,
    /// Whether A carries a Joint promotion finish (legacy lanes wind
    /// through the wound-down phase only).
    joint: bool,
    /// The first WoundDown handed the session off (the take carried
    /// it away): later ticks skip the finish step — the session is
    /// gone, so reaping again would fail closed — and retry the
    /// completion/retire tail with the retained proof.
    joined: bool,
    /// This winding's counts are already disclosed (by a stop path or
    /// a winding exit hold): later stop calls stay silent, and the
    /// join tail and the exit hold skip their own disclosure when a
    /// stray tick steps the winding past the stop. The three winding
    /// legs share the one once-gate.
    stop_disclosed: bool,
}

impl WindingLane {
    pub(in crate::inventory) fn new(seat: LaneSeat, joint: bool) -> Self {
        Self {
            seat,
            joint,
            joined: false,
            stop_disclosed: false,
        }
    }

    pub(in crate::inventory) fn seat(&self) -> &LaneSeat {
        &self.seat
    }

    pub(in crate::inventory) fn lane_mut(
        &mut self,
    ) -> Option<&mut crate::inventory_semantics::AttestedSemanticLane> {
        self.seat.lane_mut()
    }

    /// Take the winding lane out of its seat.
    pub(in crate::inventory) fn unseat(
        &mut self,
    ) -> Option<crate::inventory_semantics::AttestedSemanticLane> {
        self.seat.unseat()
    }

    /// The whole seat, for tests that pose it. Production reaches only the
    /// lane: writing over the seat would drop it without its hold.
    #[cfg(test)]
    pub(in crate::inventory) fn seat_mut(&mut self) -> &mut LaneSeat {
        &mut self.seat
    }

    /// The seat beside the once-gate a hold of this lane arms.
    pub(in crate::inventory) fn stepping_parts(&mut self) -> (&mut LaneSeat, &mut bool) {
        (&mut self.seat, &mut self.stop_disclosed)
    }

    pub(in crate::inventory) fn joint(&self) -> bool {
        self.joint
    }

    pub(in crate::inventory) fn joined(&self) -> bool {
        self.joined
    }

    pub(in crate::inventory) fn note_joined(&mut self) {
        self.joined = true;
    }

    pub(in crate::inventory) fn stop_disclosed(&self) -> bool {
        self.stop_disclosed
    }

    pub(in crate::inventory) fn arm_stop_disclosed(&mut self) {
        self.stop_disclosed = true;
    }

    /// A winding posed as already disclosed, or as owing again.
    #[cfg(test)]
    pub(in crate::inventory) fn pose_stop_disclosed(&mut self, disclosed: bool) {
        self.stop_disclosed = disclosed;
    }
}

/// A wound-down domain whose coordinator namespace still retires. The
/// completion minter delivers once, so a proof spent on a refused
/// attempt is retained here for the retry, never re-polled.
pub(in crate::inventory) struct RetiringDomain {
    domain: NativeDomainId,
    completion: Option<SessionNativeCompletion>,
    /// A lane still winding down (legacy detach or Joint promotion
    /// finish); `None` once the lane handed its session off.
    winding: Option<WindingLane>,
    /// Why no proof could be made was already given. Every tick asks again,
    /// and a later refusal only repeats the first or follows from it.
    failure_named: bool,
}

impl RetiringDomain {
    /// Lane-less retire tail, kept for the pre-T14 tests that pin it;
    /// production always winds a lane down first (§8.6).
    #[cfg(test)]
    pub(in crate::inventory) fn wound_down(domain: NativeDomainId) -> Self {
        Self {
            domain,
            completion: None,
            winding: None,
            failure_named: false,
        }
    }

    /// Keep A's whole lane for its promotion wind-down (§8.6).
    pub(in crate::inventory) fn winding(seat: LaneSeat, joint: bool) -> Self {
        let domain = seat.lane().expect("a taken seat winds down").domain();
        Self {
            domain,
            completion: None,
            winding: Some(WindingLane::new(seat, joint)),
            failure_named: false,
        }
    }

    pub(in crate::inventory) fn winding_mut(&mut self) -> Option<&mut WindingLane> {
        self.winding.as_mut()
    }

    /// A retiring domain posed around a winding lane in any state.
    #[cfg(test)]
    pub(in crate::inventory) fn pose(domain: NativeDomainId, winding: WindingLane) -> Self {
        Self {
            domain,
            completion: None,
            winding: Some(winding),
            failure_named: false,
        }
    }
}

/// What asking for the retiring domain's completion proof gave.
pub(in crate::inventory) enum CompletionPoll {
    /// No domain retires.
    Idle,
    /// No proof yet, or nothing that could give one.
    Pending,
    /// The proof could not be made; the cause is given once.
    Failed(String),
    /// The proof; `fresh` when the source gave it now, not one kept from
    /// a refused attempt.
    Ready {
        completion: SessionNativeCompletion,
        fresh: bool,
    },
}

/// Fields are listed in the order they must drop: the service retains its
/// handoffs before the minter lets its Sessions go.
pub(in crate::inventory) struct SelectedLanes {
    /// DR37 selected-lane lifecycle: the single-flight preparation
    /// worker service, polled every tick. Idle without promotion.
    service: SelectedLifecycleService,
    /// The native completion minter (DR37 A→B): polled for a wound-down
    /// domain's genuine disposal. `None` until the native lane lands
    /// it; without it, retiring domains hold (never forced).
    completion_source: Option<Box<dyn NativeCompletionSource>>,
    /// A proof-gated install handoff awaiting a free slot and a
    /// retired predecessor. Held across ticks; cancelled work is
    /// reclaimed into the service for genuine disposal, never dropped.
    pending_install: Option<PendingInstall>,
    /// The promotion that installed the live slot lane, for
    /// operator-cancel wind-down and genuine end confirmation.
    installed: Option<InstalledPromotion>,
    /// A wound-down domain whose coordinator namespace still retires:
    /// its completion is polled every tick (a refused proof is
    /// retained for the retry) and the namespace retires before any
    /// held install runs.
    retiring: Option<RetiringDomain>,
}

impl SelectedLanes {
    pub(in crate::inventory) fn new() -> Self {
        Self {
            service: SelectedLifecycleService::new(),
            completion_source: None,
            pending_install: None,
            installed: None,
            retiring: None,
        }
    }

    pub(in crate::inventory) fn set_completion_source(
        &mut self,
        source: Box<dyn NativeCompletionSource>,
    ) {
        self.completion_source = Some(source);
    }

    /// Whether no preparation is in flight.
    pub(in crate::inventory) fn is_idle(&self) -> bool {
        self.service.is_idle()
    }

    pub(in crate::inventory) fn cancel(&mut self, end: PromotionEnd) {
        self.service.note_cancel(end);
    }

    pub(in crate::inventory) fn poll_event(&mut self) -> Option<LifecycleEvent> {
        self.service.poll(&mut std::io::sink())
    }

    /// Start a preparation on the worker service.
    pub(in crate::inventory) fn start(
        &mut self,
        request: PromotionRequest,
        capacity: PromotionInstallCapacity,
        source: Box<dyn NativeActivationSource>,
        job: impl FnOnce() -> PreparationOutcome + Send + 'static,
    ) -> Result<(), PromotionRefusal> {
        self.service.start(request, capacity, source, job)
    }

    /// Hold a handoff until its slot is free.
    pub(in crate::inventory) fn hold_install(&mut self, pending: PendingInstall) {
        debug_assert!(
            self.pending_install.is_none(),
            "the service is single-flight: one handoff at a time"
        );
        self.pending_install = Some(pending);
    }

    pub(in crate::inventory) fn has_pending_install(&self) -> bool {
        self.pending_install.is_some()
    }

    pub(in crate::inventory) fn take_pending_install(&mut self) -> Option<PendingInstall> {
        self.pending_install.take()
    }

    /// The handoff of `pair` is seated: record its promotion and give the
    /// status to show.
    pub(in crate::inventory) fn installed_live(
        &mut self,
        pair: PromotionPair,
    ) -> Option<PromotionStatusUpdate> {
        let update = self.service.note_installed()?;
        self.installed = Some(InstalledPromotion {
            capture: update.capture,
            request: update.request,
            pair,
        });
        Some(update)
    }

    /// Give a handoff the coordinator refused back to the service.
    pub(in crate::inventory) fn return_refused_install(&mut self, pending: PendingInstall) {
        if self.service.reclaim_install(pending, None).is_err() {
            debug_assert!(false, "install implies an outstanding handoff");
        }
    }

    /// Reclaim a held handoff into the service for genuine disposal. One
    /// the service will not take back (never: install implies
    /// outstanding) is held again rather than stranding the lane. True
    /// when a held handoff was taken.
    pub(in crate::inventory) fn reclaim_pending_install(&mut self, end: PromotionEnd) -> bool {
        let Some(pending) = self.pending_install.take() else {
            return false;
        };
        if let Err(pending) = self.service.reclaim_install(pending, Some(end)) {
            self.pending_install = Some(pending);
        }
        true
    }

    /// Teardown: the held handoff goes to the service, whose own drop
    /// retains it for process lifetime; one it refuses keeps its lane
    /// here.
    pub(in crate::inventory) fn reclaim_at_teardown(&mut self) {
        let Some(pending) = self.pending_install.take() else {
            return;
        };
        if let Err(pending) = self
            .service
            .reclaim_install(pending, Some(PromotionEnd::RunStopped))
        {
            let (_proof, lane, capacity) = pending.into_parts();
            drop(capacity);
            SelectedLifecycleService::retain_lane_for_process_exit(lane);
        }
    }

    pub(in crate::inventory) fn installed_promotion(&self) -> Option<InstalledPromotion> {
        self.installed
    }

    pub(in crate::inventory) fn end_installed_promotion(&mut self) {
        self.installed = None;
    }

    /// A seated lane posed as installed by a promotion.
    #[cfg(test)]
    pub(in crate::inventory) fn pose_installed(&mut self, installed: InstalledPromotion) {
        self.installed = Some(installed);
    }

    /// The worker service itself, for tests that pose its state.
    #[cfg(test)]
    pub(in crate::inventory) fn service_for_test(&mut self) -> &mut SelectedLifecycleService {
        &mut self.service
    }

    /// Start the retirement of a domain.
    pub(in crate::inventory) fn retire(&mut self, retiring: RetiringDomain) {
        self.retiring = Some(retiring);
    }

    pub(in crate::inventory) fn is_retiring(&self) -> bool {
        self.retiring.is_some()
    }

    pub(in crate::inventory) fn retiring_domain(&self) -> Option<NativeDomainId> {
        self.retiring.as_ref().map(|retiring| retiring.domain)
    }

    pub(in crate::inventory) fn winding(&self) -> Option<&WindingLane> {
        self.retiring.as_ref()?.winding.as_ref()
    }

    pub(in crate::inventory) fn winding_mut(&mut self) -> Option<&mut WindingLane> {
        self.retiring.as_mut()?.winding.as_mut()
    }

    /// The winding lane handed its session off; its domain still retires.
    pub(in crate::inventory) fn winding_handed_off(&mut self) {
        if let Some(retiring) = self.retiring.as_mut() {
            retiring.winding = None;
        }
    }

    /// The domain is retired: nothing of it is kept.
    pub(in crate::inventory) fn retired(&mut self) {
        self.retiring = None;
    }

    /// Give the retiring domain's wound-down Session to the minter.
    pub(in crate::inventory) fn note_wound_down(&mut self, session: crate::attach::Session) {
        if let (Some(retiring), Some(source)) =
            (self.retiring.as_ref(), self.completion_source.as_mut())
        {
            source.note_wound_down(retiring.domain, session);
        }
    }

    /// The retiring domain's completion proof: the one kept from a refused
    /// attempt, else a new one. A proof that cannot be made holds the
    /// namespace and says why once per domain; a later attempt may still
    /// succeed.
    pub(in crate::inventory) fn take_completion(&mut self) -> CompletionPoll {
        let Some(retiring) = self.retiring.as_mut() else {
            return CompletionPoll::Idle;
        };
        if let Some(completion) = retiring.completion.take() {
            return CompletionPoll::Ready {
                completion,
                fresh: false,
            };
        }
        let Some(source) = self.completion_source.as_mut() else {
            return CompletionPoll::Pending;
        };
        match source.poll_completion(retiring.domain) {
            Some(completion) => CompletionPoll::Ready {
                completion,
                fresh: true,
            },
            None => match source.take_first_failure() {
                Some(failure) if !retiring.failure_named => {
                    retiring.failure_named = true;
                    CompletionPoll::Failed(failure)
                }
                _ => CompletionPoll::Pending,
            },
        }
    }

    /// Keep a proof the coordinator refused for pending work.
    pub(in crate::inventory) fn keep_completion(&mut self, completion: SessionNativeCompletion) {
        if let Some(retiring) = self.retiring.as_mut() {
            retiring.completion = Some(completion);
        }
    }
}
