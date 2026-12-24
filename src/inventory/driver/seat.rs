//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/driver.rs
//!
//! The place of one semantic lane and everything the driver keeps about
//! that lane. What is kept goes when the lane goes, so nothing of one
//! lane reaches the next; only the last summary stays, for the report.

use super::*;
use crate::inventory_semantics::{
    AttestedSemanticLane, SemanticCaptureStatus, SemanticCaptureSummary, SemanticRefusal,
};

pub(in crate::inventory) struct LaneSeat {
    lane: Option<AttestedSemanticLane>,
    /// The Joint finish (§8.3): `NotBegun` until a begin site begins it.
    /// Legacy lanes never leave it. It outlives a held lane, so the stop
    /// path still reads how that lane ended; the next lane starts anew.
    finish: JointFinishDriver,
    /// A Joint commit is begun but unpublished (§6.1, §6.3).
    commit_pending: bool,
    /// Storage refusals of the retained commit retried so far (§8.3
    /// item 7).
    commit_retries: u16,
    /// The first Joint tick-service refusal: it names the lane's stop
    /// when the lane has no latched reason of its own.
    tick_refusal: Option<SemanticRefusal>,
    /// A collected batch waits for its commit: one quantum at a time.
    staged: bool,
    /// The last lane's summary, served once the seat is empty.
    summary: Option<SemanticCaptureSummary>,
}

/// How a held lane ended: what the hold names, and whether the run
/// goes on.
#[derive(Clone, Copy)]
pub(in crate::inventory) enum LaneEnd<'a> {
    /// A running commit refused for this reason: the lane stops with a
    /// named gap and the run goes on without an error.
    CommitStopped(&'a str),
    /// The finish failed for this cause: the run ends with the error.
    FinishFailed(&'a str),
    /// A stop could not wait for the finish: like a failed finish, and a
    /// gap names the cause where the lane itself latched none.
    Escalated(&'a str),
    /// A retained publication never came: the caller names the gap.
    Stuck,
}

impl LaneSeat {
    pub(in crate::inventory) fn new(lane: Option<AttestedSemanticLane>) -> Self {
        Self {
            lane,
            finish: JointFinishDriver::NotBegun,
            commit_pending: false,
            commit_retries: 0,
            tick_refusal: None,
            staged: false,
            summary: None,
        }
    }

    /// Seat a lane, with nothing kept from an earlier one but the summary.
    /// The seat must be empty: a lane written over would be dropped without
    /// its exit hold.
    pub(in crate::inventory) fn install(&mut self, lane: AttestedSemanticLane) {
        assert!(self.lane.is_none(), "a seated lane is never displaced");
        *self = Self {
            summary: self.summary,
            ..Self::new(Some(lane))
        };
    }

    /// Take the lane out. How its finish ended stays readable.
    pub(in crate::inventory) fn unseat(&mut self) -> Option<AttestedSemanticLane> {
        let lane = self.lane.take();
        *self = Self {
            finish: self.finish,
            summary: self.summary,
            ..Self::new(None)
        };
        lane
    }

    /// Move the lane with all its state to its own wind-down.
    pub(in crate::inventory) fn leave(&mut self) -> Option<Self> {
        self.lane.as_ref()?;
        let empty = Self {
            summary: self.summary,
            ..Self::new(None)
        };
        Some(std::mem::replace(self, empty))
    }

    pub(in crate::inventory) fn lane(&self) -> Option<&AttestedSemanticLane> {
        self.lane.as_ref()
    }

    pub(in crate::inventory) fn lane_mut(&mut self) -> Option<&mut AttestedSemanticLane> {
        self.lane.as_mut()
    }

    pub(in crate::inventory) fn is_taken(&self) -> bool {
        self.lane.is_some()
    }

    pub(in crate::inventory) fn is_empty(&self) -> bool {
        self.lane.is_none()
    }

    pub(in crate::inventory) fn is_joint(&self) -> bool {
        self.lane.as_ref().is_some_and(ClassicDriver::is_joint_lane)
    }

    pub(in crate::inventory) fn finish(&self) -> JointFinishDriver {
        self.finish
    }

    pub(in crate::inventory) fn set_finish(&mut self, finish: JointFinishDriver) {
        self.finish = finish;
    }

    pub(in crate::inventory) fn commit_pending(&self) -> bool {
        self.commit_pending
    }

    pub(in crate::inventory) fn set_commit_pending(&mut self, pending: bool) {
        self.commit_pending = pending;
    }

    /// Whether this refusal of the retained commit is retried.
    pub(in crate::inventory) fn retry_commit(&mut self, reason: SemanticRefusal) -> bool {
        note_commit_refusal_once(&mut self.commit_retries, reason)
    }

    #[cfg(test)]
    pub(in crate::inventory) fn commit_retries(&self) -> u16 {
        self.commit_retries
    }

    pub(in crate::inventory) fn tick_refusal(&self) -> Option<SemanticRefusal> {
        self.tick_refusal
    }

    /// The lane beside the place its first tick refusal is kept.
    pub(in crate::inventory) fn lane_and_tick_refusal(
        &mut self,
    ) -> Option<(&mut AttestedSemanticLane, &mut Option<SemanticRefusal>)> {
        Some((self.lane.as_mut()?, &mut self.tick_refusal))
    }

    pub(in crate::inventory) fn staged(&self) -> bool {
        self.staged
    }

    pub(in crate::inventory) fn set_staged(&mut self, staged: bool) {
        self.staged = staged;
    }

    /// The seated lane's live summary, else the last one kept.
    pub(in crate::inventory) fn summary(&self) -> Option<SemanticCaptureSummary> {
        self.lane
            .as_ref()
            .map(|lane| lane.semantic_summary())
            .or(self.summary)
    }

    /// Keep the seated lane's summary for the time after it is gone.
    pub(in crate::inventory) fn snapshot_summary(&mut self) {
        self.summary = self.summary();
    }

    pub(in crate::inventory) fn mark_summary_partial(&mut self) {
        if let Some(summary) = self.summary.as_mut() {
            summary.status = SemanticCaptureStatus::Partial;
        }
    }

    /// Hold the lane until the process exits: the one way a Joint lane
    /// leaves without its healthy end. `disclosed` is a winding lane's
    /// once-gate. Returns the hold's error text; `None` without a lane.
    pub(in crate::inventory) fn hold_for_exit(
        &mut self,
        end: LaneEnd<'_>,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        first_error: &mut FirstJointError,
        warn: &mut WarnSink<'_>,
        disclosed: Option<&mut bool>,
    ) -> Option<String> {
        let lane = self.unseat()?;
        let (cause, subject) = match end {
            LaneEnd::CommitStopped(_) => (
                "joint commit disposition required",
                "joint finish abandoned for lane stop",
            ),
            LaneEnd::FinishFailed(cause) | LaneEnd::Escalated(cause) => {
                (cause, "joint finish abandoned for exit")
            }
            LaneEnd::Stuck => (
                "retained joint publication timed out",
                "joint finish abandoned for exit",
            ),
        };
        // The phase, any earlier re-arms and a refused re-arm's cause,
        // read before the hold takes the lane.
        let suffix = ClassicDriver::joint_lane_stop_suffix(
            lane.joint_latched_phase(),
            lane.joint_running_rearms(),
            lane.joint_rearm_refusal(),
        );
        let unnamed = lane.is_finished() || !lane.joint_finish_disposition_required();
        let (error, summary) = ClassicDriver::hold_joint_lane_for_exit(
            lane,
            coordinator,
            cause,
            subject,
            warn,
            disclosed,
        );
        self.summary = Some(summary);
        let text = error.error.clone();
        match end {
            LaneEnd::CommitStopped(reason) => {
                // The lane stopped with declared loss.
                self.mark_summary_partial();
                coordinator.note_scope_gap(
                    "semantic lane stopped".to_string(),
                    format!(
                        "{reason}{suffix}; broad inventory continues; semantic probes stay attached until exit"
                    ),
                );
            }
            LaneEnd::Stuck => self.mark_summary_partial(),
            LaneEnd::FinishFailed(_) | LaneEnd::Escalated(_) => {
                self.finish = JointFinishDriver::Abandoned;
                first_error.keep(coordinator, error);
                if matches!(end, LaneEnd::Escalated(_)) && unnamed {
                    coordinator.note_scope_gap(
                        "joint finish held for exit".to_string(),
                        cause.to_string(),
                    );
                }
            }
        }
        Some(text)
    }
}
