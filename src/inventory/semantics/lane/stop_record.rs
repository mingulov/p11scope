//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! What the lane's stop may claim: the collected Finish request, its first
//! refusal, and whether the drain is certified.

use super::*;

owned_state! {
    pub(super) struct StopRecord {
        // Negative admission/legacy-Finish gate only. Completion requires the
        // constructor-private token from the matching actual publication.
        collected_finish_requested: bool,
        /// First Finish refusal latched for this lane: a pre-machine error from
        /// the lane wrapper, or a driver-noted terminal refusal. The machine
        /// holds its own latch; the lane query reports either.
        joint_finish_failure: Option<SemanticRefusal>,
        /// The lane's stop certification: Quiesced only when a finish
        /// proved its own drain (Q observed, discovery drained to Q,
        /// the retained original sealed and delivered at Q, producers
        /// frozen). Lane-level, not session-level: the joint finish
        /// completes the lane, and substituted lanes prove the same
        /// drain without a live Session.
        stop_state: StopState,
        /// Coverage loss declared by an at-Q tick during this lane's Finish.
        /// Kept across retries and later healthy quanta through certification.
        finish_window_loss: bool,
        /// True only beside a Quiesced stop with no declared finish-window loss.
        final_drain: bool,
    }
}

impl StopRecord {
    pub(super) fn new() -> Self {
        Self {
            collected_finish_requested: false,
            joint_finish_failure: None,
            stop_state: StopState::Running,
            finish_window_loss: false,
            final_drain: false,
        }
    }

    pub(super) fn request_collected_finish(&mut self) {
        self.collected_finish_requested = true;
    }

    pub(super) fn collected_finish_requested(&self) -> bool {
        self.collected_finish_requested
    }

    /// Keep the first Finish refusal.
    pub(super) fn note_finish_failure(&mut self, reason: SemanticRefusal) {
        self.joint_finish_failure.get_or_insert(reason);
    }

    pub(super) fn finish_failure(&self) -> Option<SemanticRefusal> {
        self.joint_finish_failure
    }

    /// An at-Q tick of the Finish declared coverage loss.
    pub(super) fn note_window_loss(&mut self) {
        self.finish_window_loss = true;
    }

    /// The producers were gated by a stop request.
    pub(super) fn stop_requested(&mut self) {
        self.stop_state = StopState::StopRequested;
    }

    /// The joint Finish proved its own drain. Quiescence stays proven after
    /// a declared finish-window loss, but that drain is not lossless.
    pub(super) fn certify_joint(&mut self) {
        self.stop_state = StopState::Quiesced {
            at: crate::clock::now(),
        };
        self.final_drain = !self.finish_window_loss;
    }

    /// The terminal drain ended.
    pub(super) fn note_drain(&mut self, quiesced: bool, waited: Duration, final_drain: bool) {
        self.stop_state = if quiesced {
            StopState::Quiesced {
                at: crate::clock::now(),
            }
        } else {
            StopState::QuiescenceUnproven { waited }
        };
        self.final_drain = final_drain;
    }

    pub(super) fn state(&self) -> StopState {
        self.stop_state
    }

    pub(super) fn final_drain(&self) -> bool {
        self.final_drain
    }
}
