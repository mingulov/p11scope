//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The faults and stalls tests pose on the machine. Test builds only.

use super::*;

owned_state! {
    #[derive(Default)]
    pub(super) struct PosedFaults {
        refuse_finish_q_merge_once: bool,
        refuse_pending_q_merge_once: bool,
        /// Armed one-shot fault for the latch tests (read at each site).
        inject: Option<FinishSite>,
        /// Posed Audited stall for the no-progress twin: the arm skips its
        /// commit, spends nothing and stays Audited, the same observable as
        /// a live no-progress poll.
        no_progress_poll: bool,
        /// Posed pre-grant extension timeout for the bound twin: the
        /// Collecting arm closes as if the wall-time bound expired, without
        /// waiting it out.
        pregrant_close_timeout: bool,
    }
}

impl PosedFaults {
    pub(super) fn arm_inject(&mut self, site: FinishSite) {
        self.inject = Some(site);
    }

    /// Take an armed fault once. Each injection fires a single time so the
    /// next poll observes the latched first reason, not a fresh fault.
    pub(super) fn take_inject(&mut self, site: FinishSite) -> bool {
        if self.inject == Some(site) {
            self.inject = None;
            true
        } else {
            false
        }
    }

    pub(super) fn arm_finish_q_merge_refusal(&mut self) {
        self.refuse_finish_q_merge_once = true;
    }

    pub(super) fn take_finish_q_merge_refusal(&mut self) -> bool {
        std::mem::take(&mut self.refuse_finish_q_merge_once)
    }

    pub(super) fn arm_pending_q_merge_refusal(&mut self) {
        self.refuse_pending_q_merge_once = true;
    }

    pub(super) fn take_pending_q_merge_refusal(&mut self) -> bool {
        std::mem::take(&mut self.refuse_pending_q_merge_once)
    }

    pub(super) fn set_no_progress_poll(&mut self, on: bool) {
        self.no_progress_poll = on;
    }

    pub(super) fn no_progress_poll(&self) -> bool {
        self.no_progress_poll
    }

    pub(super) fn set_pregrant_close_timeout(&mut self, on: bool) {
        self.pregrant_close_timeout = on;
    }

    pub(super) fn pregrant_close_timeout(&self) -> bool {
        self.pregrant_close_timeout
    }
}
