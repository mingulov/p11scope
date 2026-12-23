//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Whether H0 may still collect on the live lane.

owned_state! {
    #[derive(Default)]
    pub(super) struct LiveGate {
        gated: bool,
        finished: bool,
    }
}

impl LiveGate {
    /// Regular collection stops; only the terminal sequence still runs.
    pub(super) fn close(&mut self) {
        self.gated = true;
    }

    /// H0 stopped: nothing collects any more.
    pub(super) fn finish(&mut self) {
        self.finished = true;
    }

    pub(super) fn gated(&self) -> bool {
        self.gated
    }

    pub(super) fn finished(&self) -> bool {
        self.finished
    }
}
