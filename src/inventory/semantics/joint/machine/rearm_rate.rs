//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The rate bound on running re-arms, their count, and why the last one
//! was refused.

use super::*;

owned_state! {
    #[derive(Default)]
    pub(super) struct RearmRate {
        /// Stamps of the re-arms inside the current `RUNNING_REARM_WINDOW`,
        /// in boot-clock nanoseconds: a fixed ring, so the window costs no
        /// heap past the machine's own pool reservation. `None` slots are
        /// free or expired.
        window: [Option<u64>; RUNNING_REARM_LIMIT as usize],
        /// Running quanta abandoned and re-armed past in this run: the
        /// stop gap's count. The rate window bounds, not this total.
        total: u32,
        /// Why the last attempted running re-arm was refused, for the
        /// stop gap. A success clears it; a call with no latched
        /// disposition attempts nothing and leaves it alone.
        refusal: Option<RunningRearmRefusal>,
        /// Posed boot clock for the running re-arm window (tests only):
        /// `Some(Some(t))` poses instant `t`, `Some(None)` poses a failed
        /// read; unposed, production reads the boot clock.
        #[cfg(test)]
        posed_now: Option<Option<u64>>,
    }
}

impl RearmRate {
    /// Boot clock for the running re-arm window, in nanoseconds: the
    /// posed test clock when set, else `CLOCK_BOOTTIME`, which keeps
    /// ticking across a suspend. `None` exactly when the clock read
    /// fails; the gate then fails closed.
    pub(super) fn now(&self) -> Option<u64> {
        #[cfg(test)]
        if let Some(posed) = self.posed_now {
            return posed;
        }
        crate::discovery::pause::boot_ns()
    }

    /// Drop the stamps older than the window at `now`, and say whether
    /// another re-arm fits.
    pub(super) fn has_room(&mut self, now: u64) -> bool {
        for slot in &mut self.window {
            if slot.is_some_and(|stamp| {
                Duration::from_nanos(now.saturating_sub(stamp)) >= RUNNING_REARM_WINDOW
            }) {
                *slot = None;
            }
        }
        !self.window.iter().all(Option::is_some)
    }

    /// Charge one completed re-arm at `now`, after `has_room`.
    pub(super) fn record(&mut self, now: u64) {
        // The window bounds; the total only counts, so it saturates, never wraps.
        self.total = self.total.saturating_add(1);
        let slot = self
            .window
            .iter_mut()
            .find(|slot| slot.is_none())
            .expect("the rate gate left a free window slot");
        *slot = Some(now);
        self.refusal = None;
    }

    pub(super) fn refuse(&mut self, refusal: RunningRearmRefusal) {
        self.refusal = Some(refusal);
    }

    pub(super) fn refusal(&self) -> Option<RunningRearmRefusal> {
        self.refusal
    }

    pub(super) fn total(&self) -> u32 {
        self.total
    }

    /// Pose the clock (`Some(None)` a failed read, `None` the real one).
    #[cfg(test)]
    pub(super) fn pose_now_for_test(&mut self, now: Option<Option<u64>>) {
        self.posed_now = now;
    }
}
