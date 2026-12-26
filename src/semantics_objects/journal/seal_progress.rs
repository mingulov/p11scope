//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov

use super::*;

owned_state! {
    /// The seal attempt in progress: what it waits for and its barrier scan.
    pub(super) struct SealProgress {
        /// The current seal attempt's wait cause (internal; never authority
        /// and never user-visible text). Reset at every seal attempt.
        seal_wait: std::cell::Cell<SealWait>,
        /// Whether the current seal attempt's decided wait could only be
        /// grounded by a future terminal, from the same paid scan that
        /// decided it (internal; never authority). Reset with `seal_wait`.
        seal_awaits_terminal: std::cell::Cell<bool>,
        /// The lowest begin ordinal of the current attempt's unbound
        /// barrier rows when every one of them is still in flight at the
        /// cut, from the same paid scan (internal; never authority).
        /// Reset with `seal_wait`.
        seal_unbound_in_flight: std::cell::Cell<Option<u64>>,
        /// The frontier of the last frame an in-flight unbound barrier let
        /// advance as future input. A barrier row at or below it already
        /// had its one grace frame: if it still bars a later frame, its
        /// return never came and the frame retries toward the void shed.
        unbound_grace_through: std::cell::Cell<u64>,
        /// Processes refused because nobody asks for their records any more,
        /// until the owner of the bindings has heard of them.
        left_over: Vec<(u64, u64)>,
        /// Test-only count of terminal-input checks. Each check re-examines
        /// staging (a full open/refused scan when the barrier is clear), so
        /// settlement must skip it for an already-decided wait.
        #[cfg(test)]
        awaits_terminal_checks: std::cell::Cell<usize>,
        /// Test-only count of staging rows examined by seal barrier checks.
        /// Each examined open/refused row costs one budget unit in the
        /// bounded scan, so a populated table must yield across polls
        /// instead of reading every row synchronously before charging.
        #[cfg(test)]
        barrier_row_visits: std::cell::Cell<usize>,
        /// Test-only count of paid production-seal scan units: every row,
        /// identity and prepaid decision unit the scan debits. A one-unit
        /// poll that yields must advance this by exactly one. Never
        /// authority.
        #[cfg(test)]
        seal_scan_units: std::cell::Cell<usize>,
        /// Test-only count of rows a decided seal's application visited
        /// after its prepay (taint drains, live-set builds, conversion and
        /// pruning passes), to prove the prepay covers them. Never
        /// authority.
        #[cfg(test)]
        seal_apply_visits: std::cell::Cell<usize>,
        /// A barrier scan in progress (watchdog park check): resumes
        /// across ticks until it finds a barrier or clears.
        barrier_scan: Option<BarrierScan>,
    }
}

impl SealProgress {
    /// A new seal attempt: nothing about its wait is decided yet.
    pub(super) fn start_attempt(&self) {
        self.seal_wait.set(SealWait::None);
        self.seal_awaits_terminal.set(false);
        self.seal_unbound_in_flight.set(None);
    }

    pub(super) fn record_wait(&self, why: SealWait) {
        self.seal_wait.set(why);
    }

    pub(super) fn wait_cause(&self) -> SealWait {
        self.seal_wait.get()
    }

    /// Whether the decided wait can only be grounded by a future terminal.
    pub(super) fn record_awaits_terminal(&self, awaits: bool) {
        self.seal_awaits_terminal.set(awaits);
    }

    pub(super) fn awaits_terminal(&self) -> bool {
        self.seal_awaits_terminal.get()
    }

    /// The lowest in-flight row of a barrier made only of unbound BEGINs.
    pub(super) fn record_unbound_in_flight(&self, lowest: Option<u64>) {
        self.seal_unbound_in_flight.set(lowest);
    }

    /// Whether the last decided `UnboundStaging` wait may advance the
    /// frame at `frontier` as future input, recording the grace when it
    /// does. Only a barrier made entirely of unbound BEGINs still in
    /// flight at the cut qualifies: their returns, and the S1 calls
    /// that dispose or refuse their images, arrive in a later quantum,
    /// so retrying this immutable frame can only end in the
    /// no-progress void. The grace is per frontier, not per row: a
    /// barrier whose oldest in-flight row is newer than the last granted
    /// frontier gets one grace frame; a barrier still holding a row at
    /// or below it (even beside newer rows) retries toward the void shed
    /// as before. Re-asking for the granted frontier is idempotent (a
    /// settle that yields for budget asks again).
    pub(super) fn take_unbound_grace(&self, frontier: u64) -> bool {
        let granted = self.unbound_grace_through.get();
        let grants =
            unbound_in_flight_grace_applies(self.seal_unbound_in_flight.get(), granted, frontier);
        if grants {
            self.unbound_grace_through.set(frontier);
        }
        grants
    }

    pub(super) fn note_left_over(&mut self, image: (u64, u64)) {
        self.left_over.push(image);
    }

    pub(super) fn take_left_over(&mut self) -> Vec<(u64, u64)> {
        std::mem::take(&mut self.left_over)
    }

    /// Take the barrier scan in progress; the caller keeps it or lets it go.
    pub(super) fn take_barrier_scan(&mut self) -> Option<BarrierScan> {
        self.barrier_scan.take()
    }

    pub(super) fn keep_barrier_scan(&mut self, scan: BarrierScan) {
        self.barrier_scan = Some(scan);
    }

    pub(super) fn drop_barrier_scan(&mut self) {
        self.barrier_scan = None;
    }

    pub(super) fn new() -> Self {
        Self {
            seal_wait: std::cell::Cell::new(SealWait::None),
            seal_awaits_terminal: std::cell::Cell::new(false),
            seal_unbound_in_flight: std::cell::Cell::new(None),
            unbound_grace_through: std::cell::Cell::new(0),
            left_over: Vec::new(),
            #[cfg(test)]
            awaits_terminal_checks: std::cell::Cell::new(0),
            #[cfg(test)]
            barrier_row_visits: std::cell::Cell::new(0),
            #[cfg(test)]
            seal_scan_units: std::cell::Cell::new(0),
            #[cfg(test)]
            seal_apply_visits: std::cell::Cell::new(0),
            barrier_scan: None,
        }
    }
}
