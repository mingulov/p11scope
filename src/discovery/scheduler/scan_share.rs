//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scheduler.rs
//! Owner of how long one tick may scan processes.
//!
//! A fixed time alone starves scanning on a large or busy machine: every tick
//! that admits a process also rebuilds the plan of all retained processes, so
//! the rest of the tick grows while the scans keep their fixed time. A tick
//! may therefore scan as long as the last tick spent on everything else.

/// Least wall time of one tick's deep-scan phase, in nanoseconds:
/// refreshed-view rescans plus new-view admissions. The phase stops before
/// a scan that would exceed it; the remainder defers to the next tick with
/// explicit evidence. Provisional — ratify by measurement.
const TICK_DEEP_SCAN_QUANTUM_NS: u64 = 200_000_000;

/// Most wall time of one phase, however slow the rest of the tick is: the
/// discovery ring is read between ticks. Provisional — ratify by measurement.
const MAX_TICK_DEEP_SCAN_NS: u64 = 1_000_000_000;

#[derive(Debug)]
pub(super) struct ScanShare {
    least_ns: u64,
    /// How long the last tick went on after its scan deadline: the other work,
    /// and at most the one scan that overran.
    other_work_ns: u64,
    /// Scan deadline of the running tick.
    deadline_ns: Option<u64>,
    /// The end of the time that the capture was asked to run: no tick begins
    /// another scan after it.
    capture_end_ns: Option<u64>,
    #[cfg(test)]
    fixed: bool,
}

impl ScanShare {
    pub(super) fn new() -> Self {
        Self {
            least_ns: TICK_DEEP_SCAN_QUANTUM_NS,
            other_work_ns: 0,
            deadline_ns: None,
            capture_end_ns: None,
            #[cfg(test)]
            fixed: false,
        }
    }

    fn quantum_ns(&self) -> u64 {
        #[cfg(test)]
        if self.fixed {
            return self.least_ns;
        }
        self.least_ns
            .max(self.other_work_ns.min(MAX_TICK_DEEP_SCAN_NS))
    }

    /// Sets the end of the capture time; `None` lifts it for the final tick.
    pub(super) fn end_capture_at(&mut self, end_ns: Option<u64>) {
        self.capture_end_ns = end_ns;
    }

    fn within_capture(&self, deadline_ns: u64) -> u64 {
        self.capture_end_ns
            .map_or(deadline_ns, |end| deadline_ns.min(end))
    }

    /// Deadline of a tick whose first phase starts now.
    pub(super) fn begin(&mut self, now_ns: u64) -> u64 {
        let deadline = now_ns.saturating_add(self.quantum_ns());
        self.deadline_ns = Some(deadline);
        self.within_capture(deadline)
    }

    /// Deadline of the second phase of the tick that started at `start_ns`.
    pub(super) fn extend(&mut self, start_ns: u64) -> u64 {
        let deadline = start_ns.saturating_add(self.quantum_ns().saturating_mul(2));
        self.deadline_ns = Some(deadline);
        self.within_capture(deadline)
    }

    /// The tick is over. A tick that began no scan phase changes nothing.
    pub(super) fn end(&mut self, now_ns: Option<u64>) {
        if let (Some(deadline), Some(now)) = (self.deadline_ns.take(), now_ns) {
            self.other_work_ns = now.saturating_sub(deadline);
        }
    }

    /// Every phase takes exactly this long.
    #[cfg(test)]
    pub(super) fn fix_for_test(&mut self, quantum_ns: u64) {
        self.least_ns = quantum_ns;
        self.fixed = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_slow_rest_of_the_tick_gives_scans_as_much_time_up_to_the_most() {
        let least = TICK_DEEP_SCAN_QUANTUM_NS;
        let mut share = ScanShare::new();
        assert_eq!(share.begin(1_000), 1_000 + least);
        share.end(Some(1_000 + least + 3 * least));
        assert_eq!(share.begin(0), 3 * least);
        assert_eq!(share.extend(0), 6 * least);
        // The same other work again: the longer scan time does not add up.
        share.end(Some(9 * least));
        assert_eq!(share.begin(0), 3 * least);
        share.end(Some(3 * least + 100 * MAX_TICK_DEEP_SCAN_NS));
        assert_eq!(share.begin(0), MAX_TICK_DEEP_SCAN_NS);
        share.end(Some(5));
        assert_eq!(share.begin(0), least, "a quick tick returns to the least");
    }

    #[test]
    fn no_phase_goes_past_the_end_of_the_capture_time() {
        let least = TICK_DEEP_SCAN_QUANTUM_NS;
        let mut share = ScanShare::new();
        share.end_capture_at(Some(least / 2));
        assert_eq!(share.begin(0), least / 2);
        assert_eq!(share.extend(0), least / 2);
        assert!(share.begin(least) < least, "over before it begins");
        share.end_capture_at(None);
        assert_eq!(share.begin(least), 2 * least, "the final tick");
    }

    #[test]
    fn an_idle_tick_or_a_failed_clock_keeps_the_share() {
        let mut share = ScanShare::new();
        share.begin(0);
        share.end(Some(4 * TICK_DEEP_SCAN_QUANTUM_NS));
        share.end(Some(u64::MAX));
        assert_eq!(share.begin(0), 3 * TICK_DEEP_SCAN_QUANTUM_NS);
        share.end(None);
        assert_eq!(share.begin(0), 3 * TICK_DEEP_SCAN_QUANTUM_NS);
    }
}
