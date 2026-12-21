//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The stride: poll-every-64 counting with no allowance.
//!
//! [`STRIDE`] is the only definition of the 64-unit step behind the
//! in-tree `GRAPH_STRIDE`, `FOLD_PLAN_STRIDE`, `MOUNTINFO_STRIDE`,
//! `INFO_SCRUB_BATCH`, `INFO_FOLD_ROWS_PER_CALL`,
//! `MEMBER_STOP_INTAKE_PER_PASS`, `REFRESH_STRIDE`,
//! `INFO_RETURN_RETRY_PER_EXTEND`, `SCOPED_RECOVERY_SLICE`,
//! `HOLDER_SCAN_UNITS_PER_VISIT` and `HASH_RESUME_CAP`. Three names that
//! contain `STRIDE` are not this step (`ANCHOR_STRIDE` is 8 KiB of arena
//! geometry, `MOUNTINFO_BYTE_STRIDE` is 8 KiB of bytes, `REFRESH_STRIDE`
//! is an alias of the graph stride) and stay where they are.

/// The 64-unit step: a credit is one native call or at most this many
/// entries, and a strided walk asks its stop source every this many
/// units. Each site keeps its own allowance numbers; only the step is
/// shared.
pub const STRIDE: u32 = 64;

/// One pacing stride cursor: counts examined units and asks the stop
/// source every [`STRIDE`] units, so a stop lands within one stride
/// instead of past a whole-table scan. No allowance: for bounded
/// counting use [`Stride::spend_within`], for allowances use a
/// [`Credit`](crate::Credit).
#[derive(Debug, Clone, Copy, Default)]
pub struct Stride {
    used: u64,
}

impl Stride {
    /// A stride that has counted nothing yet.
    pub fn new() -> Self {
        Self { used: 0 }
    }

    /// Units counted so far, for bound tables and certification reports.
    #[inline]
    pub fn used(&self) -> u64 {
        self.used
    }

    /// Spend one unit of a bounded budget: true while the spent units
    /// stay within `budget` (the unit is then counted), false once the
    /// budget is used up (nothing is counted).
    #[inline]
    pub fn spend_within(&mut self, budget: u64) -> bool {
        if self.used >= budget {
            return false;
        }
        self.used = self.used.saturating_add(1);
        true
    }

    /// Count one examined unit; true when the stride lapped and the stop
    /// source asks to abort. The stop source is only consulted on a lap
    /// boundary, never between laps.
    #[inline]
    pub fn unit(&mut self, stop: &dyn Fn() -> bool) -> bool {
        self.used = self.used.saturating_add(1);
        #[cfg(feature = "test-hook")]
        crate::test_hook::fire(self.used);
        self.used.is_multiple_of(u64::from(STRIDE)) && stop()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn stride_is_the_one_64() {
        assert_eq!(STRIDE, 64);
        assert_eq!(u64::from(STRIDE), 64);
    }

    #[test]
    fn spend_within_counts_up_to_its_budget_only() {
        let mut stride = Stride::new();
        assert!(stride.spend_within(2));
        assert!(stride.spend_within(2));
        assert_eq!(stride.used(), 2);
        assert!(!stride.spend_within(2));
        assert_eq!(stride.used(), 2, "a refusal counts nothing");
        assert!(!stride.spend_within(0), "a zero budget admits nothing");
    }

    #[test]
    fn unit_polls_the_stop_source_only_on_lap_boundaries() {
        let polls = Cell::new(0u64);
        let stop = || {
            polls.set(polls.get() + 1);
            false
        };
        let mut stride = Stride::new();
        for _ in 0..STRIDE - 1 {
            assert!(!stride.unit(&stop));
        }
        assert_eq!(polls.get(), 0, "no poll between laps");
        assert_eq!(stride.used(), u64::from(STRIDE) - 1);
        assert!(!stride.unit(&stop), "a lap that declines to stop continues");
        assert_eq!(polls.get(), 1);
        assert_eq!(stride.used(), u64::from(STRIDE));
        for _ in 0..STRIDE {
            assert!(!stride.unit(&stop));
        }
        assert_eq!(polls.get(), 2, "the next lap polls exactly once");
    }

    #[test]
    fn unit_reports_abort_only_on_a_lapped_stop() {
        let mut stride = Stride::new();
        for _ in 0..STRIDE - 1 {
            assert!(!stride.unit(&|| true), "no lap, no abort");
        }
        assert!(stride.unit(&|| true), "lapped with stop set aborts");
    }

    #[test]
    fn used_saturates_instead_of_wrapping() {
        let mut stride = Stride { used: u64::MAX };
        assert!(!stride.unit(&|| false));
        assert_eq!(stride.used(), u64::MAX);
        assert!(!stride.spend_within(u64::MAX));
        assert_eq!(stride.used(), u64::MAX);
    }

    #[cfg(feature = "test-hook")]
    #[test]
    fn unit_fires_the_visit_hook_every_unit() {
        use std::cell::RefCell;
        use std::rc::Rc;
        let seen = Rc::new(RefCell::new(Vec::new()));
        let probe = Rc::clone(&seen);
        let _guard = crate::test_hook::hold(move |units| probe.borrow_mut().push(units));
        let mut stride = Stride::new();
        let polls = Cell::new(0);
        let stop = || {
            polls.set(polls.get() + 1);
            seen.borrow().last().copied() == Some(u64::from(STRIDE))
        };
        for unit in 1..=70 {
            assert_eq!(
                stride.unit(&stop),
                unit == u64::from(STRIDE),
                "the lap's visit must be visible to its stop poll"
            );
        }
        assert_eq!(polls.get(), 1);
        assert_eq!(seen.borrow().len(), 70);
        assert_eq!(seen.borrow()[63], 64);
    }
}
