//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! The accounting surface a bounded kernel-proof read charges, ported
//! verbatim from the in-tree `ProbeBudget`: the observer adapts its capture
//! budget 1:1 (deadline, per-chunk and per-line units, bytes) while the
//! helper passes [`UnboundedProbeBudget`]. The trait carries no policy of
//! its own — the reader's own bounds (stop at its match, fail closed)
//! apply under every implementation.
//!
//! The probe readers that consume this surface move to the identity and
//! procfs lanes; they take `&mut dyn ProbeBudget` from here, so the
//! observer's thin `CaptureWorkBudget` adapter keeps working unchanged. (A `scopekit-credit` migration is
//! the switchover's follow-up; the method set is already the permit shape:
//! expiry poll, allowance query, unit spend, byte record.)

/// The accounting surface a bounded proof read charges.
///
/// * `probe_expired`: true when the caller is already stopped (deadline or
///   ceiling).
/// * `probe_allowed_io`: bytes the read may take this chunk, honouring the
///   caller's ceilings.
/// * `probe_spend`: spend one work unit; false refuses (exhausted).
/// * `probe_record_io`: record bytes actually read.
pub trait ProbeBudget {
    /// True when the caller is already stopped (deadline or ceiling).
    fn probe_expired(&mut self) -> bool;
    /// Bytes the read may take this chunk, honouring the caller's ceilings.
    fn probe_allowed_io(&mut self, operation_bytes: u64, wanted: usize) -> usize;
    /// Spend one work unit; false refuses (exhausted).
    fn probe_spend(&mut self) -> bool;
    /// Record bytes actually read.
    fn probe_record_io(&mut self, bytes: usize);
}

/// [`ProbeBudget`] for callers without a capture budget: never expires,
/// always allows, always spends, records nothing. The reader's own bounds
/// (stop at its match, fail closed) still apply.
pub struct UnboundedProbeBudget;

impl ProbeBudget for UnboundedProbeBudget {
    fn probe_expired(&mut self) -> bool {
        false
    }

    fn probe_allowed_io(&mut self, _operation_bytes: u64, wanted: usize) -> usize {
        wanted
    }

    fn probe_spend(&mut self) -> bool {
        true
    }

    fn probe_record_io(&mut self, _bytes: usize) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unbounded_budget_never_expires_allows_and_spends() {
        let mut budget = UnboundedProbeBudget;
        assert!(!budget.probe_expired());
        assert_eq!(budget.probe_allowed_io(0, 4096), 4096);
        assert_eq!(budget.probe_allowed_io(u64::MAX, 0), 0);
        assert!(budget.probe_spend());
        budget.probe_record_io(usize::MAX);
        assert!(!budget.probe_expired());
    }

    /// The trait is object-safe and usable behind `&mut dyn`, the shape
    /// every probe reader takes.
    #[test]
    fn budget_works_behind_a_trait_object() {
        let mut budget = UnboundedProbeBudget;
        let boxed: &mut dyn ProbeBudget = &mut budget;
        assert!(!boxed.probe_expired());
        assert!(boxed.probe_spend());
        assert_eq!(boxed.probe_allowed_io(7, 9), 9);
        boxed.probe_record_io(9);
    }
}
