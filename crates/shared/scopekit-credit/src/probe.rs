//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The probe budget: reconcile owner for cross-crate probe accounting.
//!
//! Seeded verbatim from `crates/manifest/src/identity.rs:1197-1236` (the
//! `ProbeBudget` trait, `UnboundedProbeBudget`, and their docs); the only
//! delta is the dropped `#[cfg(feature = "identify")]` gates, which are
//! manifest-crate wiring with no meaning in this always-on crate. Nothing
//! uses this module yet: at the heldfile/procfs swaps their budget twins
//! re-export these items instead of their own copies (see `CALLERS.md`
//! §4.5). `anchors.tsv` pins the seed verbatim against the manifest text.

/// The accounting surface the probe's `/proc/self/maps` read charges. The
/// observer adapts `CaptureWorkBudget` 1:1 (deadline, per-chunk and per-line
/// units, bytes); the helper has no budget and passes
/// [`UnboundedProbeBudget`]. The 1 MiB single-line cap and stop-at-match
/// bound apply in both.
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
/// always allows, always spends, records nothing. The probe's own bounds
/// (stop at the mapping's line, 1 MiB single-line cap, fail closed) still
/// apply.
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
    fn unbounded_probe_budget_never_refuses() {
        let mut budget = UnboundedProbeBudget;
        assert!(!budget.probe_expired());
        assert!(budget.probe_spend());
        assert_eq!(budget.probe_allowed_io(0, 7), 7);
        assert_eq!(budget.probe_allowed_io(1 << 20, 0), 0);
        budget.probe_record_io(9);
        assert!(!budget.probe_expired());
        assert!(budget.probe_spend());
    }
}
