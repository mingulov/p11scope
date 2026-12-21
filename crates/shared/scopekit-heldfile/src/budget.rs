//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! The probe time/progress budget, re-exported from its single owner
//! [`scopekit_credit::probe`]: one trait and one unbounded
//! implementation shared by every held-file reader, not a per-crate
//! twin.

pub use scopekit_credit::probe::{ProbeBudget, UnboundedProbeBudget};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unbounded_budget_never_expires_allows_and_spends() {
        let mut budget = UnboundedProbeBudget;
        assert!(!budget.probe_expired());
        assert_eq!(budget.probe_allowed_io(0, 0), 0);
        assert_eq!(budget.probe_allowed_io(0, 4096), 4096);
        assert_eq!(budget.probe_allowed_io(7, 9), 9);
        assert!(budget.probe_spend());
        budget.probe_record_io(4096);
        assert!(!budget.probe_expired());
        assert!(budget.probe_spend());
    }

    #[test]
    fn unbounded_budget_spends_at_u64_max_without_overflow() {
        let mut budget = UnboundedProbeBudget;
        assert!(!budget.probe_expired());
        assert_eq!(budget.probe_allowed_io(u64::MAX, usize::MAX), usize::MAX);
        assert!(budget.probe_spend());
    }

    /// The re-export is the shared type, not a twin: this compiles
    /// only when both names resolve to `scopekit_credit::probe`.
    #[test]
    fn budget_names_resolve_to_the_shared_credit_types() {
        fn same_type<T>(_: T, _: T) {}
        same_type(
            UnboundedProbeBudget,
            scopekit_credit::probe::UnboundedProbeBudget,
        );
        fn same_trait<T: scopekit_credit::probe::ProbeBudget + ?Sized>() {}
        same_trait::<dyn ProbeBudget>();
    }
}
