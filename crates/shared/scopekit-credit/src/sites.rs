//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Provenance tokens: every unpaced credit, debt credit and post-debit
//! spend names its checked-in row.
//!
//! The variants below are the initial rows from `CALLERS.md` (§2 post-debit
//! sites, §4.5 + §9 one-shot paths, §7 debt candidates). The wave-3 census
//! owns the checked-in tables these rows live in; each table may only
//! shrink, and every production construction site must name a row. The
//! enums are non-exhaustive so the census can refine rows without breaking
//! the call sites that name them.

/// One listed post-debit site: a place that checks first and spends after.
/// Moving a site to pre-debit changes which step an item lands in, so it
/// is a behaviour-delta row, not a silent clean-up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PostDebitSite {
    /// The joint machine's post-debit spends (`machine.rs`, 34 sites).
    JointMachine,
    /// The linked-discovery pump's share spends (`inventory/terminal.rs:1332`).
    LinkedDiscoveryPump,
    /// The drain-tick quantum spends (`run/account_tick.rs:702`).
    ReadyTick,
    /// The Singles retry post-gate charge (`capture.rs:2088`).
    InfoRetryCharge,
}

/// One listed reason for a one-shot unpaced credit. Every production use
/// is a row in the checked-in unpaced table (file, function, reason).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnpacedReason {
    /// Observer startup paths.
    Startup,
    /// The `doctor` command paths.
    Doctor,
    /// The `inspect` command paths.
    Inspect,
    /// Test-only allowances.
    Test,
    /// The manifest helper's probe without a capture budget
    /// (`UnboundedProbeBudget`).
    BudgetlessProbe,
}

/// One listed debt site: a main-loop site with no charge today that needs
/// new resumable logic to get one. Each gets a row in
/// `architecture/pacing-debt.toml` (file, function, table, worst-case
/// population, bug id) instead of a silent conversion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DebtSite {
    /// Collected-retirement trait defaults that ignore their allowance
    /// (`engine/retire.rs:1936-1969`).
    EngineRetirementDefault,
    /// The take-refresh sweep default (`semantics.rs:1041`).
    TakeRefreshDefault,
    /// The joint-machine I/O defaults (`machine.rs:375-431`).
    JointMachineDefault,
    /// The uncharged retired free-list scan (`engine/views.rs:133`), paced
    /// over passes; the maintained held set stays, so no new index.
    RetiredIdScan,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_plain_provenance_values() {
        // Every variant constructs, copies, compares and debugs: the
        // census matches on them, nothing else reads them yet.
        let sites = [
            PostDebitSite::JointMachine,
            PostDebitSite::LinkedDiscoveryPump,
            PostDebitSite::ReadyTick,
            PostDebitSite::InfoRetryCharge,
        ];
        for site in sites {
            let twin = site;
            assert_eq!(site, twin);
            assert!(format!("{site:?}").starts_with(char::is_uppercase));
        }
        let reasons = [
            UnpacedReason::Startup,
            UnpacedReason::Doctor,
            UnpacedReason::Inspect,
            UnpacedReason::Test,
            UnpacedReason::BudgetlessProbe,
        ];
        for reason in reasons {
            assert_eq!(reason, reason);
            assert!(!format!("{reason:?}").is_empty());
        }
        let debts = [
            DebtSite::EngineRetirementDefault,
            DebtSite::TakeRefreshDefault,
            DebtSite::JointMachineDefault,
            DebtSite::RetiredIdScan,
        ];
        for debt in debts {
            assert_eq!(debt, debt);
            assert!(!format!("{debt:?}").is_empty());
        }
        assert_ne!(
            PostDebitSite::JointMachine,
            PostDebitSite::ReadyTick,
            "distinct rows compare distinct"
        );
    }
}
