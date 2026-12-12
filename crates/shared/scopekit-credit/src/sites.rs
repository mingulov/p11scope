//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Provenance tokens: every unpaced credit, debt credit and post-debit
//! spend names its checked-in row.
//!
//! The variants below are the initial rows from `CALLERS.md` (§2 post-debit
//! sites, §4.5 one-shot paths, §7 debt candidates). The wave-3 census
//! owns the checked-in tables these rows live in; each table may only
//! shrink, and every production construction site must name a row. The
//! enums are closed: adding a row breaks the exhaustive matches in the
//! count test, so growth is a deliberate reviewed edit, and shrinking
//! updates the pinned number together with the callers' table.

/// One listed post-debit site: a place that checks first and spends after.
/// Moving a site to pre-debit changes which step an item lands in, so it
/// is a behaviour-delta row, not a silent clean-up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostDebitSite {
    /// The joint machine's post-debit spends (`machine.rs`, 34 sites).
    JointMachine,
    /// The linked-discovery pump's share spends (`inventory/terminal.rs:1332`).
    LinkedDiscoveryPump,
    /// The drain-tick quantum spends (`run/account_tick.rs:702`).
    ReadyTick,
    /// The info-return retry post-gate charge (`capture.rs:2088`).
    InfoRetryCharge,
}

/// One listed reason for a one-shot unpaced credit. Every production use
/// is a row in the checked-in unpaced table (file, function, reason);
/// the wave-3 census checks the table in, until then each variant names
/// the path it is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnpacedReason {
    /// Observer startup paths (`src/main.rs`, before the main loop).
    Startup,
    /// The `doctor` command paths (`src/doctor.rs`).
    Doctor,
    /// The `inspect` command paths (`src/inspect.rs`).
    Inspect,
    /// Test-only allowances. No production path: a `Test` credit in
    /// production code is a bug.
    Test,
    /// The manifest helper's probe without a capture budget
    /// (`crates/manifest/src/identity.rs`, `UnboundedProbeBudget`).
    BudgetlessProbe,
}

/// One listed debt site: a main-loop site with no charge today that needs
/// new resumable logic to get one. Each gets a row in
/// `architecture/pacing-debt.toml` (file, function, table, worst-case
/// population, bug id) instead of a silent conversion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    /// The pending-stop intake preprocessing (`member_stop.rs:764-768`):
    /// filter, collect and oldest-first sort before the bounded take.
    MemberStopIntake,
    /// The held-member resolution sweep (`member_stop.rs:1609-1616`):
    /// full held-key collect plus a state probe per member.
    MemberStopHolds,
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
            DebtSite::MemberStopIntake,
            DebtSite::MemberStopHolds,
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

    #[test]
    fn site_lists_pin_their_row_counts() {
        // Closed lists, pinned twice: the exhaustive matches below fail
        // to compile when a row is added, and the lengths fail when a
        // row is added or removed. The census may only shrink these
        // lists (CALLERS.md §9.6); shrinking updates the pinned
        // number and the callers' table together.
        let sites = [
            PostDebitSite::JointMachine,
            PostDebitSite::LinkedDiscoveryPump,
            PostDebitSite::ReadyTick,
            PostDebitSite::InfoRetryCharge,
        ];
        for site in sites {
            let _row: u8 = match site {
                PostDebitSite::JointMachine => 0,
                PostDebitSite::LinkedDiscoveryPump => 1,
                PostDebitSite::ReadyTick => 2,
                PostDebitSite::InfoRetryCharge => 3,
            };
        }
        assert_eq!(sites.len(), 4, "four post-debit rows, no more");

        let reasons = [
            UnpacedReason::Startup,
            UnpacedReason::Doctor,
            UnpacedReason::Inspect,
            UnpacedReason::Test,
            UnpacedReason::BudgetlessProbe,
        ];
        for reason in reasons {
            let _row: u8 = match reason {
                UnpacedReason::Startup => 0,
                UnpacedReason::Doctor => 1,
                UnpacedReason::Inspect => 2,
                UnpacedReason::Test => 3,
                UnpacedReason::BudgetlessProbe => 4,
            };
        }
        assert_eq!(reasons.len(), 5, "five unpaced rows, no more");

        let debts = [
            DebtSite::EngineRetirementDefault,
            DebtSite::TakeRefreshDefault,
            DebtSite::JointMachineDefault,
            DebtSite::RetiredIdScan,
            DebtSite::MemberStopIntake,
            DebtSite::MemberStopHolds,
        ];
        for debt in debts {
            let _row: u8 = match debt {
                DebtSite::EngineRetirementDefault => 0,
                DebtSite::TakeRefreshDefault => 1,
                DebtSite::JointMachineDefault => 2,
                DebtSite::RetiredIdScan => 3,
                DebtSite::MemberStopIntake => 4,
                DebtSite::MemberStopHolds => 5,
            };
        }
        assert_eq!(debts.len(), 6, "six debt rows, no more");
    }
}
