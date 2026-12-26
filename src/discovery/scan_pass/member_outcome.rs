//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/scan_pass.rs
//!
//! Member scan outcomes and demotion after repeated budget stops.

/// A scan member for cursor purposes: pid plus the proven generation
/// start-time when the driver knows it. Tasks without a start-time key
/// by pid alone (tests, one-shots); drivers that know generations
/// pass them so pid reuse cannot inherit a tier or streak.
pub(crate) type MemberTask = (u32, Option<u64>);

/// What one applied pass decided about one enumerated member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MemberOutcome {
    /// Maps-matched: joins examined memory and clears any streak.
    /// Deep scans report [`Self::Decoded`] instead.
    Examined,
    /// Deep-scanned (any scan outcome: the member underwent decoding):
    /// joins decoded and examined memory and clears any streak. A
    /// mixed shape-group is represented by a decoded member while one
    /// exists, never by a never-scanned member.
    Decoded,
    /// Its own scan ended early on a capture budget stop: stays
    /// fresh and accrues toward demotion.
    CutShortBudgetStop,
    /// Its own scan was cut short by a non-budget truncation (mapping
    /// race, replaced file): stays fresh without accruing.
    CutShortOther,
    /// Not attempted this pass (unavailable, exited, not selected): stays
    /// fresh without accruing.
    Unattempted,
    /// Selected, but nothing of it could be read. Stays fresh like
    /// [`Self::Unattempted`], but it got its try: its later waits do not put
    /// it before the processes that can be scanned.
    Unreadable,
}

impl MemberOutcome {
    /// Definitive proof this pass (deep scan or maps-match) clears a
    /// budget-stop demotion note; cut-short and unattempted outcomes
    /// leave it standing.
    pub(crate) fn clears_demotion(self) -> bool {
        matches!(self, Self::Examined | Self::Decoded)
    }
}

/// What one charge decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChargeOutcome {
    Admitted,
    Stopped {
        reason: &'static str,
        /// A terminal stop never heals: collection stops (external
        /// authority) and zero-capacity allowances (degenerate
        /// config). A tripped nonzero work allowance renews at
        /// `end_pass`; every other stop heals at its own boundary.
        terminal: bool,
    },
}

/// In-progress whole-file hashes the owner carries across passes:
/// past this many the stalest entry evicts (its file restarts).
pub(crate) const HASH_RESUME_CAP: usize = scopekit_credit::STRIDE as usize;

/// Budget-stop passes after which a never-completing member yields
/// to never-scanned newcomers (adopted live-proof bound).
pub(crate) const BUDGET_STOP_DEMOTE_AFTER: u32 = 3;

/// The bounded named gap subject a newly demoted member files once
/// per stuck episode (adopted vocabulary: one phenomenon, one row).
pub(crate) fn demotion_gap_subject() -> String {
    format!("member scan budget-stopped {BUDGET_STOP_DEMOTE_AFTER} passes without completing")
}
