//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

use super::*;

/// Staged BEGINs: open entries, refused ones, the S1-only subject index
/// and the census of both by identity.
pub(super) struct Staged {
    /// Open entries carrying an S1-only subject: the bulk negative visits
    /// exactly these, never the whole open table.
    pub(super) s1only_open: BTreeSet<JournalNativeKey>,
    pub(super) open: OpenTable,
    pub(super) refused: Tracked<Vec<RefusedBegin>>,
    /// Incremental census of staged BEGINs by entry-invariant identity:
    /// unconverted opens (by native key, whose shape later gains an END)
    /// plus refused begins (by their fixed shape). It replaces the
    /// per-claim linear retained scan: a claim evaluates the exact
    /// shape rules against only its own identity's members. Every
    /// open/refused mutation below maintains it.
    pub(super) retained_counts: BTreeMap<CallIdentity, Vec<RetainedMember>>,
    /// Set when a census removal found no member (an invariant break):
    /// the next claim rebuilds the census from the staged entries
    /// instead of trusting it, so drift never panics the observer.
    pub(super) retained_census_drift: bool,
}

impl Staged {
    pub(super) fn new() -> Self {
        Self {
            s1only_open: BTreeSet::new(),
            open: OpenTable::default(),
            refused: Tracked::new(Vec::new()),
            retained_counts: BTreeMap::new(),
            retained_census_drift: false,
        }
    }
}
