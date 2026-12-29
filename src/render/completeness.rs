//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! The one rule for "complete" and "partial", for every command: a report is
//! partial when calls or data that the user asked for can be missing or wrong.
//! Anything that is only less certain is a note.

use p11scope_ebpf_common::SlotSemantics;

use crate::metrics::{ArgumentReads, SlotReport};

/// Both commands' stores end here: `losses` is the number of named causes of
/// missing or wrong data, `unproven_end` that the last calls may be missing.
pub(crate) fn report_is_partial(losses: usize, unproven_end: bool) -> bool {
    losses > 0 || unproven_end
}

/// What the function rows say about the causes that can only cost data when
/// the function was called.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct RowDoubts {
    /// Calls whose arguments were not read although the function has some
    /// that the report would show.
    unread_calls: u64,
    /// Calls of functions that share one address: which one is not known.
    aliased_calls: u64,
    /// Calls of functions that two provider files claim.
    shared_calls: u64,
}

impl RowDoubts {
    pub(crate) fn of(reports: &[SlotReport]) -> Self {
        let mut doubts = Self::default();
        for row in reports {
            let calls = row.calls.saturating_add(row.in_flight);
            if row.argument_reads != ArgumentReads::Always && has_details(row) {
                doubts.unread_calls = doubts.unread_calls.saturating_add(calls);
            }
            if row.aliased {
                doubts.aliased_calls = doubts.aliased_calls.saturating_add(calls);
            }
            if row.module_ambiguous {
                doubts.shared_calls = doubts.shared_calls.saturating_add(calls);
            }
        }
        doubts
    }

    pub(crate) fn unread_calls(&self) -> u64 {
        self.unread_calls
    }

    pub(crate) fn aliased_calls(&self) -> u64 {
        self.aliased_calls
    }

    pub(crate) fn shared_calls(&self) -> u64 {
        self.shared_calls
    }
}

/// Whether a call of this function carries anything that the report shows
/// beside the count. A function that is not known may carry anything.
fn has_details(row: &SlotReport) -> bool {
    row.names.is_empty()
        || row
            .names
            .iter()
            .any(|name| crate::kinds::descriptor(name) != Some(SlotSemantics::COUNT_ONLY))
}

/// What `inventory` could not collect, from its own store.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct InventoryLosses {
    pub(crate) gaps: usize,
    pub(crate) refused: u64,
    pub(crate) provider_info_refused: u64,
    pub(crate) pending_aggregates: u64,
    pub(crate) gaps_not_shown: u64,
}

impl InventoryLosses {
    /// The reasons of the coverage line; empty when nothing is missing.
    pub(crate) fn reasons(self) -> Vec<String> {
        let plural = |n: u64| if n == 1 { "" } else { "s" };
        let mut reasons = Vec::new();
        if self.gaps > 0 {
            reasons.push(format!("{} gap{}", self.gaps, plural(self.gaps as u64)));
        }
        if self.refused > 0 {
            reasons.push(format!("{} refused", self.refused));
        }
        if self.provider_info_refused > 0 {
            reasons.push(format!(
                "provider info: {} refused",
                self.provider_info_refused
            ));
        }
        if self.pending_aggregates > 0 {
            reasons.push(format!(
                "{} pending aggregate{}",
                self.pending_aggregates,
                plural(self.pending_aggregates)
            ));
        }
        if self.gaps_not_shown > 0 {
            reasons.push(format!("{} more not shown", self.gaps_not_shown));
        }
        reasons
    }
}
