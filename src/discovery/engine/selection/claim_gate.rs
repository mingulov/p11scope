//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/selection.rs
//! What makes a new selection claim unsafe.
//!
//! A claim is proven from the live process when its record is handled: the
//! generation is current, the provider file is unchanged, and the returned
//! table is read whole and lies in that provider. An earlier loss therefore
//! stops only the claims it can reach. The report's "incomplete" mark is a
//! separate fact and never decides here, or one refused table in one process
//! would stop every other process until the capture ends.

use super::*;

/// Refusals of one table, other than a conflict, before it stays refused: each
/// try rebuilds the plan, and a program may ask as often as it likes.
const MAX_TABLE_REFUSALS: u8 = 4;

/// Refused tables remembered. Past this a claim could name a forgotten one, so
/// all are refused.
const MAX_REFUSED_TABLES: usize = 1024;

#[derive(Debug, Default)]
pub(in crate::discovery::engine) struct ClaimGate {
    refused: BTreeMap<SelectionTableKey, u8>,
    refused_overflow: bool,
    /// The kernel lost or could not read a discovery record at some moment up
    /// to this one. `None` before any loss, `u64::MAX` when the clock failed.
    loss_until_ns: Option<u64>,
    /// Bindings below this id existed when an entry state was last lost.
    state_loss_before_binding: u64,
}

/// Kernel counters whose growth can reach a claim.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::discovery::engine) struct ClaimLosses {
    records: u64,
    reads: u64,
    abi: u64,
    states: u64,
}

impl ClaimLosses {
    pub(in crate::discovery::engine) fn of(counters: &CounterSnapshot) -> Self {
        Self {
            records: counters.ring_loss,
            reads: counters.export_bounded_read_failures,
            abi: counters.abi_refusals,
            states: counters.export_state_failures,
        }
    }
}

impl ClaimGate {
    fn refuse(&mut self, key: &SelectionTableKey, refusals: u8) {
        if let Some(known) = self.refused.get_mut(key) {
            *known = known.saturating_add(refusals);
        } else if self.refused.len() < MAX_REFUSED_TABLES {
            self.refused.insert(key.clone(), refusals);
        } else {
            self.refused_overflow = true;
        }
    }
}

impl Engine {
    /// Room for one more refused table: views that are gone claim nothing.
    fn forget_refusals_of_gone_views(&mut self) {
        if self.selection.gate.refused.len() >= MAX_REFUSED_TABLES {
            let views = self.view_table.views();
            self.selection
                .gate
                .refused
                .retain(|key, _| views.iter().any(|view| view.id() == key.view));
        }
    }

    /// The table of `key` was refused. A later claim for it needs a new
    /// complete proof.
    pub(in crate::discovery::engine) fn refuse_selection_authority_for(
        &mut self,
        key: &SelectionTableKey,
        reason: &str,
    ) {
        self.forget_refusals_of_gone_views();
        self.selection.gate.refuse(key, 1);
        self.publish.record_refused_selection(reason);
        self.invalidate_selection_table_coverage(key);
    }

    /// Two different tables were returned for `key`. No later proof of one of
    /// them says which calls used the other, so it stays refused.
    pub(in crate::discovery::engine) fn refuse_conflicting_selection(
        &mut self,
        key: &SelectionTableKey,
        reason: &str,
    ) {
        self.forget_refusals_of_gone_views();
        self.selection.gate.refuse(key, MAX_TABLE_REFUSALS);
        self.publish.record_refused_selection(reason);
        self.invalidate_selection_table_coverage(key);
    }
}

impl SelectionState {
    /// No claim for this table is accepted any more.
    pub(super) fn is_table_refused(&self, key: &SelectionTableKey) -> bool {
        self.gate.refused_overflow
            || self
                .gate
                .refused
                .get(key)
                .is_some_and(|refusals| *refusals >= MAX_TABLE_REFUSALS)
    }

    /// The counters were read at `now`; `after` is `None` when what they said
    /// was refused. The kernel names no process for a loss, but each happened
    /// before the read.
    pub(in crate::discovery::engine) fn note_claim_losses(
        &mut self,
        before: ClaimLosses,
        after: Option<ClaimLosses>,
        now: Option<u64>,
    ) {
        if after == Some(before) {
            return;
        }
        self.gate.loss_until_ns = Some(now.unwrap_or(u64::MAX));
        if after.is_none_or(|after| after.states != before.states) {
            self.gate.state_loss_before_binding =
                self.next_selection_binding_id.unwrap_or(u64::MAX);
        }
    }

    /// No kernel loss can reach a claim made from this record.
    ///
    /// - A lost record, a failed read and a refused ABI end with the call they
    ///   met. What an earlier one hid (an exec, an unload, another selection)
    ///   is read again from the live process, so a record made after the loss
    ///   is new proof. One made before it is not: the lost record may follow it.
    /// - A lost entry state can leave the state of an older call behind, and
    ///   the return of the call then running takes it. The state belongs to one
    ///   binding, and nothing tells which one or when that call returns. So
    ///   every binding that existed then stays refused; one made later cannot
    ///   hold such a state.
    pub(super) fn is_record_past_losses(&self, hook_ts_ns: u64, binding: u64) -> bool {
        self.gate.loss_until_ns.is_none_or(|loss| hook_ts_ns > loss)
            && binding >= self.gate.state_loss_before_binding
    }
}
