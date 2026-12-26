//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Which callers were already running when the capture became ready, and so
//! which calls without key details may say "started before attach".
//!
//! The feeds and the folded evidence count every such call under that word.
//! The word is settled here, when the rows are read: the ready time is
//! stamped after the first feeds may exist. A program that started later, or
//! whose start cannot be set against the ready time, does not get the claim.

use super::CallerId;
use crate::process::{At, There, there_at};
use std::collections::BTreeMap;

#[derive(Debug, Default)]
pub(super) struct CaptureStart {
    ready_boot_ns: Option<u64>,
    /// `/proc` start times in clock ticks since boot.
    caller_ticks: BTreeMap<CallerId, u64>,
    /// Folded calls of programs that did not start before the ready time.
    folded_later: u64,
    /// Calls folded before the ready time was stamped: their programs ran
    /// before the capture was ready, if it ever becomes ready.
    folded_unready: u64,
}

impl CaptureStart {
    /// The first ready time stands.
    pub(super) fn note_ready(&mut self, boot_ns: Option<u64>) {
        self.ready_boot_ns = self.ready_boot_ns.or(boot_ns);
    }

    pub(super) fn note_caller(&mut self, caller: CallerId, start_tick: Option<u64>) {
        if let Some(tick) = start_tick {
            self.caller_ticks.insert(caller, tick);
        }
    }

    pub(super) fn forget(&mut self, caller: CallerId) {
        self.caller_ticks.remove(&caller);
    }

    /// A feed of `caller` retires with `calls` counted without key details.
    pub(super) fn note_folded(&mut self, caller: CallerId, calls: u64) {
        if self.ready_boot_ns.is_none() {
            self.folded_unready = self.folded_unready.saturating_add(calls);
        } else if !self.started_before(caller) {
            self.folded_later = self.folded_later.saturating_add(calls);
        }
    }

    /// How many of the counted calls may not say "started before attach";
    /// `live` gives the count of each feed that still exists.
    pub(super) fn not_in_key_tracking(&self, live: impl Iterator<Item = (CallerId, u64)>) -> u64 {
        let unready = match self.ready_boot_ns {
            Some(_) => 0,
            None => self.folded_unready,
        };
        live.filter(|&(caller, _)| !self.started_before(caller))
            .fold(
                self.folded_later.saturating_add(unready),
                |total, (_, calls)| total.saturating_add(calls),
            )
    }

    /// True only when both times are known and the start is surely earlier.
    fn started_before(&self, caller: CallerId) -> bool {
        match (self.ready_boot_ns, self.caller_ticks.get(&caller)) {
            (Some(ready), Some(&tick)) => there_at(tick, At::Own(ready)) == There::Yes,
            _ => false,
        }
    }
}
