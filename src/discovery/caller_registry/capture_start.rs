//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Which callers were already running when the capture became ready.
//!
//! A call without key details is named after this: only a program that was
//! there first "started before attach". One that started later, or whose start
//! cannot be set against the ready time, does not get that claim.

use super::CallerId;
use crate::process::{At, There, there_at};
use std::collections::BTreeMap;

#[derive(Debug, Default)]
pub(super) struct CaptureStart {
    ready_boot_ns: Option<u64>,
    /// `/proc` start times in clock ticks since boot.
    caller_ticks: BTreeMap<CallerId, u64>,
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

    /// True only when both times are known and the start is surely earlier.
    pub(super) fn started_before(&self, caller: CallerId) -> bool {
        match (self.ready_boot_ns, self.caller_ticks.get(&caller)) {
            (Some(ready), Some(&tick)) => there_at(tick, At::Own(ready)) == There::Yes,
            _ => false,
        }
    }
}
