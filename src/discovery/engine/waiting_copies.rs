//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Changed copies of a library that wait for their hooks. A container that
//! changes its library makes a copy with the same number, and the programs that
//! loaded the file before still use that one. A new scan of these proves which
//! file lies below; then both have a name of their own, and the scan of the
//! programs with the copy gives it hooks.

use super::rewritten_files::{LONGEST_PAUSE, SECOND, has_file, pause_after};
use super::*;

#[derive(Debug, Default)]
pub(in crate::discovery::engine) struct WaitingCopy {
    /// When its programs are read the next time; `None` once they were asked for
    /// and the copy was not refused since.
    due: Option<u64>,
    rounds: u32,
    read_at: u64,
    /// The programs with the copy or with the file before it.
    views: BTreeSet<ProcessViewId>,
}

owned_state! {
    pub(in crate::discovery::engine) struct WaitingCopies {
        copies: BTreeMap<ObjectKey, WaitingCopy>,
    }
}

impl WaitingCopies {
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            copies: BTreeMap::new(),
        }
    }

    pub(in crate::discovery::engine) fn note(
        &mut self,
        key: ObjectKey,
        views: impl Iterator<Item = ProcessViewId>,
        now: u64,
    ) {
        let copy = self.copies.entry(key).or_default();
        copy.views.extend(views);
        if copy.due.is_none() {
            if now.saturating_sub(copy.read_at) >= LONGEST_PAUSE {
                copy.rounds = 0;
            }
            copy.due = Some(now.saturating_add(pause_after(copy.rounds)));
        }
    }

    pub(in crate::discovery::engine) fn are_due(&self, now: Option<u64>) -> bool {
        let mut copies = self.copies.values();
        copies.any(|copy| copy.due.is_some() && copy.due <= now)
    }
}

impl Engine {
    /// Remembers the copies that `pins` could not file, with the processes among
    /// `rows` and the known ones that have a file under their number.
    pub(in crate::discovery::engine) fn note_waiting_copies(
        &mut self,
        pins: &mut PinnedObjects,
        rows: &[ScannedModule],
    ) {
        let waiting = pins.take_waiting_copies();
        let Some(now) = crate::attach::monotonic_ns().filter(|_| !self.module_only_active()) else {
            return;
        };
        for key in waiting {
            let known = self.publish.modules().iter().map(|module| &module.scanned);
            let users = rows.iter().chain(known).filter(|row| has_file(row, key));
            self.waiting_copies
                .note(key, users.filter_map(|row| row.user()), now);
        }
    }

    /// Asks for the scans that a copy waits for. Nothing happened to these
    /// programs, so a full queue only lets the copy wait longer.
    pub(in crate::discovery::engine) fn read_waiting_copies(&mut self, now: Option<u64>) {
        let Some(now) = now.filter(|_| !self.waiting_copies.copies.is_empty()) else {
            return;
        };
        self.waiting_copies.copies.retain(|_, copy| {
            copy.due.is_some() || now.saturating_sub(copy.read_at) < LONGEST_PAUSE
        });
        let copies = self.waiting_copies.copies.iter();
        let due = copies.filter(|(_, copy)| copy.due.is_some_and(|due| due <= now));
        for key in due.map(|(key, _)| *key).collect::<Vec<_>>() {
            let views = &self.waiting_copies.copies[&key].views;
            let known = self.view_table.views().iter();
            let users: Vec<_> = known
                .filter(|view| views.contains(&view.id()))
                .map(|view| (view.id(), view.pid()))
                .collect();
            let mut left = BTreeSet::new();
            for (view, pid) in users {
                if self.queue_is_busy() || !self.request_look(pid, Some(now)) {
                    left.insert(view);
                }
            }
            let copy = self.waiting_copies.copies.entry(key).or_default();
            copy.due = (!left.is_empty()).then_some(now.saturating_add(SECOND));
            if left.is_empty() {
                copy.rounds = copy.rounds.saturating_add(1);
                copy.read_at = now;
            }
            copy.views = left;
        }
    }
}
