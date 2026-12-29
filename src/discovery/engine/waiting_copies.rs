//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Changed copies of a library that wait for their hooks. A container that
//! changes its library makes a copy with the same number, and the programs that
//! loaded the file before still use that one. A new scan of these proves which
//! file lies below; then both have a name of their own, and the scan of the
//! programs with the copy gives it hooks. A library that somebody has open for
//! writing waits here, too.

use super::rewritten_files::{LONGEST_PAUSE, SECOND, has_file, pause_after};
use super::*;
use p11scope_providers::guard::is_being_written;
use std::{fs::File, sync::Arc};

#[derive(Debug, Default)]
pub(in crate::discovery::engine) struct WaitingCopy {
    /// When its programs are read the next time; `None` once they were asked for
    /// and the copy was not refused since.
    due: Option<u64>,
    rounds: u32,
    read_at: u64,
    /// The programs with the copy or with the file before it.
    views: BTreeSet<ProcessViewId>,
    /// Somebody had this file open for writing when it was to be hooked.
    written: Option<Arc<File>>,
}

impl WaitingCopy {
    /// While somebody has it open for writing its programs are not read. It is
    /// asked again soon, however long that lasts. The end of that is a new change.
    fn waits_for_a_writer(
        &mut self,
        now: u64,
        is_being_written: impl Fn(&Arc<File>) -> bool,
    ) -> bool {
        let Some(written) = &self.written else {
            return false;
        };
        let waits = is_being_written(written);
        if waits {
            self.due = Some(now.saturating_add(SECOND));
        } else {
            self.written = None;
            self.rounds = 0;
        }
        waits
    }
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
        written: Option<Arc<File>>,
        now: u64,
    ) {
        let copy = self.copies.entry(key).or_default();
        copy.views.extend(views);
        copy.written = written.or(copy.written.take());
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
        let mut open_for_writing = pins.take_open_for_writing();
        let Some(now) = crate::attach::monotonic_ns().filter(|_| !self.module_only_active()) else {
            return;
        };
        for key in waiting {
            let known = self.publish.modules().iter().map(|module| &module.scanned);
            let users = rows.iter().chain(known).filter(|row| has_file(row, key));
            let written = open_for_writing.remove(&key);
            self.waiting_copies
                .note(key, users.map(|row| row.view), written, now);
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
            let copy = self.waiting_copies.copies.entry(key).or_default();
            if copy.waits_for_a_writer(now, is_being_written) {
                continue;
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A file that is open for writing is asked every second, also after a long
    /// time: hooks come soon after the writer is done.
    #[test]
    fn a_file_that_is_open_for_writing_is_asked_every_second() {
        let mut file = WaitingCopy {
            written: Some(tempfile::tempfile().unwrap().into()),
            rounds: 6,
            ..WaitingCopy::default()
        };
        for now in [0, SECOND, 90 * SECOND] {
            assert!(file.waits_for_a_writer(now, |_| true));
            assert_eq!(file.due, Some(now + SECOND));
        }
        assert!(!file.waits_for_a_writer(91 * SECOND, |_| false));
        assert!(file.written.is_none() && file.rounds == 0);
    }
}
