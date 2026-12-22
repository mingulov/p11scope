//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs
//! Processes that could not be read once, and whether that was answered.

use super::*;

/// Which processes a failed open or scan left unread, without proof that they
/// had ended. Every later tick tries them again.
#[derive(Debug, Default)]
pub(in crate::discovery::engine) struct UnreadProcesses {
    newcomers: BTreeSet<u32>,
    /// A view number is used again, so the admission is kept with it.
    retained: Vec<(ProcessViewId, ViewAdmission)>,
    /// More than the bound: some are not remembered.
    forgotten: bool,
}

impl UnreadProcesses {
    fn has_room(&mut self) -> bool {
        let room = self.newcomers.len() + self.retained.len() < MAX_SCAN_PIDS;
        self.forgotten |= !room;
        room
    }
}

impl Engine {
    /// The row of a new process that could not be opened or scanned; `None`
    /// when it had ended.
    pub(in crate::discovery::engine) fn unread_newcomer(
        &mut self,
        pid: u32,
        gone: bool,
        detail: &str,
    ) -> Option<Skipped> {
        let row = self.publish.unreadable_member(pid, gone, detail)?;
        let unread = self.tick.unread_mut();
        if !unread.newcomers.contains(&pid) && unread.has_room() {
            unread.newcomers.insert(pid);
        }
        Some(row)
    }

    /// The row of a retained process whose rescan failed; `None` when it had
    /// ended.
    pub(in crate::discovery::engine) fn unread_view(
        &mut self,
        position: usize,
        detail: &str,
    ) -> Option<Skipped> {
        let view = &self.view_table.views()[position];
        let (id, pid, admission) = (view.id(), view.pid(), view.view_admission());
        // A zombie is an exited generation even when the pin fell back to
        // /proc identity: silent like a reaped exit.
        let gone = process::scan_failure_gone(view.original_exited() == Ok(true), pid);
        let row = self.publish.unreadable_member(pid, gone, detail)?;
        let unread = self.tick.unread_mut();
        let known = |(held, of): &(ProcessViewId, ViewAdmission)| {
            *held == id && of.same_allocation(&admission)
        };
        if !unread.retained.iter().any(known) && unread.has_room() {
            unread.retained.push((id, admission));
        }
        Some(row)
    }

    /// A scan of this retained process ran to its end.
    pub(in crate::discovery::engine) fn note_view_read(&mut self, view: ProcessViewId) {
        self.tick
            .unread_mut()
            .retained
            .retain(|(id, _)| *id != view);
    }

    /// Capture end: every process left unread once was read later or ended.
    /// The end of a new process is counted on its own; a retained one had its
    /// hooks, and its end proven at the failed scan would have been no gap
    /// either.
    pub(in crate::discovery::engine) fn all_unread_answered(&self) -> bool {
        let unread = self.tick.unread();
        !unread.forgotten
            && unread
                .newcomers
                .iter()
                .all(|pid| !self.newcomer.still_waits(*pid))
            && unread.retained.iter().all(|(id, admission)| {
                self.view_table
                    .views()
                    .iter()
                    .find(|view| {
                        view.id() == *id && view.view_admission().same_allocation(admission)
                    })
                    .is_none_or(|view| view.original_exited() == Ok(true))
            })
    }
}
