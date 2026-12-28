//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/newcomer.rs
//! What this engine tells the book of the programs that nobody read.

use super::*;

impl Engine {
    /// The scope is known: a capture of one process is about that one only.
    pub(in crate::discovery) fn open_unseen_book(&mut self) {
        self.unseen = UnseenPrograms::about(match self.inputs.scope() {
            Scope::Pid(pid) => Some(*pid),
            _ => None,
        });
    }

    /// One complete scope walk that started at `walk_start` and ended at
    /// `walk_end`, listing exactly `live`; a `whole` one could read them all.
    pub(in crate::discovery::engine) fn note_scope_walk(
        &mut self,
        live: &BTreeSet<u32>,
        walk_start: Option<u64>,
        walk_end: Option<u64>,
        whole: bool,
    ) {
        let in_hand = || pids_in_hand(&self.intake, &self.terminal);
        (self.unseen).listed(live, walk_start, walk_end, whole, look_at, in_hand);
        self.name_unseen_overflow();
    }

    /// The row of a full book, once.
    pub(in crate::discovery::engine) fn name_unseen_overflow(&mut self) {
        if self.admits_generations() && self.unseen.new_overflow() {
            self.mark_partial(self.ingress_subject(), ENDS_OVERFLOW_REASON);
        }
    }

    /// Counts the end of an arrived process that was never admitted, unless it
    /// is counted already. `false` when no arrival is known, so nothing counts
    /// it. The next walk and a late exit record find it counted.
    pub(in crate::discovery::engine) fn newcomer_end_is_counted(&mut self, pid: u32) -> bool {
        let now = crate::attach::monotonic_ns().unwrap_or(u64::MAX);
        let in_hand = || pids_in_hand(&self.intake, &self.terminal);
        self.unseen.found_gone(pid, now, None, in_hand)
    }

    /// The user programs that the scope holds now, and how many members could
    /// not be listed.
    pub(in crate::discovery::engine) fn user_programs_in_scope(&self) -> (Vec<u32>, usize) {
        let (mut live, lost) = scope_pids(self.inputs.scope());
        live.retain(|pid| pid_is_user_process(self.inputs.proc_root(), *pid));
        (live, lost.len())
    }

    /// The end of the capture: lists the scope once more, for the programs that
    /// started after the last walk. Every newcomer that still waits is counted,
    /// so a capture that ends with one reads PARTIAL.
    pub(in crate::discovery::engine) fn count_unread_at_finish(&mut self) {
        let (live, _) = self.user_programs_in_scope();
        self.unseen.finish(&live, look_at);
        self.name_unseen_overflow();
    }
}

/// One look at the process `pid`: `None` when it is gone.
fn look_at(pid: u32) -> Option<Option<p11scope_unseen::Born>> {
    let start = || process::born(process::process_start_time(pid).ok());
    (!process::look(pid).gone()).then(start)
}
