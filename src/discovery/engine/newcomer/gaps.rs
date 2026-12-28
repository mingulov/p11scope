//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/newcomer.rs
//! What this engine tells the book of the programs that nobody read.

use super::*;

impl Engine {
    /// One complete scope walk that started at `walk_start` and ended at
    /// `walk_end`, listing exactly `live`. PID scope counts nobody else.
    pub(in crate::discovery::engine) fn note_scope_walk(
        &mut self,
        live: &BTreeSet<u32>,
        walk_start: Option<u64>,
        walk_end: Option<u64>,
    ) {
        if !self.admits_generations() {
            self.unseen.listed_one(live, walk_start, walk_end);
            return;
        }
        if self.unseen.listed(live, walk_start, walk_end) {
            let subject = self.ingress_subject();
            self.mark_partial(
                subject,
                "the bounded newcomer gap ledger overflowed; a late exit may count its birth twice",
            );
        }
    }

    /// Counts the end of an arrived process that was never admitted, unless it
    /// is counted already. `false` when no arrival is known, so nothing counts
    /// it. The next walk and a late exit record find it counted.
    pub(in crate::discovery::engine) fn newcomer_end_is_counted(&mut self, pid: u32) -> bool {
        self.admits_generations() && self.unseen.found_gone(pid)
    }

    /// The user programs that the scope holds now, and how many members could
    /// not be listed.
    pub(in crate::discovery::engine) fn user_programs_in_scope(&self) -> (Vec<u32>, usize) {
        let (mut live, lost) = scope_pids(self.inputs.scope());
        live.retain(|pid| {
            pid_is_user_process(self.inputs.proc_root(), *pid)
                && !crate::process::child::is_helper(*pid, None)
        });
        (live, lost.len())
    }

    /// Who runs in the scope at the end of the capture: lists it once more, for
    /// the programs that started after the last walk. Empty with PID scope,
    /// which counts nobody else, and without an earlier walk, when nobody is
    /// known to be new.
    pub(in crate::discovery::engine) fn programs_at_finish(&self) -> Vec<u32> {
        if self.admits_generations() && self.unseen.last_list_start().is_some() {
            self.user_programs_in_scope().0
        } else {
            Vec::new()
        }
    }

    /// The end of the capture, with `live` still running. Every newcomer that
    /// still waits is counted, so a capture that ends with one reads PARTIAL.
    pub(in crate::discovery::engine) fn close_remaining_newcomer_gaps_at_finish(
        &mut self,
        live: &[u32],
    ) {
        if self.admits_generations() {
            let listed = |unseen: &UnseenPrograms, pid| unseen.was_listed(pid);
            (self.unseen).finish(live, listed, |pid| process::look(pid).gone());
        }
    }
}
