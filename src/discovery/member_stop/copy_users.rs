//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Which programs use a changed copy that a scan refused. The report says then
//! that calls were not counted. That is wrong when every one of them was held
//! at its first use until the copy had its hooks, and only then.

use super::*;
use crate::discovery::identity::{second_copy_row, take_refused_copies};

/// Programs that are remembered; with more the row stays.
const COPY_USERS: usize = 256;

/// The device and inode of a file, and a process with its start time.
type User = ((u64, u64), u32, u64);

#[derive(Debug, Default)]
pub(crate) struct CopyUsers {
    refused: BTreeSet<User>,
    kept: BTreeSet<User>,
    /// Somebody may use a refused copy, and it is not known who. So it is after
    /// any program went on before its files had their hooks: a file is learned
    /// once, so a second program with the same copy is not refused again.
    unknown: bool,
}

impl CopyUsers {
    pub(super) fn ran_early(&mut self) {
        self.unknown = true;
    }

    pub(super) fn kept(&mut self, numbers: (u64, u64), pid: u32, start: Option<u64>) {
        if let Some(start) = start
            && self.kept.len() < COPY_USERS
        {
            self.kept.insert((numbers, pid, start));
        }
    }

    pub(super) fn refused(&mut self, numbers: (u64, u64), process: Option<(u32, u64)>) {
        match process {
            Some((pid, start)) if self.refused.len() < COPY_USERS => {
                self.refused.insert((numbers, pid, start));
            }
            _ => self.unknown = true,
        }
    }

    /// Whether copies were refused and none of their programs missed a call.
    pub(super) fn missed_nothing(&self) -> bool {
        !self.unknown && !self.refused.is_empty() && self.refused.is_subset(&self.kept)
    }
}

impl Engine {
    pub(super) fn note_kept_until_hooked(
        &mut self,
        pin: &crate::process::PidPin,
        providers: &[Stamp],
    ) {
        for stamp in providers {
            let users = &mut self.member_stops.copy_users;
            users.kept(stamp.numbers(), pin.pid(), pin.start_time());
        }
    }

    /// Finds the programs of the copies that were refused just now, while the
    /// numbers of their views still lead to them.
    pub(in crate::discovery) fn note_users_of_refused_copies<'a>(
        &mut self,
        new_views: impl Iterator<Item = &'a crate::process::ProcessView> + Clone,
    ) {
        let Some(copies) = take_refused_copies() else {
            self.member_stops.copy_users.unknown = true;
            return;
        };
        for copy in copies {
            if copy.views.is_empty() {
                self.member_stops.copy_users.refused(copy.numbers, None);
            }
            for id in copy.views {
                let view = new_views.clone().find(|view| view.id() == id);
                let view = view.or_else(|| self.view_table.view(id));
                let process = view.and_then(|view| Some((view.pid(), view.start_time()?)));
                self.member_stops.copy_users.refused(copy.numbers, process);
            }
        }
    }

    /// The copies that were refused just now came with this process.
    pub(in crate::discovery) fn note_refused_copies_of(&mut self, process: Option<(u32, u64)>) {
        let users = &mut self.member_stops.copy_users;
        match take_refused_copies() {
            Some(copies) => copies
                .iter()
                .for_each(|copy| users.refused(copy.numbers, process)),
            None => users.unknown = true,
        }
    }

    /// Nobody looked up at once whose refused copies these are.
    pub(in crate::discovery) fn leave_refused_copies_unknown(&mut self) {
        self.note_refused_copies_of(None);
    }

    /// Takes the row about refused copies back when it is not true any more.
    pub(super) fn settle_copy_row(&mut self) {
        self.leave_refused_copies_unknown();
        if self.member_stops.copy_users.missed_nothing() {
            self.withdraw_gap(&second_copy_row());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::CopyUsers;

    const COPY: (u64, u64) = (102, 7);
    const RUNS_ALREADY: (u32, u64) = (10, 100);
    const HELD: (u32, u64) = (11, 200);

    /// One program used the copy before anything could hold it. That another one
    /// was held says nothing about the calls of the first.
    #[test]
    fn a_held_program_does_not_speak_for_one_that_ran_already() {
        for refused_first in [true, false] {
            let mut users = CopyUsers::default();
            if refused_first {
                users.refused(COPY, Some(RUNS_ALREADY));
                assert!(!users.missed_nothing());
            }
            users.refused(COPY, Some(HELD));
            users.kept(COPY, HELD.0, Some(HELD.1));
            assert_eq!(users.missed_nothing(), !refused_first);
            users.refused(COPY, Some(RUNS_ALREADY));
            assert!(!users.missed_nothing());
        }
    }

    #[test]
    fn only_the_same_process_and_file_held_to_the_end_missed_nothing() {
        let held = || {
            let mut users = CopyUsers::default();
            users.refused(COPY, Some(HELD));
            users
        };
        let mut users = held();
        users.kept(COPY, HELD.0, Some(201));
        users.kept((102, 8), HELD.0, Some(HELD.1));
        assert!(!users.missed_nothing(), "another process, another file");
        users.kept(COPY, HELD.0, Some(HELD.1));
        assert!(users.missed_nothing());
        users.ran_early();
        assert!(!users.missed_nothing(), "a program went on too early");

        let mut users = held();
        users.kept(COPY, HELD.0, Some(HELD.1));
        users.refused(COPY, None);
        assert!(!users.missed_nothing(), "nobody knows who has it");
    }
}
