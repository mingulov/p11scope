//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! Processes of a cgroup that alone use up the work allowance of a pass.

use super::MemberTask;
use std::collections::BTreeMap;

/// How many passes in a row a process may use up alone. A pass keeps what it
/// read of a file, so the next one may get through.
const TRIES: u32 = 3;

/// How long the rests between two tries grow at most, in rounds.
const LONGEST_REST: u32 = 64;

#[derive(Debug, Clone, Copy, Default)]
struct Rest {
    tries: u32,
    /// The rounds to pass over after the last tries; none while the first are
    /// going on.
    length: u32,
    left: u32,
}

/// The processes one pass was too small for. They are passed over, so that
/// the others go on, and tried again alone after 1, 2, 4, ... rounds.
#[derive(Debug, Clone, Default)]
pub(crate) struct TooLarge(BTreeMap<MemberTask, Rest>);

impl TooLarge {
    /// A pass took only `task` and still ran out of work. Returns whether it is
    /// passed over from now on.
    pub(crate) fn note(&mut self, task: MemberTask) -> bool {
        self.0.retain(|(pid, start), _| {
            crate::process::process_start_time(*pid)
                .is_ok_and(|live| start.is_none_or(|start| start == live))
        });
        let rest = self.0.entry(task).or_default();
        rest.tries += 1;
        if rest.tries < TRIES {
            return false;
        }
        let length = (rest.length * 2).clamp(1, LONGEST_REST);
        *rest = Rest {
            tries: 0,
            length,
            left: length,
        };
        true
    }

    /// A pass got through with these processes.
    pub(crate) fn fits(&mut self, pids: &std::collections::BTreeSet<u32>) {
        self.0.retain(|(pid, _), _| !pids.contains(pid));
    }

    /// A new round begins: returns who is passed over in it.
    pub(crate) fn new_round(&mut self) -> Vec<MemberTask> {
        let mut resting = Vec::new();
        for (task, rest) in &mut self.0 {
            if rest.left > 0 {
                rest.left -= 1;
                resting.push(*task);
            }
        }
        resting
    }

    pub(crate) fn pids(&self) -> impl Iterator<Item = u32> + '_ {
        (self.0.iter())
            .filter(|(_, rest)| rest.length > 0)
            .map(|((pid, _), _)| *pid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_process_too_large_is_tried_less_and_less_often() {
        let pid = std::process::id();
        let task = (pid, crate::process::process_start_time(pid).ok());
        let mut large = TooLarge::default();
        let mut rests = Vec::new();
        for _ in 0..9 {
            assert_eq!([(); 3].map(|()| large.note(task)), [false, false, true]);
            let mut rounds = 0;
            while !large.new_round().is_empty() {
                rounds += 1;
            }
            rests.push(rounds);
        }
        assert_eq!(rests, [1, 2, 4, 8, 16, 32, 64, 64, 64]);
        large.fits(&[pid].into());
        assert_eq!(large.pids().count(), 0);
    }
}
