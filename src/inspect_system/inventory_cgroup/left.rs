//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! Members that go away while a pass looks at them. Each costs only itself:
//! every other member has an answer of its own.

use super::*;
use crate::process::{Life, Look};

/// Every step of a pass that cannot go on with a member asks here. Only a
/// proof counts; a member of which nothing is known fails the pass instead.
#[derive(Default)]
pub(super) struct Left {
    ended: BTreeSet<u32>,
    /// They run on, but are not listed where they were. That can be in
    /// another part of the watched cgroup, where a later pass finds them.
    moved: BTreeSet<u32>,
    /// Groups that were removed while the walk read them.
    groups: usize,
}

/// How many of each kind a pass met.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct LeftCounts {
    pub(crate) ended: usize,
    pub(crate) moved: usize,
    pub(crate) groups: usize,
}

impl Left {
    pub(super) fn groups(&mut self, removed: usize) {
        self.groups += removed;
    }

    /// Whether the pinned member has ended.
    pub(super) fn ended(&mut self, member: &MemberTransaction) -> bool {
        let view = &member.original;
        let ended = matches!(view.life(), Life::Ended(_))
            // In the middle of its exit it has no memory any more, so its
            // scan fails, but it has not finished yet.
            || matches!(view.life_within(None), Life::Ended(_));
        if ended {
            self.ended.insert(view.pid());
        }
        ended
    }

    /// The same for a member that could not be pinned.
    pub(super) fn ended_unpinned(&mut self, pid: u32) -> bool {
        let ended = number_has_ended(pid, None);
        if ended {
            self.ended.insert(pid);
        }
        ended
    }

    /// Whether a fresh look found the member where it was listed. `Err`: this
    /// is not known, and what the pass has to say of it.
    pub(super) fn listed(
        &mut self,
        sample: &MembershipSamples,
        member: &MemberTransaction,
    ) -> Result<bool, ScopedCollectionOutcome> {
        let unknown = match sample.answer(member.original.pid()) {
            MembershipOutcome::Present => return Ok(true),
            MembershipOutcome::Cancelled(stop) => {
                return Err(ScopedCollectionOutcome::Cancelled(stop));
            }
            _ if self.ended(member) => return Ok(false),
            // A group that is gone has no members, so this one was moved out.
            MembershipOutcome::AbsentAtLeaf
            | MembershipOutcome::Unknown(CgroupIncomplete::RemovedDirectory)
                if member.original.still_the_same() =>
            {
                self.moved.insert(member.original.pid());
                return Ok(false);
            }
            MembershipOutcome::AbsentAtLeaf => CgroupIncomplete::ChangedMembership,
            // Also when its directory could not be opened, for any reason.
            MembershipOutcome::Unknown(reason) => reason,
        };
        Err(CollectionOutcome::Incomplete(unknown).into())
    }

    pub(super) fn contains(&self, pid: u32) -> bool {
        self.ended.contains(&pid) || self.moved.contains(&pid)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.counts() == LeftCounts::default()
    }

    pub(super) fn counts(&self) -> LeftCounts {
        LeftCounts {
            ended: self.ended.len(),
            moved: self.moved.len(),
            groups: self.groups,
        }
    }
}

/// Whether the process that had this number, started at `start` if that is
/// known, has ended. A main thread that finished before its other threads is
/// no end.
pub(super) fn number_has_ended(pid: u32, start: Option<u64>) -> bool {
    match crate::process::look(pid) {
        Look::Free => true,
        Look::Held(stat) => {
            start.is_some_and(|start| start != stat.start_time())
                || stat.threads().is_some_and(|threads| threads <= 1)
                    && crate::process::runs_no_more(pid)
        }
        Look::Unknown => false,
    }
}
