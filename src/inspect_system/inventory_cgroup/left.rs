//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! Members that go away while a pass looks at them. Each costs only itself:
//! every other member has an answer of its own.

use super::*;
use crate::process::{Life, Look, number_has_ended};
use scopekit_procfs::stat::ProgramPlaces;

/// Every step of a pass that cannot go on with a member asks here. Only a
/// proof counts; a member of which nothing is known fails the pass instead.
#[derive(Default)]
pub(super) struct Left {
    ended: BTreeSet<u32>,
    /// They run on, but are not listed where they were. That can be in
    /// another part of the watched cgroup, where a later pass finds them.
    moved: BTreeSet<u32>,
    /// They run on, but as another program than the one that was pinned.
    replaced: BTreeSet<u32>,
    /// They run on as the same program, but its file got another time, as from
    /// `touch`. What was read of them carries the old one.
    touched: BTreeSet<u32>,
    /// Their main thread has ended and others go on, but nothing can be read
    /// through them.
    headless: BTreeSet<u32>,
    /// Groups that were removed while the walk read them.
    groups: usize,
    execs: PassExecs,
}

/// How many of each kind a pass met.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct LeftCounts {
    pub(crate) ended: usize,
    pub(crate) moved: usize,
    pub(crate) replaced: usize,
    pub(crate) touched: usize,
    pub(crate) headless: usize,
    pub(crate) groups: usize,
}

impl Left {
    pub(super) fn of(execs: PassExecs) -> Self {
        Self {
            execs,
            ..Self::default()
        }
    }

    pub(super) fn issued_by(&self, owner: &ExecNotes) -> bool {
        owner.issued(&self.execs)
    }

    pub(super) fn take_noted<'a>(&mut self, members: impl Iterator<Item = &'a MemberTransaction>) {
        for member in members {
            let pid = member.original.pid();
            if !self.contains(pid) && self.execs.since(pid, member.pinned_ns) {
                self.replaced.insert(pid);
            }
        }
    }

    pub(super) fn groups(&mut self, removed: usize) {
        self.groups += removed;
    }

    /// Whether the pinned member has ended.
    pub(super) fn ended(&mut self, member: &MemberTransaction) -> bool {
        let view = &member.original;
        let ended = matches!(view.life(), Life::Ended(_))
            // In the middle of its exit it has no memory any more, so its
            // scan fails, but it has not finished yet. The count of its
            // threads proves that only when the main one has finished.
            || matches!(view.life_within(None), Life::Ended(_))
            || number_has_ended(view.pid(), member.generation.start_time);
        if ended {
            self.ended.insert(view.pid());
        }
        ended
    }

    /// Whether nothing the pass read of the pinned member holds any more: it
    /// has ended, it runs another program since (exec), or it goes on without
    /// the thread that it was read by.
    pub(super) fn is_out(&mut self, member: &MemberTransaction) -> bool {
        self.ended(member)
            || self.replaced(member)
            || self.goes_on_headless(member.original.pid(), member.generation.start_time)
                && member.original.still_the_same()
    }

    fn goes_on_headless(&mut self, pid: u32, start: Option<u64>) -> bool {
        let headless = matches!(crate::process::look(pid), Look::Held(stat)
            if (stat.dead() || stat.exiting())
                && start.is_none_or(|start| start == stat.start_time()));
        if headless {
            self.headless.insert(pid);
        }
        headless
    }

    pub(super) fn headless(&self) -> &BTreeSet<u32> {
        &self.headless
    }

    fn replaced(&mut self, member: &MemberTransaction) -> bool {
        let pid = member.original.pid();
        if self.execs.since(pid, member.pinned_ns) {
            self.replaced.insert(pid);
            return true;
        }
        let (exe, places) = (&member.generation.exe, member.places);
        // The kernel may not have told yet. The file says it, or for one that
        // starts itself again the places. What cannot be read says nothing.
        let now = read_exe_identity(pid);
        let files = exe.as_ref().zip(now.as_ref());
        let elsewhere = (places.zip(program_places(pid))).map(|(old, now)| old != now);
        let other_file = files.is_some_and(|(old, now)| old != now);
        // Asked last: what was read above is of this process.
        if !(other_file || elsewhere == Some(true)) || !member.original.still_the_same() {
            return false;
        }
        // An exec gives the program other places, also from the same file.
        let touched =
            elsewhere == Some(false) && files.is_some_and(|(old, now)| old.only_time_differs(now));
        if touched {
            self.touched.insert(pid);
        } else {
            self.replaced.insert(pid);
        }
        true
    }

    /// The same for a member that could not be pinned.
    pub(super) fn is_out_unpinned(&mut self, pid: u32) -> bool {
        if number_has_ended(pid, None) {
            return self.ended.insert(pid);
        }
        self.goes_on_headless(pid, None)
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
        [
            &self.ended,
            &self.moved,
            &self.replaced,
            &self.touched,
            &self.headless,
        ]
        .iter()
        .any(|kind| kind.contains(&pid))
    }

    pub(super) fn is_empty(&self) -> bool {
        self.counts() == LeftCounts::default()
    }

    pub(super) fn counts(&self) -> LeftCounts {
        LeftCounts {
            ended: self.ended.len(),
            moved: self.moved.len(),
            replaced: self.replaced.len(),
            touched: self.touched.len(),
            headless: self.headless.len(),
            groups: self.groups,
        }
    }
}

/// Where the program of a process is in memory: start and end of its code and
/// start of its stack. All zero while an exec has not filled the new memory in
/// yet, so one that was pinned at that moment shows a change after it. Not
/// known when the kernel hides them or the main thread ends. A program can
/// change the places of its arguments itself, so those say nothing.
pub(super) fn program_places(pid: u32) -> Option<[u64; 3]> {
    let stat = scopekit_procfs::stat::read_stat_path(format!("/proc/{pid}/stat")).ok()?;
    known_places((scopekit_procfs::stat::parse_stat(stat.as_bytes()).ok()?).program_places?)
}

pub(super) fn known_places(places: ProgramPlaces) -> Option<[u64; 3]> {
    match places {
        ProgramPlaces::At([code, code_end, stack, ..]) => Some([code, code_end, stack]),
        ProgramPlaces::Empty => Some([0; 3]),
        ProgramPlaces::Hidden | ProgramPlaces::Gone => None,
    }
}
