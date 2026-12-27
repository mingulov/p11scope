//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! A cgroup with more members than one pass pins: what the passes over its
//! parts know of the whole.

use super::*;
use scopekit_procfs::maps::ObjectKey;

/// A round is the passes that together walk the cgroup once.
#[derive(Clone, Default)]
pub(crate) struct CgroupParts {
    /// Every known member, with where it is listed. Only a fresh look there
    /// says that it still is.
    members: BTreeMap<u32, (MemberLocator, MemberGeneration)>,
    /// The members the walk returned in this round.
    walked: BTreeSet<u32>,
    /// One member for each library with a function table. It is part of every
    /// pass, so that each pass shows every library and not only those of the
    /// members whose turn it is.
    holders: BTreeMap<ObjectKey, u32>,
    /// The last pass returned a part of the cgroup only.
    partial: bool,
    /// A round has ended.
    pub(crate) round_done: bool,
}

impl CgroupParts {
    /// The members that every pass over a part takes with it.
    pub(super) fn held(&self) -> BTreeMap<u32, MemberLocator> {
        (self.holders.values().filter(|_| self.partial))
            .filter_map(|pid| Some((*pid, self.members.get(pid)?.0.clone())))
            .collect()
    }

    /// The known members this pass does not pin, with where they are listed.
    pub(super) fn others(
        &self,
        pinned: &BTreeMap<u32, MemberTransaction>,
    ) -> BTreeMap<u32, MemberLocator> {
        (self.members.iter())
            .filter(|(pid, _)| !pinned.contains_key(pid))
            .map(|(pid, (locator, _))| (*pid, locator.clone()))
            .collect()
    }

    /// Leaves the members of a library to their turn, as any other member.
    #[cfg(test)]
    pub(crate) fn hold_nobody(&mut self) {
        self.holders.clear();
    }

    pub(super) fn generation(&self, pid: u32) -> Option<&MemberGeneration> {
        self.members.get(&pid).map(|(_, generation)| generation)
    }

    /// How far the passes are, when one pass cannot take the whole cgroup.
    pub(crate) fn progress(&self) -> Option<String> {
        self.partial.then(|| {
            let known = self.members.len();
            let round = if self.round_done {
                String::new()
            } else {
                format!(", {} of them so far in the first round", self.walked.len())
            };
            format!(
                "the cgroup has at least {known} processes and one pass looks at up to \
                 {PROCESS_PIN_LIMIT}, so the passes take turns{round}"
            )
        })
    }
}

/// What one pass finds of the whole.
#[derive(Default)]
pub(super) struct Turn {
    /// The cgroup has more members than this pass pinned.
    pub(super) part: bool,
    /// The walk came to the end of the cgroup.
    pub(super) round_ends: bool,
    pub(super) known: CgroupParts,
    /// Where the pinned members are listed.
    pub(super) listed: BTreeMap<u32, MemberLocator>,
    /// The known members outside of this part that are in the cgroup now.
    pub(super) elsewhere: BTreeMap<u32, MemberGeneration>,
    pub(super) scanned: BTreeSet<u32>,
    /// The libraries with a function table, and who of `scanned` maps them.
    pub(super) libraries: BTreeSet<(ObjectKey, u32)>,
}

impl CgroupCollection {
    /// What the next pass knows of the cgroup after this one.
    pub(crate) fn parts_after(&mut self) -> CgroupParts {
        let mut parts = std::mem::take(&mut self.turn.known);
        if self.whole_scope {
            parts.members.clear();
        }
        parts.partial = self.turn.part;
        parts.members.retain(|pid, _| {
            self.originals.contains_key(pid) || self.turn.elsewhere.contains_key(pid)
        });
        for (pid, locator) in std::mem::take(&mut self.turn.listed) {
            if let Some(member) = self.originals.get(&pid) {
                (parts.members).insert(pid, (locator, member.generation.clone()));
            }
        }
        parts.walked.extend(self.originals.keys());
        if self.turn.round_ends {
            parts.walked.clear();
            parts.round_done = true;
        }
        let members = &parts.members;
        (parts.holders).retain(|key, pid| {
            members.contains_key(pid)
                && (!self.turn.scanned.contains(pid) || self.turn.libraries.contains(&(*key, *pid)))
        });
        for (key, pid) in &self.turn.libraries {
            if members.contains_key(pid) && parts.holders.len() < DEFAULT_DEEP_SCAN_LIMIT {
                parts.holders.entry(*key).or_insert(*pid);
            }
        }
        parts
    }

    /// Asks once more whether the known members that are not in this part are
    /// in the cgroup and run what they ran when they were.
    pub(super) fn sample_elsewhere(&mut self) {
        if !self.turn.part {
            return;
        }
        let others = self.turn.known.others(&self.originals);
        let sample = self.work.sample(&self.root, &others);
        for pid in others.into_keys() {
            if sample.answer(pid) != MembershipOutcome::Present || !self.work.charge(4) {
                continue;
            }
            let now = MemberGeneration {
                start_time: crate::process::process_start_time(pid).ok(),
                exe: read_exe_identity(pid),
            };
            if self.turn.known.generation(pid) == Some(&now) {
                self.turn.elsewhere.insert(pid, now);
            }
        }
    }

    /// The known members outside of this part that are in the cgroup now.
    pub(crate) fn elsewhere(&self) -> impl Iterator<Item = (u32, &MemberGeneration)> {
        (self.turn.elsewhere.iter()).map(|(pid, generation)| (*pid, generation))
    }
}
