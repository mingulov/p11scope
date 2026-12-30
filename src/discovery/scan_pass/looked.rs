//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! Which processes some pass has looked at, and whether that still holds.

use super::MemberTask;
use crate::discovery::sweep_attribution::is_caller_range;
use scopekit_procfs::maps::{MapEntry, ObjectKey};
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{DefaultHasher, Hash as _, Hasher as _};

/// What a pass read of one process's memory map. A process whose map the pass
/// did not read has none of these.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MappedFiles {
    /// A digest of the shared objects it can call into. More memory, or
    /// another address, does not change it.
    Files(u64),
    /// The map was asked for and could not be read.
    Unreadable,
}

impl MappedFiles {
    pub(crate) fn of(entries: &[MapEntry]) -> Self {
        let files: BTreeSet<(ObjectKey, Option<&[u8]>)> = entries
            .iter()
            .filter(|entry| is_caller_range(entry))
            .map(|entry| (ObjectKey::of(entry), entry.raw_path.as_deref()))
            .collect();
        let mut digest = DefaultHasher::new();
        files.hash(&mut digest);
        Self::Files(digest.finish())
    }
}

/// The shared objects one process can call into, each as a number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Libraries(BTreeSet<u64>);

impl Libraries {
    pub(crate) fn of(entries: &[MapEntry]) -> Self {
        let callable = entries.iter().filter(|entry| is_caller_range(entry));
        let number = |entry: &MapEntry| {
            let mut digest = DefaultHasher::new();
            (ObjectKey::of(entry), entry.raw_path.as_deref()).hash(&mut digest);
            digest.finish()
        };
        Self(callable.map(number).collect())
    }

    /// What the process maps now; `None` when that cannot be read.
    pub(crate) fn now(pid: u32) -> Option<Self> {
        let maps = std::fs::read(format!("/proc/{pid}/maps")).ok()?;
        let entries = scopekit_procfs::maps::parse_maps(&maps).ok()?;
        Some(Self::of(&entries))
    }

    /// Whether there is one that `earlier` lacks. One that went loses nothing.
    pub(crate) fn has_more_than(&self, earlier: &Self) -> bool {
        !self.0.is_subset(&earlier.0)
    }
}

/// How long the look at the end of a capture may take.
const LAST_LOOK_LIMIT: std::time::Duration = std::time::Duration::from_secs(2);

/// What the running programs loaded after the last look at each.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct SinceLastLook {
    /// Programs that map a library that they did not map then.
    pub(crate) loaded: u64,
    /// Programs that run and could not be checked: no memory map, no earlier
    /// record, or the time was over.
    pub(crate) unchecked: u64,
}

impl SinceLastLook {
    /// `programs` are the programs that were looked at and may still run, each
    /// with what it mapped then.
    pub(crate) fn of<'a>(programs: impl Iterator<Item = (u32, Option<&'a Libraries>)>) -> Self {
        Self::within(programs, LAST_LOOK_LIMIT)
    }

    fn within<'a>(
        programs: impl Iterator<Item = (u32, Option<&'a Libraries>)>,
        limit: std::time::Duration,
    ) -> Self {
        let until = crate::clock::now() + limit;
        let mut seen = Self::default();
        for (pid, before) in programs {
            let now = before
                .filter(|_| crate::clock::now() < until)
                .and_then(|before| Libraries::now(pid).map(|now| now.has_more_than(before)));
            match now {
                Some(true) => seen.loaded += 1,
                Some(false) => {}
                // One that is gone ended; that is told by its own row.
                None if crate::process::look(pid).gone() => {}
                None => seen.unchecked += 1,
            }
        }
        seen
    }
}

/// What one pass read of the memory maps, by pid.
#[derive(Debug, Clone, Default)]
pub(crate) struct MapsSeen {
    pub(crate) files: BTreeMap<u32, MappedFiles>,
    /// What each process that was scanned mapped just before its scan.
    pub(crate) libraries: BTreeMap<u32, Libraries>,
    /// Processes that were not scanned, but every shared object they map was
    /// examined by this pass's scans of others.
    pub(crate) covered: BTreeSet<u32>,
    /// Processes whose map this pass had no work left to read.
    pub(crate) unread: BTreeSet<u32>,
    /// Those of them that were read, but loaded or unloaded a library in the
    /// middle of it, each with that library.
    pub(crate) moving: BTreeMap<u32, String>,
    /// The pass listed only a part of the cgroup.
    pub(crate) part_of_scope: bool,
}

/// The processes some pass has looked at, each with what it mapped then.
#[derive(Debug, Clone, Default)]
pub(crate) struct LookedMembers(BTreeMap<MemberTask, Option<MappedFiles>>);

impl LookedMembers {
    /// Records who was looked at, and forgets who has exited.
    pub(crate) fn note(
        &mut self,
        tasks: impl IntoIterator<Item = (MemberTask, Option<MappedFiles>)>,
    ) {
        self.0.extend(tasks);
        self.0.retain(|(pid, start), _| {
            crate::process::process_start_time(*pid)
                .is_ok_and(|live| start.is_none_or(|start| start == live))
        });
    }

    /// Whether `pid` was looked at and nothing is known to be new in it: it
    /// maps `now` what it mapped then. When the map was not read, then or
    /// now, that is not known, and unknown is never "unchanged".
    pub(crate) fn still_holds(&self, pid: u32, now: Option<MappedFiles>) -> bool {
        now.is_some() && self.of_pid(pid).any(|then| then == now)
    }

    /// Whether any pass has looked at `pid`, whatever it maps now.
    pub(crate) fn ever(&self, pid: u32) -> bool {
        self.of_pid(pid).next().is_some()
    }

    fn of_pid(&self, pid: u32) -> impl Iterator<Item = Option<MappedFiles>> + '_ {
        self.0
            .range((pid, None)..=(pid, Some(u64::MAX)))
            .map(|(_, files)| *files)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unread_map_is_never_unchanged() {
        let pid = std::process::id();
        let task = (pid, crate::process::process_start_time(pid).ok());
        let files = Some(MappedFiles::Files(1));
        let holds = |then, now| {
            let mut looked = LookedMembers::default();
            looked.note([(task, then)]);
            assert!(looked.ever(pid));
            looked.still_holds(pid, now)
        };
        assert!(holds(files, files));
        assert!(!holds(files, Some(MappedFiles::Files(2))));
        assert!(!holds(None, files), "not read when it was looked at");
        assert!(!holds(files, None), "not read now");
        assert!(!holds(None, None));
        assert!(!holds(Some(MappedFiles::Unreadable), files));
        // Tried then and now, and unreadable both times: nothing is new.
        assert!(holds(
            Some(MappedFiles::Unreadable),
            Some(MappedFiles::Unreadable)
        ));
        assert!(!LookedMembers::default().still_holds(pid, files));
    }

    /// A running program that cannot be checked is counted, never taken for
    /// one that loaded nothing. One that is gone has a row of its own.
    #[test]
    fn a_program_that_cannot_be_checked_is_counted() {
        let me = std::process::id();
        let now = Libraries::now(me).unwrap();
        let none = Libraries::of(&[]);
        let seen =
            |programs: &[(u32, Option<&Libraries>)]| SinceLastLook::of(programs.iter().copied());
        let told = |loaded, unchecked| SinceLastLook { loaded, unchecked };
        assert_eq!(seen(&[(me, Some(&now))]), told(0, 0));
        assert_eq!(seen(&[(me, Some(&none))]), told(1, 0));
        assert_eq!(seen(&[(me, None)]), told(0, 1), "no earlier record");
        assert_eq!(seen(&[(u32::MAX, Some(&now))]), told(0, 0), "gone");
        let late = SinceLastLook::within([(me, Some(&none))].into_iter(), Default::default());
        assert_eq!(late, told(0, 1), "no time left");
    }

    #[test]
    fn only_a_library_that_came_is_more_than_before() {
        let set = |numbers: &[u64]| Libraries(numbers.iter().copied().collect());
        let before = set(&[1, 2]);
        assert!(set(&[1, 2, 3]).has_more_than(&before));
        assert!(set(&[1, 3]).has_more_than(&before), "one came, one went");
        assert!(!set(&[1, 2]).has_more_than(&before));
        assert!(!set(&[1]).has_more_than(&before), "one went");
        let me = std::process::id();
        let now = Libraries::now(me).unwrap();
        assert!(now.has_more_than(&set(&[])), "this test maps the C library");
        assert!(Libraries::now(u32::MAX).is_none());
    }
}
