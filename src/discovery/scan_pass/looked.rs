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

    /// What the process maps now; `None` when it cannot be read before `until`.
    pub(crate) fn now(pid: u32, until: std::time::Instant) -> Option<Self> {
        if crate::clock::now() >= until {
            return None;
        }
        let maps = std::fs::read(format!("/proc/{pid}/maps")).ok()?;
        let entries = scopekit_procfs::maps::parse_maps(&maps).ok()?;
        Some(Self::of(&entries))
    }
}

/// What one pass read of the memory maps, by pid.
#[derive(Debug, Clone, Default)]
pub(crate) struct MapsSeen {
    pub(crate) files: BTreeMap<u32, MappedFiles>,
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

    /// Whether `pid` maps other files `now` than when it was looked at. What
    /// was not read then says nothing.
    pub(crate) fn is_changed(&self, pid: u32, now: MappedFiles) -> bool {
        let known: Vec<_> = (self.of_pid(pid).flatten())
            .filter(|then| matches!(then, MappedFiles::Files(_)))
            .collect();
        !known.is_empty() && !known.contains(&now)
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
        let changed = |then, now| {
            let mut looked = LookedMembers::default();
            looked.note([(task, then)]);
            looked.is_changed(pid, now)
        };
        assert!(changed(files, MappedFiles::Files(2)));
        assert!(!changed(files, MappedFiles::Files(1)));
        for unknown in [None, Some(MappedFiles::Unreadable)] {
            assert!(!changed(unknown, MappedFiles::Files(1)), "{unknown:?}");
        }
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
}
