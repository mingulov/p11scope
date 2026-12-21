//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/pid_continuity.rs

use super::*;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PhysicalGapSummary {
    pub(crate) episodes: u64,
    pub(crate) max_gap_ns: Option<u64>,
    pub(crate) open: bool,
    pub(crate) unknown: bool,
}

#[derive(Default)]
pub(in crate::attach) struct PhysicalGaps {
    pub(super) summary: PhysicalGapSummary,
    pub(super) affected: BTreeSet<u32>,
    pub(super) targets: BTreeMap<u32, (Slot, RetainedInventoryTarget)>,
    pub(super) started_ns: Option<u64>,
    pub(super) last_complete_ns: Option<u64>,
    pub(super) exhausted: bool,
}

impl PhysicalGaps {
    pub(in crate::attach) fn begin(&mut self, slots: &BTreeSet<u32>, started: Option<u64>) {
        if slots.is_empty() || self.exhausted {
            return;
        }
        if !self.summary.open {
            let Some(episodes) = self.summary.episodes.checked_add(1) else {
                self.summary.unknown = true;
                self.summary.open = true;
                self.exhausted = true;
                return;
            };
            self.summary.episodes = episodes;
            self.started_ns = started.filter(|time| {
                *time != 0
                    && self
                        .last_complete_ns
                        .is_none_or(|previous| *time > previous)
            });
            self.summary.unknown |= self.started_ns.is_none();
            self.summary.open = true;
        }
        for slot in slots {
            if self.affected.len() >= p11scope_ebpf_common::MAX_SLOTS as usize
                && !self.affected.contains(slot)
            {
                self.exhausted = true;
                self.summary.unknown = true;
                return;
            }
            self.affected.insert(*slot);
        }
    }
    pub(in crate::attach) fn complete(&mut self, stamps: &BTreeMap<u32, PairStamp>) {
        if !self.summary.open || self.exhausted || self.affected.is_empty() {
            return;
        }
        let final_times: Option<Vec<_>> = self
            .affected
            .iter()
            .map(|slot| stamps.get(slot).map(|stamp| stamp.completed_ns))
            .collect();
        let Some(final_times) = final_times else {
            return;
        };
        let Some(completed) = final_times.into_iter().max().filter(|time| *time != 0) else {
            self.summary.unknown = true;
            return;
        };
        match self
            .started_ns
            .and_then(|start| completed.checked_sub(start))
            .filter(|gap| *gap != 0)
        {
            Some(gap) => {
                self.summary.max_gap_ns = Some(
                    self.summary
                        .max_gap_ns
                        .map_or(gap, |previous| previous.max(gap)),
                )
            }
            None => self.summary.unknown = true,
        }
        self.last_complete_ns = Some(completed);
        self.summary.open = false;
        self.affected.clear();
        self.targets.clear();
        self.started_ns = None;
    }
}

/// One time-namespace file's read outcome. Absent (`ENOENT`: the
/// kernel has no time namespaces) and unreadable (denied, transient)
/// decide opposite verdicts, so they are distinct variants, never one
/// `None` (like [`crate::scope::reader_timens_skews_boottime`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TimeNsRead<T> {
    /// The file does not exist: no time namespaces, one clock origin.
    Absent,
    /// The read failed for any other reason: unknown, never comparable.
    Unreadable,
    /// The read succeeded.
    Present(T),
}

impl<T> TimeNsRead<T> {
    pub(super) fn map<U>(self, f: impl FnOnce(T) -> U) -> TimeNsRead<U> {
        match self {
            TimeNsRead::Absent => TimeNsRead::Absent,
            TimeNsRead::Unreadable => TimeNsRead::Unreadable,
            TimeNsRead::Present(value) => TimeNsRead::Present(f(value)),
        }
    }

    pub(crate) fn as_ref(&self) -> TimeNsRead<&T> {
        match self {
            TimeNsRead::Absent => TimeNsRead::Absent,
            TimeNsRead::Unreadable => TimeNsRead::Unreadable,
            TimeNsRead::Present(value) => TimeNsRead::Present(value),
        }
    }
}

impl TimeNsRead<String> {
    pub(crate) fn as_deref(&self) -> TimeNsRead<&str> {
        match self {
            TimeNsRead::Absent => TimeNsRead::Absent,
            TimeNsRead::Unreadable => TimeNsRead::Unreadable,
            TimeNsRead::Present(value) => TimeNsRead::Present(value.as_str()),
        }
    }
}

/// Shared time-namespace read: exactly `ENOENT` reads absent (a kernel
/// without that file), any other failure reads unreadable. The live
/// clock oracle in the inventory coordinator reads through these so the
/// test and production can never disagree on what was read.
pub(crate) fn read_ns_link(path: &str) -> TimeNsRead<std::path::PathBuf> {
    match std::fs::read_link(path) {
        Ok(target) => TimeNsRead::Present(target),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => TimeNsRead::Absent,
        Err(_) => TimeNsRead::Unreadable,
    }
}

pub(crate) fn read_ns_offsets(path: &str) -> TimeNsRead<String> {
    match std::fs::read_to_string(path) {
        Ok(text) => TimeNsRead::Present(text),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => TimeNsRead::Absent,
        Err(_) => TimeNsRead::Unreadable,
    }
}

/// The three time-namespace reads behind both the verdict and the
/// reason, so the two can never disagree on what was read.
pub(super) fn read_time_ns_files() -> (
    TimeNsRead<std::path::PathBuf>,
    TimeNsRead<std::path::PathBuf>,
    TimeNsRead<String>,
) {
    (
        read_ns_link("/proc/self/ns/time"),
        read_ns_link("/proc/self/ns/time_for_children"),
        read_ns_offsets("/proc/self/timens_offsets"),
    )
}

/// Fixture bridge: an unset scripted file reads as absent (a kernel
/// without that file), never as unreadable.
#[cfg(test)]
pub(super) fn absent_when_unset<T: ?Sized>(value: Option<&T>) -> TimeNsRead<&T> {
    value.map_or(TimeNsRead::Absent, TimeNsRead::Present)
}

/// Fresh clock origin, shared with the inventory coordinator's exit filter.
pub(crate) fn clock_origins_comparable() -> bool {
    let (active, children, offsets) = read_time_ns_files();
    clock_origins_comparable_with(active.as_ref(), children.as_ref(), offsets.as_deref())
}

pub(crate) fn clock_origins_comparable_with(
    active: TimeNsRead<&std::path::PathBuf>,
    children: TimeNsRead<&std::path::PathBuf>,
    offsets: TimeNsRead<&str>,
) -> bool {
    use TimeNsRead::{Absent, Present, Unreadable};
    // No time-namespace files at all (`CONFIG_TIME_NS=n`): no time
    // namespaces exist, so every clock shares the init origin. Any
    // other gap — an unreadable file, or a partially absent set no
    // real kernel shows — is an unknown offset, never comparable.
    if matches!((&active, &children, &offsets), (Absent, Absent, Absent)) {
        return true;
    }
    if matches!(
        (&active, &children, &offsets),
        (Unreadable, _, _)
            | (_, Unreadable, _)
            | (_, _, Unreadable)
            | (Absent, _, _)
            | (_, Absent, _)
            | (_, _, Absent)
    ) {
        return false;
    }
    let (Present(active), Present(children), Present(offsets)) = (active, children, offsets) else {
        unreachable!("every non-present shape returned above");
    };
    if active != children {
        return false;
    }
    let mut monotonic = None;
    for line in offsets.lines() {
        let mut fields = line.split_whitespace();
        if fields.next() != Some("monotonic") {
            continue;
        }
        if monotonic.is_some() {
            return false;
        }
        let (Some(sec), Some(nsec)) = (fields.next(), fields.next()) else {
            return false;
        };
        if fields.next().is_some() {
            return false;
        }
        let (Ok(sec), Ok(nsec)) = (sec.parse::<i64>(), nsec.parse::<i64>()) else {
            return false;
        };
        monotonic = Some(sec == 0 && nsec == 0);
    }
    monotonic == Some(true)
}

/// Why `clock_origins_comparable` is false, for the operator-facing
/// diagnostic; `None` when the origins compare.
pub(crate) fn clock_origins_incomparable_reason() -> Option<&'static str> {
    let (active, children, offsets) = read_time_ns_files();
    clock_origins_incomparable_reason_with(active.as_ref(), children.as_ref(), offsets.as_deref())
}

pub(crate) fn clock_origins_incomparable_reason_with(
    active: TimeNsRead<&std::path::PathBuf>,
    children: TimeNsRead<&std::path::PathBuf>,
    offsets: TimeNsRead<&str>,
) -> Option<&'static str> {
    use TimeNsRead::{Absent, Present, Unreadable};
    if matches!((&active, &children, &offsets), (Absent, Absent, Absent)) {
        return None;
    }
    // An unreadable file names itself before any absence: something
    // exists that this process cannot read, which is unknown even
    // beside a sibling's absence.
    if matches!(
        (&active, &children, &offsets),
        (Unreadable, _, _) | (_, Unreadable, _)
    ) {
        return Some("a process time-namespace link is unreadable");
    }
    if matches!((&active, &children, &offsets), (_, _, Unreadable)) {
        return Some("the monotonic timens offset is unreadable");
    }
    if matches!(
        (&active, &children, &offsets),
        (Absent, _, _) | (_, Absent, _) | (_, _, Absent)
    ) {
        return Some("this kernel does not expose time-namespace files");
    }
    let (Present(active), Present(children), Present(offsets)) = (active, children, offsets) else {
        unreachable!("every non-present shape returned above");
    };
    if active != children {
        return Some("the process time namespace differs from its children's");
    }
    let mut monotonic = None;
    for line in offsets.lines() {
        let mut fields = line.split_whitespace();
        if fields.next() != Some("monotonic") {
            continue;
        }
        if monotonic.is_some() {
            return Some("the monotonic timens offset is unreadable");
        }
        let (Some(sec), Some(nsec)) = (fields.next(), fields.next()) else {
            return Some("the monotonic timens offset is unreadable");
        };
        if fields.next().is_some() {
            return Some("the monotonic timens offset is unreadable");
        }
        let (Ok(sec), Ok(nsec)) = (sec.parse::<i64>(), nsec.parse::<i64>()) else {
            return Some("the monotonic timens offset is unreadable");
        };
        monotonic = Some(sec == 0 && nsec == 0);
    }
    match monotonic {
        Some(true) => None,
        Some(false) => Some("the monotonic clock carries a time-namespace offset"),
        None => Some("the monotonic timens offset is unreadable"),
    }
}

pub(in crate::attach) fn comparable_monotonic_ns() -> Option<u64> {
    clock_origins_comparable()
        .then(super::super::monotonic_ns)
        .flatten()
}
