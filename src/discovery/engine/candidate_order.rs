//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine.rs
//! Which swept processes earn a deep scan when not all fit.
//!
//! Processes that map the same set of provider files form one group, and one
//! member stands for it. After a change on an overlay two files have one number
//! in the maps: what the kernel said about them in earlier passes keeps their
//! processes apart. Groups with a file the user named go first: any
//! mapped library counts as a provider, and a system with many programs has
//! more rare libraries than places. Then those with the rarest provider, so a
//! provider only one process uses is always reached; processes without a
//! provider mapping follow one by one. Callers differ only in whom they
//! prefer within that order ([`ScanPreference`]).

use super::*;
use crate::discovery::named_files::Likely;
use crate::discovery::overlay_witness::FileSeen;
use crate::discovery::scan_pass::MemberTiers;

#[derive(Clone, Copy)]
pub(crate) enum ScanPreference<'a> {
    /// The lowest pid stands for a group.
    LowestPid,
    /// Rotation: a process that was scanned and evicted before (`stale`)
    /// comes after the others of its group, and after the others without a
    /// provider mapping, so rotation reaches every process. Rarity still
    /// orders the groups.
    NotStale(&'a BTreeSet<u32>),
    /// Repeated inventory passes: whoever has waited a full round without a
    /// scan comes first, however common its libraries, so that programs that
    /// keep arriving cannot starve it. Then groups with a never-scanned member
    /// come first, so a stable set of processes cannot starve a newcomer. A group
    /// that also has a decoded member is still represented by that one: it
    /// proves the provider again, where the newcomer would take the group's
    /// only place. Without a cut, members follow the pass cursor, so a spent
    /// budget cuts already examined members first.
    Tiers(&'a MemberTiers),
}

/// What is known about the files of a sweep, beside the maps themselves.
#[derive(Debug, Default)]
pub(crate) struct KnownFiles<'a> {
    /// The files the user named.
    pub(crate) named: &'a [PathBuf],
    /// What the kernel said about files on an overlay.
    pub(crate) seen: BTreeMap<(u32, ObjectKey), FileSeen>,
}

/// The at most `max_pids` swept processes to scan, in scan order. Shared by
/// capture start, rotation, inventory passes and `inspect --system`.
pub(crate) fn select_scan_candidates(
    sweep: &[(u32, Vec<MapEntry>)],
    known: &KnownFiles<'_>,
    max_pids: usize,
    preference: ScanPreference<'_>,
) -> Vec<u32> {
    if sweep.len() <= max_pids {
        let mut pids: Vec<u32> = sweep.iter().map(|(pid, _)| *pid).collect();
        if let ScanPreference::Tiers(tiers) = preference {
            return tiers.order_under_cap(&pids);
        }
        pids.sort_unstable();
        return pids;
    }
    let (mut groups, unmapped) = groups_by_rarity(sweep, &known.seen);
    let none = BTreeSet::new();
    let (scanned, standing);
    let (later, decoded) = match preference {
        ScanPreference::LowestPid => (&none, &none),
        ScanPreference::NotStale(stale) => (stale, &none),
        ScanPreference::Tiers(tiers) => {
            scanned = tiers.scanned_equivalent();
            // In a cgroup's round a member that had its turn does not stand
            // for one that is still waiting.
            standing = &tiers.decoded - &tiers.turned;
            (&scanned, &standing)
        }
    };
    let first = |pid: &u32| !later.contains(pid);
    if !known.named.is_empty() {
        let named = Likely::look(known.named);
        let has_named: BTreeSet<u32> = (sweep.iter())
            .filter(|(_, entries)| named.is_mapped_in(entries))
            .map(|(pid, _)| *pid)
            .collect();
        // Stable: rarity orders both halves. A process that was evicted does
        // not come before those that had no turn yet.
        groups.sort_by_key(|members| {
            let evicted = matches!(preference, ScanPreference::NotStale(_));
            !(members.iter()).any(|pid| has_named.contains(pid) && (first(pid) || !evicted))
        });
    }
    if matches!(preference, ScanPreference::Tiers(_)) {
        // Stable: the order above holds in both halves.
        groups.sort_by_key(|members| !members.iter().any(first));
    }
    // `partition` keeps the pid order within each half.
    let (unmapped_first, unmapped_later): (Vec<u32>, Vec<u32>) =
        unmapped.into_iter().partition(first);
    let overdue = |pid: &u32| match preference {
        ScanPreference::Tiers(tiers) => tiers.overdue.get(pid).copied(),
        _ => None,
    };
    // A group with a decoded member has had its scan.
    let waited = |members: &[u32]| {
        if members.iter().any(|pid| decoded.contains(pid)) {
            return None;
        }
        members.iter().filter_map(overdue).max()
    };
    // Stable: the order above holds among equals.
    groups.sort_by_key(|members| std::cmp::Reverse(waited(members)));
    let late = groups.partition_point(|members| waited(members).is_some());
    let rest = groups.split_off(late);
    let (unmapped_late, unmapped_first): (Vec<u32>, Vec<u32>) = unmapped_first
        .into_iter()
        .partition(|pid| overdue(pid).is_some());
    let stand_in = |members: Vec<u32>| {
        let Some(preferred) = members.iter().copied().find(first) else {
            return members[0];
        };
        members
            .iter()
            .copied()
            .find(|pid| decoded.contains(pid))
            .unwrap_or(preferred)
    };
    groups
        .into_iter()
        .map(stand_in)
        .chain(unmapped_late)
        .chain(rest.into_iter().map(stand_in))
        .chain(unmapped_first)
        .chain(unmapped_later)
        .take(max_pids)
        .collect()
}

/// The provider groups, rarest first, and the processes that map none; pids
/// ascend within each.
fn groups_by_rarity(
    sweep: &[(u32, Vec<MapEntry>)],
    seen: &BTreeMap<(u32, ObjectKey), FileSeen>,
) -> (Vec<Vec<u32>>, Vec<u32>) {
    let mut groups: BTreeMap<BTreeMap<ObjectKey, Option<FileSeen>>, Vec<u32>> = BTreeMap::new();
    let mut unmapped: Vec<u32> = Vec::new();
    for (pid, entries) in sweep {
        let key: BTreeMap<_, _> = entries
            .iter()
            .filter(|entry| is_provider_mapping(entry))
            .map(ObjectKey::of)
            .map(|file| (file, seen.get(&(*pid, file)).copied()))
            .collect();
        if key.is_empty() {
            unmapped.push(*pid);
        } else {
            groups.entry(key).or_default().push(*pid);
        }
    }
    unmapped.sort_unstable();
    // How many processes of the whole sweep map each file: every member of a
    // group maps all of its files.
    let mut census: BTreeMap<ObjectKey, usize> = BTreeMap::new();
    for (key, members) in &mut groups {
        members.sort_unstable();
        for file in key.keys() {
            *census.entry(*file).or_default() += members.len();
        }
    }
    let mut ordered: Vec<_> = groups.into_iter().collect();
    ordered.sort_by_key(|(key, members)| {
        let rarest = key.keys().map(|file| census[file]).min();
        (rarest, members.len(), members[0])
    });
    let groups = ordered.into_iter().map(|(_, members)| members).collect();
    (groups, unmapped)
}
