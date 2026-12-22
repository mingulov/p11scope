//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/loader/loader_arm.rs

use super::*;

/// Freshness-tiered deep-scan selection for multi-pass inventory: groups
/// holding at least one never-scanned pid come first (rarity-ordered),
/// then all-scanned groups (rarity-ordered). A mixed group is represented
/// by a decoded member while one exists, never by a never-scanned member:
/// the decoded rep re-decodes (proving the provider again) while a
/// never-scanned rep would divert the group's only slot. With no decoded
/// member the group keeps fresh-first, and stale groups keep lowest-pid
/// rep (coinciding with the skip survivor when stable). A newcomer group
/// ranked below the pure-rarity cut is still selected once earlier passes
/// scanned the incumbents, so a stable sweep cannot starve it across
/// passes. With nothing scanned this agrees with rarity selection exactly.
/// Under-cap members order by the pass cursor: never-attempted first,
/// then cut-short retries, then demoted members, then examined ones —
/// so a budget cut lands on already-examined members first and the
/// refused tail retries first next pass.
pub(crate) fn select_fresh_first_candidates(
    sweep: &[(u32, Vec<MapEntry>)],
    max_pids: usize,
    tiers: &crate::discovery::scan_pass::MemberTiers,
) -> Vec<u32> {
    if sweep.len() <= max_pids {
        return tiers.order_under_cap(&sweep.iter().map(|(pid, _)| *pid).collect::<Vec<_>>());
    }
    let scanned = tiers.scanned_equivalent();
    let decoded = &tiers.decoded;
    // Same exact-maps grouping and census as rarity selection.
    let mut groups: BTreeMap<BTreeSet<ObjectKey>, Vec<u32>> = BTreeMap::new();
    let mut unmapped: Vec<u32> = Vec::new();
    for (pid, entries) in sweep {
        let key: BTreeSet<ObjectKey> = entries
            .iter()
            .filter(|entry| is_provider_mapping(entry))
            .map(ObjectKey::of)
            .collect();
        if key.is_empty() {
            unmapped.push(*pid);
        } else {
            groups.entry(key).or_default().push(*pid);
        }
    }
    let mut census: BTreeMap<ObjectKey, usize> = BTreeMap::new();
    for (key, members) in &groups {
        for file in key {
            *census.entry(*file).or_default() += members.len();
        }
    }
    let mut ordered: Vec<(BTreeSet<ObjectKey>, Vec<u32>)> = groups.into_iter().collect();
    for (_, members) in &mut ordered {
        members.sort_unstable();
    }
    ordered.sort_by_key(|(key, members)| {
        let min_global = key
            .iter()
            .map(|file| census[file])
            .min()
            .unwrap_or(usize::MAX);
        (min_global, members.len(), members[0])
    });
    unmapped.sort_unstable();
    // `partition` preserves the sorted order within each tier.
    let (fresh_unmapped, stale_unmapped): (Vec<u32>, Vec<u32>) =
        unmapped.into_iter().partition(|pid| !scanned.contains(pid));
    let (fresh_groups, stale_groups): (Vec<_>, Vec<_>) = ordered
        .into_iter()
        .partition(|(_, members)| members.iter().any(|pid| !scanned.contains(pid)));
    fresh_groups
        .into_iter()
        .chain(stale_groups)
        .map(|(_, members)| {
            let decoded_rep = members.iter().copied().find(|pid| decoded.contains(pid));
            let fresh_rep = members.iter().copied().find(|pid| !scanned.contains(pid));
            match (decoded_rep, fresh_rep) {
                // Mixed group with a proven decoder: the decoded
                // member represents, never a never-scanned one.
                (Some(rep), Some(_)) => rep,
                // Fresh group, or mixed with no decoded member yet:
                // the never-scanned member scans (the skip set lets
                // never-scanned members through).
                (_, Some(fresh)) => fresh,
                // Stale group: lowest pid, coinciding with the skip
                // survivor when stable for every-pass re-proof.
                (_, None) => members[0],
            }
        })
        .chain(fresh_unmapped)
        .chain(stale_unmapped)
        .take(max_pids)
        .collect()
}

pub(in crate::discovery::engine) fn read_cold_maps_snapshot(
    pid: u32,
    budget: &mut CaptureWorkBudget,
    deadline: std::time::Instant,
) -> Result<Vec<MapEntry>, String> {
    process::with_cold_snapshot_filesystem(pid, budget, deadline, |filesystem, budget| {
        let maps = filesystem.open_maps().map_err(|error| error.to_string())?;
        read_maps_or_refuse(maps, budget, crate::attach::monotonic_ns)
    })
}
