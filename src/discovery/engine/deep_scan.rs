//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

/// Phase 2 of the two-phase scan: choose which swept pids earn a deep scan.
/// Under the cap this is the identity (all pids ascending — today's exact
/// order); over the cap each provider group sends its lowest pid, rarest
/// providers first, and pids with no provider mapping trail as individuals.
/// Phase-2 selection, shared with `inspect --system` so one implementation
/// decides which swept pids earn a deep scan.
pub(crate) fn select_deep_scan_candidates(
    sweep: &[(u32, Vec<MapEntry>)],
    max_pids: usize,
) -> Vec<u32> {
    if sweep.len() <= max_pids {
        let mut pids: Vec<u32> = sweep.iter().map(|(pid, _)| *pid).collect();
        pids.sort_unstable();
        return pids;
    }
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
    // File-level rarity: over the whole sweep, how many pids map each file.
    // Each group member maps the group's whole key set, so every member adds
    // one to each of its keys.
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
    ordered
        .into_iter()
        .map(|(_, members)| members[0])
        .chain(unmapped)
        .take(max_pids)
        .collect()
}

/// True when a scan's pins filed the handle-exhaustion wait gap (fix6
/// A3): at least one library open waits for the next tick, so the view
/// must defer whole instead of admitting partially. Matches the fixed
/// wait subject only; ordinary per-path skips never defer.
pub(super) fn scan_pins_waited(skips: &[Skipped]) -> bool {
    skips
        .iter()
        .any(|skip| skip.subject == crate::discovery::identity::PIN_WAIT_SUBJECT)
}

/// True when a scan's pins waited ONLY for the pre-emptive reserve stop
/// (view-collapse fix7 F1): every wait gap carries the not-attempted
/// detail, so no open ever failed — the guard tripped first. The
/// admission loops file the reserve tail then; any real
/// open-exhaustion wait (fix6 A3) keeps the fd-table-exhausted tail.
/// Ordinary per-path skips are ignored, like in [`scan_pins_waited`].
pub(super) fn scan_pins_waited_only_for_reserve(skips: &[Skipped]) -> bool {
    let mut waited = false;
    for skip in skips {
        if skip.subject != crate::discovery::identity::PIN_WAIT_SUBJECT {
            continue;
        }
        if !skip
            .reason
            .contains(crate::discovery::identity::PIN_RESERVE_STOP_DETAIL)
        {
            return false;
        }
        waited = true;
    }
    waited
}

/// True when a pin result waited for the library-handle budget: at
/// least one pin stopped before the cap. Presence, not exclusivity —
/// a budget wait means the pin set is incomplete however else it
/// skipped, so the caller defers whole rather than applying partial.
/// Live tails and refresh paths restore on this; admission loops keep
/// the tail-selecting `only` variants below.
pub(super) fn pins_waited_for_handles_budget(skips: &[Skipped]) -> bool {
    skips.iter().any(|skip| {
        skip.subject == crate::discovery::identity::PIN_WAIT_SUBJECT
            && skip
                .reason
                .contains(crate::discovery::identity::PIN_BUDGET_STOP_DETAIL)
    })
}

/// True when a scan's pins waited ONLY for the pre-emptive
/// library-handle budget stop (view-collapse fix8 F2): every wait gap
/// carries the not-attempted budget detail, so the cap tripped first
/// and no open ever failed for it. The admission loops file the
/// budget tail then; any real open-exhaustion wait (fix6 A3) keeps
/// the fd-table-exhausted tail. Ordinary per-path skips are ignored,
/// like in [`scan_pins_waited`].
pub(super) fn scan_pins_waited_only_for_budget(skips: &[Skipped]) -> bool {
    let mut waited = false;
    for skip in skips {
        if skip.subject != crate::discovery::identity::PIN_WAIT_SUBJECT {
            continue;
        }
        if !skip
            .reason
            .contains(crate::discovery::identity::PIN_BUDGET_STOP_DETAIL)
        {
            return false;
        }
        waited = true;
    }
    waited
}
