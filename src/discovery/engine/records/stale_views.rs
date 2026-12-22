//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/records.rs

use super::*;

pub(in crate::discovery::engine) fn delta_timing_keys(
    delta: &plan::AttachDelta,
    owners: &BTreeMap<plan::ModuleId, PinnedTimingKey>,
) -> BTreeSet<PinnedTimingKey> {
    delta
        .new
        .iter()
        .chain(&delta.replace)
        .flat_map(|slot| slot.module_ids.iter())
        .filter_map(|module| owners.get(module).cloned())
        .collect()
}

pub(in crate::discovery::engine) fn slot_timing_keys(
    slot: &plan::Slot,
    owners: &BTreeMap<plan::ModuleId, PinnedTimingKey>,
) -> Vec<PinnedTimingKey> {
    slot.module_ids
        .iter()
        .filter_map(|module| owners.get(module).cloned())
        .collect()
}

pub(in crate::discovery::engine) fn lifecycle_retirement(
    views: &[ProcessView],
    pid: u32,
    hook_ts_ns: u64,
    kind: u8,
) -> Option<(ProcessViewId, RetirementCause)> {
    let view = views
        .iter()
        .filter(|view| view.matches_lifecycle_event(pid, hook_ts_ns))
        .max_by_key(|view| view.admitted_ns())?;
    let cause = match kind {
        DISCOVERY_KIND_EXEC => RetirementCause::ExecRefresh,
        // 6.14 Option A: kind 7 is a leader exit plus the mapping
        // summary, so it retires exactly like kind 6.
        DISCOVERY_KIND_LEADER_EXIT | DISCOVERY_KIND_LEADER_EXIT_MAPPINGS => {
            RetirementCause::ExpectedRemoval
        }
        _ => return None,
    };
    Some((view.id(), cause))
}

pub(in crate::discovery::engine) fn process_views_are_current(
    views: &[ProcessView],
    extra_views: &[&ProcessView],
    ids: &BTreeSet<ProcessViewId>,
) -> bool {
    stale_process_views(views, extra_views, ids).is_empty()
}

pub(in crate::discovery::engine) fn stale_process_views(
    views: &[ProcessView],
    extra_views: &[&ProcessView],
    ids: &BTreeSet<ProcessViewId>,
) -> BTreeSet<ProcessViewId> {
    ids.iter()
        .copied()
        // Reserved owners are their own typed identities, never process
        // generations: no `ProcessView` can satisfy them, so comparing
        // them here would report every stable reserved row as stale.
        .filter(|id| Engine::is_process_generation_view(*id))
        .filter(|id| !process_view_is_current(views, extra_views, *id))
        .collect()
}

/// True when every stale view names an original generation that is
/// provably gone two ways: the retained pin answers exited (no live
/// generation, no poll error) and the pid has no live generation right
/// now (reaped, zombie, or dead) — the ordinary end of those processes.
/// Reuse-safe: a pid reused by a live process reads live, and an
/// unreadable pid, an unanswerable pin, or an unknown view reads
/// unproven — all fail closed (loud). The caller holds a non-empty
/// stale set.
pub(in crate::discovery::engine) fn stale_views_all_dead(
    stale: &BTreeSet<ProcessViewId>,
    views: &[ProcessView],
    extra_views: &[&ProcessView],
) -> bool {
    stale.iter().all(|id| {
        views
            .iter()
            .chain(extra_views.iter().copied())
            .find(|view| view.id() == *id)
            .is_some_and(|view| {
                view.original_exited() == Ok(true) && process::ended_generation_dead(view.pid())
            })
    })
}

/// True when no stale view owns a module with a pending attach target
/// in this candidate: a newcomer that mapped a provider must never
/// vanish silently — its calls were never observed. Ownership runs from
/// the delta slots through the plan summaries to the reconciled scan
/// owner (`ScannedModule.view`). An unmapped slot fails closed (loud).
pub(in crate::discovery::engine) fn stale_views_own_no_delta_target(
    stale: &BTreeSet<ProcessViewId>,
    candidate: &LiveCandidate,
) -> bool {
    candidate
        .delta
        .new
        .iter()
        .chain(&candidate.delta.replace)
        .flat_map(|slot| slot.module_ids.iter())
        .all(|module| !delta_module_owned_by_stale_view(*module, stale, candidate))
}

/// The exact static targets of one plan slot, one per owning module. The
/// publisher half comes from the claiming plan module row, never from the
/// slot: a dependency hook lives in another file than the publisher's table
/// entry. A module without a plan row falls back to the hook's file, which
/// is right for the ordinary same-file shape.
pub(in crate::discovery::engine) fn slot_timing_targets(
    slot: &plan::Slot,
    owners: &BTreeMap<plan::ModuleId, PinnedTimingKey>,
    modules: &[plan::ModuleSummary],
    pins: &PinnedObjects,
) -> Vec<BlockedStaticTarget> {
    let hook = BlockedHookIdentity::of(pins, slot.object, slot.file_offset);
    slot.module_ids
        .iter()
        .map(|module| BlockedStaticTarget {
            publisher: BlockedPublisherIdentity {
                key: owners.get(module).cloned(),
                object: modules
                    .iter()
                    .find(|summary| summary.id == *module)
                    .map_or(slot.object, |summary| summary.object),
            },
            hook: hook.clone(),
        })
        .collect()
}

/// All static work of a delta, as it is blocked when nothing attaches.
pub(in crate::discovery::engine) fn delta_blocked_static(
    delta: &plan::AttachDelta,
    owners: &BTreeMap<plan::ModuleId, PinnedTimingKey>,
    modules: &[plan::ModuleSummary],
    pins: &PinnedObjects,
) -> BlockedStatic {
    BlockedStatic {
        modules: delta_timing_keys(delta, owners),
        targets: delta
            .new
            .iter()
            .chain(&delta.replace)
            .flat_map(|slot| slot_timing_targets(slot, owners, modules, pins))
            .collect(),
    }
}
