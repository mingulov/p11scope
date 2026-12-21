//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/tick.rs

use super::*;

/// Generous per-entry B-tree node share for Facts map/set buffers, in
/// bytes on top of the entry's own size. It covers the amortized node
/// header plus allocation padding; actual nodes hold about eleven
/// entries each.
pub(in crate::discovery::engine) const FACTS_TREE_ENTRY_OVERHEAD: usize = 128;

/// Generous byte bound for one lowering refusal reason. Reasons are
/// produced at lowering time, so only their count is measured; every
/// `add_selection_table` refusal in plan.rs is well under this.
pub(in crate::discovery::engine) const FACTS_REFUSAL_REASON_BOUND: usize = 512;

/// One `live_candidate_with_pending` row per step (§1.8). Each row
/// writes only graph buffers, preallocated from a measured bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::discovery::engine) enum FactsStep {
    Overlay,
    BindingSkips,
    SelectionLowering,
    ObjectSkips,
    Corroboration,
    Fallbacks,
    Claims,
    Tables,
    Done,
}

/// Byte bound for one skip record with already-measured strings.
pub(in crate::discovery::engine) fn facts_skip_bound(
    subject_len: usize,
    reason_len: usize,
) -> Option<usize> {
    std::mem::size_of::<Skipped>()
        .checked_add(subject_len)?
        .checked_add(reason_len)?
        .checked_add(OWNED_ALLOCATION_PADDING)
}

/// Byte bound for one corroboration entry over `objects` object ids.
pub(in crate::discovery::engine) fn facts_corroboration_entry_bound(
    objects: usize,
) -> Option<usize> {
    let set = objects.checked_mul(
        std::mem::size_of::<PinnedObjectId>().checked_add(FACTS_TREE_ENTRY_OVERHEAD * 2)?,
    )?;
    std::mem::size_of::<(BTreeSet<PinnedObjectId>, &'static str)>()
        .checked_add(OWNED_ALLOCATION_PADDING)?
        .checked_add(set)
}

/// Byte bound for one fallback entry with measured proof parts.
pub(in crate::discovery::engine) fn facts_fallback_entry_bound(
    tables: usize,
    targets: usize,
) -> Option<usize> {
    let tables = tables.checked_mul(std::mem::size_of::<BoundTableProof>())?;
    let targets = targets.checked_mul(
        std::mem::size_of::<RequiredTarget>()
            .checked_add(std::mem::size_of::<usize>())?
            .checked_add(FACTS_TREE_ENTRY_OVERHEAD)?,
    )?;
    std::mem::size_of::<ManifestFallback>()
        .checked_add(OWNED_ALLOCATION_PADDING)?
        .checked_add(tables)?
        .checked_add(targets)
}

/// Discovery quanta one live frame collects before it applies them (RB-2).
/// The ring is now staged on every tick, but a frame that applied one
/// 256-item quantum a second fell behind any host producing more lifecycle
/// records than that, and the backlog then overflowed into ring loss.
/// Sixteen quanta, 4,096 items — the staging capacity — per frame; anything
/// left stays queued in ring order for the next frame.
pub(crate) const LIVE_DISCOVERY_FRAME_QUANTA: usize = 16;

pub(crate) const UNFINISHED_DEFERRAL_LOSS: &str =
    "discovery work deferred by a frame budget was never completed before the capture ended";
