//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/plan.rs

use super::*;

/// Conservative plan cursor: removal-only rebuild of an [`AttachPlan`] from
/// surviving sources, one bounded step per credit.
///
/// The cursor never grows: output slots are a subset of the old plan's, and
/// output modules are the already-admitted groups rebuilt from the surviving
/// sources. A slot survives exactly when a surviving source row still yields
/// its exact key (through the shared [`lower_scanned`]/[`lower_manifest`]
/// lowering), or when it is a provisional seed whose object still has an
/// admitted group (the rebuilt carry loop's module check). Everything else
/// retires in place. Growth in the sources (new keys, new groups) is ignored:
/// the delta's `new`/`replace` stay empty and historical refusals are kept.
///
/// Output assembly mirrors [`AttachPlan::extend_exact_prepared`]'s removal
/// path (retired slots stay in place with unchanged content, aggregate owners
/// merge the same way, retire rows leave in key order), and module summaries,
/// skips and surfaces replicate merge's per-group build (same dedup rules)
/// over the surviving groups, so a removal-only derivation equals the
/// rebuild-then-extend reference field for field. Admission is deliberately
/// not replicated: surviving groups were admitted under a tighter budget, so
/// they stay admitted; capacity refusals, spill counts and the broad-admit
/// flag affect only evidence the cursor carries over (see `assemble`). The
/// known divergences from a full rebuild are all growth-shaped (new slots,
/// resurrected retired keys, shared-target name narrowing, re-refusal reason
/// strings) and resolve to no-growth by design.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct PlanFence {
    pub(super) token: u64,
    pub(super) mutations: u64,
    pub(super) slots: usize,
    pub(super) modules: usize,
    pub(super) skipped: usize,
}

// consumed by T4: the fence runs only inside the cursor poll.
#[allow(dead_code)]
impl PlanFence {
    /// Snapshots the fenced members. A poisoned token refuses at once, before
    /// any derivation step runs.
    pub(crate) fn snapshot(plan: &AttachPlan) -> Result<Self, GraphRefusal> {
        if plan.token.0 == PLAN_TOKEN_POISON {
            return Err(GraphRefusal::SourceChanged);
        }
        Ok(Self {
            token: plan.token.0,
            mutations: plan.mutations.0,
            slots: plan.slots.len(),
            modules: plan.modules.len(),
            skipped: plan.skipped.len(),
        })
    }

    pub(crate) fn check(&self, plan: &AttachPlan) -> Result<(), GraphRefusal> {
        if Self::snapshot(plan)? == *self {
            Ok(())
        } else {
            Err(GraphRefusal::SourceChanged)
        }
    }
}

/// Byte accounting mirrors `discovery::identity`'s conservative-copy
/// accounting, which is private to that module: every owned allocation below
/// is covered by the one measured reservation before it happens.
// consumed by T4: used only by the cursor measure phase.
#[allow(dead_code)]
pub(super) fn plan_bytes_for<T>(count: usize) -> Result<usize, GraphRefusal> {
    count
        .checked_mul(std::mem::size_of::<T>())
        .and_then(|bytes| bytes.checked_add(OWNED_ALLOCATION_PADDING))
        .ok_or(GraphRefusal::Overflow)
}

// consumed by T4: used only by the cursor measure phase.
#[allow(dead_code)]
pub(super) fn plan_byte_len(len: usize) -> Result<usize, GraphRefusal> {
    len.checked_add(OWNED_ALLOCATION_PADDING)
        .ok_or(GraphRefusal::Overflow)
}

// consumed by T4: used only by the cursor measure phase.
#[allow(dead_code)]
pub(super) fn plan_text_bytes(text: &str) -> Result<usize, GraphRefusal> {
    plan_byte_len(text.len())
}

// consumed by T4: used only by the cursor measure phase.
// Rust 1.101.0 B=6 BTree keeps every non-root node at >=5 keys, so n entries
// need at most 1+(n-1)/5 nodes; empty maps allocate nothing. Node size is the
// full internal size applied to every node.
#[allow(dead_code)]
pub(super) fn plan_tree_bytes<K, V>(entries: usize) -> Result<usize, GraphRefusal> {
    fn align8(bytes: usize) -> Option<usize> {
        bytes.checked_add(7).map(|value| value & !7)
    }
    if std::mem::align_of::<K>() > 8 || std::mem::align_of::<V>() > 8 {
        return Err(GraphRefusal::Overflow);
    }
    let keys = std::mem::size_of::<K>()
        .checked_mul(11)
        .and_then(align8)
        .ok_or(GraphRefusal::Overflow)?;
    let values = std::mem::size_of::<V>()
        .checked_mul(11)
        .and_then(align8)
        .ok_or(GraphRefusal::Overflow)?;
    let node = 16usize
        .checked_add(keys)
        .and_then(|bytes| bytes.checked_add(values))
        .and_then(|bytes| bytes.checked_add(12 * 8))
        .and_then(|bytes| bytes.checked_add(OWNED_ALLOCATION_PADDING))
        .ok_or(GraphRefusal::Overflow)?;
    let nodes = if entries == 0 {
        0
    } else {
        1 + (entries - 1) / 5
    };
    nodes.checked_mul(node).ok_or(GraphRefusal::Overflow)
}

// consumed by T4: used only by the cursor measure phase.
#[allow(dead_code)]
pub(super) fn plan_add(total: &mut usize, bytes: usize) -> Result<(), GraphRefusal> {
    *total = total.checked_add(bytes).ok_or(GraphRefusal::Overflow)?;
    Ok(())
}

// consumed by T4: used only by the cursor copy/retire phases.
#[allow(dead_code)]
pub(super) fn next_after<K: Ord + Clone, V: Clone>(
    map: &BTreeMap<K, V>,
    after: &Option<K>,
) -> Option<(K, V)> {
    use std::ops::Bound::{Excluded, Unbounded};
    match after {
        Some(key) => map.range((Excluded(key), Unbounded)).next(),
        None => map.first_key_value(),
    }
    .map(|(key, value)| (key.clone(), value.clone()))
}
