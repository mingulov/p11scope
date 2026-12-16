//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs, src/discovery/engine/refresh.rs
//!
//! Tick arm phase: arm order, the arm driver, and (options 1+2) deferred-arm
//! resume with interleaved bounded strides. An arm the spent live frame
//! defers resumes next pass from a validated intent instead of forcing a
//! full rescan, and every pass serves a bounded stride of those intents
//! before scans continue, so arming always gets its share.

use super::*;

/// Test-only per-arm-attempt outcome kind. Unlike `object_skips`
/// (deduped by subject+reason), every occurrence is recorded, so
/// repeated identical failures stay visible to test witnesses. Never
/// in release bytes.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArmOutcomeKind {
    Changed,
    Deferred { site: ArmDeferralSite },
    NotArmable,
    OrdinaryFailure,
    GenerationLost,
    Invariant,
}

/// Test-only loader-arm attempt record: one per
/// `arm_loader_or_partial` attempt (gated views return before
/// attempting and record nothing), plus one per lossy gap or
/// canonical-identity failure (which return `Ok`, so the outcome
/// alone would look benign). An attempt may therefore leave two
/// entries; failure counts count failure records, not distinct arms.
#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ArmOutcomeRecord {
    pub(crate) ordinal: usize,
    pub(crate) view: ProcessViewId,
    pub(crate) pid: Option<u32>,
    pub(crate) kind: ArmOutcomeKind,
}

pub(crate) fn order_tick_arms_newcomers_first(
    view_order: &[ProcessViewId],
    refreshed: &BTreeSet<ProcessViewId>,
    new_view_ids: &BTreeSet<ProcessViewId>,
) -> Vec<usize> {
    let mut newcomers = Vec::new();
    let mut backlog = Vec::new();
    for (index, id) in view_order.iter().enumerate() {
        if new_view_ids.contains(id) {
            newcomers.push(index);
        } else if refreshed.contains(id) {
            backlog.push(index);
        }
    }
    newcomers.extend(backlog);
    newcomers
}

pub(super) fn arm_refreshed_views_with(
    positions: &[usize],
    mut arm: impl FnMut(usize) -> Result<bool>,
) -> Result<bool> {
    let mut changed = false;
    for position in positions {
        changed |= arm(*position)?;
    }
    Ok(changed)
}
