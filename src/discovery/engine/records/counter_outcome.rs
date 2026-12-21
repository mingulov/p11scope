//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/records.rs

use super::*;

pub(in crate::discovery::engine) const FALLBACK_UNUSABLE_REASON: &str =
    "superseded by exact scan fallback";

pub(in crate::discovery::engine) fn name_class(class: u8) -> &'static str {
    match class {
        DISCOVERY_NAME_EXACT_STANDARD => "exact_standard",
        DISCOVERY_NAME_OTHER => "other",
        DISCOVERY_NAME_NULL => "null",
        _ => "unreadable",
    }
}

/// Maps a counter staging outcome onto the attach result shape: published
/// extents complete, refusals fail carrying their token. A plan with no
/// fresh tail is a no-op.
pub(in crate::discovery::engine) fn counter_growth_attach_outcome(
    session: &mut dyn EngineSession,
    plan: &mut plan::AttachPlan,
    objects: &PinnedObjects,
    reserve: &SemanticResourceReserver,
) -> Result<TargetAttachResult> {
    if plan.counter_consumed_end() as usize == plan.slots.len() {
        return Ok((Vec::new(), Vec::new()));
    }
    match session.stage_counter_growth(plan, objects, reserve) {
        BankPublication::Published { extent, .. } => {
            let stamped = crate::attach::monotonic_ns();
            Ok((
                Vec::new(),
                (extent.first..extent.end)
                    .map(|index| (index, stamped))
                    .collect(),
            ))
        }
        publication => Err(anyhow!(
            "{}",
            counter_growth_refusal_text(&publication, session.last_counter_stage_check())
        )),
    }
}

pub(in crate::discovery::engine) fn block_unperformed_static(
    candidate_plan: &mut plan::AttachPlan,
    delta: &plan::AttachDelta,
    owners: &BTreeMap<plan::ModuleId, PinnedTimingKey>,
    outcome: &mut ApplyOutcome,
) {
    for slot in delta.new.iter().chain(&delta.replace) {
        outcome.static_failures.extend(
            slot.module_ids
                .iter()
                .filter_map(|module| owners.get(module).cloned()),
        );
        candidate_plan.deactivate(slot.index);
    }
    // A failed replacement must not revive its old descriptor or reuse
    // its cookie: replacements leave no revival memory behind. Blocked
    // additions keep theirs (withdrawn with the tail, or revived on the
    // retry once the engine clears them again).
    for slot in &delta.replace {
        candidate_plan.forget_retired_key(slot.index);
    }
}
