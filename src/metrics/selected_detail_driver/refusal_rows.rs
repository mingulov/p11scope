//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/metrics/selected_detail_driver.rs
//!
//! Driver refusal rows. Lives outside the parent ratchet row;
//! included via `mod`.

use super::{PromotionRefusal, PromotionRequest, ReserveRefusal};

#[cfg_attr(not(test), allow(dead_code))] // STAGED (6.15): called from the staged orchestration entries.
pub(super) fn reserve_refused_row(
    request: &PromotionRequest,
    refusal: &ReserveRefusal,
) -> serde_json::Value {
    serde_json::json!({
        "event": "reserve_refused",
        "request": request.id().get(),
        "caller": request.caller().0,
        "provider": request.provider().0,
        "refusal": refusal.refusal.name(),
        "seq": refusal.bracket.as_ref().map(|bracket| bracket.seq),
    })
}

/// One driver refusal row: the start that never spawned a worker.
#[cfg_attr(not(test), allow(dead_code))] // STAGED (6.15): called from the staged orchestration entries.
pub(super) fn start_refused_row(
    request: &PromotionRequest,
    reason: PromotionRefusal,
) -> serde_json::Value {
    serde_json::json!({
        "event": "start_refused",
        "request": request.id().get(),
        "caller": request.caller().0,
        "provider": request.provider().0,
        "reason": reason.label(),
    })
}
