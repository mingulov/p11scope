//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator/counts.rs
//! Pure count-reason formatters (moved whole: the topic child sits
//! at its size ceiling).

/// The stall-gap reason over the typed counts, with singular
/// forms for the common single-handoff stall. The no-worker
/// clause appears only when a spawn actually failed, so
/// busy-only stalls keep their established wording.
pub(in crate::discovery::engine::inventory_coordinator) fn reclaim_stall_reason(
    counts: crate::inventory::ReclaimCounts,
) -> String {
    let mut reason = format!(
        "{} {} found the reclaim worker busy; {} {} held (a file close is blocked, e.g. \
         on a stopped FUSE daemon)",
        counts.worker_busy,
        if counts.worker_busy == 1 {
            "handoff"
        } else {
            "handoffs"
        },
        counts.held,
        if counts.held == 1 {
            "transient"
        } else {
            "transients"
        },
    );
    if counts.unavailable > 0 {
        reason.push_str(&format!(
            "; {} {} retained custody without a running worker",
            counts.unavailable,
            if counts.unavailable == 1 {
                "service"
            } else {
                "services"
            },
        ));
    }
    reason
}
