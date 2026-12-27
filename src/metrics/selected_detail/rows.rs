//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/metrics/selected_detail.rs

use super::*;

pub(super) fn refusal_name(refusal: DetailToggleRefusal) -> &'static str {
    match refusal {
        DetailToggleRefusal::BroadNotCounter => "broad_not_counter",
        DetailToggleRefusal::BroadStopping => "broad_stopping",
        DetailToggleRefusal::NotPublished => "not_published",
        DetailToggleRefusal::Quarantined => "quarantined",
        DetailToggleRefusal::Budget => "budget",
    }
}

/// The additive aggregate bracket: broad deltas between the window's
/// bracketing seqs, scope-wide, per published original index.
pub(in crate::metrics) fn render_aggregate_bracket(
    deltas: &CounterDeltas,
    mode: CounterMode,
    seq_before: u64,
    seq_after: u64,
) -> serde_json::Value {
    serde_json::json!({
        "scope": "broad",
        "unit": "calls",
        "mode": mode.name(),
        "seq_before": seq_before,
        "seq_after": seq_after,
        "mode_mixed": deltas.iter().any(|delta| delta.mode != mode),
        "rows": deltas.iter().map(|delta| render_cell_row(delta, mode)).collect::<Vec<_>>(),
    })
}

/// The additive detail rows: the selected slot's own broad cells over the
/// window, with per-mode units (counts vs timestamps vs latency).
pub(in crate::metrics) fn render_detail_rows(
    deltas: &CounterDeltas,
    mode: CounterMode,
    detail_generation: u64,
) -> serde_json::Value {
    serde_json::json!({
        "scope": "detail",
        "unit": "calls",
        "mode": mode.name(),
        "detail_generation": detail_generation,
        "mode_mixed": deltas.iter().any(|delta| delta.mode != mode),
        "rows": deltas.iter().map(|delta| render_cell_row(delta, mode)).collect::<Vec<_>>(),
    })
}

/// One additive delta row: slot identity plus per-mode units. The
/// unit is always calls; time/buckets appear exactly in the modes
/// that measure them (counts rows have no time keys, timestamps
/// rows have no buckets). `rv_counts` always renders (possibly
/// empty): return-value observation is orthogonal to mode.
fn render_cell_row(
    delta: &super::super::counter_collector::CounterCellDelta,
    mode: CounterMode,
) -> serde_json::Value {
    let mut row = serde_json::json!({
        "slot": delta.slot,
        "object": delta.target.object.0,
        "file_offset": delta.target.file_offset,
        "entered": delta.entered,
        "returned": delta.returned,
        "errors": delta.errors,
        "rv_counts": delta.rv_counts,
    });
    match mode {
        CounterMode::Counts => {}
        CounterMode::Timestamps => {
            row["total_ns"] = serde_json::json!(delta.total_ns);
            row["max_ns"] = serde_json::json!(delta.max_ns);
        }
        CounterMode::Latency => {
            row["total_ns"] = serde_json::json!(delta.total_ns);
            row["max_ns"] = serde_json::json!(delta.max_ns);
            row["buckets"] = serde_json::json!(delta.buckets);
        }
    }
    row
}
