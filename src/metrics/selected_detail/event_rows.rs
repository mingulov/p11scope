//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/metrics/selected_detail.rs

use super::*;

/// The window-lifecycle events the driver records in the normal
/// bounded report path. Terminal transitions are recorded there;
/// screen/custody state alone is never that record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DetailWindowEvent {
    Reserved,
    Bound,
    CasWon,
    CasRefused,
    Closed,
    CloseRefused,
    CancelledUnactivated,
}

impl DetailWindowEvent {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Reserved => "reserved",
            Self::Bound => "bound",
            Self::CasWon => "cas_won",
            Self::CasRefused => "cas_refused",
            Self::Closed => "closed",
            Self::CloseRefused => "close_refused",
            Self::CancelledUnactivated => "cancelled_unactivated",
        }
    }
}

/// One additive window-ledger row for a lifecycle event. Static words
/// plus stable numeric IDs only, so the row needs no escaping.
pub(crate) fn render_window_event(
    event: DetailWindowEvent,
    request: RequestId,
    caller: CallerId,
    provider: ModuleId,
    seq: u64,
    note: Option<&str>,
) -> serde_json::Value {
    let mut row = serde_json::json!({
        "event": event.name(),
        "request": request.get(),
        "caller": caller.0,
        "provider": provider.0,
        "seq": seq,
    });
    if let Some(note) = note {
        row["note"] = serde_json::Value::String(note.to_string());
    }
    row
}

/// The additive lineage row joining one window's detail rows to its
/// broad rows (M2 additive-first: new `selected_detail` object, no
/// existing key touched, no schema v2). The only join between the
/// aggregate and detail ledgers; carries no sums.
pub(crate) fn render_lineage_row(
    request: &PromotionRequest,
    endpoint_offset: u64,
    report: &DetailCloseReport,
) -> serde_json::Value {
    let lineage = &report.lineage;
    serde_json::json!({
        "selected_detail": {
            "request": request.id().get(),
            "caller": request.caller().0,
            "provider": request.provider().0,
            "view": request.viewed().revision().get(),
            "endpoint_offset": endpoint_offset,
            "broad_original_index": lineage.broad_original_index,
            "broad_generation": lineage.broad_generation.get(),
            "detail_generation": lineage.detail_generation,
            "broad_read_seq_before": lineage.broad_read_seq_before,
            "broad_read_seq_after": lineage.broad_read_seq_after,
            "broad_mark_before": render_mark(&lineage.broad_mark_before),
            "broad_mark_after": render_mark(&lineage.broad_mark_after),
            "drift": render_drift(report.drift.as_ref()),
            "after_read": bracket_name(report.bracket),
        }
    })
}

pub(super) fn render_mark(mark: &BroadReadMark) -> serde_json::Value {
    serde_json::json!({
        "seq": mark.seq,
        "generation": mark.generation.get(),
        "indices": mark.indices,
        "bank_ids": mark.bank_ids,
        "transaction": mark.transaction.map(NonZeroU64::get),
    })
}

pub(super) fn render_drift(drift: Option<&DetailToggleDrift>) -> serde_json::Value {
    match drift {
        None => serde_json::Value::Null,
        Some(DetailToggleDrift::Generation { before, after }) => serde_json::json!({
            "kind": "generation",
            "before": before.get(),
            "after": after.get(),
        }),
        Some(DetailToggleDrift::Indices { before, after }) => serde_json::json!({
            "kind": "indices",
            "before": before,
            "after": after,
        }),
        Some(DetailToggleDrift::BankIds {
            bank,
            before,
            after,
        }) => serde_json::json!({
            "kind": "bank_ids",
            "bank": bank,
            "before": before,
            "after": after,
        }),
        Some(DetailToggleDrift::Transaction { before, after }) => serde_json::json!({
            "kind": "transaction",
            "before": before.map(NonZeroU64::get),
            "after": after.map(NonZeroU64::get),
        }),
    }
}

pub(super) fn bracket_name(bracket: CloseBracketVerdict) -> String {
    match bracket {
        CloseBracketVerdict::Matched => "matched".to_string(),
        CloseBracketVerdict::AfterUnavailable => "unavailable".to_string(),
        CloseBracketVerdict::Mismatched(reason) => format!("mismatched:{reason}"),
    }
}

pub(super) fn refusal_name(refusal: DetailToggleRefusal) -> &'static str {
    match refusal {
        DetailToggleRefusal::BroadNotCounter => "broad_not_counter",
        DetailToggleRefusal::BroadStopping => "broad_stopping",
        DetailToggleRefusal::ChildShape => "child_shape",
        DetailToggleRefusal::NotPublished => "not_published",
        DetailToggleRefusal::Foreign => "foreign",
        DetailToggleRefusal::Unproven => "unproven",
        DetailToggleRefusal::Changed => "changed",
        DetailToggleRefusal::Quarantined => "quarantined",
        DetailToggleRefusal::Budget => "budget",
    }
}

/// The additive aggregate bracket: broad deltas between the window's
/// bracketing seqs, scope-wide, per published original index.
/// Metrics-internal: deltas are collector types, so only metrics code
/// (unit seams now, the driver packet's report composer later) renders
/// them; the driver never holds a `CounterDeltas`.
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

/// The additive detail rows: the selected child's per-endpoint detail
/// for the original caller only, keyed by detail generation and child
/// slot, with per-mode units (counts vs timestamps vs latency).
/// Metrics-internal, like [`render_aggregate_bracket`]: deltas are
/// collector types.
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
pub(super) fn render_cell_row(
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

/// The explicit ledger entry for an impossible close (quarantined
/// banks): names the refusal, brackets nothing, fabricates nothing.
pub(crate) fn render_close_refused_row(
    request: &PromotionRequest,
    endpoint_offset: u64,
    refusal: DetailToggleRefusal,
) -> serde_json::Value {
    serde_json::json!({
        "event": DetailWindowEvent::CloseRefused.name(),
        "request": request.id().get(),
        "caller": request.caller().0,
        "provider": request.provider().0,
        "view": request.viewed().revision().get(),
        "endpoint_offset": endpoint_offset,
        "refusal": refusal_name(refusal),
    })
}
