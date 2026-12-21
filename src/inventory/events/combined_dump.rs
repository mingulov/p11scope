//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/events.rs

use super::*;

/// Whether one contiguous copy of every tracked row of all four
/// kinds (physical edges, instances, key-operation rows), plus a
/// tail of `tail` bytes, is guaranteed to survive retention: the
/// combined dump's fit bound. Rows past the digest bound
/// (unreachable while the registry enforces the same limit) only
/// undercount here; the exact unretained count after the dump is
/// the backstop, so a misjudged dump is disclosed, never silent.
pub(crate) fn combined_dump_fits(
    edges: &EdgeEmitter,
    instances: &InstanceEmitter,
    key_operations: &KeyOperationEmitter,
    writer: &EventWriter,
    tail: u64,
) -> bool {
    let slack = DUMP_LINE_SLACK.saturating_mul(
        edges
            .tracked_len()
            .saturating_add(instances.tracked_len())
            .saturating_add(key_operations.tracked_len()) as u64,
    );
    let dump = edges
        .carried_bytes()
        .saturating_add(instances.carried_bytes())
        .saturating_add(key_operations.carried_bytes())
        .saturating_add(slack)
        .saturating_add(tail);
    dump <= writer.contiguous_capacity(
        edges
            .largest_line()
            .max(instances.largest_line())
            .max(key_operations.largest_line())
            .saturating_add(DUMP_LINE_SLACK),
    )
}

/// The exact `ended` payload and its four unretained counts:
/// physical edges, instances, semantic edges and key-operation rows
/// settle together. `ended(counts)` builds the payload carrying
/// `counts`; the counts are recomputed for that payload's exact
/// line length until stable. Starting from the sweep's `estimate`
/// (taken for the reserved tail, at least as long as any real
/// `ended` line) the counts can only fall, and longer counts never
/// shorten the line, so this converges to counts that are exact
/// for the line actually written.
#[allow(clippy::too_many_arguments)] // The four converging emitters plus writer, presentation, selected key rows, estimate and payload.
pub(crate) fn settle_ended_combined(
    edges: &EdgeEmitter,
    instances: &InstanceEmitter,
    key_operations: &KeyOperationEmitter,
    writer: &EventWriter,
    presentation: &Presentation,
    key_observations: &crate::key_operation_projection::ObjectObservations,
    estimate: (usize, usize, usize, usize),
    at_ns: u64,
    ended: impl Fn((usize, usize, usize, usize)) -> serde_json::Value,
) -> ((usize, usize, usize, usize), serde_json::Value) {
    let mut counts = estimate;
    // The convergence bound counts the SELECTED publication's key
    // rows (N11) — the same rows the sweep settled.
    let key_rows = key_observations.objects.len().saturating_add(
        key_observations
            .key_operations
            .len()
            .saturating_add(key_observations.unknown_key_operations.len()),
    );
    let bound = presentation
        .edges
        .len()
        .saturating_add(presentation.instances.len())
        .saturating_add(presentation.semantic_edges.len())
        .saturating_add(key_rows)
        .saturating_add(1);
    for _ in 0..=bound {
        let payload = writer.project_ended_payload(ended(counts), at_ns);
        let incoming = writer.line_len("ended", &payload, at_ns);
        let exact = (
            edges.unretained_after(writer, &presentation.edges, incoming),
            instances
                .unretained_after(
                    writer,
                    &presentation.instances,
                    &presentation.semantic_edges,
                    incoming,
                )
                .0,
            instances
                .unretained_after(
                    writer,
                    &presentation.instances,
                    &presentation.semantic_edges,
                    incoming,
                )
                .1,
            key_operations.unretained_after(writer, key_observations, incoming),
        );
        if exact == counts {
            return (counts, payload);
        }
        counts = exact;
    }
    unreachable!("the unretained counts converge within rows + 1 steps")
}
