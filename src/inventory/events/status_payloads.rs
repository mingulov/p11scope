//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/events.rs

use super::*;

/// The fields a gap has both in the report and in the event stream. The
/// caller decides which program id it can name.
pub(crate) fn gap_json(gap: &GapView, caller: Option<String>) -> serde_json::Value {
    serde_json::json!({
        "caller": caller,
        "module": gap.module.map(|module| module.label()),
        "pid": gap.pid,
        "subject": gap.subject,
        "reason": gap.reason,
        "budget": gap.budget.map(|refusal| serde_json::json!({
            "resource": refusal.resource,
            "limit": refusal.limit,
            "requested": refusal.requested,
        })).unwrap_or(serde_json::Value::Null),
    })
}

/// One gap as a `gap_recorded` payload. It names the program as it was
/// when the gap was recorded: the stream announced it, while the final
/// report has `null` for a program no longer in its `callers[]`.
pub(crate) fn gap_payload(index: usize, gap: &GapView) -> serde_json::Value {
    let mut payload = gap_json(gap, gap.caller.map(|caller| caller.label()));
    payload["index"] = index.into();
    payload
}

/// A `gap_repeated` payload: gap `index` (its position in `gap_recorded`
/// order, equal to its `gaps[]` index) now stands at `repeats` recordings.
pub(crate) fn gap_repeated_payload(index: usize, repeats: u64) -> serde_json::Value {
    serde_json::json!({"index": index, "repeats": repeats})
}

/// The single place gap events are written. **Every emitter that appends
/// gap events (the per-pass emitter, the stop-time emitter, the final
/// flush before `ended`, the snapshot sync emitter) must call
/// [`GapEmitter::emit`]; never append `gap_recorded` or `gap_repeated`
/// directly**, or the replayed stream diverges from the snapshot.
///
/// `gap_recorded{index, ...identity}` goes out once per distinct gap, in
/// `gaps[]` order. `gap_repeated{index, repeats}` goes out mid-run only
/// when a gap's cumulative count crosses a power of two (live signal,
/// O(gaps * log passes) lines per run, so a steady recurring gap lets the
/// stream go quiet); values seen mid-run are lower bounds. The `flush`
/// call, made once before `ended` on every clean termination, emits the
/// exact count of every gap whose count differs from its last emitted
/// value, so the last value per index equals the snapshot. A stream that
/// was cut short has no `ended`, and its last values are lower bounds.
#[derive(Debug, Default)]
pub(crate) struct GapEmitter {
    /// Per retained gap, the `repeats` the stream last carried.
    pub(super) emitted: Vec<u64>,
}

impl GapEmitter {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Emit new gaps and power-of-two repeat crossings (`flush` false), or
    /// every outstanding exact count (`flush` true). Returns the number
    /// of new `gap_recorded` events.
    pub(crate) fn emit(
        &mut self,
        writer: &mut EventWriter,
        gaps: &[GapView],
        flush: bool,
        at_ns: u64,
    ) -> Result<usize, String> {
        let fresh = gaps.len().saturating_sub(self.emitted.len());
        for (index, gap) in gaps.iter().enumerate().skip(self.emitted.len()) {
            writer.append("gap_recorded", gap_payload(index, gap), at_ns)?;
            self.emitted.push(1);
        }
        for (index, gap) in gaps.iter().enumerate() {
            let last = self.emitted[index];
            let due = if flush {
                gap.repeats != last
            } else {
                gap.repeats > last && gap.repeats.ilog2() > last.ilog2()
            };
            if due {
                writer.append(
                    "gap_repeated",
                    gap_repeated_payload(index, gap.repeats),
                    at_ns,
                )?;
                self.emitted[index] = gap.repeats;
            }
        }
        Ok(fresh)
    }
}

/// One committed pass as a `pass_committed` payload: what the pass
/// scanned, the resulting totals, and this pass's loss accounting —
/// including the additive `pending_aggregates` count of settled
/// losses still awaiting disclosure, so mid-run markers read partial
/// like the text coverage line instead of a clean zero.
pub(crate) fn pass_payload(
    report: &PassReport,
    presentation: &Presentation,
    published: &crate::key_operation_projection::ObjectObservations,
    new_gaps: usize,
    suppressed_delta: u64,
) -> serde_json::Value {
    serde_json::json!({
        "pass": report.pass,
        "scanned": report.scanned,
        "maps_matched": report.maps_matched,
        "native_callers": report.native_callers,
        "scan_callers": report.scan_callers,
        "totals": {
            "callers": presentation.callers.len(),
            "modules": presentation.modules.len(),
            "edges": presentation.edges.len(),
        },
        "new_gaps": new_gaps,
        "suppressed_delta": suppressed_delta,
        "gaps_suppressed": presentation.gaps_suppressed,
        "pending_aggregates": presentation.pending_aggregate_loss,
        "object_revision": published.revision,
        "object_status": published.status.label(),
        "object_version": crate::key_operation_projection::OBSERVATIONS_VERSION,
    })
}

/// The terminal `ended` payload: final budgets plus stream accounting.
pub(crate) fn ended_payload(
    presentation: &Presentation,
    ended_ns: u64,
    writer: &EventWriter,
) -> serde_json::Value {
    let document = render_json_from_presentation(presentation);
    let mut payload = serde_json::json!({
        "ended_ns": ended_ns,
        "passes": presentation.passes,
        "budgets": document["budgets"].clone(),
        "gaps_suppressed": presentation.gaps_suppressed,
        "caller_metadata": presentation.caller_metadata.summary.json(),
        "stream": {
            "rotations": writer.rotations(),
            "evicted_events": writer.evicted_events(),
            "evicted_bytes": writer.evicted_bytes(),
        },
    });
    if let Some(at_ns) = presentation.counted_until_ns {
        payload["counted_until_ns"] = at_ns.into();
    }
    payload
}

/// Periodic `totals` cadence (`--event-interval`): at most one
/// totals event per pass, phase-locked to actual emissions — a late
/// pass moves the next due date instead of bursting, and the check
/// rides the existing pass ticks, so stop never waits for it.
pub(crate) struct TotalsCadence {
    pub(super) interval_ns: u64,
    pub(super) next_due_ns: u64,
}

impl TotalsCadence {
    pub(crate) fn new(interval: Duration, started_ns: u64) -> Self {
        let interval_ns = interval.as_nanos().min(u128::from(u64::MAX)) as u64;
        Self {
            interval_ns,
            next_due_ns: started_ns.saturating_add(interval_ns),
        }
    }

    /// Whether a totals event is due at this pass.
    pub(crate) fn due(&self, now_ns: u64) -> bool {
        now_ns >= self.next_due_ns
    }

    /// Phase the cadence to an emission: the next totals is due one
    /// interval after this pass, never sooner (no catch-up bursts).
    pub(crate) fn mark_emitted(&mut self, now_ns: u64) {
        self.next_due_ns = now_ns.saturating_add(self.interval_ns);
    }
}

/// Emitter queues still waiting after a commit: the totals
/// `deferred` section.
#[derive(Clone, Copy, Default)]
pub(crate) struct DeferredCounts {
    pub edge_events: u64,
    pub instance_events: u64,
    pub semantic_edge_events: u64,
    pub key_operation_events: u64,
}

/// The periodic `totals` payload: the current report-summary counts
/// (callers, modules, edges, entries, key rows, coverage), the
/// emitter deferred queues, and the writer accounting — all values
/// the report already carries, as a mid-run snapshot — plus the
/// additive `pending_aggregates` count of settled losses still
/// awaiting disclosure, matching the text coverage line. `pass` is
/// the trailing pass number (the preceding `pass_committed`'s
/// `pass`); `passes` is the completed-pass count, matching `ended`.
pub(crate) fn totals_payload(
    pass: u64,
    presentation: &Presentation,
    deferred: &DeferredCounts,
    writer: &EventWriter,
) -> serde_json::Value {
    let observations = &presentation.object_observations;
    let logical = entry_sum(presentation).calls;
    let (stdout_lines, stdout_bytes) = writer.stdout_lost();
    serde_json::json!({
        "pass": pass,
        "passes": presentation.passes,
        "callers": presentation.callers.len(),
        "modules": presentation.modules.len(),
        "edges": presentation.edges.len(),
        "instances": presentation.instances.len(),
        "semantic_edges": presentation.semantic_edges.len(),
        "gaps": presentation.gaps.len(),
        "gaps_suppressed": presentation.gaps_suppressed,
        "pending_aggregates": presentation.pending_aggregate_loss,
        "refusals": presentation.budgets.refusals(),
        "entries": {
            "logical": logical,
            "forwarding": 0,
            "made_by_recorded": false,
        },
        "key_operations": {
            "revision": observations.revision,
            "status": observations.status.label(),
            "objects": observations.objects.len(),
            "known_rows": observations.key_operations.len(),
            "unknown_rows": observations.unknown_key_operations.len(),
        },
        "deferred": {
            "edge_events": deferred.edge_events,
            "instance_events": deferred.instance_events,
            "semantic_edge_events": deferred.semantic_edge_events,
            "key_operation_events": deferred.key_operation_events,
        },
        "stream": {
            "rotations": writer.rotations(),
            "evicted_events": writer.evicted_events(),
            "evicted_bytes": writer.evicted_bytes(),
        },
        "stdout_lost": {
            "lines": stdout_lines,
            "bytes": stdout_bytes,
        },
    })
}
