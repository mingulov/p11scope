//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/capture.rs
//! The stop's terminal lifecycle-ring sweep: a bounded drain with
//! every quantum staged before the coverage ends, plus the named gap
//! when the deadline strands records.
use super::{CallerEvent, CaptureLane, LaneHost, NativeBatch, NativeLane, now_ns};
use std::time::Duration;

/// Drain the lifecycle ring completely (bounded) right before the
/// terminal read, each quantum staged before the coverage ends: a
/// loss still in the ring then reaches the watch before it freezes
/// (C5.2 closure I-1). A failed quantum is a loss the coordinator
/// dates; retrying it would not drain more. A deadline break with
/// the ring still holding records strands them — no later drain
/// runs, the tally never sees them, and the kernel counted no loss
/// (it submitted them fine) — so the sweep files a named gap and
/// the tally stays a lower bound. The stranded count is unknown
/// (the ring still holds it), so the gap names the sweep that lost
/// it.
pub(super) fn sweep_terminal_lifecycle<Pin, L, H>(
    lane: &mut NativeLane<L>,
    host: &mut H,
    events: &mut Vec<CallerEvent>,
) where
    L: CaptureLane<Pin>,
    H: LaneHost<Pin> + ?Sized,
{
    let drain_deadline = crate::clock::now() + lane.windows.terminal_sweep_budget;
    let mut sweep_quanta = 0u64;
    let mut sweep_stranded_shape = None;
    loop {
        let batch = lane.drain_one();
        sweep_quanta += 1;
        let done = batch.drained() || batch.failure.is_some();
        let head_pending = batch.head_pending;
        // A failed quantum breaks the sweep as done, so the stranded gap
        // below never files for it: its remainder rides the coordinator's
        // loss interval (`mark_lifecycle_loss` + `failed_quanta`), not this
        // shape. Only deadline breaks reach the gap.
        let shape = if batch.record_bound_reached {
            "record bound"
        } else if batch.deadline_reached {
            "quantum deadline"
        } else if batch.head_pending {
            "reserved head pending"
        } else {
            "complete"
        };
        events.extend(
            host.stage_native(NativeBatch::Lifecycle(batch), &mut lane.capture, now_ns())
                .events,
        );
        if done || crate::clock::now() >= drain_deadline {
            if !done {
                sweep_stranded_shape = Some(shape);
            }
            break;
        }
        if head_pending {
            crate::clock::sleep(Duration::from_millis(1));
        }
    }
    if let Some(shape) = sweep_stranded_shape {
        host.note_scope_gap(
            "lifecycle terminal sweep stranded ring records".into(),
            format!(
                "the terminal lifecycle sweep hit its {} ms deadline after {sweep_quanta} \
                 quanta with the ring still holding records (last quantum stopped at \
                 {shape}); the remainder never drained, so the lifecycle tally is a \
                 lower bound",
                lane.windows.terminal_sweep_budget.as_millis(),
            ),
        );
    }
}
