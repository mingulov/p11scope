//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/events.rs

use super::*;

/// Maps a bounded-read failure to the post-Q flag: `BoundaryOutOfRange`
/// means the consumer already stands past `stop`, so records past the Q
/// positions existed and the producer moved after Q — the post-Q
/// invariant violation (an unbounded terminal consumer, such as the
/// root tail or a loader drain, already took them). Any other failure
/// is genuine and propagates.
pub(super) fn map_bounded_error(error: anyhow::Error) -> Result<bool> {
    match error.downcast::<aya::maps::ring_buf::RingBufBoundaryError>() {
        Ok(aya::maps::ring_buf::RingBufBoundaryError::BoundaryOutOfRange { .. }) => Ok(true),
        Ok(invalid) => Err(invalid.into()),
        Err(error) => Err(error),
    }
}

/// The EVENTS ring's current producer/consumer positions, for reading
/// the Q stop positions after quiescence is proven.
pub(crate) fn event_drain_positions<S: BoundedRecordSource>(
    drain: &EventDrain<S>,
) -> aya::maps::ring_buf::RingBufPositions {
    drain.source.positions()
}

/// The EVENTS ring still holds unconsumed bytes. Read after an unbounded
/// poll came back empty, it means the head is reserved but not committed,
/// and records committed behind it stay invisible: that empty read did
/// not drain the ring. Only the drain advances `consumer` and `producer`
/// only grows, so `consumer == producer` proves the ring was empty at the
/// read. (The completion mint's backlog verdict; DISCOVERY's counterpart
/// is `discovery_head_pending`. Drain-until-idle quiescence loops also
/// poll it between transactions: on a staged drain the logical consumer
/// moves only on consumption, so staged-but-undelivered records still
/// read pending.)
#[allow(dead_code)] // Only tests and the unwired completion mint consume it so far.
pub(crate) fn events_head_pending<S: BoundedRecordSource>(drain: &EventDrain<S>) -> bool {
    let positions = drain.source.positions();
    positions.producer != positions.consumer
}

/// Drive `step` until it reports idle, at most `bound` times: one bounded
/// transaction per call, quiescence proven by the step itself: either
/// `!events_head_pending` read after the transaction published (every
/// submitted record reached a quantum), or a sampled producer watermark
/// the step has drained past (immune to fresh ambient records arriving
/// on a system-wide ring). Returns transactions driven, or
/// `None` when the bound hit first: the caller fails loudly on `None`
/// (backlog never drained is not a pass), never treats it as quiescent.
#[cfg(test)]
pub(crate) fn drive_until_idle<E>(
    bound: usize,
    mut step: impl FnMut() -> Result<bool, E>,
) -> Result<Option<usize>, E> {
    for txn in 1..=bound {
        if step()? {
            return Ok(Some(txn));
        }
    }
    Ok(None)
}

/// Reads a ring until it is empty, `quantum` records are taken or `step`
/// breaks. `step` gets the bytes of one record, whole or not, and the ring gives
/// its place free only after it. A record that is begun and not finished ends
/// the reading like an empty ring: the last reading must look at
/// [`events_head_pending`] too. Discarded records are passed by the source.
pub(super) fn read_records<S: RecordSource>(
    source: &mut S,
    quantum: Option<usize>,
    mut step: impl FnMut(&[u8]) -> ControlFlow<()>,
) -> DispatchPoll {
    let mut attempted = 0;
    while quantum != Some(attempted) {
        let Some(item) = source.next_record() else {
            return DispatchPoll {
                attempted,
                backlog: false,
            };
        };
        attempted += 1;
        if step(&item).is_break() {
            break;
        }
    }
    DispatchPoll {
        attempted,
        backlog: true,
    }
}

/// Reads a ring up to the producer position `stop` read at Q, never past it.
/// Returns `(post_q_record, backlog)`: `post_q_record` when the producer has
/// moved past `stop` — under a proven Q no admitted body remains, so that is
/// an invariant violation (an ungated writer); `backlog` when the quantum ran
/// out or `step` broke, so the caller re-polls. A record begun and not
/// finished below `stop` fails as `BoundedDrainError::UngatedWriterBeforeQ`:
/// the other ungated-writer signature. Whatever keeps the reading from `stop`
/// leaves a doubt in the proof behind `tap`.
pub(super) fn read_records_to<S: BoundedRecordSource>(
    source: &mut S,
    stop: usize,
    quantum: Option<usize>,
    tap: Option<&ProofTap>,
    mut step: impl FnMut(&[u8]) -> ControlFlow<()>,
) -> Result<(bool, bool)> {
    let mut taken = 0;
    let read = loop {
        if quantum == Some(taken) {
            return Ok((false, true));
        }
        match source.bounded_record(stop) {
            Ok(BoundedRecord::Item(item)) => {
                taken += 1;
                if step(&item).is_break() {
                    return Ok((false, true));
                }
            }
            Ok(BoundedRecord::Reached) => break Ok(true),
            Ok(BoundedRecord::Pending) => break Ok(false),
            Err(error) => break Err(error),
        }
    };
    let ended = match read {
        Ok(true) => return Ok((source.positions().producer != stop, false)),
        // The producer only advances, so it stands at or past `stop`: what is
        // pending below is a record that was begun and not finished. At the
        // stop the boundary is reached and clean.
        Ok(false) => match source.consumer() {
            consumer if consumer == stop => return Ok((false, false)),
            consumer => Err(BoundedDrainError::UngatedWriterBeforeQ { consumer, stop }.into()),
        },
        Err(error) => map_bounded_error(error).map(|post_q_record| (post_q_record, false)),
    };
    if let Some(tap) = tap {
        tap.observe_failure();
    }
    ended
}

/// [`EventDrain::poll`] up to a position; see [`read_records_to`].
pub(crate) fn poll_events_to_position<S: BoundedRecordSource>(
    drain: &mut EventDrain<S>,
    stop: usize,
    quantum: Option<usize>,
    mut f: impl FnMut(Event) -> ControlFlow<()>,
) -> Result<(bool, bool)> {
    poll_records_to_position(drain, stop, quantum, |record| f(record.event))
}

/// [`EventDrain::poll_records`] up to a position; see [`read_records_to`].
pub(crate) fn poll_records_to_position<S: BoundedRecordSource>(
    drain: &mut EventDrain<S>,
    stop: usize,
    quantum: Option<usize>,
    mut f: impl FnMut(EventRecord) -> ControlFlow<()>,
) -> Result<(bool, bool)> {
    let rows = drain.object_transport.clone();
    drain.read_to(stop, quantum, |tally, bytes| {
        tally.record(bytes, rows.as_deref(), &mut f)
    })
}

/// [`EventDrain::poll_object_records`] up to a position; see
/// [`read_records_to`].
pub(crate) fn poll_object_records_to_position<S: BoundedRecordSource>(
    drain: &mut EventDrain<S>,
    stop: usize,
    quantum: Option<usize>,
    descriptors: &DescriptorRows,
    mut f: impl FnMut(DecodedEventRecord) -> ControlFlow<()>,
) -> Result<(bool, bool)> {
    drain.read_to(stop, quantum, |tally, bytes| {
        tally.object_record(bytes, descriptors, &mut f)
    })
}

/// [`EventDrain::poll_dispatched_quantum`] up to a position; see
/// [`read_records_to`].
pub(crate) fn poll_dispatched_records_to_position<S: BoundedRecordSource>(
    drain: &mut EventDrain<S>,
    stop: usize,
    quantum: Option<usize>,
    descriptors: &DescriptorRows,
    mut ordinary: impl FnMut(DecodedEventRecord) -> ControlFlow<()>,
    mut journal: impl FnMut(JournalRecord) -> ControlFlow<()>,
) -> Result<(bool, bool)> {
    drain.read_to(stop, quantum, |tally, bytes| {
        tally.dispatched_record(bytes, descriptors, &mut ordinary, &mut journal)
    })
}
