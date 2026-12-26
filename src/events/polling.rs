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

/// Drains one bounded EVENTS quantum up to the producer `stop` position
/// read at Q, never consuming past it. Returns `(post_q_record, backlog)`:
/// `post_q_record` when the producer has moved past `stop` — under a
/// proven Q no admitted body remains, so that is an invariant violation
/// (an ungated writer); `backlog` when the quantum ran out or the
/// callback broke early, so the caller re-polls. Fails with
/// `BoundedDrainError::UngatedWriterBeforeQ` when an uncommitted (BUSY)
/// record stands below `stop`: the other ungated-writer signature.
pub(crate) fn poll_events_to_position<S: BoundedRecordSource>(
    drain: &mut EventDrain<S>,
    stop: usize,
    quantum: Option<usize>,
    mut f: impl FnMut(Event) -> ControlFlow<()>,
) -> Result<(bool, bool)> {
    let mut left = quantum;
    loop {
        if left == Some(0) {
            return Ok((false, true));
        }
        // Decode to an owned event first: matching the borrowed item
        // directly keeps the source borrow alive across the match,
        // blocking the post-Reached positions read below.
        let record: BoundedRecord<Option<Event>> = match drain.source.bounded_record(stop) {
            Ok(bounded) => match bounded {
                BoundedRecord::Item(item) => BoundedRecord::Item(
                    decode_transport_record(&item, drain.object_transport.as_deref())
                        .map(|record| record.event),
                ),
                BoundedRecord::Reached => BoundedRecord::Reached,
                BoundedRecord::Pending => BoundedRecord::Pending,
            },
            Err(error) => {
                if let Some(tap) = &drain.trace_tap {
                    tap.observe_failure();
                }
                return Ok((map_bounded_error(error)?, false));
            }
        };
        match record {
            BoundedRecord::Item(event) => {
                if let Some(left) = left.as_mut() {
                    *left -= 1;
                }
                drain.consumed = drain.consumed.saturating_add(1);
                match event {
                    Some(event) => {
                        note_taken(&drain.calls_taken, drain.trace_tap.as_ref(), &event);
                        if f(event).is_break() {
                            return Ok((false, true));
                        }
                    }
                    None => {
                        drain.malformed = drain.malformed.saturating_add(1);
                        if let Some(tap) = &drain.trace_tap {
                            tap.observe_failure();
                        }
                    }
                }
            }
            BoundedRecord::Reached => {
                let post_q_record = drain.source.positions().producer != stop;
                return Ok((post_q_record, false));
            }
            BoundedRecord::Pending => {
                // Below the Q stop the producer must still hold data: it
                // only advances, so it stands at or past the recorded stop.
                // Pending is therefore necessarily a BUSY uncommitted
                // record: the ungated-writer signature. At the stop the
                // boundary is reached and clean.
                let consumer = drain.source.consumer();
                if consumer != stop {
                    if let Some(tap) = &drain.trace_tap {
                        tap.observe_failure();
                    }
                    return Err(BoundedDrainError::UngatedWriterBeforeQ { consumer, stop }.into());
                }
                return Ok((false, false));
            }
        }
    }
}

/// The full-`EventRecord` counterpart of [`poll_events_to_position`]:
/// the same proven-Q bounded drain over the same owned consumer, but
/// delivering whole records with the private continuity tail intact
/// instead of decoding it away to `Event`. The Detailed lane's
/// terminal drain consumes its own cursor through here, in bounded
/// quanta, never creating another consumer. Same contract:
/// `(post_q_record, backlog)`, same `UngatedWriterBeforeQ` failure,
/// same malformed accounting.
pub(crate) fn poll_records_to_position<S: BoundedRecordSource>(
    drain: &mut EventDrain<S>,
    stop: usize,
    quantum: Option<usize>,
    mut f: impl FnMut(EventRecord) -> ControlFlow<()>,
) -> Result<(bool, bool)> {
    let mut left = quantum;
    loop {
        if left == Some(0) {
            return Ok((false, true));
        }
        // Decode to an owned record first: matching the borrowed item
        // directly keeps the source borrow alive across the match,
        // blocking the post-Reached positions read below.
        let record: BoundedRecord<Option<EventRecord>> = match drain.source.bounded_record(stop) {
            Ok(bounded) => match bounded {
                BoundedRecord::Item(item) => BoundedRecord::Item(decode_transport_record(
                    &item,
                    drain.object_transport.as_deref(),
                )),
                BoundedRecord::Reached => BoundedRecord::Reached,
                BoundedRecord::Pending => BoundedRecord::Pending,
            },
            Err(error) => {
                if let Some(tap) = &drain.trace_tap {
                    tap.observe_failure();
                }
                return Ok((map_bounded_error(error)?, false));
            }
        };
        match record {
            BoundedRecord::Item(record) => {
                if let Some(left) = left.as_mut() {
                    *left -= 1;
                }
                drain.consumed = drain.consumed.saturating_add(1);
                match record {
                    Some(record) => {
                        note_taken(&drain.calls_taken, drain.trace_tap.as_ref(), &record.event);
                        if f(record).is_break() {
                            return Ok((false, true));
                        }
                    }
                    None => {
                        drain.malformed = drain.malformed.saturating_add(1);
                        if let Some(tap) = &drain.trace_tap {
                            tap.observe_failure();
                        }
                    }
                }
            }
            BoundedRecord::Reached => {
                let post_q_record = drain.source.positions().producer != stop;
                return Ok((post_q_record, false));
            }
            BoundedRecord::Pending => {
                let consumer = drain.source.consumer();
                if consumer != stop {
                    if let Some(tap) = &drain.trace_tap {
                        tap.observe_failure();
                    }
                    return Err(BoundedDrainError::UngatedWriterBeforeQ { consumer, stop }.into());
                }
                return Ok((false, false));
            }
        }
    }
}

/// `poll_records_to_position` delivering whole records with the
/// optional validated object tail intact (slice D stop-time transport).
/// Same proven-Q contract, same malformed accounting, same single
/// cursor; the frozen receipt-bound table gates 608-byte records.
pub(crate) fn poll_object_records_to_position<S: BoundedRecordSource>(
    drain: &mut EventDrain<S>,
    stop: usize,
    quantum: Option<usize>,
    descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
    mut f: impl FnMut(DecodedEventRecord) -> ControlFlow<()>,
) -> Result<(bool, bool)> {
    let mut left = quantum;
    loop {
        if left == Some(0) {
            return Ok((false, true));
        }
        // Decode to an owned record first: matching the borrowed item
        // directly keeps the source borrow alive across the match,
        // blocking the post-Reached positions read below.
        let record: BoundedRecord<Option<DecodedEventRecord>> =
            match drain.source.bounded_record(stop) {
                Ok(bounded) => match bounded {
                    BoundedRecord::Item(item) => {
                        BoundedRecord::Item(decode_object_record(&item, descriptors))
                    }
                    BoundedRecord::Reached => BoundedRecord::Reached,
                    BoundedRecord::Pending => BoundedRecord::Pending,
                },
                Err(error) => {
                    if let Some(tap) = &drain.trace_tap {
                        tap.observe_failure();
                    }
                    return Ok((map_bounded_error(error)?, false));
                }
            };
        match record {
            BoundedRecord::Item(record) => {
                if let Some(left) = left.as_mut() {
                    *left -= 1;
                }
                drain.consumed = drain.consumed.saturating_add(1);
                match record {
                    Some(record) => {
                        note_taken(
                            &drain.calls_taken,
                            drain.trace_tap.as_ref(),
                            &record.base.event,
                        );
                        if f(record).is_break() {
                            return Ok((false, true));
                        }
                    }
                    None => {
                        drain.malformed = drain.malformed.saturating_add(1);
                        if let Some(tap) = &drain.trace_tap {
                            tap.observe_failure();
                        }
                    }
                }
            }
            BoundedRecord::Reached => {
                let post_q_record = drain.source.positions().producer != stop;
                return Ok((post_q_record, false));
            }
            BoundedRecord::Pending => {
                let consumer = drain.source.consumer();
                if consumer != stop {
                    if let Some(tap) = &drain.trace_tap {
                        tap.observe_failure();
                    }
                    return Err(BoundedDrainError::UngatedWriterBeforeQ { consumer, stop }.into());
                }
                return Ok((false, false));
            }
        }
    }
}

/// `poll_object_records_to_position` dispatching journal forms (H8): the
/// same proven-Q bounded drain over the same owned consumer, but each
/// record goes to exactly one consumer by length — 368/608-byte forms
/// through the existing object decoder to `ordinary`, journal forms
/// through the frozen journal validators, with UNJOURNALED ENDs normalized
/// to `ordinary` and tracked forms sent to `journal`. Same proven-Q
/// contract, same malformed accounting, same single cursor. In
/// particular a BUSY (Pending) record below no admitted writer stops the
/// drain with the cursor held: the journal frontier cannot pass it.
/// Activation-gated alongside the dispatch poll.
#[allow(dead_code)]
pub(crate) fn poll_dispatched_records_to_position<S: BoundedRecordSource>(
    drain: &mut EventDrain<S>,
    stop: usize,
    quantum: Option<usize>,
    descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
    mut ordinary: impl FnMut(DecodedEventRecord) -> ControlFlow<()>,
    mut journal: impl FnMut(JournalRecord) -> ControlFlow<()>,
) -> Result<(bool, bool)> {
    use p11scope_ebpf_common::object_journal::{
        JOURNAL_ABANDON_BYTES, JOURNAL_BEGIN_BYTES, JOURNAL_END_COMPACT_BYTES,
        JOURNAL_END_FULL_BYTES, JOURNAL_END_LENGTH_BYTES,
    };
    let mut left = quantum;
    loop {
        if left == Some(0) {
            return Ok((false, true));
        }
        // Decode to an owned outcome first: matching the borrowed item
        // directly keeps the source borrow alive across the match,
        // blocking the post-Reached positions read below.
        enum Delivered {
            Ordinary(DecodedEventRecord),
            Journal(JournalRecord),
            Malformed,
        }
        let record: BoundedRecord<Delivered> = match drain.source.bounded_record(stop) {
            Ok(bounded) => match bounded {
                BoundedRecord::Item(item) => BoundedRecord::Item(match item.len() {
                    JOURNAL_BEGIN_BYTES
                    | JOURNAL_END_FULL_BYTES
                    | JOURNAL_END_COMPACT_BYTES
                    | JOURNAL_END_LENGTH_BYTES
                    | JOURNAL_ABANDON_BYTES => match decode_journal_record(&item, descriptors) {
                        Some(JournalRecord::End(end)) if end.unjournaled() => {
                            project_journal_end_payload(&end, descriptors)
                                .map_or(Delivered::Malformed, Delivered::Ordinary)
                        }
                        Some(record) => Delivered::Journal(record),
                        None => Delivered::Malformed,
                    },
                    _ => decode_object_record(&item, descriptors)
                        .map_or(Delivered::Malformed, Delivered::Ordinary),
                }),
                BoundedRecord::Reached => BoundedRecord::Reached,
                BoundedRecord::Pending => BoundedRecord::Pending,
            },
            Err(error) => {
                if let Some(tap) = &drain.trace_tap {
                    tap.observe_failure();
                }
                return Ok((map_bounded_error(error)?, false));
            }
        };
        match record {
            BoundedRecord::Item(delivered) => {
                if let Some(left) = left.as_mut() {
                    *left -= 1;
                }
                drain.consumed = drain.consumed.saturating_add(1);
                match delivered {
                    Delivered::Ordinary(record) => {
                        note_taken(
                            &drain.calls_taken,
                            drain.trace_tap.as_ref(),
                            &record.base.event,
                        );
                        if ordinary(record).is_break() {
                            return Ok((false, true));
                        }
                    }
                    Delivered::Journal(record) => {
                        if let JournalRecord::End(end) = &record {
                            let Some(completed) = project_journal_end_payload(end, descriptors)
                            else {
                                drain.malformed = drain.malformed.saturating_add(1);
                                if let Some(tap) = &drain.trace_tap {
                                    tap.observe_failure();
                                }
                                continue;
                            };
                            note_taken(
                                &drain.calls_taken,
                                drain.trace_tap.as_ref(),
                                &completed.base.event,
                            );
                        }
                        if journal(record).is_break() {
                            return Ok((false, true));
                        }
                    }
                    Delivered::Malformed => {
                        drain.malformed = drain.malformed.saturating_add(1);
                        if let Some(tap) = &drain.trace_tap {
                            tap.observe_failure();
                        }
                    }
                }
            }
            BoundedRecord::Reached => {
                let post_q_record = drain.source.positions().producer != stop;
                return Ok((post_q_record, false));
            }
            BoundedRecord::Pending => {
                let consumer = drain.source.consumer();
                if consumer != stop {
                    if let Some(tap) = &drain.trace_tap {
                        tap.observe_failure();
                    }
                    return Err(BoundedDrainError::UngatedWriterBeforeQ { consumer, stop }.into());
                }
                return Ok((false, false));
            }
        }
    }
}
