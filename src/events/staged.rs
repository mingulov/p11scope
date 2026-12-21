//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/events.rs

use super::*;

/// Userspace staging bounds for the kernel EVENTS ring, sized from the
/// existing pools: 131,072 records (32 live quanta) and 48 MiB of staged
/// ring spans (three 16 MiB joint rings, the joint ring size when the bound
/// was set; kept at 48 MiB when the rings grew to 32 MiB, so userspace
/// staging memory did not grow with them). The byte bound dominates worst-case memory
/// (48 MiB plus per-entry overhead); the entry bound caps the queue
/// structure itself. Staging stops at either bound with the ring keeping
/// the rest, exactly like the discovery staging FIFO.
pub(crate) const EVENTS_STAGE_ENTRIES: usize = 32 * LIVE_POLL_QUANTUM;

pub(crate) const EVENTS_STAGE_BYTES: usize = 48 * 1024 * 1024;

/// What one staging call moved: how many entries entered the queue
/// (records plus kernel-discard markers), and whether staging stopped
/// at the queue bounds with the ring still holding records below the
/// stop. A stopped-at-bounds move is a counted, named saturation gap
/// at the service site, never silent loss.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct EventsStageOutcome {
    pub(crate) staged: usize,
    pub(crate) saturated: bool,
}

/// One staged queue entry: a verbatim ring-record copy with its exact
/// ring span, or kernel discards observed while pulling. A marker
/// staged beside its record carries no span (the record's span covers
/// the whole pull); a marker staged for discards with no record after
/// them carries their span, so consuming it advances the logical
/// consumer exactly to the inner cursor.
#[derive(Debug)]
pub(super) enum StagedItem {
    Bytes { span: usize, bytes: Vec<u8> },
    Discarded { count: u64, span: usize },
}

/// A userspace staging queue in front of the kernel EVENTS ring. The
/// Joint service stages records here on every service call, whatever
/// the seal state, and collection consumes staged records first, then
/// the ring directly once the queue runs dry. Positions and cuts stay
/// in ring coordinates, so bounds, lineage and post-Q checks behave
/// exactly as on the bare ring for stops at or past the staged span;
/// an unstaged queue is transparent. A bounded stop below the staged
/// span is a caller bug and refuses loudly: production stops are
/// producer positions taken after staging, so they never sit there.
///
/// Invariants (each pinned by a unit test below):
/// - order and exactly-once: staging appends in pull order and every
///   pulled byte is consumed exactly once, staged or direct;
/// - a bounded read refuses loudly when the queue is non-empty and
///   the stop sits below the inner cursor, instead of serving a
///   trimmed prefix the bare ring would not serve;
/// - the logical consumer moves only on consumption, never on staging,
///   so cuts chain across interleaved staging and collection;
/// - kernel discards observed while pulling surface as markers that
///   count only when their position is consumed, preserving poll-time
///   loss accounting; a marker for discards with no record after them
///   also carries their ring span, so the logical consumer advances
///   exactly; malformed counts at decode, never at staging;
/// - the move stops at the entry/byte caps (the ring keeps the rest,
///   reported as saturation) and never past `stop` when bounded, so a
///   bounded move stages only pre-Q bytes while post-Q commits still
///   flag.
///
/// Public because the public [`OwnedDrain`] names it; construction and
/// staging stay crate-private.
pub struct StagedEvents<S> {
    pub(super) inner: S,
    pub(super) fifo: std::collections::VecDeque<StagedItem>,
    pub(super) consumed_to: usize,
    pub(super) discarded_consumed: u64,
    pub(super) discarded_baseline: u64,
    pub(super) entry_cap: usize,
    pub(super) byte_cap: usize,
    pub(super) fifo_spans: usize,
}

#[allow(private_bounds)] // Staging stays crate-private; only the public drain names this queue.
impl<S: BoundedRecordSource> StagedEvents<S> {
    pub(crate) fn with_caps(inner: S, entry_cap: usize, byte_cap: usize) -> Self {
        let consumed_to = inner.consumer();
        let discarded_baseline = inner.discarded();
        Self {
            inner,
            fifo: std::collections::VecDeque::new(),
            consumed_to,
            discarded_consumed: 0,
            discarded_baseline,
            entry_cap,
            byte_cap,
            fifo_spans: 0,
        }
    }

    /// Moves up to `quantum` records off the ring into the queue without
    /// letting it exceed its caps, and never past `stop` when bounded.
    /// The caps are checked before each pull, so a single pull can
    /// overrun them by at most one record (plus its discard marker,
    /// which carries no bytes); the positions capacity below carries a
    /// full byte-cap margin for that overrun.
    pub(crate) fn stage(&mut self, quantum: usize, stop: Option<usize>) -> EventsStageOutcome {
        let stop_pos = stop.unwrap_or(usize::MAX);
        let mut staged = 0;
        while staged < quantum
            && self.fifo.len() < self.entry_cap
            && self.fifo_spans < self.byte_cap
        {
            if self.inner.consumer() >= stop_pos {
                break;
            }
            // The inner cursor moves under every outcome: Aya's reader
            // skips kernel-discarded reservations inside the call and
            // may then return no record. Resync from these snapshots
            // after every pull, whatever it returns, or the skipped
            // bytes never join any staged span.
            let before = self.inner.consumer();
            // A bounded move pulls through the bounded reader so Aya
            // enforces the stop. Each copy ends the inner borrow
            // before the resync below reborrows the source. A boundary
            // refusal stops the move after accounting: the record
            // still stands at the inner head, so the next direct
            // bounded read reports the same refusal.
            let mut halt = false;
            let pulled: Option<Vec<u8>> = match stop {
                Some(bound) => match self.inner.bounded_record(bound) {
                    Ok(BoundedRecord::Item(item)) => Some(item.to_vec()),
                    Ok(BoundedRecord::Pending | BoundedRecord::Reached) => None,
                    Err(_) => {
                        halt = true;
                        None
                    }
                },
                None => self.inner.next_record().map(|item| item.to_vec()),
            };
            let after = self.inner.consumer();
            let discarded = self.inner.discarded();
            let delta = discarded.saturating_sub(self.discarded_baseline);
            self.discarded_baseline = discarded;
            let span = after.saturating_sub(before);
            debug_assert!(span.is_multiple_of(8), "ring spans stay 8-aligned");
            match pulled {
                Some(bytes) => {
                    if delta > 0 {
                        self.fifo.push_back(StagedItem::Discarded {
                            count: delta,
                            span: 0,
                        });
                        staged += 1;
                    }
                    self.fifo_spans = self.fifo_spans.saturating_add(span);
                    self.fifo.push_back(StagedItem::Bytes { span, bytes });
                    staged += 1;
                }
                None if span == 0 && delta == 0 => break,
                None => {
                    self.fifo
                        .push_back(StagedItem::Discarded { count: delta, span });
                    staged += 1;
                }
            }
            if halt {
                break;
            }
        }
        let capped = self.fifo.len() >= self.entry_cap || self.fifo_spans >= self.byte_cap;
        let inner_more = self.inner.consumer() < stop_pos
            && self.inner.positions().producer != self.inner.consumer();
        EventsStageOutcome {
            staged,
            saturated: staged < quantum && capped && inner_more,
        }
    }

    /// Folds ring-side discards observed by a direct (queue-dry) pull
    /// into the consumed count, exactly as the bare ring would. Runs
    /// after every direct pull, whatever it returns: a no-record
    /// outcome may still have skipped discards.
    pub(super) fn sync_direct_discards(&mut self) {
        let discarded = self.inner.discarded();
        let delta = discarded.saturating_sub(self.discarded_baseline);
        self.discarded_baseline = discarded;
        self.discarded_consumed = self.discarded_consumed.saturating_add(delta);
    }

    /// Queue entries that left the ring but no poll popped yet. The
    /// ring-exit total adds these to the polled count.
    pub(crate) fn staged_len(&self) -> usize {
        self.fifo.len()
    }

    #[cfg(test)]
    pub(crate) fn inner_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

#[allow(private_bounds)] // Staging stays crate-private; only the public drain names this queue.
impl<S: BoundedRecordSource> RecordSource for StagedEvents<S> {
    fn next_record(&mut self) -> Option<impl Deref<Target = [u8]> + '_> {
        loop {
            match self.fifo.pop_front() {
                Some(StagedItem::Bytes { span, bytes }) => {
                    self.consumed_to = self.consumed_to.saturating_add(span);
                    self.fifo_spans = self.fifo_spans.saturating_sub(span);
                    return Some(bytes);
                }
                Some(StagedItem::Discarded { count, span }) => {
                    self.consumed_to = self.consumed_to.saturating_add(span);
                    self.discarded_consumed = self.discarded_consumed.saturating_add(count);
                }
                None => break,
            }
        }
        // Queue dry: serve the ring directly, keeping the logical
        // cursor synced on every outcome — even a no-record return
        // may have skipped kernel discards — so an unstaged queue
        // reads exactly as the bare ring. The mapped copy ends the
        // ring borrow before the cursor sync reborrows the source.
        let bytes = self.inner.next_record().map(|item| item.to_vec());
        self.consumed_to = self.inner.consumer();
        self.sync_direct_discards();
        bytes
    }

    fn discarded(&self) -> u64 {
        self.discarded_consumed
    }
}

#[allow(private_bounds)] // Staging stays crate-private; only the public drain names this queue.
impl<S: BoundedRecordSource> BoundedRecordSource for StagedEvents<S> {
    fn positions(&self) -> aya::maps::ring_buf::RingBufPositions {
        let inner = self.inner.positions();
        // Staged spans plus unread ring bytes never exceed the byte cap
        // (plus its one-record overrun margin) plus the ring itself; a
        // non-power-of-two fallback fails closed in the cut check.
        let slack = self
            .byte_cap
            .saturating_add(self.byte_cap)
            .saturating_add(inner.capacity);
        let capacity = slack.checked_next_power_of_two().unwrap_or(slack);
        aya::maps::ring_buf::RingBufPositions {
            consumer: self.consumed_to,
            producer: inner.producer,
            capacity,
        }
    }

    fn consumer(&self) -> usize {
        self.consumed_to
    }

    fn bounded_record(
        &mut self,
        stop: usize,
    ) -> Result<BoundedRecord<impl Deref<Target = [u8]> + '_>> {
        // A stop below the staged span cannot read like the bare
        // ring: staged bytes already passed it, and per-entry spans
        // may straddle it. Refuse loudly instead of misreading.
        if !self.fifo.is_empty() && stop < self.inner.consumer() {
            anyhow::bail!(
                "bounded read stop {stop} is below the staged span (inner cursor {})",
                self.inner.consumer()
            );
        }
        loop {
            match self.fifo.front() {
                Some(StagedItem::Bytes { span, .. }) => {
                    let start = self.consumed_to;
                    // Staged bytes below the stop serve in order; anything
                    // at or past it ends the read, and a record straddling
                    // the stop (impossible: staging never pulls past it)
                    // ends it too, failing closed downstream instead of
                    // serving past Q.
                    if start >= stop || start.saturating_add(*span) > stop {
                        return Ok(BoundedRecord::Reached);
                    }
                    let Some(StagedItem::Bytes { span, bytes }) = self.fifo.pop_front() else {
                        unreachable!("the peeked staged head pops");
                    };
                    self.consumed_to = self.consumed_to.saturating_add(span);
                    self.fifo_spans = self.fifo_spans.saturating_sub(span);
                    return Ok(BoundedRecord::Item(bytes));
                }
                Some(StagedItem::Discarded { .. }) => {
                    let Some(StagedItem::Discarded { count, span }) = self.fifo.pop_front() else {
                        unreachable!("the peeked staged marker pops");
                    };
                    self.consumed_to = self.consumed_to.saturating_add(span);
                    self.discarded_consumed = self.discarded_consumed.saturating_add(count);
                }
                None => break,
            }
        }
        enum OwnedRead {
            Item(Vec<u8>),
            Pending,
            Reached,
        }
        // Aya may have skipped discards before refusing: convert to
        // an owned outcome first (ending the ring borrow), then resync
        // the cursor and the loss count exactly as a served read does
        // before propagating the refusal.
        let owned = self.inner.bounded_record(stop).map(|read| match read {
            BoundedRecord::Item(item) => OwnedRead::Item(item.to_vec()),
            BoundedRecord::Pending => OwnedRead::Pending,
            BoundedRecord::Reached => OwnedRead::Reached,
        });
        let read = match owned {
            Ok(read) => read,
            Err(error) => {
                self.consumed_to = self.inner.consumer();
                self.sync_direct_discards();
                return Err(error);
            }
        };
        match read {
            OwnedRead::Item(bytes) => {
                self.consumed_to = self.inner.consumer();
                self.sync_direct_discards();
                Ok(BoundedRecord::Item(bytes))
            }
            // A no-record outcome may still have skipped discards:
            // resync the cursor and the loss count exactly as a
            // direct record read does.
            OwnedRead::Pending => {
                self.consumed_to = self.inner.consumer();
                self.sync_direct_discards();
                Ok(BoundedRecord::Pending)
            }
            OwnedRead::Reached => {
                self.consumed_to = self.inner.consumer();
                self.sync_direct_discards();
                Ok(BoundedRecord::Reached)
            }
        }
    }
}
