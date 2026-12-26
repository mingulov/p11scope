//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! How many calls left an event ring, counted by the reader itself.

use super::*;

/// The calls taken from one ring, whoever took them and whatever became of
/// them. Shared: the number stays readable when the reader is gone.
#[derive(Clone, Debug, Default)]
pub(crate) struct CallsTaken(Arc<AtomicU64>);

impl CallsTaken {
    pub(crate) fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }

    pub(crate) fn add(&self, calls: u64) {
        self.0.fetch_add(calls, Ordering::Relaxed);
    }

    /// Whether both count the same ring.
    pub(crate) fn same_ring(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

/// What a reader of calls counted of the records that left its ring. Every way
/// to read them takes its records through here, so none counts otherwise.
#[derive(Default)]
pub(super) struct Tally {
    pub(super) malformed: u64,
    /// Records taken off the ring through any poll path, malformed ones
    /// included: the userspace half of the per-ring cross-check. Staged
    /// queue pops count on consumption (see `ring_exited` for the
    /// ring-exit total while items sit staged).
    pub(super) consumed: u64,
    pub(super) calls_taken: CallsTaken,
    pub(super) trace_tap: Option<ProofTap>,
}

impl Tally {
    /// THE step for one record that left the ring. `deliver` decodes it and
    /// hands it on; `None` says that it could not be decoded.
    fn take<R>(&mut self, deliver: impl FnOnce(&Self) -> Option<R>) -> Option<R> {
        self.consumed = self.consumed.saturating_add(1);
        let delivered = deliver(self);
        if delivered.is_none() {
            self.malformed = self.malformed.saturating_add(1);
            if let Some(tap) = &self.trace_tap {
                tap.observe_failure();
            }
        }
        delivered
    }

    /// Count a whole call, before the caller sees it. A call that stands in
    /// the ring as its beginning and its end comes here with the end.
    fn note(&self, event: &Event) {
        if event.event_type == event_type::CALL {
            self.calls_taken.add(1);
        }
        if let Some(tap) = &self.trace_tap {
            tap.observe_call(event);
        }
    }

    pub(super) fn record<R>(
        &mut self,
        bytes: &[u8],
        rows: Option<&DescriptorRows>,
        f: impl FnOnce(EventRecord) -> R,
    ) -> Option<R> {
        self.take(|tally| {
            let record = decode_transport_record(bytes, rows)?;
            tally.note(&record.event);
            Some(f(record))
        })
    }

    pub(super) fn object_record<R>(
        &mut self,
        bytes: &[u8],
        rows: &DescriptorRows,
        f: impl FnOnce(DecodedEventRecord) -> R,
    ) -> Option<R> {
        self.take(|tally| {
            let record = decode_object_record(bytes, rows)?;
            tally.note(&record.base.event);
            Some(f(record))
        })
    }

    /// The length says which of the two a record is for. An END that no
    /// journal follows is an ordinary call.
    pub(super) fn dispatched_record<R>(
        &mut self,
        bytes: &[u8],
        rows: &DescriptorRows,
        ordinary: impl FnOnce(DecodedEventRecord) -> R,
        journal: impl FnOnce(JournalRecord) -> R,
    ) -> Option<R> {
        use p11scope_ebpf_common::object_journal::{
            JOURNAL_ABANDON_BYTES, JOURNAL_BEGIN_BYTES, JOURNAL_END_COMPACT_BYTES,
            JOURNAL_END_FULL_BYTES, JOURNAL_END_LENGTH_BYTES,
        };
        if !matches!(
            bytes.len(),
            JOURNAL_BEGIN_BYTES
                | JOURNAL_END_FULL_BYTES
                | JOURNAL_END_COMPACT_BYTES
                | JOURNAL_END_LENGTH_BYTES
                | JOURNAL_ABANDON_BYTES
        ) {
            return self.object_record(bytes, rows, ordinary);
        }
        self.take(|tally| {
            let record = decode_journal_record(bytes, rows)?;
            if let JournalRecord::End(end) = &record {
                let completed = project_journal_end_payload(end, rows)?;
                tally.note(&completed.base.event);
                if end.unjournaled() {
                    return Some(ordinary(completed));
                }
            }
            Some(journal(record))
        })
    }
}
