//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/events.rs

#[cfg(test)]
use super::*;

/// A ring standing in for the live one: it hands out the scripted records
/// and fails the test outright once a poll takes one more than `bound`, so a
/// missing quantum is a panic on a finite script, never a hang.
#[cfg(test)]
pub(crate) struct ScriptedRecords {
    pub(super) queue: std::collections::VecDeque<Option<Vec<u8>>>,
    /// Whole calls of the journal put in by `push_record`.
    pub(crate) calls_pushed: u64,
    pub(crate) bound: usize,
    pub(super) taken: usize,
    pub(super) front_busy: bool,
    pub(super) discarded: u64,
}

#[cfg(test)]
impl ScriptedRecords {
    pub(crate) fn events(events: impl IntoIterator<Item = Event>, bound: usize) -> Self {
        Self::records(events.into_iter().map(|event| event_bytes(&event)), bound)
    }

    pub(crate) fn records(records: impl IntoIterator<Item = Vec<u8>>, bound: usize) -> Self {
        Self {
            queue: records.into_iter().map(Some).collect(),
            calls_pushed: 0,
            bound,
            taken: 0,
            front_busy: false,
            discarded: 0,
        }
    }

    pub(crate) fn remaining(&self) -> usize {
        self.queue.len()
    }

    pub(crate) fn block_front(&mut self) {
        assert!(
            !self.queue.is_empty(),
            "BUSY needs an owned queued reservation"
        );
        self.front_busy = true;
    }

    pub(crate) fn release_front(&mut self) {
        assert!(self.front_busy && !self.queue.is_empty());
        self.front_busy = false;
    }
}

#[cfg(test)]
impl RecordSource for ScriptedRecords {
    fn next_record(&mut self) -> Option<impl Deref<Target = [u8]> + '_> {
        if self.front_busy {
            return None;
        }
        loop {
            let item = self.queue.pop_front()?;
            self.taken += 1;
            assert!(
                self.taken <= self.bound,
                "the poll took record {} past its bound of {}",
                self.taken,
                self.bound
            );
            if let Some(item) = item {
                return Some(item);
            }
            self.discarded += 1;
        }
    }
    fn discarded(&self) -> u64 {
        self.discarded
    }
}

#[cfg(test)]
impl ScriptedRecords {
    /// A record committed after the script was fixed: advances the producer
    /// past any position observed before the push, like a post-Q write.
    pub(crate) fn push_event(&mut self, event: &Event) {
        self.queue.push_back(Some(event_bytes(event)));
    }
    pub(crate) fn push_record(&mut self, record: Vec<u8>) {
        // A call stands in the journal as its beginning and its end.
        if record.len() >= p11scope_ebpf_common::object_journal::JOURNAL_END_FULL_BYTES {
            self.calls_pushed += 1;
        }
        self.queue.push_back(Some(record));
    }
    /// Records still on the scripted wire, not yet taken by a poll.
    pub(crate) fn pending_records(&self) -> usize {
        self.queue.len()
    }
    /// One kernel-discarded reservation: advances the owned cursor without
    /// delivering a record, while retaining the reader's loss accounting.
    pub(crate) fn push_discard(&mut self) {
        self.queue.push_back(None);
    }
}

#[cfg(test)]
impl BoundedRecordSource for ScriptedRecords {
    fn positions(&self) -> aya::maps::ring_buf::RingBufPositions {
        aya::maps::ring_buf::RingBufPositions {
            consumer: self.taken * 8,
            producer: (self.taken + self.queue.len()) * 8,
            // Test-only wire: 8,192 records, so saturation tests can
            // stage multi-quantum backlogs (production EVENTS is 32 MiB).
            capacity: 65536,
        }
    }
    fn consumer(&self) -> usize {
        self.taken * 8
    }
    fn bounded_record(
        &mut self,
        stop: usize,
    ) -> Result<BoundedRecord<impl Deref<Target = [u8]> + '_>> {
        loop {
            if self.taken * 8 == stop {
                return Ok(BoundedRecord::Reached);
            }
            if self.front_busy {
                return Ok(BoundedRecord::Pending);
            }
            match self.queue.pop_front() {
                Some(item) => {
                    self.taken += 1;
                    assert!(
                        self.taken <= self.bound,
                        "the poll took record {} past its bound of {}",
                        self.taken,
                        self.bound
                    );
                    if let Some(item) = item {
                        return Ok(BoundedRecord::Item(item));
                    }
                    self.discarded += 1;
                }
                None => return Ok(BoundedRecord::Pending),
            }
        }
    }
}

/// A ring whose head is reserved but uncommitted: the unbounded read sees
/// nothing (Aya maps a Pending head to `None`), while positions still
/// show unread bytes. Pins the false-empty the terminal mint must refuse
/// via positions, and the `UngatedWriterBeforeQ` the bounded drain
/// reports for the same head below its stop.
#[cfg(test)]
pub(crate) struct PendingHeadRecords {
    pub(crate) consumer: usize,
    pub(crate) producer: usize,
}

#[cfg(test)]
impl RecordSource for PendingHeadRecords {
    fn next_record(&mut self) -> Option<impl Deref<Target = [u8]> + '_> {
        None::<Vec<u8>>
    }
}

#[cfg(test)]
impl BoundedRecordSource for PendingHeadRecords {
    fn positions(&self) -> aya::maps::ring_buf::RingBufPositions {
        aya::maps::ring_buf::RingBufPositions {
            consumer: self.consumer,
            producer: self.producer,
            capacity: 4096,
        }
    }
    fn consumer(&self) -> usize {
        self.consumer
    }
    fn bounded_record(
        &mut self,
        stop: usize,
    ) -> Result<BoundedRecord<impl Deref<Target = [u8]> + '_>> {
        if self.consumer == stop {
            return Ok(BoundedRecord::<Vec<u8>>::Reached);
        }
        Ok(BoundedRecord::<Vec<u8>>::Pending)
    }
}

/// The bytes the kernel side commits for one `Event`: its `EventRecord` with
/// an all-zero (invalid) continuity tail, read back raw.
#[cfg(test)]
pub(crate) fn event_bytes(ev: &Event) -> Vec<u8> {
    record_bytes(&EventRecord {
        event: *ev,
        continuity: Default::default(),
    })
}

/// The raw bytes of one whole `EVENTS` record.
#[cfg(test)]
pub(crate) fn record_bytes(record: &EventRecord) -> Vec<u8> {
    // SAFETY: `EventRecord` is a repr(C) Pod value without implicit padding
    // (pinned in ebpf-common); this reads exactly its bytes.
    unsafe {
        std::slice::from_raw_parts(
            (record as *const EventRecord).cast::<u8>(),
            size_of::<EventRecord>(),
        )
        .to_vec()
    }
}
