//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/events.rs

use super::*;

/// Work is consumed before decoding: malformed records spend the same budget
/// as successfully dispatched records. `backlog` also covers callback stops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DispatchPoll {
    pub(crate) attempted: usize,
    pub(crate) backlog: bool,
}

#[derive(Clone, Copy)]
#[allow(clippy::large_enum_variant)] // The fixed 920-byte ring ABI stays allocation-free per dequeue.
pub(crate) enum DiscoveryItem {
    Record(DiscoveryRecord),
    Malformed,
}

/// One ring's records, one at a time. `RingBuf::next` lends each record for
/// as long as the ring stays borrowed, so this is a lending method rather
/// than an `Iterator`; the scripted test source hands out owned bytes.
pub trait RecordSource {
    fn next_record(&mut self) -> Option<impl Deref<Target = [u8]> + '_>;

    /// Kernel-discarded reservations this source's reader has consumed
    /// so far. The retained Aya reader counts them; scripted sources
    /// report none unless a test says otherwise.
    fn discarded(&self) -> u64 {
        0
    }
}

impl RecordSource for aya::maps::RingBuf<MapData> {
    fn next_record(&mut self) -> Option<impl Deref<Target = [u8]> + '_> {
        self.next()
    }

    fn discarded(&self) -> u64 {
        self.discarded()
    }
}

/// The session's single retained `EVENTS` consumer: an owned map-backed
/// ring reader over a duplicate of the retained domain descriptor, fronted
/// by the bounded userspace staging queue. It owns its mappings and
/// descriptor for the whole capture, so one cursor and one malformed total
/// survive every live, root-tail and terminal poll without per-poll
/// mmap/munmap and identity-query work. Sessions that never stage read
/// through the empty queue exactly as the bare ring.
pub type OwnedDrain = EventDrain<StagedEvents<aya::maps::RingBuf<MapData>>>;

pub(crate) enum BoundedRecord<T> {
    Item(T),
    Pending,
    Reached,
}

/// A proven-Q bounded drain met an uncommitted (BUSY) record below the
/// Q stop. Under a proven Q no admitted writer remains, so this is the
/// ungated-writer signature. It carries the unread span, so committed
/// records behind it are accounted, never silently lost.
#[derive(Debug)]
pub(crate) enum BoundedDrainError {
    UngatedWriterBeforeQ { consumer: usize, stop: usize },
}

impl std::fmt::Display for BoundedDrainError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UngatedWriterBeforeQ { consumer, stop } => write!(
                formatter,
                "ungated writer before Q: consumer {consumer}, stop {stop} ({} bytes unread)",
                stop.wrapping_sub(*consumer),
            ),
        }
    }
}

impl std::error::Error for BoundedDrainError {}

/// Scheduling seam only. The native implementation delegates every byte read
/// and discard to Aya's existing bounded parser.
pub(crate) trait BoundedRecordSource: RecordSource {
    fn positions(&self) -> aya::maps::ring_buf::RingBufPositions;
    fn consumer(&self) -> usize;
    fn bounded_record(
        &mut self,
        stop: usize,
    ) -> Result<BoundedRecord<impl Deref<Target = [u8]> + '_>>;
}

impl BoundedRecordSource for aya::maps::RingBuf<MapData> {
    fn positions(&self) -> aya::maps::ring_buf::RingBufPositions {
        self.snapshot_positions()
    }
    fn consumer(&self) -> usize {
        self.consumer_position()
    }
    fn bounded_record(
        &mut self,
        stop: usize,
    ) -> Result<BoundedRecord<impl Deref<Target = [u8]> + '_>> {
        use aya::maps::ring_buf::BoundedRingBufRead;
        Ok(match self.next_before(stop)? {
            BoundedRingBufRead::Item(item) => BoundedRecord::Item(item),
            BoundedRingBufRead::Pending => BoundedRecord::Pending,
            BoundedRingBufRead::Reached => BoundedRecord::Reached,
        })
    }
}

impl OwnedDrain {
    /// Builds the session's single retained consumer. The live `EVENTS`
    /// map must still match the retained domain (the same check the
    /// retired per-poll constructor made); the reader itself is then
    /// mmapped over a duplicate of the retained descriptor, so the
    /// returned value owns everything and never borrows `ebpf`. Call
    /// exactly once per session: the ring has one consumer cursor, and a
    /// second reader would desynchronize this value's in-memory position.
    pub(crate) fn for_session(ebpf: &Ebpf, domain: &EventsDomain) -> Result<Self> {
        let Map::RingBuf(data) = crate::bpf_maps::rings::events::map(ebpf).context("EVENTS map")?
        else {
            anyhow::bail!("EVENTS is not a ring buffer");
        };
        anyhow::ensure!(
            u64::from(data.info()?.id()) == domain.id(),
            "EVENTS map does not match retained domain"
        );
        let retained = domain
            .as_fd()
            .try_clone_to_owned()
            .context("duplicating retained EVENTS descriptor")?;
        let data = MapData::from_fd(retained).context("reopening retained EVENTS map")?;
        anyhow::ensure!(
            u64::from(data.info()?.id()) == domain.id(),
            "EVENTS map does not match retained domain"
        );
        let ring = aya::maps::RingBuf::try_from(Map::from_map_data(data)?)?;
        Ok(Self {
            source: StagedEvents::with_caps(ring, EVENTS_STAGE_ENTRIES, EVENTS_STAGE_BYTES),
            malformed: 0,
            malformed_reported: 0,
            consumed: 0,
            domain: Some(domain.clone()),
            trace_tap: None,
            object_transport: None,
            cut_lineage: OnceLock::new(),
        })
    }

    /// The same retained cursor with the producer's verified transport rows.
    /// This does not expose object facts or enable attested semantic admission.
    pub(crate) fn for_session_with_transport(
        ebpf: &Ebpf,
        domain: &EventsDomain,
        descriptors: Option<ObjectTransportRows>,
    ) -> Result<Self> {
        let mut drain = Self::for_session(ebpf, domain)?;
        drain.object_transport = descriptors;
        Ok(drain)
    }
}
