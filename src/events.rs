//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Draining the EVENTS ring buffer into typed `Event` values. Every
//! record is size-checked before it is treated as an `Event`: a record of
//! the wrong length means the writer and reader have drifted, and that
//! must be visible as a `malformed` count, never guessed at via a
//! transmute of the wrong number of bytes.

use anyhow::{Context as _, Result};
use aya::Ebpf;
use aya::maps::{Map, MapData};
use p11scope_ebpf_common::object_journal::{
    JournalRecord, ValidatedJournalEnd, decode_journal_record,
};
use p11scope_ebpf_common::object_wire::{
    OBJECT_TAIL_BYTES, ObjectDescriptorWire, ValidatedObjectCall,
};
use p11scope_ebpf_common::{
    DiscoveryRecord, Event, EventRecord, MAX_DESCRIPTORS, event_type, valid_discovery_record,
};
use std::mem::size_of;
use std::ops::{ControlFlow, Deref};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::{
    num::NonZeroU64,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    sync::Arc,
};

/// Retains one live EVENTS map so its kernel ID cannot be reused while history survives.
#[derive(Clone)]
pub(crate) struct EventsDomain(Arc<RetainedEvents>);
struct RetainedEvents {
    id: NonZeroU64,
    _fd: OwnedFd,
}
impl EventsDomain {
    pub(crate) fn from_events(ebpf: &Ebpf) -> Result<Self> {
        let Map::RingBuf(map) = ebpf.map("EVENTS").context("EVENTS map")? else {
            anyhow::bail!("EVENTS is not a ring buffer");
        };
        let id = NonZeroU64::new(u64::from(map.info()?.id())).context("EVENTS map ID is zero")?;
        let fd = map
            .fd()
            .as_fd()
            .try_clone_to_owned()
            .context("retaining EVENTS map descriptor")?;
        Ok(Self(Arc::new(RetainedEvents { id, _fd: fd })))
    }
    pub(crate) fn same_allocation(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
    pub(crate) fn id(&self) -> u64 {
        self.0.id.get()
    }
}

/// Retains the exact DISCOVERY map independently of the loaded BPF object.
#[derive(Clone)]
pub(crate) struct DiscoveryDomain(Arc<RetainedDiscovery>);
struct RetainedDiscovery {
    id: NonZeroU64,
    _fd: OwnedFd,
}
impl DiscoveryDomain {
    pub(crate) fn from_discovery(ebpf: &Ebpf) -> Result<Self> {
        let Map::RingBuf(map) = ebpf.map("DISCOVERY").context("DISCOVERY map")? else {
            anyhow::bail!("DISCOVERY is not a ring buffer");
        };
        let id =
            NonZeroU64::new(u64::from(map.info()?.id())).context("DISCOVERY map ID is zero")?;
        let fd = map
            .fd()
            .as_fd()
            .try_clone_to_owned()
            .context("retaining DISCOVERY map descriptor")?;
        Ok(Self(Arc::new(RetainedDiscovery { id, _fd: fd })))
    }
    pub(crate) fn same_allocation(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
    pub(crate) fn id(&self) -> u64 {
        self.0.id.get()
    }
}

#[cfg(test)]
impl DiscoveryDomain {
    pub(crate) fn test_standin(id: u64) -> Self {
        Self(Arc::new(RetainedDiscovery {
            id: NonZeroU64::new(id).unwrap(),
            _fd: std::fs::File::open("/dev/null").unwrap().into(),
        }))
    }
}

impl AsFd for DiscoveryDomain {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0._fd.as_fd()
    }
}

impl AsFd for EventsDomain {
    /// The retained EVENTS map descriptor, for readiness waits. Polling
    /// observes readability without consuming anything; the single
    /// consumer stays the event drain.
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0._fd.as_fd()
    }
}

impl EventsDomain {
    /// Synthetic identity for reducer tests; the owned FD is NOT a BPF map.
    #[cfg(test)]
    pub(crate) fn test_standin(id: u64) -> Self {
        Self::test_with_fd(id, std::fs::File::open("/dev/null").unwrap().into())
    }
    #[cfg(test)]
    pub(crate) fn test_with_fd(id: u64, fd: OwnedFd) -> Self {
        Self(Arc::new(RetainedEvents {
            id: NonZeroU64::new(id).unwrap(),
            _fd: fd,
        }))
    }
}

/// Records one live poll consumes before returning to its caller's duration,
/// signal and `--max-events` checks. Sized against small explicit rings
/// (256 KiB holds 780): a poll stopped here has emptied such a ring
/// repeatedly and leaves only what the producer wrote during the poll
/// itself; an overflow before the next tick is the kernel's loss counter,
/// reported as `LOST n events` / `ring_loss` like any other.
pub const LIVE_POLL_QUANTUM: usize = 4096;

/// Explicit record bound of the post-detach terminal `EVENTS` drain: the
/// terminal poll takes at most this many records, and backlog past it is
/// reported as truncation, never silently absorbed. Sixteen live quanta:
/// about 0.73 of a full ring at the 32 MiB default (89,240 records), kept
/// because the schema pins the bound at 65536. A ring still holding more
/// than that after detach is reported as `terminal_drain_truncated`; the
/// same backlog would have been ring loss under the old 4 MiB ring, so the
/// report is PARTIAL either way, and reaching it needs most of a full
/// ring of detach-window backlog, not ordinary steady state.
pub const TERMINAL_DRAIN_BOUND: usize = 65536;

/// The bound one poll of the `EVENTS` ring gets: the quantum while producers
/// can still refill it, the explicit terminal bound once they are all
/// detached. A partially failed detach keeps the ring live, so it keeps
/// the live bound.
pub fn poll_quantum(producers_detached: bool) -> Option<usize> {
    if producers_detached {
        Some(TERMINAL_DRAIN_BOUND)
    } else {
        Some(LIVE_POLL_QUANTUM)
    }
}

fn decode_exact<T: aya::Pod>(bytes: &[u8]) -> Option<T> {
    if bytes.len() != size_of::<T>() {
        return None;
    }
    // SAFETY: the exact length was checked and all shared transport types are
    // repr(C) Pod values. Ring records need not satisfy T's alignment.
    Some(unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<T>()) })
}

/// Decodes one ring-buffer record into its `Event`, or `None` if its length
/// differs from `size_of::<EventRecord>()` or its root affiliation is invalid.
/// The record's private continuity tail is dropped here: renderers and
/// reducers only ever receive the bare `Event`.
pub fn decode(bytes: &[u8]) -> Option<Event> {
    decode_record(bytes).map(|record| record.event)
}

/// The whole `EVENTS` record, private continuity included (Task 3 Stage A).
/// Only the load-instance router may consume the continuity.
pub(crate) fn decode_record(bytes: &[u8]) -> Option<EventRecord> {
    let record: EventRecord = decode_exact(bytes)?;
    (record.event.root_affiliation <= 1).then_some(record)
}

pub(crate) fn decode_discovery(bytes: &[u8]) -> Option<DiscoveryRecord> {
    let record = decode_exact(bytes)?;
    valid_discovery_record(&record).then_some(record)
}

/// One decoded EVENTS record with its optional validated object tail.
/// Slice D wires this envelope through the H3 drain, collection, pending
/// queue and routed call on the attested allowlisted lane only. Like the
/// base record it wraps, it is a plain validated value; move-only
/// discipline lives one level up in the owned routed call and evidence.
#[derive(Clone, Copy)]
pub(crate) struct DecodedEventRecord {
    pub(crate) base: EventRecord,
    pub(crate) object: Option<ValidatedObjectCall>,
    /// Resource-only lineage from the same original journal END. Ordinary
    /// decoding never constructs it, and routing grants it no authority.
    pub(crate) joint_resource:
        Option<crate::semantics_objects::journal::joint_driver::JointResourceOrigin>,
}

impl DecodedEventRecord {
    /// Compare the complete constructor-decoded payload, private continuity
    /// and object tail without allocating a wire copy or reading padding.
    /// Resource lineage is checked separately by the original owner.
    pub(crate) fn same_decoded_payload(&self, other: &Self) -> bool {
        let a = &self.base.event;
        let b = &other.base.event;
        (
            a.ts_ns,
            a.duration_ns,
            a.pid_tgid,
            a.cgroup_id,
            a.session,
            a.slot_id,
            a.mechanism,
            a.flags,
            a.rv,
            a.p0,
            a.p1,
            a.p2,
        ) == (
            b.ts_ns,
            b.duration_ns,
            b.pid_tgid,
            b.cgroup_id,
            b.session,
            b.slot_id,
            b.mechanism,
            b.flags,
            b.rv,
            b.p0,
            b.p1,
            b.p2,
        ) && (
            a.async_value,
            a.slot,
            a.target_function,
            a.user_type,
            a.shape,
            a.capture,
            a.event_type,
            a.image,
            a.child_image,
            a.root_affiliation,
        ) == (
            b.async_value,
            b.slot,
            b.target_function,
            b.user_type,
            b.shape,
            b.capture,
            b.event_type,
            b.image,
            b.child_image,
            b.root_affiliation,
        ) && (
            a.attr_count,
            a.attr_total,
            a.attr_bools,
            a.attr_bools_seen,
            a.attr_count1,
            a.attr_total1,
            a.attr_bools1,
            a.attr_bools_seen1,
        ) == (
            b.attr_count,
            b.attr_total,
            b.attr_bools,
            b.attr_bools_seen,
            b.attr_count1,
            b.attr_total1,
            b.attr_bools1,
            b.attr_bools_seen1,
        ) && a.attr_types == b.attr_types
            && a.attr_types1 == b.attr_types1
            && self.base.continuity.entry_ip == other.base.continuity.entry_ip
            && self.base.continuity.entry_stamp == other.base.continuity.entry_stamp
            && self.base.continuity.return_stamp == other.base.continuity.return_stamp
            && self.object.as_ref().map(|object| object.tail_bytes())
                == other.object.as_ref().map(|object| object.tail_bytes())
    }
}

/// Decode the exact 368/608-byte forms atomically; the extended form is
/// CALL-only and returns the validated tail intact. The prefix alone
/// never validates: a malformed tail refuses the whole record even when
/// its Event prefix looks valid. Bare `decode_record` stays 368-only.
pub(crate) fn decode_object_record(
    bytes: &[u8],
    descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
) -> Option<DecodedEventRecord> {
    if bytes.len() == size_of::<EventRecord>() {
        return decode_record(bytes).map(|base| DecodedEventRecord {
            base,
            object: None,
            joint_resource: None,
        });
    }
    if bytes.len() != size_of::<EventRecord>() + OBJECT_TAIL_BYTES {
        return None;
    }
    let base = decode_record(&bytes[..size_of::<EventRecord>()])?;
    if base.event.event_type != event_type::CALL {
        return None;
    }
    let index = u32::from_le_bytes(bytes[372..376].try_into().ok()?);
    if index == 0 || index >= MAX_DESCRIPTORS {
        return None;
    }
    let object = ValidatedObjectCall::validate(
        &bytes[size_of::<EventRecord>()..],
        &descriptors[index as usize],
    )?;
    Some(DecodedEventRecord {
        base,
        object: Some(object),
        joint_resource: None,
    })
}

type ObjectTransportRows = Arc<[ObjectDescriptorWire; MAX_DESCRIPTORS as usize]>;

/// Ordinary consumers receive the base only after the entire producer record
/// validates. Transport rows authorize its wire form, never semantic admission.
fn decode_transport_record(
    bytes: &[u8],
    descriptors: Option<&[ObjectDescriptorWire; MAX_DESCRIPTORS as usize]>,
) -> Option<EventRecord> {
    match descriptors {
        Some(rows) => decode_object_record(bytes, rows).map(|record| record.base),
        None => decode_record(bytes),
    }
}

/// Reconstruct the exact completed payload already validated inside one END.
/// This is plain transport decoding, not routing/admission authority. An absent
/// object tail keeps the existing base-only semantics; full and compact ENDs
/// validate their reconstructed tail against the same frozen descriptor rows.
pub(crate) fn project_journal_end_payload(
    end: &ValidatedJournalEnd,
    descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
) -> Option<DecodedEventRecord> {
    let payload = end.payload_bytes();
    if end.tail_absent() {
        decode_record(&payload[..size_of::<EventRecord>()]).map(|base| DecodedEventRecord {
            base,
            object: None,
            joint_resource: None,
        })
    } else {
        decode_object_record(&payload, descriptors)
    }
}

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
enum StagedItem {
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
    inner: S,
    fifo: std::collections::VecDeque<StagedItem>,
    consumed_to: usize,
    discarded_consumed: u64,
    discarded_baseline: u64,
    entry_cap: usize,
    byte_cap: usize,
    fifo_spans: usize,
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
    fn sync_direct_discards(&mut self) {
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

#[allow(private_bounds)] // Staging stays crate-private; only the public drain names this queue.
impl<S: BoundedRecordSource> EventDrain<StagedEvents<S>> {
    /// Production staging entry: move up to `quantum` records off the
    /// ring into the queue, never past `stop` when bounded.
    pub(crate) fn stage_events(
        &mut self,
        quantum: usize,
        stop: Option<usize>,
    ) -> EventsStageOutcome {
        self.source.stage(quantum, stop)
    }

    /// Records that left the ring through this drain, whether already
    /// popped by a poll or still sitting in the staging queue: the exact
    /// ring-exit total for the cross-check. Staging moves the ring cursor
    /// without polling, so `consumed` alone would lag by the queue.
    pub(crate) fn ring_exited(&self) -> u64 {
        self.consumed()
            .saturating_add(u64::try_from(self.source.staged_len()).unwrap_or(u64::MAX))
    }
}

pub(crate) const ROOT_TAIL_FENCE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);
/// Decode budget the root tail adds per KiB of its snapshot, on top of
/// [`ROOT_TAIL_FENCE_TIMEOUT`]: about 47 us per 376 B record, about 9-10x
/// the cost measured live (about 5 us a record for a full 32 MiB ring), so a full 32 MiB ring gets about 4.2 s more and
/// a full 64 MiB ring about 8.4 s. The fixed timeout alone did not scale
/// with the ring: a full ring at the child's exit could miss it.
pub(crate) const ROOT_TAIL_DECODE_BUDGET_PER_KIB: std::time::Duration =
    std::time::Duration::from_micros(128);

/// The extra root-tail deadline a snapshot of `distance` bytes earns.
pub(crate) fn root_tail_decode_budget(distance: usize) -> std::time::Duration {
    ROOT_TAIL_DECODE_BUDGET_PER_KIB
        .saturating_mul(u32::try_from(distance.div_ceil(1024)).unwrap_or(u32::MAX))
}

/// Why an optional root retirement was abandoned while the report is still
/// finalized and published: a signal, or the root-tail deadline. Neither
/// loses a record; the ordinary terminal drain reduces the remaining ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RootTailAbandon {
    Cancelled,
    Deadline,
}
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RootTailProgress {
    Pending,
    Yielded,
    Reached,
}

/// Owns the original child and retained map independently of borrowed drains.
pub(crate) struct OwnedRootTail {
    exit: crate::run::OriginalRootExit,
    positions: Option<aya::maps::ring_buf::RingBufPositions>,
    remaining: usize,
    deadline: std::time::Instant,
    reached: bool,
    failed: bool,
}
pub(crate) struct ConsumedOriginalRootTail {
    exit: crate::run::OriginalRootExit,
}
impl ConsumedOriginalRootTail {
    pub(crate) fn domain(&self) -> u64 {
        self.exit.domain().id()
    }
}
impl OwnedRootTail {
    /// Copies only the saved boundary and progress; never samples the producer.
    #[cfg(test)]
    pub(crate) fn observed_boundary(
        &self,
    ) -> (Option<aya::maps::ring_buf::RingBufPositions>, usize, bool) {
        (self.positions, self.remaining, self.reached)
    }

    pub(crate) fn new(exit: crate::run::OriginalRootExit, deadline: std::time::Instant) -> Self {
        Self {
            exit,
            positions: None,
            remaining: 0,
            deadline,
            reached: false,
            failed: false,
        }
    }
    /// Test probe of every refusal reason, the deadline included.
    #[cfg(test)]
    pub(crate) fn check(&mut self, cancelled: bool, now: std::time::Instant) -> Result<()> {
        let reason = if self.failed {
            Some("previous failure")
        } else if cancelled {
            Some("cancelled")
        } else if now >= self.deadline {
            Some("deadline")
        } else {
            None
        };
        if let Some(reason) = reason {
            self.failed = true;
            anyhow::bail!(
                "root_tail_incomplete: {reason}; remaining={}",
                self.remaining
            );
        }
        Ok(())
    }
    /// A recorded failure stays a genuine error; the deadline is not checked
    /// here (the drain loop turns it into [`RootTailAbandon::Deadline`]).
    fn check_failed(&mut self) -> Result<()> {
        if self.failed {
            anyhow::bail!(
                "root_tail_incomplete: previous failure; remaining={}",
                self.remaining
            );
        }
        Ok(())
    }
    /// A signal or the deadline abandons only this optional retirement, and
    /// the report is still published; a recorded failure remains a genuine
    /// error. The deadline wins over a signal so it is never relabeled as a
    /// cancellation. `now: None` skips the deadline: once the prefix is
    /// reached, completing it is never worse than abandoning it.
    pub(crate) fn abandonment(
        &mut self,
        cancelled: bool,
        now: Option<std::time::Instant>,
    ) -> Result<Option<(RootTailAbandon, usize)>> {
        self.check_failed()?;
        let reason = if now.is_some_and(|now| now >= self.deadline) {
            Some(RootTailAbandon::Deadline)
        } else if cancelled {
            Some(RootTailAbandon::Cancelled)
        } else {
            None
        };
        if reason.is_some() {
            self.failed = true;
        }
        Ok(reason.map(|reason| (reason, self.remaining)))
    }
    pub(crate) fn complete(self) -> Result<ConsumedOriginalRootTail> {
        anyhow::ensure!(
            self.reached && !self.failed,
            "root_tail_incomplete: prefix not reduced"
        );
        Ok(ConsumedOriginalRootTail { exit: self.exit })
    }
}

impl<S: RecordSource> EventDrain<S> {
    pub(crate) fn begin_root_tail(&mut self, tail: &mut OwnedRootTail) -> Result<()>
    where
        S: BoundedRecordSource,
    {
        let result = (|| {
            tail.check_failed()?;
            anyhow::ensure!(tail.positions.is_none(), "root tail snapshot already taken");
            anyhow::ensure!(
                self.domain_id() == tail.exit.domain().id(),
                "foreign EVENTS domain"
            );
            let p = self.source.positions();
            let distance = p.producer.wrapping_sub(p.consumer);
            anyhow::ensure!(
                p.capacity >= 8
                    && p.capacity.is_power_of_two()
                    && p.consumer.is_multiple_of(8)
                    && p.producer.is_multiple_of(8)
                    && distance < p.capacity,
                "invalid root tail boundary"
            );
            tail.remaining = distance;
            tail.positions = Some(p);
            // The deadline grows with the snapshot it must reduce.
            if let Some(deadline) = tail.deadline.checked_add(root_tail_decode_budget(distance)) {
                tail.deadline = deadline;
            }
            Ok(())
        })();
        if result.is_err() {
            tail.failed = true;
        }
        result.context("root_tail_incomplete: snapshot")
    }

    pub(crate) fn poll_root_tail(
        &mut self,
        tail: &mut OwnedRootTail,
        quantum: usize,
        mut reduce: impl FnMut(Event) -> Result<()>,
    ) -> Result<RootTailProgress>
    where
        S: BoundedRecordSource,
    {
        let result = (|| {
            tail.check_failed()?;
            let p = tail
                .positions
                .as_mut()
                .context("root tail has no snapshot")?;
            anyhow::ensure!(
                self.domain_id() == tail.exit.domain().id(),
                "foreign EVENTS domain"
            );
            anyhow::ensure!(
                self.source.consumer() == p.consumer,
                "unexpected EVENTS consumer cursor"
            );
            for _ in 0..quantum {
                let progress = match self.source.bounded_record(p.producer)? {
                    BoundedRecord::Item(item) => {
                        self.consumed = self.consumed.saturating_add(1);
                        match decode_transport_record(&item, self.object_transport.as_deref())
                            .map(|record| record.event)
                        {
                            Some(event) => {
                                if let Some(tap) = &self.trace_tap {
                                    tap.observe_call(&event);
                                }
                                reduce(event)?;
                            }
                            None => {
                                self.malformed += 1;
                                if let Some(tap) = &self.trace_tap {
                                    tap.observe_failure();
                                }
                            }
                        }
                        drop(item);
                        RootTailProgress::Yielded
                    }
                    BoundedRecord::Pending => RootTailProgress::Pending,
                    BoundedRecord::Reached => RootTailProgress::Reached,
                };
                let current = self.source.consumer();
                let delta = current.wrapping_sub(p.consumer);
                anyhow::ensure!(
                    delta <= tail.remaining && delta < p.capacity && delta % 8 == 0,
                    "crossed root tail boundary"
                );
                tail.remaining -= delta;
                p.consumer = current;
                anyhow::ensure!(
                    current.wrapping_add(tail.remaining) == p.producer,
                    "invalid root tail progress"
                );
                if tail.remaining == 0 && current == p.producer {
                    tail.reached = true;
                    return Ok(RootTailProgress::Reached);
                }
                anyhow::ensure!(
                    progress != RootTailProgress::Reached,
                    "reader reached before semantic prefix"
                );
                if progress == RootTailProgress::Pending {
                    return Ok(progress);
                }
            }
            Ok(RootTailProgress::Yielded)
        })();
        if result.is_err() {
            tail.failed = true;
            if let Some(tap) = &self.trace_tap {
                tap.observe_failure();
            }
        }
        result.context("root_tail_incomplete: bounded reduction")
    }
}

/// Drains the `EVENTS` ring buffer, handing each well-formed record to a
/// caller-supplied closure and counting the rest as malformed.
pub struct EventDrain<S> {
    source: S,
    malformed: u64,
    malformed_reported: u64,
    /// Records taken off the ring through any poll path, malformed ones
    /// included: the userspace half of the per-ring cross-check. Staged
    /// queue pops count on consumption (see `ring_exited` for the
    /// ring-exit total while items sit staged).
    consumed: u64,
    domain: Option<EventsDomain>,
    trace_tap: Option<crate::attach::detailed_identity::ProofTap>,
    object_transport: Option<ObjectTransportRows>,
    cut_lineage: OnceLock<Option<u64>>,
}

static NEXT_EVENTS_CURSOR: AtomicU64 = AtomicU64::new(0);

/// A snapshot of this retained consumer, never a timestamp or record count.
/// Cloning retains the same EVENTS allocation and original cursor lineage.
#[derive(Clone)]
pub(crate) struct EventsConsumptionCut {
    events: EventsDomain,
    cursor: u64,
    consumer: usize,
    producer: usize,
    malformed: u64,
    discarded: u64,
}

impl std::fmt::Debug for EventsConsumptionCut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EventsConsumptionCut(<private>)")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EventsCutRefusal {
    Untracked,
    Exhausted,
    Positions,
}

impl EventsConsumptionCut {
    pub(crate) fn producer_bound(&self) -> usize {
        self.producer
    }

    /// Only byte/cursor containment. Earlier originals may end before Q,
    /// and malformed/discarded history remains the audit's responsibility.
    pub(crate) fn within_producer_bound(&self, bound: &Self) -> bool {
        self.same_cursor(bound)
            && self.consumer <= bound.producer
            && self.producer <= bound.producer
    }

    pub(crate) fn at_producer_bound(&self, bound: &Self) -> bool {
        self.within_producer_bound(bound) && self.consumer == bound.producer
    }

    pub(crate) fn same_boundary(&self, other: &Self) -> bool {
        self.same_cursor(other)
            && self.consumer == other.consumer
            && self.malformed == other.malformed
            && self.discarded == other.discarded
    }
    fn same_cursor(&self, other: &Self) -> bool {
        self.events.same_allocation(&other.events) && self.cursor == other.cursor
    }
    pub(crate) fn clean_successor_of(&self, before: &Self) -> bool {
        self.same_cursor(before)
            && self.consumer >= before.consumer
            && self.malformed == before.malformed
            && self.discarded == before.discarded
    }
    pub(crate) fn is_initial(&self) -> bool {
        self.consumer == 0 && self.malformed == 0 && self.discarded == 0
    }
    pub(crate) fn is_drained(&self) -> bool {
        self.consumer == self.producer
    }
    pub(crate) fn events(&self) -> &EventsDomain {
        &self.events
    }
    pub(crate) fn cursor(&self) -> u64 {
        self.cursor
    }
}

#[allow(private_bounds)] // Only crate-private cut methods use this private reader seam.
impl<S: BoundedRecordSource> EventDrain<S> {
    pub(crate) fn consumption_cut(&self) -> Result<EventsConsumptionCut, EventsCutRefusal> {
        let events = self.domain.as_ref().ok_or(EventsCutRefusal::Untracked)?;
        let positions = self.source.positions();
        if positions.consumer != self.source.consumer()
            || !positions.consumer.is_multiple_of(8)
            || !positions.producer.is_multiple_of(8)
            || positions.capacity == 0
            || !positions.capacity.is_power_of_two()
            || positions
                .producer
                .checked_sub(positions.consumer)
                .is_none_or(|unread| unread > positions.capacity)
            || positions.consumer == usize::MAX
            || positions.producer == usize::MAX
        {
            return Err(EventsCutRefusal::Positions);
        }
        if self.malformed == u64::MAX || self.source.discarded() == u64::MAX {
            return Err(EventsCutRefusal::Exhausted);
        }
        let cursor = self
            .cut_lineage
            .get_or_init(|| {
                NEXT_EVENTS_CURSOR
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |last| {
                        last.checked_add(1)
                    })
                    .ok()
                    .map(|last| last + 1)
            })
            .ok_or(EventsCutRefusal::Exhausted)?;
        Ok(EventsConsumptionCut {
            events: events.clone(),
            cursor,
            consumer: positions.consumer,
            producer: positions.producer,
            malformed: self.malformed,
            discarded: self.source.discarded(),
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
        let Map::RingBuf(data) = ebpf.map("EVENTS").context("EVENTS map")? else {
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

impl<S: RecordSource> EventDrain<S> {
    pub(crate) fn attach_trace_tap(
        &mut self,
        tap: crate::attach::detailed_identity::ProofTap,
    ) -> Result<(), crate::attach::detailed_identity::TraceProofUnknown> {
        if !self
            .domain
            .as_ref()
            .is_some_and(|domain| tap.matches_events(domain))
        {
            return Err(crate::attach::detailed_identity::TraceProofUnknown::DomainMismatch);
        }
        self.trace_tap = Some(tap);
        Ok(())
    }
    #[cfg(test)]
    pub(crate) fn over(source: S) -> Self {
        Self {
            source,
            malformed: 0,
            malformed_reported: 0,
            consumed: 0,
            domain: None,
            trace_tap: None,
            object_transport: None,
            cut_lineage: OnceLock::new(),
        }
    }

    #[cfg(test)]
    pub(crate) fn source(&self) -> &S {
        &self.source
    }
    #[cfg(test)]
    pub(crate) fn source_mut(&mut self) -> &mut S {
        &mut self.source
    }

    #[cfg(test)]
    pub(crate) fn over_domain(source: S, domain: EventsDomain) -> Self {
        Self {
            source,
            malformed: 0,
            malformed_reported: 0,
            consumed: 0,
            domain: Some(domain),
            trace_tap: None,
            object_transport: None,
            cut_lineage: OnceLock::new(),
        }
    }
    #[cfg(test)]
    pub(crate) fn over_test_domain(source: S, id: u64) -> Self {
        if id == 0 {
            Self::over(source)
        } else {
            Self::over_domain(source, EventsDomain::test_standin(id))
        }
    }
    pub(crate) fn domain_id(&self) -> u64 {
        self.domain.as_ref().map_or(0, EventsDomain::id)
    }

    /// Records this drain's polls took off the ring so far, malformed
    /// ones included. Queue pops count on consumption; items still
    /// sitting in the staging queue left the ring but are not counted
    /// here yet (see `ring_exited`).
    pub(crate) fn consumed(&self) -> u64 {
        self.consumed
    }

    /// Drains up to `quantum` records without blocking; `None` reads the
    /// ring whole with no bound. Production always passes an explicit
    /// bound (`poll_quantum`); unbounded polls are tests pinning drain
    /// behavior on finite scripts. Returns `true` when it stopped with
    /// records possibly still queued — the quantum was reached or `f`
    /// broke — and `false` once the ring read empty.
    pub fn poll(
        &mut self,
        quantum: Option<usize>,
        mut f: impl FnMut(Event) -> ControlFlow<()>,
    ) -> bool {
        let mut left = quantum;
        loop {
            if left == Some(0) {
                return true;
            }
            let Some(item) = self.source.next_record() else {
                return false;
            };
            if let Some(left) = left.as_mut() {
                *left -= 1;
            }
            self.consumed = self.consumed.saturating_add(1);
            match decode_transport_record(&item, self.object_transport.as_deref())
                .map(|record| record.event)
            {
                Some(event) => {
                    if let Some(tap) = &self.trace_tap {
                        tap.observe_call(&event);
                    }
                    if f(event).is_break() {
                        return true;
                    }
                }
                None => {
                    self.malformed = self.malformed.saturating_add(1);
                    if let Some(tap) = &self.trace_tap {
                        tap.observe_failure();
                    }
                }
            }
        }
    }

    /// `poll` delivering whole records, private continuity included, for the
    /// load-instance router (Task 3 Stage A). Same bound, malformed counting
    /// and stop semantics as `poll`.
    #[allow(dead_code)] // Task 6 native seam (DR-T3A-1); privileged gates today.
    pub(crate) fn poll_records(
        &mut self,
        quantum: Option<usize>,
        mut f: impl FnMut(EventRecord) -> ControlFlow<()>,
    ) -> bool {
        let mut left = quantum;
        loop {
            if left == Some(0) {
                return true;
            }
            let Some(item) = self.source.next_record() else {
                return false;
            };
            if let Some(left) = left.as_mut() {
                *left -= 1;
            }
            self.consumed = self.consumed.saturating_add(1);
            match decode_transport_record(&item, self.object_transport.as_deref()) {
                Some(record) => {
                    if let Some(tap) = &self.trace_tap {
                        tap.observe_call(&record.event);
                    }
                    if f(record).is_break() {
                        return true;
                    }
                }
                None => {
                    self.malformed = self.malformed.saturating_add(1);
                    if let Some(tap) = &self.trace_tap {
                        tap.observe_failure();
                    }
                }
            }
        }
    }

    /// `poll_records` delivering whole records with the optional
    /// validated object tail intact (slice D transport). The caller
    /// supplies the frozen receipt-bound descriptor table: only the
    /// reviewed allowlisted attested lane decodes 608-byte records;
    /// malformed tails and lengths count exactly like before, through
    /// this same single cursor. Bare consumers keep `poll_records`.
    pub(crate) fn poll_object_records(
        &mut self,
        quantum: Option<usize>,
        descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
        mut f: impl FnMut(DecodedEventRecord) -> ControlFlow<()>,
    ) -> bool {
        let mut left = quantum;
        loop {
            if left == Some(0) {
                return true;
            }
            let Some(item) = self.source.next_record() else {
                return false;
            };
            if let Some(left) = left.as_mut() {
                *left -= 1;
            }
            self.consumed = self.consumed.saturating_add(1);
            match decode_object_record(&item, descriptors) {
                Some(record) => {
                    if let Some(tap) = &self.trace_tap {
                        tap.observe_call(&record.base.event);
                    }
                    if f(record).is_break() {
                        return true;
                    }
                }
                None => {
                    self.malformed = self.malformed.saturating_add(1);
                    if let Some(tap) = &self.trace_tap {
                        tap.observe_failure();
                    }
                }
            }
        }
    }

    /// One-cursor dispatch poll (H8): each consumed record goes to exactly
    /// one consumer by length — 368/608-byte forms through the existing
    /// object decoder to `ordinary`, journal forms through the frozen
    /// journal validators, with UNJOURNALED ENDs normalized to `ordinary`
    /// and tracked forms sent to `journal` — with the same quantum, malformed
    /// counting and stop semantics as the single-consumer polls. No second
    /// cursor and no decoded-count inference: consumption order is
    /// reservation order for every form. Activation-gated: production H0/H3
    /// call sites keep their polls until the producer wires.
    #[allow(dead_code)]
    pub(crate) fn poll_dispatched_records(
        &mut self,
        quantum: Option<usize>,
        descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
        ordinary: impl FnMut(DecodedEventRecord) -> ControlFlow<()>,
        journal: impl FnMut(JournalRecord) -> ControlFlow<()>,
    ) -> bool {
        self.poll_dispatched_quantum(quantum, descriptors, ordinary, journal)
            .backlog
    }

    pub(crate) fn poll_dispatched_quantum(
        &mut self,
        quantum: Option<usize>,
        descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
        mut ordinary: impl FnMut(DecodedEventRecord) -> ControlFlow<()>,
        mut journal: impl FnMut(JournalRecord) -> ControlFlow<()>,
    ) -> DispatchPoll {
        use p11scope_ebpf_common::object_journal::{
            JOURNAL_ABANDON_BYTES, JOURNAL_BEGIN_BYTES, JOURNAL_END_COMPACT_BYTES,
            JOURNAL_END_FULL_BYTES, JOURNAL_END_LENGTH_BYTES,
        };
        let mut left = quantum;
        let mut attempted = 0usize;
        loop {
            if left == Some(0) {
                return DispatchPoll {
                    attempted,
                    backlog: true,
                };
            }
            let Some(item) = self.source.next_record() else {
                return DispatchPoll {
                    attempted,
                    backlog: false,
                };
            };
            if let Some(left) = left.as_mut() {
                *left -= 1;
            }
            attempted = attempted.saturating_add(1);
            self.consumed = self.consumed.saturating_add(1);
            let delivered = match item.len() {
                JOURNAL_BEGIN_BYTES
                | JOURNAL_END_FULL_BYTES
                | JOURNAL_END_COMPACT_BYTES
                | JOURNAL_END_LENGTH_BYTES
                | JOURNAL_ABANDON_BYTES => {
                    decode_journal_record(&item, descriptors).and_then(|record| {
                        if let JournalRecord::End(end) = &record {
                            let completed = project_journal_end_payload(end, descriptors)?;
                            if let Some(tap) = &self.trace_tap {
                                tap.observe_call(&completed.base.event);
                            }
                            if end.unjournaled() {
                                return Some(ordinary(completed));
                            }
                        }
                        Some(journal(record))
                    })
                }
                _ => decode_object_record(&item, descriptors).map(|record| {
                    if let Some(tap) = &self.trace_tap {
                        tap.observe_call(&record.base.event);
                    }
                    ordinary(record)
                }),
            };
            match delivered {
                Some(flow) => {
                    if flow.is_break() {
                        return DispatchPoll {
                            attempted,
                            backlog: true,
                        };
                    }
                }
                None => {
                    self.malformed = self.malformed.saturating_add(1);
                    if let Some(tap) = &self.trace_tap {
                        tap.observe_failure();
                    }
                }
            }
        }
    }

    /// Records rejected by the size or affiliation check so far.
    pub fn malformed(&self) -> u64 {
        self.malformed
    }

    /// Kernel-discarded reservations the retained reader consumed so
    /// far. Drains audit the per-collection delta and refuse seals
    /// that span unaccounted discards.
    pub fn discarded(&self) -> u64 {
        self.source.discarded()
    }

    /// Malformed records since the last delta was taken, advancing the
    /// checkpoint to the current total. With one retained consumer per
    /// session, callers sum these per-poll deltas instead of the
    /// fresh-drain totals they summed before.
    pub fn take_malformed_delta(&mut self) -> u64 {
        let delta = self.malformed.saturating_sub(self.malformed_reported);
        self.malformed_reported = self.malformed;
        delta
    }
}

/// Maps a bounded-read failure to the post-Q flag: `BoundaryOutOfRange`
/// means the consumer already stands past `stop`, so records past the Q
/// positions existed and the producer moved after Q — the post-Q
/// invariant violation (an unbounded terminal consumer, such as the
/// root tail or a loader drain, already took them). Any other failure
/// is genuine and propagates.
fn map_bounded_error(error: anyhow::Error) -> Result<bool> {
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
                        if let Some(tap) = &drain.trace_tap {
                            tap.observe_call(&event);
                        }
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
                        if let Some(tap) = &drain.trace_tap {
                            tap.observe_call(&record.event);
                        }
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
                        if let Some(tap) = &drain.trace_tap {
                            tap.observe_call(&record.base.event);
                        }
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
                        if let Some(tap) = &drain.trace_tap {
                            tap.observe_call(&record.base.event);
                        }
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
                            if let Some(tap) = &drain.trace_tap {
                                tap.observe_call(&completed.base.event);
                            }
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
                    return Err(BoundedDrainError::UngatedWriterBeforeQ { consumer, stop }.into());
                }
                return Ok((false, false));
            }
        }
    }
}

/// A ring standing in for the live one: it hands out the scripted records
/// and fails the test outright once a poll takes one more than `bound`, so a
/// missing quantum is a panic on a finite script, never a hang.
#[cfg(test)]
pub(crate) struct ScriptedRecords {
    queue: std::collections::VecDeque<Option<Vec<u8>>>,
    pub(crate) bound: usize,
    taken: usize,
    front_busy: bool,
    discarded: u64,
}

#[cfg(test)]
impl ScriptedRecords {
    pub(crate) fn events(events: impl IntoIterator<Item = Event>, bound: usize) -> Self {
        Self::records(events.into_iter().map(|event| event_bytes(&event)), bound)
    }

    pub(crate) fn records(records: impl IntoIterator<Item = Vec<u8>>, bound: usize) -> Self {
        Self {
            queue: records.into_iter().map(Some).collect(),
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

/// The session's single retained consumer for the private live-discovery ring.
/// It owns a duplicate descriptor and its mappings, while malformed records
/// remain deliberately independent from the public call-event transport.
pub(crate) type OwnedDiscoveryDrain = DiscoveryDrain<aya::maps::RingBuf<MapData>>;

pub(crate) struct DiscoveryDrain<S> {
    source: S,
    /// Records taken off the DISCOVERY ring through `dequeue` or the
    /// bounded poll, malformed ones included: the userspace half of the
    /// per-ring cross-check. Session staging pops via `dequeue`, so
    /// staged-but-unapplied items are already counted here.
    consumed: u64,
    /// The `consumed` value at the last read that observed a truly
    /// empty ring (`None` behind equal positions): `None` until the
    /// first such read, overwritten by every later one. A `None`
    /// behind a busy head sets nothing, and a domainless drain never
    /// stamps (it performs zero clock/positions ops). The engine's
    /// ring-drain proofs compare this against `consumed`.
    drained_at: Option<u64>,
    _domain: Option<DiscoveryDomain>,
    trace_tap: Option<crate::attach::detailed_identity::ProofTap>,
    pid_lifecycle_tap: Option<crate::attach::PidLifecycleTap>,
}

impl OwnedDiscoveryDrain {
    pub(crate) fn for_session(ebpf: &Ebpf, domain: &DiscoveryDomain) -> Result<Self> {
        let Map::RingBuf(data) = ebpf.map("DISCOVERY").context("DISCOVERY map")? else {
            anyhow::bail!("DISCOVERY is not a ring buffer");
        };
        anyhow::ensure!(
            u64::from(data.info()?.id()) == domain.id(),
            "DISCOVERY map does not match retained domain"
        );
        let retained = domain
            .as_fd()
            .try_clone_to_owned()
            .context("duplicating retained DISCOVERY descriptor")?;
        let data = MapData::from_fd(retained).context("reopening retained DISCOVERY map")?;
        anyhow::ensure!(
            u64::from(data.info()?.id()) == domain.id(),
            "DISCOVERY map does not match retained domain"
        );
        let ring = aya::maps::RingBuf::try_from(Map::from_map_data(data)?)?;
        Ok(Self {
            source: ring,
            consumed: 0,
            drained_at: None,
            _domain: Some(domain.clone()),
            trace_tap: None,
            pid_lifecycle_tap: None,
        })
    }
}

impl<S: RecordSource> DiscoveryDrain<S> {
    #[cfg(test)]
    pub(crate) fn same_domain(&self, expected: &DiscoveryDomain) -> bool {
        self._domain
            .as_ref()
            .is_some_and(|held| held.same_allocation(expected))
    }
    pub(crate) fn attach_pid_lifecycle_tap(
        &mut self,
        tap: crate::attach::PidLifecycleTap,
    ) -> Result<(), crate::attach::PidContinuityRefusal> {
        if !self
            ._domain
            .as_ref()
            .is_some_and(|domain| tap.matches_domain(domain))
            || self
                .pid_lifecycle_tap
                .as_ref()
                .is_some_and(|installed| !installed.same_observer(&tap))
        {
            tap.observe_failure();
            if let Some(installed) = &self.pid_lifecycle_tap {
                installed.observe_failure();
            }
            return Err(crate::attach::PidContinuityRefusal::Domain);
        }
        self.pid_lifecycle_tap = Some(tap);
        Ok(())
    }

    pub(crate) fn attach_trace_tap(
        &mut self,
        tap: crate::attach::detailed_identity::ProofTap,
    ) -> Result<(), crate::attach::detailed_identity::TraceProofUnknown> {
        if !self
            ._domain
            .as_ref()
            .is_some_and(|domain| tap.matches_discovery(domain))
        {
            return Err(crate::attach::detailed_identity::TraceProofUnknown::DomainMismatch);
        }
        self.trace_tap = Some(tap);
        Ok(())
    }
    #[cfg(test)]
    pub(crate) fn over_domain(source: S, domain: DiscoveryDomain) -> Self {
        Self {
            source,
            consumed: 0,
            drained_at: None,
            _domain: Some(domain),
            trace_tap: None,
            pid_lifecycle_tap: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn over(source: S) -> Self {
        Self {
            source,
            consumed: 0,
            drained_at: None,
            _domain: None,
            trace_tap: None,
            pid_lifecycle_tap: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn source(&self) -> &S {
        &self.source
    }

    #[cfg(test)]
    pub(crate) fn domain_id(&self) -> u64 {
        self._domain.as_ref().map_or(0, DiscoveryDomain::id)
    }

    /// Records this drain took off the DISCOVERY ring so far, malformed
    /// ones included. Session staging pops via `dequeue`, so staged but
    /// unapplied items are already counted.
    pub(crate) fn consumed(&self) -> u64 {
        self.consumed
    }

    /// The `consumed` value at the last truly-empty read (`None` when
    /// no read has observed the ring empty yet). Overwritten by every
    /// later empty read; a `None` behind a busy head leaves it alone,
    /// as does every read on a domainless drain.
    pub(crate) fn drained_at(&self) -> Option<u64> {
        self.drained_at
    }

    pub(crate) fn dequeue(&mut self) -> Option<DiscoveryItem>
    where
        S: BoundedRecordSource,
    {
        self.dequeue_with_clock(crate::attach::monotonic_ns)
    }

    fn dequeue_with_clock(&mut self, clock: impl FnOnce() -> Option<u64>) -> Option<DiscoveryItem>
    where
        S: BoundedRecordSource,
    {
        let pid_started = self
            .pid_lifecycle_tap
            .as_ref()
            .and_then(|tap| tap.begin_read(clock()));
        let started = self.trace_tap.as_ref().and_then(|tap| tap.read_started());
        let decoded = self
            .source
            .next_record()
            .map(|item| match decode_discovery(&item) {
                Some(record) => DiscoveryItem::Record(record),
                None => DiscoveryItem::Malformed,
            });
        if decoded.is_some() {
            self.consumed = self.consumed.saturating_add(1);
        }
        // One positions read per empty None on a live (domained)
        // drain, shared by the drain stamp and the taps below: a
        // domainless drain stays inert (zero new clock/positions
        // ops), and a tapped drain still reads exactly once. Taps
        // attach only to a matching domain, so the tap arms below
        // keep their observed cursor.
        let empty_positions = if decoded.is_none() && self._domain.is_some() {
            Some(self.source.positions())
        } else {
            None
        };
        if empty_positions
            .as_ref()
            .is_some_and(|positions| positions.producer == positions.consumer)
        {
            self.drained_at = Some(self.consumed);
        }
        // Observe the first raw consumption before any caller can stage or hold it.
        if let Some(tap) = &self.pid_lifecycle_tap {
            match &decoded {
                Some(DiscoveryItem::Record(record)) => tap.observe_record(record),
                Some(DiscoveryItem::Malformed) => tap.observe_malformed(),
                None => {
                    let positions = empty_positions.expect("empty observed cursor");
                    tap.observe_empty(pid_started, positions.producer, positions.consumer);
                }
            }
        }
        if let Some(tap) = &self.trace_tap {
            match &decoded {
                Some(DiscoveryItem::Record(record)) => tap.observe_discovery(record),
                Some(DiscoveryItem::Malformed) => tap.observe_failure(),
                None => {
                    let positions = empty_positions.expect("empty observed cursor");
                    tap.observe_empty(started, positions.producer == positions.consumer);
                }
            }
        }
        decoded
    }

    pub(crate) fn invalidate_pid_lifecycle_terminal(&self) {
        if let Some(tap) = &self.pid_lifecycle_tap {
            tap.invalidate_terminal();
        }
    }
}

/// The DISCOVERY ring's current producer/consumer positions, for reading
/// the Q stop positions after quiescence is proven.
pub(crate) fn discovery_drain_positions<S: BoundedRecordSource>(
    drain: &DiscoveryDrain<S>,
) -> aya::maps::ring_buf::RingBufPositions {
    drain.source.positions()
}

/// The DISCOVERY ring still holds unconsumed bytes. Read after a dequeue
/// came back empty, it means the head is reserved but not committed, and
/// records committed behind it stay invisible: that empty read did not
/// drain the ring. Only the drain advances `consumer` and `producer` only
/// grows, so `consumer == producer` proves the ring was empty at the read.
pub(crate) fn discovery_head_pending<S: BoundedRecordSource>(drain: &DiscoveryDrain<S>) -> bool {
    let positions = drain.source.positions();
    positions.producer != positions.consumer
}

/// Unconsumed DISCOVERY bytes at these positions: what the producer
/// reserved minus what the drain consumed. The lifecycle high-water is
/// the maximum of this sample across a drain.
pub(crate) fn discovery_pending_bytes(positions: aya::maps::ring_buf::RingBufPositions) -> u64 {
    (positions.producer as u64).saturating_sub(positions.consumer as u64)
}

/// Drains one bounded discovery quantum up to the producer `stop`
/// position read at Q, never consuming past it. Same
/// `(post_q_record, backlog)` contract as the EVENTS drain, including the
/// `BoundedDrainError::UngatedWriterBeforeQ` failure on a BUSY record
/// below `stop`.
pub(crate) fn poll_discovery_to_position<S: BoundedRecordSource>(
    drain: &mut DiscoveryDrain<S>,
    stop: usize,
    quantum: Option<usize>,
    mut f: impl FnMut(DiscoveryItem) -> ControlFlow<()>,
) -> Result<(bool, bool)> {
    drain.invalidate_pid_lifecycle_terminal();
    let mut left = quantum;
    loop {
        if left == Some(0) {
            return Ok((false, true));
        }
        // Decode to an owned item first: matching the borrowed item
        // directly keeps the source borrow alive across the match,
        // blocking the post-Reached positions read below.
        let started = drain.trace_tap.as_ref().and_then(|tap| tap.read_started());
        let record: BoundedRecord<DiscoveryItem> = match drain.source.bounded_record(stop) {
            Ok(bounded) => match bounded {
                BoundedRecord::Item(item) => BoundedRecord::Item(match decode_discovery(&item) {
                    Some(record) => DiscoveryItem::Record(record),
                    None => DiscoveryItem::Malformed,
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
            BoundedRecord::Item(item) => {
                if let Some(left) = left.as_mut() {
                    *left -= 1;
                }
                drain.consumed = drain.consumed.saturating_add(1);
                if let Some(tap) = &drain.trace_tap {
                    match &item {
                        DiscoveryItem::Record(record) => tap.observe_discovery(record),
                        DiscoveryItem::Malformed => tap.observe_failure(),
                    }
                }
                if f(item).is_break() {
                    return Ok((false, true));
                }
            }
            BoundedRecord::Reached => {
                let positions = drain.source.positions();
                let post_q_record = positions.producer != stop;
                if let Some(tap) = &drain.trace_tap {
                    tap.observe_empty(
                        started,
                        !post_q_record && positions.producer == positions.consumer,
                    );
                }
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

#[cfg(test)]
mod runtime_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT;

    #[test]
    fn discovery_drain_keeps_original_domain_allocation() {
        let retained = DiscoveryDomain::test_standin(0xf105);
        let original =
            DiscoveryDrain::over_domain(ScriptedRecords::records([], 0), retained.clone());
        assert!(original.same_domain(&retained.clone()));
        let same_id = DiscoveryDomain::test_standin(0xf105);
        assert_eq!(retained.id(), same_id.id());
        assert!(!original.same_domain(&same_id));
        assert!(!DiscoveryDrain::over(ScriptedRecords::records([], 0)).same_domain(&retained));
    }

    #[test]
    fn joint_consumption_cut_keeps_original_cursor_identity() {
        let events = EventsDomain::test_standin(0xb110);
        let mut first =
            EventDrain::over_domain(ScriptedRecords::records([vec![0]], 1), events.clone());
        let second = EventDrain::over_domain(ScriptedRecords::records([], 0), events);
        let before = first.consumption_cut().unwrap();
        let foreign = second.consumption_cut().unwrap();
        assert!(!before.same_boundary(&foreign), "one map is not one cursor");
        assert!(before.is_initial());
        first.poll(Some(1), |_| panic!("malformed bytes"));
        let after = first.consumption_cut().unwrap();
        assert!(!before.same_boundary(&after));
        assert!(
            !after.clean_successor_of(&before),
            "malformed movement is a gap"
        );
        assert!(matches!(
            EventDrain::over(ScriptedRecords::records([], 0)).consumption_cut(),
            Err(EventsCutRefusal::Untracked)
        ));
    }

    #[test]
    fn joint_consumption_cut_refuses_invalid_and_exhausted_snapshots() {
        for (consumer, producer) in [(16, 8), (0, 4097), (1, 8), (0, usize::MAX)] {
            let drain =
                EventDrain::over_test_domain(PendingHeadRecords { consumer, producer }, 0xb111);
            assert!(matches!(
                drain.consumption_cut(),
                Err(EventsCutRefusal::Positions)
            ));
        }
        let mut drain = EventDrain::over_test_domain(ScriptedRecords::records([], 0), 0xb112);
        drain.malformed = u64::MAX;
        assert!(matches!(
            drain.consumption_cut(),
            Err(EventsCutRefusal::Exhausted)
        ));
    }

    fn numbered_call(seq: u64) -> Vec<u8> {
        record_bytes(&EventRecord {
            event: Event {
                event_type: event_type::CALL,
                root_affiliation: 0,
                ts_ns: seq,
                ..Default::default()
            },
            continuity: Default::default(),
        })
    }

    fn staged_script(
        records: Vec<Vec<u8>>,
        bound: usize,
        entry_cap: usize,
        byte_cap: usize,
    ) -> EventDrain<StagedEvents<ScriptedRecords>> {
        EventDrain::over(StagedEvents::with_caps(
            ScriptedRecords::records(records, bound),
            entry_cap,
            byte_cap,
        ))
    }

    fn polled_ts_ns(drain: &mut EventDrain<StagedEvents<ScriptedRecords>>) -> (Vec<u64>, bool) {
        polled_ts_ns_bounded(drain, None)
    }

    fn polled_ts_ns_bounded(
        drain: &mut EventDrain<StagedEvents<ScriptedRecords>>,
        quantum: Option<usize>,
    ) -> (Vec<u64>, bool) {
        let mut seen = Vec::new();
        let backlog = drain.poll(quantum, |event| {
            seen.push(event.ts_ns);
            ControlFlow::Continue(())
        });
        (seen, backlog)
    }

    #[test]
    fn staged_events_preserve_ring_order_exactly_once() {
        let pushed: Vec<Vec<u8>> = (0..64).map(numbered_call).collect();
        let mut drain = staged_script(pushed, 64, 1024, 1024 * 1024);
        let outcome = drain.source_mut().stage(64, None);
        assert_eq!(
            outcome,
            EventsStageOutcome {
                staged: 64,
                saturated: false
            }
        );
        assert_eq!(drain.source_mut().staged_len(), 64);
        assert_eq!(drain.source_mut().inner_mut().remaining(), 0);
        let (seen, backlog) = polled_ts_ns(&mut drain);
        assert!(!backlog);
        assert_eq!(seen, (0..64).collect::<Vec<_>>());
        assert_eq!(drain.source_mut().staged_len(), 0);
        // Nothing is re-readable: a second drain sees nothing new.
        let (seen, backlog) = polled_ts_ns(&mut drain);
        assert!(seen.is_empty());
        assert!(!backlog);
    }

    #[test]
    fn staged_events_entry_cap_stops_with_ring_remainder() {
        let pushed: Vec<Vec<u8>> = (0..10).map(numbered_call).collect();
        let mut drain = staged_script(pushed, 10, 4, 1024 * 1024);
        let outcome = drain.source_mut().stage(100, None);
        assert_eq!(
            outcome,
            EventsStageOutcome {
                staged: 4,
                saturated: true
            }
        );
        assert_eq!(drain.source_mut().staged_len(), 4);
        assert_eq!(drain.source_mut().inner_mut().remaining(), 6);
        // Bounded polls observe the queue boundary: an unbounded poll
        // would keep reading through to the ring once the queue runs dry.
        let (seen, _) = polled_ts_ns_bounded(&mut drain, Some(4));
        assert_eq!(seen, vec![0, 1, 2, 3]);
        let outcome = drain.source_mut().stage(100, None);
        assert_eq!(outcome.staged, 4);
        assert!(outcome.saturated);
        let (seen, _) = polled_ts_ns_bounded(&mut drain, Some(4));
        assert_eq!(seen, vec![4, 5, 6, 7]);
        let outcome = drain.source_mut().stage(100, None);
        assert_eq!(
            outcome,
            EventsStageOutcome {
                staged: 2,
                saturated: false
            }
        );
        let (seen, backlog) = polled_ts_ns(&mut drain);
        assert_eq!(seen, vec![8, 9]);
        assert!(!backlog);
    }

    #[test]
    fn staged_events_byte_cap_bounds_staged_spans() {
        // Scripted ring spans are 8 bytes per record; two records fit in
        // 16 span bytes and the third stops the move.
        let pushed: Vec<Vec<u8>> = (0..10).map(numbered_call).collect();
        let mut drain = staged_script(pushed, 10, 1024, 16);
        let outcome = drain.source_mut().stage(100, None);
        assert_eq!(
            outcome,
            EventsStageOutcome {
                staged: 2,
                saturated: true
            }
        );
        assert_eq!(drain.source_mut().inner_mut().remaining(), 8);
        let (seen, _) = polled_ts_ns_bounded(&mut drain, Some(2));
        assert_eq!(seen, vec![0, 1]);
    }

    #[test]
    fn staged_events_cuts_chain_across_staging() {
        let pushed: Vec<Vec<u8>> = (0..6).map(numbered_call).collect();
        let mut drain = EventDrain::over_test_domain(
            StagedEvents::with_caps(ScriptedRecords::records(pushed, 6), 1024, 1024 * 1024),
            0xe5a6,
        );
        let cut0 = drain.consumption_cut().unwrap();
        assert!(cut0.is_initial());
        drain.source_mut().stage(3, None);
        assert_eq!(drain.source_mut().staged_len(), 3);
        // Staging moves bytes, not the logical consumer: the cut is
        // unchanged while nothing was consumed.
        let positions = drain.source.positions();
        assert_eq!(positions.consumer, 0);
        let cut1 = drain.consumption_cut().unwrap();
        assert!(cut1.same_boundary(&cut0));
        let (seen, _) = polled_ts_ns_bounded(&mut drain, Some(1));
        assert_eq!(seen, vec![0]);
        let cut2 = drain.consumption_cut().unwrap();
        assert!(!cut2.same_boundary(&cut1));
        assert!(cut2.clean_successor_of(&cut1));
        drain.source_mut().stage(3, None);
        let cut3 = drain.consumption_cut().unwrap();
        assert!(cut3.same_boundary(&cut2));
        let (seen, backlog) = polled_ts_ns(&mut drain);
        assert_eq!(seen, vec![1, 2, 3, 4, 5]);
        assert!(!backlog);
        let cut4 = drain.consumption_cut().unwrap();
        assert!(cut4.clean_successor_of(&cut3));
        assert!(cut4.is_drained());
    }

    #[test]
    fn staged_events_stop_bounds_staging() {
        // Six scripted records end at byte offset 48; the stop bounds
        // the move there without tripping saturation.
        let pushed: Vec<Vec<u8>> = (0..6).map(numbered_call).collect();
        let mut drain = staged_script(pushed, 6, 1024, 1024 * 1024);
        let outcome = drain.source_mut().stage(100, Some(48));
        assert_eq!(
            outcome,
            EventsStageOutcome {
                staged: 6,
                saturated: false
            }
        );
        assert_eq!(drain.source_mut().inner_mut().remaining(), 0);
        let (post_q, backlog) =
            poll_events_to_position(&mut drain, 48, None, |_| ControlFlow::Continue(())).unwrap();
        assert!(!post_q);
        assert!(!backlog);
        // Two records committed after the stop read as post-Q, exactly
        // as on the bare ring.
        drain
            .source_mut()
            .inner_mut()
            .push_record(numbered_call(10));
        drain
            .source_mut()
            .inner_mut()
            .push_record(numbered_call(11));
        let (post_q, backlog) =
            poll_events_to_position(&mut drain, 48, None, |_| ControlFlow::Continue(())).unwrap();
        assert!(post_q);
        assert!(!backlog);
    }

    #[test]
    fn staged_events_stop_leaves_beyond_stop_bytes_unstaged() {
        // Ten records with a stop after the sixth: six stage, four stay
        // on the ring, and the bounded read reports them post-Q.
        let pushed: Vec<Vec<u8>> = (0..10).map(numbered_call).collect();
        let mut drain = staged_script(pushed, 10, 1024, 1024 * 1024);
        let outcome = drain.source_mut().stage(100, Some(48));
        assert_eq!(
            outcome,
            EventsStageOutcome {
                staged: 6,
                saturated: false
            }
        );
        assert_eq!(drain.source_mut().inner_mut().remaining(), 4);
        let mut seen = Vec::new();
        let (post_q, backlog) = poll_events_to_position(&mut drain, 48, None, |event| {
            seen.push(event.ts_ns);
            ControlFlow::Continue(())
        })
        .unwrap();
        assert_eq!(seen, vec![0, 1, 2, 3, 4, 5]);
        assert!(post_q);
        assert!(!backlog);
    }

    #[test]
    fn staged_events_surface_kernel_discards_at_consume_time() {
        let mut script = ScriptedRecords::records([numbered_call(0)], 3);
        script.push_discard();
        script.push_record(numbered_call(1));
        let mut drain = EventDrain::over(StagedEvents::with_caps(script, 1024, 1024 * 1024));
        assert_eq!(drain.discarded(), 0);
        let outcome = drain.source_mut().stage(10, None);
        assert_eq!(outcome.staged, 3);
        assert!(!outcome.saturated);
        // The discard crossed into the queue but surfaces only when its
        // position is consumed, preserving poll-time loss accounting.
        assert_eq!(drain.discarded(), 0);
        let (seen, backlog) = polled_ts_ns(&mut drain);
        assert_eq!(seen, vec![0, 1]);
        assert!(!backlog);
        assert_eq!(drain.discarded(), 1);
    }

    /// Runs one root-tail reduction to its end on any drain, returning
    /// the outcome and the reduced timestamps. Shared by the bare-ring
    /// oracle and its staging-queue twin.
    fn root_tail_to_end<S: BoundedRecordSource>(
        drain: &mut EventDrain<S>,
        domain: EventsDomain,
    ) -> (Result<RootTailProgress, String>, Vec<u64>) {
        let mut tail = OwnedRootTail::new(
            crate::run::OriginalRootExit::test_reaped(domain),
            std::time::Instant::now() + std::time::Duration::from_secs(1),
        );
        drain.begin_root_tail(&mut tail).unwrap();
        let mut seen = Vec::new();
        let progress = drain
            .poll_root_tail(&mut tail, LIVE_POLL_QUANTUM, |event| {
                seen.push(event.ts_ns);
                Ok(())
            })
            .map_err(|error| format!("{error:#}"));
        (progress, seen)
    }

    /// One unbounded terminal poll plus its completion verdict: the seen
    /// timestamps, backlog flag, head-pending flag, discarded total, and
    /// whether the consumer reached the producer.
    fn terminal_tuple<S: BoundedRecordSource>(
        drain: &mut EventDrain<S>,
    ) -> (Vec<u64>, bool, bool, u64, bool) {
        let mut seen = Vec::new();
        let backlog = drain.poll(None, |event| {
            seen.push(event.ts_ns);
            ControlFlow::Continue(())
        });
        let positions = drain.source.positions();
        let drained = positions.consumer == positions.producer;
        (
            seen,
            backlog,
            events_head_pending(drain),
            drain.discarded(),
            drained,
        )
    }

    /// One bounded drain to `stop`: the seen timestamps, post-Q and
    /// backlog flags, the resulting consumer, and the discarded total.
    fn bounded_to_stop<S: BoundedRecordSource>(
        drain: &mut EventDrain<S>,
        stop: usize,
    ) -> (Vec<u64>, bool, bool, usize, u64) {
        let mut seen = Vec::new();
        let (post_q, backlog) = poll_events_to_position(drain, stop, None, |event| {
            seen.push(event.ts_ns);
            ControlFlow::Continue(())
        })
        .unwrap();
        (
            seen,
            post_q,
            backlog,
            drain.source.consumer(),
            drain.discarded(),
        )
    }

    /// One scripted call followed by a trailing kernel discard: Aya's
    /// reader skips the discard and returns no record, after moving its
    /// cursor past it. Every twin below drives this shape.
    fn trailing_discard_script(extra_bound: usize) -> ScriptedRecords {
        let mut script = ScriptedRecords::records([numbered_call(0)], 2 + extra_bound);
        script.push_discard();
        script
    }

    #[test]
    fn staged_trailing_discard_root_tail_reaches_like_bare() {
        let mut bare = EventDrain::over_domain(
            trailing_discard_script(0),
            EventsDomain::test_standin(0xd1ca),
        );
        let (bare_progress, bare_seen) =
            root_tail_to_end(&mut bare, EventsDomain::test_standin(0xd1ca));
        assert_eq!(bare_progress, Ok(RootTailProgress::Reached));
        assert_eq!(bare_seen, vec![0]);
        assert_eq!(bare.discarded(), 1);

        let mut queued = EventDrain::over_domain(
            StagedEvents::with_caps(trailing_discard_script(0), 1024, 1024 * 1024),
            EventsDomain::test_standin(0xd1ca),
        );
        let (queued_progress, queued_seen) =
            root_tail_to_end(&mut queued, EventsDomain::test_standin(0xd1ca));
        assert_eq!(queued_progress, bare_progress);
        assert_eq!(queued_seen, bare_seen);
        assert_eq!(queued.discarded(), bare.discarded());
    }

    #[test]
    fn staged_trailing_discard_terminal_poll_matches_bare() {
        let mut bare = EventDrain::over(trailing_discard_script(0));
        let bare_tuple = terminal_tuple(&mut bare);
        assert_eq!(bare_tuple, (vec![0], false, false, 1, true));
        let mut queued = EventDrain::over(StagedEvents::with_caps(
            trailing_discard_script(0),
            1024,
            1024 * 1024,
        ));
        assert_eq!(terminal_tuple(&mut queued), bare_tuple);
    }

    #[test]
    fn staged_trailing_discard_bounded_drain_direct_matches_bare() {
        let mut bare = EventDrain::over(trailing_discard_script(0));
        let bare_outcome = bounded_to_stop(&mut bare, 16);
        assert_eq!(bare_outcome, (vec![0], false, false, 16, 1));
        let mut queued = EventDrain::over(StagedEvents::with_caps(
            trailing_discard_script(0),
            1024,
            1024 * 1024,
        ));
        assert_eq!(bounded_to_stop(&mut queued, 16), bare_outcome);
    }

    #[test]
    fn staged_trailing_discard_bounded_drain_after_staging_matches_bare() {
        let mut bare = EventDrain::over(trailing_discard_script(0));
        let bare_outcome = bounded_to_stop(&mut bare, 16);
        assert_eq!(bare_outcome, (vec![0], false, false, 16, 1));
        let mut queued = EventDrain::over(StagedEvents::with_caps(
            trailing_discard_script(0),
            1024,
            1024 * 1024,
        ));
        let outcome = queued.source_mut().stage(100, Some(16));
        assert_eq!(
            outcome,
            EventsStageOutcome {
                staged: 2,
                saturated: false
            }
        );
        assert_eq!(queued.source_mut().inner_mut().remaining(), 0);
        assert_eq!(bounded_to_stop(&mut queued, 16), bare_outcome);
    }

    #[test]
    fn staged_trailing_discard_live_then_more_records_matches_bare() {
        let mut bare = EventDrain::over(trailing_discard_script(1));
        let bare_first = terminal_tuple(&mut bare);
        assert_eq!(bare_first, (vec![0], false, false, 1, true));
        bare.source_mut().push_record(numbered_call(1));
        let bare_second = terminal_tuple(&mut bare);
        assert_eq!(bare_second, (vec![1], false, false, 1, true));

        let mut queued = EventDrain::over(StagedEvents::with_caps(
            trailing_discard_script(1),
            1024,
            1024 * 1024,
        ));
        queued.source_mut().stage(10, None);
        assert_eq!(terminal_tuple(&mut queued), bare_first);
        queued
            .source_mut()
            .inner_mut()
            .push_record(numbered_call(1));
        queued.source_mut().stage(10, None);
        assert_eq!(terminal_tuple(&mut queued), bare_second);
    }

    #[test]
    fn staged_stop_never_pulls_past_q_with_trailing_discard() {
        // A post-Q record already sits on the ring past the discard that
        // ends at the stop: staging must leave it there, and the bounded
        // read must still flag it post-Q.
        fn script() -> ScriptedRecords {
            let mut script = ScriptedRecords::records([numbered_call(0)], 3);
            script.push_discard();
            script.push_record(numbered_call(1));
            script
        }
        let mut bare = EventDrain::over(script());
        let bare_outcome = bounded_to_stop(&mut bare, 16);
        assert_eq!(bare_outcome, (vec![0], true, false, 16, 1));
        assert_eq!(bare.source_mut().remaining(), 1);

        let mut queued = EventDrain::over(StagedEvents::with_caps(script(), 1024, 1024 * 1024));
        let outcome = queued.source_mut().stage(100, Some(16));
        assert_eq!(
            outcome,
            EventsStageOutcome {
                staged: 2,
                saturated: false
            }
        );
        assert_eq!(queued.source_mut().inner_mut().remaining(), 1);
        assert_eq!(bounded_to_stop(&mut queued, 16), bare_outcome);
        assert_eq!(queued.source_mut().inner_mut().remaining(), 1);
    }

    #[test]
    fn staged_stop_below_staged_span_refuses_split_record() {
        // Ring [call, discard, call] staged with no stop, then read up
        // to 16: the stop sits below the staged span, so the queue
        // refuses loudly instead of stopping early at 8 like before.
        let make_script = || {
            let mut script = ScriptedRecords::records([numbered_call(0)], 3);
            script.push_discard();
            script.push_record(numbered_call(1));
            script
        };
        let mut queued =
            EventDrain::over(StagedEvents::with_caps(make_script(), 1024, 1024 * 1024));
        queued.source_mut().stage(100, None);
        let consumer = queued.source.consumer();
        let staged = queued.source_mut().staged_len();
        let discarded = queued.discarded();
        assert!(queued.source_mut().bounded_record(16).is_err());
        // The refusal changed nothing: the queue still holds the
        // staged span and the loss count is untouched.
        assert_eq!(queued.source.consumer(), consumer);
        assert_eq!(queued.source_mut().staged_len(), staged);
        assert_eq!(queued.discarded(), discarded);
        // A stop at the staged span reads exactly like the bare ring.
        let mut bare = EventDrain::over(make_script());
        assert_eq!(
            bounded_to_stop(&mut queued, 24),
            bounded_to_stop(&mut bare, 24)
        );
    }

    #[test]
    fn staged_stop_below_staged_span_refuses_trailing_discards() {
        // Ring [call, discard, discard] staged with no stop, then read
        // up to 16: the stop sits below the staged span, so the queue
        // refuses loudly instead of overshooting to 24 like before.
        let make_script = || {
            let mut script = ScriptedRecords::records([numbered_call(0)], 3);
            script.push_discard();
            script.push_discard();
            script
        };
        let mut queued =
            EventDrain::over(StagedEvents::with_caps(make_script(), 1024, 1024 * 1024));
        queued.source_mut().stage(100, None);
        let consumer = queued.source.consumer();
        let staged = queued.source_mut().staged_len();
        let discarded = queued.discarded();
        assert!(queued.source_mut().bounded_record(16).is_err());
        // The refusal changed nothing: the queue still holds the
        // staged span and the loss count is untouched.
        assert_eq!(queued.source.consumer(), consumer);
        assert_eq!(queued.source_mut().staged_len(), staged);
        assert_eq!(queued.discarded(), discarded);
        // A stop at the staged span reads exactly like the bare ring.
        let mut bare = EventDrain::over(make_script());
        assert_eq!(
            bounded_to_stop(&mut queued, 24),
            bounded_to_stop(&mut bare, 24)
        );
    }

    /// Aya's skip-then-refuse shape: the reader skips one kernel
    /// discard (cursor and loss count move) and then refuses the
    /// record (`RecordCrossesBoundary`).
    struct SkipThenRefuseRecords {
        consumer: usize,
        discarded: u64,
    }

    impl RecordSource for SkipThenRefuseRecords {
        fn next_record(&mut self) -> Option<impl Deref<Target = [u8]> + '_> {
            None::<Vec<u8>>
        }
        fn discarded(&self) -> u64 {
            self.discarded
        }
    }

    impl BoundedRecordSource for SkipThenRefuseRecords {
        fn positions(&self) -> aya::maps::ring_buf::RingBufPositions {
            aya::maps::ring_buf::RingBufPositions {
                consumer: self.consumer,
                producer: self.consumer,
                capacity: 4096,
            }
        }
        fn consumer(&self) -> usize {
            self.consumer
        }
        fn bounded_record(
            &mut self,
            _stop: usize,
        ) -> Result<BoundedRecord<impl Deref<Target = [u8]> + '_>> {
            self.consumer += 8;
            self.discarded += 1;
            Err::<BoundedRecord<Vec<u8>>, _>(anyhow::anyhow!("record crosses the stop boundary"))
        }
    }

    #[test]
    fn staged_inner_refusal_resyncs_cursor_and_loss() {
        // The queue is empty, so the read goes straight to the inner
        // source; it skips one discard and then refuses. The refusal
        // propagates, and the cursor and the loss count resync exactly
        // as a served read does.
        let mut drain = EventDrain::over(StagedEvents::with_caps(
            SkipThenRefuseRecords {
                consumer: 0,
                discarded: 0,
            },
            1024,
            1024 * 1024,
        ));
        assert!(drain.source_mut().bounded_record(16).is_err());
        assert_eq!(drain.source.consumer(), 8);
        assert_eq!(drain.source.positions().consumer, 8);
        assert_eq!(drain.discarded(), 1);
    }

    #[test]
    fn staged_events_count_malformed_at_decode() {
        let pushed = vec![vec![0u8; 10], numbered_call(7)];
        let mut drain = staged_script(pushed, 2, 1024, 1024 * 1024);
        // Raw bytes stage without decoding; the short record counts
        // malformed only when a consumer decodes it.
        let outcome = drain.source_mut().stage(10, None);
        assert_eq!(outcome.staged, 2);
        assert_eq!(drain.malformed(), 0);
        let (seen, backlog) = polled_ts_ns(&mut drain);
        assert_eq!(seen, vec![7]);
        assert!(!backlog);
        assert_eq!(drain.malformed(), 1);
    }

    #[test]
    fn unstaged_composite_matches_bare_ring() {
        let pushed: Vec<Vec<u8>> = (0..16).map(numbered_call).collect();
        let mut bare = EventDrain::over(ScriptedRecords::records(pushed.clone(), 16));
        let mut staged = staged_script(pushed, 16, 1024, 1024 * 1024);
        let mut bare_seen = Vec::new();
        let bare_backlog = bare.poll(None, |event| {
            bare_seen.push(event.ts_ns);
            ControlFlow::Continue(())
        });
        let (staged_seen, staged_backlog) = polled_ts_ns(&mut staged);
        assert_eq!((staged_seen, staged_backlog), (bare_seen, bare_backlog));
        assert_eq!(staged.malformed(), bare.malformed());
        assert_eq!(staged.discarded(), bare.discarded());
    }

    #[test]
    fn events_stage_bounds_derive_from_existing_pools() {
        assert_eq!(EVENTS_STAGE_ENTRIES, 131_072);
        assert_eq!(EVENTS_STAGE_ENTRIES, 32 * LIVE_POLL_QUANTUM);
        assert_eq!(EVENTS_STAGE_BYTES, 48 * 1024 * 1024);
        assert!(EVENTS_STAGE_BYTES >= p11scope_ebpf_common::JOINT_RING_BYTES as usize);
    }

    #[test]
    fn object_producer_decoded_envelope_carries_validated_tail() {
        use p11scope_ebpf_common::object_wire::{
            OBJECT_ACTION_CREATE, OBJECT_CALL_BYTES, OBJECT_CALL_VERSION, OBJECT_LAYOUT_LP64,
            OBJECT_TAIL_BYTES, publish_object_descriptors,
        };
        let table = publish_object_descriptors();
        let base_record = |kind: u32, root_affiliation: u64| EventRecord {
            event: Event {
                event_type: kind,
                root_affiliation,
                ..Default::default()
            },
            continuity: Default::default(),
        };
        fn put(buf: &mut [u8], offset: usize, bytes: &[u8]) {
            buf[offset..offset + bytes.len()].copy_from_slice(bytes);
        }
        // Valid Create tail, encoded byte by byte: version 1, 240 bytes,
        // index 21 (C_CreateObject), LP64, one value result.
        let mut tail = [0u8; OBJECT_TAIL_BYTES];
        put(&mut tail, 0, &OBJECT_CALL_VERSION.to_le_bytes());
        put(&mut tail, 2, &OBJECT_CALL_BYTES.to_le_bytes());
        put(&mut tail, 4, &21u32.to_le_bytes());
        tail[12] = OBJECT_LAYOUT_LP64;
        tail[13] = OBJECT_ACTION_CREATE;
        put(&mut tail, 32, &0x1234u64.to_le_bytes());
        tail[114] = 1;

        // Ordinary form: CALL and lifecycle decode without a tail.
        let call = record_bytes(&base_record(event_type::CALL, 0));
        let decoded = decode_object_record(&call, &table).expect("ordinary CALL decodes");
        assert_eq!(decoded.base.event.event_type, event_type::CALL);
        assert!(decoded.object.is_none());
        let fork = record_bytes(&base_record(event_type::FORK, 1));
        let decoded = decode_object_record(&fork, &table).expect("lifecycle decodes");
        assert!(decoded.object.is_none());
        assert!(
            decode_object_record(&record_bytes(&base_record(event_type::CALL, 2)), &table)
                .is_none()
        );
        assert!(decode_object_record(&[0u8; 367], &table).is_none());
        assert!(decode_object_record(&[0u8; 369], &table).is_none());

        // Extended form is CALL-only and returns the exact tail.
        let mut extended = record_bytes(&base_record(event_type::CALL, 0));
        extended.extend_from_slice(&tail);
        let decoded = decode_object_record(&extended, &table).expect("extended CALL decodes");
        assert_eq!(decoded.base.event.event_type, event_type::CALL);
        let object = decoded.object.expect("validated tail rides along");
        assert_eq!(object.tail_bytes(), &tail);
        assert_eq!(object.descriptor_index(), 21);
        assert_eq!(object.action(), OBJECT_ACTION_CREATE);
        assert_eq!(object.layout(), OBJECT_LAYOUT_LP64);

        let mut forked = record_bytes(&base_record(event_type::FORK, 0));
        forked.extend_from_slice(&tail);
        assert!(decode_object_record(&forked, &table).is_none());
        let mut zeroed = record_bytes(&base_record(event_type::CALL, 0));
        zeroed.extend_from_slice(&[0u8; OBJECT_TAIL_BYTES]);
        assert!(decode_object_record(&zeroed, &table).is_none());
        let mut unaffiliated = record_bytes(&base_record(event_type::CALL, 2));
        unaffiliated.extend_from_slice(&tail);
        assert!(decode_object_record(&unaffiliated, &table).is_none());
        assert!(decode_object_record(&[0u8; 607], &table).is_none());
        assert!(decode_object_record(&[0u8; 609], &table).is_none());

        // Production decoding stays 368-only until the transport handoff.
        assert!(decode_record(&extended).is_none());
        assert!(decode(&extended).is_none());
    }

    fn ordinary_object_transport_record(slot: u32) -> Vec<u8> {
        let mut bytes = event_bytes(&Event {
            event_type: event_type::CALL,
            slot,
            rv: 7,
            duration_ns: 91,
            ..Default::default()
        });
        let mut tail = [0u8; 240];
        tail[..2].copy_from_slice(&1u16.to_le_bytes());
        tail[2..4].copy_from_slice(&240u16.to_le_bytes());
        tail[4..8].copy_from_slice(&21u32.to_le_bytes());
        tail[12] = 1; // LP64
        tail[13] = 1; // C_CreateObject
        tail[32..40].copy_from_slice(&0x1234u64.to_le_bytes());
        tail[114] = 1; // result handle VALUE
        bytes.extend_from_slice(&tail);
        bytes
    }

    #[test]
    fn refused_object_base_output_keeps_one_exact_ordinary_record() {
        use p11scope_ebpf_common::object_flow::{
            RefusedBaseOutcome, continuity_joins, preserve_refused_base,
        };
        use p11scope_ebpf_common::{InstanceContinuity, InstanceStamp, instance};
        use std::cell::Cell;
        let rows = p11scope_ebpf_common::object_wire::publish_object_descriptors();
        let stamp = InstanceStamp {
            epoch: 7,
            global: 9,
            fault: 11,
            file_slot_plus1: 3,
            flags: instance::STAMP_VALID,
        };
        let mut straddled = stamp;
        straddled.epoch += 1;
        let mut faulted = stamp;
        faulted.flags |= instance::STAMP_LOCAL_FAULT;
        for (entry_stamp, return_stamp) in [
            (InstanceStamp::default(), stamp),
            (stamp, straddled),
            (faulted, faulted),
        ] {
            let base = EventRecord {
                event: Event {
                    event_type: event_type::CALL,
                    slot: 12,
                    ts_ns: 800,
                    duration_ns: 91,
                    rv: 7,
                    ..Default::default()
                },
                continuity: InstanceContinuity {
                    entry_ip: 0x1234,
                    entry_stamp,
                    return_stamp,
                },
            };
            assert!(!continuity_joins(&base.continuity));
            let original_prefix = record_bytes(&base);
            for (retired, output_ok, expected) in [
                (true, true, RefusedBaseOutcome::Emitted),
                (true, false, RefusedBaseOutcome::OutputFailed),
                (false, true, RefusedBaseOutcome::RetirementFailed),
                (false, false, RefusedBaseOutcome::RetirementFailed),
            ] {
                let stage = Cell::new(0);
                let mut delivered = Vec::new();
                let outcome = preserve_refused_base(
                    || {
                        assert_eq!(stage.replace(1), 0);
                        retired
                    },
                    || assert_eq!(stage.replace(2), 1),
                    || {
                        assert_eq!(stage.replace(3), 2);
                        if output_ok {
                            // Aya output copies the exact borrowed EventRecord,
                            // never the uninitialized 240-byte object suffix.
                            delivered.push(record_bytes(&base));
                        }
                        output_ok
                    },
                );
                assert_eq!(outcome, expected);
                assert_eq!(stage.get(), if retired { 3 } else { 2 });
                assert_eq!(delivered.len(), usize::from(retired && output_ok));
                for bytes in delivered {
                    assert_eq!(bytes.len(), 368);
                    assert_eq!(bytes, original_prefix);
                    let decoded = decode_object_record(&bytes, &rows).unwrap();
                    assert_eq!(record_bytes(&decoded.base), original_prefix);
                    assert!(!continuity_joins(&decoded.base.continuity));
                    assert!(decoded.object.is_none());
                    assert!(decoded.joint_resource.is_none());
                }
            }
            let mut unfilled_object = original_prefix;
            unfilled_object.extend_from_slice(&[0u8; OBJECT_TAIL_BYTES]);
            assert_eq!(unfilled_object.len(), 608);
            assert!(decode_object_record(&unfilled_object, &rows).is_none());
        }
        // Healthy extended transport still carries a validated tail once;
        // preserving refused bases never changes the atomic 608-byte decoder.
        let mut healthy = ordinary_object_transport_record(12);
        let healthy_base = EventRecord {
            event: Event {
                event_type: event_type::CALL,
                slot: 12,
                ..Default::default()
            },
            continuity: InstanceContinuity {
                entry_ip: 0x1234,
                entry_stamp: stamp,
                return_stamp: stamp,
            },
        };
        healthy[..368].copy_from_slice(&record_bytes(&healthy_base));
        let decoded = decode_object_record(&healthy, &rows).unwrap();
        assert!(continuity_joins(&decoded.base.continuity));
        assert!(decoded.object.is_some());
        assert!(decoded.joint_resource.is_none());
        assert_eq!(healthy.len(), 608);
    }

    // A drift back to the strict 368-byte decoder loses the first call;
    // accepting only a valid prefix of the 608-byte envelope admits slot 99.
    fn check_ordinary_object_transport_route(route: u8) {
        let good = ordinary_object_transport_record(12);
        let mut malformed_tail = ordinary_object_transport_record(99);
        malformed_tail[368] = 2; // unsupported tail version
        let ordinary = event_bytes(&Event {
            event_type: event_type::CALL,
            slot: 13,
            rv: 7,
            duration_ns: 91,
            ..Default::default()
        });
        let domain = EventsDomain::test_standin(811);
        let mut drain = EventDrain::over_domain(
            ScriptedRecords::records([good, malformed_tail, ordinary], 3),
            domain.clone(),
        );
        let command = if route.is_multiple_of(2) {
            "profile"
        } else {
            "trace"
        };
        let policy = crate::attach::CapturePolicy::from_cli(command, false, false).unwrap();
        drain.object_transport = crate::attach::object_transport_rows_with(policy, None, || {
            Ok(Arc::new(
                p11scope_ebpf_common::object_wire::publish_object_descriptors(),
            ))
        })
        .unwrap();
        let mut seen = Vec::new();
        let mut observe = |event: Event| {
            seen.push((event.slot, event.rv, event.duration_ns));
            ControlFlow::Continue(())
        };
        match route {
            0 => assert!(!drain.poll(Some(4), &mut observe)),
            1 => assert!(!drain.poll_records(Some(4), |record| observe(record.event))),
            2 => assert_eq!(
                poll_events_to_position(&mut drain, 24, Some(4), &mut observe).unwrap(),
                (false, false)
            ),
            3 => assert_eq!(
                poll_records_to_position(&mut drain, 24, Some(4), |record| observe(record.event))
                    .unwrap(),
                (false, false)
            ),
            4 => {
                let mut tail = OwnedRootTail::new(
                    crate::run::OriginalRootExit::test_reaped(domain),
                    Instant::now() + Duration::from_secs(1),
                );
                drain.begin_root_tail(&mut tail).unwrap();
                assert_eq!(
                    drain
                        .poll_root_tail(&mut tail, 4, |event| {
                            let _ = observe(event);
                            Ok(())
                        })
                        .unwrap(),
                    RootTailProgress::Reached
                );
                tail.complete().unwrap();
            }
            _ => unreachable!(),
        }
        assert_eq!(seen, [(12, 7, 91), (13, 7, 91)], "route {route}");
        assert_eq!(drain.malformed(), 1, "route {route}");
        assert_eq!(drain.take_malformed_delta(), 1);
        assert_eq!(drain.take_malformed_delta(), 0);
        assert_eq!(drain.source.consumer(), 24);
    }

    #[test]
    fn ordinary_object_transport_live_poll_preserves_call() {
        check_ordinary_object_transport_route(0);
    }

    #[test]
    fn ordinary_object_transport_record_poll_preserves_call() {
        check_ordinary_object_transport_route(1);
    }

    #[test]
    fn ordinary_object_transport_terminal_poll_preserves_call() {
        check_ordinary_object_transport_route(2);
    }

    #[test]
    fn ordinary_object_transport_terminal_record_poll_preserves_call() {
        check_ordinary_object_transport_route(3);
    }

    #[test]
    fn ordinary_object_transport_root_tail_preserves_call() {
        check_ordinary_object_transport_route(4);
    }

    #[test]
    fn ordinary_object_transport_without_capability_stays_strict() {
        let extended = ordinary_object_transport_record(12);
        let ordinary = event_bytes(&Event {
            slot: 13,
            ..Default::default()
        });
        let mut drain = EventDrain::over(ScriptedRecords::records([extended, ordinary], 2));
        let mut slots = Vec::new();
        assert!(!drain.poll(Some(3), |event| {
            slots.push(event.slot);
            ControlFlow::Continue(())
        }));
        assert_eq!(slots, [13]);
        assert_eq!(drain.malformed(), 1);
    }

    #[test]
    fn poll_records_to_position_delivers_whole_records_to_q() {
        use p11scope_ebpf_common::{InstanceContinuity, InstanceStamp};
        let record = |slot: u32, entry_ip: u64| EventRecord {
            event: Event {
                slot,
                ..Default::default()
            },
            continuity: InstanceContinuity {
                entry_ip,
                entry_stamp: InstanceStamp {
                    epoch: 9,
                    ..Default::default()
                },
                return_stamp: InstanceStamp::default(),
            },
        };
        let bytes = [record(3, 0x1111), record(4, 0x2222)]
            .into_iter()
            .map(|record| record_bytes(&record));
        let mut drain = EventDrain::over_test_domain(ScriptedRecords::records(bytes, 8), 7);
        // The Q stop stands after both records (8 bytes each in the
        // scripted positions); a quantum of one drains in two calls.
        let mut seen = Vec::new();
        let (post_q, backlog) = poll_records_to_position(&mut drain, 16, Some(1), |record| {
            seen.push((record.event.slot, record.continuity.entry_ip));
            ControlFlow::Continue(())
        })
        .unwrap();
        assert_eq!((post_q, backlog), (false, true));
        let (post_q, backlog) = poll_records_to_position(&mut drain, 16, Some(8), |record| {
            seen.push((record.event.slot, record.continuity.entry_ip));
            ControlFlow::Continue(())
        })
        .unwrap();
        assert_eq!((post_q, backlog), (false, false));
        assert_eq!(seen, vec![(3, 0x1111), (4, 0x2222)]);
        // A third record past Q is the post-Q signature at Reached:
        // reported, never silently consumed.
        let bytes = [record(3, 0x1111), record(4, 0x2222), record(5, 0x3333)]
            .into_iter()
            .map(|record| record_bytes(&record));
        let mut drain = EventDrain::over_test_domain(ScriptedRecords::records(bytes, 8), 7);
        let mut seen = 0;
        let (post_q, backlog) = poll_records_to_position(&mut drain, 16, Some(8), |_| {
            seen += 1;
            ControlFlow::Continue(())
        })
        .unwrap();
        assert_eq!((post_q, backlog), (true, false));
        assert_eq!(seen, 2);
        // Malformed bytes count without yielding a record.
        let mut drain =
            EventDrain::over_test_domain(ScriptedRecords::records([vec![7u8; 3]], 8), 7);
        let (post_q, backlog) =
            poll_records_to_position(&mut drain, 8, Some(8), |_| ControlFlow::Continue(()))
                .unwrap();
        assert_eq!((post_q, backlog), (false, false));
        assert_eq!(drain.malformed(), 1);
    }

    #[test]
    fn pending_bytes_is_producer_minus_consumer() {
        let positions = |producer: usize, consumer: usize| aya::maps::ring_buf::RingBufPositions {
            producer,
            consumer,
            capacity: 65_536,
        };
        assert_eq!(discovery_pending_bytes(positions(100, 100)), 0);
        assert_eq!(discovery_pending_bytes(positions(1_000, 100)), 900);
        assert_eq!(discovery_pending_bytes(positions(100, 1_000)), 0);
    }

    #[test]
    fn domain_boundary_retention_survives_session_and_temporary_drains() {
        const TEST: &str =
            "events::tests::domain_boundary_retention_survives_session_and_temporary_drains";
        if !crate::test_support::isolation::enter(TEST, "events-retention") {
            return;
        }
        // A real owned file descriptor tests lifetime only, NOT BPF map identity.
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;
        let (owner, mut peer) = UnixStream::pair().unwrap();
        peer.set_nonblocking(true).unwrap();
        let domain = EventsDomain::test_with_fd(7, owner.into());
        let weak = Arc::downgrade(&domain.0);
        let tracker = crate::process::Tracker::for_producer(domain.clone(), 16);
        let plan = crate::plan::AttachPlan::from_slots(vec![]);
        let state = crate::semantics::State::for_capture(
            &plan,
            crate::attach::CapturePolicy::Allowlisted,
            domain.clone(),
        );
        for _ in 0..2 {
            let drain = EventDrain::over_domain(ScriptedRecords::events([], 0), domain.clone());
            assert_eq!(drain.domain_id(), 7);
            assert!(Arc::ptr_eq(&domain.0, &drain.domain.as_ref().unwrap().0));
        }
        drop(domain);
        assert!(weak.upgrade().is_some());
        drop(tracker);
        assert!(
            weak.upgrade().is_some(),
            "State retains the map after Tracker and Session"
        );
        let written = peer.write(&[1]);
        assert!(written.is_ok(), "retained socket write: {written:?}");
        drop(state);
        assert!(weak.upgrade().is_none());
        // Closing the last descriptor is visible at its actual peer.
        let result = peer.read(&mut [0; 1]);
        assert!(
            matches!(result, Ok(0))
                || result.is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionReset)
        );

        let domain = EventsDomain::test_standin(8);
        let weak = Arc::downgrade(&domain.0);
        let tracker = crate::process::Tracker::for_producer(domain.clone(), 16);
        drop(domain);
        assert!(
            weak.upgrade().is_some(),
            "Tracker independently retains the map"
        );
        drop(tracker);
        assert!(weak.upgrade().is_none());
    }

    #[test]
    fn domain_boundary_decoder_accepts_only_event368_and_affiliations_zero_one() {
        for tag in [0, 1, 2, u64::MAX] {
            let event = Event {
                root_affiliation: tag,
                ..sample_event()
            };
            let bytes = event_bytes(&event);
            assert_eq!(bytes.len(), 368);
            assert_eq!(decode(&bytes).is_some(), tag <= 1);
            assert!(decode(&bytes[..360]).is_none());
        }
    }

    fn sample_event() -> Event {
        Event {
            ts_ns: 1,
            duration_ns: 2,
            pid_tgid: 3,
            cgroup_id: 4,
            session: 5,
            mechanism: 6,
            rv: 7,
            p0: 0,
            p1: 0,
            p2: 0,
            slot: 8,
            user_type: 10,
            shape: 0,
            attr_types: [0; 8],
            attr_count: 0,
            attr_total: 0,
            attr_bools: 0,
            attr_bools_seen: 0,
            ..Event::default()
        }
    }

    fn to_bytes(ev: &Event) -> Vec<u8> {
        event_bytes(ev)
    }

    fn counting_poll<S: RecordSource>(
        drain: &mut EventDrain<S>,
        quantum: Option<usize>,
    ) -> (usize, bool) {
        let mut seen = 0;
        let backlog = drain.poll(quantum, |_| {
            seen += 1;
            ControlFlow::Continue(())
        });
        (seen, backlog)
    }

    /// A scripted ring with an explicit consumer cursor shared by ordinary
    /// and bounded reads: ordinary polls advance it, the root fence
    /// snapshots it, and the terminal poll observes it — exactly the
    /// one-cursor sequence the retained production consumer must keep.
    struct CursorScript {
        positions_reads: std::cell::Cell<usize>,
        cursor: std::rc::Rc<std::cell::Cell<usize>>,
        producer: usize,
        capacity: usize,
        queue: std::collections::VecDeque<Vec<u8>>,
    }

    struct CursorItem {
        bytes: Vec<u8>,
        cursor: std::rc::Rc<std::cell::Cell<usize>>,
    }

    impl Deref for CursorItem {
        type Target = [u8];
        fn deref(&self) -> &[u8] {
            &self.bytes
        }
    }

    impl Drop for CursorItem {
        fn drop(&mut self) {
            self.cursor.set(self.cursor.get().wrapping_add(8));
        }
    }

    impl CursorScript {
        fn scripted(records: impl IntoIterator<Item = Vec<u8>>) -> Self {
            let queue: std::collections::VecDeque<_> = records.into_iter().collect();
            Self {
                positions_reads: std::cell::Cell::new(0),
                cursor: std::rc::Rc::new(std::cell::Cell::new(0)),
                producer: queue.len() * 8,
                capacity: 4096,
                queue,
            }
        }
    }

    impl RecordSource for CursorScript {
        fn next_record(&mut self) -> Option<impl Deref<Target = [u8]> + '_> {
            if self.cursor.get() == self.producer {
                return None;
            }
            let bytes = self.queue.pop_front()?;
            Some(CursorItem {
                bytes,
                cursor: self.cursor.clone(),
            })
        }
    }

    impl BoundedRecordSource for CursorScript {
        fn positions(&self) -> aya::maps::ring_buf::RingBufPositions {
            self.positions_reads.set(self.positions_reads.get() + 1);
            aya::maps::ring_buf::RingBufPositions {
                consumer: self.cursor.get(),
                producer: self.producer,
                capacity: self.capacity,
            }
        }
        fn consumer(&self) -> usize {
            self.cursor.get()
        }
        fn bounded_record(
            &mut self,
            stop: usize,
        ) -> Result<BoundedRecord<impl Deref<Target = [u8]> + '_>> {
            if self.cursor.get() == stop {
                return Ok(BoundedRecord::Reached);
            }
            match self.queue.pop_front() {
                Some(bytes) => Ok(BoundedRecord::Item(CursorItem {
                    bytes,
                    cursor: self.cursor.clone(),
                })),
                None => Ok(BoundedRecord::Pending),
            }
        }
    }

    #[test]
    fn pid_continuity_raw_cursor_observes_startup_lazy_metrics_once() {
        use crate::attach::{DiscoveryStage, PidLifecycleTap, ensure_pid_discovery_consumer_with};
        use p11scope_ebpf_common::DISCOVERY_EXEC_SAME_TASK_CANDIDATE;
        for route in 0..3 {
            let domain = DiscoveryDomain::test_standin(701);
            let tap = PidLifecycleTap::test_for(7, domain.clone());
            let mut exec = proof_lifecycle(7, 100, DISCOVERY_KIND_EXEC);
            exec.case_id = DISCOVERY_EXEC_SAME_TASK_CANDIDATE;
            let mut consumer = None;
            let create = || {
                Ok(DiscoveryDrain::over_domain(
                    CursorScript::scripted([discovery_bytes(&exec)]),
                    domain,
                ))
            };
            assert!(ensure_pid_discovery_consumer_with(&mut consumer, Some(&tap), create).unwrap());
            let drain = consumer.as_mut().unwrap();
            assert!(
                drain.trace_tap.is_none(),
                "metrics and startup do not require trace proof"
            );
            let mut stage = DiscoveryStage::default();
            let item = if route == 1 {
                let item = drain.dequeue_with_clock(|| Some(200)).unwrap();
                assert_eq!(
                    tap.test_facts().unwrap().observation_serial,
                    1,
                    "first raw dequeue must observe before direct delivery"
                );
                item
            } else {
                let outcome = stage.stage(1, DiscoveryStage::CAPACITY, || {
                    let item = drain.dequeue_with_clock(|| Some(200));
                    assert_eq!(
                        tap.test_facts().unwrap().observation_serial,
                        1,
                        "first raw dequeue must observe before startup or lazy staging"
                    );
                    item
                });
                assert_eq!(outcome.staged, 1);
                stage.pop().unwrap()
            };
            let first = tap.test_facts().unwrap();
            assert_eq!(first.latest_exec.unwrap().hook_ts_ns, 100);
            let held = item;
            assert!(matches!(held, DiscoveryItem::Record(_)));
            assert_eq!(
                tap.test_facts().unwrap(),
                first,
                "staged and held replay cannot acquire another observation key"
            );
            assert!(
                !ensure_pid_discovery_consumer_with(&mut consumer, Some(&tap), || panic!(
                    "reuse the original cursor"
                ))
                .unwrap()
            );
        }
    }

    fn pid_lifecycle_record(ts: u64, class: u8) -> DiscoveryRecord {
        let mut record = proof_lifecycle(7, ts, DISCOVERY_KIND_EXEC);
        record.case_id = class;
        record
    }

    fn pid_cursor(
        records: impl IntoIterator<Item = Vec<u8>>,
    ) -> (DiscoveryDrain<CursorScript>, crate::attach::PidLifecycleTap) {
        let domain = DiscoveryDomain::test_standin(702);
        let tap = crate::attach::PidLifecycleTap::test_for(7, domain.clone());
        let mut drain = DiscoveryDrain::over_domain(CursorScript::scripted(records), domain);
        drain.attach_pid_lifecycle_tap(tap.clone()).unwrap();
        (drain, tap)
    }

    #[test]
    fn pid_continuity_frontier_requires_genuine_empty_cursor() {
        use p11scope_ebpf_common::DISCOVERY_EXEC_SAME_TASK_CANDIDATE as SAME;
        let (mut drain, tap) = pid_cursor([]);
        assert!(drain.dequeue_with_clock(|| Some(200)).is_none());
        let empty = tap.test_facts().unwrap().empty.unwrap();
        assert_eq!(
            (
                empty.read_started_ns,
                empty.producer_position,
                empty.observation_serial
            ),
            (200, 0, 0)
        );
        drain.source.producer = 8;
        assert_eq!(
            discovery_drain_positions(&drain).producer,
            8,
            "a saved empty never conceals a later producer advance"
        );
        assert!(drain.dequeue_with_clock(|| Some(210)).is_none());
        assert!(
            tap.test_facts().unwrap().empty.is_none(),
            "BUSY is not a genuine empty"
        );
        let (mut drain, tap) = pid_cursor([
            discovery_bytes(&pid_lifecycle_record(100, SAME)),
            discovery_bytes(&pid_lifecycle_record(101, SAME)),
        ]);
        let mut staged = crate::attach::DiscoveryStage::default();
        assert_eq!(
            staged
                .stage(1, 1, || drain.dequeue_with_clock(|| Some(200)))
                .staged,
            1
        );
        assert!(
            tap.test_facts().unwrap().empty.is_none(),
            "quantum exhaustion cannot create an empty frontier"
        );
        let before = tap.test_facts().unwrap();
        assert!(
            staged
                .stage(10, 1, || panic!("capacity stop must not read the ring"))
                .capacity_blocked
        );
        assert_eq!(tap.test_facts().unwrap(), before);
        assert!(discovery_head_pending(&drain));
        staged.pop();
        assert_eq!(
            staged
                .stage(1, 1, || drain.dequeue_with_clock(|| Some(210)))
                .staged,
            1
        );
        assert!(tap.test_facts().unwrap().empty.is_none());
        assert!(drain.dequeue_with_clock(|| Some(220)).is_none());
        let empty = tap.test_facts().unwrap().empty.unwrap();
        assert_eq!(
            (
                empty.read_started_ns,
                empty.producer_position,
                empty.observation_serial
            ),
            (220, 16, 2)
        );
        for second in [0, 99, 100] {
            let (mut drain, tap) = pid_cursor([
                discovery_bytes(&pid_lifecycle_record(100, SAME)),
                discovery_bytes(&pid_lifecycle_record(second, SAME)),
            ]);
            assert!(drain.dequeue_with_clock(|| Some(200)).is_some());
            assert!(drain.dequeue_with_clock(|| Some(210)).is_some());
            let facts = tap.test_facts().unwrap();
            assert_eq!(facts.observation_serial, 2);
            assert_eq!(facts.fault_serial, 1);
            assert!(
                facts.latest_exec.is_none(),
                "zero, backward and equal lifecycle times refuse an ambiguous key"
            );
        }
        for clock in [None, Some(0), Some(199)] {
            let (mut drain, tap) = pid_cursor([]);
            assert!(drain.dequeue_with_clock(|| Some(200)).is_none());
            assert!(drain.dequeue_with_clock(|| clock).is_none());
            assert!(tap.test_facts().unwrap().empty.is_none());
            assert_eq!(tap.test_facts().unwrap().fault_serial, 1);
        }
    }

    #[test]
    fn pid_continuity_preserves_breaks_and_transport_faults() {
        use crate::attach::{
            PidContinuityRefusal, PidLifecycleTap, ensure_pid_discovery_consumer_with,
        };
        use p11scope_ebpf_common::{
            DISCOVERY_EXEC_SAME_TASK_CANDIDATE as SAME, DISCOVERY_EXEC_TASK_REPLACED as REPLACED,
            DISCOVERY_EXEC_UNKNOWN as UNKNOWN,
        };
        let exit = proof_lifecycle(7, 120, p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT);
        let (mut drain, tap) = pid_cursor([
            discovery_bytes(&pid_lifecycle_record(100, REPLACED)),
            discovery_bytes(&pid_lifecycle_record(110, UNKNOWN)),
            discovery_bytes(&exit),
            discovery_bytes(&pid_lifecycle_record(130, SAME)),
            discovery_bytes(&pid_lifecycle_record(140, SAME)),
            vec![0],
        ]);
        let mut held = None;
        for index in 0..5 {
            let item = drain.dequeue_with_clock(|| Some(200 + index)).unwrap();
            if index == 3 {
                held = Some(item);
            }
        }
        let latest = tap.test_facts().unwrap();
        assert_eq!(latest.greatest_break_ns, Some(120));
        let latest_exec = latest.latest_exec.unwrap();
        assert_eq!(
            (latest_exec.hook_ts_ns, latest_exec.observation_serial),
            (140, 5)
        );
        let Some(DiscoveryItem::Record(old)) = held else {
            panic!("held EXEC");
        };
        assert_eq!(old.hook_ts_ns, 130);
        assert_ne!(
            old.hook_ts_ns, latest_exec.hook_ts_ns,
            "held replay cannot borrow the newer EXEC key"
        );
        assert_eq!(tap.test_facts().unwrap(), latest);
        assert!(matches!(
            drain.dequeue_with_clock(|| Some(210)),
            Some(DiscoveryItem::Malformed)
        ));
        let failed = tap.test_facts().unwrap();
        assert_eq!((failed.observation_serial, failed.fault_serial), (6, 1));
        assert!(failed.latest_exec.is_none());
        assert_eq!(failed.greatest_break_ns, Some(120));
        assert!(drain.dequeue_with_clock(|| Some(220)).is_none());
        assert_eq!(
            tap.test_facts().unwrap().fault_serial,
            1,
            "a later empty never erases the transport fault"
        );
        let domain = DiscoveryDomain::test_standin(703);
        let tap = PidLifecycleTap::test_for(7, domain.clone());
        let mut consumer: Option<DiscoveryDrain<CursorScript>> = None;
        assert!(
            ensure_pid_discovery_consumer_with(&mut consumer, Some(&tap), || Err(anyhow::anyhow!(
                "consumer construction failed"
            )))
            .is_err()
        );
        assert_eq!(tap.test_facts().unwrap().fault_serial, 1);
        assert!(consumer.is_none());
        assert!(
            ensure_pid_discovery_consumer_with(&mut consumer, Some(&tap), || Ok(
                DiscoveryDrain::over_domain(
                    CursorScript::scripted([]),
                    DiscoveryDomain::test_standin(703)
                )
            ))
            .is_err(),
            "the same map number cannot replace the retained allocation"
        );
        assert_eq!(tap.test_facts().unwrap().fault_serial, 2);
        assert!(consumer.is_none());
        assert!(
            ensure_pid_discovery_consumer_with(&mut consumer, Some(&tap), || Ok(
                DiscoveryDrain::over_domain(CursorScript::scripted([]), domain.clone())
            ))
            .unwrap()
        );
        assert!(
            consumer
                .as_mut()
                .unwrap()
                .dequeue_with_clock(|| Some(300))
                .is_none()
        );
        let before = tap.test_facts().unwrap().fault_serial;
        let replacement = PidLifecycleTap::test_for(7, domain);
        assert_eq!(
            consumer
                .as_mut()
                .unwrap()
                .attach_pid_lifecycle_tap(replacement),
            Err(PidContinuityRefusal::Domain)
        );
        assert_eq!(tap.test_facts().unwrap().fault_serial, before + 1);
        assert!(tap.test_facts().unwrap().empty.is_none());
        let (mut drain, tap) = pid_cursor([
            discovery_bytes(&pid_lifecycle_record(150, SAME)),
            discovery_bytes(&pid_lifecycle_record(145, REPLACED)),
            discovery_bytes(&pid_lifecycle_record(160, SAME)),
        ]);
        for now in [200, 210, 220] {
            drain.dequeue_with_clock(|| Some(now));
        }
        assert_eq!(tap.test_facts().unwrap().greatest_break_ns, Some(145));
        assert_eq!(
            tap.test_facts().unwrap().fault_serial,
            1,
            "an out-of-order breaking record is retained and faults continuity"
        );
    }

    #[test]
    fn pid_continuity_terminal_bypass_is_irreversible() {
        use crate::attach::{
            DiscoveryStage, PidContinuityRefusal, collect_staged_discovery_to_position,
        };
        use p11scope_ebpf_common::DISCOVERY_EXEC_SAME_TASK_CANDIDATE as SAME;
        for route in 0..7 {
            let records = match route {
                3 | 4 => vec![discovery_bytes(&pid_lifecycle_record(100, SAME))],
                5 => vec![vec![0]],
                _ => vec![],
            };
            let (mut drain, tap) = pid_cursor([]);
            assert!(drain.dequeue_with_clock(|| Some(200)).is_none());
            assert!(tap.test_facts().unwrap().empty.is_some());
            drain.source.producer = records.len() * 8;
            drain.source.queue.extend(records);
            if route == 2 {
                drain.source.producer = 8;
            } // BUSY below the terminal stop
            let mut count = 0;
            let mut malformed = 0;
            let result = match route {
                0 => poll_discovery_to_position(&mut drain, 0, Some(0), |_| panic!("zero quantum")),
                1 => poll_discovery_to_position(&mut drain, 0, Some(1), |_| panic!("Reached")),
                2 => poll_discovery_to_position(&mut drain, 8, Some(1), |_| panic!("BUSY")),
                3 | 5 => poll_discovery_to_position(&mut drain, 8, Some(2), |item| {
                    match item {
                        DiscoveryItem::Record(_) => count += 1,
                        DiscoveryItem::Malformed => malformed += 1,
                    }
                    ControlFlow::Continue(())
                }),
                4 => poll_discovery_to_position(&mut drain, 8, Some(1), |_| {
                    count += 1;
                    ControlFlow::Break(())
                }),
                _ => {
                    let mut staged = DiscoveryStage::default();
                    staged.stage(1, 1, || {
                        Some(DiscoveryItem::Record(pid_lifecycle_record(100, SAME)))
                    });
                    let (records, bad, post, backlog) =
                        collect_staged_discovery_to_position(&mut staged, &mut drain, 0, 1)
                            .unwrap();
                    count = records.len();
                    malformed = bad;
                    assert!(staged.len() == 0 && !post && backlog);
                    Ok((post, backlog))
                }
            };
            if route == 2 {
                assert!(result.is_err());
                drain.source.producer = 0;
            } else {
                assert!(result.is_ok());
            }
            assert_eq!(count, usize::from(matches!(route, 3 | 4 | 6)));
            assert_eq!(malformed, u64::from(route == 5));
            assert_eq!(
                tap.test_facts(),
                Err(PidContinuityRefusal::Terminal),
                "every terminal route invalidates before returning"
            );
            assert!(drain.dequeue_with_clock(|| Some(300)).is_none());
            assert_eq!(
                tap.test_facts(),
                Err(PidContinuityRefusal::Terminal),
                "ordinary reads cannot restore terminal authority"
            );
        }
    }

    /// M1 (C4 review): a reserved-but-uncommitted head makes the dequeue
    /// return nothing while a committed exec record waits behind it. That
    /// empty read is not a drain; only `consumer == producer` is.
    #[test]
    fn an_empty_read_behind_a_busy_head_is_not_a_drained_ring() {
        let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
        exit.kind = DISCOVERY_KIND_LEADER_EXIT;

        let mut empty = DiscoveryDrain::over(CursorScript::scripted([]));
        assert!(empty.dequeue().is_none());
        assert!(!discovery_head_pending(&empty), "an empty ring is drained");

        // One record reserved at the head (producer advanced), not committed.
        let mut busy = CursorScript::scripted([]);
        busy.producer = 8;
        let mut busy = DiscoveryDrain::over(busy);
        assert!(busy.dequeue().is_none(), "the busy head reads as empty");
        assert!(discovery_head_pending(&busy), "but the ring is not drained");

        let mut consumed = DiscoveryDrain::over(CursorScript::scripted([discovery_bytes(&exit)]));
        assert!(matches!(consumed.dequeue(), Some(DiscoveryItem::Record(_))));
        assert!(consumed.dequeue().is_none());
        assert!(
            !discovery_head_pending(&consumed),
            "consumed to the producer"
        );
    }

    /// L5: a `None` behind a busy head sets no `drained_at` (the
    /// read observed nothing, not emptiness); an empty `None`
    /// (positions equal) stamps it to `consumed`, overwritten by
    /// every later empty read. Posed on domained drains: a
    /// domainless drain stamps nothing (its zero-ops contract is
    /// pinned by
    /// `detailed_proof_disabled_discovery_does_no_new_clock_or_positions`).
    #[test]
    fn drain_empty_read_stamps_drained_at_only_when_truly_empty() {
        let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
        exit.kind = DISCOVERY_KIND_LEADER_EXIT;

        let mut busy = CursorScript::scripted([]);
        busy.producer = 8;
        let mut busy = DiscoveryDrain::over_domain(busy, DiscoveryDomain::test_standin(0xd0));
        assert_eq!(busy.drained_at(), None);
        assert!(busy.dequeue().is_none(), "the busy head reads as empty");
        assert_eq!(busy.drained_at(), None, "a busy-head None stamps no drain");

        let mut empty = DiscoveryDrain::over_domain(
            CursorScript::scripted([]),
            DiscoveryDomain::test_standin(0xd1),
        );
        assert!(empty.dequeue().is_none());
        assert_eq!(empty.drained_at(), Some(0));

        let mut consumed = DiscoveryDrain::over_domain(
            CursorScript::scripted([discovery_bytes(&exit)]),
            DiscoveryDomain::test_standin(0xd2),
        );
        assert!(matches!(consumed.dequeue(), Some(DiscoveryItem::Record(_))));
        assert_eq!(consumed.drained_at(), None, "no empty read yet");
        assert!(consumed.dequeue().is_none());
        assert_eq!(consumed.consumed(), 1);
        assert_eq!(
            consumed.drained_at(),
            Some(1),
            "the empty read stamps the drain to consumed"
        );
    }

    /// E04 correctness gate: one retained consumer serves two quanta; a
    /// malformed record in quantum 1 plus valid records in quantum 2 is
    /// counted exactly once — per-poll deltas, never re-summed totals.
    #[test]
    fn persistent_consumer_counts_malformed_then_valid_quanta_exactly_once() {
        let records = vec![
            vec![0u8; 3],
            to_bytes(&sample_event()),
            to_bytes(&sample_event()),
            to_bytes(&sample_event()),
        ];
        let mut drain = EventDrain::over(ScriptedRecords::records(records, 4));

        let (seen, backlog) = counting_poll(&mut drain, Some(2));
        assert_eq!((seen, backlog), (1, true));
        assert_eq!(drain.take_malformed_delta(), 1);

        // A quantum stop reports backlog even when it took the last
        // record; only a read that finds the ring empty reports none.
        let (seen, backlog) = counting_poll(&mut drain, Some(2));
        assert_eq!((seen, backlog), (2, true));
        assert_eq!(drain.take_malformed_delta(), 0);

        let (seen, backlog) = counting_poll(&mut drain, Some(2));
        assert_eq!((seen, backlog), (0, false));
        assert_eq!(drain.take_malformed_delta(), 0);

        assert_eq!(drain.malformed(), 1);
    }

    /// Deltas checkpoint: polls with no malformed records report zero
    /// without disturbing the cumulative total a later poll still deltas.
    #[test]
    fn per_poll_malformed_deltas_never_recount_or_lose() {
        let records = vec![
            vec![0u8; 3],
            to_bytes(&sample_event()),
            vec![0u8; 5],
            vec![0u8; 7],
        ];
        let mut drain = EventDrain::over(ScriptedRecords::records(records, 4));

        let (seen, _) = counting_poll(&mut drain, Some(1));
        assert_eq!(seen, 0);
        assert_eq!(drain.take_malformed_delta(), 1);

        let (seen, _) = counting_poll(&mut drain, Some(1));
        assert_eq!(seen, 1);
        assert_eq!(drain.take_malformed_delta(), 0);

        let (seen, backlog) = counting_poll(&mut drain, Some(2));
        assert_eq!((seen, backlog), (0, true));
        assert_eq!(drain.take_malformed_delta(), 2);

        let (seen, backlog) = counting_poll(&mut drain, Some(2));
        assert_eq!((seen, backlog), (0, false));
        assert_eq!(drain.take_malformed_delta(), 0);

        assert_eq!(drain.malformed(), 3);
    }

    /// The terminal poll keeps the explicit bound on the retained drain:
    /// one record past it is backlog (truncation), not a re-poll, and the
    /// delta still accounts the quantum exactly.
    #[test]
    fn terminal_poll_reports_backlog_past_the_explicit_bound_on_one_drain() {
        let events = (0..=TERMINAL_DRAIN_BOUND).map(|_| sample_event());
        let mut drain = EventDrain::over(ScriptedRecords::events(events, TERMINAL_DRAIN_BOUND));

        let (seen, backlog) = counting_poll(&mut drain, poll_quantum(true));

        assert_eq!(seen, TERMINAL_DRAIN_BOUND);
        assert!(backlog, "backlog past the terminal bound is truncation");
        assert_eq!(drain.source().remaining(), 1);
        assert_eq!(drain.take_malformed_delta(), 0);
        assert_eq!(drain.malformed(), 0);
    }

    /// One consumer cursor spans the ordinary, root-tail and terminal
    /// phases: ordinary polls advance it, the tail snapshots the advanced
    /// cursor and reduces to its boundary (counting its malformed record
    /// in the delta), and the terminal poll finds the ring empty.
    #[test]
    fn one_consumer_cursor_spans_ordinary_root_tail_and_terminal_polls() {
        let domain = EventsDomain::test_standin(201);
        let mut drain = EventDrain::over_domain(
            CursorScript::scripted([
                to_bytes(&sample_event()),
                to_bytes(&sample_event()),
                vec![0u8; 3],
                to_bytes(&sample_event()),
            ]),
            domain.clone(),
        );

        let (seen, backlog) = counting_poll(&mut drain, Some(2));
        assert_eq!((seen, backlog), (2, true));
        assert_eq!(drain.take_malformed_delta(), 0);
        assert_eq!(drain.source.consumer(), 16);

        let mut tail = OwnedRootTail::new(
            crate::run::OriginalRootExit::test_reaped(domain),
            std::time::Instant::now() + std::time::Duration::from_secs(1),
        );
        drain.begin_root_tail(&mut tail).unwrap();
        let mut reduced = 0;
        assert_eq!(
            drain
                .poll_root_tail(&mut tail, LIVE_POLL_QUANTUM, |_| {
                    reduced += 1;
                    Ok(())
                })
                .unwrap(),
            RootTailProgress::Reached
        );
        assert_eq!(reduced, 1);
        assert_eq!(drain.take_malformed_delta(), 1);
        assert!(tail.complete().is_ok());

        let (seen, backlog) = counting_poll(&mut drain, poll_quantum(true));
        assert_eq!((seen, backlog), (0, false));
        assert_eq!(drain.take_malformed_delta(), 0);
        assert_eq!(drain.malformed(), 1);
    }

    #[test]
    fn detached_ring_is_polled_with_the_explicit_terminal_bound() {
        assert_eq!(poll_quantum(false), Some(LIVE_POLL_QUANTUM));
        assert_eq!(poll_quantum(true), Some(TERMINAL_DRAIN_BOUND));
    }

    #[test]
    fn terminal_drain_bound_is_sixteen_live_quanta() {
        assert_eq!(TERMINAL_DRAIN_BOUND, 16 * LIVE_POLL_QUANTUM);
        assert_eq!(TERMINAL_DRAIN_BOUND, 65536);
    }

    #[test]
    fn malformed_counter_saturates_instead_of_wrapping() {
        // LOW: published counters saturate — a wrap would corrupt evidence
        // and a debug overflow would abort the capture mid-drain.
        let mut drain = EventDrain::over(ScriptedRecords::records([vec![0u8; 3]], 1));
        drain.malformed = u64::MAX;
        drain.poll(None, |_| ControlFlow::Continue(()));
        assert_eq!(drain.malformed(), u64::MAX);
    }

    #[test]
    fn dispatched_raw_malformed_saturation_is_counter_unprovable() {
        struct Fault;
        impl crate::semantics_objects::journal::FaultEpoch for Fault {
            fn fault_epoch(
                &self,
            ) -> Result<u64, crate::semantics_objects::journal::FaultReadError> {
                Ok(7)
            }
        }
        let events = EventsDomain::test_standin(46);
        let producers = crate::attach::SessionDrainProducers::test_pair(
            crate::attach::capture::NativeDomainId::mint(),
            events.clone(),
        );
        let mut drain = EventDrain::over_domain(ScriptedRecords::records([], 0), events);
        drain.malformed = u64::MAX;
        let pool = crate::semantics_edge::resources::SemanticResourcePool::default();
        let quantum = crate::semantics_objects::journal::joint_driver::RawJointQuantum::collect(
            &mut drain,
            &p11scope_ebpf_common::object_wire::publish_object_descriptors(),
            4,
            &Fault,
            &producers,
            |bytes| pool.reserve(bytes),
        )
        .unwrap();
        let (records, failed) = quantum.h0_input(producers.native_domain(), 1_024).unwrap();
        assert!(records.is_empty());
        assert!(
            failed,
            "a saturated malformed counter cannot certify an empty clean poll"
        );
        assert_eq!(drain.malformed(), u64::MAX);
    }

    /// One record past the quantum, then a record the poll must never take.
    #[test]
    fn poll_stops_at_its_quantum_and_reports_the_backlog() {
        let events = (0..=LIVE_POLL_QUANTUM).map(|_| sample_event());
        let mut drain = EventDrain::over(ScriptedRecords::events(events, LIVE_POLL_QUANTUM));

        let (seen, backlog) = counting_poll(&mut drain, Some(LIVE_POLL_QUANTUM));

        assert_eq!(seen, LIVE_POLL_QUANTUM);
        assert!(backlog, "a quantum stop is a backlog, not an empty ring");
        assert_eq!(drain.source().remaining(), 1);
        assert_eq!(drain.malformed(), 0);
    }

    /// Producers detached, the drain is finite: `None` reads the ring whole
    /// and reports no backlog.
    #[test]
    fn poll_without_a_quantum_reads_the_ring_empty() {
        let events = (0..LIVE_POLL_QUANTUM + 3).map(|_| sample_event());
        let mut drain = EventDrain::over(ScriptedRecords::events(events, usize::MAX));

        let (seen, backlog) = counting_poll(&mut drain, None);

        assert_eq!(seen, LIVE_POLL_QUANTUM + 3);
        assert!(!backlog);
        assert_eq!(drain.source().remaining(), 0);
    }

    #[test]
    fn a_breaking_callback_stops_the_poll_at_once_with_the_rest_queued() {
        let events = (0..3).map(|_| sample_event());
        let mut drain = EventDrain::over(ScriptedRecords::events(events, 1));

        let backlog = drain.poll(Some(LIVE_POLL_QUANTUM), |_| ControlFlow::Break(()));

        assert!(backlog);
        assert_eq!(drain.source().remaining(), 2);
    }

    /// A malformed record is one dequeue of work like any other: it counts
    /// against the quantum and is reported, never skipped over for free.
    #[test]
    fn malformed_records_count_against_the_quantum() {
        let records = vec![
            to_bytes(&sample_event()),
            vec![0u8; 3],
            to_bytes(&sample_event()),
        ];
        let mut drain = EventDrain::over(ScriptedRecords::records(records, 2));

        let (seen, backlog) = counting_poll(&mut drain, Some(2));

        assert_eq!(seen, 1);
        assert_eq!(drain.malformed(), 1);
        assert!(backlog);
        assert_eq!(drain.source().remaining(), 1);
    }

    #[test]
    fn correct_size_round_trips_field_values() {
        let ev = sample_event();
        let decoded = decode(&to_bytes(&ev)).expect("correct-size bytes must decode");
        assert_eq!(decoded.ts_ns, ev.ts_ns);
        assert_eq!(decoded.duration_ns, ev.duration_ns);
        assert_eq!(decoded.pid_tgid, ev.pid_tgid);
        assert_eq!(decoded.cgroup_id, ev.cgroup_id);
        assert_eq!(decoded.session, ev.session);
        assert_eq!(decoded.mechanism, ev.mechanism);
        assert_eq!(decoded.rv, ev.rv);
        assert_eq!(decoded.slot, ev.slot);
        assert_eq!(decoded.user_type, ev.user_type);
    }

    #[test]
    fn short_slice_is_rejected() {
        let bytes = to_bytes(&sample_event());
        assert!(decode(&bytes[..bytes.len() - 1]).is_none());
    }

    #[test]
    fn oversized_slice_is_rejected() {
        let mut bytes = to_bytes(&sample_event());
        bytes.push(0);
        assert!(decode(&bytes).is_none());
    }

    #[test]
    fn empty_slice_is_rejected() {
        assert!(decode(&[]).is_none());
    }

    use crate::attach::detailed_identity::{ProofSession, TraceProofUnknown};
    use p11scope_ebpf_common::DISCOVERY_KIND_EXEC;
    use std::time::{Duration, Instant};
    fn proof_call(pid: u32, ts: u64, cookie: u64, exec: u64) -> Event {
        Event {
            pid_tgid: u64::from(pid) << 32,
            ts_ns: ts,
            image: p11scope_ebpf_common::ImageIdentity {
                task_cookie: cookie,
                exec_id: exec,
            },
            ..Event::default()
        }
    }
    fn proof_lifecycle(pid: u32, ts: u64, kind: u8) -> DiscoveryRecord {
        let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.pid_tgid = (u64::from(pid) << 32) | u64::from(pid);
        record.hook_ts_ns = ts;
        record.kind = kind;
        record
    }
    fn cgroup_proof_cursor_fixture() -> (
        ProofSession,
        crate::process::ProcessView,
        crate::attach::detailed_identity::CgroupCandidate,
    ) {
        let scope = crate::attach::Scope::Cgroup {
            id: 1,
            path: "/retained-only".into(),
            dir: std::sync::Arc::new(std::fs::File::open("/dev/null").unwrap()),
        };
        let proof = ProofSession::test_scope(&scope, true);
        proof.test_set_time(100);
        let view =
            crate::process::ProcessView::open(crate::process::ProcessViewId(0), std::process::id())
                .unwrap();
        let mut work = crate::attach::detailed_identity::TraceWorkTicket::test_new(
            proof.clone(),
            100,
            5_000_100,
        );
        let candidate = proof.register_cgroup(&view, &mut work).unwrap();
        proof.test_set_time(200);
        (proof, view, candidate)
    }
    fn projected_end_wire(event: &Event, compact: bool) -> Vec<u8> {
        use p11scope_ebpf_common::object_journal::*;
        let mut wire = vec![0u8; JOURNAL_END_FULL_BYTES];
        wire[..2].copy_from_slice(&JOURNAL_VERSION.to_le_bytes());
        wire[2..4].copy_from_slice(&(JOURNAL_END_FULL_BYTES as u16).to_le_bytes());
        wire[4] = JOURNAL_KIND_END;
        wire[5] = JOURNAL_END_TAIL_ABSENT;
        wire[8..16].copy_from_slice(&1u64.to_le_bytes());
        wire[16..24].copy_from_slice(&1u64.to_le_bytes());
        wire[24..24 + 368].copy_from_slice(&event_bytes(event));
        if compact {
            pack_compact_end(1, 1, JOURNAL_END_TAIL_ABSENT, &wire[24..])
                .expect("small source payload is compact eligible")
                .to_vec()
        } else {
            wire
        }
    }

    // Authored future-producer wire only: obtain the exact existing completed
    // payload first, then mark it ordinary and clear the journal identity.
    // This exercises transport decoding without activating a producer.
    fn unjournaled_end_fixture(absent: bool, compact: bool) -> (Vec<u8>, DecodedEventRecord) {
        use crate::semantics_objects::journal::tests;
        use p11scope_ebpf_common::object_journal::{JOURNAL_END_UNJOURNALED, pack_compact_end};
        use p11scope_ebpf_common::object_wire::{OBJECT_ACTION_CREATE, publish_object_descriptors};
        let rows = publish_object_descriptors();
        let function = tests::function_id(if absent { "C_Sign" } else { "C_CreateObject" });
        let begin = tests::begin_bytes(1, 1, function, 0);
        let full = if absent {
            tests::end_bytes_absent(&begin, 0, tests::ENTRY_NS + 100)
        } else {
            tests::end_bytes(&begin, OBJECT_ACTION_CREATE, 0, tests::ENTRY_NS + 100)
        };
        let JournalRecord::End(end) = decode_journal_record(&full, &rows).unwrap() else {
            panic!("existing completed payload fixture")
        };
        let expected = project_journal_end_payload(&end, &rows).unwrap();
        let mut wire = if compact {
            pack_compact_end(1, 1, full[5], &full[24..])
                .unwrap()
                .to_vec()
        } else {
            full.to_vec()
        };
        wire[5] |= JOURNAL_END_UNJOURNALED;
        wire[8..24].fill(0);
        (wire, expected)
    }

    #[test]
    fn unjournaled_end_is_exact_ordinary_once_before_live_and_q_callbacks() {
        use crate::semantics_objects::journal::JournalIngestItem;
        use p11scope_ebpf_common::object_wire::publish_object_descriptors;
        let rows = publish_object_descriptors();
        for absent in [false, true] {
            for compact in [false, true] {
                let (wire, expected) = unjournaled_end_fixture(absent, compact);
                for bounded in [false, true] {
                    let source = CursorScript::scripted([wire.clone()]);
                    let cursor = source.cursor.clone();
                    let mut drain = EventDrain::over(source);
                    let mut staged = Vec::new();
                    let mut ordinary = |decoded: DecodedEventRecord| {
                        assert!(decoded.same_decoded_payload(&expected));
                        assert!(decoded.joint_resource.is_none());
                        assert_eq!(cursor.get(), if bounded { 8 } else { 0 });
                        staged.push(JournalIngestItem::Ordinary(decoded));
                        ControlFlow::Continue(())
                    };
                    if bounded {
                        assert_eq!(
                            poll_dispatched_records_to_position(
                                &mut drain,
                                8,
                                Some(2),
                                &rows,
                                &mut ordinary,
                                |_| panic!("unjournaled END cannot acquire a journal key"),
                            )
                            .unwrap(),
                            (false, false)
                        );
                    } else {
                        assert_eq!(
                            drain.poll_dispatched_quantum(
                                Some(2),
                                &rows,
                                &mut ordinary,
                                |_| panic!("unjournaled END cannot enter journal sightings"),
                            ),
                            DispatchPoll {
                                attempted: 1,
                                backlog: false
                            }
                        );
                    }
                    assert_eq!(staged.len(), 1);
                    assert!(matches!(staged[0], JournalIngestItem::Ordinary(_)));
                    assert_eq!(cursor.get(), 8);
                    assert_eq!(drain.malformed(), 0);
                }
            }
        }
    }

    #[test]
    fn unjournaled_end_identity_flags_and_tail_refusals_are_atomic() {
        use crate::semantics_objects::journal::tests;
        use p11scope_ebpf_common::object_journal::{
            JOURNAL_END_TAIL_ABSENT, JOURNAL_END_UNJOURNALED,
        };
        use p11scope_ebpf_common::object_wire::publish_object_descriptors;
        let rows = publish_object_descriptors();
        for compact in [false, true] {
            let (good, _) = unjournaled_end_fixture(false, compact);
            // Positive control rejects a decoder that simply refuses all
            // new flags while making every malformed-input twin pass.
            assert!(matches!(
                decode_journal_record(&good, &rows),
                Some(JournalRecord::End(_))
            ));
            let mut cases = Vec::new();
            for (thread, sequence) in [(1u64, 0u64), (0, 1), (1, 1)] {
                let mut bad = good.clone();
                bad[8..16].copy_from_slice(&thread.to_le_bytes());
                bad[16..24].copy_from_slice(&sequence.to_le_bytes());
                cases.push(bad);
            }
            let mut unknown_flag = good.clone();
            unknown_flag[5] |= 0x08;
            cases.push(unknown_flag);
            let mut absent_with_tail = good.clone();
            absent_with_tail[5] |= JOURNAL_END_TAIL_ABSENT;
            cases.push(absent_with_tail);
            let mut bad_tail = good.clone();
            let tail = if compact { 24 + 368 - 160 } else { 24 + 368 };
            bad_tail[tail] = 0xff;
            cases.push(bad_tail);
            let mut flagged_begin =
                tests::begin_bytes(1, 1, tests::function_id("C_CreateObject"), 0);
            flagged_begin[5] = JOURNAL_END_UNJOURNALED;
            cases.push(flagged_begin.to_vec());
            for bad in cases {
                assert!(decode_journal_record(&bad, &rows).is_none());
                for bounded in [false, true] {
                    let source = CursorScript::scripted([bad.clone()]);
                    let cursor = source.cursor.clone();
                    let mut drain = EventDrain::over(source);
                    if bounded {
                        assert_eq!(
                            poll_dispatched_records_to_position(
                                &mut drain,
                                8,
                                Some(1),
                                &rows,
                                |_| panic!("malformed envelope cannot leak an ordinary prefix"),
                                |_| panic!("malformed envelope cannot acquire journal authority"),
                            )
                            .unwrap(),
                            (false, true)
                        );
                    } else {
                        assert_eq!(
                            drain.poll_dispatched_quantum(
                                Some(1),
                                &rows,
                                |_| panic!("malformed envelope cannot leak an ordinary prefix"),
                                |_| panic!("malformed envelope cannot acquire journal authority"),
                            ),
                            DispatchPoll {
                                attempted: 1,
                                backlog: true
                            }
                        );
                    }
                    assert_eq!(cursor.get(), 8);
                    assert_eq!(drain.malformed(), 1);
                }
            }
        }
    }

    #[test]
    fn unjournaled_break_and_quantum_preserve_wire_order() {
        use p11scope_ebpf_common::object_journal::JOURNAL_END_UNJOURNALED;
        use p11scope_ebpf_common::object_wire::publish_object_descriptors;
        let rows = publish_object_descriptors();
        for compact in [false, true] {
            let (unjournaled, expected) = unjournaled_end_fixture(false, compact);
            let mut tracked = unjournaled.clone();
            tracked[5] &= !JOURNAL_END_UNJOURNALED;
            tracked[8..16].copy_from_slice(&1u64.to_le_bytes());
            tracked[16..24].copy_from_slice(&1u64.to_le_bytes());
            let ordinary = record_bytes(&expected.base);
            for bounded in [false, true] {
                let source = CursorScript::scripted([
                    unjournaled.clone(),
                    tracked.clone(),
                    ordinary.clone(),
                ]);
                let cursor = source.cursor.clone();
                let mut drain = EventDrain::over(source);
                let delivered = std::cell::RefCell::new(Vec::new());
                for (index, quantum) in [4, 1, 2].into_iter().enumerate() {
                    let mut on_ordinary = |record: DecodedEventRecord| {
                        assert_ne!(index, 1);
                        assert_eq!(record_bytes(&record.base), record_bytes(&expected.base));
                        assert_eq!(record.object.is_some(), index == 0);
                        assert!(record.joint_resource.is_none());
                        assert_eq!(cursor.get(), (index + usize::from(bounded)) * 8);
                        delivered.borrow_mut().push("ordinary");
                        if index == 0 {
                            ControlFlow::Break(())
                        } else {
                            ControlFlow::Continue(())
                        }
                    };
                    let mut on_journal = |record| {
                        assert_eq!(index, 1);
                        assert!(matches!(record, JournalRecord::End(_)));
                        assert_eq!(cursor.get(), (index + usize::from(bounded)) * 8);
                        delivered.borrow_mut().push("journal");
                        ControlFlow::Continue(())
                    };
                    if bounded {
                        assert_eq!(
                            poll_dispatched_records_to_position(
                                &mut drain,
                                24,
                                Some(quantum),
                                &rows,
                                &mut on_ordinary,
                                &mut on_journal,
                            )
                            .unwrap(),
                            (false, index < 2)
                        );
                    } else {
                        assert_eq!(
                            drain.poll_dispatched_quantum(
                                Some(quantum),
                                &rows,
                                &mut on_ordinary,
                                &mut on_journal,
                            ),
                            DispatchPoll {
                                attempted: 1,
                                backlog: index < 2
                            }
                        );
                    }
                    assert_eq!(cursor.get(), (index + 1) * 8);
                }
                assert_eq!(delivered.into_inner(), ["ordinary", "journal", "ordinary"]);
                assert_eq!(drain.malformed(), 0);
            }
        }
    }

    #[test]
    fn dispatched_end_payload_full_compact_and_absent_are_exact() {
        use crate::semantics_objects::journal::tests::{
            ENTRY_NS, begin_bytes, end_bytes, end_bytes_absent, function_id,
        };
        use p11scope_ebpf_common::object_journal::pack_compact_end;
        use p11scope_ebpf_common::object_wire::{OBJECT_ACTION_CREATE, publish_object_descriptors};
        let rows = publish_object_descriptors();
        for absent in [false, true] {
            let function = function_id(if absent { "C_Sign" } else { "C_CreateObject" });
            let begin = begin_bytes(1, 1, function, 0);
            let full = if absent {
                end_bytes_absent(&begin, 0, ENTRY_NS + 100)
            } else {
                end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 100)
            };
            for compact in [false, true] {
                let wire = if compact {
                    pack_compact_end(1, 1, full[5], &full[24..])
                        .expect("fixed input has zero compact span")
                        .to_vec()
                } else {
                    full.to_vec()
                };
                let JournalRecord::End(end) = decode_journal_record(&wire, &rows).unwrap() else {
                    panic!("actual END transport")
                };
                let projected = project_journal_end_payload(&end, &rows).unwrap();
                assert_eq!(record_bytes(&projected.base), full[24..24 + 368]);
                if absent {
                    assert!(projected.object.is_none());
                } else {
                    assert_eq!(projected.object.unwrap().tail_bytes(), &full[24 + 368..]);
                }
                let mut drain = EventDrain::over(ScriptedRecords::records([wire], 1));
                let mut calls = 0;
                let poll = drain.poll_dispatched_quantum(
                    Some(1),
                    &rows,
                    |_| panic!("END must not be delivered again as ordinary wire"),
                    |record| {
                        assert!(matches!(record, JournalRecord::End(_)));
                        calls += 1;
                        ControlFlow::Continue(())
                    },
                );
                assert_eq!(
                    poll,
                    DispatchPoll {
                        attempted: 1,
                        backlog: true
                    }
                );
                assert_eq!(calls, 1);
                assert_eq!(drain.malformed(), 0);
            }
        }
    }

    #[test]
    fn dispatched_attempts_include_malformed_and_keep_wire_callbacks_disjoint() {
        use crate::semantics_objects::journal::tests::{
            COOKIE, ENTRY_NS, EXEC, abandon_bytes, begin_bytes, end_bytes_absent, function_id,
        };
        use p11scope_ebpf_common::object_wire::publish_object_descriptors;
        let rows = publish_object_descriptors();
        let begin = begin_bytes(1, 1, function_id("C_Sign"), 0);
        let end = end_bytes_absent(&begin, 0, ENTRY_NS + 100);
        let second = begin_bytes(2, 1, function_id("C_Sign"), 0);
        let abandon = abandon_bytes(2, 1, 1, (COOKIE, EXEC));
        let lifecycle = Event {
            event_type: event_type::FORK,
            ..Event::default()
        };
        let records = [
            begin.to_vec(),
            vec![0xff; 3],
            event_bytes(&lifecycle),
            end.to_vec(),
            second.to_vec(),
            abandon.to_vec(),
        ];
        let mut drain = EventDrain::over(ScriptedRecords::records(records, 6));
        let ordinary = std::cell::Cell::new(0usize);
        let journal = std::cell::Cell::new(0usize);
        let completed = std::cell::Cell::new(0usize);
        for expected_journal in [1, 4] {
            let poll = drain.poll_dispatched_quantum(
                Some(3),
                &rows,
                |record| {
                    assert_eq!(record.base.event.event_type, event_type::FORK);
                    ordinary.set(ordinary.get() + 1);
                    ControlFlow::Continue(())
                },
                |record| {
                    journal.set(journal.get() + 1);
                    if let JournalRecord::End(end) = record {
                        assert_eq!(
                            project_journal_end_payload(&end, &rows)
                                .unwrap()
                                .base
                                .event
                                .event_type,
                            event_type::CALL
                        );
                        completed.set(completed.get() + 1);
                    }
                    ControlFlow::Continue(())
                },
            );
            assert_eq!(
                poll,
                DispatchPoll {
                    attempted: 3,
                    backlog: true
                }
            );
            assert_eq!(journal.get(), expected_journal);
            assert_eq!(ordinary.get(), 1);
            assert_eq!(drain.malformed(), 1);
        }
        assert_eq!(completed.get(), 1);
        assert_eq!(drain.source().remaining(), 0);
    }

    #[test]
    fn dispatched_noncall_end_is_atomic_malformed_before_either_callback() {
        use p11scope_ebpf_common::object_wire::publish_object_descriptors;
        let event = Event {
            event_type: event_type::FORK,
            ..Event::default()
        };
        let wire = projected_end_wire(&event, false);
        let mut drain = EventDrain::over(ScriptedRecords::records([wire], 1));
        let poll = drain.poll_dispatched_quantum(
            Some(1),
            &publish_object_descriptors(),
            |_| panic!("non-CALL END cannot leak ordinary data"),
            |_| panic!("non-CALL END cannot leak journal authority"),
        );
        assert_eq!(poll.attempted, 1);
        assert_eq!(drain.malformed(), 1);
    }

    #[test]
    fn dispatched_end_trace_precedes_original_live_and_bounded_callback() {
        use p11scope_ebpf_common::object_wire::publish_object_descriptors;
        for bounded in [false, true] {
            for compact in [false, true] {
                let (proof, view, pending) = cgroup_proof_cursor_fixture();
                let mut event = proof_call(view.pid(), 101, 11, 0);
                event.event_type = event_type::CALL;
                let source = CursorScript::scripted([projected_end_wire(&event, compact)]);
                let cursor = source.cursor.clone();
                let mut drain = EventDrain::over_domain(source, proof.test_events_domain());
                drain.attach_trace_tap(proof.test_events_tap()).unwrap();
                assert_eq!(proof.test_witness(pending.id()), None);
                let rows = publish_object_descriptors();
                let mut seen = 0;
                let mut journal = |record| {
                    assert!(matches!(record, JournalRecord::End(_)));
                    assert_eq!(proof.test_witness(pending.id()), Some((11, 0, 101)));
                    assert_eq!(cursor.get(), if bounded { 8 } else { 0 });
                    seen += 1;
                    ControlFlow::Continue(())
                };
                if bounded {
                    assert_eq!(
                        poll_dispatched_records_to_position(
                            &mut drain,
                            8,
                            Some(2),
                            &rows,
                            |_| panic!("END has one original journal delivery"),
                            &mut journal,
                        )
                        .unwrap(),
                        (false, false)
                    );
                } else {
                    assert!(
                        !drain
                            .poll_dispatched_quantum(
                                Some(2),
                                &rows,
                                |_| panic!("END has one original journal delivery"),
                                &mut journal,
                            )
                            .backlog
                    );
                }
                assert_eq!(seen, 1);
                assert_eq!(cursor.get(), 8);
                assert_eq!(drain.malformed(), 0);
            }
        }
    }

    #[test]
    fn unjournaled_trace_precedes_the_original_ordinary_callback_at_live_and_q_boundaries() {
        use p11scope_ebpf_common::object_journal::JOURNAL_END_UNJOURNALED;
        use p11scope_ebpf_common::object_wire::publish_object_descriptors;
        for bounded in [false, true] {
            for compact in [false, true] {
                let (proof, view, pending) = cgroup_proof_cursor_fixture();
                let mut event = proof_call(view.pid(), 101, 11, 0);
                event.event_type = event_type::CALL;
                let mut wire = projected_end_wire(&event, compact);
                wire[5] |= JOURNAL_END_UNJOURNALED;
                wire[8..24].fill(0);
                let source = CursorScript::scripted([wire]);
                let cursor = source.cursor.clone();
                let mut drain = EventDrain::over_domain(source, proof.test_events_domain());
                drain.attach_trace_tap(proof.test_events_tap()).unwrap();
                assert_eq!(proof.test_witness(pending.id()), None);
                let rows = publish_object_descriptors();
                let mut seen = 0;
                let mut ordinary = |record: DecodedEventRecord| {
                    assert_eq!(record.base.event.event_type, event_type::CALL);
                    assert!(record.object.is_none());
                    assert!(record.joint_resource.is_none());
                    assert_eq!(proof.test_witness(pending.id()), Some((11, 0, 101)));
                    assert_eq!(cursor.get(), if bounded { 8 } else { 0 });
                    seen += 1;
                    ControlFlow::Continue(())
                };
                if bounded {
                    assert_eq!(
                        poll_dispatched_records_to_position(
                            &mut drain,
                            8,
                            Some(2),
                            &rows,
                            &mut ordinary,
                            |_| panic!("unjournaled return has no original journal delivery"),
                        )
                        .unwrap(),
                        (false, false)
                    );
                } else {
                    assert!(
                        !drain
                            .poll_dispatched_quantum(Some(2), &rows, &mut ordinary, |_| panic!(
                                "unjournaled return has no journal delivery"
                            ),)
                            .backlog
                    );
                }
                assert_eq!(seen, 1);
                assert_eq!(cursor.get(), 8);
                assert_eq!(drain.malformed(), 0);
            }
        }
    }

    #[test]
    fn cgroup_trace_bracket_all_actual_event_routes_preserve_delivery() {
        for route in 0..6 {
            let (proof, view, pending) = cgroup_proof_cursor_fixture();
            let source = CursorScript::scripted([event_bytes(&proof_call(view.pid(), 101, 11, 0))]);
            let cursor = source.cursor.clone();
            let mut drain = EventDrain::over_domain(source, proof.test_events_domain());
            drain.attach_trace_tap(proof.test_events_tap()).unwrap();
            let mut seen = 0;
            let mut callback = || {
                seen += 1;
                assert_eq!(
                    cursor.get(),
                    if route == 2 { 8 } else { 0 },
                    "retain each route's existing item release boundary"
                );
                assert_eq!(proof.test_witness(pending.id()), Some((11, 0, 101)));
                assert_eq!(proof.usage(), (1, 0), "tap only mutates charged metadata");
            };
            match route {
                0 => {
                    drain.poll(Some(2), |_| {
                        callback();
                        ControlFlow::Continue(())
                    });
                }
                1 => {
                    drain.poll_records(Some(2), |_| {
                        callback();
                        ControlFlow::Continue(())
                    });
                }
                2 => {
                    poll_events_to_position(&mut drain, 8, Some(2), |_| {
                        callback();
                        ControlFlow::Continue(())
                    })
                    .unwrap();
                }
                3 => {
                    let mut tail = OwnedRootTail::new(
                        crate::run::OriginalRootExit::test_reaped(proof.test_events_domain()),
                        Instant::now() + Duration::from_secs(1),
                    );
                    drain.begin_root_tail(&mut tail).unwrap();
                    drain
                        .poll_root_tail(&mut tail, 2, |_| {
                            callback();
                            Ok(())
                        })
                        .unwrap();
                }
                4 => {
                    let descriptors = [ObjectDescriptorWire::default(); MAX_DESCRIPTORS as usize];
                    drain.poll_object_records(Some(2), &descriptors, |_| {
                        callback();
                        ControlFlow::Continue(())
                    });
                }
                _ => {
                    let descriptors = [ObjectDescriptorWire::default(); MAX_DESCRIPTORS as usize];
                    drain.poll_dispatched_records(
                        Some(2),
                        &descriptors,
                        |_| {
                            callback();
                            ControlFlow::Continue(())
                        },
                        |_| panic!("ordinary input must not reach the journal callback"),
                    );
                }
            }
            assert_eq!(seen, 1);
            assert_eq!(cursor.get(), 8);
        }
    }
    #[test]
    fn cgroup_trace_bracket_actual_discovery_routes_apply_once() {
        for route in 0..3 {
            let (proof, view, pending) = cgroup_proof_cursor_fixture();
            let mut events = EventDrain::over_domain(
                ScriptedRecords::events([proof_call(view.pid(), 101, 11, 0)], 1),
                proof.test_events_domain(),
            );
            events.attach_trace_tap(proof.test_events_tap()).unwrap();
            events.poll(None, |_| ControlFlow::Continue(()));
            let source = CursorScript::scripted([discovery_bytes(&proof_lifecycle(
                view.pid(),
                150,
                DISCOVERY_KIND_EXEC,
            ))]);
            let mut drain = DiscoveryDrain::over_domain(source, proof.test_discovery_domain());
            drain.attach_trace_tap(proof.test_discovery_tap()).unwrap();
            match route {
                0 => assert!(matches!(drain.dequeue(), Some(DiscoveryItem::Record(_)))),
                1 => {
                    let mut staged = ProofSession::test_stage_once(&mut drain);
                    let stamps = proof.test_clock_calls();
                    assert!(matches!(staged.pop(), Some(DiscoveryItem::Record(_))));
                    assert_eq!(
                        proof.test_clock_calls(),
                        stamps,
                        "FIFO replay is not a second observation"
                    );
                }
                _ => {
                    assert_eq!(
                        poll_discovery_to_position(&mut drain, 8, Some(1), |_| {
                            ControlFlow::Continue(())
                        })
                        .unwrap(),
                        (false, true)
                    );
                }
            }
            assert_eq!(
                proof
                    .test_cgroup_snapshot(pending.id())
                    .unwrap()
                    .contradiction,
                Some(150)
            );
            assert_eq!(proof.test_horizon(), None);
            assert!(drain.dequeue().is_none());
            assert_eq!(proof.test_horizon(), Some(200));
        }
    }
    #[test]
    fn cgroup_trace_bracket_root_tail_error_releases_and_invalidates() {
        let (proof, view, pending) = cgroup_proof_cursor_fixture();
        let source = CursorScript::scripted([event_bytes(&proof_call(view.pid(), 101, 11, 0))]);
        let cursor = source.cursor.clone();
        let mut drain = EventDrain::over_domain(source, proof.test_events_domain());
        drain.attach_trace_tap(proof.test_events_tap()).unwrap();
        let mut tail = OwnedRootTail::new(
            crate::run::OriginalRootExit::test_reaped(proof.test_events_domain()),
            Instant::now() + Duration::from_secs(1),
        );
        drain.begin_root_tail(&mut tail).unwrap();
        assert!(
            drain
                .poll_root_tail(&mut tail, 1, |_| {
                    assert_eq!(cursor.get(), 0);
                    anyhow::bail!("ordinary callback error")
                })
                .is_err()
        );
        assert_eq!(cursor.get(), 8);
        assert_eq!(
            proof.test_problem(pending.id()),
            Some(TraceProofUnknown::LifecycleLoss)
        );
    }
    // Preparation only: intended insertion into leased events.rs after shared core RED.
    // Every test calls retained production decoder entrypoints; pure decode cannot witness.
    #[test]
    fn detailed_proof_all_event_decoders_stamp_witness() {
        for route in 0..4 {
            let proof = ProofSession::test_session();
            let pending = proof.test_pending(7, 9, 10);
            let event = proof_call(7, 20, 11, 0);
            let mut drain = EventDrain::over_domain(
                ScriptedRecords::events([event], 1),
                proof.test_events_domain(),
            );
            drain.attach_trace_tap(proof.test_events_tap()).unwrap();
            let mut seen = 0;
            match route {
                0 => {
                    drain.poll(Some(2), |_| {
                        seen += 1;
                        ControlFlow::Continue(())
                    });
                }
                1 => {
                    drain.poll_records(Some(2), |_| {
                        seen += 1;
                        ControlFlow::Continue(())
                    });
                }
                2 => {
                    poll_events_to_position(&mut drain, 8, Some(2), |_| {
                        seen += 1;
                        ControlFlow::Continue(())
                    })
                    .unwrap();
                }
                _ => {
                    let mut tail = OwnedRootTail::new(
                        crate::run::OriginalRootExit::test_reaped(proof.test_events_domain()),
                        Instant::now() + Duration::from_secs(1),
                    );
                    drain.begin_root_tail(&mut tail).unwrap();
                    drain
                        .poll_root_tail(&mut tail, 2, |_| {
                            seen += 1;
                            Ok(())
                        })
                        .unwrap();
                }
            }
            assert_eq!(seen, 1);
            assert_eq!(proof.test_witness(pending.id()), Some((11, 0, 20)));
        }
    }

    #[test]
    fn detailed_proof_busy_head_is_not_empty() {
        let proof = ProofSession::test_session();
        let _pending = proof.test_pending(7, 9, 10);
        let mut source = CursorScript::scripted([]);
        source.producer = 8;
        let mut drain = DiscoveryDrain::over_domain(source, proof.test_discovery_domain());
        drain.attach_trace_tap(proof.test_discovery_tap()).unwrap();
        assert!(drain.dequeue().is_none());
        assert!(discovery_head_pending(&drain));
        assert_eq!(proof.test_horizon(), None);
        drain.source.producer = 0;
        assert!(drain.dequeue().is_none());
        assert_eq!(proof.test_horizon(), Some(100));
    }

    #[test]
    fn detailed_proof_quantum_and_q_boundary_do_not_grant_horizon() {
        for post_q in [false, true] {
            let proof = ProofSession::test_session();
            let _pending = proof.test_pending(7, 9, 10);
            let record = proof_lifecycle(8, 20, DISCOVERY_KIND_EXEC);
            let mut drain = DiscoveryDrain::over_domain(
                CursorScript::scripted([discovery_bytes(&record)]),
                proof.test_discovery_domain(),
            );
            drain.attach_trace_tap(proof.test_discovery_tap()).unwrap();
            assert_eq!(
                poll_discovery_to_position(&mut drain, 8, Some(1), |_| ControlFlow::Continue(()))
                    .unwrap(),
                (false, true)
            );
            assert_eq!(proof.test_horizon(), None);
            if post_q {
                drain.source.producer = 16;
            }
            assert_eq!(
                poll_discovery_to_position(&mut drain, 8, Some(1), |_| ControlFlow::Continue(()))
                    .unwrap(),
                (post_q, false)
            );
            assert_eq!(proof.test_horizon(), if post_q { None } else { Some(100) });
        }
    }

    #[test]
    fn detailed_proof_quiesce_direct_dequeue_invalidates() {
        let proof = ProofSession::test_session();
        let pending = proof.test_pending(7, 9, 10);
        let record = proof_lifecycle(7, 9, DISCOVERY_KIND_EXEC);
        let mut drain = DiscoveryDrain::over_domain(
            ScriptedRecords::records([discovery_bytes(&record)], 1),
            proof.test_discovery_domain(),
        );
        drain.attach_trace_tap(proof.test_discovery_tap()).unwrap();
        assert!(matches!(drain.dequeue(), Some(DiscoveryItem::Record(_))));
        assert_eq!(
            proof.test_problem(pending.id()),
            Some(TraceProofUnknown::ExecChanged)
        );
        assert!(drain.dequeue().is_none());
        assert_eq!(proof.test_horizon(), Some(100));
    }

    #[test]
    fn detailed_proof_stage_and_replay_observe_lifecycle_once() {
        let proof = ProofSession::test_session();
        let _pending = proof.test_pending(7, 9, 10);
        let mut drain = DiscoveryDrain::over_domain(
            ScriptedRecords::records([vec![0]], 1),
            proof.test_discovery_domain(),
        );
        drain.attach_trace_tap(proof.test_discovery_tap()).unwrap();
        let mut fifo = ProofSession::test_stage_once(&mut drain);
        assert_eq!(proof.test_epoch(), 1);
        assert!(matches!(fifo.pop(), Some(DiscoveryItem::Malformed)));
        assert_eq!(
            proof.test_epoch(),
            1,
            "replay cannot apply malformed loss twice"
        );
        assert!(drain.dequeue().is_none());
        assert_eq!(proof.test_horizon(), Some(100));
    }

    #[test]
    fn detailed_proof_disabled_tap_has_no_extra_operations() {
        let source = CursorScript::scripted([event_bytes(&Event::default())]);
        let cursor = source.cursor.clone();
        let mut drain = EventDrain::over(source);
        let mut seen = 0;
        drain.poll(Some(2), |_| {
            assert_eq!(cursor.get(), 0);
            seen += 1;
            ControlFlow::Continue(())
        });
        assert_eq!(seen, 1);
        assert_eq!(drain.malformed(), 0);
        // A counting proof clock/source is never installed and performs zero new operations.
    }
    #[test]
    fn detailed_proof_enabled_root_tail_preserves_callback_cursor_and_error() {
        for failed_clock in [false, true] {
            let proof = ProofSession::test_session();
            let pending = proof.test_pending(7, 9, 10);
            if failed_clock {
                proof.test_set_time(u64::MAX);
            }
            let source = CursorScript::scripted([event_bytes(&proof_call(7, 20, 11, 0))]);
            let cursor = source.cursor.clone();
            let mut drain = EventDrain::over_domain(source, proof.test_events_domain());
            drain.attach_trace_tap(proof.test_events_tap()).unwrap();
            let mut tail = OwnedRootTail::new(
                crate::run::OriginalRootExit::test_reaped(proof.test_events_domain()),
                Instant::now() + Duration::from_secs(1),
            );
            drain.begin_root_tail(&mut tail).unwrap();
            assert!(
                drain
                    .poll_root_tail(&mut tail, 1, |_| {
                        assert_eq!(cursor.get(), 0);
                        anyhow::bail!("ordinary callback error")
                    })
                    .is_err()
            );
            assert_eq!(cursor.get(), 8);
            assert_eq!(proof.test_horizon(), None);
            assert_eq!(
                proof.test_problem(pending.id()),
                Some(TraceProofUnknown::LifecycleLoss)
            );
        }
    }
    #[test]
    fn detailed_proof_disabled_discovery_does_no_new_clock_or_positions() {
        let proof = ProofSession::test_session();
        let before = proof.test_clock_calls();
        let mut drain = DiscoveryDrain::over(CursorScript::scripted([vec![0]]));
        assert!(matches!(drain.dequeue(), Some(DiscoveryItem::Malformed)));
        assert!(drain.dequeue().is_none());
        assert_eq!(proof.test_clock_calls(), before);
        assert_eq!(drain.source.positions_reads.get(), 0);
        let mut enabled = DiscoveryDrain::over_domain(
            CursorScript::scripted([vec![0]]),
            proof.test_discovery_domain(),
        );
        enabled
            .attach_trace_tap(proof.test_discovery_tap())
            .unwrap();
        assert!(matches!(enabled.dequeue(), Some(DiscoveryItem::Malformed)));
        assert!(enabled.dequeue().is_none());
        assert_eq!(proof.test_clock_calls(), before + 2);
        assert_eq!(enabled.source.positions_reads.get(), 1);
    }
    #[test]
    fn detailed_proof_bounded_discovery_break_and_busy_never_complete() {
        let proof = ProofSession::test_session();
        let seed = proof.test_pending(7, 9, 10);
        let mut drain = DiscoveryDrain::over_domain(
            CursorScript::scripted([discovery_bytes(&proof_lifecycle(7, 9, DISCOVERY_KIND_EXEC))]),
            proof.test_discovery_domain(),
        );
        drain.attach_trace_tap(proof.test_discovery_tap()).unwrap();
        let mut callbacks = 0;
        assert_eq!(
            poll_discovery_to_position(&mut drain, 8, None, |_| {
                callbacks += 1;
                assert_eq!(
                    proof.test_problem(seed.id()),
                    Some(TraceProofUnknown::ExecChanged)
                );
                ControlFlow::Break(())
            })
            .unwrap(),
            (false, true)
        );
        assert_eq!(callbacks, 1);
        assert_eq!(proof.test_horizon(), None);
        assert_eq!(
            poll_discovery_to_position(&mut drain, 8, None, |_| panic!("already consumed"))
                .unwrap(),
            (false, false)
        );
        assert_eq!(proof.test_horizon(), Some(100));
        let other = ProofSession::test_session();
        let _seed = other.test_pending(7, 9, 10);
        let mut source = CursorScript::scripted([]);
        source.producer = 8;
        let mut busy = DiscoveryDrain::over_domain(source, other.test_discovery_domain());
        busy.attach_trace_tap(other.test_discovery_tap()).unwrap();
        assert!(
            poll_discovery_to_position(&mut busy, 8, None, |_| panic!("reserved head")).is_err()
        );
        assert_eq!(other.test_horizon(), None);
        assert_eq!(other.test_epoch(), 1);
    }
    fn discovery_bytes(record: &DiscoveryRecord) -> Vec<u8> {
        // SAFETY: the shared repr(C) record is transported as these exact raw
        // bytes by the kernel ring buffer.
        unsafe {
            std::slice::from_raw_parts(
                (record as *const DiscoveryRecord).cast::<u8>(),
                size_of::<DiscoveryRecord>(),
            )
            .to_vec()
        }
    }

    /// Mutation caught: DISCOVERY is decoded with Event's size/validator or
    /// malformed discovery records leak into the Task 6 consumer.
    #[test]
    fn discovery_decode_is_exact_and_independent_from_events() {
        let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.kind = DISCOVERY_KIND_LEADER_EXIT;
        record.pid_tgid = 7u64 << 32;
        let bytes = discovery_bytes(&record);
        assert_eq!(decode_discovery(&bytes).unwrap().pid_tgid, 7u64 << 32);
        assert!(decode_discovery(&bytes[..bytes.len() - 1]).is_none());
        let mut long = bytes.clone();
        long.push(0);
        assert!(decode_discovery(&long).is_none());

        let mut malformed = record;
        malformed.reserved_tail_zero[0] = 1;
        assert!(decode_discovery(&discovery_bytes(&malformed)).is_none());
    }

    /// Version metadata must not filter an acquired legacy prefix or compact
    /// sparse entries into different ordinals.
    #[test]
    fn discovery_decode_keeps_legacy_labels_and_sparse_ordinals() {
        use p11scope_ebpf_common::DISCOVERY_KIND_FUNCTION_LIST_RETURN;

        for (major, minor) in [(3, 0), (3, 1), (3, 2), (0, 0), (4, 0), (255, 255)] {
            for populated in [None, Some(0), Some(27), Some(67)] {
                let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
                record.kind = DISCOVERY_KIND_FUNCTION_LIST_RETURN;
                record.pid_tgid = (7u64 << 32) | 7;
                record.symbol_id = 1;
                record.table_ptr = 0x1000;
                record.version_major = major;
                record.version_minor = minor;
                record.usable_n = 68;
                record.completed_prefix = 68;
                record.pointers_attempted = 68;
                if let Some(ordinal) = populated {
                    record.pointers[ordinal] = 0x2000;
                }
                let bytes = discovery_bytes(&record);
                assert_eq!(bytes.len(), 920);
                let decoded = decode_discovery(&bytes).expect("an acquired legacy prefix");
                assert_eq!(
                    (decoded.version_major, decoded.version_minor),
                    (major, minor)
                );
                if let Some(ordinal) = populated {
                    assert_eq!(decoded.pointers[ordinal], 0x2000);
                }
                assert_eq!(
                    decoded.pointers.iter().filter(|word| **word != 0).count(),
                    usize::from(populated.is_some())
                );
                assert_eq!(decoded.usable_n, 68);
            }
        }
    }

    /// The wire's global capacity does not authorize a legacy getter to emit
    /// wider snapshots than its own bounded acquisition.
    #[test]
    fn discovery_decode_bounds_prefix_by_acquisition_origin() {
        use p11scope_ebpf_common::{
            DISCOVERY_KIND_FUNCTION_LIST_RETURN, DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN,
            DISCOVERY_KIND_INTERFACE_RETURN, DISCOVERY_NAME_EXACT_STANDARD,
            DISCOVERY_STATUS_READ_FAILURE, DISCOVERY_VERSION_V3_2,
        };

        for (kind, words, expected) in [
            (DISCOVERY_KIND_FUNCTION_LIST_RETURN, 68, true),
            (DISCOVERY_KIND_FUNCTION_LIST_RETURN, 69, false),
            (DISCOVERY_KIND_FUNCTION_LIST_RETURN, 104, false),
            (DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN, 104, true),
            (DISCOVERY_KIND_INTERFACE_RETURN, 104, true),
        ] {
            let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
            record.kind = kind;
            record.table_ptr = 0x1000;
            record.usable_n = words;
            record.completed_prefix = words;
            record.pointers_attempted = words;
            record.pointers[usize::from(words) - 1] = 0x2000;
            if kind == DISCOVERY_KIND_INTERFACE_RETURN {
                record.binding_id = 9;
                record.case_id = DISCOVERY_NAME_EXACT_STANDARD;
                record.name_class = DISCOVERY_NAME_EXACT_STANDARD;
                record.selection_version_class = DISCOVERY_VERSION_V3_2;
            } else {
                record.symbol_id = 1;
                record.version_major = 3;
                record.version_minor = 2;
                if kind == DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN {
                    record.symbol_id = 2;
                    record.name_class = DISCOVERY_NAME_EXACT_STANDARD;
                    record.announced_count = 1;
                }
            }
            assert_eq!(
                decode_discovery(&discovery_bytes(&record)).is_some(),
                expected,
                "origin={kind} words={words}"
            );
            if kind != DISCOVERY_KIND_FUNCTION_LIST_RETURN {
                record.pointers_attempted = 105;
                assert!(decode_discovery(&discovery_bytes(&record)).is_none());
            }
        }

        for attempted in [69, 104] {
            let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
            record.kind = DISCOVERY_KIND_FUNCTION_LIST_RETURN;
            record.symbol_id = 1;
            record.table_ptr = 0x1000;
            record.usable_n = 68;
            record.completed_prefix = 68;
            record.pointers_attempted = attempted;
            record.status_flags = DISCOVERY_STATUS_READ_FAILURE;
            record.pointers[67] = 0x2000;
            assert!(
                decode_discovery(&discovery_bytes(&record)).is_none(),
                "legacy attempted={attempted} completed=68"
            );
        }
    }

    /// Raw ring decoding must keep a nonempty read-failed prefix and its loss
    /// flag together instead of rejecting all the successfully acquired words.
    #[test]
    fn discovery_decode_keeps_nonempty_failed_read_prefix() {
        use p11scope_ebpf_common::{
            DISCOVERY_KIND_FUNCTION_LIST_RETURN, DISCOVERY_STATUS_READ_FAILURE,
        };

        for completed in [1, 3, 67] {
            let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
            record.kind = DISCOVERY_KIND_FUNCTION_LIST_RETURN;
            record.pid_tgid = (7u64 << 32) | 7;
            record.symbol_id = 1;
            record.table_ptr = 0x1000;
            record.version_major = 3;
            record.version_minor = 2;
            record.status_flags = DISCOVERY_STATUS_READ_FAILURE;
            record.usable_n = completed;
            record.completed_prefix = completed;
            record.pointers_attempted = completed + 1;
            record.pointers[usize::from(completed) - 1] = 0x2000;
            let decoded = decode_discovery(&discovery_bytes(&record))
                .expect("successfully read words survive a failed next-word read");
            assert_eq!(decoded.status_flags, DISCOVERY_STATUS_READ_FAILURE);
            assert_eq!(decoded.usable_n, completed);
            assert_eq!(decoded.completed_prefix, completed);
            assert_eq!(decoded.pointers_attempted, completed + 1);
            assert_eq!(decoded.pointers[usize::from(completed) - 1], 0x2000);
            assert!(
                decoded.pointers[usize::from(completed)..]
                    .iter()
                    .all(|word| *word == 0)
            );

            record.status_flags = 0;
            record.pointers_attempted = completed;
            assert!(decode_discovery(&discovery_bytes(&record)).is_some());

            record.status_flags = DISCOVERY_STATUS_READ_FAILURE;
            record.pointers_attempted = completed + 1;
            record.usable_n = 0;
            assert!(decode_discovery(&discovery_bytes(&record)).is_none());
            record.usable_n = completed;
            record.pointers[usize::from(completed)] = 0x3000;
            assert!(decode_discovery(&discovery_bytes(&record)).is_none());
        }
    }

    /// A reported 3.2 interface may end after the common 68 words or the
    /// 3.0-sized 92 words; neither failed extension erases that prefix.
    #[test]
    fn discovery_decode_keeps_failed_interface_extensions() {
        use p11scope_ebpf_common::{
            DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN, DISCOVERY_KIND_INTERFACE_RETURN,
            DISCOVERY_NAME_EXACT_STANDARD, DISCOVERY_STATUS_READ_FAILURE, DISCOVERY_VERSION_V3_2,
        };

        for kind in [
            DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN,
            DISCOVERY_KIND_INTERFACE_RETURN,
        ] {
            for completed in [68, 92] {
                let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
                record.kind = kind;
                record.pid_tgid = (7u64 << 32) | 7;
                record.table_ptr = 0x1000;
                record.name_class = DISCOVERY_NAME_EXACT_STANDARD;
                record.status_flags = DISCOVERY_STATUS_READ_FAILURE;
                record.usable_n = completed;
                record.completed_prefix = completed;
                record.pointers_attempted = completed + 1;
                record.pointers[usize::from(completed) - 1] = 0x2000;
                if kind == DISCOVERY_KIND_INTERFACE_RETURN {
                    record.binding_id = 9;
                    record.case_id = DISCOVERY_NAME_EXACT_STANDARD;
                    record.selection_version_class = DISCOVERY_VERSION_V3_2;
                } else {
                    record.symbol_id = 2;
                    record.announced_count = 1;
                    record.version_major = 3;
                    record.version_minor = 2;
                }
                let decoded = decode_discovery(&discovery_bytes(&record))
                    .expect("a readable prefix survives an unreadable interface extension");
                assert_eq!(decoded.usable_n, completed);
                assert_eq!(decoded.pointers[usize::from(completed) - 1], 0x2000);
                assert_eq!(decoded.status_flags, DISCOVERY_STATUS_READ_FAILURE);
            }
        }
    }

    /// A usable prefix does not relabel unknown interface metadata as a known
    /// version that could qualify for selection authority downstream.
    #[test]
    fn discovery_decode_keeps_unknown_interface_version_class() {
        use p11scope_ebpf_common::{
            DISCOVERY_KIND_INTERFACE_RETURN, DISCOVERY_NAME_EXACT_STANDARD, DISCOVERY_VERSION_OTHER,
        };

        let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.kind = DISCOVERY_KIND_INTERFACE_RETURN;
        record.binding_id = 9;
        record.case_id = DISCOVERY_NAME_EXACT_STANDARD;
        record.name_class = DISCOVERY_NAME_EXACT_STANDARD;
        record.selection_version_class = DISCOVERY_VERSION_OTHER;
        record.table_ptr = 0x1000;
        record.usable_n = 68;
        record.completed_prefix = 68;
        record.pointers_attempted = 68;
        record.pointers[67] = 0x2000;
        let decoded = decode_discovery(&discovery_bytes(&record))
            .expect("unknown metadata retains the acquired common prefix");
        assert_eq!(decoded.selection_version_class, DISCOVERY_VERSION_OTHER);
        assert_eq!(decoded.usable_n, 68);
        assert_eq!(decoded.pointers[67], 0x2000);
    }

    /// Partial prefixes do not relax private-hook, field ownership, or raw
    /// buffer bounds when records cross the actual events decoder.
    #[test]
    fn discovery_decode_rejects_malformed_partial_prefix_twins() {
        use p11scope_ebpf_common::{
            DISCOVERY_KIND_FUNCTION_LIST_RETURN, DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN,
            DISCOVERY_NAME_OTHER, DISCOVERY_STATUS_READ_FAILURE,
        };

        let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.kind = DISCOVERY_KIND_FUNCTION_LIST_RETURN;
        record.symbol_id = 1;
        record.table_ptr = 0x1000;
        record.status_flags = DISCOVERY_STATUS_READ_FAILURE;
        record.pointers_attempted = 4;
        record.completed_prefix = 3;
        record.usable_n = 3;
        record.pointers[2] = 0x2000;
        assert!(decode_discovery(&discovery_bytes(&record)).is_some());

        for mutate in [
            |value: &mut DiscoveryRecord| value.symbol_id = 0,
            |value: &mut DiscoveryRecord| value.usable_n = 2,
            |value: &mut DiscoveryRecord| value.usable_n = 4,
            |value: &mut DiscoveryRecord| value.pointers_attempted = 2,
            |value: &mut DiscoveryRecord| value.pointers_attempted = 105,
            |value: &mut DiscoveryRecord| value.pointers[3] = 0x3000,
            |value: &mut DiscoveryRecord| value.reserved_zero[0] = 1,
        ] {
            let mut malformed = record;
            mutate(&mut malformed);
            assert!(decode_discovery(&discovery_bytes(&malformed)).is_none());
        }
        let bytes = discovery_bytes(&record);
        assert!(decode_discovery(&bytes[..919]).is_none());
        let mut oversized = bytes;
        oversized.push(0);
        assert!(decode_discovery(&oversized).is_none());

        record.kind = DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN;
        record.symbol_id = 2;
        record.name_class = DISCOVERY_NAME_OTHER;
        record.announced_count = 1;
        assert!(decode_discovery(&discovery_bytes(&record)).is_none());
    }

    #[test]
    fn exec_task_decode_keeps_920_byte_transport_and_private_finite_class() {
        let mut record = proof_lifecycle(7, 9, DISCOVERY_KIND_EXEC);
        for class in 0..=2 {
            record.case_id = class;
            let bytes = discovery_bytes(&record);
            assert_eq!(bytes.len(), 920);
            assert_eq!(bytes[865], class);
            assert_eq!(decode_discovery(&bytes).unwrap().case_id, class);
            assert!(decode_discovery(&bytes[..919]).is_none());
            let mut long = bytes;
            long.push(0);
            assert!(decode_discovery(&long).is_none());
        }
        for class in 3..=u8::MAX {
            record.case_id = class;
            assert!(decode_discovery(&discovery_bytes(&record)).is_none());
        }
        record.case_id = 1;
        for pid_tgid in [0, 7 << 32, (7 << 32) | 8, (1 << 63) | (1 << 31)] {
            record.pid_tgid = pid_tgid;
            assert!(decode_discovery(&discovery_bytes(&record)).is_none());
        }
        record.pid_tgid = (7 << 32) | 7;
        record.reserved_tail_zero[0] = 1;
        assert!(decode_discovery(&discovery_bytes(&record)).is_none());
        record.reserved_tail_zero[0] = 0;
        record.announced_count = 1;
        assert!(decode_discovery(&discovery_bytes(&record)).is_none());
    }

    #[test]
    fn exec_generation_decode_retains_only_the_bounded_private_ticket() {
        let mut record = proof_lifecycle(7, 9, DISCOVERY_KIND_EXEC);
        for ticket in [0, 1, p11scope_ebpf_common::IMAGE_IDENTITY_TICKET_LIMIT] {
            record.binding_id = ticket;
            let bytes = discovery_bytes(&record);
            assert_eq!(bytes.len(), 920);
            assert_eq!(&bytes[912..920], &ticket.to_ne_bytes());
            assert_eq!(decode_discovery(&bytes).unwrap().binding_id, ticket);
            let mut reserved = record;
            reserved.reserved_zero[0] = 1;
            assert!(decode_discovery(&discovery_bytes(&reserved)).is_none());
        }
        for ticket in [
            p11scope_ebpf_common::IMAGE_IDENTITY_TICKET_LIMIT + 1,
            u64::MAX,
        ] {
            record.binding_id = ticket;
            assert!(decode_discovery(&discovery_bytes(&record)).is_none());
        }
        record.binding_id = 1;
        record.kind = DISCOVERY_KIND_LEADER_EXIT;
        assert!(decode_discovery(&discovery_bytes(&record)).is_none());
    }

    /// Regression: one retained reader advances through backlog once, rejects
    /// malformed bytes once, and stays empty after the queue is consumed.
    #[test]
    fn retained_discovery_consumer_spans_valid_malformed_backlog_and_empty_polls() {
        let mut first: DiscoveryRecord = unsafe { std::mem::zeroed() };
        first.kind = DISCOVERY_KIND_LEADER_EXIT;
        first.pid_tgid = 7u64 << 32;
        let mut second = first;
        second.pid_tgid = 11u64 << 32;
        let records = [
            discovery_bytes(&first),
            vec![0u8; 3],
            discovery_bytes(&second),
        ];
        let mut drain = DiscoveryDrain::over(ScriptedRecords::records(records, 3));

        let Some(DiscoveryItem::Record(record)) = drain.dequeue() else {
            panic!("first valid discovery record was not dequeued");
        };
        assert_eq!(record.pid_tgid, 7u64 << 32);
        assert_eq!(drain.source().remaining(), 2, "backlog stays on one cursor");
        assert!(matches!(drain.dequeue(), Some(DiscoveryItem::Malformed)));
        assert_eq!(drain.source().remaining(), 1);
        let Some(DiscoveryItem::Record(record)) = drain.dequeue() else {
            panic!("second valid discovery record was not dequeued");
        };
        assert_eq!(record.pid_tgid, 11u64 << 32);
        assert_eq!(drain.source().remaining(), 0);
        assert!(drain.dequeue().is_none());
        assert!(drain.dequeue().is_none());
    }

    fn consumed_discovery_record(pid_tgid: u64) -> Vec<u8> {
        let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.kind = DISCOVERY_KIND_LEADER_EXIT;
        record.pid_tgid = pid_tgid;
        discovery_bytes(&record)
    }

    /// RED twin: every discovery dequeue counts toward the cross-check,
    /// valid and malformed alike; empty reads count nothing.
    #[test]
    fn discovery_dequeue_counts_every_taken_record() {
        let mut drain = DiscoveryDrain::over(ScriptedRecords::records(
            [
                consumed_discovery_record(7u64 << 32),
                vec![7u8; 3],
                consumed_discovery_record(11u64 << 32),
            ],
            3,
        ));
        assert_eq!(drain.consumed(), 0);
        assert!(matches!(drain.dequeue(), Some(DiscoveryItem::Record(_))));
        assert_eq!(drain.consumed(), 1);
        assert!(matches!(drain.dequeue(), Some(DiscoveryItem::Malformed)));
        assert_eq!(drain.consumed(), 2);
        assert!(matches!(drain.dequeue(), Some(DiscoveryItem::Record(_))));
        assert_eq!(drain.consumed(), 3);
        assert!(drain.dequeue().is_none());
        assert!(drain.dequeue().is_none());
        assert_eq!(drain.consumed(), 3);
    }

    /// RED twin: the bounded discovery poll counts each delivered item,
    /// including the one a breaking callback already took.
    #[test]
    fn discovery_bounded_poll_counts_delivered_items() {
        let mut drain = DiscoveryDrain::over(ScriptedRecords::records(
            [
                consumed_discovery_record(7u64 << 32),
                consumed_discovery_record(11u64 << 32),
            ],
            2,
        ));
        let (post_q, backlog) =
            poll_discovery_to_position(&mut drain, 16, Some(8), |_| ControlFlow::Continue(()))
                .unwrap();
        assert_eq!((post_q, backlog), (false, false));
        assert_eq!(drain.consumed(), 2);

        let mut drain = DiscoveryDrain::over(ScriptedRecords::records(
            [
                consumed_discovery_record(7u64 << 32),
                consumed_discovery_record(11u64 << 32),
            ],
            2,
        ));
        let (post_q, backlog) =
            poll_discovery_to_position(&mut drain, 16, Some(8), |_| ControlFlow::Break(()))
                .unwrap();
        assert_eq!((post_q, backlog), (false, true));
        assert_eq!(drain.consumed(), 1);
    }

    fn consumed_event(slot: u32) -> Vec<u8> {
        event_bytes(&Event {
            event_type: event_type::CALL,
            slot,
            ..Default::default()
        })
    }

    /// RED twin: the live poll counts every taken record — valid,
    /// malformed, and the one a breaking callback already took.
    #[test]
    fn events_poll_counts_valid_malformed_and_break() {
        let mut drain = EventDrain::over(ScriptedRecords::records(
            [consumed_event(1), vec![7u8; 3], consumed_event(2)],
            3,
        ));
        assert!(!drain.poll(Some(8), |_| ControlFlow::Continue(())));
        assert_eq!(drain.malformed(), 1);
        assert_eq!(drain.consumed(), 3);

        let mut drain = EventDrain::over(ScriptedRecords::records(
            [consumed_event(1), consumed_event(2)],
            2,
        ));
        assert!(drain.poll(Some(8), |_| ControlFlow::Break(())));
        assert_eq!(drain.consumed(), 1);
    }

    /// RED twin: the whole-record poll counts like the live poll.
    #[test]
    fn events_poll_records_counts() {
        let mut drain = EventDrain::over(ScriptedRecords::records(
            [consumed_event(1), vec![7u8; 3]],
            2,
        ));
        assert!(!drain.poll_records(Some(8), |_| ControlFlow::Continue(())));
        assert_eq!(drain.consumed(), 2);
    }

    /// RED twin: the object poll counts every taken record; decode
    /// failures still spent the take.
    #[test]
    fn events_poll_object_records_counts() {
        use p11scope_ebpf_common::object_wire::publish_object_descriptors;
        let rows = publish_object_descriptors();
        let mut drain = EventDrain::over(ScriptedRecords::records([vec![7u8; 3]], 1));
        assert!(!drain.poll_object_records(Some(8), &rows, |_| ControlFlow::Continue(())));
        assert_eq!(drain.consumed(), 1);
    }

    /// RED twin: the dispatch poll counts every taken record once.
    #[test]
    fn events_poll_dispatched_quantum_counts() {
        use p11scope_ebpf_common::object_wire::publish_object_descriptors;
        let rows = publish_object_descriptors();
        let mut drain = EventDrain::over(ScriptedRecords::records(
            [consumed_event(1), vec![7u8; 3]],
            2,
        ));
        let outcome = drain.poll_dispatched_quantum(
            Some(8),
            &rows,
            |_| ControlFlow::Continue(()),
            |_| ControlFlow::Continue(()),
        );
        assert!(!outcome.backlog);
        assert_eq!(outcome.attempted, 2);
        assert_eq!(drain.consumed(), 2);
    }

    /// RED twin: the root-tail poll counts every reduced record.
    #[test]
    fn events_root_tail_counts_reduced_records() {
        let domain = EventsDomain::test_standin(0xc011);
        let mut drain = EventDrain::over_domain(
            ScriptedRecords::records([consumed_event(1), consumed_event(2)], 2),
            domain.clone(),
        );
        let (progress, seen) = root_tail_to_end(&mut drain, domain);
        assert_eq!(progress.unwrap(), RootTailProgress::Reached);
        assert_eq!(seen.len(), 2);
        assert_eq!(drain.consumed(), 2);
    }

    /// RED twin: every bounded terminal poll counts what it delivers.
    #[test]
    fn events_bounded_polls_count_delivered_items() {
        use p11scope_ebpf_common::object_wire::publish_object_descriptors;
        let rows = publish_object_descriptors();
        for route in 0..4u8 {
            let mut drain = EventDrain::over_test_domain(
                ScriptedRecords::records([consumed_event(1), vec![7u8; 3]], 2),
                0xc0de,
            );
            match route {
                0 => {
                    let (post_q, backlog) =
                        poll_events_to_position(&mut drain, 16, Some(8), |_| {
                            ControlFlow::Continue(())
                        })
                        .unwrap();
                    assert_eq!((post_q, backlog), (false, false));
                }
                1 => {
                    let (post_q, backlog) =
                        poll_records_to_position(&mut drain, 16, Some(8), |_| {
                            ControlFlow::Continue(())
                        })
                        .unwrap();
                    assert_eq!((post_q, backlog), (false, false));
                }
                2 => {
                    let (post_q, backlog) =
                        poll_object_records_to_position(&mut drain, 16, Some(8), &rows, |_| {
                            ControlFlow::Continue(())
                        })
                        .unwrap();
                    assert_eq!((post_q, backlog), (false, false));
                }
                _ => {
                    let (post_q, backlog) = poll_dispatched_records_to_position(
                        &mut drain,
                        16,
                        Some(8),
                        &rows,
                        |_| ControlFlow::Continue(()),
                        |_| ControlFlow::Continue(()),
                    )
                    .unwrap();
                    assert_eq!((post_q, backlog), (false, false));
                }
            }
            assert_eq!(drain.consumed(), 2, "route {route} undercounts");
        }
    }

    /// RED twin: staged-but-unpopped items left the ring, so the
    /// ring-exit total counts them while `consumed` waits for the pop.
    #[test]
    fn staged_ring_exited_counts_queue_before_the_pop() {
        let pushed = vec![consumed_event(1), consumed_event(2), consumed_event(3)];
        let mut drain = staged_script(pushed, 3, 1024, 1024 * 1024);
        assert_eq!(drain.consumed(), 0);
        assert_eq!(drain.ring_exited(), 0);
        let outcome = drain.stage_events(2, None);
        assert_eq!(outcome.staged, 2);
        assert_eq!(drain.consumed(), 0);
        assert_eq!(drain.ring_exited(), 2);
        assert!(drain.poll(Some(2), |_| ControlFlow::Continue(())));
        assert_eq!(drain.consumed(), 2);
        assert_eq!(drain.ring_exited(), 2);
        assert!(!drain.poll(Some(2), |_| ControlFlow::Continue(())));
        assert_eq!(drain.consumed(), 3);
        assert_eq!(drain.ring_exited(), 3);
    }

    // ------------------------------------------------------------------
    // END+length dispatch twins (v0.8.0 keymeta Task 2, spec §8.3).
    // ------------------------------------------------------------------

    /// A tracked absent-tail C_Sign END (632 bytes) extended with a valid
    /// S trailer into the 648-byte END+length form, via the actual
    /// journal fixtures (no hand-built payload).
    fn length_end_wire_twin() -> Vec<u8> {
        use crate::semantics_objects::journal::tests;
        use p11scope_ebpf_common::evidence_table::{
            LENGTH_KIND_SCELL, LENGTH_STATUS_OK, LENGTH_TRAILER_VERSION,
        };
        use p11scope_ebpf_common::object_journal::{
            JOURNAL_END_FULL_BYTES, JOURNAL_END_LENGTH_BYTES, LengthTrailer,
        };
        let function = tests::function_id("C_Sign");
        let begin = tests::begin_bytes(1, 1, function, 0);
        let mut full = tests::end_bytes_absent(&begin, 0, tests::ENTRY_NS + 100);
        // The fixture leaves the payload's target function zero; the
        // producer fills it from START, and the trailer row-match reads
        // it (payload offset 108: Event.target_function).
        full[24 + 108..24 + 112].copy_from_slice(&function.to_le_bytes());
        let trailer = LengthTrailer {
            version: LENGTH_TRAILER_VERSION,
            kind: LENGTH_KIND_SCELL,
            status: LENGTH_STATUS_OK,
            reserved: [0; 4],
            value: 256,
        };
        // SAFETY: the frozen repr(C) trailer holds only initialized
        // integer fields; its exact 16-byte layout is pinned in
        // ebpf-common, and the journal validator re-checks it below.
        let trailer_bytes: &[u8] = unsafe {
            std::slice::from_raw_parts((&trailer as *const LengthTrailer).cast::<u8>(), 16)
        };
        let mut wire = vec![0u8; JOURNAL_END_LENGTH_BYTES];
        wire[..JOURNAL_END_FULL_BYTES].copy_from_slice(&full);
        wire[2..4].copy_from_slice(&(JOURNAL_END_LENGTH_BYTES as u16).to_le_bytes());
        wire[JOURNAL_END_FULL_BYTES..].copy_from_slice(trailer_bytes);
        wire
    }

    /// The 648 form dispatches to the journal consumer (once, never
    /// ordinary, never malformed) on both poll paths; its projected
    /// payload equals the base END's payload.
    #[test]
    fn journal_dispatch_accepts_end_length_form() {
        use p11scope_ebpf_common::object_journal::decode_journal_record;
        use p11scope_ebpf_common::object_wire::publish_object_descriptors;
        let rows = publish_object_descriptors();
        let wire = length_end_wire_twin();
        // Decode-level positive control first.
        let Some(JournalRecord::End(end)) = decode_journal_record(&wire, &rows) else {
            panic!("the 648 form decodes");
        };
        assert!(end.length());
        assert_eq!(end.length_trailer().unwrap().value, 256);
        let expected = project_journal_end_payload(&end, &rows).unwrap();
        // Unbounded poll routes to journal.
        let source = CursorScript::scripted([wire.clone()]);
        let mut drain = EventDrain::over(source);
        let mut journaled = 0;
        let poll = drain.poll_dispatched_quantum(
            Some(2),
            &rows,
            |_| panic!("a tracked 648 END never routes ordinary"),
            |record| {
                let JournalRecord::End(record) = record else {
                    panic!("648 routes as END");
                };
                assert!(record.length());
                assert_eq!(record.length_trailer().unwrap().value, 256);
                let projected = project_journal_end_payload(&record, &rows).unwrap();
                assert!(projected.same_decoded_payload(&expected));
                journaled += 1;
                ControlFlow::Continue(())
            },
        );
        assert_eq!(
            poll,
            DispatchPoll {
                attempted: 1,
                backlog: false
            }
        );
        assert_eq!(journaled, 1);
        assert_eq!(drain.malformed(), 0);
        // Bounded poll routes identically.
        let source = CursorScript::scripted([wire]);
        let mut drain = EventDrain::over(source);
        let mut journaled = 0;
        let (reached, backlog) = poll_dispatched_records_to_position(
            &mut drain,
            8,
            Some(2),
            &rows,
            |_| panic!("a tracked 648 END never routes ordinary"),
            |record| {
                let JournalRecord::End(record) = record else {
                    panic!("648 routes as END");
                };
                assert!(record.length());
                journaled += 1;
                ControlFlow::Continue(())
            },
        )
        .unwrap();
        assert!(!reached && !backlog);
        assert_eq!(journaled, 1);
        assert_eq!(drain.malformed(), 0);
    }

    /// The dropped carriers (488/760/600) and every neighbor stay
    /// malformed on both poll paths: they reach neither consumer and
    /// count exactly once each.
    #[test]
    fn journal_dispatch_rejects_dropped_carriers_and_neighbors() {
        use p11scope_ebpf_common::object_wire::publish_object_descriptors;
        let rows = publish_object_descriptors();
        let good = length_end_wire_twin();
        let mut wires = Vec::new();
        for len in [488usize, 760, 600, 487, 489, 647, 649] {
            let mut wire = vec![0u8; len];
            let kept = len.min(good.len());
            wire[..kept].copy_from_slice(&good[..kept]);
            wire[2..4].copy_from_slice(&(len as u16).to_le_bytes());
            wires.push(wire);
        }
        for bounded in [false, true] {
            let source = CursorScript::scripted(wires.clone());
            let mut drain = EventDrain::over(source);
            if bounded {
                let (reached, backlog) = poll_dispatched_records_to_position(
                    &mut drain,
                    8 * wires.len(),
                    Some(wires.len() + 1),
                    &rows,
                    |_| panic!("malformed records never route ordinary"),
                    |_| panic!("malformed records never route journal"),
                )
                .unwrap();
                assert!(!reached && !backlog);
            } else {
                let poll = drain.poll_dispatched_quantum(
                    Some(wires.len() + 1),
                    &rows,
                    |_| panic!("malformed records never route ordinary"),
                    |_| panic!("malformed records never route journal"),
                );
                assert_eq!(
                    poll,
                    DispatchPoll {
                        attempted: wires.len(),
                        backlog: false
                    }
                );
            }
            assert_eq!(drain.malformed(), wires.len() as u64, "bounded={bounded}");
        }
    }

    /// Legacy forms route exactly as before: BEGIN/END/compact ENDs to
    /// journal, 368/608 records to ordinary, malformed 0. The 648 arm
    /// adds a form without moving any existing one.
    #[test]
    fn journal_dispatch_keeps_legacy_forms() {
        use crate::semantics_objects::journal::tests;
        use p11scope_ebpf_common::object_journal::{
            JOURNAL_BEGIN_BYTES, JOURNAL_END_COMPACT_BYTES, JOURNAL_END_FULL_BYTES,
            pack_compact_end,
        };
        use p11scope_ebpf_common::object_wire::publish_object_descriptors;
        let rows = publish_object_descriptors();
        let function = tests::function_id("C_Sign");
        let begin = tests::begin_bytes(1, 1, function, 0).to_vec();
        assert_eq!(begin.len(), JOURNAL_BEGIN_BYTES);
        let full = tests::end_bytes_absent(&begin_bytes_for_legacy(), 0, tests::ENTRY_NS + 100);
        assert_eq!(full.len(), JOURNAL_END_FULL_BYTES);
        let compact = pack_compact_end(1, 1, full[5], &full[24..])
            .expect("the absent-tail payload is compact eligible")
            .to_vec();
        assert_eq!(compact.len(), JOURNAL_END_COMPACT_BYTES);
        let event_368 = event_bytes(&Event {
            event_type: event_type::CALL,
            slot: 12,
            ..Default::default()
        });
        assert_eq!(event_368.len(), 368);
        let record_608 = ordinary_object_transport_record(12);
        assert_eq!(record_608.len(), 608);
        let source = CursorScript::scripted([begin, full.to_vec(), compact, event_368, record_608]);
        let mut drain = EventDrain::over(source);
        let mut journaled = 0;
        let mut ordinaries = 0;
        let poll = drain.poll_dispatched_quantum(
            Some(8),
            &rows,
            |_| {
                ordinaries += 1;
                ControlFlow::Continue(())
            },
            |_| {
                journaled += 1;
                ControlFlow::Continue(())
            },
        );
        assert_eq!(
            poll,
            DispatchPoll {
                attempted: 5,
                backlog: false
            }
        );
        assert_eq!(journaled, 3, "BEGIN + END + compact END route journal");
        assert_eq!(ordinaries, 2, "368 + 608 route ordinary");
        assert_eq!(drain.malformed(), 0);
    }

    fn begin_bytes_for_legacy() -> [u8; 224] {
        use crate::semantics_objects::journal::tests;
        let function = tests::function_id("C_Sign");
        tests::begin_bytes(1, 1, function, 0)
    }
}

#[cfg(test)]
pub(crate) mod root_fence_tests {
    use super::*;
    use std::{
        cell::Cell,
        collections::VecDeque,
        rc::Rc,
        time::{Duration, Instant},
    };
    pub(crate) struct Source {
        pub(crate) cursor: Rc<Cell<usize>>,
        pub(crate) producer: usize,
        pub(crate) capacity: usize,
        pub(crate) records: VecDeque<Option<Vec<u8>>>,
        pub(crate) busy: bool,
    }
    pub(crate) struct Item {
        bytes: Vec<u8>,
        cursor: Rc<Cell<usize>>,
    }
    impl Deref for Item {
        type Target = [u8];
        fn deref(&self) -> &[u8] {
            &self.bytes
        }
    }
    impl Drop for Item {
        fn drop(&mut self) {
            self.cursor.set(self.cursor.get().wrapping_add(8));
        }
    }
    fn forbidden_ordinary_read() -> Option<Vec<u8>> {
        panic!("ordinary read bypassed the root fence")
    }
    impl RecordSource for Source {
        fn next_record(&mut self) -> Option<impl Deref<Target = [u8]> + '_> {
            forbidden_ordinary_read()
        }
    }
    impl BoundedRecordSource for Source {
        fn positions(&self) -> aya::maps::ring_buf::RingBufPositions {
            aya::maps::ring_buf::RingBufPositions {
                consumer: self.cursor.get(),
                producer: self.producer,
                capacity: self.capacity,
            }
        }
        fn consumer(&self) -> usize {
            self.cursor.get()
        }
        fn bounded_record(
            &mut self,
            stop: usize,
        ) -> Result<BoundedRecord<impl Deref<Target = [u8]> + '_>> {
            if self.cursor.get() == stop {
                return Ok(BoundedRecord::Reached);
            }
            if self.busy {
                return Ok(BoundedRecord::Pending);
            }
            match self.records.pop_front() {
                Some(Some(bytes)) => Ok(BoundedRecord::Item(Item {
                    bytes,
                    cursor: self.cursor.clone(),
                })),
                Some(None) => {
                    self.cursor.set(self.cursor.get().wrapping_add(8));
                    Ok(BoundedRecord::Pending)
                }
                None => Ok(BoundedRecord::Pending),
            }
        }
    }
    pub(crate) fn source(events: impl IntoIterator<Item = Event>) -> Source {
        let records: VecDeque<_> = events.into_iter().map(|e| Some(event_bytes(&e))).collect();
        Source {
            producer: records.len() * 8,
            cursor: Rc::new(Cell::new(0)),
            capacity: 4096,
            records,
            busy: false,
        }
    }
    fn tail(domain: EventsDomain) -> OwnedRootTail {
        OwnedRootTail::new(
            crate::run::OriginalRootExit::test_reaped(domain),
            Instant::now() + Duration::from_secs(1),
        )
    }
    #[test]
    fn root_fence_fixed_boundary_resumes_after_callback_and_drop() {
        let domain = EventsDomain::test_standin(101);
        let mut source = source([Event::default(); 3]);
        source.producer = 16; // The third record is a later reservation.
        let cursor = source.cursor.clone();
        let mut tail = tail(domain.clone());
        let mut drain = EventDrain::over_domain(source, domain.clone());
        drain.begin_root_tail(&mut tail).unwrap();
        let mut callbacks = 0;
        assert_eq!(
            drain
                .poll_root_tail(&mut tail, 1, |_| {
                    assert_eq!(cursor.get(), 0);
                    callbacks += 1;
                    Ok(())
                })
                .unwrap(),
            RootTailProgress::Yielded
        );
        let mut source = drain.source;
        source.producer = 24;
        let mut drain = EventDrain::over_domain(source, domain);
        assert_eq!(
            drain
                .poll_root_tail(&mut tail, 1, |_| {
                    assert_eq!(cursor.get(), 8);
                    callbacks += 1;
                    Ok(())
                })
                .unwrap(),
            RootTailProgress::Reached
        );
        assert_eq!(
            (callbacks, cursor.get(), drain.source.records.len()),
            (2, 16, 1)
        );
        assert!(tail.complete().is_ok());
    }
    /// I1: the root-tail deadline scales with the snapshot distance, so a
    /// full ring at the child's exit is not cut at the fixed 1 s timeout.
    #[test]
    fn root_tail_deadline_grows_with_the_snapshot() {
        assert_eq!(root_tail_decode_budget(0), Duration::ZERO);
        assert_eq!(root_tail_decode_budget(1), Duration::from_micros(128));
        assert!(root_tail_decode_budget(32 << 20) >= Duration::from_secs(4));
        assert_eq!(
            root_tail_decode_budget(64 << 20),
            Duration::from_micros(128 * 65536)
        );
        assert_eq!(
            root_tail_decode_budget(usize::MAX),
            Duration::from_micros(128) * u32::MAX
        );
        let domain = EventsDomain::test_standin(104);
        let mut tail = tail(domain.clone());
        let before = tail.deadline;
        let mut source = source([Event::default()]);
        // Only the snapshot distance matters here; nothing is reduced.
        source.capacity = 1 << 20;
        source.producer = 512 << 10;
        let distance = source.producer;
        let mut drain = EventDrain::over_domain(source, domain);
        drain.begin_root_tail(&mut tail).unwrap();
        assert!(distance > 0);
        assert_eq!(tail.deadline, before + root_tail_decode_budget(distance));
    }

    /// I1: a passed deadline abandons only the retirement, named, and wins
    /// over a concurrent signal; a reached prefix ignores the deadline.
    #[test]
    fn root_tail_deadline_abandons_instead_of_failing() {
        let domain = EventsDomain::test_standin(105);
        let mut tail = OwnedRootTail::new(
            crate::run::OriginalRootExit::test_reaped(domain),
            Instant::now(),
        );
        assert_eq!(tail.abandonment(false, None).unwrap(), None);
        assert_eq!(
            tail.abandonment(true, Some(Instant::now())).unwrap(),
            Some((RootTailAbandon::Deadline, 0))
        );
        assert!(tail.abandonment(false, None).is_err());
        // The full-ring-at-exit case: the deadline alone, no signal pending.
        let mut tail = tail_with_deadline(EventsDomain::test_standin(107), Instant::now());
        assert_eq!(
            tail.abandonment(false, Some(Instant::now())).unwrap(),
            Some((RootTailAbandon::Deadline, 0))
        );
        let domain = EventsDomain::test_standin(106);
        let mut tail = tail_with_deadline(domain, Instant::now() + Duration::from_secs(3600));
        assert_eq!(
            tail.abandonment(true, Some(Instant::now())).unwrap(),
            Some((RootTailAbandon::Cancelled, 0))
        );
    }

    fn tail_with_deadline(domain: EventsDomain, deadline: Instant) -> OwnedRootTail {
        OwnedRootTail::new(crate::run::OriginalRootExit::test_reaped(domain), deadline)
    }

    #[test]
    fn root_fence_foreign_cursor_busy_timeout_cancel_and_reduction_refuse_completion() {
        for failure in 0..5 {
            let domain = EventsDomain::test_standin(102);
            let mut tail = tail(domain.clone());
            let mut drain = EventDrain::over_domain(source([Event::default()]), domain);
            drain.begin_root_tail(&mut tail).unwrap();
            match failure {
                0 => drain.domain = Some(EventsDomain::test_standin(103)),
                1 => drain.source.cursor.set(8),
                2 => {
                    drain.source.busy = true;
                    assert_eq!(
                        drain.poll_root_tail(&mut tail, 1, |_| Ok(())).unwrap(),
                        RootTailProgress::Pending
                    );
                    tail.check(false, Instant::now() + Duration::from_secs(2))
                        .unwrap_err();
                }
                3 => {
                    tail.check(true, Instant::now()).unwrap_err();
                }
                _ => {}
            }
            assert!(
                drain
                    .poll_root_tail(&mut tail, 1, |_| if failure == 4 {
                        anyhow::bail!("reducer failed")
                    } else {
                        Ok(())
                    })
                    .is_err()
            );
            assert!(tail.complete().is_err());
        }
    }
    #[test]
    fn root_fence_crossed_progress_and_resnapshot_never_complete() {
        for resnapshot in [false, true] {
            let domain = EventsDomain::test_standin(105);
            let mut tail = tail(domain.clone());
            let mut drain = EventDrain::over_domain(source([Event::default()]), domain);
            drain.begin_root_tail(&mut tail).unwrap();
            if resnapshot {
                drain.source.producer = 16;
                assert!(drain.begin_root_tail(&mut tail).is_err());
            } else {
                let cursor = drain.source.cursor.clone();
                assert!(
                    drain
                        .poll_root_tail(&mut tail, 1, |_| {
                            cursor.set(8);
                            Ok(())
                        })
                        .is_err()
                );
            }
            assert!(tail.complete().is_err());
        }
    }

    #[test]
    fn root_fence_zero_wrapping_discard_malformed_and_invalid_boundaries() {
        for (start, stop, valid) in [
            (0, 0, true),
            (usize::MAX - 7, 8, true),
            (0, 4096, false),
            (1, 8, false),
            (0, 7, false),
        ] {
            let domain = EventsDomain::test_standin(104);
            let mut tail = tail(domain.clone());
            let mut source = source([]);
            source.cursor.set(start);
            source.producer = stop;
            source.records.extend([None, Some(vec![1])]);
            let mut drain = EventDrain::over_domain(source, domain);
            assert_eq!(drain.begin_root_tail(&mut tail).is_ok(), valid);
            if !valid {
                assert!(tail.complete().is_err());
                continue;
            }
            loop {
                if drain.poll_root_tail(&mut tail, 1, |_| Ok(())).unwrap()
                    == RootTailProgress::Reached
                {
                    break;
                }
            }
            assert_eq!(drain.source.cursor.get(), stop);
            assert_eq!(drain.malformed(), u64::from(start != stop));
            assert!(tail.complete().is_ok());
        }
    }
}
