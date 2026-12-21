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
        let empty_positions = if decoded.is_none()
            && (self.pid_lifecycle_tap.is_some() || self.trace_tap.is_some())
        {
            Some(self.source.positions())
        } else {
            None
        };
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
mod tests;

#[cfg(test)]
pub(crate) mod root_fence_tests;
