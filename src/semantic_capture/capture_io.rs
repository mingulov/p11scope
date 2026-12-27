//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantic_capture.rs

use super::*;

/// Only I/O is substituted in tests; all decisions use the same tick below.
pub(super) trait CaptureIo {
    fn domain(&self) -> Option<NativeDomainId>;
    fn now(&self) -> Instant;
    fn collect(&mut self, limit: usize) -> Collection;
    fn health(&mut self) -> Result<Health, HealthReadError>;
    fn raise_fault(&mut self) -> Result<u64, ()>;
    /// Hook recursion-miss total and the fault raises those misses caused
    /// (counts only). Read after `health`; fixtures without hooks report none.
    fn hook_miss_totals(&mut self) -> (u64, u64) {
        (0, 0)
    }
    /// Calls below this position of the event ring were made before skipped
    /// hooks that the reader of the ring has not passed yet.
    fn events_skipped_from(&self) -> Option<usize> {
        None
    }
    /// From here on calls are judged by the time after those hooks.
    fn events_skip_passed(&mut self) {}
    fn retained_attachment(
        &self,
        slot: u32,
    ) -> Result<RetainedInventoryTarget, CurrentReceiptRefusal>;
    fn receipt_state(
        &mut self,
        pin: &Arc<PidPin>,
        image: ImageIdentity,
        endpoint: Endpoint,
        slot: u32,
        deadline: Instant,
    ) -> Result<ReceiptState, CurrentReceiptRefusal>;
    fn endpoint(&self, slot: u32) -> Option<Endpoint>;
    fn target(&self, pid: u32) -> Option<Arc<PidPin>>;
    fn scan(
        &mut self,
        job: &ScanJob,
        deadline: Instant,
        fence: u64,
        current_fence: &dyn Fn() -> u64,
    ) -> Result<ImageScanProof, ImageQueryRefusal>;
    fn scan_selected(
        &mut self,
        pin: &Arc<PidPin>,
        endpoint: Endpoint,
        deadline: Instant,
        fence: u64,
        current_fence: &dyn Fn() -> u64,
    ) -> Result<ImageScanProof, ImageQueryRefusal>;
    /// The current `INSTANCE_COUNT.storage_null` counter for the Q1(b)
    /// fail-closed gate, when the backend can read it. `None` keeps the
    /// legacy continuity rule.
    fn storage_null(&mut self) -> Option<u64> {
        None
    }
    /// Pidfd custody of a pinned task (one native call).
    fn custody(&mut self, pin: &Arc<PidPin>) -> bool {
        pin.still_the_same()
    }
    /// Revision of the attachment's link registry; a strided receipt
    /// proof resumes only under the revision it started under.
    /// Fixtures without a registry never move it.
    fn attachment_revision(&self) -> u64 {
        0
    }
    /// Descriptor entries a complete receipt readback compares.
    /// Fixtures without a descriptor table compare none.
    fn attachment_readback_len(&self) -> u32 {
        0
    }
    /// One receipt readback stride (one lookup per entry), starting
    /// no lookup at or after `deadline`: the entries compared, fewer
    /// than `len` when the window closed mid-stride.
    fn attachment_readback_stride(
        &mut self,
        _start: u32,
        len: u32,
        _deadline: Instant,
    ) -> Result<u32, CurrentReceiptRefusal> {
        Ok(len)
    }
    /// Calls the kernel side lost so far, over the whole capture. `None`
    /// when they cannot be read, or when this capture's scope lets a call
    /// go uncounted.
    fn call_losses(&mut self) -> Option<u64> {
        None
    }
    /// One step of the stepped health read (at most one native read).
    /// Fixtures without a stepped audit read their whole health at once.
    fn health_stride(&mut self, _walk: &mut HealthWalk) -> HealthStep {
        match self.health() {
            Ok(health) => HealthStep::Read {
                fault: health.fault,
                sticky: health.sticky,
            },
            Err(_) => HealthStep::Failed,
        }
    }
    /// One static-side walk stride for a receipt slot. Fixtures
    /// without a link registry report both sides present.
    fn attachment_sides_stride(
        &self,
        _slot: u32,
        walk: &mut SidesWalk,
        _units: usize,
    ) -> SidesStep {
        walk.entry = true;
        walk.ret = true;
        SidesStep::Found
    }
    /// The receipt's retained target after a complete readback and
    /// side walk (one file-identity check). Fixtures fall back to
    /// their whole retained attachment.
    fn attachment_target(
        &self,
        slot: u32,
    ) -> Result<RetainedInventoryTarget, CurrentReceiptRefusal> {
        self.retained_attachment(slot)
    }
}

pub(super) const LIVE_DISCOVERY_QUANTUM: usize = 16;

// Private H0 collection services the lane's own retained DISCOVERY cursor
// without applying publications or granting Inventory authority.
pub(super) fn service_discovery_quantum(
    quantum: usize,
    mut dequeue: impl FnMut() -> anyhow::Result<Option<DiscoveryItem>>,
) -> CollectionStatus {
    let mut discovery_status = CollectionStatus::Complete;
    for _ in 0..quantum {
        match dequeue() {
            Ok(Some(DiscoveryItem::Record(_))) => {}
            Ok(Some(DiscoveryItem::Malformed)) => discovery_status = CollectionStatus::Malformed,
            Ok(None) => break,
            Err(_) => {
                discovery_status = CollectionStatus::ReadError;
                break;
            }
        }
    }
    discovery_status
}

pub(super) fn collect_attested_with<T>(
    owner: &mut T,
    limit: usize,
    mut dequeue: impl FnMut(&mut T) -> anyhow::Result<Option<DiscoveryItem>>,
    collect_events: impl FnOnce(&mut T, usize) -> Collection,
) -> Collection {
    let discovery_status = service_discovery_quantum(LIVE_DISCOVERY_QUANTUM, || dequeue(owner));
    // Even an unavailable DISCOVERY reader must not starve the genuine EVENTS
    // prefix. Preserve it and let H0's existing failure path forbid routing.
    let mut collection = collect_events(owner, limit);
    collection.status = collection.status.combine(discovery_status);
    collection
}

pub(super) fn collect_session_events(session: &mut Session, limit: usize) -> Collection {
    let stop = session.checked_events_end(None);
    let skipped = session.events_skipped_from().is_some();
    let Ok((drain, table)) = session.event_drain_with_object_table() else {
        return Collection {
            records: Vec::new(),
            status: CollectionStatus::ReadError,
            quantum_exhausted: false,
            ring: None,
        };
    };
    match stop {
        Some(stop) => collect_checked_events(drain, table, limit, stop, skipped),
        None => collect_event_prefix(drain, table, limit),
    }
}

/// The calls whose hooks were checked, see `CheckedEvents`. The producers
/// still write: a record that is reserved but not written ends the read, as
/// it does without a stop. Calls behind skipped hooks count as waiting.
pub(super) fn collect_checked_events<S: crate::events::BoundedRecordSource>(
    drain: &mut crate::events::EventDrain<S>,
    table: Option<
        &[p11scope_ebpf_common::object_wire::ObjectDescriptorWire;
             p11scope_ebpf_common::MAX_DESCRIPTORS as usize],
    >,
    limit: usize,
    stop: usize,
    skipped: bool,
) -> Collection {
    let malformed = drain.malformed();
    let start = crate::events::event_drain_positions(drain);
    let mut records = Vec::with_capacity(limit);
    let polled = match table {
        Some(table) => crate::events::poll_object_records_to_position(
            drain,
            stop,
            Some(limit),
            table,
            |record| {
                records.push(record);
                ControlFlow::Continue(())
            },
        ),
        None => crate::events::poll_records_to_position(drain, stop, Some(limit), |record| {
            records.push(without_object(record));
            ControlFlow::Continue(())
        }),
    };
    let (more, readable) = match polled {
        Ok((past, cut)) => (cut || past && skipped, true),
        Err(error) => (false, error.is::<crate::events::BoundedDrainError>()),
    };
    let mut collection = collected(records, malformed, drain.malformed(), more);
    if !readable {
        collection.status = CollectionStatus::ReadError;
    }
    collection.ring = Some(
        crate::semantics_objects::journal::joint_driver::RingPassage {
            begun_at: start.consumer,
            produced_at_start: start.producer,
            consumed: crate::events::event_drain_positions(drain).consumer,
        },
    );
    collection
}

pub(super) fn collect_event_prefix<S: crate::events::RecordSource>(
    drain: &mut crate::events::EventDrain<S>,
    table: Option<
        &[p11scope_ebpf_common::object_wire::ObjectDescriptorWire;
             p11scope_ebpf_common::MAX_DESCRIPTORS as usize],
    >,
    limit: usize,
) -> Collection {
    let malformed = drain.malformed();
    let mut records = Vec::with_capacity(limit);
    // Only the attested allowlisted lane decodes 608-byte records;
    // every other lane stays 368-byte-only through the same cursor.
    // The closures never break early, so a true return means the poll
    // stopped at its quantum with more possibly waiting (both polls
    // report true at the quantum, matching `poll`'s documented
    // convention).
    let quantum_exhausted = match table {
        Some(table) => drain.poll_object_records(Some(limit), table, |record| {
            records.push(record);
            ControlFlow::Continue(())
        }),
        None => drain.poll_records(Some(limit), |record| {
            records.push(without_object(record));
            ControlFlow::Continue(())
        }),
    };
    collected(records, malformed, drain.malformed(), quantum_exhausted)
}

fn without_object(base: p11scope_ebpf_common::EventRecord) -> DecodedEventRecord {
    DecodedEventRecord {
        joint_resource: None,
        base,
        object: None,
    }
}

/// One read of the ring: it is complete unless a record was malformed.
fn collected(
    records: Vec<DecodedEventRecord>,
    malformed_before: u64,
    malformed_after: u64,
    quantum_exhausted: bool,
) -> Collection {
    let status = if malformed_after != malformed_before {
        CollectionStatus::Malformed
    } else {
        CollectionStatus::Complete
    };
    Collection {
        records,
        status,
        quantum_exhausted,
        ring: None,
    }
}

/// A process that ends between two reads of one check shows as a failed or
/// changed read. That says it is gone, nothing about its loads, and it must
/// not end the coverage of everyone else.
pub(super) fn lost_with_its_process(
    refusal: CurrentReceiptRefusal,
    pin: &PidPin,
) -> CurrentReceiptRefusal {
    use CurrentReceiptRefusal as Refusal;
    match refusal {
        Refusal::Epoch | Refusal::Audit if pin.ended_by_pidfd().is_some() => Refusal::Custody,
        refusal => refusal,
    }
}

pub(super) struct SessionIo<'a> {
    pub(super) session: &'a mut Session,
    pub(super) targets: &'a [Arc<PidPin>],
}

/// The calls that the kernel could not put in the key rows; `None` when their
/// number is not known. A halted owner refuses each call and counts none.
/// The other refusals of an identity or of the owner table are not in the list:
/// for a call they are in `semantic_capture_failures` or
/// `start_insert_failures` too, and the rest are forks and library lookups.
pub(super) fn calls_lost(evidence: &crate::metrics::KernelEvidence) -> Option<u64> {
    if evidence.unknown_cells != 0 || evidence.control.halted() {
        return None;
    }
    [
        evidence.ring_loss,
        evidence.start_insert_failures,
        evidence.unmatched_returns,
        evidence.semantic_capture_failures,
        evidence.template_tail_failures,
        evidence.abi_refusals,
        evidence.nest_untracked,
    ]
    .into_iter()
    .try_fold(0u64, u64::checked_add)
}

impl CaptureIo for SessionIo<'_> {
    fn domain(&self) -> Option<NativeDomainId> {
        self.session.native_domain()
    }
    fn now(&self) -> Instant {
        crate::clock::now()
    }
    fn collect(&mut self, limit: usize) -> Collection {
        collect_attested_with(
            self.session,
            limit,
            Session::discovery_dequeue,
            collect_session_events,
        )
    }
    fn health(&mut self) -> Result<Health, HealthReadError> {
        self.session
            .audit_image_continuity()
            .map_err(HealthReadError::Continuity)?;
        let maps = self.session.instance_maps();
        Ok(Health {
            fault: maps.fault().map_err(|error| {
                HealthReadError::FaultCell(MapCellError::from_read_error(&error))
            })?,
            sticky: maps.sticky().map_err(|error| {
                HealthReadError::StickyCell(MapCellError::from_read_error(&error))
            })?,
        })
    }
    fn call_losses(&mut self) -> Option<u64> {
        // A process can leave a cgroup and call uncounted from outside.
        let flags = crate::bpf_maps::config::flags::cell(
            &self.session.ebpf,
            p11scope_ebpf_common::CFG_FLAGS,
        )
        .ok()?;
        if flags & p11scope_ebpf_common::FLAG_CGROUP_FILTER != 0 {
            return None;
        }
        calls_lost(&crate::metrics::kernel_evidence(self.session).ok()?)
    }
    fn raise_fault(&mut self) -> Result<u64, ()> {
        self.session.instance_maps().raise_fault().map_err(|_| ())
    }
    fn hook_miss_totals(&mut self) -> (u64, u64) {
        self.session.hook_miss_totals()
    }
    fn events_skipped_from(&self) -> Option<usize> {
        self.session.events_skipped_from()
    }
    fn events_skip_passed(&mut self) {
        self.session.events_skip_passed();
    }
    fn retained_attachment(
        &self,
        slot: u32,
    ) -> Result<RetainedInventoryTarget, CurrentReceiptRefusal> {
        self.session.semantic_receipt_target(slot)
    }
    fn receipt_state(
        &mut self,
        pin: &Arc<PidPin>,
        image: ImageIdentity,
        endpoint: Endpoint,
        slot: u32,
        deadline: Instant,
    ) -> Result<ReceiptState, CurrentReceiptRefusal> {
        let (image, epochs, watched) = self
            .session
            .semantic_receipt_state(pin, image, endpoint, slot, deadline)
            .map_err(|refusal| lost_with_its_process(refusal, pin))?;
        Ok(ReceiptState {
            image,
            epochs,
            watched,
        })
    }
    fn endpoint(&self, slot: u32) -> Option<Endpoint> {
        self.session.instance_endpoint(slot)
    }
    fn target(&self, pid: u32) -> Option<Arc<PidPin>> {
        self.targets.iter().find(|pin| pin.pid() == pid).cloned()
    }
    fn scan(
        &mut self,
        job: &ScanJob,
        deadline: Instant,
        fence: u64,
        current: &dyn Fn() -> u64,
    ) -> Result<ImageScanProof, ImageQueryRefusal> {
        let window = ReadWindow::new(16_384, deadline).map_err(|_| ImageQueryRefusal::Deadline)?;
        self.session
            .scan_image(&job.pin, job.endpoint.object, window, fence, current)
    }
    fn scan_selected(
        &mut self,
        pin: &Arc<PidPin>,
        endpoint: Endpoint,
        deadline: Instant,
        fence: u64,
        current: &dyn Fn() -> u64,
    ) -> Result<ImageScanProof, ImageQueryRefusal> {
        let window = ReadWindow::new(16_384, deadline).map_err(|_| ImageQueryRefusal::Deadline)?;
        self.session
            .scan_image(pin, endpoint.object, window, fence, current)
    }
    fn storage_null(&mut self) -> Option<u64> {
        self.session
            .instance_maps()
            .counters()
            .map(|counters| counters.storage_null)
            .ok()
    }
    fn attachment_revision(&self) -> u64 {
        self.session.attachment_revision()
    }
    fn attachment_readback_len(&self) -> u32 {
        self.session.semantic_receipt_readback_len()
    }
    fn attachment_readback_stride(
        &mut self,
        start: u32,
        len: u32,
        deadline: Instant,
    ) -> Result<u32, CurrentReceiptRefusal> {
        self.session
            .semantic_receipt_readback_stride(start, len, Some(deadline))
    }
    fn health_stride(&mut self, walk: &mut HealthWalk) -> HealthStep {
        self.session.audit_image_continuity_step(walk)
    }
    fn attachment_sides_stride(&self, slot: u32, walk: &mut SidesWalk, units: usize) -> SidesStep {
        self.session
            .semantic_receipt_sides_stride(slot, walk, units)
    }
    fn attachment_target(
        &self,
        slot: u32,
    ) -> Result<RetainedInventoryTarget, CurrentReceiptRefusal> {
        self.session.semantic_receipt_target_tail(slot)
    }
}
