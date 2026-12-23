
struct ScriptIo {
    domain: NativeDomainId,
    now: Instant,
    records: VecDeque<DecodedEventRecord>,
    event_drain: Option<crate::events::EventDrain<crate::events::ScriptedRecords>>,
    health: VecDeque<Result<Health, HealthReadError>>,
    last_health: Health,
    pin: Arc<PidPin>,
    fail_cookie: Option<u64>,
    fail_file: Option<u32>,
    /// Refuse this many upcoming scans (any file) with Unstable,
    /// then scan normally: scripts one deferral pass ahead of a
    /// minting retry through an already-installed lane I/O.
    fail_next_scans: usize,
    attempts: Vec<(u64, Instant)>,
    attempted_files: Vec<u32>,
    raises: usize,
    raise_fails: bool,
    local: u32,
    /// Scripted global epoch for call stamps, scans and receipt
    /// re-reads: bumping this past a birth simulates the
    /// unattributable global churn live takes must tolerate.
    global: u32,
    output_image: Option<ImageIdentity>,
    output_file: Option<u32>,
    scan_advance: Duration,
    receipt_advance: Duration,
    /// Receipt reads that still run out of time.
    late_receipt_reads: usize,
    collection_status: CollectionStatus,
    /// Extra records `collect` serves past its limit: scripts a
    /// collector that over-delivers (the over-limit legacy drain).
    over_deliver: usize,
    extra_range: bool,
    watched: [RetainedInventoryTarget; 2],
    attachment_refusal: Option<CurrentReceiptRefusal>,
    receipt_refusal: Option<CurrentReceiptRefusal>,
    receipt_epochs: Option<CompleteEpochs>,
    /// Scripted health drift introduced BY the receipt read: applied
    /// to `last_health` after the returned epochs are fixed, so only
    /// the post-receipt recheck can observe it. `None` (every existing
    /// test) keeps byte-identical behavior.
    receipt_health_drift: Option<Health>,
    /// Typed proof-side operation counts: every `endpoint` and
    /// `retained_attachment` call. Latch-refusal rows assert zero.
    endpoint_uses: std::cell::Cell<usize>,
    retained_uses: std::cell::Cell<usize>,
    current_image: ImageIdentity,
    endpoints: Option<BTreeMap<u32, Endpoint>>,
    scan_ranges: Option<Vec<MapRange>>,
    fault_cell: Arc<std::sync::atomic::AtomicU64>,
    concurrent_raise: bool,
    storage_null: Option<u64>,
    hooks: HookMisses,
    /// Scripted kernel-side count of lost calls.
    call_losses: Option<u64>,
    /// Native-call spy for the budgeted cadence twins: every
    /// substituted native leaf counts here, so a twin can hold the
    /// leaves done against the credits spent.
    spy: NativeSpy,
    /// Cadence twins pose production's empty target slice: a cadence
    /// step must never resolve its pin through `target`.
    targets_absent: bool,
    /// Scripted clock costs of the storage, health and custody
    /// leaves (scan cost is `scan_advance`): a service deadline can
    /// pass during any of them, exactly as a real call overruns it.
    storage_advance: Duration,
    health_advance: Duration,
    custody_advance: Duration,
    /// Scripted attachment registry revision: moving it between
    /// cadence passes poses a changed link table.
    attachment_revision: u64,
    /// Units the scripted static-side walk visits before it finds
    /// both sides (more than one stride by default).
    side_walk_units: usize,
    /// Scripted clock cost of each descriptor lookup a readback
    /// stride starts: the service deadline can pass mid-stride.
    readback_advance: Duration,
    /// Native operations one scripted health read performs (the live
    /// read is a continuity audit of several reads); each one costs
    /// `health_advance` and counts in the spy.
    health_ops: usize,
    /// A native storage_null miss landing right after the next scan
    /// returns (its counter, then its global bump): consumed once.
    after_scan: Option<(Option<u64>, u32)>,
}

/// Skipped hook runs, as the kernel counts them and as the health read
/// handles them: the first read after a skip raises the fault.
struct HookMisses {
    /// The hook program that the next skips hit.
    program: &'static str,
    /// A process runs another program than its waiting calls name.
    program_changed: bool,
    /// Skipped runs of each program, as the kernel counts them, and as the
    /// last health read found them.
    counted: BTreeMap<&'static str, u64>,
    baseline: BTreeMap<&'static str, u64>,
    /// Skipped, but no health read has seen it yet.
    unseen: u64,
    /// Skip this many while the next image scan runs.
    in_next_scan: u64,
    /// Skip this many again before every health read.
    in_every_check: u64,
    seen: u64,
    raises: u64,
    ring: crate::attach::CheckedEvents,
    /// How far the ring is filled, as the next check reads it.
    filled: usize,
}

impl Default for HookMisses {
    fn default() -> Self {
        Self {
            program: "p11_inst_vma_map",
            program_changed: false,
            counted: BTreeMap::new(),
            baseline: BTreeMap::new(),
            unseen: 0,
            in_next_scan: 0,
            in_every_check: 0,
            seen: 0,
            raises: 0,
            ring: Default::default(),
            filled: 0,
        }
    }
}

/// Counts of substituted native leaves (and leaf units) a capture
/// step performed. Interior mutability because some leaves read
/// through shared borrows.
#[derive(Default)]
struct NativeSpy {
    storage: std::cell::Cell<usize>,
    health: std::cell::Cell<usize>,
    /// Whole retained-attachment readbacks (descriptor table, static
    /// sides and file identity in one call).
    attachment: std::cell::Cell<usize>,
    /// Strided descriptor readbacks and the entries they compared.
    readback_strides: std::cell::Cell<usize>,
    readback_entries: std::cell::Cell<usize>,
    readback_max_stride: std::cell::Cell<usize>,
    /// Static-side walk strides and the units they visited.
    side_strides: std::cell::Cell<usize>,
    side_units: std::cell::Cell<usize>,
    side_max_stride: std::cell::Cell<usize>,
    /// Final retained-target file-identity checks.
    target_checks: std::cell::Cell<usize>,
    custody: std::cell::Cell<usize>,
    target: std::cell::Cell<usize>,
}
impl NativeSpy {
    fn bump(cell: &std::cell::Cell<usize>, by: usize) {
        cell.set(cell.get() + by);
    }
    /// Native leaves (one map/stat/pidfd call or one bounded stride)
    /// so far, scans excluded (the caller adds its scan attempts).
    fn leaves(&self) -> usize {
        self.storage.get()
            + self.health.get()
            // One whole readback pays its descriptor lookups, its
            // static-side walk and its identity check together.
            + self.attachment.get() * 3
            + self.readback_strides.get()
            + self.side_strides.get()
            + self.target_checks.get()
            + self.custody.get()
    }
}
impl ScriptIo {
    fn new(domain: NativeDomainId) -> Self {
        let path = std::env::current_exe().unwrap();
        Self::with_paths(domain, &path, std::path::Path::new("/usr/bin/true"))
    }

    fn small(domain: NativeDomainId) -> Self {
        Self::with_paths(
            domain,
            std::path::Path::new("/usr/bin/true"),
            std::path::Path::new("/usr/bin/false"),
        )
    }

    fn with_paths(
        domain: NativeDomainId,
        path: &std::path::Path,
        sibling_path: &std::path::Path,
    ) -> Self {
        let pins = crate::discovery::identity::test_fixture::real_scan_pin(
            path,
            None,
            1,
            "held-test-image",
        );
        let watched = pins.retain_inventory_target(PinnedObjectId(0)).unwrap();
        let sibling = crate::discovery::identity::test_fixture::real_scan_pin(
            sibling_path,
            None,
            2,
            "held-sibling-image",
        )
        .retain_inventory_target(PinnedObjectId(0))
        .unwrap();
        assert_ne!(
            watched.object_key(),
            sibling.object_key(),
            "sibling must be a distinct physical file"
        );
        Self {
            domain,
            now: Instant::now(),
            records: VecDeque::new(),
            event_drain: None,
            health: VecDeque::new(),
            last_health: Health {
                fault: 0,
                sticky: 0,
            },
            pin: Arc::new(PidPin::open(std::process::id()).unwrap()),
            fail_cookie: None,
            fail_file: None,
            fail_next_scans: 0,
            attempts: Vec::new(),
            attempted_files: Vec::new(),
            raises: 0,
            raise_fails: false,
            local: 0,
            global: 0,
            output_image: None,
            output_file: None,
            scan_advance: Duration::ZERO,
            receipt_advance: Duration::ZERO,
            late_receipt_reads: 0,
            collection_status: CollectionStatus::Complete,
            over_deliver: 0,
            extra_range: false,
            watched: [watched, sibling],
            attachment_refusal: None,
            receipt_refusal: None,
            receipt_epochs: None,
            receipt_health_drift: None,
            endpoint_uses: std::cell::Cell::new(0),
            retained_uses: std::cell::Cell::new(0),
            current_image: ImageIdentity {
                task_cookie: 1,
                exec_id: 1,
            },
            endpoints: None,
            scan_ranges: None,
            fault_cell: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            concurrent_raise: false,
            storage_null: None,
            hooks: HookMisses::default(),
            call_losses: None,
            spy: NativeSpy::default(),
            targets_absent: false,
            storage_advance: Duration::ZERO,
            health_advance: Duration::ZERO,
            custody_advance: Duration::ZERO,
            attachment_revision: 0,
            side_walk_units: 130,
            readback_advance: Duration::ZERO,
            health_ops: 1,
            after_scan: None,
        }
    }
    fn call_image(&mut self, cookie: u64, exec_id: u64, fault: u32) {
        self.call(cookie, fault);
        self.records.back_mut().unwrap().base.event.image.exec_id = exec_id;
    }
    fn call(&mut self, cookie: u64, fault: u32) {
        let stamp = InstanceStamp {
            flags: instance::STAMP_VALID,
            file_slot_plus1: 1,
            fault,
            epoch: self.local,
            global: self.global,
        };
        self.records.push_back(DecodedEventRecord {
            joint_resource: None,
            base: EventRecord {
                event: p11scope_ebpf_common::Event {
                    event_type: event_type::CALL,
                    image: ImageIdentity {
                        task_cookie: cookie,
                        exec_id: 1,
                    },
                    pid_tgid: u64::from(self.pin.pid()) << 32,
                    ..Default::default()
                },
                continuity: p11scope_ebpf_common::InstanceContinuity {
                    entry_stamp: stamp,
                    return_stamp: stamp,
                    entry_ip: 0x2200,
                },
            },
            object: None,
        });
    }
    fn semantic_call(&mut self, name: &str, file: u32, fault: u32) {
        self.call(1, fault);
        let record = self.records.back_mut().unwrap();
        // Native function selection belongs to the retained attach slot;
        // target_function is a different, captured API argument.
        let function_slot = match name {
            "C_SignInit" => 0,
            "C_Sign" => 1,
            _ => panic!("fixture endpoint not retained"),
        };
        record.base.event.slot = file * 2 + function_slot;
        record.base.continuity.entry_stamp.file_slot_plus1 = (file + 1) as u16;
        record.base.continuity.return_stamp.file_slot_plus1 = (file + 1) as u16;
        record.base.continuity.entry_ip +=
            u64::from(file) * 0x4000 + u64::from(function_slot) * 0x100;
    }
}
impl ScriptIo {
    /// As the Session does before it reads the ring: check the hooks and say
    /// how far the ring may be read.
    fn checked_events_end(
        &mut self,
        drain: &crate::events::EventDrain<crate::events::ScriptedRecords>,
        calls_from: Option<usize>,
    ) -> usize {
        let consumer = self.check_hooks(drain);
        self.hooks.ring.read_to(consumer, calls_from)
    }

    /// Returns where the reader stands.
    fn check_hooks(
        &mut self,
        drain: &crate::events::EventDrain<crate::events::ScriptedRecords>,
    ) -> usize {
        let ring = crate::events::event_drain_positions(drain);
        self.hooks.filled = ring.producer;
        if self.read_hook_misses() {
            self.read_hook_misses();
        }
        ring.consumer
    }

    /// The health read finds skipped hook runs and raises the fault for
    /// them, once. Calls that enter after this carry the new fault.
    fn read_hook_misses(&mut self) -> bool {
        let unseen = std::mem::take(&mut self.hooks.unseen) + self.hooks.in_every_check;
        let filled = self.hooks.filled;
        *self.hooks.counted.entry(self.hooks.program).or_default() += unseen;
        let (counted, baseline) = (&self.hooks.counted, &mut self.hooks.baseline);
        let raised = crate::attach::audit_skips_for_test(counted, baseline, || ()).unwrap();
        self.hooks.ring.note_check(filled, raised);
        if !raised {
            return false;
        }
        self.hooks.seen += unseen;
        self.hooks.raises += 1;
        self.last_health.fault += 1;
        self.fault_cell.store(
            self.last_health.fault,
            std::sync::atomic::Ordering::SeqCst,
        );
        true
    }

    /// Advance the scripted capture clock (retention horizons,
    /// deadlines). Wall-clock registration stamps are unaffected.
    pub(crate) fn advance_now(&mut self, by: Duration) {
        self.now += by;
    }
}
impl CaptureIo for ScriptIo {
    fn domain(&self) -> Option<NativeDomainId> {
        Some(self.domain)
    }
    fn now(&self) -> Instant {
        self.now
    }
    fn collect(&mut self, limit: usize) -> Collection {
        if let Some(mut drain) = self.event_drain.take() {
            let stop = self.checked_events_end(&drain, None);
            let skipped = self.events_skipped_from().is_some();
            let collection = collect_checked_events(&mut drain, None, limit, stop, skipped);
            self.event_drain = Some(drain);
            return collection;
        }
        Collection {
            records: (0..limit + self.over_deliver)
                .filter_map(|_| self.records.pop_front())
                .collect(),
            status: std::mem::replace(&mut self.collection_status, CollectionStatus::Complete),
            quantum_exhausted: false,
            ring: None,
        }
    }
    fn health(&mut self) -> Result<Health, HealthReadError> {
        for _ in 0..self.health_ops {
            NativeSpy::bump(&self.spy.health, 1);
            self.now += self.health_advance;
        }
        self.read_hook_misses();
        let result = self.health.pop_front().unwrap_or(Ok(self.last_health));
        if let Ok(health) = result {
            self.last_health = health;
        }
        result
    }
    fn hook_miss_totals(&mut self) -> (u64, u64) {
        (self.hooks.seen, self.hooks.raises)
    }
    fn events_skipped_from(&self) -> Option<usize> {
        self.hooks.ring.skipped_from()
    }
    fn events_skip_passed(&mut self) {
        self.hooks.ring.skip_passed();
    }
    fn raise_fault(&mut self) -> Result<u64, ()> {
        self.raises += 1;
        if self.raise_fails {
            return Err(());
        }
        use std::sync::atomic::Ordering;
        self.fault_cell
            .store(self.last_health.fault, Ordering::SeqCst);
        let raised = crate::attach::raise_fault_test_cell(&self.fault_cell).map_err(|_| ())?;
        if self.concurrent_raise {
            let cell = self.fault_cell.clone();
            std::thread::spawn(move || crate::attach::raise_fault_test_cell(&cell).unwrap())
                .join()
                .unwrap();
        }
        self.last_health.fault = self.fault_cell.load(Ordering::SeqCst);
        Ok(raised)
    }
    fn retained_attachment(
        &self,
        slot: u32,
    ) -> Result<RetainedInventoryTarget, CurrentReceiptRefusal> {
        NativeSpy::bump(&self.spy.attachment, 1);
        self.retained_uses.set(self.retained_uses.get() + 1);
        self.scripted_target(slot)
    }
    fn receipt_state(
        &mut self,
        _: &Arc<PidPin>,
        _: ImageIdentity,
        endpoint: Endpoint,
        _: u32,
        deadline: Instant,
    ) -> Result<ReceiptState, CurrentReceiptRefusal> {
        self.now += self.receipt_advance;
        if self.late_receipt_reads > 0 {
            self.late_receipt_reads -= 1;
            self.now = self.now.max(deadline);
            return Err(CurrentReceiptRefusal::Deadline);
        }
        if let Some(refusal) = self.receipt_refusal {
            return Err(refusal);
        }
        let epochs = self.receipt_epochs.unwrap_or(CompleteEpochs {
            local: u64::from(self.local),
            global: u64::from(self.global),
            fault: self.last_health.fault,
            sticky: self.last_health.sticky,
            record_flags: 0,
        });
        if let Some(drift) = self.receipt_health_drift {
            self.last_health = drift;
        }
        Ok(ReceiptState {
            image: self.current_image,
            epochs,
            watched: self.watched[endpoint.file_slot as usize].share(),
        })
    }
    fn endpoint(&self, slot: u32) -> Option<Endpoint> {
        self.endpoint_uses.set(self.endpoint_uses.get() + 1);
        if let Some(endpoints) = &self.endpoints {
            return endpoints.get(&slot).copied();
        }
        (slot < 4).then_some(Endpoint {
            object: PinnedObjectId(slot / 2),
            file_slot: slot / 2,
            offset: 0x1200 + u64::from(slot % 2) * 0x100,
        })
    }
    fn target(&self, _: u32) -> Option<Arc<PidPin>> {
        NativeSpy::bump(&self.spy.target, 1);
        (!self.targets_absent).then(|| self.pin.clone())
    }
    fn scan(
        &mut self,
        job: &ScanJob,
        deadline: Instant,
        fence: u64,
        _: &dyn Fn() -> u64,
    ) -> Result<ImageScanProof, ImageQueryRefusal> {
        self.attempts.push((job.image.task_cookie, deadline));
        self.attempted_files.push(job.endpoint.file_slot);
        self.now += self.scan_advance;
        if self.fail_next_scans > 0 {
            self.fail_next_scans -= 1;
            return Err(ImageQueryRefusal::Unstable);
        }
        if self.fail_cookie == Some(job.image.task_cookie)
            || self.fail_file == Some(job.endpoint.file_slot)
        {
            return Err(ImageQueryRefusal::Unstable);
        }
        let base = u64::from(job.endpoint.file_slot) * 0x4000;
        let mut ranges = vec![
            MapRange::new(base + 0x1000, base + 0x2000, 0, false),
            MapRange::new(base + 0x2000, base + 0x3000, 0x1000, true),
        ];
        if let Some(original) = &self.scan_ranges {
            ranges = original.clone();
        }
        if self.extra_range {
            ranges.push(MapRange::new(0x4000, 0x5000, 0, false));
        }
        self.current_image = self.output_image.unwrap_or(job.image);
        let epochs_global = self.global;
        if let Some((storage, global)) = self.after_scan.take() {
            self.storage_null = storage;
            self.global = global;
        }
        acquire_test_scan(
            self.domain,
            self.output_image.unwrap_or(job.image),
            self.output_file.unwrap_or(job.endpoint.file_slot),
            CompleteEpochs {
                local: u64::from(self.local),
                global: u64::from(epochs_global),
                fault: self.last_health.fault,
                sticky: 0,
                record_flags: 0,
            },
            ranges,
            fence,
        )
    }
    fn scan_selected(
        &mut self,
        pin: &Arc<PidPin>,
        endpoint: Endpoint,
        deadline: Instant,
        fence: u64,
        current: &dyn Fn() -> u64,
    ) -> Result<ImageScanProof, ImageQueryRefusal> {
        let job = ScanJob {
            image: self.output_image.unwrap_or(ImageIdentity {
                task_cookie: 1,
                exec_id: 1,
            }),
            endpoint,
            slot: endpoint.file_slot * 2,
            pin: pin.clone(),
            deadline,
            birth_cut: None,
        };
        self.scan(&job, deadline, fence, current)
    }
    fn storage_null(&mut self) -> Option<u64> {
        NativeSpy::bump(&self.spy.storage, 1);
        self.now += self.storage_advance;
        self.storage_null
    }
    fn call_losses(&mut self) -> Option<u64> {
        self.call_losses
    }
    fn custody(&mut self, pin: &Arc<PidPin>) -> bool {
        NativeSpy::bump(&self.spy.custody, 1);
        self.now += self.custody_advance;
        pin.still_the_same()
    }
    fn attachment_revision(&self) -> u64 {
        self.attachment_revision
    }
    fn attachment_readback_len(&self) -> u32 {
        p11scope_ebpf_common::MAX_DESCRIPTORS
    }
    fn attachment_readback_stride(
        &mut self,
        _start: u32,
        len: u32,
        deadline: Instant,
    ) -> Result<u32, CurrentReceiptRefusal> {
        NativeSpy::bump(&self.spy.readback_strides, 1);
        let mut read = 0;
        while read < len && self.now < deadline {
            NativeSpy::bump(&self.spy.readback_entries, 1);
            self.now += self.readback_advance;
            read += 1;
        }
        let max = self.spy.readback_max_stride.get().max(read as usize);
        self.spy.readback_max_stride.set(max);
        match self.attachment_refusal {
            Some(refusal) => Err(refusal),
            None => Ok(read),
        }
    }
    fn health_stride(&mut self, walk: &mut HealthWalk) -> HealthStep {
        NativeSpy::bump(&self.spy.health, 1);
        self.now += self.health_advance;
        walk.step += 1;
        if (walk.step as usize) < self.health_ops {
            return HealthStep::More;
        }
        let result = self.health.pop_front().unwrap_or(Ok(self.last_health));
        match result {
            Ok(health) => {
                self.last_health = health;
                HealthStep::Read {
                    fault: health.fault,
                    sticky: health.sticky,
                }
            }
            Err(_) => HealthStep::Failed,
        }
    }
    fn attachment_sides_stride(&self, _slot: u32, walk: &mut SidesWalk, units: usize) -> SidesStep {
        NativeSpy::bump(&self.spy.side_strides, 1);
        let used = units.min(self.side_walk_units.saturating_sub(walk.offset));
        NativeSpy::bump(&self.spy.side_units, used);
        let max = self.spy.side_max_stride.get().max(used);
        self.spy.side_max_stride.set(max);
        walk.offset += used;
        if walk.offset >= self.side_walk_units {
            walk.entry = true;
            walk.ret = true;
            SidesStep::Found
        } else {
            SidesStep::More
        }
    }
    fn attachment_target(
        &self,
        slot: u32,
    ) -> Result<RetainedInventoryTarget, CurrentReceiptRefusal> {
        NativeSpy::bump(&self.spy.target_checks, 1);
        self.scripted_target(slot)
    }
}
impl ScriptIo {
    fn scripted_target(&self, slot: u32) -> Result<RetainedInventoryTarget, CurrentReceiptRefusal> {
        if let Some(refusal) = self.attachment_refusal {
            return Err(refusal);
        }
        let file = self
            .endpoint(slot)
            .ok_or(CurrentReceiptRefusal::Attachment)?
            .file_slot;
        self.watched
            .get(file as usize)
            .map(RetainedInventoryTarget::share)
            .ok_or(CurrentReceiptRefusal::Attachment)
    }
}
fn capture(io: &ScriptIo) -> SemanticCapture {
    SemanticCapture::in_domain(io.domain, TickLimits::default()).unwrap()
}

/// One scripted health-read failure for tests that only need the
/// failure, not its kind: the fault-cell read fails with EIO.
fn scripted_health_error() -> HealthReadError {
    HealthReadError::FaultCell(MapCellError {
        errno: Some(libc::EIO),
    })
}

// Only the role-bookkeeping tests use this substituted native I/O. The
// actual collected leaf stamps the report; it grants no admission/birth.
pub(super) fn deliver_collected_raw_for_resource_test(
    raw: &mut crate::semantics_objects::journal::joint_driver::RawJointQuantum,
    domain: NativeDomainId,
) -> TickReport {
    let mut io = ScriptIo::small(domain);
    let mut capture = capture(&io);
    let report = capture.tick_collected_with(&mut io, raw).unwrap();
    assert!(report.awaiting_floor().is_none());
    report
}

struct BirthFault;
impl crate::semantics_objects::journal::FaultEpoch for BirthFault {
    fn fault_epoch(&self) -> Result<u64, crate::semantics_objects::journal::FaultReadError> {
        Ok(0)
    }
}

struct JointBirthHarness {
    fixture: crate::semantics_objects::journal::tests::AttestationFixture,
    io: ScriptIo,
    capture: SemanticCapture,
    pool: crate::semantics_edge::resources::SemanticResourcePool,
    adapter: JournalAdapter,
    drain: crate::events::EventDrain<crate::events::ScriptedRecords>,
    producers: crate::attach::SessionDrainProducers,
    caller: Option<crate::discovery::caller_registry::CallerId>,
    rows: [p11scope_ebpf_common::object_wire::ObjectDescriptorWire;
        p11scope_ebpf_common::MAX_DESCRIPTORS as usize],
}
