
#[derive(Clone, Copy, Debug)]
enum Selection {
    Pid,
    System,
    Cgroup,
}

/// The production pass receives Inventory identity, never Detailed identity.
/// Equal numeric cookies in these two native objects are deliberately useless.
struct InventoryIdentity(NativeDomainId);

impl NativeIdentity<PidPin> for InventoryIdentity {
    fn owner_image(&mut self, _: u32) -> Option<BoundImage> {
        None
    }
    fn query_cookie(&mut self, domain: NativeDomainId, _: &PidPin) -> CookieQuery {
        if domain == self.0 {
            CookieQuery::Cookie(DomainCookie::scripted(domain, 7))
        } else {
            CookieQuery::Unavailable("another object's domain".into())
        }
    }
}

/// Only Session I/O is replaced. In particular the cookie is absent until
/// observe_entry, and H0 receives only the real driver's selected tick pins.
struct AdmissionIo {
    held: HeldIo,
    current: Option<ImageIdentity>,
    tick_pins: Vec<Arc<PidPin>>,
}

impl CaptureIo for AdmissionIo {
    fn domain(&self) -> Option<NativeDomainId> {
        self.held.domain()
    }
    fn now(&self) -> Instant {
        self.held.now()
    }
    fn collect(&mut self, limit: usize) -> Collection {
        self.held.collect(limit)
    }
    fn health(&mut self) -> Result<Health, HealthReadError> {
        self.held.health()
    }
    fn raise_fault(&mut self) -> Result<u64, ()> {
        self.held.raise_fault()
    }
    fn retained_attachment(
        &self,
        slot: u32,
    ) -> Result<RetainedInventoryTarget, CurrentReceiptRefusal> {
        self.held.retained_attachment(slot)
    }
    fn receipt_state(
        &mut self,
        pin: &Arc<PidPin>,
        image: ImageIdentity,
        endpoint: Endpoint,
        slot: u32,
        deadline: Instant,
    ) -> Result<ReceiptState, CurrentReceiptRefusal> {
        if self.current != Some(image) {
            return Err(CurrentReceiptRefusal::Epoch);
        }
        self.held
            .receipt_state(pin, image, endpoint, slot, deadline)
    }
    fn endpoint(&self, slot: u32) -> Option<Endpoint> {
        self.held.endpoint(slot)
    }
    fn target(&self, pid: u32) -> Option<Arc<PidPin>> {
        self.tick_pins.iter().find(|pin| pin.pid() == pid).cloned()
    }
    fn scan(
        &mut self,
        job: &ScanJob,
        deadline: Instant,
        fence: u64,
        current_fence: &dyn Fn() -> u64,
    ) -> Result<ImageScanProof, ImageQueryRefusal> {
        if self.current != Some(job.image) {
            return Err(ImageQueryRefusal::Unknown);
        }
        self.held.scan(job, deadline, fence, current_fence)
    }
    fn scan_selected(
        &mut self,
        pin: &Arc<PidPin>,
        endpoint: Endpoint,
        _: Instant,
        fence: u64,
        _: &dyn Fn() -> u64,
    ) -> Result<ImageScanProof, ImageQueryRefusal> {
        let image = self.current.ok_or(ImageQueryRefusal::Unknown)?;
        self.held.targets.insert(pin.pid(), (pin.clone(), image));
        self.held.scan_proof(image, endpoint, fence)
    }
}

type AfterAdmissionRefresh = Box<dyn FnOnce(&mut AdmissionH0)>;

struct AdmissionH0 {
    capture: SemanticCapture,
    io: AdmissionIo,
    stash: RefreshReceiptStash,
    accepted: usize,
    unknown: usize,
    validations: usize,
    fault_on_validation: bool,
    validation_negatives: usize,
    last_validation_refusal: Option<CurrentReceiptRefusal>,
    last_effective: Option<Arc<PidPin>>,
    after_refresh: Option<AfterAdmissionRefresh>,
    terminal: Option<TerminalCloseFixture>,
    terminal_published: bool,
}

#[derive(Clone)]
struct AdmissionLane(Rc<RefCell<AdmissionH0>>);

/// Real ownership transfer and worker settlement, with only the kernel close
/// leaf held behind a channel. No receipt or completion is scripted.
struct TerminalCloseFixture {
    worker: Option<crate::attach::CleanupWorker>,
    leases: Arc<Vec<Arc<std::fs::File>>>,
    payload: Option<crate::attach::OwnedLink>,
    release_on_drop: std::sync::mpsc::Sender<()>,
    begins: usize,
}

struct TerminalCloseControl {
    entered: std::sync::mpsc::Receiver<()>,
    release: Option<std::sync::mpsc::Sender<()>>,
}

impl Drop for TerminalCloseControl {
    fn drop(&mut self) {
        if let Some(release) = self.release.take() {
            let _ = release.send(());
        }
    }
}

impl TerminalCloseFixture {
    fn new(lease: Arc<std::fs::File>) -> (Self, TerminalCloseControl) {
        let (entered, entered_rx) = std::sync::mpsc::channel();
        let (release, release_rx) = std::sync::mpsc::channel();
        let release_rx = std::sync::Mutex::new(release_rx);
        let original = Arc::downgrade(&lease);
        let start = Instant::now();
        let worker = crate::attach::CleanupWorker::pre_start_with(
            Box::new(move |payload, _| {
                entered.send(()).unwrap();
                let _ = release_rx.lock().unwrap().recv();
                assert!(original.upgrade().unwrap().metadata().is_ok());
                drop(payload.take());
                Ok(())
            }),
            Arc::new(move || start.elapsed()),
        );
        (
            Self {
                worker: Some(worker),
                // An ordinary duplicate FD substitutes for the native link;
                // the worker really owns/closes it without loading BPF.
                payload: Some(crate::attach::OwnedLink::Multi(vec![
                    lease.try_clone().unwrap().into(),
                ])),
                release_on_drop: release.clone(),
                leases: Arc::new(vec![lease]),
                begins: 0,
            },
            TerminalCloseControl {
                entered: entered_rx,
                release: Some(release),
            },
        )
    }

    fn begin(&mut self) {
        self.begins += 1;
        if self.begins != 1 {
            return;
        }
        self.worker.as_ref().unwrap().submit(
            vec![(
                self.payload.take().unwrap(),
                crate::attach::ProducerProgram::UProbe("p11_entry"),
            )],
            Arc::clone(&self.leases),
            crate::attach::DetachOrder,
        );
        // The calibration's only remaining original-file lease is now owned
        // by the submitted job, including while its close leaf is blocked.
        self.leases = Arc::default();
    }

    fn settle(&mut self, control: &mut TerminalCloseControl) {
        control.release.take().unwrap().send(()).unwrap();
        let receipt = self.worker.take().unwrap().join();
        assert!(receipt.completed, "actual worker settlement: {receipt:?}");
        assert_eq!((receipt.released, receipt.uncertain), (1, 0));
    }
}

impl Drop for TerminalCloseFixture {
    fn drop(&mut self) {
        if let Some(mut worker) = self.worker.take() {
            let _ = self.release_on_drop.send(());
            let _ = worker.join();
        }
    }
}

impl LaneTestIo for AdmissionLane {
    fn coverage_failure_cause(&self) -> Option<crate::semantic_capture::CoverageFailureCause> {
        self.0.borrow().capture.coverage_failure_cause()
    }

    fn semantic_published(&mut self) {
        let mut owned = self.0.borrow_mut();
        if owned.capture.stop.stopped {
            owned.terminal_published = true;
        }
    }
    fn begin_terminal_cleanup(&mut self) -> anyhow::Result<()> {
        let mut owned = self.0.borrow_mut();
        assert!(
            owned.capture.stop.stopped,
            "native detach cannot precede real H0 Finish"
        );
        assert!(
            owned.terminal_published,
            "native detach cannot precede the terminal publication notification"
        );
        if let Some(terminal) = owned.terminal.as_mut() {
            terminal.begin();
        }
        Ok(())
    }
    fn finish_terminal_cleanup(
        &mut self,
        second_signal: &dyn Fn() -> bool,
        out: &mut dyn std::io::Write,
    ) -> anyhow::Result<()> {
        let mut owned = self.0.borrow_mut();
        assert!(owned.capture.stop.stopped);
        let Some(terminal) = owned.terminal.as_mut() else {
            return Ok(());
        };
        terminal.begin();
        crate::attach::drive_owned_producer_detach_for_test(
            terminal.worker.take().unwrap(),
            second_signal,
            out,
        )
    }
    fn tick_targets(&mut self, pins: &[Arc<PidPin>]) {
        self.0.borrow_mut().io.tick_pins = pins.to_vec();
    }
    fn validate_attachment(
        &mut self,
        subset: &AttestedSubset,
        judged: crate::attach::JudgedFiles,
    ) -> Result<(), SemanticRefusal> {
        let owned = self.0.borrow();
        for (object, slots) in subset.required() {
            for slot in slots {
                let expected = subset
                    .plan()
                    .slots
                    .iter()
                    .find(|candidate| candidate.index == *slot)
                    .ok_or(SemanticRefusal::Attachment(
                        crate::inventory_semantics::AttachmentSite::AdmissionRevalidate,
                    ))?;
                let endpoint = owned.io.endpoint(*slot).ok_or(SemanticRefusal::Attachment(
                    crate::inventory_semantics::AttachmentSite::AdmissionRevalidate,
                ))?;
                let target = owned.io.retained_attachment(*slot).map_err(|_| {
                    SemanticRefusal::Attachment(
                        crate::inventory_semantics::AttachmentSite::AdmissionRevalidate,
                    )
                })?;
                if endpoint.object != *object
                    || endpoint.offset != expected.file_offset
                    || !target.same_object_as(subset.pins(), *object)
                    || judged.covers(*object) && target.check_unchanged() != Ok(true)
                {
                    return Err(SemanticRefusal::Attachment(
                        crate::inventory_semantics::AttachmentSite::AdmissionRevalidate,
                    ));
                }
            }
        }
        Ok(())
    }
    fn take_refresh_receipt(
        &mut self,
        pin: &Arc<PidPin>,
        slot: u32,
    ) -> Option<CurrentPartitionReceipt> {
        self.0.borrow_mut().stash.take_for_admission(pin, slot)
    }
    fn stash_admission_evidence(
        &mut self,
        receipts: Vec<CurrentPartitionReceipt>,
        outcomes: Vec<TickOutcome>,
    ) {
        assert_eq!(self.0.borrow_mut().stash.push_all(receipts, outcomes), 0);
    }
    fn physical_gaps(
        &mut self,
        domain: NativeDomainId,
        gaps: &mut Vec<PhysicalSemanticGap>,
    ) -> Option<Result<SemanticBatch, SemanticRefusal>> {
        let mut owned = self.0.borrow_mut();
        let AdmissionH0 { capture, io, .. } = &mut *owned;
        Some(
            capture
                .apply_physical_gaps_with(io, std::mem::take(gaps))
                .map_err(|_| SemanticRefusal::Unavailable)
                .and_then(|report| {
                    let negatives = report
                        .outcomes()
                        .iter()
                        .filter_map(|outcome| match outcome {
                            TickOutcome::Invalidation(invalidation)
                                if matches!(invalidation.scope(), InvalidationScope::FaultEra) =>
                            {
                                invalidation.position()
                            }
                            _ => None,
                        })
                        .max()
                        .map(|ordinal| vec![LaneNegative::CutBarrier { ordinal }])
                        .unwrap_or_default();
                    SemanticBatch::from_tick_report(domain, report, negatives, now_ns())
                }),
        )
    }
    fn validate_current(
        &mut self,
        receipt: &CurrentPartitionReceipt,
        report: &mut TickReport,
    ) -> Result<(), CurrentReceiptRefusal> {
        let mut owned = self.0.borrow_mut();
        owned.validations += 1;
        if std::mem::take(&mut owned.fault_on_validation) {
            let clean = owned.io.held.script.last_health;
            owned.io.held.script.health.extend([
                Ok(clean),
                Ok(Health {
                    fault: clean.fault + 1,
                    sticky: clean.sticky,
                }),
            ]);
        }
        let before = report.outcomes().len();
        let AdmissionH0 { capture, io, .. } = &mut *owned;
        let result = capture.validate_current_with(io, receipt, report);
        owned.last_validation_refusal = result.err();
        owned.validation_negatives += report.outcomes()[before..]
            .iter()
            .filter(|outcome| matches!(outcome, TickOutcome::Invalidation(_)))
            .count();
        result
    }
    fn tick(&mut self, domain: NativeDomainId) -> Result<SemanticBatch, SemanticRefusal> {
        let mut owned = self.0.borrow_mut();
        let AdmissionH0 {
            capture, io, stash, ..
        } = &mut *owned;
        let mut report = capture
            .tick_with(io)
            .map_err(|_| SemanticRefusal::Unavailable)?;
        assert_eq!(merge_stash_into_report(stash, &mut report), 0);
        SemanticBatch::from_tick_report(domain, report, Vec::new(), now_ns())
    }
    fn refresh(
        &mut self,
        pin: Arc<PidPin>,
        slot: u32,
    ) -> Result<(Vec<ImageIdentity>, Arc<PidPin>), SemanticRefusal> {
        let mut owned = self.0.borrow_mut();
        let AdmissionH0 { capture, io, .. } = &mut *owned;
        let mut report = capture
            .refresh_with(io, pin.clone(), slot)
            .map_err(|_| SemanticRefusal::Unavailable)?;
        owned.accepted += report.current().len();
        owned.unknown += report
            .scan_refusals
            .iter()
            .filter(|reason| matches!(reason, ImageQueryRefusal::Unknown))
            .count();
        let effective = effective_refresh_custody(&report, pin);
        if !report.current().is_empty() {
            owned.last_effective = Some(effective.clone());
        }
        let (images, shed) = stash_refresh_report(&mut owned.stash, &mut report);
        assert_eq!(shed, 0);
        if let Some(after) = owned.after_refresh.take() {
            after(&mut owned);
        }
        Ok((images, effective))
    }
    fn refresh_collected(
        &mut self,
        pin: Arc<PidPin>,
        slot: u32,
        _: &mut crate::semantics_objects::journal::joint_driver::RawJointQuantum,
        _: &crate::semantics_objects::journal::JournalAdapter,
        _: &crate::attach::SessionDrainProducers,
    ) -> Result<(Vec<ImageIdentity>, Arc<PidPin>), SemanticRefusal> {
        self.refresh(pin, slot)
    }
    fn has_pending_evidence(&self) -> bool {
        !self.0.borrow().stash.is_empty()
    }
    fn finish(&mut self, domain: NativeDomainId) -> SemanticBatch {
        SemanticBatch::from_tick_report(
            domain,
            self.0.borrow_mut().capture.stop(),
            Vec::new(),
            now_ns(),
        )
        .unwrap()
    }
    fn quiescent(&mut self) -> bool {
        true
    }
    fn positions(&mut self) -> Option<[(usize, usize); 2]> {
        Some([(0, 0), (0, 0)])
    }
    fn drain_events_to(&mut self, _: usize, _: usize) -> LaneDrainOutcome {
        LaneDrainOutcome::default()
    }
    fn drain_discovery_to(&mut self, _: usize, _: usize) -> LaneDrainOutcome {
        LaneDrainOutcome::default()
    }
}

struct AdmissionScene {
    coordinator: InventoryCoordinator<OsProcessSource>,
    lane: Option<AttestedSemanticLane>,
    h0: AdmissionLane,
    identity: InventoryIdentity,
    scope: Scope,
    continuation: CgroupWalkState,
    control: CollectionControl,
    /// How many members a cgroup pass scans.
    scan_limit: Option<usize>,
    child: OwnedStoppedChild,
    dir: tempfile::TempDir,
    _attestations: tempfile::TempDir,
}

impl AdmissionScene {
    fn new(selection: Selection) -> Self {
        let (dir, child, cgroup) = cgroup_provider_scene();
        let provider = dir.path().join("scoped-provider.so");
        let scope = match selection {
            Selection::Pid => Scope::Pid(child.id()),
            Selection::System => Scope::System,
            Selection::Cgroup => crate::scope::cgroup(dir.path()).unwrap(),
        };
        let coordinator = match selection {
            Selection::Cgroup => cgroup,
            _ => InventoryCoordinator::new(
                scope.clone(),
                HookRegistry::builtin(),
                vec![provider.clone()],
                vec![],
                OsProcessSource,
                RegistryLimits::default_limits(),
            )
            .unwrap(),
        };
        let held = HeldProviders::from_paths(tempfile::tempdir().unwrap(), &[provider]);
        let mut lane =
            AttestedSemanticLane::start(held.subset, &scope, BackendSelection::Auto).unwrap();
        let domain = lane.domain();
        let h0 = AdmissionLane(Rc::new(RefCell::new(AdmissionH0 {
            capture: SemanticCapture::in_domain(domain, TickLimits::default()).unwrap(),
            io: AdmissionIo {
                held: HeldIo::new(domain, lane.subset()),
                current: None,
                tick_pins: Vec::new(),
            },
            stash: RefreshReceiptStash::new(),
            accepted: 0,
            unknown: 0,
            validations: 0,
            fault_on_validation: false,
            validation_negatives: 0,
            last_validation_refusal: None,
            last_effective: None,
            after_refresh: None,
            terminal: None,
            terminal_published: false,
        })));
        lane.install_test_io(Box::new(h0.clone()));
        Self {
            coordinator,
            lane: Some(lane),
            h0,
            identity: InventoryIdentity(NativeDomainId::mint()),
            scope,
            continuation: CgroupWalkState::default(),
            control: CollectionControl::new(None),
            scan_limit: None,
            child,
            dir,
            _attestations: held._dir,
        }
    }

    fn pass(&mut self) {
        let collected = self.collect();
        self.apply(collected);
    }

    fn collect(&mut self) -> CollectedPass {
        if matches!(self.scope, Scope::Cgroup { .. }) {
            let collection = self
                .coordinator
                .cgroup_collector(
                    std::mem::take(&mut self.continuation),
                    CgroupWalkLimits::default(),
                    self.control.clone(),
                    self.scan_limit,
                    scopekit_cgroup::walk::CollectionProgress::new(),
                )
                .unwrap()();
            CollectedPass::Cgroup(Ok(Box::new(collection)))
        } else {
            // SYSTEM apply consumes a real controlled one-child catalog. This
            // tests its admission path without enumerating unrelated host PIDs.
            CollectedPass::Legacy(
                self.coordinator.collector(
                    InventoryScope::Pid(self.child.id()),
                    None,
                    scopekit_cgroup::walk::CollectionProgress::new(),
                )()
                .map(Box::new),
            )
        }
    }

    fn apply(&mut self, collected: CollectedPass) {
        self.lane = Some(crate::inventory::classic_semantic_pass_for_test(
            &mut self.coordinator,
            self.lane.take().unwrap(),
            &self.scope,
            collected,
            &mut self.identity,
        ));
        if matches!(self.scope, Scope::Cgroup { .. }) {
            self.continuation = self.coordinator.take_cgroup_completion().unwrap().state;
        }
    }

    fn prepare_without_cookie(&mut self) {
        for _ in 0..3 {
            self.pass();
        }
        let caller = self.caller();
        assert_eq!(
            self.coordinator.adapter().record(caller).unwrap().authority,
            ImageAuthority::ScanPinned
        );
        assert!(self.coordinator.registry().edges_of(caller).any(|edge| edge.mapping == crate::discovery::caller_registry::MappingState::Mapped),
                "positive control: the real child actually maps the retained provider");
        let pin = self
            .lane
            .as_ref()
            .unwrap()
            .subset()
            .pins()
            .pinned()
            .next()
            .unwrap();
        let module = ModuleKey::physical(
            pin.key.device.major,
            pin.key.device.minor,
            pin.key.inode,
            Some(pin.sha256.to_owned()),
            pin.path,
        );
        let module = self
            .coordinator
            .registry()
            .module_id_for(&module)
            .expect("the real catalog publishes the exact held physical provider");
        assert_eq!(
            self.coordinator
                .registry()
                .edge(caller, module)
                .unwrap()
                .mapping,
            crate::discovery::caller_registry::MappingState::Mapped
        );
        assert_eq!(self.coordinator.semantic_bindings().len(), 0);
        assert_eq!(self.coordinator.registry().instances().count(), 0);
        assert_eq!(self.h0.0.borrow().accepted, 0);
    }

    fn caller(&self) -> CallerId {
        self.coordinator.adapter().live_id(self.child.id()).unwrap()
    }
    fn pin(&self) -> Arc<PidPin> {
        Arc::new(
            self.coordinator
                .adapter()
                .live_pin(self.child.id())
                .unwrap()
                .1
                .try_clone()
                .unwrap(),
        )
    }
    fn observe_entry(&mut self) {
        // Substitute the native entry's Detailed TASK_COOKIE/full-image effect,
        // not an Inventory ticket or a coordinator semantic row.
        self.h0.0.borrow_mut().io.current = Some(image(7));
    }
    fn assert_admitted(&self) {
        let binding = self.coordinator.semantic_bindings().get(self.caller())
            .expect("the actual Detailed owner receipt must admit the mapped caller without a Detailed witness bridge");
        assert_eq!(binding.image(), image(7));
        assert_eq!(binding.domain(), self.lane.as_ref().unwrap().domain());
        assert!(Arc::ptr_eq(
            &binding.pin(),
            self.h0.0.borrow().last_effective.as_ref().unwrap()
        ));
        assert_eq!(self.coordinator.registry().instances().count(), 1);
    }
    fn refresh_direct(&mut self) -> (Vec<ImageIdentity>, Arc<PidPin>) {
        let slot = self.h0.0.borrow().io.held.slot(0, "C_SignInit");
        let pin = self.pin();
        self.lane
            .as_mut()
            .unwrap()
            .refresh_candidate_with_custody(pin, slot)
            .unwrap()
    }
}

#[test]
fn owner_admission_h0_fixture_requires_entry_and_mints_valid_original_receipt() {
    let mut scene = AdmissionScene::new(Selection::Pid);
    scene.prepare_without_cookie();
    assert!(scene.refresh_direct().0.is_empty());
    assert!(scene.h0.0.borrow().unknown > 0);
    scene.observe_entry();
    let (images, effective) = scene.refresh_direct();
    assert_eq!(images, vec![image(7)]);
    let mut owned = scene.h0.0.borrow_mut();
    let receipt = owned.stash.take().pop().unwrap();
    assert!(Arc::ptr_eq(receipt.original_pin(), &effective));
    let AdmissionH0 { capture, io, .. } = &mut *owned;
    capture
        .validate_current_with(io, &receipt, &mut TickReport::default())
        .unwrap();
    assert_eq!(
        scene.coordinator.semantic_bindings().len(),
        0,
        "calibration never pre-binds"
    );
}

#[test]
fn owner_admission_h0_failed_bind_retry_keeps_effective_arc() {
    let mut scene = AdmissionScene::new(Selection::Pid);
    scene.prepare_without_cookie();
    scene.observe_entry();
    let (first_images, first) = scene.refresh_direct();
    let (retry_images, retry) = scene.refresh_direct();
    assert_eq!(first_images, vec![image(7)]);
    assert_eq!(retry_images, vec![image(7)]);
    assert!(
        Arc::ptr_eq(&first, &retry),
        "a fresh duplicate must adopt H0's already-held Arc"
    );
    assert_eq!(scene.coordinator.semantic_bindings().len(), 0);
}

#[test]
fn owner_admission_h0_physical_cut_control_is_calibrated() {
    let mut scene = AdmissionScene::new(Selection::Pid);
    scene.prepare_without_cookie();
    scene.observe_entry();
    let (_, effective) = scene.refresh_direct();
    let lane = scene.lane.as_mut().unwrap();
    let gap = PhysicalSemanticGap::test_episode(lane.domain(), image(7), effective);
    let batch = lane.apply_physical_gaps(vec![gap]).unwrap();
    assert!(batch.cut_barrier().is_some());
    assert_eq!(scene.h0.0.borrow().capture.continuity_cuts(), 1);
    assert_eq!(scene.coordinator.semantic_bindings().len(), 0);
}

fn admission_positive(selection: Selection) {
    let mut scene = AdmissionScene::new(selection);
    scene.prepare_without_cookie();
    scene.observe_entry();
    let pid = scene.child.id();
    scene.h0.0.borrow_mut().after_refresh = Some(Box::new(move |owned| {
        // First real calls arrive while this same accepted owner receipt is
        // still awaiting the driver's first tick/publication.
        owned.io.held.enqueue(pid, 0, "C_SignInit", 0x000d, 0);
        owned.io.held.enqueue(pid, 0, "C_Sign", 0, 0);
    }));
    for _ in 0..3 {
        scene.pass();
    }
    scene.assert_admitted();
    assert_eq!(
        scene.h0.0.borrow().capture.continuity_cuts(),
        0,
        "healthy complete scope proof cannot manufacture a cut"
    );
    let rows: Vec<_> = scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .map(|row| {
            (
                row.api_returns,
                row.lossy,
                row.semantics.as_ref().map(|s| s.completed()).unwrap_or(0),
            )
        })
        .collect();
    assert_eq!(rows, vec![(Some(2), false, 1)]);
    assert!(
        scene
            .coordinator
            .registry()
            .edges_of(scene.caller())
            .all(|edge| edge.entry_count == 0),
        "semantic fixture events must not invent Inventory physical counts"
    );
    assert_eq!(
        scene
            .coordinator
            .adapter()
            .record(scene.caller())
            .unwrap()
            .authority,
        ImageAuthority::ScanPinned
    );
}

#[test]
fn owner_admission_pid_uses_detailed_owner_receipt() {
    admission_positive(Selection::Pid);
}
#[test]
fn owner_admission_system_uses_detailed_owner_receipt() {
    admission_positive(Selection::System);
}

#[test]
fn owner_admission_system_late_attested_caller_survives_unrelated_provider_catalog() {
    let mut scene = AdmissionScene::new(Selection::System);
    let provider = scene.dir.path().join("scoped-provider.so");
    let mut hints = vec![provider.clone()];
    let mut children = Vec::new();
    for index in 0..4 {
        let unrelated = scene.dir.path().join(format!("unattested-{index}.so"));
        std::fs::copy(&provider, &unrelated).unwrap();
        hints.push(unrelated.clone());
        let ready = scene.dir.path().join(format!("unattested-ready-{index}"));
        let child = OwnedStoppedChild::spawn_stopped(
            std::process::Command::new(scene.dir.path().join("scoped-driver"))
                .arg("--ready")
                .arg(&ready)
                .arg("--call")
                .arg(&unrelated)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null()),
            |pid| {
                let deadline = Instant::now() + Duration::from_secs(5);
                while !ready.exists() {
                    assert!(
                        Instant::now() < deadline,
                        "unrelated provider child did not load"
                    );
                    std::thread::sleep(Duration::from_millis(1));
                }
                // SAFETY: this pid names only the retained owned child.
                assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGSTOP) }, 0);
            },
        );
        children.push(child);
    }
    scene.coordinator = InventoryCoordinator::new(
        Scope::System,
        HookRegistry::builtin(),
        hints,
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    // Populate real catalogs without servicing H0 yet, so the first semantic
    // quantum faces four earlier unrelated callers and one late attested pair.
    for pid in children
        .iter()
        .map(OwnedStoppedChild::id)
        .chain([scene.child.id()])
    {
        let catalog = scene.coordinator.collector(
            InventoryScope::Pid(pid),
            None,
            scopekit_cgroup::walk::CollectionProgress::new(),
        )()
        .unwrap();
        scene.coordinator.apply_catalog(
            catalog,
            &mut crate::discovery::engine::inventory::UnavailableImageGuard,
            &mut scene.identity,
            u64::MAX,
            now_ns(),
        );
        scene.coordinator.commit_batch(false).unwrap();
    }
    let caller = scene.caller();
    for child in &children {
        let other = scene.coordinator.adapter().live_id(child.id()).unwrap();
        assert!(
            other < caller,
            "the attested caller must be late in the real catalog"
        );
        assert!(scene.coordinator.registry().edges_of(other).any(|edge| {
            edge.mapping == crate::discovery::caller_registry::MappingState::Mapped
        }));
    }
    scene.observe_entry();
    let pid = scene.child.id();
    scene.h0.0.borrow_mut().after_refresh = Some(Box::new(move |owned| {
        owned.io.held.enqueue(pid, 0, "C_SignInit", 0x000d, 0);
        owned.io.held.enqueue(pid, 0, "C_Sign", 0, 0);
    }));
    scene.pass();
    scene.assert_admitted();
    assert_eq!(scene.h0.0.borrow().accepted, 1);
    assert_eq!(scene.coordinator.semantic_bindings().len(), 1);
    for child in &children {
        let other = scene.coordinator.adapter().live_id(child.id()).unwrap();
        assert!(scene.coordinator.semantic_bindings().get(other).is_none());
    }
    let rows: Vec<_> = scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .map(|row| {
            (
                row.caller,
                row.api_returns,
                row.lossy,
                row.semantics
                    .as_ref()
                    .map(|value| value.completed())
                    .unwrap_or(0),
            )
        })
        .collect();
    assert_eq!(rows, vec![(caller, Some(2), false, 1)]);
}
