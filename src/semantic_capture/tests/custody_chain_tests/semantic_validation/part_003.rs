
impl LaneTestIo for SharedH0 {
    fn coverage_failure_cause(&self) -> Option<crate::semantic_capture::CoverageFailureCause> {
        self.0.borrow().capture.coverage_failure_cause()
    }

    fn stash_pending_floor(&self) -> Option<u64> {
        self.0.borrow().stash.min_outcome_position()
    }

    fn retained_registration_ns(&self, image: ImageIdentity) -> Option<u64> {
        self.0.borrow().capture.retained_registration_ns(image)
    }

    fn inspect_pending_h3(
        &self,
        inspect: &mut dyn FnMut(
            &SemanticCapture,
            &RefreshReceiptStash,
            &crate::attach::SessionDrainProducers,
        ),
    ) {
        let owned = self.0.borrow();
        if let Some(producers) = &owned.collected_producers {
            inspect(&owned.capture, &owned.stash, producers);
        }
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

    fn service_take_refresh_sweep(
        &mut self,
        budget: &mut usize,
        service_deadline: Instant,
    ) -> bool {
        let mut held = self.0.borrow_mut();
        if !held.capture.has_queued_take_refresh() {
            return false;
        }
        // One deref holds the disjoint borrows below apart.
        let HeldH0 {
            capture, io, stash, ..
        } = &mut *held;
        let mut report = capture.sweep_take_refresh_with(io, budget, service_deadline);
        // The substituted path stashes through the same production
        // merge; it keeps no lane scan-refusal counters (the
        // capture-level twins pin refusal content in the report).
        let _ = stash_refresh_report(stash, &mut report);
        true
    }

    fn stash_admission_evidence(
        &mut self,
        receipts: Vec<CurrentPartitionReceipt>,
        outcomes: Vec<TickOutcome>,
    ) {
        assert_eq!(self.0.borrow_mut().stash.push_all(receipts, outcomes), 0);
    }

    fn begin_read_pass(&self) {
        self.0.borrow().capture.begin_read_pass();
    }

    fn receipt_pass_over(&self) -> bool {
        self.0.borrow().capture.receipt_pass_over()
    }

    fn validate_current(
        &mut self,
        receipt: &CurrentPartitionReceipt,
        report: &mut TickReport,
    ) -> Result<(), CurrentReceiptRefusal> {
        let mut owned = self.0.borrow_mut();
        owned.validations += 1;
        let injection = owned.inject.filter(|(at, _)| *at == owned.validations);
        if let Some((_, failure)) = injection {
            owned.inject = None;
            let clean = owned.io.script.last_health;
            let after = match failure {
                ValidationFailure::Fault => Health {
                    fault: clean.fault + 1,
                    sticky: clean.sticky,
                },
                ValidationFailure::Sticky => Health {
                    fault: clean.fault,
                    sticky: 1,
                },
                ValidationFailure::NativeRead => {
                    owned.io.script.receipt_refusal = Some(CurrentReceiptRefusal::Audit);
                    clean
                }
            };
            owned.io.script.health.extend([Ok(clean), Ok(after)]);
        }
        let start = report.outcomes().len();
        let HeldH0 { capture, io, .. } = &mut *owned;
        let result = capture.validate_current_with(io, receipt, report);
        owned.io.script.receipt_refusal = None;
        for outcome in &report.outcomes()[start..] {
            if let TickOutcome::Invalidation(invalidation) = outcome {
                let name = match invalidation.scope() {
                    InvalidationScope::FaultEra => "fault_era",
                    InvalidationScope::CoverageFailed => "coverage_failed",
                    _ => "other",
                };
                owned
                    .validation_negatives
                    .push((name, invalidation.position()));
            }
        }
        result
    }
    fn tick(&mut self, domain: NativeDomainId) -> Result<SemanticBatch, SemanticRefusal> {
        let mut owned = self.0.borrow_mut();
        if let Some(raw) = &owned.collected {
            let producers = raw.producers_for_test().clone();
            if let Some(retained) = &owned.collected_producers {
                assert!(retained.same_producers(&producers));
            } else {
                owned.collected_producers = Some(producers);
            }
        }
        let HeldH0 {
            capture,
            io,
            stash,
            collected,
            ..
        } = &mut *owned;
        let mut report = match collected {
            Some(raw) => capture.tick_collected_with(io, raw),
            None => capture.tick_with(io),
        }
        .map_err(|_| SemanticRefusal::Unavailable)?;
        assert_eq!(merge_stash_into_report(stash, &mut report), 0);
        owned.last_terminal_tasks = report
            .outcomes()
            .iter()
            .filter_map(|outcome| {
                let TickOutcome::Invalidation(invalidation) = outcome else {
                    return None;
                };
                let InvalidationScope::TaskRetired(cookie) = invalidation.scope() else {
                    return None;
                };
                Some((*cookie, invalidation.position().unwrap()))
            })
            .collect();
        owned.last_calls = report
            .calls()
            .filter_map(|call| Some((call.image(), call.position()?)))
            .collect();
        SemanticBatch::from_tick_report(domain, report, Vec::new(), now_ns())
    }
    fn refresh(
        &mut self,
        pin: Arc<PidPin>,
        slot: u32,
    ) -> Result<(Vec<ImageIdentity>, Arc<PidPin>), SemanticRefusal> {
        let mut owned = self.0.borrow_mut();
        let HeldH0 {
            capture,
            io,
            stash,
            last_refresh_observation,
            last_refresh_birth,
            ..
        } = &mut *owned;
        let mut report = capture
            .refresh_with(io, pin.clone(), slot)
            .map_err(|_| SemanticRefusal::Unavailable)?;
        *last_refresh_observation = report.observations.last().cloned();
        *last_refresh_birth = report
            .current()
            .iter()
            .find_map(|receipt| receipt.birth.as_ref().map(|(_, _, quantum)| *quantum));
        let effective = effective_refresh_custody(&report, pin);
        let (images, shed) = stash_refresh_report(stash, &mut report);
        assert_eq!(shed, 0);
        Ok((images, effective))
    }
    fn refresh_collected(
        &mut self,
        pin: Arc<PidPin>,
        slot: u32,
        raw: &mut crate::semantics_objects::journal::joint_driver::RawJointQuantum,
        adapter: &crate::semantics_objects::journal::JournalAdapter,
        producers: &crate::attach::SessionDrainProducers,
    ) -> Result<(Vec<ImageIdentity>, Arc<PidPin>), SemanticRefusal> {
        let mut owned = self.0.borrow_mut();
        let HeldH0 {
            capture,
            io,
            stash,
            last_refresh_observation,
            last_refresh_birth,
            ..
        } = &mut *owned;
        let mut report = capture
            .refresh_collected_with(io, pin.clone(), slot, raw, adapter, producers)
            .map_err(|_| SemanticRefusal::Unavailable)?;
        *last_refresh_observation = report.observations.last().cloned();
        *last_refresh_birth = report
            .current()
            .iter()
            .find_map(|receipt| receipt.birth.as_ref().map(|(_, _, quantum)| *quantum));
        let effective = effective_refresh_custody(&report, pin);
        let (images, shed) = stash_refresh_report(stash, &mut report);
        assert_eq!(shed, 0);
        Ok((images, effective))
    }
    fn has_pending_evidence(&self) -> bool {
        !self.0.borrow().stash.is_empty()
    }
    fn physical_gaps(
        &mut self,
        domain: NativeDomainId,
        gaps: &mut Vec<PhysicalSemanticGap>,
    ) -> Option<Result<SemanticBatch, SemanticRefusal>> {
        let mut owned = self.0.borrow_mut();
        let HeldH0 { capture, io, .. } = &mut *owned;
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
                        .map(|ordinal| {
                            vec![crate::inventory_semantics::LaneNegative::CutBarrier { ordinal }]
                        })
                        .unwrap_or_default();
                    SemanticBatch::from_tick_report(domain, report, negatives, now_ns())
                }),
        )
    }
    fn validate_collected_preparation(
        &self,
        raw: &crate::semantics_objects::journal::joint_driver::RawJointQuantum,
    ) -> Result<(), SemanticRefusal> {
        self.0
            .borrow()
            .capture
            .validate_collected_preparation(raw)
            .map_err(|_| SemanticRefusal::Unavailable)
    }
    fn physical_gaps_collected(
        &mut self,
        domain: NativeDomainId,
        gaps: &mut Vec<PhysicalSemanticGap>,
        raw: &mut crate::semantics_objects::journal::joint_driver::RawJointQuantum,
    ) -> Option<Result<SemanticBatch, SemanticRefusal>> {
        let mut owned = self.0.borrow_mut();
        let HeldH0 { capture, io, .. } = &mut *owned;
        let repeated: Vec<_> = gaps.iter().map(PhysicalSemanticGap::test_repeat).collect();
        Some(
            capture
                .apply_physical_gaps_collected_with(io, std::mem::take(gaps), raw)
                .map_err(|_| SemanticRefusal::Unavailable)
                .and_then(|report| {
                    if !repeated.is_empty()
                        && repeated.iter().all(|gap| {
                            gap.episode
                                .applied
                                .load(std::sync::atomic::Ordering::SeqCst)
                        })
                    {
                        let raises = io.script.raises;
                        let again = capture
                            .apply_physical_gaps_collected_with(io, repeated, raw)
                            .map_err(|_| SemanticRefusal::Unavailable)?;
                        assert!(again.outcomes().is_empty());
                        assert_eq!(again.allocated_below(), report.allocated_below());
                        assert_eq!(again.awaiting_floor(), report.awaiting_floor());
                        assert_eq!(again.shed_floor(), report.shed_floor());
                        assert_eq!(again.exhausted(), report.exhausted());
                        assert_eq!(io.script.raises, raises, "actual applied gap is a no-op");
                    }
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
                        .map(|ordinal| {
                            vec![crate::inventory_semantics::LaneNegative::CutBarrier { ordinal }]
                        })
                        .unwrap_or_default();
                    SemanticBatch::from_tick_report(domain, report, negatives, now_ns())
                }),
        )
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

struct RealScene {
    scene: CustodyScene,
    lane: AttestedSemanticLane,
    h0: SharedH0,
    modules: Vec<(ModuleKey, String)>,
    _dir: tempfile::TempDir,
}

impl RealScene {
    fn new(providers: usize) -> Self {
        Self::from_held(HeldProviders::new(providers))
    }

    fn from_held(held: HeldProviders) -> Self {
        let lane = AttestedSemanticLane::start(held.subset, &Scope::System, BackendSelection::Auto)
            .unwrap();
        let domain = lane.domain();
        let io = HeldIo::new(domain, lane.subset());
        let modules = lane
            .subset()
            .required()
            .keys()
            .map(|id| {
                let pin = lane
                    .subset()
                    .pins()
                    .pinned()
                    .find(|pin| pin.id == *id)
                    .unwrap();
                (
                    ModuleKey::physical(
                        pin.key.device.major,
                        pin.key.device.minor,
                        pin.key.inode,
                        Some(pin.sha256.to_owned()),
                        pin.path,
                    ),
                    pin.path.to_owned(),
                )
            })
            .collect();
        let mut scene = CustodyScene::new();
        scene.coordinator = InventoryCoordinator::new(
            Scope::System,
            HookRegistry::builtin(),
            Vec::new(),
            vec![],
            OsProcessSource,
            RegistryLimits::default_limits(),
        )
        .unwrap();
        scene.coordinator.set_semantic_binding_clock(sight_clock);
        // Demand mints in the scripted domain too: a real-clock
        // demand mint predates no scripted horizon, so its bind
        // could never prove (Pending forever).
        scene.coordinator.set_demand_test_clock(sight_clock);
        scene.coordinator.note_extend_receipt(
            &ExtendReceipt {
                activated_roots: true,
                exec_coverage: Some(ExecCoverage::scripted(domain, 0)),
                ..ExtendReceipt::default()
            },
            crate::discovery::engine::inventory_coordinator::ReceiptKind::Pass,
        );
        let h0 = SharedH0(Rc::new(RefCell::new(HeldH0 {
            capture: SemanticCapture::in_domain(domain, TickLimits::default()).unwrap(),
            io,
            collected: None,
            stash: RefreshReceiptStash::new(),
            collected_producers: None,
            validations: 0,
            inject: None,
            validation_negatives: Vec::new(),
            last_terminal_tasks: Vec::new(),
            last_calls: Vec::new(),
            last_refresh_observation: None,
            last_refresh_birth: None,
        })));
        let mut scene = Self {
            scene,
            lane,
            h0,
            modules,
            _dir: held._dir,
        };
        scene.lane.install_test_io(Box::new(scene.h0.clone()));
        scene
    }

    fn bind(&mut self, pid: u32, image: ImageIdentity, provider: usize) -> CallerId {
        SIGHT_NS.with(|clock| clock.set(1_005));
        let caller = self.scene.admit(pid, 50);
        for (file, (key, path)) in self.modules.iter().enumerate() {
            self.scene.coordinator.registry_mut().note_mapping(
                caller,
                pid,
                ModuleInfo {
                    path: path.clone(),
                    key: key.clone(),
                    double_loaded: false,
                    build_id: None,
                    identity_source: Some("held-provider".into()),
                    admission: AdmissionState::Admitted,
                    admission_class: Some("exact".into()),
                    admission_endpoints: Some(
                        self.h0
                            .0
                            .borrow()
                            .io
                            .endpoints
                            .iter()
                            .filter(|(_, _, endpoint)| endpoint.file_slot as usize == file)
                            .count(),
                    ),
                    admission_reasons: Vec::new(),
                },
                60,
            );
        }
        self.scene.coordinator.commit_batch(false).unwrap();
        let domain = self.lane.domain();
        self.scene.answer(pid, domain, image.task_cookie);
        self.scene.bind_image(
            domain,
            vec![(image.task_cookie, image.exec_id, pid, 100)],
            1_000,
        );
        let pin = Arc::new(
            self.scene
                .coordinator
                .adapter()
                .live_pin(pid)
                .unwrap()
                .1
                .try_clone()
                .unwrap(),
        );
        self.scene
            .coordinator
            .bind_semantic_caller_with_pin(
                caller,
                self.modules[provider].0.clone(),
                domain,
                image,
                &mut self.scene.identity,
                pin.clone(),
            )
            .unwrap();
        self.h0.0.borrow_mut().io.targets.insert(pid, (pin, image));
        caller
    }

    fn refresh(&mut self, caller: CallerId, file: u32) {
        let pin = self
            .scene
            .coordinator
            .semantic_bindings()
            .get(caller)
            .unwrap()
            .pin();
        let slot = self.h0.0.borrow().io.slot(file, "C_SignInit");
        let (images, _) = self.lane.refresh_candidate_with_custody(pin, slot).unwrap();
        assert_eq!(
            images.len(),
            1,
            "a real accepted H0 scan must mint the receipt"
        );
    }

    fn enqueue(&mut self, pid: u32, file: u32, name: &str, mechanism: u64, rv: u64) {
        self.h0
            .0
            .borrow_mut()
            .io
            .enqueue(pid, file, name, mechanism, rv);
    }

    fn tick(&mut self) -> SemanticBatch {
        let bindings = self
            .scene
            .coordinator
            .semantic_bindings_mut()
            .bindings_for_tick();
        self.lane.tick(bindings).unwrap()
    }

    /// Use the actual bounded wire collector and H0 delivery, replacing only
    /// the native ring/map reads. The prepared-batch tests never issue births.
    fn collected_tick(&mut self) -> SemanticBatch {
        use crate::semantics_objects::journal::{JournalLimits, StagingLedger};
        let records: Vec<_> = self
            .h0
            .0
            .borrow_mut()
            .io
            .script
            .records
            .drain(..)
            .map(|mut record| {
                // Model a real main-thread return, including its nonzero
                // thread identity and unsaturated physical call interval.
                record.base.event.pid_tgid |= record.base.event.pid_tgid >> 32;
                record.base.event.duration_ns = 1;
                crate::events::record_bytes(&record.base)
            })
            .collect();
        let events = crate::events::EventsDomain::test_standin(0xb201);
        let producers =
            crate::attach::SessionDrainProducers::test_pair(self.lane.domain(), events.clone());
        let mut drain = crate::events::EventDrain::over_domain(
            crate::events::ScriptedRecords::records(records, 64),
            events,
        );
        let mut adapter = JournalAdapter::with_ledger(
            JournalLimits::policy(),
            StagingLedger::with_resources(
                self.scene
                    .coordinator
                    .registry()
                    .semantic_storage_reserver(),
            ),
        );
        let raw = crate::semantics_objects::journal::joint_driver::RawJointQuantum::collect_bounded_with_adapter(
            &mut drain,
            &p11scope_ebpf_common::object_wire::publish_object_descriptors(),
            4_096,
            None,
            &BirthFault,
            &producers,
            |bytes| self.scene.coordinator.registry().reserve_semantic_storage(bytes),
            &mut adapter,
        )
        .expect("bounded actual wire collection");
        self.h0.0.borrow_mut().collected = Some(raw);
        self.tick()
    }

    fn publish(&mut self, batch: SemanticBatch) {
        self.scene.coordinator.stage_semantic_batch(batch);
        self.scene
            .coordinator
            .commit_batch_with_semantics(false, Some(&mut self.lane))
            .unwrap();
    }

    fn inject_validation(&mut self, receipt_number: usize, failure: ValidationFailure) {
        let mut h0 = self.h0.0.borrow_mut();
        h0.inject = Some((h0.validations + receipt_number, failure));
    }
}

fn image(cookie: u64) -> ImageIdentity {
    ImageIdentity {
        task_cookie: cookie,
        exec_id: 1,
    }
}

#[test]
fn joint_prepared_batch_keeps_equal_shaped_original_admissions() {
    use crate::semantics_objects::journal::H3DispositionEvidence;
    let mut fixture = RealScene::new(1);
    let pid = std::process::id();
    fixture.bind(pid, image(7), 0);
    fixture.enqueue(pid, 0, "C_SignInit", 0x000d, 0);
    fixture.enqueue(pid, 0, "C_SignInit", 0x000d, 0);
    fixture.enqueue(pid, 0, "C_Sign", 0, 0);
    let batch = fixture.collected_tick();
    assert_eq!(fixture.h0.0.borrow().last_calls.len(), 3);
    fixture.scene.coordinator.stage_semantic_batch(batch);
    let charged_before = fixture
        .scene
        .coordinator
        .registry()
        .semantic_resource_snapshot()
        .charged_bytes;
    fixture
        .scene
        .coordinator
        .prepare_staged_semantic_batch(&mut fixture.lane, None)
        .unwrap();
    let charged_retained = fixture
        .scene
        .coordinator
        .registry()
        .semantic_resource_snapshot()
        .charged_bytes;
    assert!(
        charged_retained > charged_before,
        "retained original buffers have one pool charge"
    );
    assert!(
        fixture
            .scene
            .coordinator
            .prepare_staged_semantic_batch(&mut fixture.lane, None)
            .is_err()
    );
    assert_eq!(
        fixture
            .scene
            .coordinator
            .registry()
            .semantic_resource_snapshot()
            .charged_bytes,
        charged_retained
    );
    assert!(fixture.h0.0.borrow().validations > 0);
    let prepared = fixture.scene.coordinator.prepared_semantic_batch().unwrap();
    assert_eq!(prepared.next_admission().unwrap().h0_ordinal(), 1);
    assert!(prepared.current_receipts().iter().any(|receipt| {
        Arc::ptr_eq(
            receipt.original_pin(),
            &fixture
                .scene
                .coordinator
                .semantic_bindings()
                .get(fixture.scene.coordinator.adapter().live_id(pid).unwrap())
                .unwrap()
                .pin(),
        )
    }));
    let originals: Vec<_> = prepared
        .admissions()
        .map(|input| {
            assert!(input.collected_origin().is_some());
            (input.h0_ordinal(), input.s1_facts().function.as_str())
        })
        .collect();
    assert_eq!(
        originals,
        vec![(1, "C_SignInit"), (2, "C_SignInit"), (3, "C_Sign")]
    );
    assert!(
        !fixture
            .scene
            .coordinator
            .finish_prepared_semantic_batch(&fixture.lane)
    );
    assert!(matches!(
        fixture.scene.coordinator.take_h3_disposition(),
        H3DispositionEvidence::Clean {
            staged_max: 0,
            pending_floor: None
        }
    ));
    assert!(
        !fixture
            .scene
            .coordinator
            .stage_next_prepared_admission(false, true)
    );
    fixture.scene.coordinator.dispose_prepared_claims_s1();
    for _ in 0..3 {
        assert!(
            fixture
                .scene
                .coordinator
                .stage_next_prepared_admission(false, true)
        );
    }
    assert!(
        !fixture
            .scene
            .coordinator
            .stage_next_prepared_admission(false, true)
    );
    assert!(
        !fixture
            .scene
            .coordinator
            .stage_next_prepared_admission(false, true)
    );
    assert!(
        fixture
            .scene
            .coordinator
            .finish_prepared_semantic_batch(&fixture.lane)
    );
    assert_eq!(
        fixture
            .scene
            .coordinator
            .registry()
            .semantic_resource_snapshot()
            .charged_bytes,
        charged_before,
        "finished handoff releases its exact retained charge"
    );
    assert!(
        !fixture
            .scene
            .coordinator
            .finish_prepared_semantic_batch(&fixture.lane)
    );
    assert!(matches!(
        fixture.scene.coordinator.take_h3_disposition(),
        H3DispositionEvidence::Clean {
            staged_max: 3,
            pending_floor: None
        }
    ));
    fixture
        .scene
        .coordinator
        .commit_batch_with_semantics(false, Some(&mut fixture.lane))
        .unwrap();
    let rows = operation_edge_rows(&fixture.scene);
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].0,
        Some(3),
        "every original stages once through direct S1"
    );
}
