
    #[derive(Default)]
    struct ChainIdentity {
        answers: HashMap<(u32, NativeDomainId), CookieQuery>,
    }

    impl NativeIdentity<PidPin> for ChainIdentity {
        fn owner_image(
            &mut self,
            _pid: u32,
        ) -> Option<crate::discovery::native_binding::BoundImage> {
            None
        }

        fn query_cookie(&mut self, domain: NativeDomainId, pin: &PidPin) -> CookieQuery {
            self.answers
                .get(&(pin.pid(), domain))
                .cloned()
                .unwrap_or(CookieQuery::NoCookie)
        }
    }

    std::thread_local! {
        static SIGHT_NS: std::cell::Cell<u64> = const { std::cell::Cell::new(1_005) };
    }

    fn sight_clock() -> Option<u64> {
        SIGHT_NS.with(|clock| Some(clock.get()))
    }

    struct CustodyScene {
        coordinator: InventoryCoordinator<OsProcessSource>,
        identity: ChainIdentity,
        detailed: NativeDomainId,
        module: ModuleKey,
    }

    impl CustodyScene {
        fn new() -> Self {
            let mut coordinator = InventoryCoordinator::new(
                Scope::Pid(std::process::id()),
                HookRegistry::builtin(),
                Vec::new(),
                vec![],
                OsProcessSource,
                RegistryLimits::default_limits(),
            )
            .unwrap();
            let detailed = NativeDomainId::mint();
            coordinator.note_extend_receipt(
                &ExtendReceipt {
                    activated_roots: true,
                    exec_coverage: Some(ExecCoverage::scripted(detailed, 0)),
                    ..ExtendReceipt::default()
                },
                crate::discovery::engine::inventory_coordinator::ReceiptKind::Pass,
            );
            coordinator.set_semantic_binding_clock(sight_clock);
            let pins = operation_pins();
            let pin = pins.pinned().next().unwrap();
            let module = ModuleKey::physical(
                pin.key.device.major,
                pin.key.device.minor,
                pin.key.inode,
                Some(pin.sha256.to_owned()),
                pin.path,
            );
            Self {
                coordinator,
                identity: ChainIdentity::default(),
                detailed,
                module,
            }
        }

        fn admit(&mut self, pid: u32, at_ns: u64) -> CallerId {
            // Mint-or-existing, like production reconcile: demand
            // admission may already have minted this pid from pushed
            // calls during publication, and a raw second admit would
            // refuse a live caller the scene legitimately holds.
            if let Some(live) = self.coordinator.adapter().live_id(pid) {
                return live;
            }
            self.coordinator
                .adapter_mut()
                .admit(pid, ImageAuthority::ScanPinned, at_ns)
                .unwrap()
        }

        fn map(&mut self, caller: CallerId, pid: u32, at_ns: u64) {
            let info = ModuleInfo {
                path: "/task3/provider.so".into(),
                key: self.module.clone(),
                double_loaded: false,
                build_id: None,
                identity_source: Some("task3".into()),
                admission: AdmissionState::Admitted,
                admission_class: Some("exact".into()),
                admission_endpoints: Some(1),
                admission_reasons: Vec::new(),
            };
            self.coordinator
                .registry_mut()
                .note_mapping(caller, pid, info, at_ns);
            self.coordinator.commit_batch(false).unwrap();
        }

        fn answer(&mut self, pid: u32, domain: NativeDomainId, ticket: u64) {
            self.identity.answers.insert(
                (pid, domain),
                CookieQuery::Cookie(DomainCookie::scripted(domain, ticket)),
            );
        }

        fn witness_read(&mut self, domain: NativeDomainId, rows: Vec<WitnessRow>, at_ns: u64) {
            let batch = WitnessBatch {
                domain,
                phase: CapturePhase::Active,
                rows,
                integrity: Vec::new(),
                integrity_total: 0,
                visited: 0,
                sweep_completed: true,
                sweeps_completed: 1,
                row_bound_reached: false,
                deadline_reached: false,
                read_failures: Vec::new(),
                unrecorded_rows: 0,
                sweep_gaps: false,
                counts: Vec::new(),
                refresh_sweep_completed: true,
                refresh_sweep_gaps: false,
                refresh_deadline_reached: false,
                refresh_sweeps_completed: 1,
                seen_rows: 0,
                pair_limit: 65_536,
                health: CaptureHealth {
                    discovery_counters: Some([0; 5]),
                    ..CaptureHealth::default()
                },
                health_regression: None,
                health_unproven: None,
                health_baseline_ns: 0,
                health_read_ns: at_ns,
                rows_anchor_ns: at_ns + 1,
                rows_read_ns: at_ns + 1,
                counts_read_ns: at_ns + 1,
                changed_objects: Vec::new(),
                custody: ScopeCustody::System,
                custody_proven_ns: None,
                lifecycle_proven_ns: u64::MAX,
                lifecycle_loss: None,
                unsettled: false,
            };
            self.coordinator.stage_native(
                NativeBatch::Witness(Box::new(batch)),
                &mut self.identity,
                at_ns + 2,
            );
        }

        fn drain(&mut self, domain: NativeDomainId, at_ns: u64) {
            let batch = DiscoveryBatch::scripted(domain, Vec::new(), at_ns);
            self.coordinator.stage_native(
                NativeBatch::Lifecycle(batch),
                &mut self.identity,
                at_ns + 1,
            );
        }

        fn bind_image(
            &mut self,
            domain: NativeDomainId,
            rows: Vec<(u64, u64, u32, u64)>,
            at_ns: u64,
        ) {
            let rows = rows
                .into_iter()
                .map(|(ticket, exec, tgid, t0)| {
                    WitnessRow::scripted(
                        domain,
                        ticket,
                        exec,
                        AttachObjectId::scripted(0),
                        EndpointId(0),
                        tgid,
                        t0,
                    )
                })
                .collect();
            self.witness_read(domain, rows, at_ns);
            self.drain(domain, at_ns + 10);
            self.witness_read(domain, Vec::new(), at_ns + 20);
            self.coordinator.commit_batch(false).unwrap();
        }
    }

    fn operation_pins() -> crate::discovery::identity::PinnedObjects {
        static PINS: std::sync::OnceLock<
            std::sync::Mutex<crate::discovery::identity::PinnedObjects>,
        > = std::sync::OnceLock::new();
        PINS.get_or_init(|| {
            std::sync::Mutex::new({
                use p11scope_manifest::identity::{inspect_file, mapping_file_key};
                use scopekit_heldfile::open_object;
                // A small owned fixture, not the test binary: instrumented
                // builds exceed the object limit and refuse every pin.
                let path = crate::discovery::identity::test_fixture::small_owned_object();
                let file = open_object(path).unwrap();
                let inspected = inspect_file(&file).unwrap();
                let mapping = mapping_file_key(&file).unwrap();
                let key = p11scope_manifest::maps::ObjectKey {
                    device: p11scope_manifest::maps::Device {
                        major: mapping.device_major,
                        minor: mapping.device_minor,
                    },
                    inode: mapping.inode,
                };
                crate::discovery::identity::test_fixture::real_scan_pin(
                    path,
                    Some(key),
                    mapping.mount_id,
                    inspected.identity.sha256.as_deref().unwrap(),
                )
            })
        })
        .lock()
        .unwrap()
        .clone()
    }

    /// Scripted descriptors over a real held file, aligned
    /// to `ScriptIo::endpoint` so real routed Init/Sign calls convert.
    fn operation_subset()
    -> crate::discovery::engine::inventory_coordinator::semantics::AttestedSubset {
        use crate::discovery::engine::inventory_coordinator::semantics::AttestedSubset;
        use crate::discovery::identity::PinnedObjectId;
        let slot = |index: u32, name: &str, offset: u64| crate::plan::Slot {
            index,
            descriptor_index: crate::kinds::function_id(name).unwrap() + 1,
            object: PinnedObjectId(0),
            object_path: "/operation-probe.so".into(),
            file_offset: offset,
            names: vec![name.into()],
            aliased: false,
            semantics: crate::kinds::descriptor(name).unwrap(),
            semantic_authorized: true,
            semantic_ambiguous: false,
            fork_safe: true,
            module_ids: vec![crate::plan::ModuleId(0)],
        };
        let plan = crate::plan::AttachPlan::from_slots(vec![
            slot(0, "C_SignInit", 0x1200),
            slot(1, "C_Sign", 0x1300),
        ]);
        AttestedSubset::scripted(
            plan,
            operation_pins(),
            std::collections::BTreeMap::from([(
                PinnedObjectId(0),
                std::collections::BTreeSet::from([0, 1]),
            )]),
        )
    }

    /// H0 engagement observed through substituted lane I/O:
    /// serviced tick count, deepest `awaiting` occupancy on any
    /// tick, cumulative scan file attempts, and cumulative
    /// FaultEra-routed calls. Shared by handle so a drain test
    /// can prove its fault setup engaged after the lane owns the
    /// I/O. Scalar folds, never per-tick vectors: the instrument
    /// allocates nothing run-length-dependent inside a measured
    /// drain, so prompt-drain no-accumulation equalities still
    /// compare the drain, not the instrument. Recording only; H0
    /// decisions never read it.
    #[derive(Default)]
    struct H0Engagement {
        ticks: usize,
        awaiting_max: usize,
        attempted_files: Vec<u32>,
        faultera_total: usize,
        events_consumer: usize,
        discovery_consumer: usize,
    }

    /// Tests-only substituted H0 I/O behind a lane: the real H0
    /// decisions (refresh/tick/validate/stop) through `ScriptIo`,
    /// with the production stash/merge/batch helpers. Installed
    /// into a shell lane so tests drive the production
    /// stage→finalize→commit path without a live Session.
    struct H0TestIo {
        capture: SemanticCapture,
        io: ScriptIo,
        discovery: Option<crate::events::DiscoveryDrain<crate::events::ScriptedRecords>>,
        stash: RefreshReceiptStash,
        engagement: std::rc::Rc<std::cell::RefCell<H0Engagement>>,
        attempted_drained: usize,
        last_refresh_deadline: Option<Instant>,
        /// Counting parts of the last refresh (scan refusals plus
        /// minted (original pin, slot) pairs), taken by the lane's
        /// shared admission counting entry.
        last_refresh_counts: Option<crate::inventory_semantics::RefreshCounts>,
        /// Clock advance applied at the start of every tick:
        /// quiescence tests age receipts per serviced quantum.
        tick_advance: Duration,
        /// Merge/stash shed disclosed while driving (the lane owns
        /// this counter in production).
        shed: u64,
        /// Serviced quanta after which the substituted producer
        /// quiesces; each tick counts one.
        quiesce_after: usize,
        serviced: usize,
    }

    impl H0TestIo {
        fn new(domain: NativeDomainId) -> Self {
            let io = ScriptIo::new(domain);
            let capture = capture(&io);
            Self {
                capture,
                io,
                discovery: None,
                stash: RefreshReceiptStash::new(),
                engagement: std::rc::Rc::new(std::cell::RefCell::new(H0Engagement::default())),
                attempted_drained: 0,
                last_refresh_deadline: None,
                last_refresh_counts: None,
                tick_advance: Duration::ZERO,
                shed: 0,
                quiesce_after: 0,
                serviced: 0,
            }
        }
    }

    impl LaneTestIo for H0TestIo {
        fn coverage_failure_cause(&self) -> Option<CoverageFailureCause> {
            self.capture.coverage_failure_cause()
        }

        fn service_live_discovery(&mut self) {
            use crate::events::BoundedRecordSource;
            if let Some(discovery) = self.discovery.as_mut() {
                self.capture
                    .service_live_discovery_with(|| Ok(discovery.dequeue()));
                self.engagement.borrow_mut().discovery_consumer = discovery.source().consumer();
            }
        }

        fn validate_current(
            &mut self,
            receipt: &CurrentPartitionReceipt,
            report: &mut TickReport,
        ) -> Result<(), CurrentReceiptRefusal> {
            self.capture
                .validate_current_with(&mut self.io, receipt, report)
        }

        fn tick(&mut self, domain: NativeDomainId) -> Result<SemanticBatch, SemanticRefusal> {
            self.io.now += self.tick_advance;
            self.serviced += 1;
            let mut report = self
                .capture
                .tick_with(&mut self.io)
                .map_err(|_| SemanticRefusal::Unavailable)?;
            {
                let mut engagement = self.engagement.borrow_mut();
                engagement.ticks += 1;
                if let Some(drain) = self.io.event_drain.as_ref() {
                    use crate::events::BoundedRecordSource;
                    engagement.events_consumer = drain.source().consumer();
                }
                engagement.awaiting_max = engagement.awaiting_max.max(self.capture.awaiting.len());
                engagement.attempted_files.extend(
                    self.io.attempted_files[self.attempted_drained..]
                        .iter()
                        .copied(),
                );
                self.attempted_drained = self.io.attempted_files.len();
                engagement.faultera_total += report
                    .calls()
                    .filter(|call| call.route() == Route::Unknown(UnknownReason::FaultEra))
                    .count();
            }
            self.shed = self
                .shed
                .saturating_add(merge_stash_into_report(&mut self.stash, &mut report));
            SemanticBatch::from_tick_report(domain, report, Vec::new(), now_ns())
        }

        fn refresh(
            &mut self,
            pin: Arc<PidPin>,
            slot: u32,
        ) -> Result<(Vec<ImageIdentity>, Arc<PidPin>), SemanticRefusal> {
            let mut report = self
                .capture
                .refresh_with(&mut self.io, pin.clone(), slot)
                .map_err(|_| SemanticRefusal::Unavailable)?;
            self.last_refresh_deadline = report.current().first().map(|receipt| receipt.deadline);
            self.last_refresh_counts = Some((
                report.scan_refusals.clone(),
                report
                    .current()
                    .iter()
                    .map(|receipt| (receipt.original_pin().clone(), receipt.attachment_slot()))
                    .collect(),
            ));
            let effective = effective_refresh_custody(&report, pin);
            let (images, shed) = stash_refresh_report(&mut self.stash, &mut report);
            self.shed = self.shed.saturating_add(shed);
            Ok((images, effective))
        }

        fn take_refresh_counts(&mut self) -> Option<crate::inventory_semantics::RefreshCounts> {
            self.last_refresh_counts.take()
        }

        fn has_pending_evidence(&self) -> bool {
            !self.stash.is_empty()
        }

        fn finish(&mut self, domain: NativeDomainId) -> SemanticBatch {
            let report = self.capture.stop();
            SemanticBatch::from_tick_report(domain, report, Vec::new(), now_ns())
                .expect("H0 stop batches respect lane bounds")
        }

        fn quiescent(&mut self) -> bool {
            self.serviced >= self.quiesce_after
        }

        fn positions(&mut self) -> Option<[(usize, usize); 2]> {
            Some([(0, 0), (0, 0)])
        }

        fn drain_events_to(&mut self, _stop: usize, _quantum: usize) -> LaneDrainOutcome {
            LaneDrainOutcome::default()
        }

        fn drain_discovery_to(&mut self, _stop: usize, _quantum: usize) -> LaneDrainOutcome {
            LaneDrainOutcome::default()
        }
    }

    /// A coordinator scene bound to a lane's own domain: the bind
    /// proof runs in the lane's domain exactly as in production, so
    /// the lane's receipts finalize against the stored binding.
    struct LaneScene {
        scene: CustodyScene,
        lane: AttestedSemanticLane,
    }

    fn bound_lane_scene(image: ImageIdentity) -> LaneScene {
        let lane = AttestedSemanticLane::start(
            operation_subset(),
            &Scope::Pid(std::process::id()),
            BackendSelection::Auto,
        )
        .expect("shell lane starts");
        let domain = lane.domain();
        let mut scene = CustodyScene::new();
        scene.coordinator.note_extend_receipt(
            &ExtendReceipt {
                activated_roots: true,
                exec_coverage: Some(ExecCoverage::scripted(domain, 0)),
                ..ExtendReceipt::default()
            },
            crate::discovery::engine::inventory_coordinator::ReceiptKind::Pass,
        );
        let pid = std::process::id();
        let caller = scene.admit(pid, 50);
        scene.map(caller, pid, 60);
        scene.answer(pid, domain, image.task_cookie);
        scene.bind_image(
            domain,
            vec![(image.task_cookie, image.exec_id, pid, 100)],
            1_000,
        );
        let pin = Arc::new(
            scene
                .coordinator
                .adapter()
                .live_pin(pid)
                .and_then(|(_, pin)| pin.try_clone().ok())
                .unwrap(),
        );
        scene
            .coordinator
            .bind_semantic_caller_with_pin(
                caller,
                scene.module.clone(),
                domain,
                image,
                &mut scene.identity,
                pin,
            )
            .unwrap();
        LaneScene { scene, lane }
    }

    type HeldBatchFingerprint = (
        NativeDomainId,
        u64,
        usize,
        Vec<(Option<u64>, String, Vec<u8>)>,
        Vec<usize>,
    );

    fn held_batch_fingerprint(batch: &SemanticBatch) -> HeldBatchFingerprint {
        (
            batch.domain(),
            batch.observed_ns(),
            batch.outcomes().as_ptr() as usize,
            batch
                .outcomes()
                .iter()
                .map(|outcome| {
                    let record = match outcome {
                        TickOutcome::Call(call) => crate::events::record_bytes(call.record()),
                        TickOutcome::Other(other) => crate::events::record_bytes(other.record()),
                        TickOutcome::Invalidation(_) => Vec::new(),
                    };
                    (outcome.position(), format!("{outcome:?}"), record)
                })
                .collect(),
            batch
                .current_receipts()
                .iter()
                .map(|receipt| Arc::as_ptr(receipt.original_pin()) as usize)
                .collect(),
        )
    }

    fn discovery_records(
        count: usize,
    ) -> crate::events::DiscoveryDrain<crate::events::ScriptedRecords> {
        let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.kind = p11scope_ebpf_common::DISCOVERY_KIND_EXEC;
        record.pid_tgid = (7u64 << 32) | 7;
        record.hook_ts_ns = 1;
        let bytes = unsafe {
            std::slice::from_raw_parts(
                (&record as *const p11scope_ebpf_common::DiscoveryRecord).cast::<u8>(),
                std::mem::size_of_val(&record),
            )
        }
        .to_vec();
        crate::events::DiscoveryDrain::over(crate::events::ScriptedRecords::records(
            vec![bytes; count],
            count,
        ))
    }

    fn discovery_service_while_batch_is_staged(positive: bool) {
        let image = ImageIdentity {
            task_cookie: 7,
            exec_id: 1,
        };
        let mut fixture = bound_lane_scene(image);
        let domain = fixture.lane.domain();
        let mut h0 = H0TestIo::new(domain);
        h0.capture.limits.records = 1;
        h0.io.output_image = Some(image);
        h0.discovery = Some(discovery_records(600));
        if positive {
            let pin = fixture
                .scene
                .coordinator
                .semantic_bindings()
                .find_by_image(domain, image)
                .unwrap()
                .pin();
            h0.refresh(pin, 0).unwrap();
            h0.io.call_image(7, 1, 0);
            h0.io.call_image(7, 1, 0);
            // Keep the original positive quantum in the production staged slot.
            crate::inventory::fail_next_classic_commit_for_test("retain original positive batch");
        }
        retain_scripted_event_cursor(&mut h0.io);
        let engagement = h0.engagement.clone();
        fixture.lane.install_test_io(Box::new(h0));
        let mut first = None;
        let mut first_consumer = 0;
        let mut ticks = 0;
        fixture.lane = crate::inventory::classic_semantic_ticks_for_test(
            &mut fixture.scene.coordinator,
            fixture.lane,
            2,
            |coordinator, _, staged| {
                assert!(staged, "the original quantum stays staged");
                let batch = coordinator
                    .pending_semantic_batch_for_test()
                    .expect("the actual original collected batch remains owned");
                let fingerprint = held_batch_fingerprint(batch);
                assert_eq!(batch.is_empty(), !positive);
                if positive {
                    assert!(batch.outcomes().iter().any(|outcome| matches!(
                        outcome, TickOutcome::Call(call) if matches!(call.route(), Route::Joined(_))
                    )));
                }
                let observed = engagement.borrow();
                assert_eq!(
                    observed.ticks, 1,
                    "held publication forbids another EVENTS collection"
                );
                assert_eq!(observed.events_consumer, if positive { 8 } else { 0 });
                if let Some(first) = first.as_ref() {
                    assert_eq!(
                        &fingerprint, first,
                        "same positions, records, receipts and allocation"
                    );
                    assert_eq!(
                        observed.discovery_consumer,
                        first_consumer + 2048,
                        "the held-batch hook services another bounded256 discovery records"
                    );
                } else {
                    first = Some(fingerprint);
                    first_consumer = observed.discovery_consumer;
                }
                ticks += 1;
            },
        );
        assert_eq!(ticks, 2);
        fixture
            .scene
            .coordinator
            .commit_batch_with_semantics(false, Some(&mut fixture.lane))
            .unwrap();
        let returns: u64 = fixture
            .scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .filter_map(|row| row.api_returns)
            .sum();
        assert_eq!(
            returns,
            u64::from(positive),
            "the original call publishes exactly once"
        );
        assert!(
            fixture
                .scene
                .coordinator
                .pending_semantic_batch_for_test()
                .is_none()
        );
    }

    #[test]
    fn live_discovery_progresses_while_positive_batch_is_staged() {
        discovery_service_while_batch_is_staged(true);
    }

    #[test]
    fn live_discovery_progresses_while_empty_batch_is_staged() {
        discovery_service_while_batch_is_staged(false);
    }

    #[test]
    fn live_discovery_service_keeps_joint_gated_and_finished_readers_owned() {
        for state in ["joint", "gated", "finished"] {
            let mut fixture = bound_lane_scene(ImageIdentity {
                task_cookie: 7,
                exec_id: 1,
            });
            let mut h0 = H0TestIo::new(fixture.lane.domain());
            h0.discovery = Some(discovery_records(1));
            h0.io.call_image(7, 1, 0);
            retain_scripted_event_cursor(&mut h0.io);
            let engagement = h0.engagement.clone();
            fixture.lane.install_test_io(Box::new(h0));
            match state {
                "joint" => fixture.lane.set_test_joint_machine(true),
                "gated" => fixture.lane.request_semantic_stop(),
                "finished" => {
                    assert!(fixture.lane.finish_semantic_stop().is_some());
                }
                _ => unreachable!(),
            }
            fixture.lane.service_live_discovery();
            let observed = engagement.borrow();
            assert_eq!(observed.discovery_consumer, 0, "{state}");
            assert_eq!(observed.events_consumer, 0, "{state}");
            assert_eq!(observed.ticks, 0, "{state}");
        }
    }

    /// Published semantic edge rows: (api returns, historical-only
    /// returns, lossy, started, completed).
    fn operation_edge_rows(scene: &CustodyScene) -> Vec<(Option<u64>, u64, bool, u64, u64)> {
        scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .map(|row| {
                let started = row.semantics.as_ref().map(|s| s.started()).unwrap_or(0);
                let completed = row.semantics.as_ref().map(|s| s.completed()).unwrap_or(0);
                (
                    row.api_returns,
                    row.historical_only_returns,
                    row.lossy,
                    started,
                    completed,
                )
            })
            .collect()
    }

    #[test]
    fn refresh_bind_tick_validate_share_one_custody_arc() {
        let mut scene = CustodyScene::new();
        let pid = std::process::id();
        let caller = scene.admit(pid, 50);
        scene.map(caller, pid, 60);
        let detailed = scene.detailed;
        let module = scene.module.clone();
        let image = ImageIdentity {
            task_cookie: 7,
            exec_id: 1,
        };
        scene.answer(pid, detailed, 7);
        scene.bind_image(detailed, vec![(7, 1, pid, 100)], 1_000);
        // The production refresh pin: one duplication off the live pin,
        // given to H0's refresh (inventory/mod.rs `bind_semantic_callers`).
        let pin: Arc<PidPin> = Arc::new(
            scene
                .coordinator
                .adapter()
                .live_pin(pid)
                .and_then(|(_, pin)| pin.try_clone().ok())
                .unwrap(),
        );
        // H0 serves this pin's targets through the same Arc.
        let mut io = ScriptIo::new(NativeDomainId::mint());
        io.pin = pin.clone();
        let mut capture = capture(&io);
        let refresh = capture.refresh_with(&mut io, pin.clone(), 0).unwrap();
        assert_eq!(
            refresh.current().len(),
            1,
            "the accepted refresh scan mints one receipt"
        );
        let refreshed = refresh.current()[0].original_pin().clone();
        assert!(
            Arc::ptr_eq(&refreshed, &pin),
            "H0 retains the exact refresh Arc"
        );
        // The binding stores the passed Arc, never a re-duplication.
        scene
            .coordinator
            .bind_semantic_caller_with_pin(
                caller,
                module,
                detailed,
                image,
                &mut scene.identity,
                pin.clone(),
            )
            .unwrap();
        let bound = scene
            .coordinator
            .semantic_bindings()
            .get(caller)
            .unwrap()
            .pin();
        assert!(
            Arc::ptr_eq(&bound, &pin),
            "the stored binding shares the refresh Arc"
        );
        // The refresh receipt validates through the retained Arc.
        let mut scratch = TickReport::default();
        assert_eq!(
            capture.validate_current_with(&mut io, &refresh.current()[0], &mut scratch),
            Ok(())
        );
        // A fresh-image tick scans through the binding pin: the minted
        // receipt shares it and validates.
        io.call_image(2, 1, 0);
        let tick = capture.tick_with(&mut io).unwrap();
        assert!(
            tick.calls()
                .any(|call| matches!(call.route(), crate::discovery::instances::Route::Joined(_))),
            "the tick serves the fresh image"
        );
        assert_eq!(tick.current().len(), 1);
        assert!(
            Arc::ptr_eq(tick.current()[0].original_pin(), &bound),
            "the tick receipt shares the binding Arc"
        );
        assert_eq!(
            capture.validate_current_with(&mut io, &tick.current()[0], &mut scratch),
            Ok(())
        );
    }

    #[test]
    fn lane_admission_refresh_settles_deferral_refusals_at_the_counting_site() {
        // Through the lane's own refresh (the production counting
        // site in `refresh_candidate_with_custody_inner`), not the
        // ledger directly: a refused pass counts, the minting retry
        // settles it, and a never-learned endpoint stays counted.
        let mut lane = AttestedSemanticLane::start(
            operation_subset(),
            &Scope::Pid(std::process::id()),
            BackendSelection::Auto,
        )
        .expect("shell lane starts");
        let domain = lane.domain();
        let mut h0 = H0TestIo::new(domain);
        let pin = h0.io.pin.clone();
        h0.io.fail_next_scans = 1;
        lane.install_test_io(Box::new(h0));
        lane.refresh_candidate_with_custody(pin.clone(), 99)
            .expect("the unlearned slot refreshes without a receipt");
        let (total, _) = lane.admission_scan_refusals_for_test();
        assert_eq!(total, 1, "the unlearned endpoint counts at the lane");
        lane.refresh_candidate_with_custody(pin.clone(), 0)
            .expect("the refused scan refreshes without a receipt");
        let (total, _) = lane.admission_scan_refusals_for_test();
        assert_eq!(total, 2, "the scan refusal counts at the lane");
        lane.refresh_candidate_with_custody(pin, 0)
            .expect("the retry refreshes");
        let (total, counts) = lane.admission_scan_refusals_for_test();
        assert_eq!(
            total, 1,
            "the lane counting site settles slot 0 on mint; slot 99 stays refused"
        );
        assert_eq!(
            crate::inventory_semantics::scan_refusals_gap_reason(&counts),
            Some("1 scan refusals (coverage=1)".to_string()),
            "only the never-admitted endpoint stays named"
        );
    }
