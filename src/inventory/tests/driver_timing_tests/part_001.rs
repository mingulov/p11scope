    use crate::discovery::engine::inventory_coordinator::semantics::{
        AttestedSubset, SemanticCallerBinding,
    };
    use crate::discovery::identity::{PinnedObjectId, PinnedObjects};
    use crate::discovery::instances::{
        CallFacts, EntryIp, EpochReading, InstanceId, InstanceRouter, MapRange, Route,
        RouterLimits, StableObservation,
    };
    use crate::inventory_semantics::{
        AttestedSemanticLane, LaneCollectionRefusal, LaneDrainOutcome, LaneNegative, LaneTestIo,
        SemanticBatch, SemanticRefusal,
    };
    use crate::semantic_capture::{
        CurrentPartitionReceipt, CurrentReceiptRefusal, Endpoint, TickReport,
    };
    use p11scope_ebpf_common::InstanceStamp;
    use p11scope_ebpf_common::instance::STAMP_VALID;
    use std::sync::Arc;

    fn router_ids(domain: NativeDomainId, count: usize) -> Vec<InstanceId> {
        let image = ImageIdentity {
            task_cookie: 71,
            exec_id: 0,
        };
        let mut router = InstanceRouter::new(domain, RouterLimits::default());
        let ranges = (0..count)
            .map(|n| {
                let base = 0x7000_0000 + n as u64 * 0x10000;
                MapRange::new(base, base + 0x3000, 0, true)
            })
            .collect();
        router.observe_legacy(StableObservation {
            file_slot: 0,
            reading: EpochReading {
                cookie: 71,
                local: 1,
                global: 0,
                fault: 0,
                record_flags: 0,
                sticky: 0,
            },
            ranges,
            fence: 0,
        });
        (0..count)
            .map(|n| {
                let stamp = InstanceStamp {
                    epoch: 1,
                    file_slot_plus1: 1,
                    flags: STAMP_VALID,
                    ..InstanceStamp::default()
                };
                match router.route(CallFacts {
                    token: n as u64 + 1,
                    domain,
                    image,
                    entry: stamp,
                    ret: stamp,
                    ip: EntryIp::new(0x7000_0000 + n as u64 * 0x10000 + 0x1000),
                    attached_offset: Some(0x1000),
                }) {
                    Route::Joined(id) => id,
                    other => panic!("fixture must route a real instance: {other:?}"),
                }
            })
            .collect()
    }

    fn stub_subset() -> AttestedSubset {
        let slot = crate::plan::Slot {
            index: 0,
            descriptor_index: crate::kinds::function_id("C_SignInit").unwrap() + 1,
            object: PinnedObjectId(0),
            object_path: "/stub-provider.so".into(),
            file_offset: 0x1200,
            names: vec!["C_SignInit".into()],
            aliased: false,
            semantics: crate::kinds::descriptor("C_SignInit").unwrap(),
            semantic_authorized: true,
            semantic_ambiguous: false,
            fork_safe: true,
            module_ids: vec![crate::plan::ModuleId(0)],
        };
        let plan = crate::plan::AttachPlan::from_slots(vec![slot]);
        AttestedSubset::scripted(
            plan,
            stub_pins(),
            std::collections::BTreeMap::from([(
                PinnedObjectId(0),
                std::collections::BTreeSet::from([0]),
            )]),
        )
    }

    fn stub_pins() -> PinnedObjects {
        static PINS: std::sync::OnceLock<std::sync::Mutex<PinnedObjects>> =
            std::sync::OnceLock::new();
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

    struct StubLaneIo {
        image: ImageIdentity,
        endpoint: Endpoint,
        watched: crate::discovery::identity::RetainedInventoryTarget,
        ids: Vec<InstanceId>,
        quiesce: bool,
        pending: bool,
        receipt_free: bool,
        saturated: bool,
        ring_loss: std::collections::VecDeque<u64>,
        ring_loss_fail: std::collections::VecDeque<bool>,
        ring_loss_polls: std::rc::Rc<std::cell::Cell<usize>>,
        stash_loss: std::collections::VecDeque<(u64, u64)>,
        stash_loss_fail: std::collections::VecDeque<bool>,
    }

    impl StubLaneIo {
        fn new(image: ImageIdentity, ids: Vec<InstanceId>) -> Self {
            let pins = crate::discovery::identity::test_fixture::real_scan_pin(
                &std::env::current_exe().unwrap(),
                None,
                1,
                "held-test-image",
            );
            let watched = pins.retain_inventory_target(PinnedObjectId(0)).unwrap();
            Self {
                image,
                endpoint: Endpoint {
                    object: PinnedObjectId(0),
                    file_slot: 0,
                    offset: 0x1200,
                },
                watched,
                ids,
                quiesce: false,
                pending: false,
                receipt_free: false,
                saturated: false,
                ring_loss: std::collections::VecDeque::new(),
                ring_loss_fail: std::collections::VecDeque::new(),
                ring_loss_polls: std::rc::Rc::new(std::cell::Cell::new(0)),
                stash_loss: std::collections::VecDeque::new(),
                stash_loss_fail: std::collections::VecDeque::new(),
            }
        }
    }

    impl LaneTestIo for StubLaneIo {
        fn validate_current(
            &mut self,
            _receipt: &CurrentPartitionReceipt,
            _report: &mut TickReport,
        ) -> Result<(), CurrentReceiptRefusal> {
            Ok(())
        }

        fn tick(&mut self, domain: NativeDomainId) -> Result<SemanticBatch, SemanticRefusal> {
            if self.saturated {
                return Ok(SemanticBatch::scripted(domain, Vec::new(), 0));
            }
            if self.receipt_free {
                return Ok(SemanticBatch::scripted(
                    domain,
                    vec![LaneNegative::CollectionRefused {
                        reason: LaneCollectionRefusal::CollectionFailed,
                    }],
                    0,
                ));
            }
            let id = self.ids.pop().expect("stub router ids exhausted");
            let receipt = CurrentPartitionReceipt::scripted(
                domain,
                self.image,
                Arc::new(PidPin::test_proc_only(std::process::id())),
                self.endpoint,
                0,
                self.watched.share(),
                CompleteEpochs {
                    local: 0,
                    global: 0,
                    fault: 0,
                    sticky: 0,
                    record_flags: 0,
                },
                0,
                Instant::now() + Duration::from_secs(60),
                vec![id],
            );
            SemanticBatch::from_tick_report(
                domain,
                TickReport::scripted(Vec::new(), vec![receipt]),
                Vec::new(),
                0,
            )
        }

        fn refresh(
            &mut self,
            pin: Arc<PidPin>,
            _slot: u32,
        ) -> Result<(Vec<ImageIdentity>, Arc<PidPin>), SemanticRefusal> {
            Ok((Vec::new(), pin))
        }

        fn has_pending_evidence(&self) -> bool {
            self.pending
        }

        fn finish(&mut self, domain: NativeDomainId) -> SemanticBatch {
            SemanticBatch::scripted(domain, Vec::new(), 0)
        }

        fn quiescent(&mut self) -> bool {
            self.quiesce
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

        fn events_ring_loss(&mut self) -> Option<u64> {
            let value = self.ring_loss.pop_front();
            if value.is_some() {
                self.ring_loss_polls.set(self.ring_loss_polls.get() + 1);
            }
            value
        }

        fn events_ring_loss_fails(&mut self) -> bool {
            self.ring_loss_fail.pop_front().unwrap_or(false)
        }

        fn length_stash_loss(&mut self) -> Option<(u64, u64)> {
            self.stash_loss.pop_front()
        }

        fn length_stash_loss_fails(&mut self) -> bool {
            self.stash_loss_fail.pop_front().unwrap_or(false)
        }

        fn collection_saturated(&self) -> bool {
            self.saturated
        }
    }

    struct DriverScene {
        coordinator: InventoryCoordinator<OsProcessSource>,
        lane: AttestedSemanticLane,
        stub: StubLaneIo,
    }

    fn driver_scene(id_count: usize) -> DriverScene {
        let image = ImageIdentity {
            task_cookie: 7,
            exec_id: 1,
        };
        let mut coordinator = coordinator();
        let pid = std::process::id();
        let caller = coordinator
            .adapter_mut()
            .admit(pid, ImageAuthority::ScanPinned, 50)
            .unwrap();
        let pins = stub_pins();
        let pin = pins.pinned().next().unwrap();
        let module = ModuleKey::physical(
            pin.key.device.major,
            pin.key.device.minor,
            pin.key.inode,
            Some(pin.sha256.to_owned()),
            pin.path,
        );
        coordinator.registry_mut().note_mapping(
            caller,
            pid,
            ModuleInfo {
                path: "/task3/provider.so".into(),
                key: module.clone(),
                double_loaded: false,
                build_id: None,
                identity_source: Some("task3".into()),
                admission: AdmissionState::Admitted,
                admission_class: Some("exact".into()),
                admission_endpoints: Some(1),
                admission_reasons: Vec::new(),
            },
            60,
        );
        coordinator.commit_batch(false).unwrap();
        let lane =
            AttestedSemanticLane::start(stub_subset(), &Scope::Pid(pid), BackendSelection::Auto)
                .expect("shell lane starts");
        let domain = lane.domain();
        coordinator
            .semantic_bindings_mut()
            .insert_for_test(SemanticCallerBinding::scripted(
                caller,
                module,
                domain,
                image,
                Arc::new(PidPin::test_proc_only(pid)),
            ))
            .unwrap();
        let stub = StubLaneIo::new(image, router_ids(domain, id_count));
        DriverScene {
            coordinator,
            lane,
            stub,
        }
    }

    #[test]
    fn receipt_free_staged_batch_commits_on_tick_while_fresh_stays() {
        let mut scene = driver_scene(2);
        scene.stub.receipt_free = true;
        scene.lane.install_test_io(Box::new(scene.stub));
        let mut driver = ClassicDriver {
            coordinator: &mut scene.coordinator,
            inventory_scope: None,
            scope: InventoryRunScope::Pid(std::process::id()),
            seal_scope: Scope::Pid(std::process::id()),
            cgroup: None,
            max_scan_pids: None,
            guard: UnavailableImageGuard,
            deadline: None,
            attach_backend: crate::attach::BackendSelection::Auto,
            identity: None,
            display: None,
            semantic: Some(scene.lane),
            scan_seal_pending: false,
            scan_seal_settle: ScanSealSettle::default(),
            semantic_staged: false,
            seated_summary: None,
            second_signal: None,
            lifecycle: crate::inventory_promotion::lifecycle::SelectedLifecycleService::new(),
            completion_source: None,
            pending_install: None,
            installed_promotion: None,
            retiring: None,
            joint_finish: JointFinishDriver::NotBegun,
            stop_requested: false,
            prearm_stop_probe: None,
            prearm_probe_stop: None,
            joint_first_error: None,
            suspended: false,
            joint_commit_pending: false,
            joint_tick_refusal: None,
            joint_commit_retries: 0,
            #[cfg(test)]
            terminal_seq_calls: 0,
            #[cfg(test)]
            reclaim_calls: Vec::new(),
            #[cfg(test)]
            joint_begin_calls: 0,
            #[cfg(test)]
            joint_step_calls: 0,
            #[cfg(test)]
            joint_commit_polls: 0,
            #[cfg(test)]
            take_promotion_work_calls: 0,
            #[cfg(test)]
            drive_pending_install_calls: 0,
            #[cfg(test)]
            service_caller_metadata_calls: 0,
            #[cfg(test)]
            commit_calls: 0,
        };
        // The first tick stages; a fresh staged batch stays staged
        // across further ticks instead of committing early.
        driver.on_tick();
        assert!(driver.semantic_staged, "the first tick stages");
        assert!(driver.coordinator.registry().gaps().is_empty());
        driver.on_tick();
        assert!(driver.semantic_staged, "a fresh staged batch stays staged");
        assert_eq!(
            driver.coordinator.registry().gaps().len(),
            0,
            "nothing publishes before the staleness deadline"
        );
        // Age past the deadline: the next tick commits the stale
        // batch first, then stages fresh.
        driver
            .semantic
            .as_mut()
            .unwrap()
            .age_staged_for_test(Instant::now() - STAGED_SEMANTIC_MAX_AGE - Duration::from_secs(1));
        driver.on_tick();
        assert!(
            driver.semantic_staged,
            "a fresh batch stages after the stale commit"
        );
        assert_eq!(
            driver
                .coordinator
                .registry()
                .gaps()
                .iter()
                .filter(|gap| gap.subject == "semantic collection refused")
                .count(),
            1,
            "the stale batch publishes through the tick commit"
        );
        assert!(
            driver
                .semantic
                .as_ref()
                .unwrap()
                .staged_semantic_age()
                .is_some_and(|age| age < STAGED_SEMANTIC_MAX_AGE),
            "the restaged batch is fresh"
        );
    }

    #[test]
    fn saturated_tick_commits_promptly_without_waiting_for_a_pass() {
        let mut scene = driver_scene(2);
        scene.stub.saturated = true;
        scene.lane.install_test_io(Box::new(scene.stub));
        let mut driver = ClassicDriver {
            coordinator: &mut scene.coordinator,
            inventory_scope: None,
            scope: InventoryRunScope::Pid(std::process::id()),
            seal_scope: Scope::Pid(std::process::id()),
            cgroup: None,
            max_scan_pids: None,
            guard: UnavailableImageGuard,
            deadline: None,
            attach_backend: crate::attach::BackendSelection::Auto,
            identity: None,
            display: None,
            semantic: Some(scene.lane),
            scan_seal_pending: false,
            scan_seal_settle: ScanSealSettle::default(),
            semantic_staged: false,
            seated_summary: None,
            second_signal: None,
            lifecycle: crate::inventory_promotion::lifecycle::SelectedLifecycleService::new(),
            completion_source: None,
            pending_install: None,
            installed_promotion: None,
            retiring: None,
            joint_finish: JointFinishDriver::NotBegun,
            stop_requested: false,
            prearm_stop_probe: None,
            prearm_probe_stop: None,
            joint_first_error: None,
            suspended: false,
            joint_commit_pending: false,
            joint_tick_refusal: None,
            joint_commit_retries: 0,
            #[cfg(test)]
            terminal_seq_calls: 0,
            #[cfg(test)]
            reclaim_calls: Vec::new(),
            #[cfg(test)]
            joint_begin_calls: 0,
            #[cfg(test)]
            joint_step_calls: 0,
            #[cfg(test)]
            joint_commit_polls: 0,
            #[cfg(test)]
            take_promotion_work_calls: 0,
            #[cfg(test)]
            drive_pending_install_calls: 0,
            #[cfg(test)]
            service_caller_metadata_calls: 0,
            #[cfg(test)]
            commit_calls: 0,
        };
        // A saturated collection quantum means the EVENTS ring likely
        // still holds more: the tick commits promptly so the next
        // service drains again, instead of waiting for the next pass
        // or the staleness deadline.
        driver.on_tick();
        assert!(
            !driver.semantic_staged,
            "a saturated batch commits on its own tick"
        );
        assert_eq!(
            driver.commit_calls, 1,
            "one prompt commit per saturated tick"
        );
        driver.on_tick();
        assert!(
            !driver.semantic_staged,
            "every saturated tick commits promptly"
        );
        assert_eq!(driver.commit_calls, 2, "the drain loop commits every tick");
    }

    #[test]
    fn events_ring_loss_rise_discloses_a_named_gap_and_counts() {
        let mut scene = driver_scene(2);
        scene.stub.receipt_free = true;
        scene.stub.ring_loss = std::collections::VecDeque::from([0, 7, 7, 12]);
        scene.lane.install_test_io(Box::new(scene.stub));
        let mut driver = ClassicDriver {
            coordinator: &mut scene.coordinator,
            inventory_scope: None,
            scope: InventoryRunScope::Pid(std::process::id()),
            seal_scope: Scope::Pid(std::process::id()),
            cgroup: None,
            max_scan_pids: None,
            guard: UnavailableImageGuard,
            deadline: None,
            attach_backend: crate::attach::BackendSelection::Auto,
            identity: None,
            display: None,
            semantic: Some(scene.lane),
            scan_seal_pending: false,
            scan_seal_settle: ScanSealSettle::default(),
            semantic_staged: false,
            seated_summary: None,
            second_signal: None,
            lifecycle: crate::inventory_promotion::lifecycle::SelectedLifecycleService::new(),
            completion_source: None,
            pending_install: None,
            installed_promotion: None,
            retiring: None,
            joint_finish: JointFinishDriver::NotBegun,
            stop_requested: false,
            prearm_stop_probe: None,
            prearm_probe_stop: None,
            joint_first_error: None,
            suspended: false,
            joint_commit_pending: false,
            joint_tick_refusal: None,
            joint_commit_retries: 0,
            #[cfg(test)]
            terminal_seq_calls: 0,
            #[cfg(test)]
            reclaim_calls: Vec::new(),
            #[cfg(test)]
            joint_begin_calls: 0,
            #[cfg(test)]
            joint_step_calls: 0,
            #[cfg(test)]
            joint_commit_polls: 0,
            #[cfg(test)]
            take_promotion_work_calls: 0,
            #[cfg(test)]
            drive_pending_install_calls: 0,
            #[cfg(test)]
            service_caller_metadata_calls: 0,
            #[cfg(test)]
            commit_calls: 0,
        };
        let ring_gaps = |driver: &ClassicDriver<'_>| {
            driver
                .coordinator
                .registry()
                .gaps()
                .iter()
                .zip(driver.coordinator.registry().gap_repeats().iter())
                .filter(|(gap, _)| gap.subject == "native capture events lost")
                .map(|(gap, repeats)| (gap.reason.clone(), *repeats))
                .collect::<Vec<_>>()
        };
        let lane_counts = |driver: &ClassicDriver<'_>| {
            let lane = driver.semantic.as_ref().unwrap();
            let summary = lane.semantic_summary();
            (
                lane.shed_calls_disclosed(),
                lane.events_ring_loss_disclosed(),
                summary.unrouted_returns,
                summary.events_lost,
            )
        };
        // The first tick stages without committing: nothing disclosed.
        driver.on_tick();
        assert!(driver.semantic_staged, "the first tick stages");
        assert!(ring_gaps(&driver).is_empty());
        assert_eq!(lane_counts(&driver), (0, 0, 0, 0));
        // First commit reads a zero counter: still quiet.
        driver
            .semantic
            .as_mut()
            .unwrap()
            .age_staged_for_test(Instant::now() - STAGED_SEMANTIC_MAX_AGE - Duration::from_secs(1));
        driver.on_tick();
        assert!(ring_gaps(&driver).is_empty());
        assert_eq!(lane_counts(&driver), (0, 0, 0, 0));
        // The counter rises to 7: one named gap plus exact counts.
        driver
            .semantic
            .as_mut()
            .unwrap()
            .age_staged_for_test(Instant::now() - STAGED_SEMANTIC_MAX_AGE - Duration::from_secs(1));
        driver.on_tick();
        assert_eq!(
            ring_gaps(&driver),
            [(
                "the EVENTS ring was full; the kernel refused records \
                     before the drain could read them \
                     (kernel reserve failures; exact count in events_lost)"
                    .to_string(),
                1
            )],
            "a rise discloses one named gap"
        );
        assert_eq!(lane_counts(&driver), (0, 7, 0, 7));
        // A flat read discloses nothing new.
        driver
            .semantic
            .as_mut()
            .unwrap()
            .age_staged_for_test(Instant::now() - STAGED_SEMANTIC_MAX_AGE - Duration::from_secs(1));
        driver.on_tick();
        assert_eq!(ring_gaps(&driver).len(), 1);
        assert_eq!(ring_gaps(&driver)[0].1, 1);
        assert_eq!(lane_counts(&driver), (0, 7, 0, 7));
        // The next rise accumulates onto the same gap row and counts.
        driver
            .semantic
            .as_mut()
            .unwrap()
            .age_staged_for_test(Instant::now() - STAGED_SEMANTIC_MAX_AGE - Duration::from_secs(1));
        driver.on_tick();
        assert_eq!(ring_gaps(&driver).len(), 1);
        assert_eq!(
            ring_gaps(&driver)[0].1,
            2,
            "rises coalesce onto one gap row"
        );
        assert_eq!(lane_counts(&driver), (0, 12, 0, 12));
    }

    #[test]
    fn events_ring_loss_read_failure_discloses_unknown_gap_once() {
        let mut scene = driver_scene(2);
        scene.stub.receipt_free = true;
        // Two failed reads, then a successful read of 5: the
        // failures disclose one unknown gap, the success the
        // usual named loss.
        scene.stub.ring_loss_fail = std::collections::VecDeque::from([true, true, false]);
        scene.stub.ring_loss = std::collections::VecDeque::from([5]);
        scene.lane.install_test_io(Box::new(scene.stub));
        let mut driver = ClassicDriver {
            coordinator: &mut scene.coordinator,
            inventory_scope: None,
            scope: InventoryRunScope::Pid(std::process::id()),
            seal_scope: Scope::Pid(std::process::id()),
            cgroup: None,
            max_scan_pids: None,
            guard: UnavailableImageGuard,
            deadline: None,
            attach_backend: crate::attach::BackendSelection::Auto,
            identity: None,
            display: None,
            semantic: Some(scene.lane),
            scan_seal_pending: false,
            scan_seal_settle: ScanSealSettle::default(),
            semantic_staged: false,
            seated_summary: None,
            second_signal: None,
            lifecycle: crate::inventory_promotion::lifecycle::SelectedLifecycleService::new(),
            completion_source: None,
            pending_install: None,
            installed_promotion: None,
            retiring: None,
            joint_finish: JointFinishDriver::NotBegun,
            stop_requested: false,
            prearm_stop_probe: None,
            prearm_probe_stop: None,
            joint_first_error: None,
            suspended: false,
            joint_commit_pending: false,
            joint_tick_refusal: None,
            joint_commit_retries: 0,
            #[cfg(test)]
            terminal_seq_calls: 0,
            #[cfg(test)]
            reclaim_calls: Vec::new(),
            #[cfg(test)]
            joint_begin_calls: 0,
            #[cfg(test)]
            joint_step_calls: 0,
            #[cfg(test)]
            joint_commit_polls: 0,
            #[cfg(test)]
            take_promotion_work_calls: 0,
            #[cfg(test)]
            drive_pending_install_calls: 0,
            #[cfg(test)]
            service_caller_metadata_calls: 0,
            #[cfg(test)]
            commit_calls: 0,
        };
        let gaps_by_subject = |driver: &ClassicDriver<'_>, subject: &str| {
            driver
                .coordinator
                .registry()
                .gaps()
                .iter()
                .zip(driver.coordinator.registry().gap_repeats().iter())
                .filter(|(gap, _)| gap.subject == subject)
                .map(|(gap, repeats)| (gap.reason.clone(), *repeats))
                .collect::<Vec<_>>()
        };
        // The first tick stages without committing: nothing disclosed.
        driver.on_tick();
        assert!(driver.semantic_staged, "the first tick stages");
        assert!(gaps_by_subject(&driver, "native capture events loss unknown").is_empty());
        // The first failed read discloses one unknown gap, and no
        // counted loss (the counter never answered).
        driver
            .semantic
            .as_mut()
            .unwrap()
            .age_staged_for_test(Instant::now() - STAGED_SEMANTIC_MAX_AGE - Duration::from_secs(1));
        driver.on_tick();
        assert_eq!(
                gaps_by_subject(&driver, "native capture events loss unknown"),
                [(
                    "the EVENTS ring-loss counter could not be read; events_lost may undercount until a later good read restores the exact cumulative total"
                        .to_string(),
                    1
                )],
                "a failed read discloses one unknown gap"
            );
        assert!(gaps_by_subject(&driver, "native capture events lost").is_empty());
        // A repeat failure discloses nothing new.
        driver
            .semantic
            .as_mut()
            .unwrap()
            .age_staged_for_test(Instant::now() - STAGED_SEMANTIC_MAX_AGE - Duration::from_secs(1));
        driver.on_tick();
        assert_eq!(
            gaps_by_subject(&driver, "native capture events loss unknown").len(),
            1
        );
        assert_eq!(
            gaps_by_subject(&driver, "native capture events loss unknown")[0].1,
            1,
            "repeat failures never re-record the unknown gap"
        );
        // The successful read discloses the usual named loss.
        driver
            .semantic
            .as_mut()
            .unwrap()
            .age_staged_for_test(Instant::now() - STAGED_SEMANTIC_MAX_AGE - Duration::from_secs(1));
        driver.on_tick();
        assert_eq!(
            gaps_by_subject(&driver, "native capture events lost").len(),
            1,
            "a later success still discloses its rise"
        );
        let lane = driver.semantic.as_ref().unwrap();
        let summary = lane.semantic_summary();
        assert_eq!(
            (
                lane.shed_calls_disclosed(),
                lane.events_ring_loss_disclosed(),
                summary.unrouted_returns,
                summary.events_lost
            ),
            (0, 5, 0, 5)
        );
    }
