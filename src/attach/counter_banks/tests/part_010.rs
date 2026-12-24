
#[test]
fn counter_detail_window_refuses_quarantined_broad() {
    let dir = tempfile::tempdir().unwrap();
    let path = toggle_provider(&dir, "provider.so", b"toggle quarantined provider bytes");
    let objects =
        crate::discovery::identity::test_fixture::real_scan_pin(&path, None, 1, "toggle-digest");
    let object = objects.pinned().next().unwrap().id;
    for poison_directory in [false, true] {
        for poison_custody in [false, true] {
            if !poison_directory && !poison_custody {
                continue;
            }
            let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
            let mut history = toggle_object_plan(object, 513);
            let banks = stage_toggle_banks(&pool, &objects, &mut history);
            if poison_directory {
                poison_toggle_mutex(&banks.directory);
            }
            if poison_custody {
                poison_toggle_mutex(&banks.keepalive.custody);
            }
            let child_slots = history.slots[512..513].to_vec();
            assert_eq!(
                banks
                    .reserve_detail_window(
                        super::BroadToggleFacts {
                            generation: NonZeroU64::new(7).unwrap(),
                            stopped: false
                        },
                        &history,
                        &objects,
                        512,
                        child_slots.as_slice(),
                        41,
                        &pool.reserver(),
                    )
                    .unwrap_err(),
                super::DetailToggleRefusal::Quarantined,
                "poisoned directory={poison_directory} custody={poison_custody} refuses"
            );
        }
    }
    // The flag twin: a quarantined directory refuses with live locks.
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut history = toggle_object_plan(object, 513);
    let banks = stage_toggle_banks(&pool, &objects, &mut history);
    banks.directory.lock().unwrap().quarantined = true;
    let child_slots = history.slots[512..513].to_vec();
    assert_eq!(
        banks
            .reserve_detail_window(
                super::BroadToggleFacts {
                    generation: NonZeroU64::new(7).unwrap(),
                    stopped: false
                },
                &history,
                &objects,
                512,
                child_slots.as_slice(),
                41,
                &pool.reserver(),
            )
            .unwrap_err(),
        super::DetailToggleRefusal::Quarantined
    );
}

#[test]
fn counter_detail_window_refuses_unfunded_child_charge() {
    let dir = tempfile::tempdir().unwrap();
    let path = toggle_provider(&dir, "provider.so", b"toggle budget provider bytes");
    let objects =
        crate::discovery::identity::test_fixture::real_scan_pin(&path, None, 1, "toggle-digest");
    let object = objects.pinned().next().unwrap().id;
    // Staging funds from its own pool; the window charges against a
    // pool too small for the child envelope.
    let staging = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut history = toggle_object_plan(object, 513);
    let banks = stage_toggle_banks(&staging, &objects, &mut history);
    let poor = SemanticResourcePool::reference_limit(SEMANTIC_TRANSITION_SCRATCH);
    let child_slots = history.slots[512..513].to_vec();
    assert_eq!(
        banks
            .reserve_detail_window(
                super::BroadToggleFacts {
                    generation: NonZeroU64::new(7).unwrap(),
                    stopped: false
                },
                &history,
                &objects,
                512,
                child_slots.as_slice(),
                41,
                &poor.reserver(),
            )
            .unwrap_err(),
        super::DetailToggleRefusal::Budget
    );
    assert_eq!(
        poor.snapshot().charged_bytes,
        SEMANTIC_TRANSITION_SCRATCH,
        "a refused reserve leaves the poor pool at its construction charge"
    );
    // The FD headroom check behind the gate, over scripted
    // snapshots: exact headroom passes, a short soft limit names
    // file descriptors, unlimited always passes.
    let envelope = super::detail_child_envelope(
        &child_slots,
        &objects,
        2,
        crate::run::DETAIL_CHILD_RING_BYTES,
    )
    .unwrap();
    let fds = envelope.file_descriptors;
    assert!(
        super::admit_detail_child_fds(fds, || Ok(super::FdSnapshot::scripted(fds as u64, 0)))
            .is_ok()
    );
    assert_eq!(
        super::admit_detail_child_fds(fds, || Ok(super::FdSnapshot::scripted(fds as u64 - 1, 0)))
            .unwrap_err(),
        super::DetailToggleRefusal::Budget
    );
    assert!(
        super::admit_detail_child_fds(fds, || Ok(super::FdSnapshot::scripted_unlimited(
            1_000_000_000
        )))
        .is_ok()
    );
    // An observed count that cannot admit any headroom refuses even
    // under an unlimited soft cap.
    assert_eq!(
        super::admit_detail_child_fds(fds, || Ok(super::FdSnapshot::scripted_unlimited(u64::MAX)))
            .unwrap_err(),
        super::DetailToggleRefusal::Budget
    );
    assert_eq!(
        super::admit_detail_child_fds(fds, || Err(super::BankRefusal::Native)).unwrap_err(),
        super::DetailToggleRefusal::Budget
    );
}

#[test]
fn counter_detail_window_refuses_malformed_child() {
    use p11scope_ebpf_common::MAX_SLOTS;
    let dir = tempfile::tempdir().unwrap();
    let path = toggle_provider(&dir, "provider.so", b"toggle child-shape provider bytes");
    let objects =
        crate::discovery::identity::test_fixture::real_scan_pin(&path, None, 1, "toggle-digest");
    let object = objects.pinned().next().unwrap().id;
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut history = toggle_object_plan(object, 513);
    let banks = stage_toggle_banks(&pool, &objects, &mut history);
    let over = toggle_object_plan(object, MAX_SLOTS + 1).slots;
    for child_slots in [&[][..], &over[..]] {
        assert_eq!(
            banks
                .reserve_detail_window(
                    super::BroadToggleFacts {
                        generation: NonZeroU64::new(7).unwrap(),
                        stopped: false
                    },
                    &history,
                    &objects,
                    512,
                    child_slots,
                    41,
                    &pool.reserver(),
                )
                .unwrap_err(),
            super::DetailToggleRefusal::ChildShape,
            "a child with {} endpoints is not a Detailed child",
            child_slots.len()
        );
    }
}

#[test]
fn counter_detail_window_close_verifies_prefix_and_reports_drift() {
    let dir = tempfile::tempdir().unwrap();
    let path = toggle_provider(&dir, "provider.so", b"toggle close provider bytes");
    let objects =
        crate::discovery::identity::test_fixture::real_scan_pin(&path, None, 1, "toggle-digest");
    let object = objects.pinned().next().unwrap().id;
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut history = toggle_object_plan(object, 513);
    let banks = stage_toggle_banks(&pool, &objects, &mut history);
    let generation = NonZeroU64::new(7).unwrap();
    let child_slots = history.slots[512..513].to_vec();
    // A clean close joins through the lineage: same generation and
    // prefix, the injected bracketing seqs, no drift.
    let reservation = banks
        .reserve_detail_window(
            super::BroadToggleFacts {
                generation,
                stopped: false,
            },
            &history,
            &objects,
            512,
            child_slots.as_slice(),
            41,
            &pool.reserver(),
        )
        .unwrap();
    let window = reservation.bind_generation(9);
    let charged = pool.snapshot().charged_bytes;
    let (lineage, drift) = window.close(&banks, generation, 87).unwrap();
    assert_eq!(drift, None);
    assert_eq!(
        (
            lineage.broad_generation,
            lineage.broad_original_index,
            lineage.detail_generation,
        ),
        (generation, 512, 9)
    );
    assert_eq!(
        lineage.broad_physical,
        crate::plan::AttachKey {
            object,
            file_offset: 0x80 + 512 * 0x10,
        }
    );
    assert_eq!(
        (lineage.broad_read_seq_before, lineage.broad_read_seq_after),
        (41, 87),
        "the marks carry the injected driver seqs, minted nowhere else"
    );
    assert_eq!(
        lineage.broad_mark_before.indices,
        lineage.broad_mark_after.indices
    );
    assert_eq!(
        lineage.broad_mark_after.transaction,
        lineage.broad_mark_before.transaction
    );
    // The start charge releases with the window: closing frees
    // exactly what opening held.
    assert!(
        pool.snapshot().charged_bytes < charged,
        "the window lease releases at close"
    );
    // A replacement broad (new generation) never joins silently.
    let reservation = banks
        .reserve_detail_window(
            super::BroadToggleFacts {
                generation,
                stopped: false,
            },
            &history,
            &objects,
            512,
            child_slots.as_slice(),
            41,
            &pool.reserver(),
        )
        .unwrap();
    let window = reservation.bind_generation(9);
    let after = NonZeroU64::new(8).unwrap();
    let (_, drift) = window.close(&banks, after, 87).unwrap();
    assert_eq!(
        drift,
        Some(super::DetailToggleDrift::Generation {
            before: generation,
            after,
        })
    );
    // A retired published row breaks the prefix.
    let route9 = match banks.directory.lock().unwrap().positions[9].state {
        super::PositionState::Published(route) => route,
        _ => panic!("slot 9 stages published"),
    };
    let reservation = banks
        .reserve_detail_window(
            super::BroadToggleFacts {
                generation,
                stopped: false,
            },
            &history,
            &objects,
            512,
            child_slots.as_slice(),
            41,
            &pool.reserver(),
        )
        .unwrap();
    let window = reservation.bind_generation(9);
    banks.directory.lock().unwrap().positions[9].state =
        super::PositionState::NeverPublishedRetired;
    let (lineage, drift) = window.close(&banks, generation, 87).unwrap();
    assert_eq!(lineage.broad_mark_before.indices.len(), 513);
    assert_eq!(lineage.broad_mark_after.indices.len(), 512);
    assert!(
        matches!(drift, Some(super::DetailToggleDrift::Indices { .. })),
        "retiring a published row drifts the prefix: {drift:?}"
    );
    banks.directory.lock().unwrap().positions[9].state = super::PositionState::Published(route9);
    // A rewound transaction waterline cannot order the brackets.
    let reservation = banks
        .reserve_detail_window(
            super::BroadToggleFacts {
                generation,
                stopped: false,
            },
            &history,
            &objects,
            512,
            child_slots.as_slice(),
            41,
            &pool.reserver(),
        )
        .unwrap();
    let window = reservation.bind_generation(9);
    let waterline = lineage.broad_mark_before.transaction;
    banks.directory.lock().unwrap().next_transaction = NonZeroU64::new(1);
    let (_, drift) = window.close(&banks, generation, 87).unwrap();
    assert_eq!(
        drift,
        Some(super::DetailToggleDrift::Transaction {
            before: waterline,
            after: NonZeroU64::new(1),
        })
    );
}

#[test]
fn counter_detail_mark_verify_names_first_drift_in_order() {
    let generation = NonZeroU64::new(7).unwrap();
    let before = super::BroadReadMark {
        seq: 0,
        generation,
        indices: vec![0, 1, 2],
        bank_ids: vec![(0, 101)],
        transaction: NonZeroU64::new(2),
    };
    // Clean and growth-prefix scenes verify without drift.
    assert_eq!(
        super::verify_broad_mark(&before, &before),
        None,
        "identical marks verify clean"
    );
    let grown = super::BroadReadMark {
        seq: 1,
        indices: vec![0, 1, 2, 3],
        bank_ids: vec![(0, 101)],
        transaction: NonZeroU64::new(3),
        ..before.clone()
    };
    assert_eq!(
        super::verify_broad_mark(&before, &grown),
        None,
        "an appended tail keeps the prefix"
    );
    // Each drift kind reports exactly, in check order.
    let generation_after = NonZeroU64::new(8).unwrap();
    for (after, expected) in [
        (
            super::BroadReadMark {
                generation: generation_after,
                ..before.clone()
            },
            super::DetailToggleDrift::Generation {
                before: generation,
                after: generation_after,
            },
        ),
        (
            super::BroadReadMark {
                seq: 1,
                indices: vec![0, 1],
                ..before.clone()
            },
            super::DetailToggleDrift::Indices {
                before: vec![0, 1, 2],
                after: vec![0, 1],
            },
        ),
        (
            super::BroadReadMark {
                seq: 1,
                indices: vec![0, 1, 9],
                ..before.clone()
            },
            super::DetailToggleDrift::Indices {
                before: vec![0, 1, 2],
                after: vec![0, 1, 9],
            },
        ),
        (
            super::BroadReadMark {
                seq: 1,
                bank_ids: vec![(0, 102)],
                ..before.clone()
            },
            super::DetailToggleDrift::BankIds {
                bank: 0,
                before: Some(101),
                after: Some(102),
            },
        ),
        (
            super::BroadReadMark {
                seq: 1,
                bank_ids: vec![],
                ..before.clone()
            },
            super::DetailToggleDrift::BankIds {
                bank: 0,
                before: Some(101),
                after: None,
            },
        ),
        (
            super::BroadReadMark {
                seq: 1,
                transaction: NonZeroU64::new(1),
                ..before.clone()
            },
            super::DetailToggleDrift::Transaction {
                before: NonZeroU64::new(2),
                after: NonZeroU64::new(1),
            },
        ),
    ] {
        assert_eq!(super::verify_broad_mark(&before, &after), Some(expected));
    }
    // Exhaustion past the open mark still orders after it: no drift.
    // Fresh banks appended past the open mark keep the prefix too.
    for after in [
        super::BroadReadMark {
            seq: 1,
            transaction: None,
            ..before.clone()
        },
        super::BroadReadMark {
            seq: 1,
            indices: vec![0, 1, 2, 3],
            bank_ids: vec![(0, 101), (1, 201)],
            transaction: NonZeroU64::new(3),
            ..before.clone()
        },
    ] {
        assert_eq!(super::verify_broad_mark(&before, &after), None);
    }
    // An exhausted open mark stays exhausted; a waterline that comes
    // back from exhaustion is impossible and drifts.
    let exhausted = super::BroadReadMark {
        transaction: None,
        ..before.clone()
    };
    assert_eq!(
        super::verify_broad_mark(&exhausted, &exhausted),
        None,
        "exhausted-to-exhausted verifies clean"
    );
    assert_eq!(
        super::verify_broad_mark(&exhausted, &before),
        Some(super::DetailToggleDrift::Transaction {
            before: None,
            after: NonZeroU64::new(2),
        })
    );
    // First drift wins, in generation/indices/bank-ids/transaction order.
    let everything = super::BroadReadMark {
        seq: 1,
        generation: generation_after,
        indices: vec![0],
        bank_ids: vec![(0, 102)],
        transaction: NonZeroU64::new(1),
    };
    assert_eq!(
        super::verify_broad_mark(&before, &everything),
        Some(super::DetailToggleDrift::Generation {
            before: generation,
            after: generation_after,
        })
    );
}

#[test]
fn counter_detail_growth_during_window_inserts_only_fresh_extent() {
    let dir = tempfile::tempdir().unwrap();
    let path = toggle_provider(&dir, "provider.so", b"toggle growth provider bytes");
    let objects =
        crate::discovery::identity::test_fixture::real_scan_pin(&path, None, 1, "toggle-digest");
    let object = objects.pinned().next().unwrap().id;
    // Two stages retain a full envelope each; size for both plus
    // the window charge.
    let pool = SemanticResourcePool::reference_limit(256 * 1024 * 1024);
    let geometry =
        BankGeometry::checked(p11scope_ebpf_common::CounterMode::Counts, 16, 512).unwrap();
    let keepalive_bytes = CounterKeepalive::allocation_bytes(geometry).unwrap();
    let banks = CounterBanks {
        geometry,
        directory: Arc::new(Mutex::new(BankDirectory::counts_growth_v2())),
        keepalive: CounterKeepalive::precharge_with_geometry(
            &pool.reserver(),
            keepalive_bytes,
            geometry,
        )
        .unwrap(),
        cpus: 2,
        backend: crate::attach::AttachBackend::Singles,
        link_staging: Arc::new(AtomicU64::new(0)),
        terminal: None,
        detail_child_ring_bytes: crate::run::resolve_detail_child_ring_bytes(None),
        last_check: None,
    };
    let mut history = toggle_object_plan(object, 513);
    let mut io = GrowthIo::new(&pool);
    io.target_store = Some(&objects);
    io.provider_owner = Some(&banks.keepalive.custody);
    assert!(matches!(
        banks.directory.lock().unwrap().stage_with(
            &mut io,
            &mut history,
            toggle_reservation(),
            &pool.reserver(),
        ),
        BankPublication::Published {
            extent: BankExtent { first: 0, end: 513 },
            ..
        }
    ));
    assert_eq!(io.maps, BTreeMap::from([(0, 101), (1, 102)]));
    // Detail opens on a bank-1 endpoint while broad holds 513 rows.
    let generation = NonZeroU64::new(7).unwrap();
    let child_slots = history.slots[512..513].to_vec();
    let reservation = banks
        .reserve_detail_window(
            super::BroadToggleFacts {
                generation,
                stopped: false,
            },
            &history,
            &objects,
            512,
            child_slots.as_slice(),
            41,
            &pool.reserver(),
        )
        .unwrap();
    let window = reservation.bind_generation(9);
    let prefix_routes = io.routes.clone();
    let prefix_maps = io.maps.clone();
    assert_eq!(prefix_routes.len(), 513);
    // One broad append while detail is open: bank 1 fills and bank 2
    // is fresh. Only fresh-extent inserts may run; no published cell,
    // RV key or route is written, deleted or zeroed.
    io.next_stage();
    let grown = toggle_object_plan(object, 1536);
    history.extend_exact(grown).unwrap();
    assert!(matches!(
        banks.directory.lock().unwrap().stage_with(
            &mut io,
            &mut history,
            toggle_reservation(),
            &pool.reserver(),
        ),
        BankPublication::Published {
            extent: BankExtent {
                first: 513,
                end: 1536
            },
            ..
        }
    ));
    assert_eq!(
        io.trace.iter().filter(|step| **step == "allocate").count(),
        1,
        "only the fresh bank allocates: {:?}",
        io.trace
    );
    assert_eq!(io.maps.get(&0), Some(&101));
    assert_eq!(io.maps.get(&1), Some(&102));
    assert_eq!(io.maps.len(), 3, "banks 0-1 keep their ids");
    for (slot, route) in &prefix_routes {
        assert_eq!(
            io.routes.get(slot),
            Some(route),
            "published route {slot} is byte-identical across growth"
        );
    }
    assert_eq!(io.routes.len(), 1536);
    assert!(
        !io.trace.contains(&"remove-route") && !io.trace.contains(&"remove-bank"),
        "growth removes nothing: {:?}",
        io.trace
    );
    drop(prefix_maps);
    let directory = banks.directory.lock().unwrap();
    assert_eq!(
        directory.published_indices().collect::<Vec<_>>(),
        (0..1536).collect::<Vec<_>>(),
        "published indices keep their prefix across growth"
    );
    drop(directory);
    let (lineage, drift) = window.close(&banks, generation, 87).unwrap();
    assert_eq!(drift, None, "an appended tail closes clean");
    assert_eq!(
        (lineage.broad_read_seq_before, lineage.broad_read_seq_after),
        (41, 87),
        "growth keeps the injected bracketing seqs"
    );
}

#[test]
fn counter_detail_toggle_drives_promotion_service_to_disposal() {
    use crate::attach::selected_detailed::SelectedConstructionPermit;
    use crate::discovery::caller_registry::{CallerId, ModuleId};
    use crate::inventory_promotion::lifecycle::{
        NativeActivationSource, NativeCasReceipt, PendingInstall, PreparationOutcome,
        SelectedActivationBinding, SelectedActivationProof, SelectedLifecycleService,
    };
    use std::sync::Arc;
    // Scripted broad banks with 513 published rows.
    let dir = tempfile::tempdir().unwrap();
    let path = toggle_provider(&dir, "provider.so", b"toggle service provider bytes");
    let objects =
        crate::discovery::identity::test_fixture::real_scan_pin(&path, None, 1, "toggle-digest");
    let object = objects.pinned().next().unwrap().id;
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut history = toggle_object_plan(object, 513);
    let banks = stage_toggle_banks(&pool, &objects, &mut history);
    let generation = NonZeroU64::new(7).unwrap();
    let child_slots = history.slots[512..513].to_vec();
    let reservation = banks
        .reserve_detail_window(
            super::BroadToggleFacts {
                generation,
                stopped: false,
            },
            &history,
            &objects,
            512,
            child_slots.as_slice(),
            41,
            &pool.reserver(),
        )
        .unwrap();
    let window = reservation.bind_generation(9);
    // The real V5-18 promotion service, start to terminal status:
    // a failed preparation disposes through the genuine joined
    // path and reports PreparationFailed, never installing.
    let (mut promoter, request) = crate::inventory_promotion::lifecycle::taken_request_for_test();
    let mut service = SelectedLifecycleService::new();
    let coordinator = crate::discovery::engine::inventory_coordinator::InventoryCoordinator::new(
        crate::attach::Scope::Pid(std::process::id()),
        crate::discovery::hooks::HookRegistry::builtin(),
        Vec::new(),
        vec![],
        crate::discovery::caller_registry::OsProcessSource,
        crate::discovery::caller_registry::RegistryLimits::default_limits(),
    )
    .expect("a test coordinator builds");
    struct StubSource;
    impl NativeActivationSource for StubSource {
        fn activate(
            &mut self,
            _session: &crate::attach::Session,
            expected: &SelectedActivationBinding,
        ) -> Result<NativeCasReceipt, crate::inventory_promotion::lifecycle::NativeActivationRefusal>
        {
            Ok(NativeCasReceipt::scripted(*expected))
        }
    }
    service
        .start(
            request,
            coordinator.reserve_promotion_install().expect("capacity"),
            Box::new(StubSource),
            || {
                PreparationOutcome::Failed(
                    crate::attach::selected_detailed::SelectedPreparationFailure::scripted_settled(
                    ),
                )
            },
        )
        .expect("start runs");
    let mut sink = std::io::sink();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let event = loop {
        if let Some(event) = service.poll(&mut sink) {
            break event;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the service emits its terminal event"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    };
    let crate::inventory_promotion::lifecycle::LifecycleEvent::Status(update) = event else {
        panic!("a failed job must not install");
    };
    assert_eq!(
        promoter.set_status(update),
        Some(crate::inventory_promotion::PromotionState::Refused(
            crate::inventory_promotion::PromotionRefusal::PreparationFailed
        ))
    );
    assert!(service.is_idle());
    // The reclaim path through the same real service: a posed
    // install reclaims into genuine lane disposal and ends.
    let (_promoter, request) = crate::inventory_promotion::lifecycle::taken_request_for_test();
    let domain = crate::attach::capture::NativeDomainId::try_mint().expect("a test domain mints");
    let binding = SelectedActivationBinding::new(
        domain,
        7,
        p11scope_ebpf_common::ImageIdentity {
            task_cookie: 71,
            exec_id: 72,
        },
    );
    let pin = Arc::new(crate::process::PidPin::open(std::process::id()).expect("self pins"));
    let custody = crate::process::WeakProcessCustody::pinned_for_test(&pin);
    let view =
        crate::inventory_promotion::lifecycle::scripted_promotion_view_with_baseline_for_test(
            pin.pid(),
            pin.start_time(),
            1,
            custody,
            0xC00,
            0xE9E,
        );
    let mut promoter = crate::inventory_promotion::Promoter::new();
    assert!(promoter.enable(crate::inventory_promotion::CaptureId::new(11)));
    promoter
        .request(Arc::clone(&view), CallerId(3), ModuleId(5))
        .expect("exact pair queues");
    let baseline_request = promoter.take_request().expect("mailbox holds it");
    let baseline = view
        .baseline()
        .expect("paired")
        .for_request(&baseline_request, &pin, 1)
        .expect("genuine derivation");
    let slot = Slot {
        index: 0,
        descriptor_index: 0,
        object: crate::discovery::identity::PinnedObjectId(7),
        object_path: "toggle-reclaim-test".into(),
        file_offset: 0x1000,
        names: vec!["C_Sign".into()],
        aliased: false,
        semantics: p11scope_ebpf_common::SlotSemantics::COUNT_ONLY,
        semantic_authorized: false,
        semantic_ambiguous: false,
        fork_safe: false,
        module_ids: Vec::new(),
    };
    let subset_plan = crate::plan::AttachPlan::from_slots(vec![slot]);
    let lane = crate::inventory_semantics::AttestedSemanticLane::start(
        crate::inventory_semantics::AttestedSubset::scripted(
            subset_plan,
            crate::discovery::identity::PinnedObjects::empty(),
            BTreeMap::new(),
        ),
        &crate::attach::Scope::Pid(std::process::id()),
        crate::attach::BackendSelection::Auto,
    )
    .expect("one scripted slot forms a shell lane");
    let permit = SelectedConstructionPermit::scripted_for_test(
        crate::events::EventsDomain::test_standin(0x70),
        Arc::clone(&pin),
        crate::attach::Scope::Pid(pin.pid()),
        domain,
        p11scope_ebpf_common::ImageIdentity {
            task_cookie: 71,
            exec_id: 72,
        },
        7,
        baseline,
    );
    let lane = crate::inventory_semantics::selected::ProvisionalSelectedLane::scripted_for_test(
        lane, permit,
    );
    let proof =
        SelectedActivationProof::mint(&request, binding, NativeCasReceipt::scripted(binding))
            .expect("matching receipt mints");
    service.seed_installing_for_test(request);
    service
        .reclaim_install(
            PendingInstall::from_parts(
                proof,
                lane,
                coordinator.reserve_promotion_install().expect("capacity"),
            ),
            None,
        )
        .expect("a posed install reclaims");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let event = loop {
        if let Some(event) = service.poll(&mut sink) {
            break event;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "disposal settles to its terminal event"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    };
    assert!(
        matches!(
            event,
            crate::inventory_promotion::lifecycle::LifecycleEvent::Status(_)
        ),
        "reclaim ends in a terminal status"
    );
    assert!(service.is_idle());
    // Both promotion drives left broad untouched: the window that
    // stayed open across them closes clean with identical broad
    // identity under both injected bracketing seqs.
    let (lineage, drift) = window.close(&banks, generation, 87).unwrap();
    assert_eq!(drift, None);
    assert_eq!(
        (
            &lineage.broad_mark_after.generation,
            &lineage.broad_mark_after.indices,
            &lineage.broad_mark_after.bank_ids,
            &lineage.broad_mark_after.transaction,
        ),
        (
            &lineage.broad_mark_before.generation,
            &lineage.broad_mark_before.indices,
            &lineage.broad_mark_before.bank_ids,
            &lineage.broad_mark_before.transaction,
        )
    );
    assert_eq!(
        (lineage.broad_mark_before.seq, lineage.broad_mark_after.seq),
        (41, 87)
    );
}

#[test]
fn counter_detail_reserve_holds_no_generation_until_bind() {
    // The split: reserve carries no detail generation; binding
    // assigns exactly the sealed generation it is given, and
    // keeps the reservation's marks and selection.
    let dir = tempfile::tempdir().unwrap();
    let path = toggle_provider(&dir, "provider.so", b"toggle split provider bytes");
    let objects =
        crate::discovery::identity::test_fixture::real_scan_pin(&path, None, 1, "toggle-digest");
    let object = objects.pinned().next().unwrap().id;
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut history = toggle_object_plan(object, 513);
    let banks = stage_toggle_banks(&pool, &objects, &mut history);
    let child_slots = history.slots[512..513].to_vec();
    for generation in [9, 10] {
        let reservation = banks
            .reserve_detail_window(
                super::BroadToggleFacts {
                    generation: NonZeroU64::new(7).unwrap(),
                    stopped: false,
                },
                &history,
                &objects,
                512,
                child_slots.as_slice(),
                41,
                &pool.reserver(),
            )
            .unwrap();
        assert_eq!(reservation.selected(), 512);
        let window = reservation.bind_generation(generation);
        assert_eq!(window.detail_generation(), generation);
        assert_eq!(window.selected(), 512);
        assert_eq!(window.mark_before().seq, 41);
        let (lineage, drift) = window
            .close(&banks, NonZeroU64::new(7).unwrap(), 87)
            .unwrap();
        assert_eq!(drift, None);
        assert_eq!(lineage.detail_generation, generation);
    }
    // A never-bound reservation abandons with its selection and
    // no lineage: nothing ran, nothing joins.
    let reservation = banks
        .reserve_detail_window(
            super::BroadToggleFacts {
                generation: NonZeroU64::new(7).unwrap(),
                stopped: false,
            },
            &history,
            &objects,
            512,
            child_slots.as_slice(),
            41,
            &pool.reserver(),
        )
        .unwrap();
    let charged = pool.snapshot().charged_bytes;
    let abandoned = reservation.abandon();
    assert_eq!(abandoned.selected, 512);
    assert_eq!(abandoned.before.seq, 41);
    assert!(
        pool.snapshot().charged_bytes < charged,
        "abandon releases the reservation charge"
    );
}
