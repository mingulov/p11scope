
#[test]
fn selected_detail_install_handoff_requires_active_window() {
    // The Install handoff rule through the REAL service: a handoff
    // with no Active window in custody reclaims for genuine
    // disposal instead of installing (installing a detail lane
    // with no open window would double-count silently). Scripted
    // lanes dispose but never install (I4), so the genuine-install
    // positive stays a controller-scheduled live cell; this scene
    // proves the refusal side with a FORGED-ACTIVE close proving
    // the Active-window close path (the CAS itself is live-only).
    use crate::inventory_promotion::lifecycle::{
        LifecycleEvent, PendingInstall, SelectedActivationProof, SelectedLifecycleService,
    };
    let pool = test_pool();
    let scene = stage_single_provider(pool, 513);
    let convert = convert_tail(&scene.plan, scene.object, 13);
    let proved = promotion_scene(
        convert,
        scene.objects.clone(),
        scene.object,
        Some(0x80 + 512 * 0x10),
        0xC00,
        0xE9E,
    );
    let custody = DetailWindowCustody::new();
    let before = scripted_read(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 8, 9),
        window_of(30, 40),
    );
    reserve_detail_window_on_banks(
        &scene.banks,
        broad_facts(BROAD_GENERATION, false),
        &scene.plan,
        &scene.objects,
        &proved.request,
        &proved.bundle,
        &before,
        SEQ_BEFORE,
        &scene.pool.reserver(),
        &custody,
    )
    .expect("proved request reserves");
    // A posed install handoff over a scripted lane (reclaim-path
    // scene): proof and lane agree, so only the missing Active
    // window blocks the install.
    let coordinator =
        crate::discovery::engine::inventory_coordinator::InventoryCoordinator::new(
            crate::attach::Scope::Pid(std::process::id()),
            crate::discovery::hooks::HookRegistry::builtin(),
            Vec::new(),
            vec![],
            crate::discovery::caller_registry::OsProcessSource,
            crate::discovery::caller_registry::RegistryLimits::default_limits(),
        )
        .expect("a test coordinator builds");
    let domain = crate::attach::capture::NativeDomainId::try_mint().expect("domain mints");
    let binding = expected_binding(domain, DETAIL_GENERATION, 0xC00, 0xE9E);
    let lane = scripted_lane_for(&proved, binding);
    let proof = SelectedActivationProof::mint(
        &proved.request,
        binding,
        crate::inventory_promotion::lifecycle::NativeCasReceipt::scripted(binding),
    )
    .expect("matching receipt mints");
    let pending = PendingInstall::from_parts(
        proof,
        lane,
        coordinator.reserve_promotion_install().expect("capacity"),
    );
    let mut service = SelectedLifecycleService::new();
    // The driver takes custody on Install: Reserved (never bound)
    // is not Active, so the handoff reclaims for disposal.
    assert!(
        custody.take_bound().is_none(),
        "a never-bound reservation is not an installable window"
    );
    service.seed_installing_for_test(take_request_like(&proved));
    service
        .reclaim_install(pending, None)
        .expect("a windowless handoff reclaims");
    let mut sink = std::io::sink();
    let deadline = Instant::now() + Duration::from_secs(5);
    let event = loop {
        if let Some(event) = service.poll(&mut sink) {
            break event;
        }
        assert!(
            Instant::now() < deadline,
            "disposal settles to its terminal event"
        );
        std::thread::sleep(Duration::from_millis(1));
    };
    assert!(
        matches!(event, LifecycleEvent::Status(_)),
        "reclaim ends in a terminal status"
    );
    assert!(service.is_idle());
    // The reservation never bound: abandon it explicitly, then
    // prove the Active-window close path with a FORGED-ACTIVE
    // park (downstream of the CAS only).
    let reservation = custody.take_reserved().expect("reservation survives");
    reservation.abandon();
    assert!(!custody.is_occupied());
    let proved2 = promotion_scene(
        convert_tail(&scene.plan, scene.object, 13),
        scene.objects.clone(),
        scene.object,
        Some(0x80 + 512 * 0x10),
        0xC00,
        0xE9E,
    );
    reserve_detail_window_on_banks(
        &scene.banks,
        broad_facts(BROAD_GENERATION, false),
        &scene.plan,
        &scene.objects,
        &proved2.request,
        &proved2.bundle,
        &before,
        SEQ_BEFORE,
        &scene.pool.reserver(),
        &custody,
    )
    .expect("second request reserves after reclaim");
    let reservation = custody.take_reserved().expect("placed");
    let window = reservation.bind_generation(DETAIL_GENERATION);
    custody
        .place_bound(BoundWindow::Active(window))
        .expect("FORGED-ACTIVE parks");
    let taken = custody.take_bound().expect("Install takes Active");
    let BoundWindow::Active(active) = taken else {
        panic!("an Active window installs");
    };
    let after = scripted_read(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 11, 12),
        window_of(40, 50),
    );
    let bracket = CloseBracket::new(
        SEQ_AFTER,
        CounterMode::Counts,
        Some(&after),
        KernelEvidence::default(),
    );
    let report = close_detail_window_on_banks(
        active,
        &scene.banks,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        &scene.plan,
        &bracket,
    )
    .expect("Active close delivers");
    assert_eq!(report.drift, None);
    assert_eq!(
        (report.seq_before, report.seq_after),
        (SEQ_BEFORE, SEQ_AFTER)
    );
}

/// A scripted sealed lane over the scene's bundle (reclaim-path
/// scenes only: the lane must dispose, never install).
fn scripted_lane_for(
    proved: &PromotionScene,
    binding: SelectedActivationBinding,
) -> crate::inventory_semantics::selected::ProvisionalSelectedLane {
    let shell = crate::inventory_semantics::AttestedSemanticLane::start(
        crate::inventory_semantics::AttestedSubset::scripted(
            proved.bundle.convert_subset().plan().clone(),
            proved.bundle.convert_subset().pins().clone(),
            proved.bundle.convert_subset().required().clone(),
        ),
        &crate::attach::Scope::Pid(std::process::id()),
        crate::attach::BackendSelection::Auto,
    )
    .expect("scripted subset forms a shell lane");
    let permit =
        crate::attach::selected_detailed::SelectedConstructionPermit::scripted_for_test(
            crate::events::EventsDomain::test_standin(0x70),
            Arc::clone(&proved.pin),
            crate::attach::Scope::Pid(proved.pin.pid()),
            binding.domain(),
            binding.image(),
            binding.generation(),
            proved.bundle.baseline.clone(),
        );
    crate::inventory_semantics::selected::ProvisionalSelectedLane::scripted_for_test(
        shell, permit,
    )
}

/// A taken request over the same viewed pair for posing the
/// `Installing` state (the reclaim scene's own request serial).
fn take_request_like(proved: &PromotionScene) -> PromotionRequest {
    use crate::discovery::caller_registry::{CallerId, ModuleId};
    let mut promoter = Promoter::new();
    assert!(promoter.enable(crate::inventory_promotion::CaptureId::new(11)));
    let receipt = crate::inventory_promotion::SelectedEndpointReceipt::new(
        proved.request.viewed().revision(),
        proved
            .request
            .endpoint()
            .expect("scene carries a receipt")
            .file_offset(),
    );
    promoter
        .request_with_endpoint(
            Arc::clone(proved.request.viewed()),
            CallerId(3),
            ModuleId(5),
            receipt,
        )
        .expect("same pair queues again");
    promoter.take_request().expect("mailbox holds it")
}

#[test]
fn selected_detail_bridge_matches_across_pin_stores() {
    // The bridge matches files, never raw object ids: the convert
    // subset may resolve the provider in another pin store (other
    // id space) than the broad plan. Here the convert store pins
    // B-then-A while broad pinned A-then-B, so provider A's id
    // differs across the stores; the same file still resolves to
    // the same broad row, by content key plus offset.
    let pool = test_pool();
    let scene = stage_two_providers(pool);
    let mut convert_objects = crate::discovery::identity::test_fixture::real_scan_pin(
        &scene.path_b,
        None,
        1,
        "digest-b",
    );
    let pins_a = crate::discovery::identity::test_fixture::real_scan_pin(
        &scene.path_a,
        None,
        1,
        "digest-a",
    );
    assert!(convert_objects.absorb(pins_a).is_empty());
    let convert_id_a = convert_objects
        .pinned()
        .find(|pin| pin.path.ends_with("provider-a.so"))
        .unwrap()
        .id;
    assert_ne!(
        convert_id_a, scene.id_a,
        "the premise: provider A's id differs across stores"
    );
    let convert_a = AttachPlan::from_slots(vec![
        provider_slot(0, convert_id_a, 0x80, "C_Sign"),
        provider_slot(1, convert_id_a, 0x90, "C_Verify"),
    ]);
    let proved = promotion_scene(
        convert_a,
        convert_objects,
        convert_id_a,
        Some(0x80),
        0xC00,
        0xE9E,
    );
    let resolved = resolve_endpoint(
        &proved.request,
        proved.bundle.convert_subset(),
        &scene.plan,
        &scene.objects,
    )
    .expect("same file across stores resolves");
    assert_eq!(resolved.selected, 0);
    assert_eq!(resolved.physical.object, scene.id_a);
    // And the full reserve works across the stores: the gate
    // proves the same retained file authoritatively.
    let custody = DetailWindowCustody::new();
    let before = scripted_read(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 8, 9),
        window_of(30, 40),
    );
    reserve_detail_window_on_banks(
        &scene.banks,
        broad_facts(BROAD_GENERATION, false),
        &scene.plan,
        &scene.objects,
        &proved.request,
        &proved.bundle,
        &before,
        SEQ_BEFORE,
        &scene.pool.reserver(),
        &custody,
    )
    .expect("cross-store reserve proves the same file");
    let reservation = custody.take_reserved().expect("placed");
    assert_eq!(reservation.selected(), 0);
    reservation.abandon();
    assert!(!custody.is_occupied());
}

#[test]
fn selected_detail_bind_refuses_reservation_for_other_provider() {
    use crate::inventory_promotion::lifecycle::NativeActivationRefusal;
    // A reservation for provider A must never bind when the
    // worker-side receipt names provider B, even with identical
    // original custody and image. Healthy A→A binds; worker-B
    // refuses WITHOUT a CAS and parks Unactivated. Both bundles
    // share one pin so only the provider/coverage identity
    // distinguishes them. The delivered lane agrees (A) in both
    // arms, isolating the worker-side check; the delivered-child
    // twin covers worker-A/delivered-B.
    let pool = test_pool();
    let scene = stage_two_providers(pool);
    let pin = Arc::new(crate::process::PidPin::open(std::process::id()).expect("self pins"));
    let convert_a = convert_for(&scene.plan, scene.id_a);
    let convert_b = convert_for(&scene.plan, scene.id_b);
    let proved_a = promotion_scene_with_pin(
        Arc::clone(&pin),
        convert_a,
        scene.objects.clone(),
        BTreeMap::from([(scene.id_a, BTreeSet::from([0]))]),
        Some(0x80),
        0xC00,
        0xE9E,
    );
    let proved_b = promotion_scene_with_pin(
        Arc::clone(&pin),
        convert_b,
        scene.objects.clone(),
        BTreeMap::from([(scene.id_b, BTreeSet::from([0]))]),
        Some(0x80),
        0xC00,
        0xE9E,
    );
    let custody = DetailWindowCustody::new();
    let before = scripted_read(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 8, 9),
        window_of(30, 40),
    );
    reserve_detail_window_on_banks(
        &scene.banks,
        broad_facts(BROAD_GENERATION, false),
        &scene.plan,
        &scene.objects,
        &proved_a.request,
        &proved_a.bundle,
        &before,
        SEQ_BEFORE,
        &scene.pool.reserver(),
        &custody,
    )
    .expect("A reserves");
    let domain = crate::attach::capture::NativeDomainId::try_mint().expect("domain mints");
    let expected = expected_binding(domain, DETAIL_GENERATION, 0xC00, 0xE9E);
    let cas_attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut healthy = GatedActivationSource::new(
        Box::new(StubInner::succeeding(Arc::clone(&cas_attempts))),
        custody.clone(),
        PreparedChildReceipt::of_bundle(&proved_a.bundle)
            .expect("scene seals its prepared child"),
    );
    let delivered_a = PreparedChildReceipt::of_bundle(&proved_a.bundle)
        .expect("scene seals its prepared child");
    healthy
        .validate_and_bind(&expected, Some(domain), &delivered_a)
        .expect("A-reservation->A-child binds");
    assert_eq!(
        cas_attempts.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "bind validation never attempts the CAS"
    );
    // The healthy bind took the reservation; reserve A again, then
    // offer B's prepared child with the identical original/image.
    reserve_detail_window_on_banks(
        &scene.banks,
        broad_facts(BROAD_GENERATION, false),
        &scene.plan,
        &scene.objects,
        &proved_a.request,
        &proved_a.bundle,
        &before,
        SEQ_BEFORE,
        &scene.pool.reserver(),
        &custody,
    )
    .expect("A reserves again");
    let mut mixed = GatedActivationSource::new(
        Box::new(StubInner::succeeding(Arc::clone(&cas_attempts))),
        custody.clone(),
        PreparedChildReceipt::of_bundle(&proved_b.bundle)
            .expect("scene seals its prepared child"),
    );
    let delivered_a2 = PreparedChildReceipt::of_bundle(&proved_a.bundle)
        .expect("scene seals its prepared child");
    assert_eq!(
        mixed
            .validate_and_bind(&expected, Some(domain), &delivered_a2)
            .unwrap_err(),
        NativeActivationRefusal::BindingMismatch,
        "A-reservation->worker-B refuses before the CAS"
    );
    assert_eq!(
        cas_attempts.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "a refused bind never attempts the CAS"
    );
    let parked = custody.take_bound().expect("the refusal parks");
    assert!(
        matches!(parked, BoundWindow::Unactivated(_)),
        "a refused bind parks Unactivated, never Active"
    );
}

#[test]
fn selected_detail_bind_refuses_delivered_child_for_other_provider() {
    use crate::inventory_promotion::lifecycle::NativeActivationRefusal;
    // A reservation for A with a worker-side receipt for A must
    // still refuse when the actually delivered lane prepared B —
    // even with identical original custody and image. Healthy
    // A/A/A binds; A/A/B refuses WITHOUT a CAS, parks
    // Unactivated, and retains its resources until a genuine
    // close. Both bundles share one pin so only the
    // provider/coverage identity distinguishes them.
    let pool = test_pool();
    let scene = stage_two_providers(pool);
    let pin = Arc::new(crate::process::PidPin::open(std::process::id()).expect("self pins"));
    let convert_a = convert_for(&scene.plan, scene.id_a);
    let convert_b = convert_for(&scene.plan, scene.id_b);
    let proved_a = promotion_scene_with_pin(
        Arc::clone(&pin),
        convert_a,
        scene.objects.clone(),
        BTreeMap::from([(scene.id_a, BTreeSet::from([0]))]),
        Some(0x80),
        0xC00,
        0xE9E,
    );
    let proved_b = promotion_scene_with_pin(
        Arc::clone(&pin),
        convert_b,
        scene.objects.clone(),
        BTreeMap::from([(scene.id_b, BTreeSet::from([0]))]),
        Some(0x80),
        0xC00,
        0xE9E,
    );
    let custody = DetailWindowCustody::new();
    let before = scripted_read(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 8, 9),
        window_of(30, 40),
    );
    reserve_detail_window_on_banks(
        &scene.banks,
        broad_facts(BROAD_GENERATION, false),
        &scene.plan,
        &scene.objects,
        &proved_a.request,
        &proved_a.bundle,
        &before,
        SEQ_BEFORE,
        &scene.pool.reserver(),
        &custody,
    )
    .expect("A reserves");
    let domain = crate::attach::capture::NativeDomainId::try_mint().expect("domain mints");
    let expected = expected_binding(domain, DETAIL_GENERATION, 0xC00, 0xE9E);
    let cas_attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    // Healthy control: reservation A, worker A, delivered A binds.
    let mut healthy = GatedActivationSource::new(
        Box::new(StubInner::succeeding(Arc::clone(&cas_attempts))),
        custody.clone(),
        PreparedChildReceipt::of_bundle(&proved_a.bundle)
            .expect("scene seals its prepared child"),
    );
    let delivered_a = PreparedChildReceipt::of_bundle(&proved_a.bundle)
        .expect("scene seals its prepared child");
    healthy
        .validate_and_bind(&expected, Some(domain), &delivered_a)
        .expect("A/A/A binds");
    assert_eq!(
        cas_attempts.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "bind validation never attempts the CAS"
    );
    // The healthy bind took the reservation; reserve A again, then
    // deliver B's prepared child under worker-A credentials.
    reserve_detail_window_on_banks(
        &scene.banks,
        broad_facts(BROAD_GENERATION, false),
        &scene.plan,
        &scene.objects,
        &proved_a.request,
        &proved_a.bundle,
        &before,
        SEQ_BEFORE,
        &scene.pool.reserver(),
        &custody,
    )
    .expect("A reserves again");
    let charged_after_reserve = scene.pool.snapshot().charged_bytes;
    let mut injected = GatedActivationSource::new(
        Box::new(StubInner::succeeding(Arc::clone(&cas_attempts))),
        custody.clone(),
        PreparedChildReceipt::of_bundle(&proved_a.bundle)
            .expect("scene seals its prepared child"),
    );
    let delivered_b = PreparedChildReceipt::of_bundle(&proved_b.bundle)
        .expect("scene seals its prepared child");
    assert_eq!(
        injected
            .validate_and_bind(&expected, Some(domain), &delivered_b)
            .unwrap_err(),
        NativeActivationRefusal::BindingMismatch,
        "A/A/B refuses before the CAS"
    );
    assert_eq!(
        cas_attempts.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "a refused bind never attempts the CAS"
    );
    assert_eq!(
        scene.pool.snapshot().charged_bytes,
        charged_after_reserve,
        "a refused bind retains its resources until genuine cleanup"
    );
    let parked = custody.take_bound().expect("the refusal parks");
    let BoundWindow::Unactivated(window) = parked else {
        panic!("a refused bind parks Unactivated, never Active");
    };
    let after = scripted_read(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 11, 12),
        window_of(40, 50),
    );
    let bracket = CloseBracket::new(
        SEQ_AFTER,
        CounterMode::Counts,
        Some(&after),
        KernelEvidence::default(),
    );
    let report = close_detail_window_on_banks(
        window,
        &scene.banks,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        &scene.plan,
        &bracket,
    )
    .expect("Unactivated close delivers lineage");
    assert!(
        report.after_receipt.is_none(),
        "the banks-level seam observes no collector, so it carries no receipt"
    );
    assert!(
        scene.pool.snapshot().charged_bytes < charged_after_reserve,
        "genuine close releases the retained charge"
    );
    assert!(!custody.is_occupied());
}

#[test]
fn selected_detail_before_bracket_refuses_unhealthy_acquisitions() {
    // A bracketing read with a saturated or contended producer must
    // refuse reserve, never open a window on it. Cumulative kernel
    // loss opens cleanly: the before read starts the interval, so
    // its counts are the baseline, never a defect.
    let pool = test_pool();
    let scene = stage_two_providers(pool);
    let convert_a = convert_for(&scene.plan, scene.id_a);
    let proved = promotion_scene(
        convert_a,
        scene.objects.clone(),
        scene.id_a,
        Some(0x80),
        0xC00,
        0xE9E,
    );
    let base = counts_for(&scene.plan, 8, 9);
    for (label, health) in [
        (
            "saturated",
            CounterHealth {
                saturated: true,
                contended: false,
            },
        ),
        (
            "contended",
            CounterHealth {
                saturated: false,
                contended: true,
            },
        ),
    ] {
        let custody = DetailWindowCustody::new();
        let read = scripted_read_with_signals(
            &scene.pool,
            &scene.plan,
            NonZeroU64::new(BROAD_GENERATION).unwrap(),
            CounterMode::Counts,
            &base,
            window_of(30, 40),
            health,
            KernelEvidence::default(),
        );
        assert_eq!(
            reserve_detail_window_on_banks(
                &scene.banks,
                broad_facts(BROAD_GENERATION, false),
                &scene.plan,
                &scene.objects,
                &proved.request,
                &proved.bundle,
                &read,
                SEQ_BEFORE,
                &scene.pool.reserver(),
                &custody,
            )
            .unwrap_err(),
            SelectedDetailRefusal::BroadPlanTopology,
            "case {label} refuses reserve"
        );
        assert!(
            !custody.is_occupied(),
            "case {label}: a refused reserve places nothing"
        );
    }
    // A bank-faulted read (failed rows) is no bracket either.
    let custody = DetailWindowCustody::new();
    let storage =
        ReadReservation::reserve(4, 0, &scene.pool.reserver()).expect("failed read reserves");
    let failed = CounterRead::new(
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        window_of(30, 40),
        Err(CounterIssue::BankRouting),
        CounterHealth::default(),
        KernelEvidence::default(),
        storage,
    )
    .expect("failed read packs");
    assert_eq!(
        reserve_detail_window_on_banks(
            &scene.banks,
            broad_facts(BROAD_GENERATION, false),
            &scene.plan,
            &scene.objects,
            &proved.request,
            &proved.bundle,
            &failed,
            SEQ_BEFORE,
            &scene.pool.reserver(),
            &custody,
        )
        .unwrap_err(),
        SelectedDetailRefusal::BroadPlanTopology,
        "bank-faulted rows refuse reserve"
    );
    assert!(!custody.is_occupied(), "a refused reserve places nothing");
    // Cumulative kernel loss opens: the before read's counts start
    // the interval the after bracket compares against.
    let custody = DetailWindowCustody::new();
    let read = scripted_read_with_signals(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        &base,
        window_of(30, 40),
        CounterHealth::default(),
        KernelEvidence {
            ring_loss: 7,
            start_insert_failures: 3,
            ..Default::default()
        },
    );
    reserve_detail_window_on_banks(
        &scene.banks,
        broad_facts(BROAD_GENERATION, false),
        &scene.plan,
        &scene.objects,
        &proved.request,
        &proved.bundle,
        &read,
        SEQ_BEFORE,
        &scene.pool.reserver(),
        &custody,
    )
    .expect("cumulative kernel loss opens a window");
    assert!(
        custody.is_occupied(),
        "an accepted reserve places its reservation"
    );
}

#[test]
fn selected_detail_after_bracket_discloses_unhealthy_acquisitions() {
    // An after-bracket read the collector would reject must never
    // verify Matched: the close discloses the defect and still
    // delivers its true live marks and seqs.
    let pool = test_pool();
    let scene = stage_two_providers(pool);
    let convert_a = convert_for(&scene.plan, scene.id_a);
    for (label, health, kernel, expected) in [
        (
            "saturated",
            CounterHealth {
                saturated: true,
                contended: false,
            },
            KernelEvidence::default(),
            "health",
        ),
        (
            "kernel-loss",
            CounterHealth::default(),
            KernelEvidence {
                ring_loss: 1,
                ..Default::default()
            },
            "kernel",
        ),
        (
            "unknown-after",
            CounterHealth::default(),
            KernelEvidence {
                unknown_cells: 1,
                ..Default::default()
            },
            "kernel",
        ),
    ] {
        let proved = promotion_scene(
            convert_a.clone(),
            scene.objects.clone(),
            scene.id_a,
            Some(0x80),
            0xC00,
            0xE9E,
        );
        let custody = DetailWindowCustody::new();
        let before = scripted_read(
            &scene.pool,
            &scene.plan,
            NonZeroU64::new(BROAD_GENERATION).unwrap(),
            CounterMode::Counts,
            &counts_for(&scene.plan, 8, 9),
            window_of(30, 40),
        );
        reserve_detail_window_on_banks(
            &scene.banks,
            broad_facts(BROAD_GENERATION, false),
            &scene.plan,
            &scene.objects,
            &proved.request,
            &proved.bundle,
            &before,
            SEQ_BEFORE,
            &scene.pool.reserver(),
            &custody,
        )
        .expect("proved request reserves");
        let reservation = custody.take_reserved().expect("placed");
        let window = reservation.bind_generation(DETAIL_GENERATION);
        let after = scripted_read_with_signals(
            &scene.pool,
            &scene.plan,
            NonZeroU64::new(BROAD_GENERATION).unwrap(),
            CounterMode::Counts,
            &counts_for(&scene.plan, 11, 12),
            window_of(40, 50),
            health,
            kernel,
        );
        let bracket = CloseBracket::new(
            SEQ_AFTER,
            CounterMode::Counts,
            Some(&after),
            KernelEvidence::default(),
        );
        let report = close_detail_window_on_banks(
            window,
            &scene.banks,
            NonZeroU64::new(BROAD_GENERATION).unwrap(),
            &scene.plan,
            &bracket,
        )
        .expect("close delivers its true marks");
        assert_eq!(
            report.bracket,
            CloseBracketVerdict::Mismatched(expected),
            "case {label} names its mismatch, never Matched"
        );
        assert_eq!(
            (report.seq_before, report.seq_after),
            (SEQ_BEFORE, SEQ_AFTER),
            "case {label}: the close still delivers its true seqs"
        );
    }
}
