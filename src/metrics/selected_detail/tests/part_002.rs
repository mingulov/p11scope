
#[test]
fn selected_detail_reserve_bind_close_conserves_both_ledgers() {
    // Full window lifecycle through the real seams: staged broad
    // banks, genuine collector observes, reserve, bind validation,
    // ordered close. The CAS itself needs a live child Session
    // (live-only, like the lifecycle's own CAS path), so this
    // scene parks the validated window FORGED-ACTIVE to prove
    // everything downstream of the CAS: custody handoff, the
    // bracketing seqs, both ledgers, lineage, and charge release.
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
    let mut broad = CounterCollector::new(limits_for(&scene.plan), scene.pool.reserver());
    let mut seq = 0;
    let r0 = scripted_read(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 3, 5),
        window_of(10, 20),
    );
    assert_eq!(broad.observe(Ok(r0)), CounterObservation::Initial);
    seq += 1;
    let r1 = scripted_read(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 5, 7),
        window_of(20, 30),
    );
    assert!(matches!(
        broad.observe(Ok(r1)),
        CounterObservation::Advanced { .. }
    ));
    seq += 1;
    let charged_before = scene.pool.snapshot().charged_bytes;
    let before = scripted_read(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 8, 9),
        window_of(30, 40),
    );
    assert!(matches!(
        broad.observe(Ok(before)),
        CounterObservation::Advanced { .. }
    ));
    seq += 1;
    // The bracketing read is a fresh accepted read, not the
    // collector's retained baseline: rebuild it identically.
    let bracket_before = scripted_read(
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
        &bracket_before,
        seq,
        &scene.pool.reserver(),
        &custody,
    )
    .expect("proved request reserves");
    let charged_reserved = scene.pool.snapshot().charged_bytes;
    assert!(
        charged_reserved > charged_before,
        "reserve holds the child envelope charge"
    );
    // Bind validation against the sealed binding: the domain names
    // the presented child, the exec still matches the pre-view
    // baseline row, the slots still cover on the same file.
    let domain = crate::attach::capture::NativeDomainId::try_mint().expect("domain mints");
    let expected = expected_binding(domain, DETAIL_GENERATION, 0xC00, 0xE9E);
    let cas_attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut source = GatedActivationSource::new(
        Box::new(StubInner::succeeding(Arc::clone(&cas_attempts))),
        custody.clone(),
        PreparedChildReceipt::of_bundle(&proved.bundle)
            .expect("scene seals its prepared child"),
    );
    let delivered = PreparedChildReceipt::of_bundle(&proved.bundle)
        .expect("scene seals its prepared child");
    let window = source
        .validate_and_bind(&expected, Some(domain), &delivered)
        .expect("sealed binding validates");
    assert_eq!(
        cas_attempts.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "bind validation never attempts the CAS"
    );
    assert_eq!(window.detail_generation(), DETAIL_GENERATION);
    assert_eq!(window.selected(), 512);
    // FORGED-ACTIVE: `activate` would run the one genuine CAS here
    // and park Active on its receipt; without a live child Session
    // the scene parks the validated window directly. Everything
    // below the CAS (handoff, close, ledgers, lineage) is real.
    custody
        .place_bound(BoundWindow::Active(window))
        .expect("CAS-won window parks");
    // Broad keeps counting across the window; the detail stream
    // telescopes on its own generation.
    let r2 = scripted_read(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 11, 12),
        window_of(40, 50),
    );
    let CounterObservation::Advanced { deltas: span, .. } = broad.observe(Ok(r2)) else {
        panic!("broad advances across the window");
    };
    assert_eq!((span[512].entered, span[512].returned), (3, 3));
    seq += 1;
    let mut detail = CounterCollector::new(limits_for(&scene.plan), scene.pool.reserver());
    let d0 = scripted_read(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(DETAIL_GENERATION).unwrap(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 0, 0),
        window_of(40, 50),
    );
    assert_eq!(detail.observe(Ok(d0)), CounterObservation::Initial);
    let d1 = scripted_read(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(DETAIL_GENERATION).unwrap(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 2, 2),
        window_of(50, 60),
    );
    let CounterObservation::Advanced {
        deltas: detail_span,
        ..
    } = detail.observe(Ok(d1))
    else {
        panic!("detail telescopes on its own stream");
    };
    assert_eq!(
        (detail_span[512].entered, detail_span[512].returned),
        (2, 2)
    );
    // Driver takes the Active window on Install, then closes after
    // genuine disposal with a fresh accepted after read.
    let taken = custody.take_bound().expect("Install takes Active");
    let BoundWindow::Active(active) = taken else {
        panic!("a CAS-won window installs Active, never Unactivated");
    };
    let r3 = scripted_read(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 13, 15),
        window_of(60, 70),
    );
    assert!(matches!(
        broad.observe(Ok(r3)),
        CounterObservation::Advanced { .. }
    ));
    seq += 1;
    let bracket_after = scripted_read(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 13, 15),
        window_of(60, 70),
    );
    let bracket = CloseBracket::new(
        seq,
        CounterMode::Counts,
        Some(&bracket_after),
        KernelEvidence::default(),
    );
    let charged_before_close = scene.pool.snapshot().charged_bytes;
    let report = close_detail_window_on_banks(
        active,
        &scene.banks,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        &scene.plan,
        &bracket,
    )
    .expect("ordered close delivers lineage");
    assert_eq!(report.drift, None);
    assert_eq!((report.seq_before, report.seq_after), (3, 5));
    assert_eq!(report.bracket, CloseBracketVerdict::Matched);
    assert_eq!(
        (
            report.lineage.broad_generation.get(),
            report.lineage.broad_original_index,
            report.lineage.detail_generation,
        ),
        (BROAD_GENERATION, 512, DETAIL_GENERATION)
    );
    assert_eq!(
        (
            report.lineage.broad_read_seq_before,
            report.lineage.broad_read_seq_after
        ),
        (3, 5)
    );
    assert!(!custody.is_occupied(), "close drains custody");
    // Measured across the close itself (later reads charge and
    // release around it): the close releases the sized envelope
    // plus the retained bind-time identity, strictly more than
    // the envelope alone.
    let released = charged_before_close - scene.pool.snapshot().charged_bytes;
    let envelope = crate::attach::counter_banks::detail_child_envelope(
        proved.bundle.convert_subset().plan().slots.as_slice(),
        proved.bundle.convert_subset().pins(),
        aya::util::nr_cpus().unwrap(),
        crate::run::DETAIL_CHILD_RING_BYTES,
    )
    .expect("child envelope sizes");
    assert!(
        released > envelope.bytes,
        "close releases envelope plus retention: {released} > {}",
        envelope.bytes
    );
    // Never summed: the selected endpoint appears in both ledgers
    // by design; the report joins them only through lineage.
    let aggregate = render_aggregate_bracket(
        &span,
        CounterMode::Counts,
        report.seq_before,
        report.seq_after,
    );
    let detail_rows = render_detail_rows(&detail_span, CounterMode::Counts, DETAIL_GENERATION);
    assert_eq!(aggregate["rows"][512]["entered"], serde_json::json!(3));
    assert_eq!(detail_rows["rows"][512]["entered"], serde_json::json!(2));
    assert!(aggregate.get("total").is_none());
    assert!(detail_rows.get("total").is_none());
    let lineage = render_lineage_row(&proved.request, 0x80 + 512 * 0x10, &report);
    assert_eq!(
        lineage["selected_detail"]["broad_original_index"],
        serde_json::json!(512)
    );
    assert_eq!(
        lineage["selected_detail"]["detail_generation"],
        serde_json::json!(9)
    );
}

#[test]
fn selected_detail_cancel_before_delivery_parks_unactivated_without_cas() {
    // The stop-during-preparation race through the REAL lifecycle
    // service: reserve places the reservation in driver custody
    // before the worker starts; a cancel observed before delivery
    // skips the CAS (existing linearization); the service drops
    // the source, and the driver still abandons the surviving
    // reservation with its charge released and a ledger row.
    use crate::inventory_promotion::lifecycle::{
        LifecycleEvent, PreparationOutcome, SelectedLifecycleService,
    };
    let pool = test_pool();
    let scene = stage_single_provider(pool, 513);
    let convert = convert_tail(&scene.plan, scene.object, 13);
    let mut proved = promotion_scene(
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
    let charged_before = scene.pool.snapshot().charged_bytes;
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
    let cas_attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let ledger_ids = (
        proved.request.id(),
        proved.request.caller(),
        proved.request.provider(),
    );
    let source = GatedActivationSource::new(
        Box::new(StubInner::succeeding(Arc::clone(&cas_attempts))),
        custody.clone(),
        PreparedChildReceipt::of_bundle(&proved.bundle)
            .expect("scene seals its prepared child"),
    );
    let mut service = SelectedLifecycleService::new();
    service
        .start(
            proved.request,
            coordinator.reserve_promotion_install().expect("capacity"),
            Box::new(source),
            || {
                PreparationOutcome::Failed(
                    crate::attach::selected_detailed::SelectedPreparationFailure::scripted_settled(
                    ),
                )
            },
        )
        .expect("start runs");
    service.note_cancel(crate::inventory_promotion::PromotionEnd::Cancelled);
    let mut sink = std::io::sink();
    let deadline = Instant::now() + Duration::from_secs(5);
    let event = loop {
        if let Some(event) = service.poll(&mut sink) {
            break event;
        }
        assert!(
            Instant::now() < deadline,
            "the service emits its terminal event"
        );
        std::thread::sleep(Duration::from_millis(1));
    };
    let LifecycleEvent::Status(update) = event else {
        panic!("a cancelled job must not install");
    };
    assert!(
        matches!(
            proved.promoter.set_status(update),
            Some(crate::inventory_promotion::PromotionState::Ended(_))
        ),
        "cancel confirms an ended status"
    );
    assert!(service.is_idle());
    assert_eq!(
        cas_attempts.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "cancel before delivery never attempts the CAS"
    );
    // The source died with the service, but the reservation
    // survived in driver custody: abandon it explicitly (never
    // bound — no lineage to join) and record the ledger row.
    let reservation = custody.take_reserved().expect("reservation survives");
    assert_eq!(reservation.selected(), 512);
    assert_eq!(reservation.mark_before().seq, SEQ_BEFORE);
    let abandoned = reservation.abandon();
    assert_eq!(abandoned.selected, 512);
    assert!(!custody.is_occupied());
    assert!(
        scene.pool.snapshot().charged_bytes <= charged_before,
        "abandon releases the envelope charge"
    );
    let (req_id, caller, provider) = ledger_ids;
    let row = render_window_event(
        DetailWindowEvent::CancelledUnactivated,
        req_id,
        caller,
        provider,
        SEQ_BEFORE,
        Some("cancelled before delivery"),
    );
    assert_eq!(row["event"], serde_json::json!("cancelled_unactivated"));
    assert_eq!(row["seq"], serde_json::json!(SEQ_BEFORE));
    assert_eq!(row["caller"], serde_json::json!(3));
    assert_eq!(row["provider"], serde_json::json!(5));
}

#[test]
fn selected_detail_bind_mismatch_parks_unactivated() {
    use crate::inventory_promotion::lifecycle::NativeActivationRefusal;
    // Every bind mismatch parks the window Unactivated and refuses
    // WITHOUT running the CAS; the parked window still closes with
    // a true lineage. The cookie positive control pins the
    // documented semantics: across the pre-view baseline only the
    // exec id plus original custody compare (cookies are tickets
    // inside one domain, never compared across the baseline).
    for (cookie, exec_id, child_domain_case, rewrite) in [
        (0xC00, 0xFFF, "match", false),
        (0xC00, 0xE9E, "other", false),
        (0xC00, 0xE9E, "none", false),
        (0xC00, 0xE9E, "match", true),
    ] {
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
        if rewrite {
            std::fs::write(
                &scene.path,
                b"selected-detail broad provider bytes, rewritten",
            )
            .unwrap();
        }
        let domain = crate::attach::capture::NativeDomainId::try_mint().expect("domain mints");
        let other = crate::attach::capture::NativeDomainId::try_mint().expect("domain mints");
        let expected = expected_binding(domain, DETAIL_GENERATION, cookie, exec_id);
        let child_domain = match child_domain_case {
            "match" => Some(domain),
            "other" => Some(other),
            _ => None,
        };
        let cas_attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut source = GatedActivationSource::new(
            Box::new(StubInner::succeeding(Arc::clone(&cas_attempts))),
            custody.clone(),
            PreparedChildReceipt::of_bundle(&proved.bundle)
                .expect("scene seals its prepared child"),
        );
        let delivered = PreparedChildReceipt::of_bundle(&proved.bundle)
            .expect("scene seals its prepared child");
        assert_eq!(
            source
                .validate_and_bind(&expected, child_domain, &delivered)
                .unwrap_err(),
            NativeActivationRefusal::BindingMismatch,
            "case exec={exec_id:#x} domain={child_domain_case} rewrite={rewrite}"
        );
        assert_eq!(
            cas_attempts.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "bind refusal never attempts the CAS"
        );
        let parked = custody.take_bound().expect("mismatch parks");
        let BoundWindow::Unactivated(window) = parked else {
            panic!("a refused bind parks Unactivated, never Active");
        };
        assert_eq!(window.detail_generation(), DETAIL_GENERATION);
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
        assert_eq!(
            (report.seq_before, report.seq_after),
            (SEQ_BEFORE, SEQ_AFTER)
        );
        assert!(!custody.is_occupied());
    }
    // Cookie positive control: a binding whose cookie differs from
    // the baseline row but whose exec and custody agree validates.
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
    let domain = crate::attach::capture::NativeDomainId::try_mint().expect("domain mints");
    let expected = expected_binding(domain, DETAIL_GENERATION, 0xBAD, 0xE9E);
    let cas_attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut source = GatedActivationSource::new(
        Box::new(StubInner::succeeding(Arc::clone(&cas_attempts))),
        custody.clone(),
        PreparedChildReceipt::of_bundle(&proved.bundle)
            .expect("scene seals its prepared child"),
    );
    let delivered = PreparedChildReceipt::of_bundle(&proved.bundle)
        .expect("scene seals its prepared child");
    source
        .validate_and_bind(&expected, Some(domain), &delivered)
        .expect("cookie differences do not fail the bind");
}

#[test]
fn selected_detail_window_active_refuses_second_reserve_without_loss() {
    // One detail window at a time (M3 product rule): a second
    // reserve while custody is occupied refuses WindowActive with
    // both charges intact (no envelope bytes, no worker), and the
    // first reservation still closes cleanly; reselect then works.
    let pool = test_pool();
    let scene = stage_single_provider(pool, 513);
    let convert = convert_tail(&scene.plan, scene.object, 13);
    let first = promotion_scene(
        convert.clone(),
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
        &first.request,
        &first.bundle,
        &before,
        SEQ_BEFORE,
        &scene.pool.reserver(),
        &custody,
    )
    .expect("first reserve places");
    let charged_held = scene.pool.snapshot().charged_bytes;
    // The second request selects another endpoint inside the same
    // convert tail (broad row 511).
    let second = promotion_scene(
        convert,
        scene.objects.clone(),
        scene.object,
        Some(0x80 + 511 * 0x10),
        0xC00,
        0xE9E,
    );
    let before2 = scripted_read(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 8, 9),
        window_of(30, 40),
    );
    let charged_before_second = scene.pool.snapshot().charged_bytes;
    assert_eq!(
        reserve_detail_window_on_banks(
            &scene.banks,
            broad_facts(BROAD_GENERATION, false),
            &scene.plan,
            &scene.objects,
            &second.request,
            &second.bundle,
            &before2,
            SEQ_BEFORE + 1,
            &scene.pool.reserver(),
            &custody,
        )
        .unwrap_err(),
        SelectedDetailRefusal::WindowActive
    );
    assert_eq!(
        scene.pool.snapshot().charged_bytes,
        charged_before_second,
        "a refused reserve charges nothing"
    );
    assert!(custody.is_occupied(), "the first window still holds");
    // The first reservation abandons cleanly (never bound), and
    // the reselect then reserves on the freed custody.
    let reservation = custody.take_reserved().expect("first survives");
    assert_eq!(reservation.selected(), 512);
    reservation.abandon();
    assert!(
        scene.pool.snapshot().charged_bytes < charged_held,
        "abandon releases the first envelope"
    );
    reserve_detail_window_on_banks(
        &scene.banks,
        broad_facts(BROAD_GENERATION, false),
        &scene.plan,
        &scene.objects,
        &second.request,
        &second.bundle,
        &before2,
        SEQ_BEFORE + 1,
        &scene.pool.reserver(),
        &custody,
    )
    .expect("reselect reserves after abandon");
    let reselect = custody.take_reserved().expect("reselect placed");
    assert_eq!(reselect.selected(), 511);
    reselect.abandon();
    assert!(!custody.is_occupied());
}

#[test]
fn selected_detail_read_seq_counts_successful_observes_only() {
    // The read-seq rule through the genuine collector: seqs count
    // successful `observe` accepts only. A failed scrape keeps the
    // baseline and advances no seq; the lineage carries exactly
    // the minted seqs. Stale, foreign and failed bracketing reads
    // refuse at reserve; a failed final acquisition closes with an
    // explicit unavailable bracket.
    use super::super::counter_collector::ReadStage;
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
    let custody = DetailWindowCustody::new();
    let mut broad = CounterCollector::new(limits_for(&scene.plan), scene.pool.reserver());
    let mut seq = 0;
    let r0 = scripted_read(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 3, 5),
        window_of(10, 20),
    );
    assert_eq!(broad.observe(Ok(r0)), CounterObservation::Initial);
    seq += 1;
    assert_eq!(
        broad.observe(Err(ReadStage::Budget)),
        CounterObservation::ReadFailed(ReadStage::Budget)
    );
    assert!(
        broad.current().is_some(),
        "a failed scrape keeps its baseline"
    );
    // No seq for the failure: the next accepted read is still seq 2.
    let r1 = scripted_read(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 5, 7),
        window_of(20, 30),
    );
    assert!(matches!(
        broad.observe(Ok(r1)),
        CounterObservation::Advanced { .. }
    ));
    seq += 1;
    // A stale bracketing read (another generation) refuses: the
    // mark must bracket a read of THIS broad capture.
    let stale = scripted_read(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION + 1).unwrap(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 5, 7),
        window_of(20, 30),
    );
    assert_eq!(
        reserve_detail_window_on_banks(
            &scene.banks,
            broad_facts(BROAD_GENERATION, false),
            &scene.plan,
            &scene.objects,
            &proved.request,
            &proved.bundle,
            &stale,
            seq,
            &scene.pool.reserver(),
            &custody,
        )
        .unwrap_err(),
        SelectedDetailRefusal::BroadPlanTopology
    );
    assert!(!custody.is_occupied(), "refused reserve places nothing");
    // The accepted read brackets the reserve at exactly seq 2.
    let bracket_before = scripted_read(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 5, 7),
        window_of(20, 30),
    );
    reserve_detail_window_on_banks(
        &scene.banks,
        broad_facts(BROAD_GENERATION, false),
        &scene.plan,
        &scene.objects,
        &proved.request,
        &proved.bundle,
        &bracket_before,
        seq,
        &scene.pool.reserver(),
        &custody,
    )
    .expect("accepted read brackets");
    let reservation = custody.take_reserved().expect("placed");
    assert_eq!(reservation.mark_before().seq, 2);
    let window = reservation.bind_generation(DETAIL_GENERATION);
    // Failed final acquisition: close against the last accepted
    // seq with NO fresh read. The lineage delivers with the live
    // after-mark, but the bracket is explicitly unavailable — the
    // last accepted read never masquerades as fresh.
    let unavailable =
        CloseBracket::new(seq, CounterMode::Counts, None, KernelEvidence::default());
    let report = close_detail_window_on_banks(
        window,
        &scene.banks,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        &scene.plan,
        &unavailable,
    )
    .expect("close delivers with unavailable bracket");
    assert_eq!((report.seq_before, report.seq_after), (2, 2));
    assert_eq!(report.bracket, CloseBracketVerdict::AfterUnavailable);
    assert_eq!(
        (
            report.lineage.broad_read_seq_before,
            report.lineage.broad_read_seq_after
        ),
        (2, 2)
    );
}
