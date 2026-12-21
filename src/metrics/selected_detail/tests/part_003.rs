
#[test]
fn selected_detail_held_return_brackets_without_transfer() {
    // A call that began before the window and returns inside it
    // belongs to whichever ledger its own records land in: broad
    // (spanning the whole capture) shows entered and returned,
    // while the detail stream (starting at bind) shows the return
    // without the start under the existing child start-key rules.
    // The adapter performs no transfer, subtraction, or stitching:
    // each ledger telescopes exactly on its own reads.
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
    // The held call enters before the window: row 0 shows one
    // entered call with no return yet.
    let mut held_entered = counts_for(&scene.plan, 0, 0);
    held_entered[0] = (1, 0, 0);
    let r0 = scripted_read(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        &held_entered,
        window_of(10, 20),
    );
    assert_eq!(broad.observe(Ok(r0)), CounterObservation::Initial);
    let bracket_before = scripted_read(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        &held_entered,
        window_of(10, 20),
    );
    reserve_detail_window_on_banks(
        &scene.banks,
        broad_facts(BROAD_GENERATION, false),
        &scene.plan,
        &scene.objects,
        &proved.request,
        &proved.bundle,
        &bracket_before,
        1,
        &scene.pool.reserver(),
        &custody,
    )
    .expect("proved request reserves");
    let reservation = custody.take_reserved().expect("placed");
    let bound = reservation.bind_generation(DETAIL_GENERATION);
    custody
        .place_bound(BoundWindow::Active(bound))
        .expect("FORGED-ACTIVE parks (CAS is live-only)");
    // The held call returns inside the window; a fresh call both
    // enters and returns inside it on row 1.
    let mut held_returned = counts_for(&scene.plan, 0, 0);
    held_returned[0] = (1, 1, 0);
    held_returned[1] = (1, 1, 0);
    let r1 = scripted_read(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        &held_returned,
        window_of(20, 30),
    );
    let CounterObservation::Advanced { deltas: span, .. } = broad.observe(Ok(r1)) else {
        panic!("broad advances across the held return");
    };
    assert_eq!((span[0].entered, span[0].returned), (0, 1));
    assert_eq!((span[1].entered, span[1].returned), (1, 1));
    // The detail stream starts at bind: its baseline has no
    // entered record for the held call, so its span shows the
    // return without the start — no backfill from broad.
    let mut detail = CounterCollector::new(limits_for(&scene.plan), scene.pool.reserver());
    let d0 = scripted_read(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(DETAIL_GENERATION).unwrap(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 0, 0),
        window_of(20, 30),
    );
    assert_eq!(detail.observe(Ok(d0)), CounterObservation::Initial);
    let mut detail_returned = counts_for(&scene.plan, 0, 0);
    detail_returned[0] = (0, 1, 0);
    detail_returned[1] = (1, 1, 0);
    let d1 = scripted_read(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(DETAIL_GENERATION).unwrap(),
        CounterMode::Counts,
        &detail_returned,
        window_of(30, 40),
    );
    let CounterObservation::Advanced {
        deltas: detail_span,
        ..
    } = detail.observe(Ok(d1))
    else {
        panic!("detail advances on its own stream");
    };
    assert_eq!((detail_span[0].entered, detail_span[0].returned), (0, 1));
    assert_eq!((detail_span[1].entered, detail_span[1].returned), (1, 1));
    // Close and prove the rows join only through lineage with no
    // transfer between the ledgers.
    let taken = custody.take_bound().expect("Install takes Active");
    let BoundWindow::Active(active) = taken else {
        panic!("FORGED-ACTIVE installs Active");
    };
    let bracket_after = scripted_read(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        &held_returned,
        window_of(20, 30),
    );
    let bracket = CloseBracket::new(
        2,
        CounterMode::Counts,
        Some(&bracket_after),
        KernelEvidence::default(),
    );
    let report = close_detail_window_on_banks(
        active,
        &scene.banks,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        &scene.plan,
        &bracket,
    )
    .expect("ordered close delivers");
    assert_eq!(report.drift, None);
    let aggregate = render_aggregate_bracket(
        &span,
        CounterMode::Counts,
        report.seq_before,
        report.seq_after,
    );
    let detail_rows = render_detail_rows(&detail_span, CounterMode::Counts, DETAIL_GENERATION);
    assert_eq!(
        aggregate["rows"][0]["returned"],
        serde_json::json!(1),
        "broad counts the held return"
    );
    assert_eq!(
        detail_rows["rows"][0]["entered"],
        serde_json::json!(0),
        "Detail shows the return without a backfilled start"
    );
    assert_eq!(detail_rows["rows"][0]["returned"], serde_json::json!(1));
}

#[test]
fn selected_detail_shared_target_stays_aggregate_only() {
    // A second request sharing the target while a window is
    // active refuses WindowActive (no second window, no shared
    // detail): the target's rows keep counting only in the broad
    // aggregate ledger, and the detail rows name exactly the one
    // original caller the window was reserved for. (Per-caller
    // filtering inside one window is the existing native
    // selected gate, covered by its own host twin.)
    let pool = test_pool();
    let scene = stage_two_providers(pool);
    let convert_a = convert_for(&scene.plan, scene.id_a);
    let first = promotion_scene(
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
        &first.request,
        &first.bundle,
        &before,
        SEQ_BEFORE,
        &scene.pool.reserver(),
        &custody,
    )
    .expect("first request reserves");
    // A second request sharing the target cannot open detail on it.
    let second = promotion_scene(
        convert_a,
        scene.objects.clone(),
        scene.id_a,
        Some(0x90),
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
    // The shared target keeps counting in broad only: its rows
    // telescope in the aggregate ledger while no detail exists.
    let mut broad = CounterCollector::new(limits_for(&scene.plan), scene.pool.reserver());
    let r0 = scripted_read(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 8, 9),
        window_of(30, 40),
    );
    assert_eq!(broad.observe(Ok(r0)), CounterObservation::Initial);
    let mut shared = counts_for(&scene.plan, 8, 9);
    shared[1] = (12, 14, 0);
    let r1 = scripted_read(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        &shared,
        window_of(40, 50),
    );
    let CounterObservation::Advanced { deltas, .. } = broad.observe(Ok(r1)) else {
        panic!("broad advances on the shared target");
    };
    assert_eq!((deltas[1].entered, deltas[1].returned), (4, 5));
    let aggregate =
        render_aggregate_bracket(&deltas, CounterMode::Counts, SEQ_BEFORE, SEQ_BEFORE + 1);
    assert_eq!(aggregate["rows"][1]["entered"], serde_json::json!(4));
    // The window's lineage names exactly the first caller: detail
    // rows for this window can only ever join to that caller.
    let reservation = custody.take_reserved().expect("first survives");
    let window = reservation.bind_generation(DETAIL_GENERATION);
    let bracket_after = scripted_read(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        &shared,
        window_of(40, 50),
    );
    let bracket = CloseBracket::new(
        SEQ_BEFORE + 1,
        CounterMode::Counts,
        Some(&bracket_after),
        KernelEvidence::default(),
    );
    let report = close_detail_window_on_banks(
        window,
        &scene.banks,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        &scene.plan,
        &bracket,
    )
    .expect("close delivers");
    let lineage = render_lineage_row(&first.request, 0x80, &report);
    assert_eq!(lineage["selected_detail"]["caller"], serde_json::json!(3));
    assert_eq!(lineage["selected_detail"]["provider"], serde_json::json!(5));
    assert_eq!(
        lineage["selected_detail"]["broad_original_index"],
        serde_json::json!(0)
    );
}

#[test]
fn selected_detail_failed_bracket_close_discloses_without_fabrication() {
    // A close offered a bracketing read that does not belong to it
    // still delivers its TRUE live marks and seqs, and reports the
    // bracket defect loudly — the read is disclaimed, never
    // quietly mismatched, and nothing is fabricated. (Retirement
    // between reserve and bind, and quarantine at close, need
    // banks internals and are pinned by gate-section twins.)
    let pool = test_pool();
    let scene = stage_two_providers(pool);
    let convert_a = convert_for(&scene.plan, scene.id_a);
    for (label, make_read, make_mode, expected) in [
        ("generation", 8u64, CounterMode::Counts, "generation"),
        ("mode", 7u64, CounterMode::Latency, "mode"),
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
        let minted = make_read;
        let wrong = scripted_read(
            &scene.pool,
            &scene.plan,
            NonZeroU64::new(minted).unwrap(),
            CounterMode::Counts,
            &counts_for(&scene.plan, 11, 12),
            window_of(40, 50),
        );
        let bracket = CloseBracket::new(
            SEQ_AFTER,
            make_mode,
            Some(&wrong),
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
            "case {label} names its mismatch"
        );
        assert_eq!(
            (report.seq_before, report.seq_after),
            (SEQ_BEFORE, SEQ_AFTER)
        );
        assert_eq!(
            report.lineage.broad_mark_after.generation.get(),
            BROAD_GENERATION,
            "case {label}: the after-mark stays the live broad identity"
        );
    }
    // Rows from another broad (same generation, same shape, but
    // targets in another id space) name the rows mismatch. The
    // foreign store pins B-then-A while broad pinned A-then-B, so
    // the ids — store-local ordinals — genuinely differ.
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
    let mut foreign_objects = crate::discovery::identity::test_fixture::real_scan_pin(
        &scene.path_b,
        None,
        1,
        "digest-b",
    );
    let foreign_a = crate::discovery::identity::test_fixture::real_scan_pin(
        &scene.path_a,
        None,
        1,
        "digest-a",
    );
    assert!(foreign_objects.absorb(foreign_a).is_empty());
    let foreign_id_a = foreign_objects
        .pinned()
        .find(|pin| pin.path.ends_with("provider-a.so"))
        .unwrap()
        .id;
    let foreign_id_b = foreign_objects
        .pinned()
        .find(|pin| pin.path.ends_with("provider-b.so"))
        .unwrap()
        .id;
    assert_ne!(
        (foreign_id_a, foreign_id_b),
        (scene.id_a, scene.id_b),
        "the premise: the foreign id space differs"
    );
    let foreign_plan = AttachPlan::from_slots(vec![
        provider_slot(0, foreign_id_a, 0x80, "C_Sign"),
        provider_slot(1, foreign_id_a, 0x90, "C_Verify"),
        provider_slot(2, foreign_id_b, 0x80, "C_Sign"),
        provider_slot(3, foreign_id_b, 0x90, "C_Verify"),
    ]);
    let foreign = scripted_read(
        &scene.pool,
        &foreign_plan,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        &counts_for(&foreign_plan, 11, 12),
        window_of(40, 50),
    );
    let bracket = CloseBracket::new(
        SEQ_AFTER,
        CounterMode::Counts,
        Some(&foreign),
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
    assert_eq!(report.bracket, CloseBracketVerdict::Mismatched("rows"));
    // A failed read offered as the after bracket names read_failed.
    let proved = promotion_scene(
        convert_a,
        scene.objects.clone(),
        scene.id_a,
        Some(0x80),
        0xC00,
        0xE9E,
    );
    let custody = DetailWindowCustody::new();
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
    let storage =
        ReadReservation::reserve(4, 0, &scene.pool.reserver()).expect("failed read reserves");
    let failed = CounterRead::new(
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        window_of(40, 50),
        Err(CounterIssue::Topology),
        CounterHealth::default(),
        KernelEvidence::default(),
        storage,
    )
    .expect("failed read packs");
    let bracket = CloseBracket::new(
        SEQ_AFTER,
        CounterMode::Counts,
        Some(&failed),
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
        CloseBracketVerdict::Mismatched("read_failed")
    );
    // The impossible-close ledger entry names the refusal and
    // brackets nothing.
    let refused =
        render_close_refused_row(&proved.request, 0x80, DetailToggleRefusal::Quarantined);
    assert_eq!(refused["event"], serde_json::json!("close_refused"));
    assert_eq!(refused["refusal"], serde_json::json!("quarantined"));
    assert!(refused.get("broad_read_seq_after").is_none());
    assert!(refused.get("lineage").is_none());
}

#[test]
fn selected_detail_report_rows_never_sum_with_per_mode_units() {
    // Additive-first report rows (M2): aggregate and detail render
    // under distinct keys with no combined total, and each mode
    // carries exactly its own fields (counts rows have no time
    // keys, timestamps rows have no buckets). No existing counter
    // JSON key is touched: everything new nests under
    // `selected_detail` with mode-labeled units.
    let pool = test_pool();
    let scene = stage_two_providers(pool);
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        let mut collector =
            CounterCollector::new(limits_for(&scene.plan), scene.pool.reserver());
        let first = scripted_read(
            &scene.pool,
            &scene.plan,
            NonZeroU64::new(BROAD_GENERATION).unwrap(),
            mode,
            &counts_for(&scene.plan, 3, 5),
            window_of(10, 20),
        );
        assert_eq!(collector.observe(Ok(first)), CounterObservation::Initial);
        let second = scripted_read(
            &scene.pool,
            &scene.plan,
            NonZeroU64::new(BROAD_GENERATION).unwrap(),
            mode,
            &counts_for(&scene.plan, 5, 9),
            window_of(20, 30),
        );
        let CounterObservation::Advanced { deltas, .. } = collector.observe(Ok(second)) else {
            panic!("{mode:?} telescopes");
        };
        let aggregate = render_aggregate_bracket(&deltas, mode, SEQ_BEFORE, SEQ_AFTER);
        let detail = render_detail_rows(&deltas, mode, DETAIL_GENERATION);
        assert_eq!(aggregate["unit"], serde_json::json!("calls"));
        assert_eq!(aggregate["mode"], serde_json::json!(mode.name()));
        assert_eq!(detail["unit"], serde_json::json!("calls"));
        assert_eq!(detail["mode"], serde_json::json!(mode.name()));
        assert_eq!(
            detail["detail_generation"],
            serde_json::json!(DETAIL_GENERATION)
        );
        assert_eq!(aggregate["rows"][0]["entered"], serde_json::json!(2));
        assert_eq!(detail["rows"][0]["returned"], serde_json::json!(4));
        assert!(aggregate.get("total").is_none(), "{mode:?} has no total");
        assert!(detail.get("total").is_none(), "{mode:?} has no total");
        match mode {
            CounterMode::Counts => {
                assert!(aggregate["rows"][0].get("total_ns").is_none());
                assert!(detail["rows"][0].get("total_ns").is_none());
                assert!(detail["rows"][0].get("buckets").is_none());
            }
            CounterMode::Timestamps => {
                assert_eq!(
                    detail["rows"][0]["total_ns"],
                    serde_json::json!(40),
                    "timestamps rows carry time"
                );
                assert!(detail["rows"][0].get("buckets").is_none());
            }
            CounterMode::Latency => {
                assert!(
                    detail["rows"][0].get("buckets").is_some(),
                    "latency rows carry buckets"
                );
                assert_eq!(detail["rows"][0]["buckets"].as_array().unwrap().len(), 32);
            }
        }
    }
}

#[test]
fn selected_detail_multi_provider_distinguishes_per_provider_files() {
    // Multi-provider acceptance (owner-asked): one process with two
    // loaded providers whose endpoints share file offsets. This
    // test pins the measured behavior — per-provider distinction
    // in selection, counting and detail — in all three dimensions.
    // If any dimension ever aggregates, this test fails and the
    // aggregation is a measured gap, never a silent one.
    let pool = test_pool();
    let scene = stage_two_providers(pool);
    // COUNTING: rows key by {object, offset}, so the two
    // same-offset endpoints fold as distinct rows with distinct
    // targets — never one aggregated row.
    let mut broad = CounterCollector::new(limits_for(&scene.plan), scene.pool.reserver());
    let mut counts = counts_for(&scene.plan, 0, 0);
    counts[0] = (3, 3, 0);
    counts[2] = (7, 7, 0);
    let r0 = scripted_read(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        &counts,
        window_of(10, 20),
    );
    {
        let view = r0.view();
        let rows = view.rows.expect("accepted read has rows");
        assert_eq!(rows.len(), 4, "one row per plan slot, never merged");
        assert_eq!(rows[0].view().target.object, scene.id_a);
        assert_eq!(rows[2].view().target.object, scene.id_b);
        assert_eq!(
            rows[0].view().target.file_offset,
            rows[2].view().target.file_offset
        );
        assert_eq!(rows[0].view().entered, 3);
        assert_eq!(rows[2].view().entered, 7);
    }
    assert_eq!(broad.observe(Ok(r0)), CounterObservation::Initial);
    let mut counts = counts_for(&scene.plan, 0, 0);
    counts[0] = (5, 5, 0);
    counts[2] = (11, 11, 0);
    let r1 = scripted_read(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        &counts,
        window_of(20, 30),
    );
    let CounterObservation::Advanced { deltas, .. } = broad.observe(Ok(r1)) else {
        panic!("broad advances");
    };
    assert_eq!(deltas.len(), 4, "deltas stay per row, never merged");
    assert_eq!(deltas[0].target.object, scene.id_a);
    assert_eq!(deltas[2].target.object, scene.id_b);
    assert_eq!((deltas[0].entered, deltas[2].entered), (2, 4));
    // SELECTION: provider A's 0x80 resolves to broad row 0 only —
    // never to provider B's same-offset row 2, never first-match.
    let convert_a = convert_for(&scene.plan, scene.id_a);
    let proved = promotion_scene(
        convert_a.clone(),
        scene.objects.clone(),
        scene.id_a,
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
    .expect("provider file plus offset resolves");
    assert_eq!(resolved.selected, 0);
    assert_eq!(resolved.physical.object, scene.id_a);
    // The ModuleId→file binding the driver's D10 liveness gate
    // resolves: the convert subset proves provider A's live module
    // key and refuses provider B's key for the same object.
    let key_for = |name: &str| {
        let pin = scene
            .objects
            .pinned()
            .find(|pin| pin.path.ends_with(name))
            .unwrap();
        crate::discovery::caller_registry::ModuleKey::Physical {
            dev_major: pin.key.device.major,
            dev_minor: pin.key.device.minor,
            ino: pin.key.inode,
            sha256: Some(pin.sha256.to_string()),
        }
    };
    assert!(
        proved
            .bundle
            .convert_subset()
            .proves_provider_module(scene.id_a, &key_for("provider-a.so")),
        "the subset proves its own provider file"
    );
    assert!(
        !proved
            .bundle
            .convert_subset()
            .proves_provider_module(scene.id_a, &key_for("provider-b.so")),
        "the subset refuses the other provider file"
    );
    // DETAIL: the window opens on provider A's row with A's
    // physical key; provider B's endpoints stay aggregate-only
    // (present in broad rows, absent from any detail window).
    let custody = DetailWindowCustody::new();
    let before = scripted_read(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 5, 5),
        window_of(20, 30),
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
    .expect("provider A reserves");
    let reservation = custody.take_reserved().expect("placed");
    assert_eq!(reservation.selected(), 0);
    assert_eq!(reservation.physical().object, scene.id_a);
    let window = reservation.bind_generation(DETAIL_GENERATION);
    assert_eq!(window.physical().object, scene.id_a);
    let after = scripted_read(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 9, 9),
        window_of(30, 40),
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
    .expect("close delivers");
    assert_eq!(report.lineage.broad_original_index, 0);
    assert_eq!(report.lineage.broad_physical.object, scene.id_a);
    assert_ne!(
        report.lineage.broad_physical.object, scene.id_b,
        "detail never names the other provider file"
    );
}
