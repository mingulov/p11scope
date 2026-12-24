
#[test]
fn demotion_retirement_historical_and_current_owners_are_separate_per_caller() {
    let mut scene = Scene::shared();
    scene.native.scene.source.spawn(8, 600);
    let y = scene
        .native
        .scene
        .coordinator
        .adapter
        .admit(8, ImageAuthority::ScanPinned, 80)
        .unwrap();
    scene.native.scene.project_paths(8, &[&scene.a], 90);
    scene.native.scene.coordinator.commit_batch(false).unwrap();
    scene.native.answer(8, 600, 51);
    let mut row = scene.native.row(51, 1, 8, 100, 0);
    row.entry_count = 5;
    scene.native.witness(vec![row]);
    let generation = crate::inspect_system::MemberGeneration {
        start_time: Some(600),
        exe: scene
            .native
            .scene
            .coordinator
            .adapter
            .record(y)
            .unwrap()
            .exe
            .clone(),
    };
    let mut catalog = scene.catalog(false, true, 300);
    let mut y_catalog = capture_catalog(
        &scene.pins,
        &[&scene.a, &scene.b],
        8,
        Some(generation.clone()),
    );
    y_catalog.processes[0].complete_scan = Some(
        crate::inspect_system::CompleteMemberScan::scripted(generation, 300, 301),
    );
    let offset = catalog.objects.len();
    for index in &mut y_catalog.processes[0].objects {
        *index += offset;
    }
    catalog.objects.extend(y_catalog.objects);
    catalog.processes.extend(y_catalog.processes);
    catalog.lowering = Some(crate::inspect_system::CatalogLowering {
        plan: fx::lower_named(
            &[
                fx::module_with_targets(&scene.pins, &scene.a, &[(&scene.a, 0x1000)]),
                fx::module_with_targets(&scene.pins, &scene.b, &[(&scene.a, 0x1000)]),
            ],
            &scene.pins,
            crate::plan::AdmissionPolicy::Inventory(
                scene.native.scene.coordinator.attach_set.budget(),
            ),
        ),
        pins: fx::pass_pins(&[(&scene.a, "sha-a"), (&scene.b, "sha-b")]),
        modules: Vec::new(),
    });
    scene.apply(catalog, 300);
    scene.native.counts_read(Vec::new(), vec![(51, 1, 0, 7)]);
    scene.native.scene.coordinator.commit_batch(false).unwrap();
    scene.count(8);
    scene.horizons();
    scene.count(10);
    scene.horizons();
    scene.native.counts_read(Vec::new(), vec![(51, 1, 0, 10)]);
    scene.native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(scene.counts(), (5, 2));
    assert_eq!(
        (
            edge_count(&scene.native, y, "a.so"),
            edge_count(&scene.native, y, "b.so")
        ),
        (5, 0),
        "Y still maps both roots and remains ambiguous"
    );
    assert_eq!(
        scene
            .native
            .scene
            .coordinator
            .attach_set
            .modules_with_member(scene.native.scene.delta.endpoints[0].id)
            .count(),
        2
    );
}

#[test]
fn demotion_retirement_round3_queued_new_scan_keeps_first_advance_without_flush() {
    let receipts = WorkReceipts::begin();
    let (mut scene, members) = round2_bound_members();
    scene.apply(members_catalog(&scene, &members, true, 200), 200);
    scene.native.counts_read(
        Vec::new(),
        members
            .iter()
            .map(|&(_, _, ticket)| (ticket, 1, 0, 7))
            .collect(),
    );
    scene.native.scene.coordinator.commit_batch(false).unwrap();
    scene.apply(members_catalog(&scene, &members, false, 300), 300);
    // No service flush: the original shared receipt/read is still unresolved
    // for some pairs while the genuinely new complete scan is queued.
    assert!(
        scene
            .native
            .scene
            .coordinator
            .recovery.recoveries
            .values()
            .any(|recovery| recovery
                .pending_reads()
                .iter()
                .flatten()
                .any(|tag| tag.read.count == 7 && tag.scan.started_ns() == 200))
    );
    receipts.assert_bounded();
    scene.native.counts_read(
        Vec::new(),
        members
            .iter()
            .map(|&(_, _, ticket)| (ticket, 1, 0, 8))
            .collect(),
    );
    let original_eights = scene.native.scene.coordinator.pairs.pair_counts.clone();
    receipts.assert_bounded();
    scene.native.counts_read(
        Vec::new(),
        members
            .iter()
            .map(|&(_, _, ticket)| (ticket, 1, 0, 10))
            .collect(),
    );
    receipts.assert_bounded();
    for _ in 0..40 {
        scene.horizons();
        receipts.assert_bounded();
    }
    for &(_, caller, _) in &members {
        assert_eq!(
            (
                edge_count(&scene.native, caller, "a.so"),
                edge_count(&scene.native, caller, "b.so")
            ),
            (5, 2),
            "the queued new authority must retain actual8 while older shared7 still waits"
        );
        assert!(
            scene
                .native
                .scene
                .coordinator
                .registry
                .gaps()
                .iter()
                .any(|gap| gap.caller == Some(caller)
                    && gap.reason.contains("(7, 8]")
                    && gap.reason.contains("1 unattributed calls"))
        );
    }
    for (key, recovery) in &scene.native.scene.coordinator.recovery.recoveries {
        let fence = recovery.fence().expect("first current-authority advance");
        let original = original_eights.get(key).unwrap();
        assert_eq!(
            (fence.count, fence.anchor_ns, fence.last_ns),
            (8, original.anchor_ns, original.last_ns)
        );
        assert_eq!(recovery.scan().unwrap().started_ns(), 300);
    }
}

#[test]
fn demotion_retirement_round3_pending_predecessor_cannot_consume_new_scan_reads() {
    let receipts = WorkReceipts::begin();
    let mut scene = Scene::placed();
    // Publish both admissions without a private complete-scan receipt. The
    // shared7 request then follows the existing generic path and stays in flight.
    scene.observe(true, false, 200);
    scene.native.counts_read(Vec::new(), vec![(41, 1, 0, 7)]);
    let key = *scene
        .native
        .scene
        .coordinator
        .recovery.recoveries
        .keys()
        .next()
        .unwrap();
    assert!(matches!(
        scene.native.scene.coordinator.pairs.pair_targets.get(&key),
        Some(PairTarget::Pending {
            base: 5,
            staged: 7,
            ..
        })
    ));
    let recovery = scene.native.scene.coordinator.recovery.recoveries.get(&key).unwrap();
    assert!(recovery.blocked() && recovery.epoch().is_none() && recovery.watermark() == 5);
    let catalog = scene.catalog(false, true, 300);
    QUERY_CLOCK.with(|clock| clock.set(scene.native.stamps.tick()));
    scene.native.scene.coordinator.apply_catalog(
        catalog,
        &mut crate::discovery::engine::inventory::UnavailableImageGuard,
        &mut scene.native.cookies,
        400,
        300,
    );
    // apply_catalog returns without publication; no artificial service precedes8.
    scene.native.counts_read(Vec::new(), vec![(41, 1, 0, 8)]);
    let original_eight = scene.native.scene.coordinator.pairs.pair_counts[&key];
    scene.native.counts_read(Vec::new(), vec![(41, 1, 0, 10)]);
    let mut generic_reads: Vec<_> = scene
        .native
        .scene
        .coordinator
        .placement.pending_ids
        .values()
        .filter(|pending| {
            pending.key == key && !matches!(pending.origin, PendingCountOrigin::Recovered(_))
        })
        .map(|pending| pending.observation.count)
        .collect();
    generic_reads.sort_unstable();
    println!("generic predecessor observations before publication: {generic_reads:?}");
    receipts.assert_bounded();
    scene.native.scene.coordinator.commit_batch(false).unwrap();
    for _ in 0..40 {
        scene.horizons();
        receipts.assert_bounded();
    }
    assert_eq!(
        scene.counts(),
        (5, 2),
        "original Pending7 must finalize without consuming source-authorized8/10"
    );
    assert_eq!(
        generic_reads,
        vec![7],
        "only the original generic request may stay in flight"
    );
    round3_debug(&scene);
    let recovery = scene.native.scene.coordinator.recovery.recoveries.get(&key).unwrap();
    let fence = recovery.fence().expect("original actual first8");
    assert_eq!(
        (fence.count, fence.anchor_ns, fence.last_ns),
        (8, original_eight.anchor_ns, original_eight.last_ns)
    );
    assert_eq!(recovery.scan().unwrap().started_ns(), 300);
    assert!(
        scene
            .native
            .scene
            .coordinator
            .registry
            .gaps()
            .iter()
            .any(|gap| gap.caller == Some(scene.caller) && gap.reason.contains("(7, 8]"))
    );
}

fn round3_more_members() -> (Scene, Vec<(u32, CallerId, u64)>) {
    let (mut scene, mut members) = round2_bound_members();
    for pid in 24..40 {
        let start = 500 + u64::from(pid);
        scene.native.scene.source.spawn(pid, start);
        let caller = scene
            .native
            .scene
            .coordinator
            .adapter
            .admit(pid, ImageAuthority::ScanPinned, 80)
            .unwrap();
        scene.native.scene.project_paths(pid, &[&scene.a], 90);
        scene.native.scene.coordinator.commit_batch(false).unwrap();
        let ticket = 100 + u64::from(pid);
        scene.native.answer(pid, start, ticket);
        let mut row = scene.native.row(ticket, 1, pid, 100, 0);
        row.entry_count = 5;
        scene.native.witness(vec![row]);
        members.push((pid, caller, ticket));
    }
    (scene, members)
}

fn round3_apply_unpublished(scene: &mut Scene, catalog: crate::inspect_system::Catalog, at: u64) {
    QUERY_CLOCK.with(|clock| clock.set(scene.native.stamps.tick()));
    scene.native.scene.coordinator.apply_catalog(
        catalog,
        &mut crate::discovery::engine::inventory::UnavailableImageGuard,
        &mut scene.native.cookies,
        at + 100,
        at,
    );
}

fn round3_assert_slots(scene: &Scene) {
    for recovery in scene.native.scene.coordinator.recovery.recoveries.values() {
        assert!(recovery.pending_reads().iter().flatten().count() <= 3);
        assert!(
            !recovery.receipt_refused(),
            "normal current receipt positions must not exhaust fixed slots"
        );
    }
}

fn round3_receipts(scene: &Scene) -> Vec<std::sync::Weak<OwnershipScan>> {
    let coordinator = &scene.native.scene.coordinator;
    let mut refs = Vec::new();
    for recovery in coordinator.recovery.recoveries.values() {
        refs.extend(
            coordinator
                .pairs.count_ownership
                .receipt_view(recovery.caller())
                .receipts()
                .map(Arc::downgrade),
        );
        refs.extend(recovery.scan().map(Arc::downgrade));
        refs.extend(
            recovery
                .pending_reads()
                .iter()
                .flatten()
                .map(|tag| Arc::downgrade(&tag.scan)),
        );
    }
    refs.sort_by_key(std::sync::Weak::as_ptr);
    refs.dedup_by_key(|reference| reference.as_ptr());
    refs
}

#[test]
fn demotion_retirement_round3_early_candidate_waits_for_real_binding_and_keeps_epoch() {
    let receipts = WorkReceipts::begin();
    let mut scene = Scene::shared();
    scene.native.unavailable_answer(7, 500);
    scene.observe(false, true, 300);
    scene.count(8);
    let key = *scene
        .native
        .scene
        .coordinator
        .recovery.recoveries
        .keys()
        .next()
        .unwrap();
    let recovery = &scene.native.scene.coordinator.recovery.recoveries[&key];
    let original = recovery.fence().expect("ownership-selected unproven read");
    let epoch = recovery.epoch().unwrap();
    assert_eq!(original.count, 8);
    assert_eq!(
        recovery.watermark(), 7,
        "selection alone must not account first8"
    );
    assert!(recovery.sighting().is_none() && !recovery.recovered());
    assert_eq!(scene.counts(), (5, 0));
    scene.count(10);
    scene.observe(false, true, 350);
    let revision = scene.native.scene.coordinator.attach_set.count_revision();
    let mut catalog = scene.catalog(false, true, 400);
    catalog.lowering = Some(crate::inspect_system::CatalogLowering {
        plan: fx::lower_named(
            &[fx::module_with_targets(
                &scene.pins,
                &scene.b,
                &[(&scene.a, 0x1000), (&scene.b, 0x2000)],
            )],
            &scene.pins,
            crate::plan::AdmissionPolicy::Inventory(
                scene.native.scene.coordinator.attach_set.budget(),
            ),
        ),
        pins: fx::pass_pins(&[(&scene.a, "sha-a"), (&scene.b, "sha-b")]),
        modules: Vec::new(),
    });
    scene.apply(catalog, 400);
    assert!(scene.native.scene.coordinator.attach_set.count_revision() != revision);
    for _ in 0..20 {
        scene.horizons();
        receipts.assert_bounded();
    }
    let recovery = &scene.native.scene.coordinator.recovery.recoveries[&key];
    assert!(recovery.epoch() == Some(epoch) && recovery.sighting().is_none());
    assert_eq!(recovery.watermark(), 7);
    assert_eq!(recovery.scan().unwrap().started_ns(), 300);
    assert_eq!(recovery.fence().unwrap().anchor_ns, original.anchor_ns);
    assert_eq!(scene.counts(), (5, 0));
    scene.native.answer(7, 500, 41);
    for _ in 0..20 {
        scene.horizons();
        receipts.assert_bounded();
    }
    assert_eq!(
        scene.counts(),
        (5, 2),
        "real binding/proof later settles without another count"
    );
    let recovery = &scene.native.scene.coordinator.recovery.recoveries[&key];
    assert_eq!(
        (
            recovery.fence().unwrap().count,
            recovery.fence().unwrap().anchor_ns,
            recovery.fence().unwrap().last_ns
        ),
        (8, original.anchor_ns, original.last_ns)
    );
    assert_eq!(recovery.scan().unwrap().started_ns(), 300);
}

enum Round4FreshRejection {
    NoCookie,
    DifferentCookie,
    Exited,
}

fn round4_fresh_rejection_revokes_original_read(rejection: Round4FreshRejection) {
    use crate::attach::capture::{CookieQuery, DomainCookie};

    let receipts = WorkReceipts::begin();
    let mut scene = Scene::shared();
    scene.native.unavailable_answer(7, 500);
    scene.observe(false, true, 300);
    scene.count(8);
    let key = *scene
        .native
        .scene
        .coordinator
        .recovery.recoveries
        .keys()
        .next()
        .unwrap();
    let original = scene.native.scene.coordinator.recovery.recoveries[&key]
        .fence()
        .expect("first actual8 retained under explicit Unavailable");
    scene.count(10);
    for _ in 0..4 {
        scene.horizons();
        receipts.assert_bounded();
    }
    let recovery = &scene.native.scene.coordinator.recovery.recoveries[&key];
    let selected = recovery.fence().expect("unavailability preserves actual8");
    assert_eq!(
        (selected.count, selected.anchor_ns, selected.last_ns),
        (8, original.anchor_ns, original.last_ns)
    );
    assert_eq!(recovery.scan().unwrap().started_ns(), 300);
    assert!(recovery.sighting().is_none());
    assert_eq!(recovery.watermark(), 7);
    assert_eq!(scene.counts(), (5, 0));

    match rejection {
        Round4FreshRejection::NoCookie => scene.native.forget_answer(7, 500),
        Round4FreshRejection::DifferentCookie => scene.native.query_answer(
            7,
            500,
            CookieQuery::Cookie(DomainCookie::scripted(scene.native.domain, 999)),
        ),
        Round4FreshRejection::Exited => scene.native.query_answer(7, 500, CookieQuery::Exited),
    }
    let queries = scene.native.cookies.queries;
    QUERY_CLOCK.with(|clock| clock.set(scene.native.stamps.tick()));
    scene.native.read(Vec::new());
    scene.native.scene.coordinator.commit_batch(false).unwrap();
    assert!(
        scene.native.cookies.queries > queries,
        "real fresh query was attempted"
    );
    let recovery = &scene.native.scene.coordinator.recovery.recoveries[&key];
    assert!(
        recovery.epoch().is_none()
            && recovery.scan().is_none()
            && recovery.fence().is_none()
            && recovery.sighting().is_none(),
        "fresh identity rejection must revoke the original S300/read8 authority immediately"
    );
    assert_eq!(scene.counts(), (5, 0));
    receipts.assert_bounded();

    scene.native.answer(7, 500, 41);
    for _ in 0..8 {
        scene.horizons();
        receipts.assert_bounded();
    }
    scene.count(10);
    assert_eq!(
        scene.counts(),
        (5, 0),
        "restoration and equal held10 cannot reuse read8"
    );
    assert!(
        scene.native.scene.coordinator.recovery.recoveries[&key]
            .fence()
            .is_none()
    );

    scene.count(12);
    for _ in 0..8 {
        scene.horizons();
        receipts.assert_bounded();
    }
    let replacement = scene.native.scene.coordinator.recovery.recoveries[&key]
        .fence()
        .expect("new strict actual12 supplies a new boundary");
    assert_eq!(replacement.count, 12);
    assert!(replacement.anchor_ns > original.last_ns);
    assert_eq!(scene.counts(), (5, 0));
    scene.count(14);
    for _ in 0..4 {
        scene.horizons();
        receipts.assert_bounded();
    }
    assert_eq!(
        scene.counts(),
        (5, 2),
        "only growth after the new actual12 may recover"
    );
}

#[test]
fn demotion_retirement_round4_no_cookie_revokes_original_read() {
    round4_fresh_rejection_revokes_original_read(Round4FreshRejection::NoCookie);
}

#[test]
fn demotion_retirement_round4_different_cookie_revokes_original_read() {
    round4_fresh_rejection_revokes_original_read(Round4FreshRejection::DifferentCookie);
}

#[test]
fn demotion_retirement_round4_exited_query_revokes_original_read() {
    round4_fresh_rejection_revokes_original_read(Round4FreshRejection::Exited);
}

#[test]
fn demotion_retirement_round4_missing_completion_clock_revokes_original_read() {
    let clocks: [fn() -> Option<u64>; 2] = [|| None, || Some(0)];
    for unavailable_clock in clocks {
        let receipts = WorkReceipts::begin();
        let mut scene = Scene::shared();
        scene.native.unavailable_answer(7, 500);
        scene.observe(false, true, 300);
        scene.count(8);
        scene.count(10);
        let key = *scene
            .native
            .scene
            .coordinator
            .recovery.recoveries
            .keys()
            .next()
            .unwrap();
        assert_eq!(
            scene.native.scene.coordinator.recovery.recoveries[&key]
                .fence()
                .unwrap()
                .count,
            8
        );
        scene.native.answer(7, 500, 41);
        scene
            .native
            .scene
            .coordinator
            .binder
            .set_current_binding_clock(unavailable_clock);
        scene.native.read(Vec::new());
        scene.native.scene.coordinator.commit_batch(false).unwrap();
        let recovery = &scene.native.scene.coordinator.recovery.recoveries[&key];
        assert!(
            recovery.epoch().is_none() && recovery.fence().is_none() && recovery.sighting().is_none(),
            "missing completion time revokes usable authority without asserting a cookie mismatch"
        );
        scene
            .native
            .scene
            .coordinator
            .binder
            .set_current_binding_clock(query_clock);
        for _ in 0..8 {
            scene.horizons();
            receipts.assert_bounded();
        }
        assert_eq!(
            scene.counts(),
            (5, 0),
            "restoring a clock cannot reuse actual8"
        );
        assert!(
            scene.native.scene.coordinator.recovery.recoveries[&key]
                .fence()
                .is_none()
        );
        scene.count(12);
        for _ in 0..8 {
            scene.horizons();
        }
        assert_eq!(
            scene.native.scene.coordinator.recovery.recoveries[&key]
                .fence()
                .unwrap()
                .count,
            12
        );
        scene.count(14);
        for _ in 0..4 {
            scene.horizons();
        }
        assert_eq!(scene.counts(), (5, 2));
        receipts.assert_bounded();
    }
}

fn round4_native_service(scene: &mut Scene) {
    QUERY_CLOCK.with(|clock| clock.set(scene.native.stamps.tick()));
    scene.native.read(Vec::new());
    scene.native.scene.coordinator.commit_batch(false).unwrap();
}

#[test]
fn demotion_retirement_round4_incomparable_clocks_cancel_at_the_dispatch() {
    // Reconciler-level twin of the fresh-rejection revocations: with
    // the coordinator clock flag cleared, the retirement candidate's
    // sighting refuses ClocksIncomparable at the dispatch and cancels
    // — a Rejected BindingUnproven decision, the recovery reinserted,
    // no wait — spending no native query. A per-variant Wait arm in
    // front of the classifier must fail here.
    let receipts = WorkReceipts::begin();
    let mut scene = Scene::placed_with_diagnostics(Some(DiagnosticConfig {
        ordinary_capacity: 8,
        exceptional_capacity: 8,
        ..DiagnosticConfig::default()
    }));
    scene.observe(true, true, 200);
    scene.count(7);
    assert_eq!(scene.counts(), (5, 0));
    scene.native.unavailable_answer(7, 500);
    scene.observe(false, true, 300);
    scene.count(8);
    let key = *scene
        .native
        .scene
        .coordinator
        .recovery.recoveries
        .keys()
        .next()
        .unwrap();
    let original = scene.native.scene.coordinator.recovery.recoveries[&key]
        .fence()
        .expect("first actual8 retained under explicit Unavailable");
    scene.count(10);
    for _ in 0..4 {
        scene.horizons();
        receipts.assert_bounded();
    }
    let recovery = &scene.native.scene.coordinator.recovery.recoveries[&key];
    let selected = recovery.fence().expect("unavailability preserves actual8");
    assert_eq!(
        (selected.count, selected.anchor_ns, selected.last_ns),
        (8, original.anchor_ns, original.last_ns)
    );
    assert_eq!(recovery.scan().unwrap().started_ns(), 300);
    assert!(recovery.sighting().is_none());
    assert_eq!(recovery.watermark(), 7);
    assert_eq!(scene.counts(), (5, 0));

    // The completion clock goes incomparable (coordinator flag and the
    // binder gate it syncs): the next service pass must cancel the
    // candidate at the sighting dispatch, never wait on it.
    scene.native.scene.coordinator.leader_exit.exit_clocks_comparable = false;
    scene
        .native
        .scene
        .coordinator
        .binder
        .set_exit_clocks_comparable(false);
    assert!(!scene.native.scene.coordinator.leader_exit.exit_clocks_comparable);
    let queries = scene.native.cookies.queries;
    QUERY_CLOCK.with(|clock| clock.set(scene.native.stamps.tick()));
    scene.native.read(Vec::new());
    scene.native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        scene.native.cookies.queries, queries,
        "the doomed sighting spends no native query"
    );
    let recovery = scene
        .native
        .scene
        .coordinator
        .recovery.recoveries
        .get(&key)
        .expect("the cancelled recovery is reinserted, never dropped or settled");
    assert!(
        recovery.epoch().is_none()
            && recovery.scan().is_none()
            && recovery.fence().is_none()
            && recovery.sighting().is_none(),
        "an incomparable completion clock cancels the retirement candidate, never waits"
    );
    assert_eq!(
        recovery
            .diagnostic
            .wait
            .as_ref()
            .map(|wait| (wait.0, wait.1)),
        Some((
            DiagnosticReason::BindingUnproven,
            DiagnosticDecision::Rejected
        )),
        "the cancel files a Rejected decision, not a wait"
    );
    assert_eq!(scene.counts(), (5, 0));
    receipts.assert_bounded();
}

fn round4_sole_is(scene: &Scene, caller: CallerId, object: u32, name: &str) -> bool {
    let coordinator = &scene.native.scene.coordinator;
    coordinator
        .pairs.count_ownership
        .sole(caller, object)
        .is_some_and(|(module, _)| {
            coordinator
                .registry
                .module_id_for(module)
                .and_then(|id| coordinator.registry.module(id))
                .is_some_and(|record| record.paths.iter().any(|path| path.ends_with(name)))
        })
}

fn round4_many_bound_members() -> (Scene, Vec<(u32, CallerId, u64)>) {
    let (mut scene, mut members) = round3_more_members();
    // Leave a substantial real scheduling distance between the ownership
    // summary cursor and the single-pair recovery service. No cursor is edited.
    for pid in 40..136 {
        let start = 500 + u64::from(pid);
        scene.native.scene.source.spawn(pid, start);
        let caller = scene
            .native
            .scene
            .coordinator
            .adapter
            .admit(pid, ImageAuthority::ScanPinned, 80)
            .unwrap();
        scene.native.scene.project_paths(pid, &[&scene.a], 90);
        scene.native.scene.coordinator.commit_batch(false).unwrap();
        let ticket = 100 + u64::from(pid);
        scene.native.answer(pid, start, ticket);
        let mut row = scene.native.row(ticket, 1, pid, 100, 0);
        row.entry_count = 5;
        scene.native.witness(vec![row]);
        members.push((pid, caller, ticket));
    }
    (scene, members)
}

fn round4_late_ordinary_keys(scene: &Scene, owner: &str) -> Vec<PairKey> {
    let coordinator = &scene.native.scene.coordinator;
    coordinator
        .recovery.recoveries
        .iter()
        .filter_map(|(&key, recovery)| {
            (!recovery.blocked()
                && recovery.epoch().is_none()
                && recovery.watermark() == 5
                && matches!(
                    coordinator.pairs.pair_targets.get(&key),
                    Some(PairTarget::Bound { staged: 5, .. })
                )
                && round4_sole_is(scene, recovery.caller(), key.object, owner))
            .then_some(key)
        })
        .collect()
}
