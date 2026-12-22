thread_local! { static QUERY_CLOCK: std::cell::Cell<u64> = const { std::cell::Cell::new(0) }; }
thread_local! {
    static WORK_RECEIPTS: std::cell::RefCell<Option<Vec<(usize, usize)>>> = const { std::cell::RefCell::new(None) };
    static RECEIPT_WORK_RECEIPTS: std::cell::RefCell<Option<Vec<usize>>> = const { std::cell::RefCell::new(None) };
}
// Test-side observation of the actual budget consumed by each production slice.
// This adds no production callback or alternate service path.
impl Drop for RecoveryWorkBudget {
    fn drop(&mut self) {
        WORK_RECEIPTS.with(|receipts| {
            if let Some(receipts) = receipts.borrow_mut().as_mut() {
                receipts.push((self.visited, self.queries));
            }
        });
    }
}
impl Drop for ReceiptWork {
    fn drop(&mut self) {
        RECEIPT_WORK_RECEIPTS.with(|receipts| {
            if let Some(receipts) = receipts.borrow_mut().as_mut() {
                receipts.push(self.visits);
            }
        });
    }
}
struct WorkReceipts;
impl WorkReceipts {
    fn begin() -> Self {
        WORK_RECEIPTS.with(|receipts| *receipts.borrow_mut() = Some(Vec::new()));
        RECEIPT_WORK_RECEIPTS.with(|receipts| *receipts.borrow_mut() = Some(Vec::new()));
        Self
    }
    fn assert_bounded(&self) {
        WORK_RECEIPTS.with(|receipts| {
            let mut receipts = receipts.borrow_mut();
            let receipts = receipts.as_mut().unwrap();
            assert!(
                !receipts.is_empty(),
                "actual production recovery slices ran"
            );
            for (visits, queries) in receipts.drain(..) {
                assert!(visits <= 128, "actual slice spent {visits} visits");
                assert!(queries <= 4, "actual slice attempted {queries} queries");
            }
        });
        RECEIPT_WORK_RECEIPTS.with(|receipts| {
            for visits in receipts.borrow_mut().as_mut().unwrap().drain(..) {
                assert!(
                    visits <= 32,
                    "actual fixed receipt resolution spent {visits} visits"
                );
            }
        });
    }
}
impl Drop for WorkReceipts {
    fn drop(&mut self) {
        WORK_RECEIPTS.with(|receipts| *receipts.borrow_mut() = None);
        RECEIPT_WORK_RECEIPTS.with(|receipts| *receipts.borrow_mut() = None);
    }
}
fn query_clock() -> Option<u64> {
    QUERY_CLOCK.with(|clock| Some(clock.get()))
}

fn members_catalog(
    scene: &Scene,
    members: &[(u32, CallerId, u64)],
    a_present: bool,
    at: u64,
) -> crate::inspect_system::Catalog {
    let paths: Vec<&std::path::Path> = if a_present {
        vec![&scene.a, &scene.b]
    } else {
        vec![&scene.b]
    };
    members_catalog_paths(scene, members, &paths, at)
}

fn members_catalog_paths(
    scene: &Scene,
    members: &[(u32, CallerId, u64)],
    paths: &[&std::path::Path],
    at: u64,
) -> crate::inspect_system::Catalog {
    let mut catalog = scene.catalog(true, true, at);
    catalog.processes.clear();
    catalog.objects.clear();
    for &(pid, caller, _) in members {
        let record = scene
            .native
            .scene
            .coordinator
            .adapter
            .record(caller)
            .unwrap();
        let generation = crate::inspect_system::MemberGeneration {
            start_time: record.start_time,
            exe: record.exe.clone(),
        };
        let mut member = capture_catalog(&scene.pins, paths, pid, Some(generation.clone()));
        member.processes[0].complete_scan = Some(
            crate::inspect_system::CompleteMemberScan::scripted(generation, at, at + 1),
        );
        let offset = catalog.objects.len();
        for index in &mut member.processes[0].objects {
            *index += offset;
        }
        catalog.objects.extend(member.objects);
        catalog.processes.extend(member.processes);
    }
    catalog.enumerated = members.len();
    catalog.selected = members.len();
    catalog.scanned = members.len();
    catalog.cap = members.len();
    catalog.lowering = Some(crate::inspect_system::CatalogLowering {
        plan: fx::lower_named(
            &paths
                .iter()
                .map(|path| fx::module_with_targets(&scene.pins, path, &[(&scene.a, 0x1000)]))
                .collect::<Vec<_>>(),
            &scene.pins,
            crate::plan::AdmissionPolicy::Inventory(
                scene.native.scene.coordinator.attach_set.budget(),
            ),
        ),
        pins: fx::pass_pins(&[(&scene.a, "sha-a"), (&scene.b, "sha-b")]),
        modules: Vec::new(),
    });
    catalog
}

fn round2_bound_members() -> (Scene, Vec<(u32, CallerId, u64)>) {
    let mut scene = Scene::placed();
    let mut members = vec![(7, scene.caller, 41)];
    for pid in 8..24 {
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

fn round2_quiet_ownership(scene: &mut Scene) {
    for _ in 0..40 {
        QUERY_CLOCK.with(|clock| clock.set(scene.native.stamps.tick()));
        scene
            .native
            .scene
            .coordinator
            .reconcile_count_eligibility(&mut scene.native.cookies, &mut RecoveryWorkBudget::new());
    }
}

#[test]
fn demotion_retirement_round2_direct_bound_transition_keeps_first_advance() {
    let receipts = WorkReceipts::begin();
    let (mut scene, members) = round2_bound_members();
    scene.apply(members_catalog(&scene, &members, true, 200), 200);
    // Current A+B is observed, but there is no shared advancing read. The
    // successfully placed pairs remain ordinary Bound A5 with no armed epoch.
    round2_quiet_ownership(&mut scene);
    assert!(
        scene
            .native
            .scene
            .coordinator
            .recovery.recoveries
            .values()
            .all(|recovery| !recovery.blocked
                && recovery.epoch.is_none()
                && recovery.watermark == 5)
    );
    for &(_, caller, _) in &members {
        assert_eq!(edge_count(&scene.native, caller, "a.so"), 5);
    }
    receipts.assert_bounded();
    scene.apply(members_catalog(&scene, &members, false, 300), 300);
    let unarmed: Vec<_> = scene
        .native
        .scene
        .coordinator
        .recovery.recoveries
        .iter()
        .filter(|(_, recovery)| !recovery.blocked)
        .map(|(&key, recovery)| (key, recovery.caller))
        .collect();
    assert!(
        !unarmed.is_empty(),
        "bounded service has not armed every changed pair"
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
    scene.apply(members_catalog(&scene, &members, false, 400), 400);
    receipts.assert_bounded();
    for _ in 0..40 {
        scene.horizons();
        receipts.assert_bounded();
    }
    for &(key, caller) in &unarmed {
        assert_eq!(
            (
                edge_count(&scene.native, caller, "a.so"),
                edge_count(&scene.native, caller, "b.so")
            ),
            (5, 2),
            "the actual transition must retain first8 before generic pending accounting can erase it"
        );
        let recovery = scene.native.scene.coordinator.recovery.recoveries.get(&key).unwrap();
        let fence = recovery.fence.expect("original advancing fence");
        let original = original_eights.get(&key).unwrap();
        assert_eq!(fence.count, 8);
        assert_eq!(
            (fence.anchor_ns, fence.last_ns),
            (original.anchor_ns, original.last_ns)
        );
        assert_eq!(recovery.scan.as_ref().unwrap().started_ns(), 300);
    }
    for &(_, caller, _) in &members {
        assert_eq!(
            (
                edge_count(&scene.native, caller, "a.so"),
                edge_count(&scene.native, caller, "b.so")
            ),
            (5, 2)
        );
    }
}

#[test]
fn demotion_retirement_round2_membership_change_with_present_owner_keeps_fence() {
    let receipts = WorkReceipts::begin();
    let (mut scene, members) = round2_bound_members();
    scene.apply(members_catalog(&scene, &members, true, 200), 200);
    round2_quiet_ownership(&mut scene);
    assert!(
        scene
            .native
            .scene
            .coordinator
            .recovery.recoveries
            .values()
            .all(|recovery| !recovery.blocked
                && recovery.epoch.is_none()
                && recovery.watermark == 5)
    );
    let original_revision = scene.native.scene.coordinator.attach_set.count_revision();
    let retarget = |at| {
        let mut catalog = members_catalog(&scene, &members, true, at);
        // A remains present, but its real retained target membership moves to
        // another object. B keeps the original physical count object.
        catalog.lowering = Some(crate::inspect_system::CatalogLowering {
            plan: fx::lower_named(
                &[
                    fx::module_with_targets(&scene.pins, &scene.a, &[(&scene.b, 0x1000)]),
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
        catalog
    };
    let changed = retarget(300);
    let equivalent = retarget(400);
    scene.apply(changed, 300);
    assert!(scene.native.scene.coordinator.attach_set.count_revision() != original_revision);
    assert!(
        scene
            .native
            .scene
            .coordinator
            .recovery.recoveries
            .values()
            .any(|recovery| !recovery.blocked)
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
    scene.apply(equivalent, 400);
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
            "membership-only carrier change must not publish unfenced generic growth"
        );
    }
    for (key, recovery) in &scene.native.scene.coordinator.recovery.recoveries {
        let fence = recovery.fence.expect("original actual first advance");
        let original = original_eights.get(key).unwrap();
        assert_eq!(fence.count, 8);
        assert_eq!(
            (fence.anchor_ns, fence.last_ns),
            (original.anchor_ns, original.last_ns)
        );
        assert_eq!(
            recovery.scan.as_ref().unwrap().started_ns(),
            300,
            "the new membership revision requires its original supporting scan"
        );
    }
}

#[test]
fn demotion_retirement_round2_deferred_same_carrier_keeps_all_ordinary_growth() {
    let receipts = WorkReceipts::begin();
    let (mut scene, members) = round2_bound_members();
    let initial = members_catalog_paths(&scene, &members, &[&scene.a], 200);
    scene.apply(initial, 200);
    round2_quiet_ownership(&mut scene);
    let equivalent = members_catalog_paths(&scene, &members, &[&scene.a], 300);
    scene.apply(equivalent, 300);
    let object = scene.native.scene.delta.endpoints[0].object.index();
    assert!(
        members.iter().any(|&(_, caller, _)| scene
            .native
            .scene
            .coordinator
            .pairs.count_ownership
            .deferred(caller, object)),
        "actual bounded comparison leaves at least one same-carrier observation pending"
    );
    let queries = scene.native.cookies.queries;
    receipts.assert_bounded();
    scene.native.counts_read(
        Vec::new(),
        members
            .iter()
            .map(|&(_, _, ticket)| (ticket, 1, 0, 8))
            .collect(),
    );
    receipts.assert_bounded();
    scene.native.counts_read(
        Vec::new(),
        members
            .iter()
            .map(|&(_, _, ticket)| (ticket, 1, 0, 10))
            .collect(),
    );
    receipts.assert_bounded();
    scene.apply(
        members_catalog_paths(&scene, &members, &[&scene.a], 400),
        400,
    );
    for _ in 0..40 {
        scene.horizons();
        receipts.assert_bounded();
    }
    for &(_, caller, _) in &members {
        assert_eq!(
            edge_count(&scene.native, caller, "a.so"),
            10,
            "an unresolved equivalent observation must defer, then retain all ordinary same-owner growth"
        );
    }
    assert_eq!(
        scene.native.cookies.queries, queries,
        "same-carrier continuation needs no new binding query"
    );
}

#[test]
fn demotion_retirement_round2_settled_fence_survives_unrelated_revision() {
    println!(
        "round2 fixed layout: pair_recovery={} ownership_scan={} complete_scan={} shared_wrapper_metadata={}",
        std::mem::size_of::<PairRecovery>(),
        std::mem::size_of::<OwnershipScan>(),
        std::mem::size_of::<crate::inspect_system::CompleteMemberScan>(),
        std::mem::size_of::<OwnershipScan>()
            - std::mem::size_of::<crate::inspect_system::CompleteMemberScan>()
    );
    let receipts = WorkReceipts::begin();
    let mut scene = Scene::shared();
    scene.observe(false, true, 300);
    scene.count(8);
    let recovery = scene
        .native
        .scene
        .coordinator
        .recovery.recoveries
        .values()
        .next()
        .unwrap();
    let original_epoch = recovery.epoch.expect("original Sole epoch was selected");
    let original_fence = recovery
        .fence
        .expect("first advancing read selected before proof settles");
    assert_eq!(original_fence.count, 8);
    assert_eq!(recovery.scan.as_ref().unwrap().started_ns(), 300);
    assert!(matches!(
        scene
            .native
            .scene
            .coordinator
            .binder
            .check_current_binding(recovery.sighting.as_ref().unwrap()),
        CurrentBindingCheck::Pending
    ));
    scene.count(10);
    let queries = scene.native.cookies.queries;
    let original_revision = scene.native.scene.coordinator.attach_set.count_revision();
    let mut catalog = scene.catalog(false, true, 400);
    // B adds an endpoint on a different physical object. The original common
    // object and this caller's Sole B membership stay unchanged.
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
    assert!(scene.native.scene.coordinator.attach_set.count_revision() != original_revision);
    round2_quiet_ownership(&mut scene);
    let recovery = scene
        .native
        .scene
        .coordinator
        .recovery.recoveries
        .values()
        .next()
        .unwrap();
    let fence = recovery
        .fence
        .expect("settled fence survives unrelated index reconstruction");
    assert!(
        recovery.epoch == Some(original_epoch),
        "logical Sole epoch is unchanged"
    );
    assert_eq!(recovery.scan.as_ref().unwrap().started_ns(), 300);
    assert_eq!(
        (fence.count, fence.anchor_ns, fence.last_ns),
        (8, original_fence.anchor_ns, original_fence.last_ns)
    );
    assert_eq!(
        scene.native.cookies.queries, queries,
        "unchanged epoch retains its sighting"
    );
    assert_eq!(
        scene.counts(),
        (5, 0),
        "later proof horizons still have not arrived"
    );
    receipts.assert_bounded();
    for _ in 0..40 {
        scene.horizons();
        receipts.assert_bounded();
    }
    assert_eq!(
        scene.counts(),
        (5, 2),
        "settling proof consumes the original fence8"
    );
}

#[test]
fn demotion_retirement_fix_many_pairs_keep_the_actual_first_advance() {
    let receipts = WorkReceipts::begin();
    let mut scene = Scene::shared();
    let mut members = vec![(7, scene.caller, 41)];
    // Seventeen pairs exceed even two entire eight-pair service slices.
    for pid in 8..24 {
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
    // Build the stable index, Sole summaries and fresh sightings while lifecycle
    // horizons remain before those sightings. No advance or new witness occurs.
    for _ in 0..40 {
        QUERY_CLOCK.with(|clock| clock.set(scene.native.stamps.tick()));
        scene
            .native
            .scene
            .coordinator
            .reconcile_count_eligibility(&mut scene.native.cookies, &mut RecoveryWorkBudget::new());
    }
    assert_eq!(
        scene.native.scene.coordinator.recovery.recoveries.len(),
        members.len()
    );
    for recovery in scene.native.scene.coordinator.recovery.recoveries.values() {
        assert_eq!(recovery.scan.as_ref().unwrap().started_ns(), 300);
        assert!(recovery.sighting.is_some() && recovery.fence.is_none());
    }
    receipts.assert_bounded();
    let queries = scene.native.cookies.queries;
    scene.native.counts_read(
        Vec::new(),
        members
            .iter()
            .map(|&(_, _, ticket)| (ticket, 1, 0, 8))
            .collect(),
    );
    let original_eights = scene.native.scene.coordinator.pairs.pair_counts.clone();
    assert!(
        scene
            .native
            .scene
            .coordinator
            .recovery.recoveries
            .values()
            .any(|recovery| recovery.fence.is_none()),
        "the actual bounded service leaves at least one pair unvisited"
    );
    receipts.assert_bounded();
    // Production merges this second batch before the missed pairs are serviced.
    scene.native.counts_read(
        Vec::new(),
        members
            .iter()
            .map(|&(_, _, ticket)| (ticket, 1, 0, 10))
            .collect(),
    );
    receipts.assert_bounded();
    scene.apply(members_catalog(&scene, &members, false, 400), 400);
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
            "every eligible pair retains A5 and allocates only post-eight B2"
        );
        let gaps = scene.native.scene.coordinator.registry.gaps();
        assert!(gaps.iter().any(|gap| gap.caller == Some(caller)
            && gap.reason.contains("(7, 8]")
            && gap.reason.contains("1 unattributed calls")));
        assert!(
            !gaps
                .iter()
                .any(|gap| gap.caller == Some(caller) && gap.reason.contains("(7, 10]"))
        );
    }
    for (key, recovery) in &scene.native.scene.coordinator.recovery.recoveries {
        let fence = recovery.fence.unwrap();
        let original = original_eights.get(key).unwrap();
        assert_eq!(fence.count, 8);
        assert_eq!(
            (fence.anchor_ns, fence.last_ns),
            (original.anchor_ns, original.last_ns)
        );
        assert_eq!(recovery.scan.as_ref().unwrap().started_ns(), 300);
    }
    assert_eq!(
        scene.native.cookies.queries, queries,
        "equivalent scans reuse each saved sighting"
    );
}

#[test]
fn demotion_retirement_fix_one_edge_multiple_objects_keep_ordinary_growth() {
    use super::tests::CaptureScene;
    let mut capture = CaptureScene::new(1);
    let common = fx::provider(&capture._dir, "common.so", "common-code");
    let pins = fx::pass_pins(&[(&capture.path, "sha-a"), (&common, "sha-common")]);
    let mut limits = RegistryLimits::default_limits();
    limits.max_edges = 1;
    capture.coordinator = InventoryCoordinator::new(
        Scope::Pid(std::process::id()),
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        capture.source.clone(),
        limits,
    )
    .unwrap();
    let a = fx::module_with_targets(
        &pins,
        &capture.path,
        &[(&capture.path, 0x1000), (&common, 0x1000)],
    );
    let policy = crate::plan::AdmissionPolicy::Inventory(capture.coordinator.attach_set.budget());
    let absorbed = capture
        .coordinator
        .attach_set
        .absorb(&fx::lower_named(&[a], &pins, policy), &pins);
    capture.delta = absorbed.delta;
    capture.verdicts = absorbed.verdicts;
    capture.pins = pins;
    assert_eq!(capture.delta.endpoints.len(), 2);
    assert_ne!(
        capture.delta.endpoints[0].object,
        capture.delta.endpoints[1].object
    );
    capture.source.spawn(7, 500);
    let caller = capture
        .coordinator
        .adapter
        .admit(7, ImageAuthority::ScanPinned, 50)
        .unwrap();
    capture.project(7, 60);
    capture.coordinator.commit_batch(false).unwrap();
    let mut native = NativeScene::over(capture, 0);
    native.answer(7, 500, 41);
    for member in 0..2 {
        let mut row = native.row(41, 1, 7, 100, member);
        row.entry_count = 5;
        native.witness(vec![row]); // each placement publishes separately
    }
    assert_eq!(native.scene.coordinator.registry.edges().count(), 1);
    let initial = edge_count(&native, caller, "a.so");
    native.counts_read(Vec::new(), vec![(41, 1, 0, 7)]);
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        edge_count(&native, caller, "a.so"),
        initial + 2,
        "startup index refusal must also preserve the first physical pair's ordinary growth"
    );
    let before = edge_count(&native, caller, "a.so");
    native.counts_read(Vec::new(), vec![(41, 1, 1, 7)]);
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        edge_count(&native, caller, "a.so"),
        before + 2,
        "optional retirement metadata must not drop the already placed physical pair"
    );
    native.counts_read(Vec::new(), vec![(41, 1, 1, 9)]);
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(edge_count(&native, caller, "a.so"), before + 4);
    let key = PairKey::of(&native.row(41, 1, 7, 100, 1));
    assert!(matches!(
        native.scene.coordinator.pairs.pair_targets.get(&key),
        Some(PairTarget::Bound { .. })
    ));
    assert!(!native.scene.coordinator.recovery.recoveries.contains_key(&key));
    assert_eq!(native.scene.coordinator.recovery.recoveries.len(), 0);
    assert_eq!(
        native.scene.coordinator.pairs.count_ownership.retained_cells().2,
        1
    );
    assert!(
        native
            .scene
            .coordinator
            .registry
            .gaps()
            .iter()
            .any(|gap| gap.caller == Some(caller)
                && gap
                    .budget
                    .as_ref()
                    .is_some_and(|budget| budget.resource == "inventory_count_retirements"
                        && budget.limit == 1
                        && budget.requested == 2)),
        "the smaller optional retirement envelope is explicitly disclosed"
    );
    // Add a real second root sharing both physical count objects. The one
    // existing registry edge remains history; capacity cannot confer recovery.
    let b = fx::provider(&native.scene._dir, "b.so", "provider-b");
    let pins = fx::pass_pins(&[
        (&native.scene.path, "sha-a"),
        (&common, "sha-common"),
        (&b, "sha-b"),
    ]);
    let modules = [
        fx::module_with_targets(
            &pins,
            &native.scene.path,
            &[(&native.scene.path, 0x1000), (&common, 0x1000)],
        ),
        fx::module_with_targets(
            &pins,
            &b,
            &[(&native.scene.path, 0x1000), (&common, 0x1000)],
        ),
    ];
    let policy =
        crate::plan::AdmissionPolicy::Inventory(native.scene.coordinator.attach_set.budget());
    native
        .scene
        .coordinator
        .attach_set
        .absorb(&fx::lower_named(&modules, &pins, policy), &pins);
    native.counts_read(Vec::new(), vec![(41, 1, 0, 9), (41, 1, 1, 10)]);
    native.scene.coordinator.commit_batch(false).unwrap();
    native.counts_read(Vec::new(), vec![(41, 1, 0, 12), (41, 1, 1, 12)]);
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        edge_count(&native, caller, "a.so"),
        before + 4,
        "a pair without retirement metadata cannot continue through ownership ambiguity"
    );
    assert_eq!(native.scene.coordinator.recovery.recoveries.len(), 0);
    assert_eq!(
        native.scene.coordinator.pairs.count_ownership.retained_cells().2,
        1
    );
}

fn edge_count(native: &NativeScene, caller: CallerId, name: &str) -> u64 {
    let registry = &native.scene.coordinator.registry;
    registry
        .edges()
        .find(|edge| {
            edge.caller == caller
                && registry
                    .module(edge.module)
                    .is_some_and(|module| module.paths.iter().any(|path| path.ends_with(name)))
        })
        .expect("retained edge")
        .entry_count
}

pub(super) struct Scene {
    pub(super) native: NativeScene,
    pub(super) caller: CallerId,
    a: PathBuf,
    b: PathBuf,
    pins: crate::discovery::identity::PinnedObjects,
    generation: crate::inspect_system::MemberGeneration,
}
