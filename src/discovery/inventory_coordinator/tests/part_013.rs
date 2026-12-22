
#[test]
fn cgroup_operator_stop_mid_collection_publishes_scanned_member() {
    // True mid-worker stop: two provider members, the operator stop
    // lands as the second member's deep scan starts, after the first
    // member fully scanned. Only the scanned member publishes, with
    // the partial-scan gap; the unscanned member stays out.
    use crate::inspect_system::inventory_cgroup::{CollectionStage, collect_with};
    let (fixture, first, mut coordinator) = cgroup_provider_scene();
    let provider = coordinator.engine.module_hints[0].clone();
    let second = spawn_cgroup_provider_child(fixture.path(), &provider, "ready-second");
    std::fs::write(
        fixture.path().join("cgroup.procs"),
        format!("{}\n{}\n", first.id(), second.id()),
    )
    .unwrap();
    let control = CollectionControl::new(None);
    let worker_control = control.clone();
    let Scope::Cgroup { dir, .. } = &coordinator.engine.scope else {
        panic!("provider scene must hold a cgroup root");
    };
    let crate::discovery::scan::DiscoveryPolicy::Inventory(work) =
        coordinator.engine.budget.policy()
    else {
        panic!("cgroup inventory requires the Inventory work policy");
    };
    let request = CgroupCollectRequest {
        root: Arc::clone(dir),
        fence: coordinator.cgroup_pass.cgroup_fence.issue(),
        state: CgroupWalkState::default(),
        limits: CgroupWalkLimits::default(),
        control: control.clone(),
        max_scan_pids: None,
        scan_budget: coordinator.collector_budget(
            crate::discovery::scan::CaptureWorkBudget::for_inventory(work),
            false,
        ),
        observer: None,
        count_manifests: coordinator.count_manifests.clone(),
        prearm_prior: coordinator.prearm_watch.prearm_prior,
        progress: crate::scope::inventory_cgroup::CollectionProgress::new(),
        scripted_member_gaps: Vec::new(),
        scripted_member_gaps_only: None,
    };
    let hints = coordinator.engine.module_hints.clone();
    let hooks = coordinator.engine.hooks.clone();
    let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    let deep_scans = Cell::new(0);
    let collection = collect_with(request, &hints, &hooks, policy, &mut |stage| {
        if stage == CollectionStage::DeepScan {
            let seen = deep_scans.get() + 1;
            deep_scans.set(seen);
            if seen == 2 {
                worker_control.cancel();
            }
        }
    });
    assert_eq!(deep_scans.get(), 2, "the stop landed mid-collection");
    assert_eq!(
        collection.outcome(),
        ScopedCollectionOutcome::Cancelled(
            crate::scope::inventory_cgroup::CollectionStop::OperatorStop
        )
    );
    coordinator
        .apply_cgroup_collection(collection, 1_000)
        .unwrap();
    coordinator.commit_batch(false).unwrap();
    assert_eq!(
        coordinator.registry.caller_count(),
        1,
        "the scanned member publishes; the cut-off member stays out"
    );
    assert!(
        coordinator.registry.edges().next().is_some(),
        "the scanned member's module edge publishes"
    );
    let gaps: Vec<String> = coordinator
        .registry
        .gaps()
        .iter()
        .map(|gap| gap.subject.clone())
        .collect();
    assert!(
        gaps.iter()
            .any(|subject| subject == "collection incomplete (stopped by operator)"),
        "the partial scan names the operator stop: {gaps:?}"
    );
    let completion = coordinator.take_cgroup_completion().unwrap();
    assert_eq!(
        completion.outcome,
        ScopedCollectionOutcome::Cancelled(
            crate::scope::inventory_cgroup::CollectionStop::OperatorStop
        )
    );
    assert_eq!(completion.admitted, 1);
}

#[test]
fn cgroup_operator_stop_before_any_scan_stays_honest_empty() {
    // Healthy twin: the stop landed before traversal saw any member,
    // so nothing was collected and 0 callers is honest. No partial-scan
    // gap is claimed; the generic transaction gap names the cancel.
    let (_fixture, _child, mut coordinator) = cgroup_provider_scene();
    let control = CollectionControl::new(None);
    control.cancel();
    let collection = coordinator
        .cgroup_collector(
            CgroupWalkState::default(),
            CgroupWalkLimits::default(),
            control.clone(),
            None,
            crate::scope::inventory_cgroup::CollectionProgress::new(),
        )
        .unwrap()();
    assert_eq!(
        collection.member_pids().count(),
        0,
        "cancelled traversal saw no members"
    );
    coordinator
        .apply_cgroup_collection(collection, 1_000)
        .unwrap();
    coordinator.commit_batch(false).unwrap();
    assert_eq!(
        coordinator.registry.caller_count(),
        0,
        "nothing was seen, so 0 callers is honest"
    );
    let gaps: Vec<String> = coordinator
        .registry
        .gaps()
        .iter()
        .map(|gap| gap.subject.clone())
        .collect();
    assert!(
        gaps.iter()
            .any(|subject| subject == "cgroup scope transaction incomplete"),
        "the cancelled empty names its transaction gap: {gaps:?}"
    );
    assert!(
        !gaps
            .iter()
            .any(|subject| subject == "collection incomplete (stopped by operator)"),
        "no partial scan is claimed when nothing was seen: {gaps:?}"
    );
    let completion = coordinator.take_cgroup_completion().unwrap();
    assert_eq!(
        completion.outcome,
        ScopedCollectionOutcome::Cancelled(
            crate::scope::inventory_cgroup::CollectionStop::OperatorStop
        )
    );
    assert_eq!(completion.admitted, 0);
}

#[test]
fn cgroup_tiny_remaining_budget_stops_before_provider_preparation() {
    use crate::discovery::inventory_attach_set::provider_read_test;
    let (_fixture, child, mut coordinator) = cgroup_provider_scene();
    let limits = CgroupWalkLimits::default();
    let maximum = limits.work_units;
    let collection = coordinator
        .cgroup_collector(
            CgroupWalkState::default(),
            limits,
            CollectionControl::new(None),
            None,
            crate::scope::inventory_cgroup::CollectionProgress::new(),
        )
        .unwrap()();
    assert!(collection.preparation(child.id()).is_some());
    let remaining = maximum - collection.used_work();
    assert!(remaining > 1);
    assert!(collection.work().charge(remaining - 1));
    coordinator
        .apply_cgroup_collection(collection, 1_000)
        .unwrap();
    let reads = std::rc::Rc::new(std::cell::Cell::new(0));
    let counter = reads.clone();
    provider_read_test::observe(
        move || counter.set(counter.get() + 1),
        || coordinator.commit_batch(false).unwrap(),
    );
    assert_eq!(
        reads.get(),
        0,
        "no next provider identity read after allowance exhaustion"
    );
    assert_eq!(coordinator.adapter.len(), 0);
    assert_eq!(coordinator.attach_set.len(), 0);
    assert_ne!(
        coordinator.take_cgroup_completion().unwrap().outcome,
        ScopedCollectionOutcome::Complete
    );
}

#[test]
fn cgroup_exhausted_exec_fence_never_wraps_or_reads_provider_inputs() {
    use crate::discovery::inventory_attach_set::provider_read_test;
    let (_fixture, child, mut coordinator) = cgroup_provider_scene();
    let old = coordinator
        .cgroup_collector(
            CgroupWalkState::default(),
            CgroupWalkLimits::default(),
            CollectionControl::new(None),
            None,
            crate::scope::inventory_cgroup::CollectionProgress::new(),
        )
        .unwrap()();
    assert!(old.preparation(child.id()).is_some());
    coordinator.cgroup_pass.cgroup_fence.exhaust();
    coordinator.cgroup_pass.cgroup_fence.invalidate();
    let stale_work = old.work();
    assert!(!stale_work.charge(0));
    coordinator.apply_cgroup_collection(old, 1_000).unwrap();
    let reads = std::rc::Rc::new(std::cell::Cell::new(0));
    let counter = reads.clone();
    provider_read_test::observe(
        move || counter.set(counter.get() + 1),
        || coordinator.commit_batch(false).unwrap(),
    );
    let stale = coordinator.take_cgroup_completion().unwrap();
    assert_eq!(
        stale.outcome,
        ScopedCollectionOutcome::Incomplete(
            crate::inspect_system::inventory_cgroup::ScopedCollectionGap::GenerationChanged
        )
    );
    assert_eq!(reads.get(), 0);
    assert_eq!(coordinator.adapter.len(), 0);
    let fresh = coordinator
        .cgroup_collector(
            stale.state,
            CgroupWalkLimits::default(),
            CollectionControl::new(None),
            None,
            crate::scope::inventory_cgroup::CollectionProgress::new(),
        )
        .unwrap()();
    assert_eq!(fresh.member_pids().count(), 0);
    coordinator.apply_cgroup_collection(fresh, 2_000).unwrap();
    coordinator.commit_batch(false).unwrap();
    assert_eq!(coordinator.adapter.len(), 0);
    assert_eq!(coordinator.attach_set.len(), 0);
    assert_ne!(
        coordinator.take_cgroup_completion().unwrap().outcome,
        ScopedCollectionOutcome::Complete
    );
}

#[test]
fn hinted_cgroup_rescan_keeps_healthy_members_proven_beside_a_replaced_member() {
    use crate::discovery::scan::REPLACED_PROVIDER_REASON;
    // A `--module` (hinted) cgroup scan never mints a complete-scan
    // receipt. Its healthy members are still deep-scanned to
    // completion, so a second pass must keep their edges Mapped
    // (never "member was not scanned this pass"), while a member
    // whose provider file was replaced on disk beside them stays
    // unproven and carries the replaced-file gap on its own caller.
    let dir = tempfile::tempdir().unwrap();
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let source = manifest.join("crates/discover/tests/fixture/version_matrix.c");
    let provider = gcc(
        dir.path(),
        "scoped-provider.so",
        &source,
        &["-shared", "-fPIC", "-DLEGACY_MINOR=40"],
        &[],
    );
    // A distinct build so the replaced module never shares an
    // identity with the healthy members' provider.
    let replaced = gcc(
        dir.path(),
        "replaced-provider.so",
        &source,
        &["-shared", "-fPIC", "-DLEGACY_MINOR=41"],
        &[],
    );
    gcc(
        dir.path(),
        "scoped-driver",
        &manifest.join("tests/fixtures/catalog-driver.c"),
        &["-O2", "-Wall", "-Wextra", "-Werror"],
        &["-ldl"],
    );
    let healthy_a = spawn_cgroup_provider_child(dir.path(), &provider, "ready-a");
    let healthy_b = spawn_cgroup_provider_child(dir.path(), &provider, "ready-b");
    let gapped = spawn_cgroup_provider_child(dir.path(), &replaced, "ready-c");
    std::fs::write(
        dir.path().join("cgroup.procs"),
        format!("{}\n{}\n{}\n", healthy_a.id(), healthy_b.id(), gapped.id()),
    )
    .unwrap();
    let mut coordinator = InventoryCoordinator::new(
        crate::scope::cgroup(dir.path()).unwrap(),
        HookRegistry::builtin(),
        vec![provider.clone(), replaced.clone()],
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    coordinator.begin_capture_coverage(CaptureScopeCoverage::Cgroup);
    let first = coordinator
        .cgroup_collector(
            CgroupWalkState::default(),
            CgroupWalkLimits::default(),
            CollectionControl::new(None),
            None,
            crate::scope::inventory_cgroup::CollectionProgress::new(),
        )
        .unwrap()();
    coordinator.apply_cgroup_collection(first, 1_000).unwrap();
    coordinator.commit_batch(false).unwrap();
    let completion = coordinator.take_cgroup_completion().unwrap();
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    assert_eq!(completion.admitted, 3);
    let id = |coordinator: &InventoryCoordinator<OsProcessSource>, pid: u32| {
        coordinator
            .adapter
            .live_id(pid)
            .expect("every member was admitted")
    };
    let ids = [
        id(&coordinator, healthy_a.id()),
        id(&coordinator, healthy_b.id()),
        id(&coordinator, gapped.id()),
    ];
    let edges = |coordinator: &InventoryCoordinator<OsProcessSource>, caller: CallerId| {
        coordinator
            .registry
            .edges_of(caller)
            .map(|edge| (edge.mapping, edge.mapping_reason.clone()))
            .collect::<Vec<_>>()
    };
    for caller in ids {
        let found = edges(&coordinator, caller);
        assert!(!found.is_empty(), "the first pass maps {caller:?}");
        assert!(
            found
                .iter()
                .all(|(mapping, _)| *mapping == MappingState::Mapped),
            "the first pass maps {caller:?}: {found:?}"
        );
    }
    // Replace the gapped member's provider on disk while it runs:
    // its mapping now reads `(deleted)` with executable code.
    let staged = dir.path().join("replaced-provider.so.new");
    std::fs::copy(&replaced, &staged).unwrap();
    std::fs::rename(&staged, &replaced).unwrap();
    let second = coordinator
        .cgroup_collector(
            completion.state,
            CgroupWalkLimits::default(),
            CollectionControl::new(None),
            None,
            crate::scope::inventory_cgroup::CollectionProgress::new(),
        )
        .unwrap()();
    coordinator.apply_cgroup_collection(second, 2_000).unwrap();
    coordinator.commit_batch(false).unwrap();
    assert_eq!(
        coordinator.take_cgroup_completion().unwrap().outcome,
        ScopedCollectionOutcome::Complete,
        "the replaced-file gap stays on its member"
    );
    for caller in &ids[..2] {
        let found = edges(&coordinator, *caller);
        assert!(!found.is_empty(), "the healthy caller keeps its edges");
        for (mapping, reason) in &found {
            assert_eq!(
                *mapping,
                MappingState::Mapped,
                "a healthy hinted member stays proven: {found:?}"
            );
            assert!(
                !reason
                    .as_deref()
                    .is_some_and(|reason| reason.contains("not scanned")),
                "no false unscanned reason on a healthy member: {reason:?}"
            );
        }
    }
    let gapped_edges = edges(&coordinator, ids[2]);
    assert!(
        !gapped_edges.is_empty()
            && gapped_edges
                .iter()
                .all(|(mapping, _)| *mapping == MappingState::Uncertain),
        "the replaced member is not proven: {gapped_edges:?}"
    );
    let replaced_gaps = coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.reason == REPLACED_PROVIDER_REASON)
        .map(|gap| gap.caller)
        .collect::<Vec<_>>();
    assert_eq!(
        replaced_gaps,
        vec![Some(ids[2])],
        "the replaced-file gap carries only the replaced member's caller"
    );
}

#[test]
fn cgroup_admission_waits_for_true_commit_and_releases_original_after_publish() {
    let (_fixture, child, mut coordinator) = cgroup_os_scene();
    let pid = child.id();
    let collection = coordinator
        .cgroup_collector(
            CgroupWalkState::default(),
            CgroupWalkLimits::default(),
            CollectionControl::new(None),
            None,
            crate::scope::inventory_cgroup::CollectionProgress::new(),
        )
        .unwrap()();
    let original = collection
        .original_weak(pid)
        .expect("fresh begin retained the original child");
    coordinator
        .apply_cgroup_collection(collection, 1_000)
        .unwrap();
    assert_eq!(
        coordinator.adapter.len(),
        0,
        "preparation cannot mint an ID"
    );
    assert!(
        original.upgrade().is_some(),
        "pending state retains original custody"
    );
    assert!(coordinator.take_cgroup_completion().is_none());
    coordinator.commit_batch(false).unwrap();
    let completion = coordinator.take_cgroup_completion().unwrap();
    assert_eq!(completion.admitted, 1);
    let id = coordinator
        .adapter
        .live_id(pid)
        .expect("both fresh samples authorize the held generation");
    assert_eq!(completion.events, vec![CallerEvent::Admitted { id }]);
    assert!(
        original.upgrade().is_none(),
        "custody drops only after actual publication"
    );
    assert_eq!(
        coordinator.adapter.record(id).unwrap().authority,
        ImageAuthority::ScanPinned
    );
}

#[test]
fn cgroup_final_sample_occurs_after_apply_and_prevents_moved_member_admission() {
    let (fixture, child, mut coordinator) = cgroup_os_scene();
    let collection = coordinator
        .cgroup_collector(
            CgroupWalkState::default(),
            CgroupWalkLimits::default(),
            CollectionControl::new(None),
            None,
            crate::scope::inventory_cgroup::CollectionProgress::new(),
        )
        .unwrap()();
    assert_eq!(
        collection.member_pids().collect::<Vec<_>>(),
        vec![child.id()]
    );
    coordinator
        .apply_cgroup_collection(collection, 1_000)
        .unwrap();
    std::fs::write(fixture.path().join("cgroup.procs"), b"").unwrap();
    coordinator.commit_batch(false).unwrap();
    assert_eq!(coordinator.adapter.len(), 0);
    assert_eq!(coordinator.registry.edges().count(), 0);
    assert!(coordinator.take_target_delta().endpoints.is_empty());
    let completion = coordinator.take_cgroup_completion().unwrap();
    assert_eq!(completion.admitted, 0);
    assert_ne!(completion.outcome, ScopedCollectionOutcome::Complete);
}

#[test]
fn cgroup_stop_after_apply_publishes_scan_only_without_complete_receipt() {
    // Data-always (F1): a stop after apply still
    // publishes the scanned member scan-only with the partial-scan
    // gap; only the complete-scope receipt stays withheld (no
    // end-sample proof, no attach, original custody released).
    let (_fixture, child, mut coordinator) = cgroup_os_scene();
    let control = CollectionControl::new(None);
    let collection = coordinator
        .cgroup_collector(
            CgroupWalkState::default(),
            CgroupWalkLimits::default(),
            control.clone(),
            None,
            crate::scope::inventory_cgroup::CollectionProgress::new(),
        )
        .unwrap()();
    let original = collection.original_weak(child.id()).unwrap();
    coordinator
        .apply_cgroup_collection(collection, 1_000)
        .unwrap();
    control.cancel();
    coordinator.commit_batch(false).unwrap();
    assert_eq!(
        coordinator.adapter.len(),
        1,
        "the scanned member publishes scan-only instead of discarding"
    );
    let gaps: Vec<String> = coordinator
        .registry
        .gaps()
        .iter()
        .map(|gap| gap.subject.clone())
        .collect();
    assert!(
        gaps.iter()
            .any(|subject| subject == "collection incomplete (stopped by operator)"),
        "the partial scan names the operator stop: {gaps:?}"
    );
    assert!(original.upgrade().is_none());
    assert_eq!(
        coordinator.take_cgroup_completion().unwrap().outcome,
        ScopedCollectionOutcome::Cancelled(
            crate::scope::inventory_cgroup::CollectionStop::OperatorStop
        )
    );
}

#[test]
fn cgroup_generation_exit_after_preparation_never_mints_a_caller() {
    let (_fixture, child, mut coordinator) = cgroup_os_scene();
    let collection = coordinator
        .cgroup_collector(
            CgroupWalkState::default(),
            CgroupWalkLimits::default(),
            CollectionControl::new(None),
            None,
            crate::scope::inventory_cgroup::CollectionProgress::new(),
        )
        .unwrap()();
    assert_eq!(
        collection.member_pids().collect::<Vec<_>>(),
        vec![child.id()]
    );
    coordinator
        .apply_cgroup_collection(collection, 1_000)
        .unwrap();
    drop(child); // RAII kills and reaps only the owned process.
    coordinator.commit_batch(false).unwrap();
    assert_eq!(coordinator.adapter.len(), 0);
    assert_ne!(
        coordinator.take_cgroup_completion().unwrap().outcome,
        ScopedCollectionOutcome::Complete
    );
}

#[test]
fn cgroup_same_image_reentry_keeps_the_original_caller_id() {
    let (fixture, child, mut coordinator) = cgroup_os_scene();
    let pid = child.id();
    let mut state = CgroupWalkState::default();
    let mut admitted = None;
    for (pass, members) in [format!("{pid}\n"), String::new(), format!("{pid}\n")]
        .into_iter()
        .enumerate()
    {
        std::fs::write(fixture.path().join("cgroup.procs"), members).unwrap();
        let collection = coordinator
            .cgroup_collector(
                state,
                CgroupWalkLimits::default(),
                CollectionControl::new(None),
                None,
                crate::scope::inventory_cgroup::CollectionProgress::new(),
            )
            .unwrap()();
        coordinator
            .apply_cgroup_collection(collection, 1_000 + pass as u64)
            .unwrap();
        coordinator.commit_batch(false).unwrap();
        let completion = coordinator.take_cgroup_completion().unwrap();
        state = completion.state;
        let current = coordinator.adapter.live_id(pid).unwrap();
        if pass == 0 {
            admitted = Some(current);
            assert_eq!(completion.admitted, 1);
        } else {
            assert_eq!(Some(current), admitted);
            assert_eq!(completion.admitted, 0);
        }
        assert!(
            !coordinator.adapter.record(current).unwrap().retired,
            "mere scope movement does not prove exit"
        );
    }
    assert_eq!(coordinator.adapter.len(), 1);
}

#[test]
fn cgroup_partial_candidate_passes_eventually_admit_a_later_member() {
    let (fixture, child, mut coordinator) = cgroup_os_scene();
    let pid = child.id();
    std::fs::write(
        fixture.path().join("cgroup.procs"),
        format!("4000000000\n4000000001\n4000000002\n{pid}\n"),
    )
    .unwrap();
    let mut state = CgroupWalkState::default();
    let mut reached = false;
    for pass in 0..6 {
        let limits = CgroupWalkLimits {
            members: 1,
            ..CgroupWalkLimits::default()
        };
        let collection = coordinator
            .cgroup_collector(
                state,
                limits,
                CollectionControl::new(None),
                Some(1),
                crate::scope::inventory_cgroup::CollectionProgress::new(),
            )
            .unwrap()();
        coordinator
            .apply_cgroup_collection(collection, 1_000 + pass)
            .unwrap();
        coordinator.commit_batch(false).unwrap();
        let completion = coordinator.take_cgroup_completion().unwrap();
        assert_ne!(
            completion.outcome,
            ScopedCollectionOutcome::Complete,
            "partial passes never union into complete scope absence"
        );
        state = completion.state;
        if coordinator.adapter.live_id(pid).is_some() {
            reached = true;
            break;
        }
    }
    assert!(
        reached,
        "later candidate can be admitted when both fresh samples and scan fit"
    );
    assert_eq!(coordinator.adapter.len(), 1);
}

#[test]
fn cgroup_wrong_root_and_legacy_catalog_jobs_cannot_supply_authority() {
    let (_fixture, _child, mut coordinator) = cgroup_os_scene();
    assert!(
        coordinator.collector(
            InventoryScope::System,
            None,
            crate::scope::inventory_cgroup::CollectionProgress::new()
        )()
        .is_err()
    );
    let (_other_fixture, _, mut other) = cgroup_os_scene();
    let collection = other
        .cgroup_collector(
            CgroupWalkState::default(),
            CgroupWalkLimits::default(),
            CollectionControl::new(None),
            None,
            crate::scope::inventory_cgroup::CollectionProgress::new(),
        )
        .unwrap()();
    assert!(
        coordinator
            .apply_cgroup_collection(collection, 1_000)
            .is_err()
    );
    assert_eq!(coordinator.adapter.len(), 0);
}

#[test]
fn cgroup_catalog_without_transaction_cannot_admit_a_fresh_outside_caller() {
    let (_fixture, child, mut coordinator) = cgroup_os_scene();
    let catalog = crate::inspect_system::collect_pid(
        child.id(),
        &[],
        &HookRegistry::builtin(),
        crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget()),
    )
    .unwrap();
    assert!(
        catalog
            .processes
            .iter()
            .any(|process| process.pid == child.id() && process.status.attributable()),
        "the unscoped catalog actually observed the positive child"
    );
    coordinator.apply_catalog(
        catalog,
        &mut UnavailableImageGuard,
        &mut ScanOnlyIdentity,
        u64::MAX,
        1_000,
    );
    coordinator.commit_batch(false).unwrap();
    assert_eq!(coordinator.adapter.len(), 0);
    assert_eq!(coordinator.registry.edges().count(), 0);
}

#[test]
fn cgroup_native_exec_invalidates_pending_transaction_even_with_unchanged_scalars() {
    let child = crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
    let pid = child.id();
    let mut scene = CaptureScene::new(2);
    scene.source.spawn_matching_process(pid);
    let birth = scene.source.start_time(pid).unwrap();
    let caller = scene
        .coordinator
        .adapter
        .admit(pid, ImageAuthority::ScanPinned, 50)
        .unwrap();
    scene.project(pid, 60);
    scene.coordinator.commit_batch(false).unwrap();
    std::fs::write(scene._dir.path().join("cgroup.procs"), format!("{pid}\n")).unwrap();
    scene.coordinator.engine.scope = crate::scope::cgroup(scene._dir.path()).unwrap();
    scene
        .coordinator
        .begin_capture_coverage(CaptureScopeCoverage::Cgroup);
    scene.attach_all(100, ScopeCustody::CgroupHeld);
    let mut native = NativeScene::over(scene, 0);
    native.answer(pid, birth, 41);
    native.witness(vec![native.row(41, 1, pid, 100, 0)]);
    let collection = native
        .scene
        .coordinator
        .cgroup_collector(
            CgroupWalkState::default(),
            CgroupWalkLimits::default(),
            CollectionControl::new(None),
            None,
            crate::scope::inventory_cgroup::CollectionProgress::new(),
        )
        .unwrap()();
    assert!(
        collection
            .preparation(pid)
            .is_some_and(|preparation| preparation.check()),
        "the pending scan transaction is usable before EXEC invalidation"
    );
    let before = native
        .scene
        .coordinator
        .adapter
        .record(caller)
        .unwrap()
        .exe
        .clone();
    native
        .scene
        .coordinator
        .apply_cgroup_collection(collection, 2_000)
        .unwrap();
    native.witness(vec![native.row(41, 2, pid, 200, 1)]);
    assert_eq!(
        native.scene.source.exe_identity(pid),
        before,
        "same scalar executable identity cannot reconstruct the invalidated proof"
    );
    assert!(
        native
            .scene
            .coordinator
            .adapter
            .record(caller)
            .unwrap()
            .retired
    );
    assert_eq!(native.scene.coordinator.adapter.live_id(pid), None);
    assert_eq!(native.scene.coordinator.adapter.len(), 1);
    assert_eq!(
        native
            .scene
            .coordinator
            .registry
            .edges()
            .find(|edge| edge.caller == caller)
            .unwrap()
            .mapping,
        MappingState::Ended
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .take_cgroup_completion()
            .unwrap()
            .admitted,
        0
    );
}
