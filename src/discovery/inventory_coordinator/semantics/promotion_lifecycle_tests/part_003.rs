#[test]
fn selected_subset_refuses_uncovered_and_unloaded_providers() {
    let fixture = ProviderFixture::new();
    let mut coordinator = coordinator();
    coordinator.set_semantic_manifests(vec![fixture.write_manifest()]);
    let caller = admit_self(&mut coordinator);
    // A live module whose key no retained manifest pins: no
    // permission covers the pair.
    let foreign = coordinator
        .registry_mut()
        .scripted_module_edge(module_key(999), caller);
    let err = coordinator
        .prepare_selected_subset(foreign)
        .expect_err("uncovered provider refuses");
    assert_eq!(err, PromotionRefusal::ManifestUnavailable);
    // An unknown module never reaches the permission lookup.
    let err = coordinator
        .prepare_selected_subset(ModuleId(999))
        .expect_err("unknown module refuses");
    assert_eq!(err, PromotionRefusal::ProviderUnloaded);
    // Neither does a non-physical module key: retained
    // permissions are physical-file-keyed.
    let unidentified = coordinator
        .registry_mut()
        .scripted_module_edge(
            ModuleKey::Unidentified {
                path: "/nowhere/x.so".to_string(),
            },
            caller,
        );
    let err = coordinator
        .prepare_selected_subset(unidentified)
        .expect_err("non-physical key refuses");
    assert_eq!(err, PromotionRefusal::ManifestUnavailable);
}

#[test]
fn selected_custody_establishes_live_original() {
    let mut coordinator = coordinator();
    let caller = admit_self(&mut coordinator);
    let (original, incarnation) = coordinator
        .prepare_selected_caller_custody(caller)
        .expect("live caller establishes custody");
    assert_eq!(original.pid(), std::process::id());
    let record = coordinator.adapter().record(caller).expect("record");
    assert_eq!(incarnation, record.incarnation);
    assert!(
        !original.original_exited().expect("exit reads"),
        "the established original is live"
    );
}

#[test]
fn selected_custody_refuses_unknown_and_retired() {
    let mut coordinator = coordinator();
    let err = coordinator
        .prepare_selected_caller_custody(CallerId(999))
        .err()
        .expect("unknown caller refuses");
    assert_eq!(err, PromotionRefusal::UnknownCaller);
    let mut child = LiveChild::spawn();
    let observed = BTreeSet::from([child.pid()]);
    let events =
        coordinator
            .adapter_mut()
            .reconcile(&observed, &mut |_| ImageAuthority::ScanPinned, 100);
    coordinator.apply_reconcile_events(&events, 100);
    let caller = coordinator
        .adapter()
        .live_id(child.pid())
        .expect("the live child admits");
    child.kill_and_wait();
    let events = coordinator.adapter_mut().reconcile(
        &BTreeSet::new(),
        &mut |_| ImageAuthority::ScanPinned,
        200,
    );
    coordinator.apply_reconcile_events(&events, 200);
    assert!(
        coordinator
            .adapter()
            .record(caller)
            .expect("record kept")
            .retired,
        "reconcile retires the exited child"
    );
    let err = coordinator
        .prepare_selected_caller_custody(caller)
        .err()
        .expect("retired caller refuses");
    assert_eq!(err, PromotionRefusal::CallerRetired);
}

/// The semantic capture watches the manifests' files before any scan has put
/// them into the attach set: from then on a collection knows them.
#[test]
fn a_collection_knows_the_files_the_manifests_pin() {
    let fixture = ProviderFixture::new();
    let id = fixture.pins.pinned().next().expect("one pinned object").id;
    let file = fixture.pins.file_for(id).expect("its file");
    let key = fixture
        .pins
        .retain_inventory_target(id)
        .expect("an unchanged file")
        .object_key();
    let mut coordinator = coordinator();
    coordinator.set_semantic_manifests(vec![fixture.write_manifest()]);
    let known = |coordinator: &InventoryCoordinator<OsProcessSource>| {
        coordinator
            .collector_budget(crate::discovery::scan::CaptureWorkBudget::default(), true)
            .kernel_anchor_exclusions()
            .excludes(&BTreeSet::from([key]), &file)
    };
    assert!(!known(&coordinator), "nothing is loaded yet");
    let _ = coordinator.prepare_semantic_subset();
    assert!(known(&coordinator));
}
