
#[test]
fn selected_subset_refuses_uncovered_and_unloaded_providers() {
    let fixture = SelectedProviderFixture::new();
    let mut coordinator = coordinator();
    coordinator.set_semantic_manifests(vec![fixture.write_manifest("a.json")]);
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
        .scripted_module_edge(ModuleKey::physical(0, 0, 0, None, "/nowhere/x.so"), caller);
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
