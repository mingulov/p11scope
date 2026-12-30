
#[test]
fn cgroup_public_empty_valid_scope_is_empty_scoped_output() {
    let fixture = tempfile::tempdir().unwrap();
    let selected = fixture.path().join("owned-empty-scope");
    std::fs::create_dir(&selected).unwrap();
    std::fs::write(selected.join("cgroup.procs"), "").unwrap();
    let mut stdout = Vec::new();
    let result = run_public_selection(
        retained(crate::scope::cgroup(&selected).unwrap()),
        &[],
        None,
        None,
        None,
        &mut stdout,
    );
    assert_eq!(result.unwrap(), 0);
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(document["scope"], "cgroup");
    assert!(document["callers"].as_array().unwrap().is_empty());
    assert!(document["edges"].as_array().unwrap().is_empty());
}

#[test]
fn cgroup_public_retained_root_survives_operator_path_replacement() {
    let (fixture, child, old_coordinator) = cgroup_provider_scene();
    drop(old_coordinator);
    let selected = fixture.path().join("owned-scope");
    std::fs::create_dir(&selected).unwrap();
    std::fs::write(selected.join("cgroup.procs"), format!("{}\n", child.id())).unwrap();
    let original = crate::scope::cgroup(&selected).unwrap();
    std::fs::rename(&selected, fixture.path().join("retained-original")).unwrap();
    std::fs::create_dir(&selected).unwrap();
    std::fs::write(selected.join("cgroup.procs"), "").unwrap();
    let mut stdout = Vec::new();
    let result = run_public_selection(
        retained(original),
        &[fixture.path().join("scoped-provider.so")],
        None,
        None,
        None,
        &mut stdout,
    );
    assert_eq!(result.unwrap(), 0);
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(document["scope"], "cgroup");
    assert_eq!(document["callers"].as_array().unwrap().len(), 1);
    assert_eq!(document["callers"][0]["pid"], child.id());
    assert!(!document["edges"].as_array().unwrap().is_empty());
}

#[test]
fn cgroup_public_auto_fallback_keeps_retained_root_and_diagnostic_scope() {
    let (fixture, child, old_coordinator) = cgroup_provider_scene();
    drop(old_coordinator);
    let selected = fixture.path().join("owned-scope");
    std::fs::create_dir(&selected).unwrap();
    std::fs::write(selected.join("cgroup.procs"), format!("{}\n", child.id())).unwrap();
    let scope = crate::scope::cgroup(&selected).unwrap();
    let Scope::Cgroup {
        dir: expected_root, ..
    } = &scope
    else {
        unreachable!()
    };
    let expected_root = expected_root.clone();
    let prepared = Rc::new(std::cell::Cell::new(0));
    let prepare_calls = prepared.clone();
    let report = fixture.path().join("report.json");
    let events = fixture.path().join("events.jsonl");
    let diagnostic_directory = fixture.path().join("diagnostic-output");
    std::fs::create_dir(&diagnostic_directory).unwrap();
    let diagnostics = diagnostic_directory.join("diagnostics.jsonl");
    let mut stdout = Vec::new();
    let result = native_preparation_test::with(
        move |scope, _, _, _| {
            let crate::attach::capture::CaptureScope::Cgroup(scope) = scope else {
                panic!("native preparation requires the typed cgroup input");
            };
            assert!(
                Arc::ptr_eq(scope.root(), &expected_root),
                "same original root reaches native preparation"
            );
            prepare_calls.set(prepare_calls.get() + 1);
            anyhow::bail!("fixture native preparation unavailable")
        },
        || {
            run_public_selection(
                retained(scope),
                &[fixture.path().join("scoped-provider.so")],
                Some(&report),
                Some(&events),
                Some(&diagnostics),
                &mut stdout,
            )
        },
    );
    assert_eq!(result.unwrap(), 0);
    assert_eq!(prepared.get(), 1);
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(document["scope"], "cgroup");
    assert_eq!(document["callers"].as_array().unwrap().len(), 1);
    assert!(!document["edges"].as_array().unwrap().is_empty());
    assert!(
        document["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|gap| gap["subject"] == "native usage feed unavailable"
                && gap["reason"] == "fixture native preparation unavailable")
    );
    let diagnostics = std::fs::read_to_string(diagnostics).unwrap();
    let records: Vec<serde_json::Value> = diagnostics
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(records[0]["kind"], "header");
    assert_eq!(records[0]["scope"], "cgroup");
    assert_eq!(
        records.last().unwrap()["capture_outcome"],
        "native_unavailable"
    );
    assert!(!diagnostics.contains(&selected.to_string_lossy().to_string()));
}

#[test]
fn cgroup_runtime_precommit_exec_witness_invalidates_original_job_and_retires_old_only() {
    let (_fixture, child, mut coordinator) = cgroup_provider_scene();
    // Public startup activates exec coverage before the scoped admission.
    let (capture, log) = crate::inventory_capture::tests::cgroup_runtime_exec_lane(child.id());
    let mut lane = NativeLane::start(capture, &mut coordinator, LaneWindows::PROVISIONAL, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let initial = coordinator
        .cgroup_collector(
            CgroupWalkState::default(),
            CgroupWalkLimits::default(),
            CollectionControl::new(None),
            None,
            scopekit_cgroup::walk::CollectionProgress::new(),
        )
        .unwrap()();
    coordinator
        .apply_cgroup_collection(initial, now_ns())
        .unwrap();
    coordinator.commit_batch(false).unwrap();
    let initial = coordinator.take_cgroup_completion().unwrap();
    assert_eq!(initial.admitted, 1);
    let original = coordinator.adapter().live_id(child.id()).unwrap();
    assert!(coordinator.registry().edges().next().is_some());

    // The old witness binds only after a later lifecycle and health read.
    lane.after_cgroup_commit(&mut coordinator);
    coordinator.commit_batch(false).unwrap();
    assert_eq!(coordinator.registry().witness_census().pending, 1);
    lane.after_cgroup_commit(&mut coordinator);
    coordinator.commit_batch(false).unwrap();
    assert_eq!(coordinator.registry().witness_census().bound, 1);
    assert_eq!(coordinator.registry().witness_census().pending, 0);
    assert_eq!(
        coordinator.registry().edges().next().unwrap().entry_count,
        1
    );
    assert_eq!(coordinator.adapter().live_id(child.id()), Some(original));
    assert!(!coordinator.adapter().record(original).unwrap().retired);

    // The next image's actual row is pending when the next scoped job is
    // issued. Its later horizons arrive through production precommit service.
    lane.after_cgroup_commit(&mut coordinator);
    coordinator.commit_batch(false).unwrap();
    assert_eq!(coordinator.registry().witness_census().pending, 1);
    assert_eq!(coordinator.adapter().live_id(child.id()), Some(original));
    log.borrow_mut().clear();
    let mut driver = ObservedDriver::new(&mut coordinator, CollectionControl::new(None));
    driver.inner.cgroup_mut().as_mut().unwrap().continuation = Some(initial.state);
    driver.log = log.clone();
    let mut publications = 0;
    let result = run_classic_finalizing(
        &mut driver,
        Some(lane),
        &clock(&|| false),
        None,
        &mut |_, publication| {
            if let Publish::Pass { report, .. } = publication {
                publications += 1;
                assert_eq!(
                    report.scan_callers, 0,
                    "a precommit EXEC invalidates the original job's permit"
                );
                assert!(
                    !report
                        .events
                        .iter()
                        .any(|event| matches!(event, CallerEvent::Admitted { .. }))
                );
                assert!(report.events.iter().any(
                    |event| matches!(event, CallerEvent::Retired { id, .. } if *id == original)
                ));
            }
            Ok(())
        },
    );
    assert!(result.error.is_none(), "{:?}", result.error);
    assert_eq!(publications, 1);
    assert_eq!(driver.inner.coordinator().adapter().live_id(child.id()), None);
    assert!(
        driver
            .inner
            .coordinator()
            .adapter()
            .record(original)
            .unwrap()
            .retired
    );
    assert_eq!(
        driver.inner.coordinator().registry().caller_count(),
        1,
        "old history is retained without a successor"
    );
    let entries = log.borrow();
    let apply = entries.iter().position(|entry| entry == "apply").unwrap();
    let commit = entries.iter().position(|entry| entry == "commit").unwrap();
    assert!(
        entries[apply + 1..commit]
            .iter()
            .any(|entry| entry == "read"),
        "witness staging precedes scoped final commit: {entries:?}"
    );
}

/// In a cgroup, as in every scope, the first look decides when the watch
/// began, also when it found no library: one that a later look finds, in a
/// program that ran all along, was used before its hooks.
#[test]
fn a_library_that_a_later_look_finds_in_a_cgroup_came_after_the_beginning() {
    let (_fixture, child, mut coordinator) = cgroup_provider_scene();
    let (capture, _log) = crate::inventory_capture::tests::cgroup_runtime_exec_lane(child.id());
    let mut lane = NativeLane::start(capture, &mut coordinator, LaneWindows::PROVISIONAL, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let began = |coordinator: &InventoryCoordinator<OsProcessSource>| {
        let coverage = coordinator.coverage_for_test().capture().unwrap();
        coverage.watch_began_for_test()
    };
    assert_eq!(began(&coordinator), None, "nobody looked yet");
    lane.after_cgroup_commit(&mut coordinator);
    let beginning = began(&coordinator).expect("the first look found nothing to hook");
    let found = coordinator
        .cgroup_collector(
            CgroupWalkState::default(),
            CgroupWalkLimits::default(),
            CollectionControl::new(None),
            None,
            scopekit_cgroup::walk::CollectionProgress::new(),
        )
        .unwrap()();
    let looked_ns = now_ns();
    coordinator
        .apply_cgroup_collection(found, looked_ns)
        .unwrap();
    coordinator.commit_batch(false).unwrap();
    lane.after_cgroup_commit(&mut coordinator);
    assert_eq!(began(&coordinator), Some(beginning), "the first one stays");
    let edge = coordinator.registry().edges().next().unwrap();
    assert!(edge.mapping_first_seen_ns > beginning);
}
