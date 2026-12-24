
/// Rejection side of the empty-churn fast path: churn that carries modules —
/// incoming on a refreshed or admitted view, or committed on a removed view —
/// must still run the full O(retained) rebuild. With the full rebuild forced
/// to fail, every arm returns the forced-failure error; a weakened condition
/// that accepts module churn takes the fast path instead and returns Ok.
#[test]
fn module_churn_still_rebuilds() {
    let retained_views = || {
        (0..10)
            .map(|id| ProcessView::open(ProcessViewId::for_test(id), std::process::id()).unwrap())
            .collect::<Vec<_>>()
    };
    let admitted_views = || {
        (10..15)
            .map(|id| {
                (
                    ProcessView::open(ProcessViewId::for_test(id), std::process::id()).unwrap(),
                    Vec::new(),
                    PinnedObjects::empty(),
                )
            })
            .collect::<Vec<_>>()
    };
    // Refreshed-with-modules arm: one incoming module on a refreshed view.
    {
        let mut engine = lifecycle_discovered(retained_views());
        engine.publish.plan_rebuild_stable = true;
        engine.apply_knobs.fail_full_candidate_rebuild_for_test = true;
        let removed: BTreeSet<ProcessViewId> =
            [ProcessViewId::for_test(0), ProcessViewId::for_test(1)].into_iter().collect();
        let mut module = overlay_module(overlay_key(90));
        module.view = ProcessViewId::for_test(2);
        let refreshed: Vec<(ProcessViewId, Vec<ScannedModule>, PinnedObjects)> = vec![
            (ProcessViewId::for_test(2), vec![module], PinnedObjects::empty()),
            (ProcessViewId::for_test(3), Vec::new(), PinnedObjects::empty()),
        ];
        let err = match engine.inventory_candidate(
            &removed,
            &refreshed,
            &admitted_views(),
            Vec::new(),
            &BTreeSet::new(),
        ) {
            Ok(_) => panic!("a module-carrying refresh must reach the full rebuild"),
            Err(err) => err,
        };
        assert!(
            err.to_string().contains("test-forced full rebuild failure"),
            "refreshed-with-modules arm takes the full path: {err:?}"
        );
    }
    // New-view-with-modules arm: one incoming module on an admitted view.
    {
        let mut engine = lifecycle_discovered(retained_views());
        engine.publish.plan_rebuild_stable = true;
        engine.apply_knobs.fail_full_candidate_rebuild_for_test = true;
        let removed: BTreeSet<ProcessViewId> =
            [ProcessViewId::for_test(0), ProcessViewId::for_test(1)].into_iter().collect();
        let refreshed: Vec<(ProcessViewId, Vec<ScannedModule>, PinnedObjects)> = [2, 3]
            .into_iter()
            .map(|id| (ProcessViewId::for_test(id), Vec::new(), PinnedObjects::empty()))
            .collect();
        let mut new_views = admitted_views();
        let mut module = overlay_module(overlay_key(91));
        module.view = ProcessViewId::for_test(10);
        new_views[0].1.push(module);
        let err = match engine.inventory_candidate(
            &removed,
            &refreshed,
            &new_views,
            Vec::new(),
            &BTreeSet::new(),
        ) {
            Ok(_) => panic!("a module-carrying admission must reach the full rebuild"),
            Err(err) => err,
        };
        assert!(
            err.to_string().contains("test-forced full rebuild failure"),
            "new-view-with-modules arm takes the full path: {err:?}"
        );
    }
    // Removed-with-committed-modules arm: the removed view has a committed
    // module, so the old-module scan rejects the fast path.
    {
        let (mut engine, module, _, _) = engine_with_overlay(42);
        engine.publish.plan_rebuild_stable = true;
        engine.apply_knobs.fail_full_candidate_rebuild_for_test = true;
        let removed: BTreeSet<ProcessViewId> = [module.view].into_iter().collect();
        let err = match engine.inventory_candidate(&removed, &[], &[], Vec::new(), &BTreeSet::new())
        {
            Ok(_) => panic!("removing a view with committed modules must rebuild"),
            Err(err) => err,
        };
        assert!(
            err.to_string().contains("test-forced full rebuild failure"),
            "removed-with-committed-modules arm takes the full path: {err:?}"
        );
    }
}

/// Backing files for the pinned-churn fixture. Created once per test so two
/// engines built from the same directory pin the same files with identical
/// identities (rewriting would change ctime and thus the pin).
fn pinned_churn_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for name in [
        "removed.so",
        "refreshed.so",
        "retained.so",
        "refreshed-new.so",
        "new-view.so",
    ] {
        overlay_backing_file(&dir, name);
    }
    dir
}

/// Committed state with pins on every churn arm: views 60 (removed) and 62
/// (refreshed) hold pins but no modules, view 64 holds one committed module
/// plus its pins, and fresh pins wait for the refreshed view (minor 66) and
/// the admitted view 70 (minor 68). Every pin set is a distinct real file
/// with scan-time ownership, so each remove/replace/absorb move changes the
/// committed store.
struct PinnedChurnEngine {
    engine: Engine,
    committed: PinnedObjects,
    refresh_pins: PinnedObjects,
    new_pins: PinnedObjects,
}
fn pinned_churn_engine(dir: &tempfile::TempDir) -> PinnedChurnEngine {
    let views: Vec<ProcessView> = [60, 62, 64]
        .into_iter()
        .map(|id| ProcessView::open(ProcessViewId::for_test(id), std::process::id()).unwrap())
        .collect();
    let mut engine = lifecycle_discovered(views);
    let pin_set = |name: &str, minor: u64| {
        let path = dir.path().join(name);
        let key = overlay_key(minor);
        let pins = overlay_real_scan_pin(&path, Some(key), 900 + minor, OVERLAY_SHA);
        assert_eq!(pins.pinned().count(), 1, "{name} pins one object");
        (path, key, pins)
    };
    for (view, name, minor) in [
        (ProcessViewId::for_test(60), "removed.so", 60),
        (ProcessViewId::for_test(62), "refreshed.so", 62),
        (ProcessViewId::for_test(64), "retained.so", 64),
    ] {
        let (path, key, mut pins) = pin_set(name, minor);
        record_scan_ownership(&mut pins, view, key, path.to_str().unwrap());
        let skipped = engine.publish.pinned.absorb(pins);
        assert!(skipped.is_empty(), "{skipped:?}");
    }
    assert_eq!(engine.publish.pinned.pinned().count(), 3);
    let mut retained_module = overlay_module(overlay_key(64));
    retained_module.path = dir.path().join("retained.so").display().to_string();
    retained_module.tables[0].entries = overlay_entries(&retained_module, first_offsets(1));
    let (modules, skipped) =
        bind_scanned_modules(std::slice::from_ref(&retained_module), &mut engine.publish.pinned);
    assert!(skipped.is_empty(), "{skipped:?}");
    assert_eq!(modules.len(), 1, "the retained view commits one module");
    engine.publish.modules = modules;
    engine.publish.plan = plan::build_from_reconciled_modules(&engine.publish.modules);
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    engine.publish_current_capture_facts().unwrap();
    engine.publish.plan_rebuild_stable = true;
    let committed = engine.publish.pinned.clone();
    let (refresh_path, refresh_key, mut refresh_pins) = pin_set("refreshed-new.so", 66);
    record_scan_ownership(
        &mut refresh_pins,
        ProcessViewId::for_test(62),
        refresh_key,
        refresh_path.to_str().unwrap(),
    );
    let (new_path, new_key, mut new_pins) = pin_set("new-view.so", 68);
    record_scan_ownership(
        &mut new_pins,
        ProcessViewId::for_test(70),
        new_key,
        new_path.to_str().unwrap(),
    );
    PinnedChurnEngine {
        engine,
        committed,
        refresh_pins,
        new_pins,
    }
}

/// The single pin carrying `key`, matched by identity key rather than the
/// store-local id so separately built engines compare exactly.
fn pin_with_key(pins: &PinnedObjects, key: ObjectKey, role: &str) -> PinnedObjectId {
    let mut found = None;
    for pin in pins.pinned() {
        if pin.key == key {
            assert!(found.is_none(), "duplicate {role} pin for the key");
            found = Some(pin.id);
        }
    }
    found.expect("a pin for the expected key")
}

/// Pin-move exactness for the empty-churn fast path. The direct leg asserts
/// the moved set exactly: the retained survivor keeps its identity and
/// sources, the fresh refresh and admission pins arrive with theirs, and the
/// removed and replaced pins are gone. The equivalence leg runs the same
/// input through the full rebuild (kill switch) and compares pins pin by
/// pin. Deleting the move loops leaves the stale pins in place and the
/// fresh pins missing, failing both legs.
#[test]
fn empty_churn_moves_pins_exactly() {
    let dir = pinned_churn_dir();
    let mut fast = pinned_churn_engine(&dir);
    let mut full = pinned_churn_engine(&dir);
    full.engine.set_disable_empty_tick_fast_path_for_test(true);
    fast.engine.apply_knobs.fail_full_candidate_rebuild_for_test = true;
    let removed: BTreeSet<ProcessViewId> = [ProcessViewId::for_test(60)].into_iter().collect();
    let fast_before = loader_planning_operation_counts(&fast.engine);
    let full_before = loader_planning_operation_counts(&full.engine);
    let run = |built: &mut PinnedChurnEngine| {
        let refreshed = vec![(ProcessViewId::for_test(62), Vec::new(), built.refresh_pins.clone())];
        let new_views = vec![(
            ProcessView::open(ProcessViewId::for_test(70), std::process::id()).unwrap(),
            Vec::new(),
            built.new_pins.clone(),
        )];
        built.engine.inventory_candidate(
            &removed,
            &refreshed,
            &new_views,
            Vec::new(),
            &BTreeSet::new(),
        )
    };
    let candidate = run(&mut fast).expect("empty churn with pins takes the fast path");
    let rebuilt = run(&mut full).expect("the full path rebuilds identical input");
    assert_eq!(
        loader_planning_operation_counts(&fast.engine),
        fast_before,
        "the fast path rebuilds nothing"
    );
    assert_eq!(
        loader_planning_operation_counts(&full.engine),
        (full_before.0 + 1, full_before.1 + 1),
        "the full path rebuilt once, pinning the kill switch"
    );
    assert_eq!(
        candidate.pinned.pinned().count(),
        3,
        "removed and replaced pins leave, fresh pins arrive"
    );
    let expect_moved = |expected: &PinnedObjects, key: ObjectKey, role: &str| {
        let from = pin_with_key(expected, key, role);
        let into = pin_with_key(&candidate.pinned, key, role);
        assert!(
            expected.exactly_matches(from, &candidate.pinned, into),
            "{role} pin keeps its identity"
        );
        assert_eq!(
            expected.sources(from),
            candidate.pinned.sources(into),
            "{role} pin keeps its sources"
        );
    };
    expect_moved(&fast.committed, overlay_key(64), "retained");
    expect_moved(&fast.refresh_pins, overlay_key(66), "refreshed");
    expect_moved(&fast.new_pins, overlay_key(68), "admitted");
    assert!(
        candidate
            .pinned
            .pinned()
            .all(|pin| pin.key != overlay_key(60)),
        "removed view pins leave"
    );
    assert!(
        candidate
            .pinned
            .pinned()
            .all(|pin| pin.key != overlay_key(62)),
        "replaced view pins leave"
    );
    assert_eq!(
        candidate.pinned.pinned().count(),
        rebuilt.pinned.pinned().count(),
        "both paths move the same pins"
    );
    for pin in candidate.pinned.pinned() {
        let other = pin_with_key(&rebuilt.pinned, pin.key, "full-path twin");
        assert!(
            candidate
                .pinned
                .exactly_matches(pin.id, &rebuilt.pinned, other),
            "the full path moves the same pin"
        );
        assert_eq!(
            candidate.pinned.sources(pin.id),
            rebuilt.pinned.sources(other),
            "the full path keeps the same sources"
        );
    }
    assert!(
        candidate.delta.new.is_empty()
            && candidate.delta.replace.is_empty()
            && candidate.delta.retire.is_empty(),
        "no plan change: {:?}",
        candidate.delta
    );
    assert_eq!(
        candidate.modules, fast.engine.publish.modules,
        "the committed modules ride along"
    );
    assert_eq!(
        candidate.views, rebuilt.views,
        "both paths report the same views"
    );
}

/// The fast path reuses committed modules/plan while committing moved pins,
/// so pin-side identity consequences land a tick later than the full path
/// would derive them. The commit's stability gate bounds that deferral to
/// one tick: committing a candidate with real pin moves clears
/// plan_rebuild_stable, and the next tick takes the full path from the
/// committed moved pins. A commit that reproduces the pins preserves
/// stability, proving the moves are what force the rebuild.
#[test]
fn pin_moves_force_a_full_rebuild_on_the_next_tick() {
    let dir = pinned_churn_dir();
    let mut built = pinned_churn_engine(&dir);
    built.engine.apply_knobs.fail_full_candidate_rebuild_for_test = true;
    let removed: BTreeSet<ProcessViewId> = [ProcessViewId::for_test(60)].into_iter().collect();
    let refreshed = vec![(ProcessViewId::for_test(62), Vec::new(), built.refresh_pins.clone())];
    let admitted = ProcessView::open(ProcessViewId::for_test(70), std::process::id()).unwrap();
    let new_views = vec![(
        ProcessView::open(ProcessViewId::for_test(70), std::process::id()).unwrap(),
        Vec::new(),
        built.new_pins.clone(),
    )];
    let candidate = built
        .engine
        .inventory_candidate(
            &removed,
            &refreshed,
            &new_views,
            Vec::new(),
            &BTreeSet::new(),
        )
        .expect("empty churn with pins takes the fast path");
    assert!(
        !Engine::pins_match_for_stability(&candidate.pinned, &built.engine.publish.pinned),
        "the moved pins fail the stability comparison"
    );
    // The admitted view rides as extra_views, the production tick shape, so
    // admission does not mistake the newcomer for a stale generation.
    let mut additions_allowed = true;
    let outcome = built
        .engine
        .apply_candidate(
            &mut ScriptedSession::default(),
            candidate,
            &mut additions_allowed,
            false,
            &[&admitted],
        )
        .unwrap();
    assert_eq!(outcome.disposition, ApplyDisposition::Accepted);
    assert!(additions_allowed);
    assert!(
        !built.engine.publish.plan_rebuild_stable,
        "committing real pin moves clears stability"
    );
    let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
    let err = match built
        .engine
        .inventory_candidate(&empty, &[], &[], Vec::new(), &empty)
    {
        Ok(_) => panic!("the next tick rebuilds from the committed moved pins"),
        Err(err) => err,
    };
    assert!(
        err.to_string().contains("test-forced full rebuild failure"),
        "the next tick takes the full path: {err:?}"
    );
    let mut idle = pinned_churn_engine(&dir);
    let settled = idle
        .engine
        .inventory_candidate(&empty, &[], &[], Vec::new(), &empty)
        .expect("an idle tick reuses the committed candidate");
    apply_loader_planning_candidate(&mut idle.engine, settled);
    assert!(
        idle.engine.publish.plan_rebuild_stable,
        "a commit that reproduces the pins preserves stability"
    );
}
fn queued_record_with_case(case_id: u8) -> QueuedDiscoveryRecord {
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.case_id = case_id;
    QueuedDiscoveryRecord {
        record,
        terminal_owner: None,
        terminal_exports: Vec::new(),
    }
}

/// Restoring a backlog quantum to the head of the pending queue must keep
/// exact FIFO order: the restored prefix first, in its own order, then the
/// records that were already waiting. The one-move prepend must agree
/// with inserting the prefix one record at a time at position 0.
#[test]
fn prepend_queued_records_keeps_exact_fifo_order() {
    for (front_cases, queue_cases) in [
        (vec![], vec![]),
        (vec![], vec![10, 11]),
        (vec![1, 2, 3], vec![]),
        (vec![1], vec![10]),
        (vec![1, 2, 3], vec![10, 11, 12, 13]),
    ] {
        let front: Vec<QueuedDiscoveryRecord> = front_cases
            .iter()
            .map(|case| queued_record_with_case(*case))
            .collect();
        let mut naive: Vec<QueuedDiscoveryRecord> = queue_cases
            .iter()
            .map(|case| queued_record_with_case(*case))
            .collect();
        front_cases
            .iter()
            .rev()
            .for_each(|case| naive.insert(0, queued_record_with_case(*case)));
        let mut queue: Vec<QueuedDiscoveryRecord> = queue_cases
            .iter()
            .map(|case| queued_record_with_case(*case))
            .collect();
        prepend_queued_records(&mut queue, front);
        assert_eq!(
            queue.iter().map(|q| q.record.case_id).collect::<Vec<_>>(),
            naive.iter().map(|q| q.record.case_id).collect::<Vec<_>>(),
            "front {front_cases:?} ahead of queue {queue_cases:?}"
        );
    }
}

/// An EXEC can use the last work in a frame while loader hits from that
/// same batch still name its old context. Retirement must wait for those
/// already-collected hits; deferral cannot invalidate their authority.
#[test]
fn frame_deferred_loader_records_keep_their_context_until_dispatch() {
    let (_fixture, mut engine, context, record, mut session) = armed_seed_route(1);
    let view = engine.view_table.views[0].id();
    let pid = engine.view_table.views[0].pid();
    let mut pending_views = PendingViewRetirements::new();
    assert_eq!(
        engine.dispatch_lifecycle_record(
            &mut ScriptedSession::default(),
            &exec_record_for(pid),
            &mut pending_views
        ),
        Some(view)
    );
    assert_eq!(
        pending_views.get(&view),
        Some(&RetirementCause::ExecRefresh)
    );
    engine.frame.frame_work_budget_ns = 0;
    session.dequeues = [Ok(Some(crate::events::DiscoveryItem::Record(record)))].into();
    engine.drain_discovery_from(&mut session).unwrap();
    assert_eq!(engine.intake.pending_discovery_records.len(), 1);
    assert_eq!(
        engine.intake.pending_discovery_records[0].record.case_id,
        record.case_id
    );
    assert_eq!(
        engine.retire.retirement_intents.get(&view),
        Some(&RetirementCause::ExecRefresh)
    );
    assert!(
        engine.loader_registry.context(context).is_some(),
        "a deferred loader record still owns its context"
    );
    assert!(
        session.detached.is_empty(),
        "retirement cannot overtake replay"
    );
    assert_eq!(engine.loader.loader_records_accepted, 0);
    assert_eq!(engine.capture_facts().discovery_truncated, 0);
    engine.frame.frame_work_budget_ns = u64::MAX;
    engine.drain_discovery_from(&mut session).unwrap();
    assert!(engine.intake.pending_discovery_records.is_empty());
    assert_eq!(engine.loader.loader_records_accepted, 1);
    assert_eq!(engine.capture_facts().discovery_truncated, 0);
    assert_eq!(
        session.detached.iter().filter(|id| **id == context).count(),
        1
    );
    assert!(!engine.retire.retirement_intents.contains_key(&view));
}

#[test]
fn frame_deferred_loader_records_resolve_rt_add_before_exec_retirement() {
    for cancelled in [false, true] {
        let (_fixture, mut engine, context, mut add, mut session) = armed_seed_route(2);
        let pid = engine.view_table.views[0].pid();
        let mut pending_views = PendingViewRetirements::new();
        engine.dispatch_lifecycle_record(
            &mut ScriptedSession::default(),
            &exec_record_for(pid),
            &mut pending_views,
        );
        engine.update_counter_snapshot(&session).unwrap();
        add.announced_count = 1;
        let queued = QueuedDiscoveryRecord {
            record: add,
            terminal_owner: None,
            terminal_exports: Vec::new(),
        };
        engine
            .dispatch_discovery_record(
                queued,
                &mut session,
                &mut true,
                &mut pending_views,
                &mut BTreeSet::new(),
                &mut Vec::new(),
            )
            .unwrap();
        assert_eq!(engine.loader.pending_loader_scans.len(), 1);
        assert_eq!(engine.loader.loader_records_accepted, 1);
        let mut consistent = add;
        consistent.announced_count = 0;
        session.dequeues = [Ok(Some(crate::events::DiscoveryItem::Record(consistent)))].into();
        engine.frame.frame_work_budget_ns = if cancelled { u64::MAX } else { 0 };
        if cancelled {
            engine.set_cancel_flag(crate::run::mint_test_stop_token(true));
        }
        engine.drain_discovery_from(&mut session).unwrap();
        assert_eq!(engine.loader.pending_loader_scans.len(), 1);
        assert_eq!(engine.intake.pending_discovery_records.len(), 1);
        assert!(engine.loader_registry.context(context).is_some());
        assert!(session.detached.is_empty());
        assert_eq!(engine.capture_facts().discovery_truncated, 0);
        if cancelled {
            engine.drain_discovery_terminal_from(&mut session).unwrap();
        } else {
            engine.frame.frame_work_budget_ns = u64::MAX;
            engine.drain_discovery_from(&mut session).unwrap();
        }
        assert_eq!(engine.loader.loader_records_accepted, 2);
        assert!(engine.intake.pending_discovery_records.is_empty());
        assert!(engine.loader.pending_loader_scans.is_empty());
        assert_eq!(engine.capture_facts().discovery_truncated, 0);
        assert_eq!(
            session.detached.iter().filter(|id| **id == context).count(),
            1
        );
    }
}

/// A loader record whose scan finds no new provider and loses no mapping
/// exonerates its hit: nothing loaded that the capture could have missed
/// calls through. Live shape: the SoftHSM `rdrand` engine probe, a failed
/// dlopen that fires one unmatched debug-state hit with no mapping change.
#[test]
fn benign_loader_record_exonerates_its_hit() {
    let (_fixture, mut engine, _context, mut record, mut session) =
        armed_seed_route_with_retained_provider(1);
    record.announced_count = 0; // RT_CONSISTENT, unmatched: a failed/refcount open.
    engine.update_counter_snapshot(&session).unwrap();
    let mut pending_views = PendingViewRetirements::new();
    engine
        .dispatch_discovery_record(
            QueuedDiscoveryRecord {
                record,
                terminal_owner: None,
                terminal_exports: Vec::new(),
            },
            &mut session,
            &mut true,
            &mut pending_views,
            &mut BTreeSet::new(),
            &mut Vec::new(),
        )
        .unwrap();
    assert_eq!(engine.loader.loader_records_accepted, 1);
    assert_eq!(engine.loader_discovery().hits, 1);
    assert_eq!(
        engine.loader_discovery().benign_hits,
        1,
        "an unmatched no-change load resolves benignly"
    );
}

/// A loader record whose scan rediscovers a provider as new is a late
/// load: its hit stays unresolved.
#[test]
fn provider_loader_record_keeps_its_hit_unresolved() {
    let (_fixture, mut engine, _context, mut record, mut session) = armed_seed_route(1);
    // The live process still maps its provider: the rescan rediscovers it
    // as a new module, the late-load shape.
    engine.publish.modules.clear();
    record.announced_count = 0;
    engine.update_counter_snapshot(&session).unwrap();
    let mut pending_views = PendingViewRetirements::new();
    engine
        .dispatch_discovery_record(
            QueuedDiscoveryRecord {
                record,
                terminal_owner: None,
                terminal_exports: Vec::new(),
            },
            &mut session,
            &mut true,
            &mut pending_views,
            &mut BTreeSet::new(),
            &mut Vec::new(),
        )
        .unwrap();
    assert_eq!(engine.loader.loader_records_accepted, 1);
    assert!(
        !engine.publish.modules.is_empty(),
        "the rescan must rediscover the live provider or the twin is vacuous"
    );
    assert_eq!(engine.loader_discovery().hits, 1);
    assert_eq!(
        engine.loader_discovery().benign_hits,
        0,
        "a newly observed provider is never benign"
    );
}

/// A close nobody's mapping explains is a transient: the DELETE notifies
/// (benign on its own scan) but its CONSISTENT finds nothing vanished, so
/// the transaction keeps the capture lossy.
#[test]
fn transient_close_loader_record_keeps_its_hit_unresolved() {
    let (_fixture, mut engine, _context, mut record, mut session) =
        armed_seed_route_with_retained_provider(2);
    engine.update_counter_snapshot(&session).unwrap();
    let mut pending_views = PendingViewRetirements::new();
    record.announced_count = 2; // RT_DELETE: defers, nothing actually closed.
    engine
        .dispatch_discovery_record(
            QueuedDiscoveryRecord {
                record,
                terminal_owner: None,
                terminal_exports: Vec::new(),
            },
            &mut session,
            &mut true,
            &mut pending_views,
            &mut BTreeSet::new(),
            &mut Vec::new(),
        )
        .unwrap();
    let mut consistent = record;
    consistent.announced_count = 0;
    engine
        .dispatch_discovery_record(
            QueuedDiscoveryRecord {
                record: consistent,
                terminal_owner: None,
                terminal_exports: Vec::new(),
            },
            &mut session,
            &mut true,
            &mut pending_views,
            &mut BTreeSet::new(),
            &mut Vec::new(),
        )
        .unwrap();
    assert_eq!(engine.loader.loader_records_accepted, 2);
    assert_eq!(engine.loader_discovery().hits, 2);
    assert_eq!(
        engine.loader_discovery().benign_hits,
        1,
        "the DELETE notifies; its unmatched CONSISTENT is the transient"
    );
    assert!(
        engine.loader_discovery().hits > engine.loader_discovery().benign_hits,
        "the transient keeps the capture lossy"
    );
}

/// Pause proof exonerates even a new provider: the child was stopped
/// while the load happened, so no first call could have run unobserved.
#[test]
fn pause_protected_loader_record_exonerates_despite_new_provider() {
    let (_fixture, mut engine, _context, mut record, mut session) = armed_seed_route(1);
    engine.publish.modules.clear();
    // Direct dispatch skips protection marking; set the held-record
    // outcome a pause-owned batch would have recorded.
    engine.loader.paused_loader_views.insert(engine.view_table.views[0].id());
    record.announced_count = 0;
    engine.update_counter_snapshot(&session).unwrap();
    let mut pending_views = PendingViewRetirements::new();
    engine
        .dispatch_discovery_record(
            QueuedDiscoveryRecord {
                record,
                terminal_owner: None,
                terminal_exports: Vec::new(),
            },
            &mut session,
            &mut true,
            &mut pending_views,
            &mut BTreeSet::new(),
            &mut Vec::new(),
        )
        .unwrap();
    assert_eq!(engine.loader.loader_records_accepted, 1);
    assert!(
        !engine.publish.modules.is_empty(),
        "vacuous unless the scan rediscovers the provider"
    );
    assert_eq!(engine.loader_discovery().hits, 1);
    assert_eq!(
        engine.loader_discovery().benign_hits,
        1,
        "pause proof exonerates even a new provider"
    );
}

/// A terminal loader record was never held by a pause stop: stale pause
/// proof from an earlier held batch must not exonerate it. Live shape: a
/// `--pause` run leaves a view paused, then Finish detaches its loader
/// context with a late-load record still queued.
#[test]
fn terminal_loader_record_ignores_stale_pause_proof() {
    let (_fixture, mut engine, context, mut record, mut session) = armed_seed_route(1);
    // The live process still maps its provider: the rescan rediscovers it
    // as a new module, the late-load shape.
    engine.publish.modules.clear();
    // Stale proof: an earlier pause-owned batch left this view paused, and
    // no ordinary record has since marked it unpaused.
    engine.loader.paused_loader_views.insert(engine.view_table.views[0].id());
    record.announced_count = 0; // RT_CONSISTENT, unmatched.
    engine
        .begin_terminal_drain(context, Vec::new(), || Ok::<(), anyhow::Error>(()))
        .unwrap()
        .unwrap();
    engine.retain_terminal_batch([record], true, 0).unwrap();
    let mut collect = Engine::collect_discovery_records;
    engine
        .apply_discovery_batch_with(&mut session, Vec::new(), 0, true, true, &mut collect, None)
        .unwrap();
    assert_eq!(engine.loader.loader_records_accepted, 1);
    assert!(
        !engine.publish.modules.is_empty(),
        "vacuous unless the scan rediscovers the provider"
    );
    assert_eq!(engine.loader_discovery().hits, 1);
    assert_eq!(
        engine.loader_discovery().benign_hits,
        0,
        "a terminal record never held by a pause stop stays unresolved"
    );
}

/// A same-file second load shares its (view, mount namespace, key, path)
/// with the retained first load, so the mapping diff alone sees no change —
/// but the second instance owns a distinct PKCS#11 session namespace whose
/// first calls before attach went unobserved. Any double-load transition
/// in either direction keeps its hit unresolved.
#[test]
fn double_load_transition_keeps_its_hit_unresolved() {
    let (_fixture, mut engine, _context, _record, session) = armed_seed_route(1);
    engine.update_counter_snapshot(&session).unwrap();
    let view = engine.view_table.views[0].id();
    let mount_namespace = engine.view_table.views[0].mount_namespace();
    let module = |double_loaded| ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        view,
        mount_namespace,
        key: ObjectKey {
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 42,
        },
        double_loaded,
        same_file_loads: u32::from(double_loaded) + 1,
        pre_copy_up: None,
        path: "/opt/p.so".into(),
        tables_scan_finished: false,
        tables_decode_stopped: false,
        decoder_abi: None,
        exports: vec![],
        tables: vec![],
        interfaces: vec![],
    };
    for (retained_double, found_double) in [(false, true), (true, false)] {
        for class in [
            LoaderHitClass::Announced(1),
            LoaderHitClass::Consistent { resolving: None },
        ] {
            let retained = vec![module(retained_double)];
            let found = vec![module(found_double)];
            engine.classify_loader_record_scan(view, class, &retained, &found, true);
        }
    }
    assert_eq!(engine.loader_discovery().hits, 1);
    assert_eq!(
        engine.loader_discovery().benign_hits,
        0,
        "a double-load transition is a new instance, never benign"
    );
}

/// A third same-file load keeps `double_loaded` true on both scans, so a
/// boolean transition check sees no change — but the third instance owns a
/// distinct PKCS#11 session namespace whose first calls before attach went
/// unobserved. Any same-file load-count change in either direction keeps
/// its hit unresolved.
#[test]
fn same_file_load_count_change_keeps_its_hit_unresolved() {
    let (_fixture, mut engine, _context, _record, session) = armed_seed_route(1);
    engine.update_counter_snapshot(&session).unwrap();
    let view = engine.view_table.views[0].id();
    let mount_namespace = engine.view_table.views[0].mount_namespace();
    let module = |double_loaded, same_file_loads| ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        view,
        mount_namespace,
        key: ObjectKey {
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 42,
        },
        double_loaded,
        same_file_loads,
        pre_copy_up: None,
        path: "/opt/p.so".into(),
        tables_scan_finished: false,
        tables_decode_stopped: false,
        decoder_abi: None,
        exports: vec![],
        tables: vec![],
        interfaces: vec![],
    };
    // A third load arriving (and a third load going away) keeps the
    // boolean true on both sides; only the count moves.
    for (retained_loads, found_loads) in [(2u32, 3u32), (3, 2)] {
        for class in [
            LoaderHitClass::Announced(1),
            LoaderHitClass::Consistent { resolving: None },
        ] {
            let retained = vec![module(true, retained_loads)];
            let found = vec![module(true, found_loads)];
            engine.classify_loader_record_scan(view, class, &retained, &found, true);
        }
    }
    assert_eq!(engine.loader_discovery().hits, 1);
    assert_eq!(
        engine.loader_discovery().benign_hits,
        0,
        "a same-file load-count change is a new instance, never benign"
    );
}
