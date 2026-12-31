
/// The unchanged-tick equivalence twin. Two identical cgroup captures — one
/// on the fast path, one forced onto full rebuilds — run the same tick
/// battery: idle ticks, a reconcile eviction plus admission, an early
/// return, a refresh rescan and a generation loss. Every tick must leave
/// byte-identical decisions; only idle ticks may differ in rebuild counts.
#[test]
fn unchanged_tick_fast_path_matches_full_rebuilds_tick_for_tick() {
    let mut first = SettledChild::spawn();
    let mut second = SettledChild::spawn();
    let mut waiting = SettledChild::spawn();
    let (p1, p2, p3) = (first.id(), second.id(), waiting.id());
    assert!(p1 < p2 && p2 < p3, "spawn order pins pid order");
    let dir = tempfile::tempdir().expect("a scope directory");
    let listing: String = [p1, p2, p3].iter().map(|pid| format!("{pid}\n")).collect();
    std::fs::write(dir.path().join("cgroup.procs"), listing).expect("a cgroup.procs");
    let build = || {
        let mut engine = Engine::empty();
        engine.inputs.scope = crate::scope::cgroup(dir.path()).expect("open scope directory");
        // The twin compares decisions, not wall-time budgets: an infinite
        // tick quantum keeps deep-scan admission deterministic under load.
        engine.scheduler.set_quantum_ns_for_test(u64::MAX);
        engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
        // The waiter sits out reconcile selection on cooldown (reconcile
        // pools exclude cooling pids without bypass), so the first sweep
        // finds an empty pool and admits nothing. The cooldown expires at
        // the second sweep, which admits both waiters.
        engine.scheduler.note_evicted(p3);
        engine.turnover.max_scan_pids = 2;
        engine
            .view_table.views
            .push(ProcessView::open(ProcessViewId::for_test(0), p1).unwrap());
        engine
            .view_table.views
            .push(ProcessView::open(ProcessViewId::for_test(1), p2).unwrap());
        engine.view_table.ids.set_next(2);
        assert!(engine.request_refresh_consumed(p3, Some(1_000)));
        engine
    };
    let mut fast = build();
    let mut full = build();
    full.set_disable_empty_tick_fast_path_for_test(true);
    let mut fast_counts = loader_planning_operation_counts(&fast);
    let mut full_counts = loader_planning_operation_counts(&full);
    let tick_both = |fast: &mut Engine,
                     full: &mut Engine,
                     fast_counts: &mut (u64, u64),
                     full_counts: &mut (u64, u64),
                     fast_builds: u64,
                     full_builds: u64| {
        let fast_changed = refresh_inventory_once_changed(fast);
        let full_changed = refresh_inventory_once_changed(full);
        assert_eq!(
            fast_changed, full_changed,
            "the tick's changed return is a decision too"
        );
        assert_tick_evidence_equal(fast, full);
        assert_eq!(
            loader_planning_operation_counts(fast),
            (fast_counts.0 + fast_builds, fast_counts.1 + fast_builds),
            "fast-path rebuild count"
        );
        assert_eq!(
            loader_planning_operation_counts(full),
            (full_counts.0 + full_builds, full_counts.1 + full_builds),
            "full-path rebuild count pins the kill switch"
        );
        *fast_counts = loader_planning_operation_counts(fast);
        *full_counts = loader_planning_operation_counts(full);
    };
    // Tick 1: the first commit stabilizes both engines, so both build.
    tick_both(
        &mut fast,
        &mut full,
        &mut fast_counts,
        &mut full_counts,
        2,
        2,
    );
    // Tick 2 reconciles over an empty pool: the cooling waiter sits out
    // the selection and the sweep admits nothing, but the queued request
    // still reaches the build phase, so only the fast path skips.
    tick_both(
        &mut fast,
        &mut full,
        &mut fast_counts,
        &mut full_counts,
        0,
        2,
    );
    for engine in [&fast, &full] {
        assert_eq!(engine.turnover.probationary_completions, 0, "nobody probed");
        assert_eq!(
            engine.refresh_queue.get(&p3).map(|request| request.serial),
            Some(1),
            "the waiter's request survives the sweep unconsumed"
        );
    }
    // Tick 3: a fourth peer joins the enumeration with its own request. Both
    // newcomers find no slot, so the ordinary tick stays idle: only the full
    // path rebuilds. (The waiters' skip texts are static, so the fast-path
    // merge sees no fresh input here; the builder twin covers freshness.)
    let mut fourth = SettledChild::spawn();
    let p4 = fourth.id();
    assert!(p3 < p4, "spawn order pins pid order");
    let listing: String = [p1, p2, p3, p4]
        .iter()
        .map(|pid| format!("{pid}\n"))
        .collect();
    std::fs::write(dir.path().join("cgroup.procs"), listing).expect("a cgroup.procs");
    assert!(fast.request_refresh_consumed(p4, Some(1_500)));
    assert!(full.request_refresh_consumed(p4, Some(1_500)));
    tick_both(
        &mut fast,
        &mut full,
        &mut fast_counts,
        &mut full_counts,
        0,
        2,
    );
    for engine in [&fast, &full] {
        assert_eq!(
            engine.refresh_queue.get(&p3).map(|request| request.serial),
            Some(1),
            "the cooling waiter's request stays queued"
        );
        assert_eq!(
            engine.refresh_queue.get(&p4).map(|request| request.serial),
            Some(2),
        );
    }
    // Tick 4: the cooldown expired at the second sweep, so reconcile evicts
    // both holders and admits both viewless peers.
    tick_both(
        &mut fast,
        &mut full,
        &mut fast_counts,
        &mut full_counts,
        2,
        2,
    );
    for engine in [&fast, &full] {
        assert_eq!(engine.view_table.views.len(), 2);
        assert!(engine.view_table.views.iter().any(|view| view.pid() == p3));
        assert!(engine.view_table.views.iter().any(|view| view.pid() == p4));
        assert!(engine.refresh_queue.contains_key(&p3));
        assert!(engine.refresh_queue.contains_key(&p4));
    }
    // Each served admission owes one prompt re-verify (serviced and covered
    // elsewhere); consume both without a tick, so tick 5 below stays quiet.
    for engine in [&mut fast, &mut full] {
        engine.refresh_queue.remove_for_test(&p3);
        engine.refresh_queue.remove_for_test(&p4);
    }
    // Tick 5: nothing pending anywhere; both take the early return.
    tick_both(
        &mut fast,
        &mut full,
        &mut fast_counts,
        &mut full_counts,
        0,
        0,
    );
    // Tick 6: one retained view's generation is lost; both record it. The
    // retirement terminal path builds one detachment candidate on top of the
    // tick's two on the full path; the fast path reuses the committed
    // candidate for the module-empty churn (the drain-stall empty-churn
    // path, 1b4ea0fff), so it builds only the one detachment candidate
    // (cumulative 5,5 instead of 7,7) with byte-identical decisions.
    fourth.kill().unwrap();
    fourth.wait().unwrap();
    tick_both(
        &mut fast,
        &mut full,
        &mut fast_counts,
        &mut full_counts,
        1,
        3,
    );
    for engine in [&fast, &full] {
        assert!(engine.view_table.views.iter().all(|view| view.pid() != p4));
    }
    // Tick 7: a refresh rescan of a retained view rebuilds on both; the
    // rescan carries no modules, so the fast path again reuses the committed
    // candidate (the drain-stall empty-churn path, 1b4ea0fff) and builds once
    // instead of twice, with byte-identical decisions.
    assert!(fast.request_refresh_consumed(p3, Some(2_000)));
    assert!(full.request_refresh_consumed(p3, Some(2_000)));
    tick_both(
        &mut fast,
        &mut full,
        &mut fast_counts,
        &mut full_counts,
        1,
        2,
    );
    for child in [&mut first, &mut second, &mut waiting] {
        child.kill().unwrap();
        child.wait().unwrap();
    }
}

/// Builder-level twin: the old and new builders run over recorded idle-tick
/// inputs on loaded captures and must produce byte-identical candidates.
/// The inputs are genuine tick outputs — the skips one idle cgroup tick
/// merged — replayed with an in-vec duplicate so both merge arms run.
#[test]
fn unchanged_tick_builder_matches_full_build_over_recorded_inputs() {
    let mut first = SettledChild::spawn();
    let mut second = SettledChild::spawn();
    let mut waiting = SettledChild::spawn();
    let (p1, p2, p3) = (first.id(), second.id(), waiting.id());
    let (mut recorder, _dir) = engine_over_cgroup_naming(&[p1, p2, p3]);
    recorder.scheduler.set_quantum_ns_for_test(u64::MAX);
    recorder.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    recorder.turnover.max_scan_pids = 2;
    recorder
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(0), p1).unwrap());
    recorder
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(1), p2).unwrap());
    recorder.view_table.ids.set_next(2);
    assert!(recorder.request_refresh_consumed(p3, Some(1_000)));
    refresh_inventory_once(&mut recorder);
    let mut recorded: Vec<Skipped> = recorder.publish.counters.object_skips.clone();
    assert!(
        !recorded.is_empty(),
        "the recorded idle tick merged real skips"
    );
    recorded.push(recorded[0].clone());
    for child in [&mut first, &mut second, &mut waiting] {
        child.kill().unwrap();
        child.wait().unwrap();
    }

    let fixture = LoaderPlanningFixture::new();
    let mut fast = fixture.engine();
    let mut full = fixture.engine();
    full.set_disable_empty_tick_fast_path_for_test(true);
    let empty_views: BTreeSet<ProcessViewId> = BTreeSet::new();
    // Stabilize: the fixture ends on a cached arm commit, which correctly
    // leaves rebuild stability clear. Full builds plus their commits
    // converge committed state (the rebuild drops the initial walk's refused
    // surface, then verifies the fixpoint); each round rebuilds exactly once
    // until both engines report stable.
    let mut rounds = 0;
    while !(fast.publish.plan_rebuild_stable && full.publish.plan_rebuild_stable) {
        assert!(
            rounds < 4,
            "reuse state converges within a few full builds, round {rounds}"
        );
        for engine in [&mut fast, &mut full] {
            let before = loader_planning_operation_counts(engine);
            let stabilize = engine
                .inventory_candidate(&empty_views, &[], &[], Vec::new(), &empty_views)
                .unwrap();
            assert_eq!(
                loader_planning_operation_counts(engine),
                (before.0 + 1, before.1 + 1),
                "stabilization round {rounds} rebuilds once"
            );
            apply_loader_planning_candidate(engine, stabilize);
        }
        assert_tick_evidence_equal(&fast, &full);
        rounds += 1;
    }
    let fast_before = loader_planning_operation_counts(&fast);
    let full_before = loader_planning_operation_counts(&full);
    let candidate = fast
        .inventory_candidate(&empty_views, &[], &[], recorded.clone(), &empty_views)
        .unwrap();
    let rebuilt = full
        .inventory_candidate(&empty_views, &[], &[], recorded, &empty_views)
        .unwrap();
    assert_eq!(
        loader_planning_operation_counts(&fast),
        fast_before,
        "the fast path rebuilds nothing"
    );
    assert_eq!(
        loader_planning_operation_counts(&full),
        (full_before.0 + 1, full_before.1 + 1),
        "the full path rebuilt once, pinning the kill switch"
    );
    // Pre-commit plans legitimately differ in publish-owned overlays (the
    // commit's publication re-derives them from history on both paths); the
    // rebuild-derived remainder must match exactly.
    assert!(
        candidate.plan.matches_for_stability(&rebuilt.plan),
        "rebuild-derived plan content matches"
    );
    assert_eq!(candidate.delta, rebuilt.delta);
    assert!(candidate.delta.new.is_empty() && candidate.delta.replace.is_empty());
    assert_eq!(candidate.modules, rebuilt.modules);
    assert_eq!(
        candidate.pinned.pinned().count(),
        rebuilt.pinned.pinned().count()
    );
    for pin in candidate.pinned.pinned() {
        assert!(
            candidate
                .pinned
                .exactly_matches(pin.id, &rebuilt.pinned, pin.id)
        );
        assert_eq!(
            candidate.pinned.sources(pin.id),
            rebuilt.pinned.sources(pin.id)
        );
    }
    assert_eq!(candidate.views, rebuilt.views);
    assert_eq!(candidate.corroboration, rebuilt.corroboration);
    assert_eq!(candidate.manifest_fallbacks, rebuilt.manifest_fallbacks);
    assert_eq!(candidate.selection_claims, rebuilt.selection_claims);
    assert_eq!(candidate.selection_tables, rebuilt.selection_tables);
    assert!(candidate.selection_admission.is_none() && rebuilt.selection_admission.is_none());
    assert_eq!(
        format!("{:?}", candidate.manifest_selection_admissions),
        format!("{:?}", rebuilt.manifest_selection_admissions)
    );
    assert_eq!(
        candidate.manifest_inventory_slots,
        rebuilt.manifest_inventory_slots
    );
    assert!(candidate.loader_plan_proof.is_none() && rebuilt.loader_plan_proof.is_none());
    assert!(candidate.exec_preservations.is_empty() && rebuilt.exec_preservations.is_empty());
    assert!(candidate.exec_completions.is_empty() && rebuilt.exec_completions.is_empty());
    assert_tick_evidence_equal(&fast, &full);
    // End to end: committing both candidates (publication normalizes the
    // overlays) leaves byte-identical engines.
    apply_loader_planning_candidate(&mut fast, candidate);
    apply_loader_planning_candidate(&mut full, rebuilt);
    assert_tick_evidence_equal(&fast, &full);
    assert_eq!(fast.publish.plan, full.publish.plan);
    assert!(fast.publish.plan_rebuild_stable && full.publish.plan_rebuild_stable);
}

#[test]
fn loader_only_pin_reuses_provider_plan() {
    use std::os::unix::fs::MetadataExt as _;
    let fixture = LoaderPlanningFixture::new();
    let mut engine = fixture.engine();
    let mut reference = fixture.engine();
    let old_plan = engine.publish.plan.clone();
    let old_discovery = engine.publish.discovery.clone();
    let before = loader_planning_operation_counts(&engine);
    let reference_before = loader_planning_operation_counts(&reference);
    let (candidate, loader) = fixture.candidate(&mut engine, false);
    assert!(
        candidate.delta.new.is_empty()
            && candidate.delta.replace.is_empty()
            && candidate.delta.retire.is_empty()
    );
    let (full, reference_loader) = fixture.candidate(&mut reference, true);
    assert_eq!(
        loader_planning_operation_counts(&reference),
        (reference_before.0 + 1, reference_before.1 + 1)
    );
    let outcome = apply_loader_planning_candidate(&mut engine, candidate);
    let full_outcome = apply_loader_planning_candidate(&mut reference, full);
    assert_eq!(outcome.changed, full_outcome.changed);
    assert_eq!(engine.publish.plan, old_plan);
    assert_eq!(engine.publish.discovery, old_discovery);
    assert_eq!(loader, reference_loader);
    assert_loader_planning_evidence_equal(&engine, &reference);
    let claims = engine.publish.pinned.view_claims(fixture.loader.view).unwrap();
    assert!(claims.pins.contains(&loader));
    assert!(claims.tables.is_empty() && claims.targets.is_empty());
    assert!(
        engine
            .publish.plan
            .modules
            .iter()
            .all(|module| module.object != loader)
    );
    assert!(engine.publish.plan.slots.iter().all(|slot| slot.object != loader));
    let provider = engine.publish.modules[0].object;
    let peer = engine.publish.modules[1].object;
    assert_ne!(provider, peer);
    assert_eq!(
        engine.publish.pinned.summary(provider).unwrap().sha256,
        engine.publish.pinned.summary(peer).unwrap().sha256
    );
    assert_ne!(
        engine
            .publish.pinned
            .file_for(provider)
            .unwrap()
            .metadata()
            .unwrap()
            .ino(),
        engine
            .publish.pinned
            .file_for(peer)
            .unwrap()
            .metadata()
            .unwrap()
            .ino()
    );
    assert_eq!(
        engine
            .publish.plan
            .slots
            .iter()
            .filter(|slot| slot.object == provider)
            .count(),
        3
    );
    assert_eq!(
        engine
            .publish.plan
            .slots
            .iter()
            .filter(|slot| slot.object == peer)
            .count(),
        3
    );
    assert_eq!(
        engine.intake.discovery_truncated, 1,
        "only the fixture's historical refusal"
    );
    assert_eq!(loader_planning_operation_counts(&engine), before);
}

fn add_published_loader_planning_state(engine: &mut Engine) {
    let module = &engine.publish.modules[0];
    let object = module.object;
    let provider = engine.publish.pinned.owned_timing_key(object).unwrap();
    engine
        .publish.counters
        .corroboration
        .push(([object].into_iter().collect(), "single_source"));
    engine.selection.selection_tables.insert(
        SelectionTableKey {
            view: module.scanned.view,
            provider,
            version: SelectionVersionClass::V3_0,
            flags: 0,
        },
        SelectionTableFact {
            object,
            file_offset: 0,
            targets: module.scanned.tables[0]
                .entries
                .iter()
                .map(|entry| {
                    plan::SelectionTableTarget::provider_local(
                        object,
                        entry.object_path.clone(),
                        entry.file_offset,
                        entry.name,
                    )
                })
                .collect(),
        },
    );
    let tuple = LiveSelectionTuple {
        module: engine.publish.plan.modules[0].id,
        request: SelectionRequest {
            name: SelectionNameClass::Null,
            version: SelectionVersionClass::Null,
            flags: 0,
        },
        rv: 1,
        result: None,
        inventory_matches: Vec::new(),
        authority: SelectionAuthority::None,
        count: 0,
    };
    engine.publish.capture_facts.record_selection(tuple.clone(), false);
    engine.publish.capture_facts.record_selection(tuple, false);
    engine.note_facts_mutated();
    engine.publish_current_capture_facts().unwrap();
}

#[test]
fn loader_pin_reuse_preserves_published_proof_and_selection_state() {
    let fixture = LoaderPlanningFixture::new();
    let mut engine = fixture.engine();
    let mut reference = fixture.engine();
    add_published_loader_planning_state(&mut engine);
    add_published_loader_planning_state(&mut reference);
    fixture.warm(&mut engine);
    fixture.warm(&mut reference);
    assert!(!engine.publish.counters.corroboration.is_empty());
    assert!(!engine.selection.selection_tables.is_empty());
    assert_eq!(engine.interface_selection(&Default::default()).tuples[0].count, 2);
    let before = loader_planning_operation_counts(&engine);
    let (candidate, _) = fixture.candidate(&mut engine, false);
    let (full, _) = fixture.candidate(&mut reference, true);
    let outcome = apply_loader_planning_candidate(&mut engine, candidate);
    let full_outcome = apply_loader_planning_candidate(&mut reference, full);
    assert_eq!(outcome.changed, full_outcome.changed);
    assert_loader_planning_evidence_equal(&engine, &reference);
    assert_eq!(engine.interface_selection(&Default::default()).tuples[0].count, 2);
    assert_eq!(loader_planning_operation_counts(&engine), before);
}

#[test]
fn loader_pin_reuse_adds_a_view_to_an_existing_exact_loader() {
    use crate::discovery::identity::test_fixture::real_scan_pin;
    let fixture = LoaderPlanningFixture::new();
    let mut engine = fixture.engine();
    let mut reference = fixture.engine();
    let (initial, loader) = fixture.candidate(&mut engine, false);
    let (initial_full, full_loader) = fixture.candidate(&mut reference, true);
    assert_eq!(loader, full_loader);
    apply_loader_planning_candidate(&mut engine, initial);
    apply_loader_planning_candidate(&mut reference, initial_full);
    add_published_loader_planning_state(&mut engine);
    add_published_loader_planning_state(&mut reference);
    fixture.warm(&mut engine);
    fixture.warm(&mut reference);
    let held_fd = engine.publish.pinned.file_for(loader).unwrap().as_raw_fd();
    let owned: Vec<_> = fixture
        .raw
        .iter()
        .map(|module| {
            (
                module.view,
                engine.publish.pinned.view_claims(module.view).unwrap().clone(),
            )
        })
        .collect();
    let mut loader_module = fixture.loader.clone();
    loader_module.view = ProcessViewId::for_test(225);
    for paired in [&mut engine, &mut reference] {
        paired
            .view_table.views
            .push(ProcessView::open(loader_module.view, std::process::id()).unwrap());
    }
    // A fresh opened FD names the same physical loader in another process view.
    // Absorption must keep the original capture's retained File allocation.
    let mut pins = real_scan_pin(
        Path::new(&loader_module.path),
        Some(loader_module.key),
        222,
        "eeeeeeee",
    );
    // Same production-shape scan ownership as the fixture loaders: the
    // reference full-path rebind restores scan pins from this row.
    record_scan_ownership(
        &mut pins,
        loader_module.view,
        loader_module.key,
        &loader_module.path,
    );
    let (_, skips) = bind_scanned_modules(std::slice::from_ref(&loader_module), &mut pins);
    assert!(skips.is_empty());
    let local = pins
        .id_for_scanned(&loader_module, loader_module.key, &loader_module.path)
        .unwrap();
    assert!(pins.exactly_matches(local, &engine.publish.pinned, loader));
    assert!(!std::sync::Arc::ptr_eq(
        &pins.file_for(local).unwrap(),
        &engine.publish.pinned.file_for(loader).unwrap()
    ));
    let before = loader_planning_operation_counts(&engine);
    let (candidate, retained_loader) = engine
        .loader_candidate(loader_module.view, &loader_module, &pins, local, Vec::new())
        .unwrap();
    assert_eq!(retained_loader, Some(loader));
    let mut full_pins = reference.publish.pinned.clone();
    assert!(full_pins.absorb(pins).is_empty());
    let raw = reference
        .publish.modules
        .iter()
        .map(|module| module.scanned.clone())
        .collect();
    let mut full = reference
        .live_candidate(full_pins, raw, Vec::new())
        .unwrap();
    full.views.insert(loader_module.view);
    let old_plan = engine.publish.plan.clone();
    let outcome = apply_loader_planning_candidate(&mut engine, candidate);
    let full_outcome = apply_loader_planning_candidate(&mut reference, full);
    assert_eq!(outcome.changed, full_outcome.changed);
    assert_eq!(engine.publish.plan, old_plan);
    assert_loader_planning_evidence_equal(&engine, &reference);
    assert_eq!(engine.publish.pinned.file_for(loader).unwrap().as_raw_fd(), held_fd);
    for view in [fixture.loader.view, loader_module.view] {
        let claims = engine.publish.pinned.view_claims(view).unwrap();
        assert!(claims.pins.contains(&loader));
        assert!(claims.tables.is_empty() && claims.targets.is_empty());
    }
    for (view, before) in &owned {
        let after = engine.publish.pinned.view_claims(*view).unwrap();
        assert_eq!(after.tables, before.tables);
        assert_eq!(after.targets, before.targets);
        assert_eq!(
            after.pins.iter().collect::<BTreeSet<_>>(),
            before.pins.iter().collect::<BTreeSet<_>>()
        );
    }
    assert_eq!(loader_planning_operation_counts(&engine), before);
    // Without rebinding, even the private duplicate pin-claim multiplicity
    // remains untouched; each provider view keeps precisely its old claims.
    for (view, before) in owned {
        assert_eq!(engine.publish.pinned.view_claims(view), Some(&before));
    }
}

#[test]
fn loader_pin_reuse_preserves_owed_retired_slot_reattachment() {
    let fixture = LoaderPlanningFixture::new();
    let mut engine = fixture.engine();
    let mut reference = fixture.engine();
    let retired = engine.publish.plan.slots[0].index;
    let allocated = engine.publish.plan.slots.len();
    for paired in [&mut engine, &mut reference] {
        paired.publish.plan.deactivate(retired);
        paired.note_facts_mutated();
        paired.publish_current_capture_facts().unwrap();
        assert_eq!(paired.publish.plan.active_slot_count(), 5);
    }
    let before = loader_planning_operation_counts(&engine);
    let (candidate, _) = fixture.candidate(&mut engine, false);
    assert_eq!(candidate.delta.new.len(), 1);
    assert!(!candidate.plan.is_active(retired));
    assert_eq!(candidate.plan.slots.len(), allocated + 1);
    let (full, _) = fixture.candidate(&mut reference, true);
    apply_loader_planning_candidate(&mut engine, candidate);
    apply_loader_planning_candidate(&mut reference, full);
    assert_loader_planning_evidence_equal(&engine, &reference);
    assert_eq!(engine.publish.plan.active_slot_count(), 6);
    assert!(!engine.publish.plan.is_active(retired));
    assert_eq!(engine.publish.plan.slots.len(), allocated + 1);
    assert_eq!(
        loader_planning_operation_counts(&engine),
        (before.0 + 1, before.1 + 1)
    );
}

#[test]
fn loader_pin_reuse_falls_back_for_cross_overlay_canonicalization() {
    let_kernel_say_for_test(ScriptedAnswer::OneFile);
    let fixture = LoaderPlanningFixture::new();
    let (mut engine, provider_module, provider, _) = engine_with_overlay(104);
    engine
        .view_table.views
        .push(ProcessView::open(provider_module.view, std::process::id()).unwrap());
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    engine.publish_current_capture_facts().unwrap();
    let settled = engine
        .live_candidate(
            engine.publish.pinned.clone(),
            vec![provider_module.clone()],
            Vec::new(),
        )
        .unwrap();
    apply_loader_planning_candidate(&mut engine, settled);
    fixture.warm(&mut engine);
    assert_eq!(engine.publish.facts_revision, engine.publish.published_facts_revision);
    // The loader that is known already, seen from another container.
    let mut loader_module = overlay_module(overlay_key(102));
    loader_module.tables.clear();
    loader_module.exports.clear();
    engine
        .view_table.views
        .push(ProcessView::open(loader_module.view, std::process::id()).unwrap());
    let mut loader_pins = overlay_view_pin(&loader_module, 999, "ffffffff", 1, true);
    own_all_raws(&mut loader_pins);
    let (_, skips) = bind_scanned_modules(std::slice::from_ref(&loader_module), &mut loader_pins);
    assert!(skips.is_empty());
    let local_loader = loader_pins
        .id_for_scanned(&loader_module, loader_module.key, &loader_module.path)
        .unwrap();
    let before = loader_planning_operation_counts(&engine);
    let (candidate, loader) = engine
        .loader_candidate(
            loader_module.view,
            &loader_module,
            &loader_pins,
            local_loader,
            Vec::new(),
        )
        .unwrap();
    let loader = loader.expect("the original full path restores the exact loader pin");
    assert_ne!(loader, provider);
    assert!(loader_pins.exactly_matches(local_loader, &candidate.pinned, loader));
    assert_eq!(candidate.plan.modules.len(), 1);
    assert_eq!(candidate.plan.modules[0].object, provider);
    assert!(
        candidate
            .plan
            .slots
            .iter()
            .all(|slot| slot.object != loader)
    );
    assert!(candidate_identity_is_complete(
        &candidate.plan,
        &candidate.modules,
        &candidate.pinned
    ));
    assert_eq!(
        loader_planning_operation_counts(&engine),
        (before.0 + 1, before.1 + 1)
    );
}

/// Publication op counts behind the deferral gate: fact merges and their
/// projections. The twin pins both per step, so a vacuous gate (deferring
/// nothing, or everything) fails loudly instead of passing quietly.
fn publish_operation_counts(engine: &Engine) -> (u64, u64) {
    let count = |name| {
        engine
            .stage_timings()
            .ops()
            .iter()
            .find(|(op, _, _)| *op == name)
            .map_or(0, |(_, _, count)| *count)
    };
    (count("merge_facts"), count("project_facts"))
}

fn assert_publish_deferral_history_equal(left: &CaptureHistory, right: &CaptureHistory) {
    // Whole-struct: a later added field is compared automatically.
    assert_eq!(left, right);
}

fn assert_publish_deferral_cache_equal(deferred: &Engine, full: &Engine) {
    match (
        deferred.publish.loader_plan_cache.as_ref(),
        full.publish.loader_plan_cache.as_ref(),
    ) {
        (None, None) => {}
        (Some(left), Some(right)) => {
            assert_eq!(left.revision, right.revision);
            assert_eq!(left.broad_admit, right.broad_admit);
            assert_eq!(left.plan, right.plan);
        }
        (left, right) => panic!(
            "planning cache differs: deferred={} full={}",
            left.is_some(),
            right.is_some()
        ),
    }
}

/// Full published-state equality for the deferral twin: planning evidence
/// plus capture history, publication revisions, rebuild stability and the
/// planning cache. Stage spans stay excluded: the deferred engine records
/// fewer merge/project spans by design.
fn assert_publish_deferral_evidence_equal(deferred: &Engine, full: &Engine) {
    assert_loader_planning_evidence_equal(deferred, full);
    assert_publish_deferral_history_equal(
        &deferred.publish.capture_facts.history,
        &full.publish.capture_facts.history,
    );
    assert_eq!(deferred.publish.facts_revision, full.publish.facts_revision);
    assert_eq!(
        deferred.publish.published_facts_revision,
        full.publish.published_facts_revision
    );
    assert_eq!(deferred.publish.plan_rebuild_stable, full.publish.plan_rebuild_stable);
    assert_publish_deferral_cache_equal(deferred, full);
}

/// A spill-free loader-planning pair: provider and peer only, so rebuilt
/// plans equal committed plans and stationary hits defer. This is the
/// shape the settle workload has at scale (measured: 253 of 253 production
/// reseeds carry fresh-synced plans); the spilling fixture below pins the
/// stale-cache boundary where hits must publish instead.
fn clean_deferral_pair(fixture: &LoaderPlanningFixture) -> (Engine, Engine) {
    use crate::discovery::identity::test_fixture::real_scan_pin;
    // Pins are built once and cloned per engine so both engines share the
    // same opened files, exactly like the fixture's paired engines.
    let mut raw = Vec::new();
    let mut base_pins = PinnedObjects::empty();
    for (minor, name, count) in [(220, "provider.so", 3), (222, "peer.so", 3)] {
        let path = fixture.dir.path().join(name);
        let mut module = overlay_module(overlay_key(minor));
        module.path = path.display().to_string();
        module.tables[0].entries = overlay_entries(&module, first_offsets(count));
        let step = real_scan_pin(&path, Some(module.key), minor + 1, OVERLAY_SHA);
        assert!(base_pins.absorb(step).is_empty());
        raw.push(module);
    }
    own_all_raws(&mut base_pins);
    // Synthetic entries use fake offsets; prove them so strict live binds
    // keep working for engine-logic tests.
    base_pins.prove_scanned_entries_for_test(&raw);
    let build = || {
        let mut pins = base_pins.clone();
        let (modules, skips) = bind_scanned_modules(&raw, &mut pins);
        assert!(skips.is_empty());
        let mut engine = Engine::empty();
        engine.inputs.scope = Scope::System;
        engine.publish.plan = plan::build_from_sources_scoped(
            &modules,
            &[],
            &pins,
            false,
            plan::AdmissionScope::Shared,
            false,
        );
        engine.publish.pinned = pins;
        engine.publish.modules = modules;
        engine
            .publish.capture_facts
            .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
            .unwrap();
        for view in raw
            .iter()
            .map(|module| module.view)
            .chain([fixture.loader.view, fixture.warm_loader.view])
        {
            engine
                .view_table.views
                .push(ProcessView::open(view, std::process::id()).unwrap());
        }
        let mut pending = PendingViewRetirements::new();
        for offset in 0..=MAX_PENDING_REFRESH as u32 {
            engine.dispatch_lifecycle_record(
                &mut ScriptedSession::default(),
                &exec_record_for(FAKE_PID_FLOOR + offset),
                &mut pending,
            );
        }
        engine.refresh_queue.clear_for_test();
        engine.publish_current_capture_facts().unwrap();
        let raw = engine
            .publish.modules
            .iter()
            .map(|module| module.scanned.clone())
            .collect();
        let candidate = engine
            .live_candidate(engine.publish.pinned.clone(), raw, Vec::new())
            .unwrap();
        apply_loader_planning_candidate(&mut engine, candidate);
        assert_eq!(engine.publish.plan.active_slot_count(), 6);
        fixture.warm(&mut engine);
        engine
    };
    let deferred = build();
    let mut full = build();
    full.set_disable_publish_deferral_for_test(true);
    (deferred, full)
}
