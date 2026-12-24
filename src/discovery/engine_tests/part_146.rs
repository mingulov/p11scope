
#[test]
fn carried_fix1_reused_numeric_id_commits_exact_claims_beside_carrier() {
    // Finding 1 (adversarial shape): a module committed under the reused
    // numeric ID beside a riding carrier files exactly its own row's
    // claims while the carrier stays claimless. Hardening: the structural
    // argument (view-keyed merge, choke denial) already holds; this pins
    // the exact grants. Green pre-fix; the choke-deny mutation kills it.
    let parts = mo_sole_pin_parts();
    let mut pins = parts.pins;
    let (bound, skipped) = bind_scanned_modules(&[parts.module_r, parts.module_b], &mut pins);
    assert!(skipped.is_empty(), "{skipped:?}");
    assert_eq!(bound.len(), 2, "both live views bind");
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.view_table.ids.set_next(100);
    engine.publish.plan = plan::build_from_reconciled_modules(&bound);
    engine.publish.pinned = pins;
    engine.publish.modules = bound;
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    for view in [MO_VIEW_R, MO_VIEW_B] {
        engine
            .view_table.views
            .push(ProcessView::open(ProcessViewId::for_test(view), std::process::id()).unwrap());
    }
    let view_r = ProcessViewId::for_test(MO_VIEW_R);
    let object_r = parts.object_r;
    let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
    engine.newcomer.newcomer_first_seen.insert(555001, None);
    let carried = engine
        .inventory_candidate(&BTreeSet::from([view_r]), &[], &[], Vec::new(), &empty)
        .unwrap();
    engine.publish.plan = carried.plan;
    engine.publish.pinned = carried.pinned;
    engine.publish.modules = carried.modules;
    engine.view_table.views.retain(|view| view.id() != view_r);
    engine.release_view_id(view_r);
    assert!(
        engine.publish.modules.iter().any(|module| {
            module.scanned.view == Engine::CARRIED_VIEW_ID && module.object == object_r
        }),
        "the sole carrier rides under the pending mark"
    );
    // The freed numeric ID is reused at once by a distinct file committed
    // in the same candidate as the carrier.
    let reused = engine.allocate_view_id().unwrap();
    assert_eq!(
        reused, view_r,
        "the freed ID recycles while the carrier rides"
    );
    let me = std::process::id();
    let mut module_n = overlay_module(overlay_key(4242));
    module_n.view = reused;
    let mut pins_n = overlay_view_pin(&module_n, 7001, OVERLAY_SHA, 1, false);
    record_scan_ownership(&mut pins_n, reused, module_n.key, &module_n.path);
    pins_n.prove_scanned_entries_for_test(std::slice::from_ref(&module_n));
    let view_new = ProcessView::open(reused, me).unwrap();
    let candidate = engine
        .inventory_candidate(
            &empty,
            &[],
            &[(view_new, vec![module_n], pins_n)],
            Vec::new(),
            &empty,
        )
        .unwrap();
    assert!(
        candidate.modules.iter().any(|module| {
            module.scanned.view == Engine::CARRIED_VIEW_ID && module.object == object_r
        }),
        "the carrier rides beside the reused-ID row"
    );
    let row = candidate
        .modules
        .iter()
        .find(|module| module.scanned.view == reused)
        .expect("the reused-ID row commits");
    assert_ne!(
        row.object, object_r,
        "the reused ID covers a distinct object"
    );
    mo_assert_exact_row_claims(&candidate.pinned, row, &[row.object], "reused numeric ID");
    assert!(
        candidate
            .pinned
            .view_claims(Engine::CARRIED_VIEW_ID)
            .is_none(),
        "the riding carrier files no claims"
    );
}

#[test]
fn carried_fix1_exports_only_live_scan_keeps_carrier_tables() {
    // Finding 2: a same-file live scan with incomplete table coverage
    // (exports only, no function-table body slots) must not retire the
    // probes the carrier still supplies. Retire needs equivalent
    // coverage, with and without a pending successor. Two phases per
    // variant: the exit tick (newly-carried rows always ride) and the
    // riding tick (where the coverage proof decides).
    let setup = || {
        let parts = mo_shared_pin_parts();
        let mut pins = parts.pins;
        let mut module_live = parts.module_l.clone();
        module_live.tables.clear();
        module_live.interfaces.clear();
        assert!(
            !module_live.exports.is_empty(),
            "the live rescan still names the getter"
        );
        let (bound, skipped) = bind_scanned_modules(&[parts.module_r, module_live], &mut pins);
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(bound.len(), 2, "both live views bind");
        let mut engine = Engine::empty();
        engine.inputs.scope = Scope::System;
        engine.view_table.ids.set_next(100);
        engine.publish.plan = plan::build_from_reconciled_modules(&bound);
        engine.publish.pinned = pins;
        engine.publish.modules = bound;
        engine
            .publish.capture_facts
            .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
            .unwrap();
        for view in [MO_VIEW_R, MO_VIEW_L] {
            engine
                .view_table.views
                .push(ProcessView::open(ProcessViewId::for_test(view), std::process::id()).unwrap());
        }
        assert!(
            engine
                .publish.plan
                .slots
                .iter()
                .any(|slot| engine.publish.plan.is_active(slot.index) && slot.object == parts.object),
            "the fixture starts attached"
        );
        (engine, parts.object)
    };
    for pending in [true, false] {
        let (mut engine, object) = setup();
        let view_r = ProcessViewId::for_test(MO_VIEW_R);
        let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
        if pending {
            engine.newcomer.newcomer_first_seen.insert(777001, None);
        }
        // Phase 1: the exit tick carries R's row under the reserved owner.
        let exited = engine
            .inventory_candidate(&BTreeSet::from([view_r]), &[], &[], Vec::new(), &empty)
            .unwrap();
        engine.publish.plan = exited.plan;
        engine.publish.pinned = exited.pinned;
        engine.publish.modules = exited.modules;
        engine.view_table.views.retain(|view| view.id() != view_r);
        engine.release_view_id(view_r);
        assert!(
            engine.publish.modules.iter().any(|module| {
                module.scanned.view == Engine::CARRIED_VIEW_ID && module.object == object
            }),
            "the exit tick carries R's row (pending={pending})"
        );
        // Phase 2: the riding tick must keep the carrier — the live
        // exports-only row preserves none of its table targets.
        engine.set_disable_empty_tick_fast_path_for_test(true);
        let next = engine
            .inventory_candidate(&empty, &[], &[], Vec::new(), &empty)
            .unwrap();
        assert!(
            next.built_by_full_rebuild,
            "the riding tick rebuilds (pending={pending})"
        );
        let carrier = next
            .modules
            .iter()
            .find(|module| {
                module.scanned.view == Engine::CARRIED_VIEW_ID && module.object == object
            })
            .unwrap_or_else(|| {
                panic!("the carrier survives the exports-only live row (pending={pending})")
            });
        assert!(
            !carrier.scanned.tables.is_empty(),
            "the surviving carrier keeps its tables (pending={pending})"
        );
        assert!(
            next.plan
                .slots
                .iter()
                .any(|slot| next.plan.is_active(slot.index) && slot.object == object),
            "the carrier-only table slot stays active (pending={pending})"
        );
        assert!(
            next.delta.retire.is_empty(),
            "nothing retires while the carrier supplies the slot (pending={pending}): {:?}",
            next.delta.retire
        );
        // Phase 3: the quiet riding tick takes the cached path (the gate
        // mirrors the coverage proof) and still keeps the carrier. The
        // full-rebuild kill switch proves the path: armed, it fails a
        // full rebuild while the cached path succeeds.
        engine.publish.plan = next.plan;
        engine.publish.pinned = next.pinned;
        engine.publish.modules = next.modules;
        engine.publish.plan_rebuild_stable = true;
        engine.apply_knobs.fail_full_candidate_rebuild_for_test = true;
        engine.set_disable_empty_tick_fast_path_for_test(true);
        assert!(
            engine
                .inventory_candidate(&empty, &[], &[], Vec::new(), &empty)
                .is_err(),
            "the kill switch arms the full path (pending={pending})"
        );
        engine.set_disable_empty_tick_fast_path_for_test(false);
        let quiet = engine
            .inventory_candidate(&empty, &[], &[], Vec::new(), &empty)
            .expect("the cached path succeeds with the kill switch armed");
        assert!(
            quiet.modules.iter().any(|module| {
                module.scanned.view == Engine::CARRIED_VIEW_ID && module.object == object
            }),
            "the cached path keeps the carrier too (pending={pending})"
        );
    }
}

#[test]
fn carried_fix1_deferred_unmarked_member_keeps_carrier() {
    // Finding 2 (absence): empty arrival-timing marks prove no absence
    // while views sit at capacity — an unscanned, unmarked member may
    // still map the file. The carrier rides until admission completeness
    // (spare capacity, no queued or deferred work) re-proves absence.
    let key = overlay_key(779);
    let me = std::process::id();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
    let id_r = engine.allocate_view_id_for_newcomer(me).unwrap();
    let view_r = ProcessView::open(id_r, me).unwrap();
    let mut module = overlay_module(key);
    module.view = id_r;
    let mut pins = overlay_view_pin(&module, 6100, OVERLAY_SHA, 1, false);
    record_scan_ownership(&mut pins, id_r, key, &module.path);
    pins.prove_scanned_entries_for_test(std::slice::from_ref(&module));
    let seed = engine
        .inventory_candidate(
            &empty,
            &[],
            &[(view_r, vec![module], pins)],
            Vec::new(),
            &empty,
        )
        .unwrap();
    engine.publish.plan = seed.plan;
    engine.publish.pinned = seed.pinned;
    engine.publish.modules = seed.modules;
    engine.view_table.views.push(ProcessView::open(id_r, me).unwrap());
    let object = engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == id_r)
        .expect("the seed row commits")
        .object;
    engine.newcomer.newcomer_first_seen.insert(424243, None);
    let removed = engine
        .inventory_candidate(&BTreeSet::from([id_r]), &[], &[], Vec::new(), &empty)
        .unwrap();
    engine.publish.plan = removed.plan;
    engine.publish.pinned = removed.pinned;
    engine.publish.modules = removed.modules;
    engine.view_table.views.retain(|view| view.id() != id_r);
    engine.release_view_id(id_r);
    assert!(
        engine.publish.modules.iter().any(|module| {
            module.scanned.view == Engine::CARRIED_VIEW_ID && module.object == object
        }),
        "the carrier commits under the pending mark"
    );
    // Fill every view slot with rowless views: timing marks drain, but an
    // unscanned member may still map the file outside the admitted set.
    engine.turnover.max_scan_pids = 4;
    engine.newcomer.newcomer_first_seen.remove(&424243);
    while engine.view_table.views.len() < engine.turnover.max_scan_pids {
        let id = engine.allocate_view_id_for_newcomer(me).unwrap();
        engine.view_table.views.push(ProcessView::open(id, me).unwrap());
    }
    assert_eq!(engine.view_table.views.len(), 4, "views sit at capacity");
    assert!(
        engine.newcomer.newcomer_first_seen.is_empty(),
        "no timing mark remains"
    );
    engine.publish.plan_rebuild_stable = true;
    let held = engine
        .inventory_candidate(&empty, &[], &[], Vec::new(), &empty)
        .unwrap();
    assert!(
        held.modules.iter().any(|module| {
            module.scanned.view == Engine::CARRIED_VIEW_ID && module.object == object
        }),
        "the carrier rides while capacity is exhausted"
    );
    engine.set_disable_empty_tick_fast_path_for_test(true);
    let held_full = engine
        .inventory_candidate(&empty, &[], &[], Vec::new(), &empty)
        .unwrap();
    assert!(
        held_full.built_by_full_rebuild,
        "the twin takes the full rebuild"
    );
    assert!(
        held_full.modules.iter().any(|module| {
            module.scanned.view == Engine::CARRIED_VIEW_ID && module.object == object
        }),
        "the full rebuild agrees: capacity exhaustion keeps the carrier"
    );
    // Control: draining one slot re-proves absence and the carrier drops.
    engine.set_disable_empty_tick_fast_path_for_test(false);
    let dropped_id = engine.view_table.views.pop().expect("one view drains").id();
    engine.release_view_id(dropped_id);
    engine.publish.plan_rebuild_stable = true;
    let freed = engine
        .inventory_candidate(&empty, &[], &[], Vec::new(), &empty)
        .unwrap();
    assert!(
        freed.modules.iter().all(|module| {
            module.scanned.view != Engine::CARRIED_VIEW_ID || module.object != object
        }),
        "spare capacity re-proves absence and retires the carrier"
    );
}

#[test]
fn carried_fix1_equivalent_coverage_drops_redundant_carrier() {
    // Finding 2 twin (anti-over-retention): a live row with equivalent
    // table coverage still retires the redundant carrier — on the riding
    // tick, not the exit tick (newly-carried rows always ride) — with
    // and without a pending successor. Green pre- and post-fix.
    let setup = || {
        let parts = mo_shared_pin_parts();
        let mut pins = parts.pins;
        let (bound, skipped) = bind_scanned_modules(&[parts.module_r, parts.module_l], &mut pins);
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(bound.len(), 2, "both live views bind");
        let mut engine = Engine::empty();
        engine.inputs.scope = Scope::System;
        engine.view_table.ids.set_next(100);
        engine.publish.plan = plan::build_from_reconciled_modules(&bound);
        engine.publish.pinned = pins;
        engine.publish.modules = bound;
        engine
            .publish.capture_facts
            .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
            .unwrap();
        for view in [MO_VIEW_R, MO_VIEW_L] {
            engine
                .view_table.views
                .push(ProcessView::open(ProcessViewId::for_test(view), std::process::id()).unwrap());
        }
        (engine, parts.object)
    };
    for pending in [true, false] {
        let (mut engine, object) = setup();
        let view_r = ProcessViewId::for_test(MO_VIEW_R);
        let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
        if pending {
            engine.newcomer.newcomer_first_seen.insert(777002, None);
        }
        let exited = engine
            .inventory_candidate(&BTreeSet::from([view_r]), &[], &[], Vec::new(), &empty)
            .unwrap();
        engine.publish.plan = exited.plan;
        engine.publish.pinned = exited.pinned;
        engine.publish.modules = exited.modules;
        engine.view_table.views.retain(|view| view.id() != view_r);
        engine.release_view_id(view_r);
        assert!(
            engine.publish.modules.iter().any(|module| {
                module.scanned.view == Engine::CARRIED_VIEW_ID && module.object == object
            }),
            "the exit tick carries R's row (pending={pending})"
        );
        engine.set_disable_empty_tick_fast_path_for_test(true);
        let next = engine
            .inventory_candidate(&empty, &[], &[], Vec::new(), &empty)
            .unwrap();
        assert!(
            next.built_by_full_rebuild,
            "the riding tick rebuilds (pending={pending})"
        );
        assert!(
            next.modules.iter().all(|module| {
                module.scanned.view != Engine::CARRIED_VIEW_ID || module.object != object
            }),
            "equivalent live coverage drops the redundant carrier (pending={pending})"
        );
        assert!(
            next.plan
                .slots
                .iter()
                .any(|slot| next.plan.is_active(slot.index) && slot.object == object),
            "the live row keeps the slot attached (pending={pending})"
        );
    }
}

#[test]
fn carried_fix1_held_ids_maintained_without_table_sweep() {
    // Finding 3: both scheduler arms deduct retired-but-held IDs from a
    // count maintained at the commit/release boundary, never a per-pass
    // cross-product over the module tables. Green pre-fix (the scan
    // answers the same count); the refresh/insert mutations kill it.
    let setup = || {
        let parts = mo_shared_pin_parts();
        let mut pins = parts.pins;
        let (bound, skipped) = bind_scanned_modules(&[parts.module_r, parts.module_l], &mut pins);
        assert!(skipped.is_empty(), "{skipped:?}");
        let mut engine = Engine::empty();
        engine.inputs.scope = Scope::System;
        engine.turnover.max_scan_pids = 2;
        engine.view_table.ids.set_next(100);
        engine.publish.plan = plan::build_from_reconciled_modules(&bound);
        engine.publish.pinned = pins;
        engine.publish.modules = bound;
        engine
            .publish.capture_facts
            .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
            .unwrap();
        for view in [MO_VIEW_R, MO_VIEW_L] {
            engine
                .view_table.views
                .push(ProcessView::open(ProcessViewId::for_test(view), std::process::id()).unwrap());
        }
        engine
    };
    // Twin 1: R's ID is released while its row still names it (a residual
    // numeric holder), so one free slot is held.
    let mut held = setup();
    let view_r = ProcessViewId::for_test(MO_VIEW_R);
    held.view_table.views.retain(|view| view.id() != view_r);
    held.release_view_id(view_r);
    assert_eq!(
        held.held_view_id_count(),
        1,
        "a released ID with a naming row stays held"
    );
    // Twin 2: the same state rebuilt so the row rides under the reserved
    // carrier and nothing numeric is held. Committed through the
    // production apply so the commit-boundary refresh is pinned too —
    // no explicit refresh call here.
    let mut free = setup();
    free.view_table.views.retain(|view| view.id() != view_r);
    free.release_view_id(view_r);
    let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
    let rebuilt = free
        .inventory_candidate(&BTreeSet::from([view_r]), &[], &[], Vec::new(), &empty)
        .unwrap();
    let mut session = ScriptedSession::default();
    let mut additions_allowed = true;
    free.apply_candidate(&mut session, rebuilt, &mut additions_allowed, false, &[])
        .expect("the rebuild applies");
    assert_eq!(
        free.held_view_id_count(),
        0,
        "a carrier-owned row holds no numeric ID"
    );
    // Both scheduler arms read the maintained count: the held twin admits
    // one fewer newcomer than the free twin on the ordinary arm.
    let me = std::process::id();
    let pids = [me, 4_000_001, 4_000_002];
    let (held_desired, held_evicted) = held.select_over_cap_desired(&pids);
    let (free_desired, free_evicted) = free.select_over_cap_desired(&pids);
    assert!(
        !held_evicted && !free_evicted,
        "ordinary arms evict nothing"
    );
    assert_eq!(
        held_desired,
        BTreeSet::from([me]),
        "the held slot admits no newcomer"
    );
    assert_eq!(
        free_desired,
        BTreeSet::from([me, 4_000_001]),
        "the free slot admits one newcomer"
    );
}

#[test]
fn carried_fix1_owned_learn_paces_sixty_four_per_apply() {
    // Finding 3 (INV-2): carrier learning paces file staging at one
    // GRAPH_STRIDE of proofs per apply; the deferred proof regenerates
    // next apply instead of bursting every held-file operation at once.
    // Unrelated admissions and event-drain accounting still advance.
    use crate::discovery::identity::test_fixture::real_scan_pin;
    const PROOFS: usize = super::GRAPH_STRIDE + 1;
    let dir = tempfile::tempdir().expect("learned backing dir");
    let mut pins = PinnedObjects::empty();
    let mut proofs = Vec::with_capacity(PROOFS);
    for index in 0..PROOFS {
        let backing = dir.path().join(format!("libprov{index}.so"));
        std::fs::write(&backing, format!("p11scope-fixture:provider-bytes-{index}"))
            .expect("write backing");
        let sha = format!("{:064x}", 0xab0000u64 + index as u64);
        let skips = pins.absorb(real_scan_pin(&backing, None, 400, &sha));
        assert!(skips.is_empty(), "{skips:?}");
    }
    // One proof per pinned file, all proven by the retired carrier.
    let objects: Vec<PinnedObjectId> = pins.pinned().map(|pin| pin.id).collect();
    assert_eq!(objects.len(), PROOFS, "every backing file pins distinctly");
    for (index, object) in objects.iter().enumerate() {
        let key = overlay_key(9000 + index as u64);
        // Tableless modules isolate file-staging pacing from the
        // run-learned table harvest (which refuses past its own cap).
        let mut module = owned_proof_module_without_tables(key);
        module.view = Engine::CARRIED_VIEW_ID;
        proofs.push(OwnedLearnProof {
            view: Engine::CARRIED_VIEW_ID,
            path: dir
                .path()
                .join(format!("libprov{index}.so"))
                .to_string_lossy()
                .into_owned(),
            object: *object,
            loader_exe: None,
            loader_unknown_reason: Some(crate::fanotify::LOADER_EXE_UNREADABLE_REASON),
            module,
        });
    }
    let me = std::process::id();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 7,
        path: "/".into(),
        dir: Arc::new(File::open("/").expect("open root dir")),
    };
    engine.owned_run.owned_run_pid = Some(me);
    engine.view_table.ids.set_next(100);
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(0), me).expect("own view opens"));
    // First apply paces at exactly one stride: 32 stage, 32 refuse at the
    // file cap, and the 65th defers (no file operation yet).
    engine.learn_owned_proofs(&mut pins, &proofs);
    assert_eq!(
        engine.learn.pending_learned.len(),
        crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP,
        "one stride fills staging to its cap"
    );
    assert_eq!(
        engine.learned_cap_skipped(),
        (super::GRAPH_STRIDE - crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP) as u64,
        "only the paced stride refuses past the cap"
    );
    // Second apply regenerates the deferred proof and finishes it.
    engine.learn_owned_proofs(&mut pins, &proofs);
    assert_eq!(
        engine.learn.pending_learned.len(),
        crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP,
        "staging stays capped"
    );
    assert_eq!(
        engine.learned_cap_skipped(),
        (super::GRAPH_STRIDE + 1 - crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP) as u64,
        "the deferred proof refuses exactly once"
    );
    // Third apply is a no-op: every identity is staged or settled.
    engine.learn_owned_proofs(&mut pins, &proofs);
    assert_eq!(
        engine.learn.pending_learned.len(),
        crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP,
        "no duplicate staging on repeat applies"
    );
    assert_eq!(
        engine.learned_cap_skipped(),
        (super::GRAPH_STRIDE + 1 - crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP) as u64,
        "no repeated cap accounting on repeat applies"
    );
    // Unrelated work still advances beside the paced handoff.
    let id = engine.allocate_view_id().unwrap();
    assert_eq!(id, ProcessViewId::for_test(100), "allocation mints past the pacing");
    let work_before = engine.budget.work_units_count();
    engine.charge_discovery_drain(10, 0);
    assert_eq!(
        engine.budget.work_units_count(),
        work_before + 10,
        "event-drain accounting still advances"
    );
}

#[test]
fn carried_fix1_quiet_tick_retires_proven_unmapped_carrier() {
    // Finding 4: a proven-unmapped carrier retires on the next genuinely
    // idle pass through the ordinary tick entry point — the retirement
    // must not wait for unrelated activity, and the promise must hold
    // through the production tick, not just direct candidate calls.
    let child = SettledChild::spawn();
    let p1 = child.id();
    let (mut engine, _dir) = engine_over_cgroup_naming(&[p1]);
    let key = overlay_key(781);
    let me = std::process::id();
    let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
    let id_r = engine.allocate_view_id_for_newcomer(me).unwrap();
    let view_r = ProcessView::open(id_r, me).unwrap();
    let mut module = overlay_module(key);
    module.view = id_r;
    let mut pins = overlay_view_pin(&module, 6200, OVERLAY_SHA, 1, false);
    record_scan_ownership(&mut pins, id_r, key, &module.path);
    pins.prove_scanned_entries_for_test(std::slice::from_ref(&module));
    let seed = engine
        .inventory_candidate(
            &empty,
            &[],
            &[(view_r, vec![module], pins)],
            Vec::new(),
            &empty,
        )
        .unwrap();
    engine.publish.plan = seed.plan;
    engine.publish.pinned = seed.pinned;
    engine.publish.modules = seed.modules;
    engine.view_table.views.push(ProcessView::open(id_r, me).unwrap());
    let object = engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == id_r)
        .expect("the seed row commits")
        .object;
    assert!(
        engine
            .publish.plan
            .slots
            .iter()
            .any(|slot| engine.publish.plan.is_active(slot.index) && slot.object == object),
        "the fixture starts attached"
    );
    let removed = engine
        .inventory_candidate(&BTreeSet::from([id_r]), &[], &[], Vec::new(), &empty)
        .unwrap();
    engine.publish.plan = removed.plan;
    engine.publish.pinned = removed.pinned;
    engine.publish.modules = removed.modules;
    engine.view_table.views.retain(|view| view.id() != id_r);
    engine.release_view_id(id_r);
    assert!(
        engine.publish.modules.iter().any(|module| {
            module.scanned.view == Engine::CARRIED_VIEW_ID && module.object == object
        }),
        "the carrier rides its exit tick"
    );
    // One rowless live view keeps the scope non-empty; nothing else moves.
    let id_p = engine.allocate_view_id_for_newcomer(p1).unwrap();
    engine.view_table.views.push(ProcessView::open(id_p, p1).unwrap());
    assert!(
        engine.newcomer.newcomer_first_seen.is_empty(),
        "no newcomer waits: the carrier is proven unmapped"
    );
    let changed = refresh_inventory_once_changed(&mut engine);
    assert!(
        changed,
        "the idle pass schedules the carrier retirement work"
    );
    assert!(
        engine.publish.modules.iter().all(|module| module.object != object),
        "the genuinely idle pass retires the proven-unmapped carrier"
    );
    assert!(
        engine
            .publish.plan
            .slots
            .iter()
            .filter(|slot| slot.object == object)
            .all(|slot| !engine.publish.plan.is_active(slot.index)),
        "the retired carrier's slots detach"
    );
}

#[test]
fn carried_fix1_exited_prover_stages_unknown_loader_as_transient() {
    // Exited-prover collection delta: a CARRIED proof (its numeric ID
    // already recycled, no pidfd survives) stages with the finite
    // unknown loader and proving_retained=false, so an owned run's
    // staging drain still owes the learned-first-use row. Green
    // pre-fix; the retention-computation mutation kills it.
    use crate::discovery::identity::test_fixture::real_scan_pin;
    let dir = tempfile::tempdir().expect("learned backing dir");
    let backing = dir.path().join("libprov.so");
    std::fs::write(&backing, "p11scope-fixture:shared-provider-bytes").expect("write backing");
    let mut pins = real_scan_pin(&backing, None, 400, &"ab".repeat(32));
    let pin = pins.pinned().next().expect("one pin");
    let (object, key) = (pin.id, pin.key);
    let me = std::process::id();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 7,
        path: "/".into(),
        dir: Arc::new(File::open("/").expect("open root dir")),
    };
    engine.owned_run.owned_run_pid = Some(me);
    engine.view_table.ids.set_next(8);
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(0), me).expect("own view opens"));
    let proofs = vec![OwnedLearnProof {
        view: Engine::CARRIED_VIEW_ID,
        path: backing.to_string_lossy().into_owned(),
        object,
        loader_exe: None,
        loader_unknown_reason: Some(crate::fanotify::LOADER_EXE_UNREADABLE_REASON),
        module: owned_proof_module_without_tables(key),
    }];
    engine.learn_owned_proofs(&mut pins, &proofs);
    assert_eq!(
        engine.learn.pending_learned.len(),
        1,
        "the exited prover's file stages"
    );
    let staged = &engine.learn.pending_learned[0];
    assert!(
        staged.loader_exe.is_none(),
        "no pidfd survives to name the loader"
    );
    assert_eq!(
        staged.loader_unknown_reason,
        Some(crate::fanotify::LOADER_EXE_UNREADABLE_REASON),
        "the retired prover resolves to the finite unknown"
    );
    assert!(
        !staged.proving_retained,
        "the recycled numeric ID proves no retention"
    );
}

#[test]
fn carried_fix1_owned_learn_never_restats_learned_carriers() {
    // Finding 3 (repeat apply): a second apply over already-settled
    // carriers performs no held-file operation — the exact keys skip
    // before the duplicate/stat while staging stays put. Needs the
    // fix1 probe hooks, so it lands with the implementation; the
    // dedup-removal mutation kills it (second-apply probes read 3).
    use crate::discovery::identity::test_fixture::real_scan_pin;
    let dir = tempfile::tempdir().expect("learned backing dir");
    let mut pins = PinnedObjects::empty();
    for index in 0..3 {
        let backing = dir.path().join(format!("libprov{index}.so"));
        std::fs::write(&backing, format!("p11scope-fixture:provider-bytes-{index}"))
            .expect("write backing");
        let sha = format!("{:064x}", 0xcd0000u64 + index as u64);
        let skips = pins.absorb(real_scan_pin(&backing, None, 400, &sha));
        assert!(skips.is_empty(), "{skips:?}");
    }
    let objects: Vec<PinnedObjectId> = pins.pinned().map(|pin| pin.id).collect();
    assert_eq!(objects.len(), 3, "every backing file pins distinctly");
    let proofs: Vec<OwnedLearnProof> = objects
        .iter()
        .enumerate()
        .map(|(index, object)| {
            let key = overlay_key(9100 + index as u64);
            let mut module = owned_proof_module_without_tables(key);
            module.view = Engine::CARRIED_VIEW_ID;
            OwnedLearnProof {
                view: Engine::CARRIED_VIEW_ID,
                path: dir
                    .path()
                    .join(format!("libprov{index}.so"))
                    .to_string_lossy()
                    .into_owned(),
                object: *object,
                loader_exe: None,
                loader_unknown_reason: Some(crate::fanotify::LOADER_EXE_UNREADABLE_REASON),
                module,
            }
        })
        .collect();
    let me = std::process::id();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 7,
        path: "/".into(),
        dir: Arc::new(File::open("/").expect("open root dir")),
    };
    engine.owned_run.owned_run_pid = Some(me);
    engine.view_table.ids.set_next(100);
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(0), me).expect("own view opens"));
    engine.learn_owned_proofs(&mut pins, &proofs);
    assert_eq!(
        engine.learn.owned_learn_stage_attempts_for_test, 3,
        "the first apply attempts every proof"
    );
    assert_eq!(
        engine.learn.owned_learn_file_probes_for_test, 3,
        "the first apply stats every new file once"
    );
    assert_eq!(engine.learn.pending_learned.len(), 3, "all three stage");
    engine.learn_owned_proofs(&mut pins, &proofs);
    assert_eq!(
        engine.learn.owned_learn_stage_attempts_for_test, 3,
        "the repeat apply attempts nothing more"
    );
    assert_eq!(
        engine.learn.owned_learn_file_probes_for_test, 3,
        "the repeat apply stats nothing more"
    );
    assert_eq!(
        engine.learn.pending_learned.len(),
        3,
        "no duplicate staging on repeat applies"
    );
    assert_eq!(
        engine.learned_cap_skipped(),
        0,
        "no cap accounting without pressure"
    );
}
