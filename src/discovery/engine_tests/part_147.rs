
#[test]
fn carried_fix2_queued_refresh_keeps_carrier() {
    // Absence queue arm (refresh): a queued refresh request for an unscanned
    // pid blocks carrier retirement even with empty arrival marks, an empty
    // held-back set and spare view capacity — the queued pid may still map
    // the file. Draining the queue re-proves absence and the carrier drops.
    let key = overlay_key(782);
    let me = std::process::id();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
    let id_r = engine.allocate_view_id_for_newcomer(me).unwrap();
    let view_r = ProcessView::open(id_r, me).unwrap();
    let mut module = overlay_module(key);
    module.view = id_r;
    let mut pins = overlay_view_pin(&module, 6300, OVERLAY_SHA, 1, false);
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
    engine.newcomer.newcomer_first_seen.insert(424244, None);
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
    engine.newcomer.newcomer_first_seen.remove(&424244);
    assert!(
        engine.newcomer.newcomer_first_seen.is_empty(),
        "no timing mark remains"
    );
    assert!(engine.newcomer.held_back.is_empty(), "no held-back retry waits");
    assert!(
        engine.view_table.views.len() < engine.turnover.max_scan_pids,
        "view capacity is spare"
    );
    let queued = 424247;
    assert!(
        engine.request_refresh(queued, None),
        "the refresh request queues"
    );
    engine.publish.plan_rebuild_stable = true;
    let held = engine
        .inventory_candidate(&empty, &[], &[], Vec::new(), &empty)
        .unwrap();
    assert!(
        held.modules.iter().any(|module| {
            module.scanned.view == Engine::CARRIED_VIEW_ID && module.object == object
        }),
        "a queued refresh keeps the carrier (cached path)"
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
        "a queued refresh keeps the carrier (full rebuild)"
    );
    // Control: completing the request re-proves absence; the carrier drops.
    engine.set_disable_empty_tick_fast_path_for_test(false);
    let serviced = engine.refresh_request_snapshot();
    engine.complete_refresh_requests(&serviced, &BTreeSet::new());
    assert!(engine.refresh_queue.is_empty(), "the queue drains");
    engine.publish.plan_rebuild_stable = true;
    let freed = engine
        .inventory_candidate(&empty, &[], &[], Vec::new(), &empty)
        .unwrap();
    assert!(
        freed.modules.iter().all(|module| {
            module.scanned.view != Engine::CARRIED_VIEW_ID || module.object != object
        }),
        "draining the queue re-proves absence and retires the carrier"
    );
}

#[test]
fn carried_fix2_held_back_keeps_carrier() {
    // Absence queue arm (held-back): a pid waiting for its isolation-retry
    // pass blocks carrier retirement even with empty arrival marks, an empty
    // refresh queue and spare view capacity — it is filtered out of the
    // admission set, so only this arm sees it. Releasing the hold re-proves
    // absence and the carrier drops.
    let key = overlay_key(783);
    let me = std::process::id();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
    let id_r = engine.allocate_view_id_for_newcomer(me).unwrap();
    let view_r = ProcessView::open(id_r, me).unwrap();
    let mut module = overlay_module(key);
    module.view = id_r;
    let mut pins = overlay_view_pin(&module, 6400, OVERLAY_SHA, 1, false);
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
    engine.newcomer.newcomer_first_seen.insert(424245, None);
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
    engine.newcomer.newcomer_first_seen.remove(&424245);
    assert!(
        engine.newcomer.newcomer_first_seen.is_empty(),
        "no timing mark remains"
    );
    assert!(engine.refresh_queue.is_empty(), "no refresh request waits");
    assert!(
        engine.view_table.views.len() < engine.turnover.max_scan_pids,
        "view capacity is spare"
    );
    let held_pid = 424248;
    engine.newcomer.held_back.insert(
        held_pid,
        HeldBack {
            strikes: 1,
            retry_pass: engine.newcomer.inventory_passes + 8,
            start_time: None,
        },
    );
    assert!(
        engine.held_back_waiting(held_pid),
        "the hold waits for its retry pass"
    );
    engine.publish.plan_rebuild_stable = true;
    let held = engine
        .inventory_candidate(&empty, &[], &[], Vec::new(), &empty)
        .unwrap();
    assert!(
        held.modules.iter().any(|module| {
            module.scanned.view == Engine::CARRIED_VIEW_ID && module.object == object
        }),
        "a held-back pid keeps the carrier (cached path)"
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
        "a held-back pid keeps the carrier (full rebuild)"
    );
    // Control: releasing the hold (the tick prunes it once the pid admits or
    // leaves) re-proves absence; the carrier drops.
    engine.set_disable_empty_tick_fast_path_for_test(false);
    engine.newcomer.held_back.remove(&held_pid);
    assert!(engine.newcomer.held_back.is_empty(), "the hold releases");
    engine.publish.plan_rebuild_stable = true;
    let freed = engine
        .inventory_candidate(&empty, &[], &[], Vec::new(), &empty)
        .unwrap();
    assert!(
        freed.modules.iter().all(|module| {
            module.scanned.view != Engine::CARRIED_VIEW_ID || module.object != object
        }),
        "releasing the hold re-proves absence and retires the carrier"
    );
}

#[test]
fn carried_fix2_reconcile_arm_deducts_held_ids() {
    // Held-set readers, reconcile arm: the second over-cap pass (the bounded
    // maps slice) deducts retired-but-held IDs from the same maintained
    // count as the ordinary arm. Real pids throughout: the slice re-reads
    // maps, so fixture pids would refuse and select nothing on both twins.
    let child_a = SettledChild::spawn();
    let child_b = SettledChild::spawn();
    let me = std::process::id();
    let mut pids = [me, child_a.id(), child_b.id()];
    pids.sort_unstable();
    let lowest_unknown = *pids
        .iter()
        .find(|pid| **pid != me)
        .expect("a child pid differs from ours");
    let setup = || {
        let parts = mo_shared_pin_parts();
        let mut pins = parts.pins;
        let (bound, skipped) = bind_scanned_modules(&[parts.module_r, parts.module_l], &mut pins);
        assert!(skipped.is_empty(), "{skipped:?}");
        let mut engine = Engine::empty();
        engine.inputs.scope = Scope::System;
        engine.turnover.max_scan_pids = 2;
        // The reconcile slice stops at a wall-time quantum; a slow host
        // must not cut it before it reaches the newcomers.
        engine.scheduler.set_quantum_ns_for_test(u64::MAX);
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
    // Twin 1: R's ID is released while its row still names it, so one free
    // slot is held. Twin 2: the same state rebuilt so the row rides under
    // the reserved carrier and nothing numeric is held.
    let mut held = setup();
    let view_r = ProcessViewId::for_test(MO_VIEW_R);
    held.view_table.views.retain(|view| view.id() != view_r);
    held.release_view_id(view_r);
    assert_eq!(
        held.held_view_id_count(),
        1,
        "a released ID with a naming row stays held"
    );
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
    // First pass is Ordinary on both fresh schedulers: the same signal as
    // the ordinary-arm twin, on real pids.
    let (held_first, held_evicted_first) = held.select_over_cap_desired(&pids);
    let (free_first, free_evicted_first) = free.select_over_cap_desired(&pids);
    assert!(
        !held_evicted_first && !free_evicted_first,
        "ordinary arms evict nothing"
    );
    assert_eq!(
        held_first,
        BTreeSet::from([me]),
        "the held slot admits no newcomer (ordinary)"
    );
    assert_eq!(
        free_first,
        BTreeSet::from([me, lowest_unknown]),
        "the free slot admits one newcomer (ordinary)"
    );
    // Second pass is Reconcile: the same deduction through the maps slice.
    // No view is evictable (L keeps its modules), so nothing evicts and the
    // only difference between the twins is the held deduction.
    let (held_desired, held_evicted) = held.select_over_cap_desired(&pids);
    let (free_desired, free_evicted) = free.select_over_cap_desired(&pids);
    assert!(
        !held_evicted && !free_evicted,
        "no evictable views, so neither arm evicts"
    );
    assert_eq!(
        held_desired,
        BTreeSet::from([me]),
        "the held slot selects no slice pid (reconcile)"
    );
    assert_eq!(
        free_desired,
        BTreeSet::from([me, lowest_unknown]),
        "the free slot selects one slice pid (reconcile)"
    );
}

#[test]
fn carried_fix2_restore_refreshes_held_ids() {
    // Held-set site, snapshot restore: putting back the publication after a
    // failed start recomputes the held set from the restored modules, in
    // both stale directions — a lost held ID comes back, a stale one drops.
    let setup = || {
        let parts = mo_shared_pin_parts();
        let mut pins = parts.pins;
        let (bound, skipped) = bind_scanned_modules(&[parts.module_r, parts.module_l], &mut pins);
        assert!(skipped.is_empty(), "{skipped:?}");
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
        let view_r = ProcessViewId::for_test(MO_VIEW_R);
        engine.view_table.views.retain(|view| view.id() != view_r);
        engine.release_view_id(view_r);
        assert_eq!(
            engine.held_view_id_count(),
            1,
            "a released ID with a naming row stays held"
        );
        engine
    };
    // Under-hold: the restored modules name R but the set lost it.
    let mut engine = setup();
    let snapshot = engine.start_publication_snapshot();
    engine.view_table.ids.clear_held();
    assert_eq!(
        engine.held_view_id_count(),
        0,
        "stale: the held ID was lost before the restore"
    );
    engine.restore_start_publication(snapshot);
    assert!(
        engine
            .publish.modules
            .iter()
            .any(|module| module.scanned.view == ProcessViewId::for_test(MO_VIEW_R)),
        "the restore keeps R's naming row"
    );
    assert_eq!(
        engine.held_view_id_count(),
        1,
        "the restore recomputes the lost held ID"
    );
    // Over-hold: the restored modules drop R's row but the set kept it.
    let mut engine = setup();
    let mut snapshot = engine.start_publication_snapshot();
    snapshot
        .modules
        .retain(|module| module.scanned.view != ProcessViewId::for_test(MO_VIEW_R));
    assert_eq!(
        engine.held_view_id_count(),
        1,
        "stale: the freed ID is still held before the restore"
    );
    engine.restore_start_publication(snapshot);
    assert!(
        engine
            .publish.modules
            .iter()
            .all(|module| module.scanned.view != ProcessViewId::for_test(MO_VIEW_R)),
        "the restore drops R's row"
    );
    assert_eq!(
        engine.held_view_id_count(),
        0,
        "the restore drops the stale held ID"
    );
    // Named verdicts: the restore rebuilds the named set too, so a stale
    // ghost entry cannot make a later release hold a rowless ID.
    let mut engine = setup();
    let snapshot = engine.start_publication_snapshot();
    engine.view_table.ids.insert_named(999);
    assert!(
        engine.view_table.ids.named().contains(&999),
        "stale: a ghost ID pollutes the named set"
    );
    engine.restore_start_publication(snapshot);
    assert!(
        !engine.view_table.ids.named().contains(&999),
        "the restore rebuilds the named set"
    );
    engine.release_view_id(ProcessViewId::for_test(999));
    assert!(
        engine.view_table.ids.retired().contains(&999),
        "the ghost still returns to the free list"
    );
    assert_eq!(
        engine.held_view_id_count(),
        1,
        "releasing the ghost holds nothing (only R stays held)"
    );
}

#[test]
fn carried_fix2_reserved_identity_excludes_all_sentinels() {
    // Reserved-identity filtering for every sentinel: the run-learned owner
    // and the probationary sentinel never enter generation currency either —
    // through the cached builder, the full builder and the staleness choke —
    // and the predicate rejects each clause while admitting numerics. (The
    // realistic committed-CARRIED path stays pinned by the fix1 cached test.)
    for reserved in [
        Engine::CARRIED_VIEW_ID,
        Engine::RUN_LEARNED_VIEW_ID,
        Engine::PROBATIONARY_VIEW_ID,
    ] {
        assert!(
            !Engine::is_process_generation_view(reserved),
            "the predicate rejects {reserved:?}"
        );
    }
    for numeric in [
        ProcessViewId::for_test(0),
        ProcessViewId::for_test(7),
        ProcessViewId::for_test(u32::MAX - 3),
    ] {
        assert!(
            Engine::is_process_generation_view(numeric),
            "the predicate admits {numeric:?}"
        );
    }
    // The choke never compares a reserved owner as a generation, with or
    // without live views; the numeric control still reads stale when viewless.
    let stray = ProcessViewId::for_test(4242);
    let all = BTreeSet::from([
        Engine::CARRIED_VIEW_ID,
        Engine::RUN_LEARNED_VIEW_ID,
        Engine::PROBATIONARY_VIEW_ID,
        stray,
    ]);
    assert_eq!(
        stale_process_views(&[], &[], &all),
        BTreeSet::from([stray]),
        "only the viewless numeric reads stale"
    );
    let me = std::process::id();
    let id_r = ProcessViewId::for_test(4243);
    let live = ProcessView::open(id_r, me).unwrap();
    let with_live = BTreeSet::from([
        Engine::CARRIED_VIEW_ID,
        Engine::RUN_LEARNED_VIEW_ID,
        Engine::PROBATIONARY_VIEW_ID,
        id_r,
    ]);
    assert!(
        stale_process_views(std::slice::from_ref(&live), &[], &with_live).is_empty(),
        "a current numeric plus reserved owners reads fully current"
    );
    // Builders: one bound numeric row, then synthetic reserved rows beside
    // it. The committed synthetics skip CARRIED (it would arm the quiet
    // mirror and divert the cached phase to the full path by design); the
    // run-learned store carries the canonical full-path row, since the join
    // drops committed run-learned copies as stale.
    let key = overlay_key(785);
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
    let view_id = engine.allocate_view_id_for_newcomer(me).unwrap();
    let view = ProcessView::open(view_id, me).unwrap();
    let mut module = overlay_module(key);
    module.view = view_id;
    let mut pins = overlay_view_pin(&module, 6500, OVERLAY_SHA, 1, false);
    record_scan_ownership(&mut pins, view_id, key, &module.path);
    pins.prove_scanned_entries_for_test(std::slice::from_ref(&module));
    let seed = engine
        .inventory_candidate(
            &empty,
            &[],
            &[(view, vec![module], pins)],
            Vec::new(),
            &empty,
        )
        .unwrap();
    engine.publish.plan = seed.plan;
    engine.publish.pinned = seed.pinned;
    engine.publish.modules = seed.modules;
    engine.view_table.views.push(ProcessView::open(view_id, me).unwrap());
    let template = engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == view_id)
        .expect("the seed row commits")
        .clone();
    for reserved in [Engine::RUN_LEARNED_VIEW_ID, Engine::PROBATIONARY_VIEW_ID] {
        let mut row = template.clone();
        row.scanned.view = reserved;
        engine.publish.modules.push(row);
    }
    let mut stored = template.scanned.clone();
    stored.view = Engine::RUN_LEARNED_VIEW_ID;
    engine.learn.run_learned_modules.push(stored);
    // Cached phase: the kill switch proves the cached line ran (the full
    // path would refuse), and currency names no reserved owner.
    engine.publish.plan_rebuild_stable = true;
    engine.apply_knobs.fail_full_candidate_rebuild_for_test = true;
    let cached = engine
        .inventory_candidate(&empty, &[], &[], Vec::new(), &empty)
        .expect("the cached path succeeds with the kill switch armed");
    for reserved in [Engine::RUN_LEARNED_VIEW_ID, Engine::PROBATIONARY_VIEW_ID] {
        assert!(
            cached
                .modules
                .iter()
                .any(|module| module.scanned.view == reserved),
            "the {reserved:?} row reaches the cached currency"
        );
        assert!(
            !cached.views.contains(&reserved),
            "cached currency names no {reserved:?}: {:?}",
            cached.views
        );
    }
    assert!(
        cached.views.contains(&view_id),
        "the numeric control stays in cached currency"
    );
    // Full phase: both reserved rows bind, and neither enters currency.
    engine.apply_knobs.fail_full_candidate_rebuild_for_test = false;
    engine.set_disable_empty_tick_fast_path_for_test(true);
    let full = engine
        .inventory_candidate(&empty, &[], &[], Vec::new(), &empty)
        .unwrap();
    assert!(
        full.built_by_full_rebuild,
        "the twin takes the full rebuild"
    );
    for reserved in [Engine::RUN_LEARNED_VIEW_ID, Engine::PROBATIONARY_VIEW_ID] {
        assert!(
            full.modules
                .iter()
                .any(|module| module.scanned.view == reserved),
            "the {reserved:?} row binds through the full rebuild"
        );
        assert!(
            !full.views.contains(&reserved),
            "full currency names no {reserved:?}: {:?}",
            full.views
        );
    }
    assert!(
        full.views.contains(&view_id),
        "the numeric control stays in full currency"
    );
}

#[test]
fn carried_fix2_owned_learn_rotates_past_unstageable_head() {
    // Learn stride fairness: a full stride of persistently unstageable head
    // proofs (no held file, so every attempt fails before the stat) must not
    // starve the tail forever. The per-apply start offset rotates, so the
    // legitimate tail stages within two applies and never stages twice.
    use crate::discovery::identity::test_fixture::real_scan_pin;
    const HEAD: usize = super::GRAPH_STRIDE;
    let dir = tempfile::tempdir().expect("learned backing dir");
    let tail_backing = dir.path().join("libprov-tail.so");
    std::fs::write(&tail_backing, "p11scope-fixture:tail-provider-bytes").expect("write backing");
    let mut pins = PinnedObjects::empty();
    let skips = pins.absorb(real_scan_pin(
        &tail_backing,
        None,
        400,
        &format!("{:064x}", 0xef0000u64),
    ));
    assert!(skips.is_empty(), "{skips:?}");
    let tail_object = pins.pinned().next().expect("one tail pin").id;
    let mut proofs = Vec::with_capacity(HEAD + 1);
    for index in 0..HEAD {
        // Fabricated objects no pin backs: `file_for` misses every apply.
        let object = PinnedObjectId(0x7000_0000 + index as u32);
        assert!(
            pins.file_for(object).is_none(),
            "head proof {index} stages no file"
        );
        let key = overlay_key(9200 + index as u64);
        let mut module = owned_proof_module_without_tables(key);
        module.view = Engine::CARRIED_VIEW_ID;
        proofs.push(OwnedLearnProof {
            view: Engine::CARRIED_VIEW_ID,
            path: format!("/nonexistent/libprov-head{index}.so"),
            object,
            loader_exe: None,
            loader_unknown_reason: Some(crate::fanotify::LOADER_EXE_UNREADABLE_REASON),
            module,
        });
    }
    let tail_path = tail_backing.to_string_lossy().into_owned();
    let mut tail_module = owned_proof_module_without_tables(overlay_key(9200 + HEAD as u64));
    tail_module.view = Engine::CARRIED_VIEW_ID;
    proofs.push(OwnedLearnProof {
        view: Engine::CARRIED_VIEW_ID,
        path: tail_path.clone(),
        object: tail_object,
        loader_exe: None,
        loader_unknown_reason: Some(crate::fanotify::LOADER_EXE_UNREADABLE_REASON),
        module: tail_module,
    });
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
    // First apply spends the whole stride on the failing head; the tail
    // defers with no file operation yet.
    engine.learn_owned_proofs(&mut pins, &proofs);
    assert!(
        engine.learn.pending_learned.is_empty(),
        "the head stages nothing on the first apply"
    );
    assert_eq!(
        engine.learn.owned_learn_stage_attempts_for_test, HEAD as u64,
        "the first apply attempts the whole head"
    );
    assert_eq!(
        engine.learn.owned_learn_file_probes_for_test, 0,
        "file-less proofs probe no file"
    );
    // Second apply rotates past the head: the tail stages exactly once.
    engine.learn_owned_proofs(&mut pins, &proofs);
    assert_eq!(
        engine.learn.pending_learned.len(),
        1,
        "the rotated tail stages on the second apply"
    );
    assert_eq!(
        engine.learn.pending_learned[0].display_path, tail_path,
        "the staged file is the tail"
    );
    assert_eq!(
        engine.learn.owned_learn_file_probes_for_test, 1,
        "the tail probes its file exactly once"
    );
    // Third apply stages nothing more: the tail dedups by its exact key.
    engine.learn_owned_proofs(&mut pins, &proofs);
    assert_eq!(
        engine.learn.pending_learned.len(),
        1,
        "no duplicate staging on repeat applies"
    );
    assert_eq!(
        engine.learn.owned_learn_file_probes_for_test, 1,
        "the repeat apply stats nothing more"
    );
}

#[test]
fn carried_fix2_release_holds_only_named_ids() {
    // Release exactness without the per-release scan: a release holds its
    // ID exactly when a committed row still names it (read from the
    // maintained named set, O(log n)) — a rowless release recycles at once
    // with no commit in between, and the commit refresh keeps the verdicts
    // exact. Dropping the insert, the named refresh, or the verdict (always
    // insert / never insert) fails one of the phases below.
    let parts = mo_shared_pin_parts();
    let mut pins = parts.pins;
    let (bound, skipped) = bind_scanned_modules(&[parts.module_r, parts.module_l], &mut pins);
    assert!(skipped.is_empty(), "{skipped:?}");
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
    let view_r = ProcessViewId::for_test(MO_VIEW_R);
    let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
    // R exits while its row still names it: the release holds the ID.
    engine.view_table.views.retain(|view| view.id() != view_r);
    engine.release_view_id(view_r);
    assert_eq!(
        engine.held_view_id_count(),
        1,
        "a named release holds its ID"
    );
    // While the ID is held, allocation mints past it instead of reusing it.
    let skipped = engine.allocate_view_id().unwrap();
    assert_eq!(skipped, ProcessViewId::for_test(100), "allocation skips the held ID");
    assert!(
        engine.view_table.ids.retired().contains(&view_r.get()),
        "the held ID waits on the free list"
    );
    // The rebuild re-owns the row under the carrier through a production
    // apply, freeing the numeric ID exactly. A ghost entry poisons the
    // named set first, so the exact-set assert below proves the commit
    // refresh rebuilt it (neither stale nor empty passes).
    engine.view_table.ids.insert_named(1000);
    let rebuilt = engine
        .inventory_candidate(&BTreeSet::from([view_r]), &[], &[], Vec::new(), &empty)
        .unwrap();
    let mut session = ScriptedSession::default();
    let mut additions_allowed = true;
    engine
        .apply_candidate(&mut session, rebuilt, &mut additions_allowed, false, &[])
        .expect("the rebuild applies");
    assert_eq!(
        engine.held_view_id_count(),
        0,
        "a carrier-owned row holds no numeric ID"
    );
    assert_eq!(
        *engine.view_table.ids.named(),
        BTreeSet::from([MO_VIEW_L, Engine::CARRIED_VIEW_ID.get()]),
        "the commit refresh rebuilds the named set exactly"
    );
    // The freed ID recycles into a rowless view, which exits at once: the
    // rowless release holds nothing and the ID recycles again immediately.
    let recycled = engine.allocate_view_id().unwrap();
    assert_eq!(recycled, view_r, "the freed ID recycles first");
    engine
        .view_table.views
        .push(ProcessView::open(recycled, std::process::id()).unwrap());
    assert!(
        engine
            .publish.modules
            .iter()
            .all(|module| module.scanned.view != recycled),
        "the recycled view files no row"
    );
    engine.view_table.views.retain(|view| view.id() != recycled);
    engine.release_view_id(recycled);
    assert!(
        engine.view_table.ids.retired().contains(&recycled.get()),
        "the released ID returns to the free list"
    );
    assert_eq!(
        engine.held_view_id_count(),
        0,
        "a rowless release holds nothing"
    );
    let reused = engine.allocate_view_id().unwrap();
    assert_eq!(
        reused, recycled,
        "the rowless release recycles at once, with no commit between"
    );
    // A further rowless release plus a commit keep the verdicts exact.
    engine
        .view_table.views
        .push(ProcessView::open(reused, std::process::id()).unwrap());
    engine.view_table.views.retain(|view| view.id() != reused);
    engine.release_view_id(reused);
    assert_eq!(
        engine.held_view_id_count(),
        0,
        "the second rowless release holds nothing either"
    );
    let freed = engine
        .inventory_candidate(&empty, &[], &[], Vec::new(), &empty)
        .unwrap();
    engine
        .apply_candidate(&mut session, freed, &mut additions_allowed, false, &[])
        .expect("the refresh commit applies");
    assert_eq!(
        engine.held_view_id_count(),
        0,
        "the commit refresh keeps the rowless ID free"
    );
    let again = engine.allocate_view_id().unwrap();
    assert_eq!(again, recycled, "the ID keeps recycling after the commit");
    // A second named release on maintained state holds too: with the named
    // set already built, no lazy rebuild masks a dropped insert.
    let parts2 = mo_shared_pin_parts();
    let mut pins2 = parts2.pins;
    let (bound2, skipped2) = bind_scanned_modules(&[parts2.module_r, parts2.module_l], &mut pins2);
    assert!(skipped2.is_empty(), "{skipped2:?}");
    let mut engine2 = Engine::empty();
    engine2.inputs.scope = Scope::System;
    engine2.view_table.ids.set_next(100);
    engine2.publish.plan = plan::build_from_reconciled_modules(&bound2);
    engine2.publish.pinned = pins2;
    engine2.publish.modules = bound2;
    for view in [MO_VIEW_R, MO_VIEW_L] {
        engine2
            .view_table.views
            .push(ProcessView::open(ProcessViewId::for_test(view), std::process::id()).unwrap());
    }
    engine2
        .view_table.views
        .retain(|view| view.id() != ProcessViewId::for_test(MO_VIEW_R));
    engine2.release_view_id(ProcessViewId::for_test(MO_VIEW_R));
    assert_eq!(
        engine2.held_view_id_count(),
        1,
        "the first named release holds"
    );
    assert!(
        !engine2.view_table.ids.named().is_empty(),
        "the first release maintains the named set"
    );
    engine2
        .view_table.views
        .retain(|view| view.id() != ProcessViewId::for_test(MO_VIEW_L));
    engine2.release_view_id(ProcessViewId::for_test(MO_VIEW_L));
    assert_eq!(
        engine2.held_view_id_count(),
        2,
        "a maintained-state named release holds too"
    );
    // A rowless engine holds nothing even with a stale named entry: with
    // no rows, no verdict can name anything.
    let mut bare = Engine::empty();
    bare.view_table.ids.insert_named(7);
    bare.release_view_id(ProcessViewId::for_test(7));
    assert!(
        bare.view_table.ids.retired().contains(&7),
        "the rowless release still recycles its ID"
    );
    assert_eq!(
        bare.held_view_id_count(),
        0,
        "no rows means no held IDs, stale entries or not"
    );
}
