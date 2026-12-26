
#[test]
fn carried_fix4_carrier_retirement_paces_sixty_four_per_assembly() {
    // F5 pacing: one assembly retires at most one stride of carriers,
    // however many accumulated while absence was unproven. 65
    // distinct-file carriers retire over two ticks (64, then the
    // last), the riding carrier keeps its pin, the quiet mirror
    // stays off the fast path until the last drops, and nothing
    // resurrects.
    const CARRIERS: usize = super::GRAPH_STRIDE + 1;
    let me = std::process::id();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
    let id_v = engine.allocate_view_id_for_newcomer(me).unwrap();
    let view_v = ProcessView::open(id_v, me).unwrap();
    let mut modules = Vec::with_capacity(CARRIERS);
    let mut pins = PinnedObjects::empty();
    let dir = tempfile::tempdir().unwrap();
    for index in 0..CARRIERS {
        let key = overlay_key(9130 + index as u64);
        let mut module = overlay_module(key);
        module.view = id_v;
        let mut mpins = overlay_view_pin(&module, 8100 + index as u64, OVERLAY_SHA, 1, false);
        let file = crate::discovery::identity::test_fixture::backing_file(&dir, &format!("{index}.so"));
        crate::discovery::identity::test_fixture::reback(&mut mpins, &file);
        let skips = pins.absorb(mpins);
        assert!(skips.is_empty(), "{skips:?}");
        record_scan_ownership(&mut pins, id_v, key, &module.path);
        pins.prove_scanned_entries_for_test(std::slice::from_ref(&module));
        modules.push(module);
    }
    let seed = engine
        .inventory_candidate(&empty, &[], &[(view_v, modules, pins)], Vec::new(), &empty)
        .unwrap();
    engine.publish.plan = seed.plan;
    engine.publish.pinned = seed.pinned;
    engine.publish.modules = seed.modules;
    engine.view_table.views.push(ProcessView::open(id_v, me).unwrap());
    assert_eq!(engine.publish.modules.len(), CARRIERS, "all carriers seed");
    // Exit: all 65 ride as newly carried (no retirement on the exit
    // tick itself).
    let exited = engine
        .inventory_candidate(&BTreeSet::from([id_v]), &[], &[], Vec::new(), &empty)
        .unwrap();
    engine.publish.plan = exited.plan;
    engine.publish.pinned = exited.pinned;
    engine.publish.modules = exited.modules;
    engine.view_table.views.retain(|view| view.id() != id_v);
    engine.release_view_id(id_v);
    assert_eq!(
        engine
            .publish.modules
            .iter()
            .filter(|module| module.scanned.view == Engine::CARRIED_VIEW_ID)
            .count(),
        CARRIERS,
        "all carriers ride their exit tick"
    );
    assert_eq!(
        engine.carried.carrier_pins_reclaimed_for_test, 0,
        "no pin reclaims on the exit tick"
    );
    let objects: BTreeSet<PinnedObjectId> =
        engine.publish.modules.iter().map(|module| module.object).collect();
    assert_eq!(objects.len(), CARRIERS, "distinct files pin distinctly");
    // Weak shares of every carrier file (downgraded without cloning,
    // so the handles themselves keep nothing alive): reclaim must
    // drop the last strong share of each retired file.
    let weaks: Vec<std::sync::Weak<std::fs::File>> = objects
        .iter()
        .map(|id| {
            engine
                .publish.pinned
                .weak_file_for_test(*id)
                .expect("every carrier file shares")
        })
        .collect();
    // Tick 1: one stride retires, one rides.
    engine.publish.plan_rebuild_stable = true;
    let tick1 = engine
        .inventory_candidate(&empty, &[], &[], Vec::new(), &empty)
        .unwrap();
    engine.publish.plan = tick1.plan;
    engine.publish.pinned = tick1.pinned;
    engine.publish.modules = tick1.modules;
    assert_eq!(
        engine.carried.carrier_pins_reclaimed_for_test,
        super::GRAPH_STRIDE as u64,
        "one assembly reclaims one stride"
    );
    assert_eq!(
        weaks.iter().filter(|weak| weak.upgrade().is_none()).count(),
        super::GRAPH_STRIDE,
        "one stride of files loses its last share (closes ride the commit)"
    );
    assert_eq!(
        engine
            .publish.modules
            .iter()
            .filter(|module| module.scanned.view == Engine::CARRIED_VIEW_ID)
            .count(),
        1,
        "one carrier rides for the next tick"
    );
    let riding = engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == Engine::CARRIED_VIEW_ID)
        .expect("the riding carrier")
        .object;
    assert!(
        engine.publish.pinned.summary(riding).is_some(),
        "the riding carrier keeps its pin"
    );
    assert!(
        engine.carried_rows_would_drop(),
        "the mirror stays off the fast path while a carrier rides droppable"
    );
    // Tick 2: the last retires, nothing resurrects.
    engine.publish.plan_rebuild_stable = true;
    let tick2 = engine
        .inventory_candidate(&empty, &[], &[], Vec::new(), &empty)
        .unwrap();
    engine.publish.plan = tick2.plan;
    engine.publish.pinned = tick2.pinned;
    engine.publish.modules = tick2.modules;
    assert_eq!(
        engine.carried.carrier_pins_reclaimed_for_test, CARRIERS as u64,
        "eventual full reclaim"
    );
    assert!(
        engine
            .publish.modules
            .iter()
            .all(|module| module.scanned.view != Engine::CARRIED_VIEW_ID),
        "no carrier rides forever"
    );
    assert!(
        objects
            .iter()
            .all(|id| engine.publish.pinned.summary(*id).is_none()),
        "no retired pin resurrects"
    );
    assert!(
        weaks.iter().all(|weak| weak.upgrade().is_none()),
        "every retired file loses its last share"
    );
}

#[test]
fn carried_fix4_rejected_carrier_reclaims_pin() {
    // F5 row-loss arms: a carrier that survives normalization but
    // loses its row to the rejection filter still reclaims its
    // carrier-only pin (reclamation reads the final surviving row
    // set, not the normalize-time set). A live claim on the same
    // path keeps the pin.
    let target = overlay_key(9799);
    // Main: the rejected carrier's pin reclaims.
    let (mut engine, object) = fix3_seed_carrier(974);
    for module in engine.publish.modules.iter_mut() {
        if module.scanned.view == Engine::CARRIED_VIEW_ID {
            module.scanned.tables[0].entries[0].object = target;
        }
    }
    engine
        .publish.pinned
        .reapply_rejected_keys(&BTreeSet::from([target]));
    // Absence stays unproven so normalization keeps the row and only
    // the rejection filter drops it; the full rebuild runs past the
    // keep-verdict fast path.
    engine.newcomer.newcomer_first_seen.insert(424310, None);
    engine.set_disable_empty_tick_fast_path_for_test(true);
    let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
    engine.publish.plan_rebuild_stable = true;
    let tick = engine
        .inventory_candidate(&empty, &[], &[], Vec::new(), &empty)
        .unwrap();
    engine.publish.plan = tick.plan;
    engine.publish.pinned = tick.pinned;
    engine.publish.modules = tick.modules;
    assert!(
        engine.publish.modules.iter().all(|module| module.object != object),
        "the rejected carrier row drops"
    );
    assert!(
        engine.publish.pinned.summary(object).is_none(),
        "the rejected carrier's pin reclaims (post-filter retirement)"
    );
    // Shared control: a live claim keeps the pin on the same path.
    let (mut engine, object) = fix3_seed_carrier(975);
    for module in engine.publish.modules.iter_mut() {
        if module.scanned.view == Engine::CARRIED_VIEW_ID {
            module.scanned.tables[0].entries[0].object = target;
        }
    }
    engine
        .publish.pinned
        .reapply_rejected_keys(&BTreeSet::from([target]));
    engine.newcomer.newcomer_first_seen.insert(424311, None);
    engine.set_disable_empty_tick_fast_path_for_test(true);
    let me = std::process::id();
    let id_c = engine.allocate_view_id_for_newcomer(me).unwrap();
    engine.view_table.views.push(ProcessView::open(id_c, me).unwrap());
    record_scan_ownership(&mut engine.publish.pinned, id_c, overlay_key(975), OVERLAY_PATH);
    engine.publish.plan_rebuild_stable = true;
    let tick = engine
        .inventory_candidate(&empty, &[], &[], Vec::new(), &empty)
        .unwrap();
    engine.publish.plan = tick.plan;
    engine.publish.pinned = tick.pinned;
    engine.publish.modules = tick.modules;
    assert!(
        engine.publish.modules.iter().all(|module| module.object != object),
        "the rejected carrier row drops under the claim too"
    );
    assert!(
        engine.publish.pinned.summary(object).is_some(),
        "a live claim keeps the rejected carrier's pin"
    );
}

#[test]
fn carried_fix4_loader_rebuild_reclaims_rejected_carrier() {
    // F5 every builder: the loader assembly takes the same
    // post-filter retirement path as the inventory and replay
    // assemblies. A riding carrier rejected on a loader rebuild
    // (cache cold, so the full bind path runs) reclaims its
    // carrier-only pin.
    let target = overlay_key(9798);
    let (mut engine, object) = fix3_seed_carrier(978);
    for module in engine.publish.modules.iter_mut() {
        if module.scanned.view == Engine::CARRIED_VIEW_ID {
            module.scanned.tables[0].entries[0].object = target;
        }
    }
    engine
        .publish.pinned
        .reapply_rejected_keys(&BTreeSet::from([target]));
    let me = std::process::id();
    let id_s = engine.allocate_view_id_for_newcomer(me).unwrap();
    engine.view_table.views.push(ProcessView::open(id_s, me).unwrap());
    let loader_key = overlay_key(9797);
    let loader_module = overlay_module(loader_key);
    let loader_pins = overlay_view_pin(&loader_module, 8320, OVERLAY_SHA, 1, false);
    let local_loader = loader_pins
        .id_for_scanned(&loader_module, loader_module.key, &loader_module.path)
        .expect("the loader pin resolves");
    assert!(
        engine.publish.loader_plan_cache.is_none(),
        "the cold loader cache forces the full bind path"
    );
    let (candidate, loader) = engine
        .loader_candidate(id_s, &loader_module, &loader_pins, local_loader, Vec::new())
        .unwrap();
    assert!(loader.is_some(), "the exact loader pin survives");
    assert!(
        candidate.loader_plan_proof.is_none(),
        "the cold rebuild takes the full path (no cache-hit bypass)"
    );
    assert!(
        candidate
            .modules
            .iter()
            .all(|module| module.object != object),
        "the rejected carrier row drops on the loader path"
    );
    engine.publish.plan = candidate.plan;
    engine.publish.pinned = candidate.pinned;
    engine.publish.modules = candidate.modules;
    assert!(
        engine.publish.pinned.summary(object).is_none(),
        "the rejected carrier's pin reclaims on the loader path"
    );
}

#[test]
fn carried_fix4_bind_dropped_carrier_reclaims_pin() {
    // F5 row-loss arms: a carrier that survives normalization but
    // loses its row to strict binding still reclaims its
    // carrier-only pin. A live claim on the same path keeps the pin.
    // Main: the bind-dropped carrier's pin reclaims.
    let (mut engine, object) = fix3_seed_carrier(976);
    for module in engine.publish.modules.iter_mut() {
        if module.scanned.view == Engine::CARRIED_VIEW_ID {
            module.scanned.decoder_abi = Some(scopekit_elf::ElfAbi::Ilp32);
        }
    }
    engine.newcomer.newcomer_first_seen.insert(424312, None);
    engine.set_disable_empty_tick_fast_path_for_test(true);
    let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
    engine.publish.plan_rebuild_stable = true;
    let tick = engine
        .inventory_candidate(&empty, &[], &[], Vec::new(), &empty)
        .unwrap();
    engine.publish.plan = tick.plan;
    engine.publish.pinned = tick.pinned;
    engine.publish.modules = tick.modules;
    assert!(
        engine.publish.modules.iter().all(|module| module.object != object),
        "the bind-dropped carrier row drops"
    );
    assert!(
        engine.publish.pinned.summary(object).is_none(),
        "the bind-dropped carrier's pin reclaims (post-bind retirement)"
    );
    // Shared control: a live claim keeps the pin on the same path.
    let (mut engine, object) = fix3_seed_carrier(977);
    for module in engine.publish.modules.iter_mut() {
        if module.scanned.view == Engine::CARRIED_VIEW_ID {
            module.scanned.decoder_abi = Some(scopekit_elf::ElfAbi::Ilp32);
        }
    }
    engine.newcomer.newcomer_first_seen.insert(424313, None);
    engine.set_disable_empty_tick_fast_path_for_test(true);
    let me = std::process::id();
    let id_c = engine.allocate_view_id_for_newcomer(me).unwrap();
    engine.view_table.views.push(ProcessView::open(id_c, me).unwrap());
    record_scan_ownership(&mut engine.publish.pinned, id_c, overlay_key(977), OVERLAY_PATH);
    engine.publish.plan_rebuild_stable = true;
    let tick = engine
        .inventory_candidate(&empty, &[], &[], Vec::new(), &empty)
        .unwrap();
    engine.publish.plan = tick.plan;
    engine.publish.pinned = tick.pinned;
    engine.publish.modules = tick.modules;
    assert!(
        engine.publish.modules.iter().all(|module| module.object != object),
        "the bind-dropped carrier row drops under the claim too"
    );
    assert!(
        engine.publish.pinned.summary(object).is_some(),
        "a live claim keeps the bind-dropped carrier's pin"
    );
}

#[test]
fn carried_fix4_loader_cache_hit_skips_held_rebuild() {
    // F3b flag: the loader-plan cache-hit candidate (the second
    // `true` builder beside the quiet-unchanged path) clones rows
    // unchanged: committing it skips the named/held rebuild with
    // exact sets.
    let fixture = super::LoaderPlanningFixture::new();
    let mut engine = fixture.engine();
    assert_eq!(
        engine.publish.held_refresh_skipped_for_test, 0,
        "the warmup takes the full path"
    );
    let (candidate, _) = fixture.candidate(&mut engine, false);
    assert!(
        candidate.loader_plan_proof.is_some(),
        "the candidate takes the cache-hit branch"
    );
    assert!(
        candidate.modules_unchanged,
        "the cache-hit candidate clones rows unchanged"
    );
    assert_eq!(
        candidate.modules, engine.publish.modules,
        "the clone carries the committed rows"
    );
    let named_before = engine.view_table.ids.named().clone();
    let held_before = engine.view_table.ids.held().clone();
    let outcome = super::apply_loader_planning_candidate(&mut engine, candidate);
    assert_eq!(
        outcome.disposition,
        ApplyDisposition::Accepted,
        "the cache-hit candidate commits"
    );
    assert_eq!(
        engine.publish.held_refresh_skipped_for_test, 1,
        "the cache-hit commit skips the rebuild"
    );
    assert_eq!(
        *engine.view_table.ids.named(), named_before,
        "the named set stays exact without a rebuild"
    );
    assert_eq!(
        *engine.view_table.ids.held(), held_before,
        "the held set stays exact without a rebuild"
    );
}

#[test]
fn carried_fix4_coowner_clauses_keep_pins_independently() {
    // F5 clause-level guards: each co-owner clause keeps a rowless
    // carrier-only pin on its own — a selection claim through its
    // hook-owner leg alone, through its selected-object leg alone, a
    // selection table alone, a prearm watch alone (no witness), and
    // a raw alias alone (claims scrubbed). Each phase seeds a fresh
    // carrier, installs exactly one co-owner kind, then runs the
    // quiet detach that would otherwise reclaim.
    let me = std::process::id();
    let detach_quietly = |engine: &mut Engine| {
        let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
        engine.publish.plan_rebuild_stable = true;
        let quiet = engine
            .inventory_candidate(&empty, &[], &[], Vec::new(), &empty)
            .unwrap();
        engine.publish.plan = quiet.plan;
        engine.publish.pinned = quiet.pinned;
        engine.publish.modules = quiet.modules;
    };
    // Selection claim, hook-owner leg only.
    let (mut engine, object) = fix3_seed_carrier(981);
    let provider = engine
        .publish.pinned
        .owned_timing_key(object)
        .expect("the carrier object has a timing key");
    let id_w = engine.allocate_view_id_for_newcomer(me).unwrap();
    engine.view_table.views.push(ProcessView::open(id_w, me).unwrap());
    engine.selection.selection_claims.insert(
        SelectionClaimKey {
            binding_id: 424242,
            view: id_w,
            context: 0,
            hook_owner: object,
            provider: provider.clone(),
            selected_object: PinnedObjectId(999991),
            table_file_offset: 0,
            version: SelectionVersionClass::V3_0,
            flags: 0,
            name: "C_Initialize",
            file_offset: 0,
        },
        SelectionClaim {
            target: plan::AttachKey {
                object,
                file_offset: 0,
            },
            object_path: OVERLAY_PATH.into(),
        },
    );
    detach_quietly(&mut engine);
    assert!(
        engine.publish.modules.iter().all(|module| module.object != object),
        "the row still retires"
    );
    assert!(
        engine.publish.pinned.summary(object).is_some(),
        "a hook-owner-only selection claim keeps the pin"
    );
    // Selection claim, selected-object leg only.
    let (mut engine, object) = fix3_seed_carrier(982);
    let provider = engine
        .publish.pinned
        .owned_timing_key(object)
        .expect("the carrier object has a timing key");
    let id_w = engine.allocate_view_id_for_newcomer(me).unwrap();
    engine.view_table.views.push(ProcessView::open(id_w, me).unwrap());
    engine.selection.selection_claims.insert(
        SelectionClaimKey {
            binding_id: 424243,
            view: id_w,
            context: 0,
            hook_owner: PinnedObjectId(999992),
            provider,
            selected_object: object,
            table_file_offset: 0,
            version: SelectionVersionClass::V3_0,
            flags: 0,
            name: "C_Initialize",
            file_offset: 0,
        },
        SelectionClaim {
            target: plan::AttachKey {
                object,
                file_offset: 0,
            },
            object_path: OVERLAY_PATH.into(),
        },
    );
    detach_quietly(&mut engine);
    assert!(
        engine.publish.modules.iter().all(|module| module.object != object),
        "the row still retires"
    );
    assert!(
        engine.publish.pinned.summary(object).is_some(),
        "a selected-object-only selection claim keeps the pin"
    );
    // Selection table only (no claim, no binding).
    let (mut engine, object) = fix3_seed_carrier(983);
    let provider = engine
        .publish.pinned
        .owned_timing_key(object)
        .expect("the carrier object has a timing key");
    let id_w = engine.allocate_view_id_for_newcomer(me).unwrap();
    engine.view_table.views.push(ProcessView::open(id_w, me).unwrap());
    engine.selection.selection_tables.insert(
        SelectionTableKey {
            view: id_w,
            provider,
            version: SelectionVersionClass::V3_0,
            flags: 0,
        },
        SelectionTableFact {
            object,
            file_offset: 0,
            targets: Vec::new(),
        },
    );
    detach_quietly(&mut engine);
    assert!(
        engine.publish.modules.iter().all(|module| module.object != object),
        "the row still retires"
    );
    assert!(
        engine.publish.pinned.summary(object).is_some(),
        "a selection-table-only reference keeps the pin"
    );
    // Prearm watch only (no witness).
    let (mut engine, object) = fix3_seed_carrier(984);
    engine.prearm_watch.prearm.install_watch_for_test(
        object,
        crate::prearm_module::PrearmWatch::new(BTreeSet::new()),
    );
    detach_quietly(&mut engine);
    assert!(
        engine.publish.modules.iter().all(|module| module.object != object),
        "the row still retires"
    );
    assert!(
        engine.publish.pinned.summary(object).is_some(),
        "a prearm-watch-only reference keeps the pin"
    );
    // Raw alias only: ownership recorded, then claims scrubbed while
    // the alias stays (the post-scrub shape).
    let (mut engine, object) = fix3_seed_carrier(985);
    let key = overlay_key(985);
    let id_c = engine.allocate_view_id_for_newcomer(me).unwrap();
    engine.view_table.views.push(ProcessView::open(id_c, me).unwrap());
    record_scan_ownership(&mut engine.publish.pinned, id_c, key, OVERLAY_PATH);
    engine.publish.pinned.drop_view_claims(id_c);
    detach_quietly(&mut engine);
    assert!(
        engine.publish.modules.iter().all(|module| module.object != object),
        "the row still retires"
    );
    assert!(
        engine.publish.pinned.summary(object).is_some(),
        "a raw-alias-only reference keeps the pin"
    );
}

#[test]
fn carried_fix4_deferred_owned_child_skips_drain() {
    // The drain pops a deferred proof whose proving generation was
    // the owned child itself without consuming an attempt or staging
    // anything (its scan-owned slots persist, so its files need no
    // learning) — judged from the defer-time snapshot.
    let me = std::process::id();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 29,
        path: "/".into(),
        dir: Arc::new(File::open("/").expect("open root dir")),
    };
    engine.owned_run.owned_run_pid = Some(me);
    engine.view_table.ids.set_next(100);
    let child_id = engine.allocate_view_id_for_newcomer(me).unwrap();
    engine
        .view_table.views
        .push(ProcessView::open(child_id, me).expect("the owned child view opens"));
    let child_view = ProcessView::open(child_id, me).expect("the proving view opens");
    let key = overlay_key(9990);
    let mut module = super::owned_proof_module_without_tables(key);
    module.view = child_id;
    let pins = overlay_view_pin(&module, 8400, OVERLAY_SHA, 1, false);
    let object = pins
        .id_for_scanned(&module, module.key, &module.path)
        .expect("the fixture pin resolves");
    let proof = OwnedLearnProof {
        view: child_id,
        path: OVERLAY_PATH.into(),
        object,
        loader_exe: None,
        loader_unknown_reason: None,
        module,
    };
    engine.defer_owned_learn_proof(&proof, &child_view, &pins);
    assert_eq!(
        engine.learn.owned_learn_deferred.len(),
        1,
        "the owned-child proof queues (the drain skips it, the queue does not judge)"
    );
    let mut scratch = PinnedObjects::empty();
    engine.learn_owned_proofs_with_views(&mut scratch, &[], &[], None);
    assert!(
        engine.learn.owned_learn_deferred.is_empty(),
        "the drain pops the direct-child proof"
    );
    assert_eq!(
        engine.learn.owned_learn_stage_attempts_for_test, 0,
        "the direct-child proof consumes no attempt"
    );
    assert!(
        engine.learn.pending_learned.is_empty(),
        "the direct-child proof stages nothing"
    );
}

#[test]
fn carried_fix4_defer_without_proving_file_refuses_loudly() {
    // Deferral refuses a proof its source store cannot resolve (no
    // file to stash): counted loss plus a named gap, nothing queued.
    let me = std::process::id();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 30,
        path: "/".into(),
        dir: Arc::new(File::open("/").expect("open root dir")),
    };
    engine.owned_run.owned_run_pid = Some(me);
    let view = ProcessView::open(ProcessViewId::for_test(61), me).expect("own view opens");
    let key = overlay_key(9991);
    let mut module = super::owned_proof_module_without_tables(key);
    module.view = ProcessViewId::for_test(61);
    let pins = PinnedObjects::empty();
    let proof = OwnedLearnProof {
        view: ProcessViewId::for_test(61),
        path: OVERLAY_PATH.into(),
        object: PinnedObjectId(4242),
        loader_exe: None,
        loader_unknown_reason: None,
        module,
    };
    let loss_before = engine.learned_event_loss_for_test();
    engine.defer_owned_learn_proof(&proof, &view, &pins);
    assert!(
        engine.learn.owned_learn_deferred.is_empty(),
        "nothing queues without a proving file"
    );
    assert_eq!(
        engine.learned_event_loss_for_test(),
        loss_before + 1,
        "the refusal carries counted loss"
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.reason.contains("named no proving file")),
        "the refusal names the missing file: {:?}",
        engine.publish.counters.object_skips,
    );
}

#[test]
fn carried_fix4_drain_without_proving_file_refuses_loudly() {
    // The drain refuses a queued entry whose stash holds no proving
    // file (hand-built here by wiping a real entry's stash; defer
    // refuses these first): counted loss plus a named gap, popped
    // without consuming an attempt. The prover is not the owned
    // child, so the direct-child skip cannot mask the refusal.
    let me = std::process::id();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 31,
        path: "/".into(),
        dir: Arc::new(File::open("/").expect("open root dir")),
    };
    engine.owned_run.owned_run_pid = Some(424242);
    engine.view_table.ids.set_next(100);
    let view = ProcessView::open(ProcessViewId::for_test(62), me).expect("own view opens");
    let key = overlay_key(9992);
    let mut module = super::owned_proof_module_without_tables(key);
    module.view = ProcessViewId::for_test(62);
    let pins = overlay_view_pin(&module, 8401, OVERLAY_SHA, 1, false);
    let object = pins
        .id_for_scanned(&module, module.key, &module.path)
        .expect("the fixture pin resolves");
    let proof = OwnedLearnProof {
        view: ProcessViewId::for_test(62),
        path: OVERLAY_PATH.into(),
        object,
        loader_exe: None,
        loader_unknown_reason: None,
        module,
    };
    engine.defer_owned_learn_proof(&proof, &view, &pins);
    assert_eq!(
        engine.learn.owned_learn_deferred.len(),
        1,
        "the real proof queues"
    );
    engine.learn.owned_learn_deferred[0].scan_pins = std::rc::Rc::new(PinnedObjects::empty());
    let loss_before = engine.learned_event_loss_for_test();
    let mut scratch = PinnedObjects::empty();
    engine.learn_owned_proofs_with_views(&mut scratch, &[], &[], None);
    assert!(
        engine.learn.owned_learn_deferred.is_empty(),
        "the drain pops the unresolvable entry"
    );
    assert_eq!(
        engine.learn.owned_learn_stage_attempts_for_test, 0,
        "no attempt is consumed"
    );
    assert_eq!(
        engine.learned_event_loss_for_test(),
        loss_before + 1,
        "the refusal carries counted loss"
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.reason.contains("named no proving file")),
        "the refusal names the missing file: {:?}",
        engine.publish.counters.object_skips,
    );
    assert!(
        engine.learn.pending_learned.is_empty(),
        "nothing stages without a proving file"
    );
}

#[test]
fn carried_fix4_deferred_stage_without_file_refuses_loudly() {
    // Defense in depth: staging a deferred entry directly with no
    // proving file in its stash refuses loudly (the drain gates
    // this first; a direct caller still cannot stage or silence it).
    let me = std::process::id();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 33,
        path: "/".into(),
        dir: Arc::new(File::open("/").expect("open root dir")),
    };
    engine.owned_run.owned_run_pid = Some(me);
    engine.view_table.ids.set_next(100);
    let view = ProcessView::open(ProcessViewId::for_test(63), me).expect("own view opens");
    let key = overlay_key(9996);
    let mut module = super::owned_proof_module_without_tables(key);
    module.view = ProcessViewId::for_test(63);
    let pins = overlay_view_pin(&module, 8402, OVERLAY_SHA, 1, false);
    let object = pins
        .id_for_scanned(&module, module.key, &module.path)
        .expect("the fixture pin resolves");
    let proof = OwnedLearnProof {
        view: ProcessViewId::for_test(63),
        path: OVERLAY_PATH.into(),
        object,
        loader_exe: None,
        loader_unknown_reason: None,
        module,
    };
    engine.defer_owned_learn_proof(&proof, &view, &pins);
    let mut entry = engine
        .learn.owned_learn_deferred
        .pop_front()
        .expect("the real proof queues");
    entry.scan_pins = std::rc::Rc::new(PinnedObjects::empty());
    let key = super::owned_learn_key(&entry.scan_pins, &entry.proof);
    let loss_before = engine.learned_event_loss_for_test();
    let mut scratch = PinnedObjects::empty();
    engine.stage_deferred_owned_learn_proof(
        &mut scratch,
        &entry,
        None,
        Some(crate::fanotify::LOADER_EXE_UNREADABLE_REASON),
        key,
    );
    assert_eq!(
        engine.learned_event_loss_for_test(),
        loss_before + 1,
        "the refusal carries counted loss"
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.reason.contains("named no proving file")),
        "the refusal names the missing file: {:?}",
        engine.publish.counters.object_skips,
    );
    assert!(
        engine.learn.pending_learned.is_empty(),
        "nothing stages without a proving file"
    );
}

#[test]
fn carried_fix4_watch_producer_builds_unnamed_shells() {
    // The factored watch construction: table/interface-bearing
    // modules resolving here build unnamed shells; modules with no
    // tables or interfaces, and unresolvable modules, build nothing.
    let key = overlay_key(9993);
    let view = ProcessViewId::for_test(70);
    let mut module = overlay_module(key);
    module.view = view;
    let pins = overlay_view_pin(&module, 8403, OVERLAY_SHA, 1, false);
    let shells = super::build_owned_learn_proofs(std::slice::from_ref(&module), &pins, view);
    assert_eq!(shells.len(), 1, "one eligible module builds one shell");
    assert!(
        shells[0].loader_exe.is_none() && shells[0].loader_unknown_reason.is_none(),
        "shells build unnamed"
    );
    assert_eq!(shells[0].view, view, "the shell names its proving view");
    assert_eq!(
        shells[0].path, module.path,
        "the shell carries the scanned spelling"
    );
    assert!(
        pins.file_for(shells[0].object).is_some(),
        "the shell resolves its file"
    );
    let mut empty = overlay_module(key);
    empty.view = view;
    empty.tables.clear();
    empty.interfaces.clear();
    let shells = super::build_owned_learn_proofs(std::slice::from_ref(&empty), &pins, view);
    assert!(
        shells.is_empty(),
        "a module with no tables or interfaces builds nothing"
    );
    let nopins = PinnedObjects::empty();
    let shells = super::build_owned_learn_proofs(std::slice::from_ref(&module), &nopins, view);
    assert!(shells.is_empty(), "an unresolvable module builds nothing");
}

#[test]
fn carried_fix4_watch_shells_name_under_credit() {
    // Shells from the factored construction name exactly once each
    // in the consumer (no producer naming): naming equals attempts.
    let me = std::process::id();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 32,
        path: "/".into(),
        dir: Arc::new(File::open("/").expect("open root dir")),
    };
    engine.owned_run.owned_run_pid = Some(424242);
    engine.view_table.ids.set_next(100);
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(0), me).expect("own view opens"));
    let mut modules = Vec::new();
    let mut pins = PinnedObjects::empty();
    for index in 0..3 {
        let key = overlay_key(9994 + index);
        let mut module = overlay_module(key);
        module.view = ProcessViewId::for_test(0);
        let mpins = overlay_view_pin(&module, 8410 + index, OVERLAY_SHA, 1, false);
        let skips = pins.absorb(mpins);
        assert!(skips.is_empty(), "{skips:?}");
        modules.push(module);
    }
    let shells = super::build_owned_learn_proofs(&modules, &pins, ProcessViewId::for_test(0));
    assert_eq!(shells.len(), 3, "three eligible modules build three shells");
    engine.learn_owned_proofs_with_views(&mut pins, &shells, &[], None);
    assert_eq!(
        engine.learn.owned_learn_naming_for_test, 3,
        "every shell names exactly once, under credit"
    );
    assert_eq!(
        engine.learn.owned_learn_stage_attempts_for_test, 3,
        "every shell attempts exactly once"
    );
}
