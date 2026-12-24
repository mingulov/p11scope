
#[test]
fn carried_fix2_churn_tick_drops_proven_unmapped_carrier() {
    // Quiet mirror, empty-churn gate: a moduleless newcomer beside a
    // droppable carrier must not shelter it on the fast path — the gate
    // consults the mirror and the full rebuild retires the carrier. Both
    // mirror arms: proven-unmapped (no live cover, absence proven) and
    // redundant (equivalent live coverage). The kill switch proves the full
    // path ran; dropping the gate or either mirror arm rides instead.
    let me = std::process::id();
    let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
    // Phase A: unmapped carrier plus churn.
    {
        let key = overlay_key(786);
        let mut engine = Engine::empty();
        engine.inputs.scope = Scope::System;
        let id_r = engine.allocate_view_id_for_newcomer(me).unwrap();
        let view_r = ProcessView::open(id_r, me).unwrap();
        let mut module = overlay_module(key);
        module.view = id_r;
        let mut pins = overlay_view_pin(&module, 6600, OVERLAY_SHA, 1, false);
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
        engine.newcomer.newcomer_first_seen.insert(424249, None);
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
        engine.newcomer.newcomer_first_seen.remove(&424249);
        // The churn newcomer files no modules; its ID differs before and
        // after the unconditional release insert (reuse vs over-held mint),
        // but either shape churns the same way.
        let id_n = engine.allocate_view_id_for_newcomer(me).unwrap();
        let view_n = ProcessView::open(id_n, me).unwrap();
        engine.publish.plan_rebuild_stable = true;
        engine.apply_knobs.fail_full_candidate_rebuild_for_test = true;
        assert!(
            engine
                .inventory_candidate(
                    &empty,
                    &[],
                    &[(view_n, Vec::new(), PinnedObjects::empty())],
                    Vec::new(),
                    &empty,
                )
                .is_err(),
            "the armed kill switch proves the gate takes the full path (unmapped)"
        );
        engine.apply_knobs.fail_full_candidate_rebuild_for_test = false;
        let view_n2 = ProcessView::open(id_n, me).unwrap();
        let churned = engine
            .inventory_candidate(
                &empty,
                &[],
                &[(view_n2, Vec::new(), PinnedObjects::empty())],
                Vec::new(),
                &empty,
            )
            .unwrap();
        assert!(
            churned.built_by_full_rebuild,
            "the churn tick rebuilds (unmapped)"
        );
        assert!(
            churned.modules.iter().all(|module| {
                module.scanned.view != Engine::CARRIED_VIEW_ID || module.object != object
            }),
            "the churn tick retires the proven-unmapped carrier"
        );
    }
    // Phase B: redundant carrier (equivalent live coverage) plus churn.
    {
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
        let object = parts.object;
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
            "the exit tick carries R's row"
        );
        let id_n = engine.allocate_view_id_for_newcomer(me).unwrap();
        let view_n = ProcessView::open(id_n, me).unwrap();
        engine.publish.plan_rebuild_stable = true;
        engine.apply_knobs.fail_full_candidate_rebuild_for_test = true;
        assert!(
            engine
                .inventory_candidate(
                    &empty,
                    &[],
                    &[(view_n, Vec::new(), PinnedObjects::empty())],
                    Vec::new(),
                    &empty,
                )
                .is_err(),
            "the armed kill switch proves the gate takes the full path (redundant)"
        );
        engine.apply_knobs.fail_full_candidate_rebuild_for_test = false;
        let view_n2 = ProcessView::open(id_n, me).unwrap();
        let churned = engine
            .inventory_candidate(
                &empty,
                &[],
                &[(view_n2, Vec::new(), PinnedObjects::empty())],
                Vec::new(),
                &empty,
            )
            .unwrap();
        assert!(
            churned.built_by_full_rebuild,
            "the churn tick rebuilds (redundant)"
        );
        assert!(
            churned.modules.iter().all(|module| {
                module.scanned.view != Engine::CARRIED_VIEW_ID || module.object != object
            }),
            "the churn tick retires the redundant carrier"
        );
        assert!(
            churned
                .plan
                .slots
                .iter()
                .any(|slot| churned.plan.is_active(slot.index) && slot.object == object),
            "the live row keeps the slot attached (redundant)"
        );
    }
}

#[test]
fn carried_fix2_selection_deferred_keeps_carrier() {
    // Absence selection arm: a last tick that left enumerated members
    // outside the desired set blocks carrier retirement even with empty
    // marks, empty queues and spare view capacity — an unselected member
    // is unscanned with no mark and no queued work (cooling members are
    // the isolated shape). A clean selection re-proves absence and the
    // carrier drops. Needs the stash field, so it lands with the fix; the
    // arm-drop mutation kills it.
    let key = overlay_key(784);
    let me = std::process::id();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
    let id_r = engine.allocate_view_id_for_newcomer(me).unwrap();
    let view_r = ProcessView::open(id_r, me).unwrap();
    let mut module = overlay_module(key);
    module.view = id_r;
    let mut pins = overlay_view_pin(&module, 6700, OVERLAY_SHA, 1, false);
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
    engine.newcomer.newcomer_first_seen.insert(424246, None);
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
    engine.newcomer.newcomer_first_seen.remove(&424246);
    assert!(
        engine.newcomer.newcomer_first_seen.is_empty(),
        "no timing mark remains"
    );
    assert!(engine.refresh_queue.is_empty(), "no refresh request waits");
    assert!(engine.newcomer.held_back.is_empty(), "no held-back retry waits");
    assert!(
        engine.view_table.views.len() < engine.turnover.max_scan_pids,
        "view capacity is spare"
    );
    // The last selection left a member outside the desired set.
    engine.carried.last_selection_deferred_any = true;
    engine.publish.plan_rebuild_stable = true;
    let held = engine
        .inventory_candidate(&empty, &[], &[], Vec::new(), &empty)
        .unwrap();
    assert!(
        held.modules.iter().any(|module| {
            module.scanned.view == Engine::CARRIED_VIEW_ID && module.object == object
        }),
        "a deferring selection keeps the carrier (cached path)"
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
        "a deferring selection keeps the carrier (full rebuild)"
    );
    // Control: a clean selection re-proves absence; the carrier drops.
    engine.set_disable_empty_tick_fast_path_for_test(false);
    engine.carried.last_selection_deferred_any = false;
    engine.publish.plan_rebuild_stable = true;
    let freed = engine
        .inventory_candidate(&empty, &[], &[], Vec::new(), &empty)
        .unwrap();
    assert!(
        freed.modules.iter().all(|module| {
            module.scanned.view != Engine::CARRIED_VIEW_ID || module.object != object
        }),
        "a clean selection re-proves absence and retires the carrier"
    );
}

#[test]
fn carried_fix2_selection_stash_tracks_deferral() {
    // Stash production wiring: an over-cap inventory tick stashes a
    // deferral (three listed members over two slots), and the next
    // under-cap tick clears it. Dropping or freezing the stash fails
    // one of the two transitions.
    let child_a = SettledChild::spawn();
    let child_b = SettledChild::spawn();
    let child_c = SettledChild::spawn();
    let (mut engine, _dir) = engine_over_cgroup_naming(&[child_a.id(), child_b.id(), child_c.id()]);
    engine.turnover.max_scan_pids = 2;
    refresh_inventory_once_changed(&mut engine);
    assert!(
        engine.carried.last_selection_deferred_any,
        "the over-cap tick stashes its deferral"
    );
    engine.turnover.max_scan_pids = 1024;
    refresh_inventory_once_changed(&mut engine);
    assert!(
        !engine.carried.last_selection_deferred_any,
        "the under-cap tick clears the stash"
    );
}

#[test]
fn carried_fix2_unresolvable_carrier_keeps_unless_absence_proven() {
    // Normalize's unresolvable arm: a carrier no pin resolves (its pins
    // left without carry, e.g. across a failed-start restore) rides
    // unless absence rules out every other mapper. Unit-pinned at the
    // normalize boundary: no committed fixture leaves a riding carrier
    // unresolvable, so the integration twins cannot reach this arm.
    let key = overlay_key(787);
    let mut carrier = overlay_module(key);
    carrier.view = Engine::CARRIED_VIEW_ID;
    let pins = PinnedObjects::empty();
    assert!(
        pins.id_for_scanned(&carrier, carrier.key, &carrier.path)
            .is_none(),
        "the carrier resolves through no pin"
    );
    for absence_proven in [false, true] {
        let mut raw = vec![carrier.clone()];
        let overflow = normalize_carried_modules(
            &mut raw,
            &pins,
            &BTreeSet::new(),
            &BTreeSet::new(),
            absence_proven,
        );
        assert_eq!(
            overflow,
            MergeOverflow::default(),
            "the single-carrier union drops nothing"
        );
        if absence_proven {
            assert!(
                raw.is_empty(),
                "proven absence drops the unresolvable carrier"
            );
        } else {
            assert_eq!(
                raw.len(),
                1,
                "unproven absence keeps the unresolvable carrier"
            );
            assert_eq!(raw[0].view, Engine::CARRIED_VIEW_ID);
        }
    }
}

/// Run-learned harvest refuses heap-resident live tables: a
/// `file_offset=None` table's addresses are generation-local with no
/// stable identity, so persisting its ordinal mapping as
/// run-persistent cross-process authority misattributes later
/// processes' calls (and collapses distinct runtime tables in the
/// union once addresses normalize to zero).
#[test]
fn run_learned_harvest_refuses_heap_live_tables() {
    use crate::discovery::identity::test_fixture::module as fixture_module;
    let key = overlay_key(97);
    let mut module = fixture_module(key);
    module.view = ProcessViewId::for_test(9);
    module.path = "/usr/lib/heapprov.so".into();
    module.tables = vec![ScannedTable {
        version: (3, 0),
        walk: "full",
        entries: vec![ScannedEntry {
            name: "C_Initialize",
            object: key,
            object_path: module.path.clone(),
            file_offset: 0x1000,
        }],
        null_entries: vec![],
        unpinned: vec![],
        address: 0x7f00_1234_5000,
        file_offset: None,
        live_return: true,
        manifest_supported: false,
        extension_impossible: false,
    }];
    module.interfaces = vec![];
    let proof = OwnedLearnProof {
        view: ProcessViewId::for_test(9),
        path: module.path.clone(),
        object: PinnedObjectId(4242),
        loader_exe: None,
        loader_unknown_reason: None,
        module,
    };
    let mut engine = Engine::empty();
    let mut pins = PinnedObjects::empty();
    engine.harvest_run_learned_tables(&mut pins, &proof);
    assert!(
        engine.learn.run_learned_modules.is_empty(),
        "a heap live table must not persist as run authority: {} stored modules",
        engine.learn.run_learned_modules.len(),
    );
}

/// A mixed proof persists its file-anchored tables only: the
/// heap-resident table drops with the loud finite unbound row while
/// the file-anchored table unions into the store, and interfaces
/// remap onto the surviving tables (dangling links unlink rather
/// than landing on the wrong table).
#[test]
fn run_learned_harvest_keeps_file_tables_past_heap_tables() {
    use crate::discovery::identity::test_fixture::module as fixture_module;
    let key = overlay_key(97);
    let mut module = fixture_module(key);
    module.view = ProcessViewId::for_test(9);
    module.path = "/usr/lib/mixedprov.so".into();
    let entry = |name: &'static str| ScannedEntry {
        name,
        object: key,
        object_path: module.path.clone(),
        file_offset: 0x1000,
    };
    module.tables = vec![
        ScannedTable {
            version: (3, 0),
            walk: "full",
            entries: vec![entry("C_HeapCall")],
            null_entries: vec![],
            unpinned: vec![],
            address: 0x7f00_1234_5000,
            file_offset: None,
            live_return: true,
            manifest_supported: false,
            extension_impossible: false,
        },
        ScannedTable {
            version: (3, 0),
            walk: "full",
            entries: vec![entry("C_FileCall")],
            null_entries: vec![],
            unpinned: vec![],
            address: 0x7f00_1234_6000,
            file_offset: Some(0x3000),
            live_return: true,
            manifest_supported: false,
            extension_impossible: false,
        },
    ];
    let interface = |index: usize, table: Option<usize>| ScannedInterface {
        index,
        name_class: "exact_standard",
        name_lossy: None,
        name_private: None,
        flags: 0,
        table,
    };
    module.interfaces = vec![interface(0, Some(0)), interface(1, Some(1))];
    let proof = OwnedLearnProof {
        view: ProcessViewId::for_test(9),
        path: module.path.clone(),
        object: PinnedObjectId(4242),
        loader_exe: None,
        loader_unknown_reason: None,
        module,
    };
    let mut engine = Engine::empty();
    let mut pins = PinnedObjects::empty();
    engine.harvest_run_learned_tables(&mut pins, &proof);
    assert_eq!(
        engine.learn.run_learned_modules.len(),
        1,
        "the file-anchored table still persists"
    );
    let stored = &engine.learn.run_learned_modules[0];
    assert_eq!(
        stored
            .tables
            .iter()
            .flat_map(|table| &table.entries)
            .map(|entry| entry.name)
            .collect::<Vec<_>>(),
        vec!["C_FileCall"],
        "only the file-anchored table's entries persist"
    );
    assert_eq!(
        stored
            .interfaces
            .iter()
            .map(|link| link.table)
            .collect::<Vec<_>>(),
        vec![None, Some(0)],
        "the heap table's link unlinks while the file table's link remaps"
    );
    let row = crate::discovery::scan::Skipped {
        subject: "learned provider file".into(),
        reason:
            "a learned provider's tables lost their pinned identity; its calls were not observed"
                .into(),
    };
    assert!(
        engine.publish.counters.object_skips.contains(&row),
        "the dropped heap table refuses loudly: {:?}",
        engine.publish.counters.object_skips,
    );
}

/// An interfaces-only proof still persists: the stable-identity
/// filter refuses the harvest only when neither tables nor interfaces
/// survive it.
#[test]
fn run_learned_harvest_persists_interfaces_only_proof() {
    use crate::discovery::identity::test_fixture::module as fixture_module;
    let key = overlay_key(97);
    let mut module = fixture_module(key);
    module.view = ProcessViewId::for_test(9);
    module.path = "/usr/lib/ifaceprov.so".into();
    module.tables = vec![];
    module.interfaces = vec![ScannedInterface {
        index: 0,
        name_class: "exact_standard",
        name_lossy: None,
        name_private: None,
        flags: 0,
        table: None,
    }];
    let proof = OwnedLearnProof {
        view: ProcessViewId::for_test(9),
        path: module.path.clone(),
        object: PinnedObjectId(4242),
        loader_exe: None,
        loader_unknown_reason: None,
        module,
    };
    let mut engine = Engine::empty();
    let mut pins = PinnedObjects::empty();
    engine.harvest_run_learned_tables(&mut pins, &proof);
    assert_eq!(
        engine.learn.run_learned_modules.len(),
        1,
        "an interfaces-only proof persists its module"
    );
    assert_eq!(
        engine.learn.run_learned_modules[0].interfaces.len(),
        1,
        "the interface survives the harvest"
    );
}

/// Re-harvesting an identical proof whose dependency has no committed
/// identity absorbs idempotently: the module can never alias complete
/// (the unresolvable raw is skipped every time), so every harvest
/// re-absorbs — and each absorb must not stack another copy of the
/// proving scan's pin claims onto the committed set.
#[test]
fn run_learned_repeated_unaliasable_proof_does_not_duplicate_pins() {
    use crate::discovery::identity::test_fixture::real_scan_pin;
    let (_dir, sleeper, mut engine, key, path) = learned_tables_engine_with(None);
    let badkey = overlay_key(99);
    assert_ne!(key, badkey, "the forwarded dependency names another file");
    let mut module = engine.learn.run_learned_modules[0].clone();
    module.view = ProcessViewId::for_test(9);
    module.tables[0].entries.push(ScannedEntry {
        name: "C_Login",
        object: badkey,
        object_path: "/usr/lib/otherprov.so".into(),
        file_offset: 0x2000,
    });
    let mut pins = real_scan_pin(std::path::Path::new(&path), None, 400, &"ef".repeat(32));
    record_scan_ownership(&mut pins, ProcessViewId::for_test(9), key, &path);
    let object = pins.pinned().next().expect("one pin").id;
    let proof = || OwnedLearnProof {
        view: ProcessViewId::for_test(9),
        path: path.clone(),
        object,
        loader_exe: None,
        loader_unknown_reason: Some(crate::fanotify::LOADER_EXE_UNREADABLE_REASON),
        module: module.clone(),
    };
    let pins_before_second = pins.clone();
    engine.learn_owned_proofs(&mut pins, &[proof()]);
    let stored = engine
        .learn.run_learned_modules
        .iter()
        .find(|known| known.key == key)
        .expect("the re-proof unions into the stored module");
    assert!(
        !engine
            .publish.pinned
            .module_aliased_under(stored, Engine::RUN_LEARNED_VIEW_ID),
        "the unresolvable dependency keeps the module unaliased"
    );
    let claims_after_first = engine
        .publish.pinned
        .view_claims(ProcessViewId::for_test(9))
        .map(|claims| claims.pins.len())
        .unwrap_or(0);
    let mut pins2 = pins_before_second;
    engine.learn_owned_proofs(&mut pins2, &[proof()]);
    let claims_after_second = engine
        .publish.pinned
        .view_claims(ProcessViewId::for_test(9))
        .map(|claims| claims.pins.len())
        .unwrap_or(0);
    assert_eq!(
        claims_after_second, claims_after_first,
        "an identical re-proof stacks no further pin claims"
    );
    sleeper.close();
}

/// Re-harvesting an identical proof skips the whole-store absorb: the
/// incoming pins resolve nothing the committed set lacks and carry no
/// new rejection, so the harvest only re-runs the idempotent alias.
/// Without the skip, the re-absorb re-marks the carried rejection as
/// a repeat and files a fresh ambiguity row per proof.
#[test]
fn run_learned_repeated_proof_skips_its_absorb() {
    use crate::discovery::identity::test_fixture::real_scan_pin;
    let (_dir, sleeper, mut engine, key, path) = learned_tables_engine_with(None);
    let badkey = overlay_key(99);
    assert_ne!(key, badkey, "the rejected key names another file");
    let mut pins = real_scan_pin(std::path::Path::new(&path), None, 400, &"ef".repeat(32));
    record_scan_ownership(&mut pins, ProcessViewId::for_test(9), key, &path);
    // Proven rejection via the production group-reject path: two proven
    // entries contradict under badkey (same digest, different kernel
    // files), so the key group-rejects with a proven mark that harvest
    // absorb transfers. An unproven reapply mark would not transfer.
    let baddir = tempfile::tempdir().expect("badkey backing dir");
    let bad_a = baddir.path().join("bad-a.so");
    let bad_b = baddir.path().join("bad-b.so");
    std::fs::write(&bad_a, "p11scope-fixture:badkey-file-a").expect("write bad-a");
    std::fs::write(&bad_b, "p11scope-fixture:badkey-file-b").expect("write bad-b");
    let bad = real_scan_pin(&bad_a, Some(badkey), 400, &"ab".repeat(32));
    let conflicting = real_scan_pin(&bad_b, Some(badkey), 400, &"ab".repeat(32));
    pins.absorb(bad);
    pins.absorb(conflicting);
    assert!(
        pins.rejects(badkey),
        "setup: badkey group-rejects through the production path"
    );
    let object = pins.pinned().next().expect("one pin").id;
    let module = engine.learn.run_learned_modules[0].clone();
    let proof = || OwnedLearnProof {
        view: ProcessViewId::for_test(9),
        path: path.clone(),
        object,
        loader_exe: None,
        loader_unknown_reason: Some(crate::fanotify::LOADER_EXE_UNREADABLE_REASON),
        module: module.clone(),
    };
    // The module already aliases complete from the fixture harvest,
    // so break the alias with an unresolvable dependency: the guard
    // re-enters every proof, and only the absorb-skip keeps the
    // re-absorb out.
    let mut unaliasable = module.clone();
    unaliasable.tables[0].entries.push(ScannedEntry {
        name: "C_Login",
        object: badkey,
        object_path: "/usr/lib/otherprov.so".into(),
        file_offset: 0x2000,
    });
    let unaliasable_proof = || OwnedLearnProof {
        view: ProcessViewId::for_test(9),
        path: path.clone(),
        object,
        loader_exe: None,
        loader_unknown_reason: Some(crate::fanotify::LOADER_EXE_UNREADABLE_REASON),
        module: unaliasable.clone(),
    };
    engine.learn_owned_proofs(&mut pins.clone(), &[proof()]);
    let skips_after_first = engine.publish.counters.object_skips.len();
    engine.learn_owned_proofs(&mut pins.clone(), &[unaliasable_proof()]);
    assert!(
        engine.publish.pinned.rejects(badkey),
        "the unaliasable proof still absorbs its carried rejection"
    );
    let skips_after_second = engine.publish.counters.object_skips.len();
    let revision_after_second = engine.publish.pinned.revision();
    engine.learn_owned_proofs(&mut pins.clone(), &[unaliasable_proof()]);
    assert_eq!(
        engine.publish.counters.object_skips.len(),
        skips_after_second,
        "an identical re-proof files no fresh ambiguity row"
    );
    // The absorb-skip pin: the third call enters the alias guard
    // (the module is unaliasable) but skips the absorb, so the
    // committed revision moves only by the alias re-run's bump.
    // Both absorb and the capped alias bump unconditionally, so a
    // re-absorb would move it twice.
    assert_eq!(
        engine.publish.pinned.revision(),
        revision_after_second.saturating_add(1),
        "an identical re-proof absorbs nothing: revision moves only by the alias re-run"
    );
    assert!(
        skips_after_second >= skips_after_first,
        "the comparison spans the re-absorb (first {skips_after_first}, second {skips_after_second})"
    );
    sleeper.close();
}

/// Re-proving an already-aliased learned module changes nothing in
/// the committed pins: the absorb is skipped (nothing new to serve)
/// and the alias call with it, so `pinned.revision()` — which feeds
/// candidate reuse and graph installs — does not move. Without the
/// alias guard, every re-proof bumps the revision through the alias
/// call's unconditional revision bump.
#[test]
fn run_learned_reproof_of_aliased_module_keeps_pinned_revision() {
    use crate::discovery::identity::test_fixture::real_scan_pin;
    let (_dir, sleeper, mut engine, key, path) = learned_tables_engine_with(None);
    let mut pins = real_scan_pin(std::path::Path::new(&path), None, 400, &"ef".repeat(32));
    record_scan_ownership(&mut pins, ProcessViewId::for_test(9), key, &path);
    let object = pins.pinned().next().expect("one pin").id;
    let module = engine.learn.run_learned_modules[0].clone();
    let proof = || OwnedLearnProof {
        view: ProcessViewId::for_test(9),
        path: path.clone(),
        object,
        loader_exe: None,
        loader_unknown_reason: Some(crate::fanotify::LOADER_EXE_UNREADABLE_REASON),
        module: module.clone(),
    };
    // The module already aliases complete from the fixture harvest,
    // so both learns below are re-proofs.
    engine.learn_owned_proofs(&mut pins.clone(), &[proof()]);
    let revision = engine.publish.pinned.revision();
    engine.learn_owned_proofs(&mut pins.clone(), &[proof()]);
    assert_eq!(
        engine.publish.pinned.revision(),
        revision,
        "a re-proof of an aliased module leaves pinned revision unchanged"
    );
    sleeper.close();
}
