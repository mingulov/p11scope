
#[test]
fn carried_fix3_watch_backlog_refuses_loudly_when_full() {
    // F4 bound: past 128 queued proofs the excess refuses with counted
    // loss instead of queueing unboundedly (or vanishing silently).
    let me = std::process::id();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 10,
        path: "/".into(),
        dir: Arc::new(File::open("/").expect("open root dir")),
    };
    engine.owned_run.owned_run_pid = Some(me);
    let view = ProcessView::open(ProcessViewId::for_test(60), me).expect("own view opens");
    let key = overlay_key(9600);
    let mut module = super::owned_proof_module_without_tables(key);
    module.view = ProcessViewId::for_test(60);
    let pins = overlay_view_pin(&module, 9601, OVERLAY_SHA, 1, false);
    let object = pins
        .id_for_scanned(&module, module.key, &module.path)
        .expect("the fixture pin resolves");
    let proof = OwnedLearnProof {
        view: ProcessViewId::for_test(60),
        path: OVERLAY_PATH.into(),
        object,
        loader_exe: None,
        loader_unknown_reason: None,
        module,
    };
    assert_eq!(
        super::OWNED_LEARN_DEFERRED_CAP,
        128,
        "the backlog bound is two strides, pinned absolutely"
    );
    for _ in 0..super::OWNED_LEARN_DEFERRED_CAP {
        engine.defer_owned_learn_proof(&proof, &view, &pins);
    }
    assert_eq!(
        engine.learn.owned_learn_deferred.len(),
        128,
        "the backlog fills to 128"
    );
    let skipped_before = engine.learned_cap_skipped();
    engine.defer_owned_learn_proof(&proof, &view, &pins);
    assert_eq!(
        engine.learn.owned_learn_deferred.len(),
        128,
        "the 129th proof queues nowhere"
    );
    assert_eq!(
        engine.learned_cap_skipped(),
        skipped_before + 1,
        "the excess refuses with counted loss"
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| { skip.reason.contains("deferred backlog is full") }),
        "the refusal names the backlog: {:?}",
        engine.publish.counters.object_skips
    );
}

#[test]
fn carried_fix3_quiet_detach_reclaims_unowned_pin() {
    // F5 last-owner: a quiet tick that retires the final carrier row
    // for an otherwise unowned provider reclaims its pin (no
    // claimless open file survives in the store).
    let (mut engine, object) = fix3_seed_carrier(930);
    assert!(
        engine.publish.pinned.summary(object).is_some(),
        "the pin commits with the carrier"
    );
    let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
    engine.publish.plan_rebuild_stable = true;
    let quiet = engine
        .inventory_candidate(&empty, &[], &[], Vec::new(), &empty)
        .unwrap();
    engine.publish.plan = quiet.plan;
    engine.publish.pinned = quiet.pinned;
    engine.publish.modules = quiet.modules;
    assert!(
        engine.publish.modules.iter().all(|module| module.object != object),
        "the last row retires"
    );
    assert!(
        engine.publish.pinned.summary(object).is_none(),
        "the carrier-only pin is reclaimed (no claimless file survives)"
    );
    assert_eq!(
        engine.carried.carrier_pins_reclaimed_for_test, 1,
        "exactly one pin reclaims"
    );
}

#[test]
fn carried_fix3_shared_live_row_survives_carrier_detach() {
    // F5 shared-owner: when a live row maps the same file, the
    // redundant carrier drops but the pin survives for the live row.
    let key = overlay_key(931);
    let me = std::process::id();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
    let id_r = engine.allocate_view_id_for_newcomer(me).unwrap();
    let view_r = ProcessView::open(id_r, me).unwrap();
    let mut module = overlay_module(key);
    module.view = id_r;
    let mut pins = overlay_view_pin(&module, 7500, OVERLAY_SHA, 1, false);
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
    // A live successor maps the same file before R exits.
    let id_l = engine.allocate_view_id_for_newcomer(me).unwrap();
    let view_l = ProcessView::open(id_l, me).unwrap();
    let mut live_module = overlay_module(key);
    live_module.view = id_l;
    let mut live_pins = overlay_view_pin(&live_module, 7501, OVERLAY_SHA, 1, false);
    record_scan_ownership(&mut live_pins, id_l, key, &live_module.path);
    live_pins.prove_scanned_entries_for_test(std::slice::from_ref(&live_module));
    let joined = engine
        .inventory_candidate(
            &empty,
            &[],
            &[(view_l, vec![live_module], live_pins)],
            Vec::new(),
            &empty,
        )
        .unwrap();
    engine.publish.plan = joined.plan;
    engine.publish.pinned = joined.pinned;
    engine.publish.modules = joined.modules;
    engine.view_table.views.push(ProcessView::open(id_l, me).unwrap());
    // R exits; its row carries one tick, then drops as redundant
    // (the live row covers the same single-table shape).
    let exited = engine
        .inventory_candidate(&BTreeSet::from([id_r]), &[], &[], Vec::new(), &empty)
        .unwrap();
    engine.publish.plan = exited.plan;
    engine.publish.pinned = exited.pinned;
    engine.publish.modules = exited.modules;
    engine.view_table.views.retain(|view| view.id() != id_r);
    engine.release_view_id(id_r);
    assert!(
        engine.publish.modules.iter().any(|module| {
            module.scanned.view == Engine::CARRIED_VIEW_ID && module.object == object
        }),
        "the carrier rides its exit tick beside the live row"
    );
    engine.publish.plan_rebuild_stable = true;
    let settled = engine
        .inventory_candidate(&empty, &[], &[], Vec::new(), &empty)
        .unwrap();
    engine.publish.plan = settled.plan;
    engine.publish.pinned = settled.pinned;
    engine.publish.modules = settled.modules;
    assert!(
        engine.publish.modules.iter().all(|module| {
            module.scanned.view != Engine::CARRIED_VIEW_ID || module.object != object
        }),
        "the redundant carrier drops"
    );
    assert!(
        engine
            .publish.modules
            .iter()
            .any(|module| { module.scanned.view == id_l && module.object == object }),
        "the live row survives"
    );
    assert!(
        engine.publish.pinned.summary(object).is_some(),
        "the shared pin survives for the live row"
    );
    assert_eq!(
        engine.carried.carrier_pins_reclaimed_for_test, 0,
        "no pin reclaims while a live row maps the file"
    );
}

#[test]
fn carried_fix3_churn_and_replay_retirements_reclaim_pins() {
    // F5 path twins: moduleless churn beside a droppable carrier, and
    // a conservative replay over one, both retire the last row and
    // reclaim its carrier-only pin through their own assembly call.
    // Empty-churn phase: a rowless view exits beside the carrier.
    let (mut engine, object) = fix3_seed_carrier(932);
    let me = std::process::id();
    let id_b = engine.allocate_view_id_for_newcomer(me).unwrap();
    engine.view_table.views.push(ProcessView::open(id_b, me).unwrap());
    engine.publish.plan_rebuild_stable = true;
    let churned = engine
        .inventory_candidate(
            &BTreeSet::from([id_b]),
            &[],
            &[],
            Vec::new(),
            &BTreeSet::new(),
        )
        .unwrap();
    engine.publish.plan = churned.plan;
    engine.publish.pinned = churned.pinned;
    engine.publish.modules = churned.modules;
    engine.view_table.views.retain(|view| view.id() != id_b);
    engine.release_view_id(id_b);
    assert!(
        engine.publish.modules.iter().all(|module| module.object != object),
        "empty churn retires the last row"
    );
    assert!(
        engine.publish.pinned.summary(object).is_none(),
        "empty churn reclaims the carrier-only pin"
    );
    // Replay phase: a conservative replay over a riding carrier.
    let (mut engine, object) = fix3_seed_carrier(933);
    engine.owned_run.owned_run_pid = Some(me);
    let mut session = ScriptedSession::default();
    let mut additions = true;
    let mut pending = PendingViewRetirements::new();
    engine.replay_pending_conservative(&mut session, &mut additions, &mut pending);
    assert!(
        engine.publish.modules.iter().all(|module| module.object != object),
        "the replay retires the last row"
    );
    assert!(
        engine.publish.pinned.summary(object).is_none(),
        "the replay reclaims the carrier-only pin"
    );
}

#[test]
fn carried_fix3_non_row_coowners_survive_carrier_detach() {
    // F5 co-owner guards: claims/raw aliases, selection claims,
    // tables and bindings, manifest fallbacks and prearm witnesses
    // each keep a rowless carrier-only pin. Each phase seeds a fresh
    // carrier, adds one co-owner kind, then runs the quiet detach
    // that would otherwise reclaim.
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
    // Claims + raw aliases: a rowless live view records ownership of
    // the carrier's file (claims and aliases together, as production
    // always files them).
    let (mut engine, object) = fix3_seed_carrier(934);
    let key = overlay_key(934);
    let id_c = engine.allocate_view_id_for_newcomer(me).unwrap();
    engine.view_table.views.push(ProcessView::open(id_c, me).unwrap());
    record_scan_ownership(&mut engine.publish.pinned, id_c, key, OVERLAY_PATH);
    detach_quietly(&mut engine);
    assert!(
        engine.publish.modules.iter().all(|module| module.object != object),
        "the row still retires"
    );
    assert!(
        engine.publish.pinned.summary(object).is_some(),
        "claims/raw aliases keep the pin"
    );
    // Selection binding.
    let (mut engine, object) = fix3_seed_carrier(935);
    let id_v = engine.allocate_view_id_for_newcomer(me).unwrap();
    engine.view_table.views.push(ProcessView::open(id_v, me).unwrap());
    let context = LoaderContextId::view_owned(1).unwrap();
    engine.selection.selection_bindings.insert(
        77,
        SelectionBindingFact {
            id: 77,
            context,
            view: ProcessViewId::for_test(id_v.get()),
            object,
            file_offset: 0,
            hook_id: 0,
            abi: HookAbi::Interface,
            attached: true,
            retired: false,
            provider: plan::ModuleId(0),
            observed: false,
            answers: 0,
            coverage: SelectionCoverageState::Uncovered,
        },
    );
    detach_quietly(&mut engine);
    assert!(
        engine.publish.pinned.summary(object).is_some(),
        "a selection binding keeps the pin"
    );
    // Selection claim + table.
    let (mut engine, object) = fix3_seed_carrier(936);
    let provider = engine
        .publish.pinned
        .owned_timing_key(object)
        .expect("the carrier object has a timing key");
    let id_w = engine.allocate_view_id_for_newcomer(me).unwrap();
    engine.view_table.views.push(ProcessView::open(id_w, me).unwrap());
    engine.selection.selection_claims.insert(
        SelectionClaimKey {
            binding_id: 1,
            view: id_w,
            context: 0,
            hook_owner: object,
            provider: provider.clone(),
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
        engine.publish.pinned.summary(object).is_some(),
        "selection claims/tables keep the pin"
    );
    // Manifest fallback.
    let (mut engine, object) = fix3_seed_carrier(937);
    engine.publish.counters.manifest_fallbacks.push(ManifestFallback {
        manifest: 0,
        object: 0,
        reason: ManifestStaleReason::IdentityMismatch,
        replacement: object,
        proof: BoundFallbackProof {
            module: object,
            tables: Vec::new(),
            required_targets: BTreeMap::new(),
        },
    });
    detach_quietly(&mut engine);
    assert!(
        engine.publish.pinned.summary(object).is_some(),
        "a manifest fallback keeps the pin"
    );
    // Prearm witness.
    let (mut engine, object) = fix3_seed_carrier(938);
    let witness_pin =
        scopekit_identity::file::change::pin_of(&File::open("/dev/null").unwrap()).unwrap();
    let witness_stamp = scopekit_identity::Stamp::joined(0, witness_pin, None);
    engine.prearm_watch.prearm_witness = Some(BTreeMap::from([(
        object,
        WitnessProof {
            verdict: crate::attach::prearm_witness::FileVerdict::Clear,
            active_ns: 0,
            scope_start_ns: None,
            walk_started_ns: 0,
            stamp: witness_stamp,
        },
    )]));
    detach_quietly(&mut engine);
    assert!(
        engine.publish.pinned.summary(object).is_some(),
        "a prearm witness keeps the pin"
    );
}

#[test]
fn carried_fix4_table_coverage_requires_stable_offset() {
    // F2 identity: a live table covers a carrier table only with the
    // same stable file offset and at least the carrier's extension
    // evidence. Identical decoded content at a different offset is a
    // different table: retiring on it would drop the carrier's table
    // evidence and re-attribute its interface. Likewise a carrier
    // proof that extension is impossible is lost when a live table
    // without that proof covers.
    let key = overlay_key(970);
    let carrier = fix3_two_table_module(key, Some(0));
    // Same content, table A at a different offset: never covers.
    let mut live_moved = fix3_two_table_module(key, Some(0));
    live_moved.tables[0].file_offset = Some(0x5000);
    assert!(
        !super::carrier_covered_by_live(&carrier, &[&live_moved]),
        "identical content at a different offset never covers the carrier's table"
    );
    // Carrier proved extension impossible, live did not: never covers.
    let mut carrier_proven = fix3_two_table_module(key, Some(0));
    carrier_proven.tables[0].extension_impossible = true;
    let live_unproven = fix3_two_table_module(key, Some(0));
    assert!(
        !super::carrier_covered_by_live(&carrier_proven, &[&live_unproven]),
        "a live table without the carrier's extension proof never covers"
    );
    // Identity unavailable on exactly one side: fail closed.
    let mut live_mixed = fix3_two_table_module(key, Some(0));
    live_mixed.tables[0].file_offset = None;
    assert!(
        !super::carrier_covered_by_live(&carrier, &[&live_mixed]),
        "a table whose identity is unavailable on one side never covers"
    );
    // Controls: an identical table still covers; extra live
    // evidence never hurts; and two unattributable identical tables
    // cover (their publication is observably equivalent, so covering
    // is not an open verdict).
    let live_exact = fix3_two_table_module(key, Some(0));
    assert!(
        super::carrier_covered_by_live(&carrier, &[&live_exact]),
        "an identical table covers"
    );
    let mut live_proven = fix3_two_table_module(key, Some(0));
    live_proven.tables[0].extension_impossible = true;
    assert!(
        super::carrier_covered_by_live(&carrier, &[&live_proven]),
        "a live table with more extension evidence still covers"
    );
    let mut carrier_none = fix3_two_table_module(key, Some(0));
    let mut live_none = fix3_two_table_module(key, Some(0));
    carrier_none.tables[0].file_offset = None;
    carrier_none.tables[1].file_offset = None;
    live_none.tables[0].file_offset = None;
    live_none.tables[1].file_offset = None;
    assert!(
        super::carrier_covered_by_live(&carrier_none, &[&live_none]),
        "two unattributable identical tables cover"
    );
    // Superset: a live table preserving everything plus more still
    // covers (and pins argument order: swapping the compared tables
    // flips this verdict).
    let mut live_super = fix3_two_table_module(key, Some(0));
    live_super.tables[0].entries.push(ScannedEntry {
        name: "C_Extra",
        object: key,
        object_path: OVERLAY_PATH.into(),
        file_offset: 0x1200,
    });
    assert!(
        super::carrier_covered_by_live(&carrier, &[&live_super]),
        "a live table preserving a superset still covers"
    );
}

#[test]
fn carried_fix4_table_coverage_flags_are_asymmetric() {
    // F2 conjuncts: every table-cover conjunct beyond entries is
    // direction-sensitive. A carrier flag/evidence the live table
    // lacks keeps the carrier; extra live evidence never hurts.
    // This pins the conjuncts an argument swap or a dropped arm
    // would silently change under symmetric fixtures.
    let key = overlay_key(969);
    // live_return: carrier-proved, live-heuristic keeps; reversed covers.
    let mut carrier_live = fix3_two_table_module(key, Some(0));
    carrier_live.tables[0].live_return = true;
    let live_heuristic = fix3_two_table_module(key, Some(0));
    assert!(
        !super::carrier_covered_by_live(&carrier_live, &[&live_heuristic]),
        "a live table without the carrier's live-return proof never covers"
    );
    let carrier_heuristic = fix3_two_table_module(key, Some(0));
    let mut live_proved = fix3_two_table_module(key, Some(0));
    live_proved.tables[0].live_return = true;
    assert!(
        super::carrier_covered_by_live(&carrier_heuristic, &[&live_proved]),
        "a live table with more live-return evidence still covers"
    );
    // manifest_supported: same asymmetry.
    let mut carrier_manifest = fix3_two_table_module(key, Some(0));
    carrier_manifest.tables[0].manifest_supported = true;
    assert!(
        !super::carrier_covered_by_live(&carrier_manifest, &[&live_heuristic]),
        "a live table without the carrier's manifest proof never covers"
    );
    let mut live_manifest = fix3_two_table_module(key, Some(0));
    live_manifest.tables[0].manifest_supported = true;
    assert!(
        super::carrier_covered_by_live(&carrier_heuristic, &[&live_manifest]),
        "a live table with more manifest evidence still covers"
    );
    // NULL holes: a carrier hole the live table lacks keeps.
    let mut carrier_hole = fix3_two_table_module(key, Some(0));
    carrier_hole.tables[0].null_entries = vec!["C_GetSlotList"];
    assert!(
        !super::carrier_covered_by_live(&carrier_hole, &[&live_heuristic]),
        "a live table without the carrier's NULL hole never covers"
    );
    // Unpinned records: same asymmetry.
    let mut carrier_unpinned = fix3_two_table_module(key, Some(0));
    carrier_unpinned.tables[0].unpinned = vec![Skipped {
        subject: "C_GetSlotList".into(),
        reason: "fixture unpinned record".into(),
    }];
    assert!(
        !super::carrier_covered_by_live(&carrier_unpinned, &[&live_heuristic]),
        "a live table without the carrier's unpinned record never covers"
    );
}

#[test]
fn carried_fix4_normalize_keeps_unproven_table_identity() {
    // F2 normalize integration: a riding carrier drops on an exact
    // table link but rides when the live row's table sits at a
    // different offset or lacks the carrier's extension proof, even
    // though the decoded contents match. Absence stays false so only
    // coverage decides.
    let key = overlay_key(971);
    for (name, shape, expect_drop) in [
        ("exact", 0u8, true),
        ("moved-offset", 1, false),
        ("lost-extension", 2, false),
    ]
    .iter()
    {
        let mut carrier = fix3_two_table_module(key, Some(0));
        if *shape == 2 {
            carrier.tables[0].extension_impossible = true;
        }
        carrier.view = Engine::CARRIED_VIEW_ID;
        let live_view = ProcessViewId::for_test(720 + (*shape as u32));
        let mut live = fix3_two_table_module(key, Some(0));
        if *shape == 1 {
            live.tables[0].file_offset = Some(0x5000);
        }
        live.view = live_view;
        let mut pins = overlay_view_pin(&live, 7600 + (*shape as u64), OVERLAY_SHA, 1, false);
        record_scan_ownership(&mut pins, live_view, key, &live.path);
        let mut raw = vec![carrier, live];
        let overflow = super::normalize_carried_modules(
            &mut raw,
            &pins,
            &BTreeSet::new(),
            &BTreeSet::from([live_view]),
            false,
        );
        assert_eq!(
            overflow,
            super::MergeOverflow::default(),
            "the tiny union drops nothing"
        );
        let kept = raw
            .iter()
            .any(|module| module.view == Engine::CARRIED_VIEW_ID);
        assert_eq!(
            !kept, *expect_drop,
            "normalize {name} link: carrier drops={expect_drop}"
        );
    }
}

/// Seeds a two-table carrier for the fix4 mirror twins: the seed row
/// commits, its view exits under a pending mark, and the carrier
/// commits. Returns the engine and the carried object.
fn fix4_seed_two_table_carrier(key_minor: u64, mark: u32) -> (Engine, PinnedObjectId) {
    let key = overlay_key(key_minor);
    let me = std::process::id();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
    let id_r = engine.allocate_view_id_for_newcomer(me).unwrap();
    let view_r = ProcessView::open(id_r, me).unwrap();
    let mut seed_module = fix3_two_table_module(key, Some(0));
    seed_module.view = id_r;
    let mut seed_pins = overlay_view_pin(&seed_module, 7200 + key_minor, OVERLAY_SHA, 1, false);
    record_scan_ownership(&mut seed_pins, id_r, key, &seed_module.path);
    seed_pins.prove_scanned_entries_for_test(std::slice::from_ref(&seed_module));
    let seed = engine
        .inventory_candidate(
            &empty,
            &[],
            &[(view_r, vec![seed_module], seed_pins)],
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
    engine.unseen.arrived(mark, None, None);
    let removed = engine
        .inventory_candidate(&BTreeSet::from([id_r]), &[], &[], Vec::new(), &empty)
        .unwrap();
    engine.publish.plan = removed.plan;
    engine.publish.pinned = removed.pinned;
    engine.publish.modules = removed.modules;
    engine.view_table.views.retain(|view| view.id() != id_r);
    engine.release_view_id(id_r);
    engine.unseen.read(mark, u64::MAX, None);
    assert!(
        engine.publish.modules.iter().any(|module| {
            module.scanned.view == Engine::CARRIED_VIEW_ID && module.object == object
        }),
        "the carrier commits under the pending mark"
    );
    (engine, object)
}

/// Admits a live successor mapping `key`'s file with `shape` applied
/// to its two-table module, and commits. Returns the live view.
fn fix4_admit_two_table_successor(
    engine: &mut Engine,
    key: ObjectKey,
    shape: impl FnOnce(&mut ScannedModule),
) -> ProcessViewId {
    let me = std::process::id();
    let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
    let id_l = engine.allocate_view_id_for_newcomer(me).unwrap();
    let view_l = ProcessView::open(id_l, me).unwrap();
    let mut live_module = fix3_two_table_module(key, Some(0));
    shape(&mut live_module);
    live_module.view = id_l;
    let mut live_pins =
        overlay_view_pin(&live_module, 7210 + key.device.minor, OVERLAY_SHA, 1, false);
    record_scan_ownership(&mut live_pins, id_l, key, &live_module.path);
    live_pins.prove_scanned_entries_for_test(std::slice::from_ref(&live_module));
    let admitted = engine
        .inventory_candidate(
            &empty,
            &[],
            &[(view_l, vec![live_module], live_pins)],
            Vec::new(),
            &empty,
        )
        .unwrap();
    engine.publish.plan = admitted.plan;
    engine.publish.pinned = admitted.pinned;
    engine.publish.modules = admitted.modules;
    engine.view_table.views.push(ProcessView::open(id_l, me).unwrap());
    id_l
}

#[test]
fn carried_fix4_quiet_mirror_keeps_redirected_table_offset() {
    // F2 mirror integration: a live successor whose table A decodes
    // identically but at a different offset does not retire the
    // carrier (normalize keeps it through the commit, and the quiet
    // mirror agrees); restoring the committed offset flips the
    // mirror to droppable.
    let key = overlay_key(972);
    let (mut engine, object) = fix4_seed_two_table_carrier(972, 424310);
    let id_l = fix4_admit_two_table_successor(&mut engine, key, |live| {
        live.tables[0].file_offset = Some(0x5000);
    });
    assert!(
        engine.publish.modules.iter().any(|module| {
            module.scanned.view == Engine::CARRIED_VIEW_ID && module.object == object
        }),
        "the offset-moved carrier survives the commit (normalize keeps it)"
    );
    assert!(
        !engine.carried_rows_would_drop(),
        "the quiet mirror keeps an offset-moved table link"
    );
    for module in engine.publish.modules.iter_mut() {
        if module.scanned.view == id_l {
            module.scanned.tables[0].file_offset = Some(0);
        }
    }
    engine.refresh_held_view_ids();
    assert!(
        engine.carried_rows_would_drop(),
        "an exact committed offset reads as droppable"
    );
}

#[test]
fn carried_fix4_quiet_mirror_keeps_unproven_extension() {
    // F2 mirror integration: a live successor whose table A decodes
    // identically but without the carrier's extension-impossible
    // proof does not retire the carrier; restoring the proof on the
    // committed live row flips the mirror to droppable.
    let key = overlay_key(973);
    let (mut engine, object) = fix4_seed_two_table_carrier(973, 424311);
    for module in engine.publish.modules.iter_mut() {
        if module.scanned.view == Engine::CARRIED_VIEW_ID {
            module.scanned.tables[0].extension_impossible = true;
        }
    }
    let id_l = fix4_admit_two_table_successor(&mut engine, key, |_live| {});
    assert!(
        engine.publish.modules.iter().any(|module| {
            module.scanned.view == Engine::CARRIED_VIEW_ID && module.object == object
        }),
        "the extension-proven carrier survives the commit (normalize keeps it)"
    );
    assert!(
        !engine.carried_rows_would_drop(),
        "the quiet mirror keeps a table link that lost the extension proof"
    );
    for module in engine.publish.modules.iter_mut() {
        if module.scanned.view == id_l {
            module.scanned.tables[0].extension_impossible = true;
        }
    }
    engine.refresh_held_view_ids();
    assert!(
        engine.carried_rows_would_drop(),
        "a matching committed extension proof reads as droppable"
    );
}

#[test]
fn carried_fix4_deferred_drain_uses_proving_store() {
    // F1 custody: a deferred watch proof carries its proving scan's
    // file custody, not a bare store-local id. Draining against a
    // different store whose colliding numeric ids name different
    // files stages the proven file and never the drain store's
    // colliding file.
    use crate::discovery::identity::test_fixture::real_scan_pin;
    const PROOFS: usize = super::GRAPH_STRIDE + 1;
    let dir = tempfile::tempdir().expect("learned backing dir");
    let mut pins = PinnedObjects::empty();
    for index in 0..PROOFS {
        let backing = dir.path().join(format!("libprov{index}.so"));
        std::fs::write(&backing, format!("p11scope-fixture:provider-bytes-{index}"))
            .expect("write backing");
        let sha = format!("{:064x}", 0xdf0000u64 + index as u64);
        let skips = pins.absorb(real_scan_pin(&backing, None, 400, &sha));
        assert!(skips.is_empty(), "{skips:?}");
    }
    let objects: Vec<PinnedObjectId> = pins.pinned().map(|pin| pin.id).collect();
    assert_eq!(objects.len(), PROOFS, "every backing file pins distinctly");
    let me = std::process::id();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 19,
        path: "/".into(),
        dir: Arc::new(File::open("/").expect("open root dir")),
    };
    engine.owned_run.owned_run_pid = Some(me);
    engine.view_table.ids.set_next(100);
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("a watch member");
    let member = child.id();
    let watch_id = engine.allocate_view_id().unwrap();
    let watch_view = ProcessView::open(watch_id, member).expect("the member view opens");
    let mut proofs = Vec::with_capacity(PROOFS);
    for (index, object) in objects.iter().enumerate() {
        let key = overlay_key(9800 + index as u64);
        let mut module = super::owned_proof_module_without_tables(key);
        module.view = watch_id;
        proofs.push(OwnedLearnProof {
            view: watch_id,
            path: dir
                .path()
                .join(format!("libprov{index}.so"))
                .to_string_lossy()
                .into_owned(),
            object: *object,
            loader_exe: None,
            loader_unknown_reason: None,
            module,
        });
    }
    engine.learn_owned_proofs_with_views(&mut pins, &proofs, &[], Some(&watch_view));
    assert_eq!(
        engine.learn.owned_learn_stage_attempts_for_test,
        super::GRAPH_STRIDE as u64,
        "the batch attempts one stride"
    );
    assert_eq!(
        engine.learn.owned_learn_deferred.len(),
        1,
        "the paced-out proof queues with its pin"
    );
    child.kill().expect("the member exits");
    child.wait().expect("the member reaps");
    // A different store whose fresh numeric ids collide with the
    // proving scan's but name different files.
    let dir_b = tempfile::tempdir().expect("colliding backing dir");
    let mut store_b = PinnedObjects::empty();
    for index in 0..PROOFS {
        let backing = dir_b.path().join(format!("other{index}.so"));
        std::fs::write(
            &backing,
            format!("p11scope-fixture:unrelated-bytes-{index}"),
        )
        .expect("write backing");
        let sha = format!("{:064x}", 0xbe0000u64 + index as u64);
        let skips = store_b.absorb(real_scan_pin(&backing, None, 400, &sha));
        assert!(skips.is_empty(), "{skips:?}");
    }
    let colliding: BTreeSet<scopekit_identity::file::keys::StatFileId> = store_b
        .pinned()
        .map(|pin| {
            let file = store_b.file_for(pin.id).expect("a colliding file");
            let meta = file.metadata().expect("stat the colliding file");
            scopekit_identity::file::keys::StatFileId::from_metadata(&meta)
        })
        .collect();
    assert_eq!(colliding.len(), PROOFS, "every colliding file is distinct");
    // Cap space for the drain: the batch's pendings already proved
    // their files, so the drain stages proof 65 observably.
    engine.learn.pending_learned.clear();
    engine.learn_owned_proofs_with_views(&mut store_b, &[], &[], None);
    assert!(
        engine.learn.owned_learn_deferred.is_empty(),
        "the drain settles the backlog"
    );
    assert_eq!(
        engine.learn.owned_learn_stage_attempts_for_test,
        (super::GRAPH_STRIDE + 1) as u64,
        "proof 65 attempts exactly once, on the drain"
    );
    assert_eq!(engine.learn.pending_learned.len(), 1, "the drain stages proof 65");
    let staged = &engine.learn.pending_learned[0];
    assert!(
        !colliding.contains(&staged.stamp.numbers()),
        "the drain never stages the drain store's colliding file: {:?}",
        staged.stamp.numbers(),
    );
    let right = std::fs::metadata(dir.path().join(format!("libprov{}.so", PROOFS - 1)))
        .expect("stat the proven backing");
    assert_eq!(
        staged.stamp.numbers(),
        scopekit_identity::file::keys::StatFileId::from_metadata(&right),
        "the drain stages the proven file"
    );
}
