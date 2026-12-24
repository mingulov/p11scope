fn engine_with_overlay(minor: u64) -> (Engine, ScannedModule, PinnedObjectId, PinnedTimingKey) {
    let module = overlay_module(overlay_key(minor));
    let mut pins = overlay_pins(&[(module.key, OVERLAY_SHA, 1)]);
    own_all_raws(&mut pins);
    // Synthetic entries use fake offsets; prove them so strict live binds
    // keep working for engine-logic tests (default bind ignores proofs).
    pins.prove_scanned_entries_for_test(std::slice::from_ref(&module));
    let object = pins
        .id_for_scanned(&module, module.key, &module.path)
        .unwrap();
    let timing = pins.owned_timing_key(object).unwrap();
    let (modules, skipped) = bind_scanned_modules(std::slice::from_ref(&module), &mut pins);
    assert!(skipped.is_empty(), "{skipped:?}");
    let mut engine = Engine::empty();
    engine.publish.plan = plan::build_from_reconciled_modules(&modules);
    engine.publish.pinned = pins;
    engine.publish.modules = modules;
    (engine, module, object, timing)
}

#[test]
fn capture_facts_reuses_only_the_same_exact_module_id() {
    let first = timing_key(0);
    let second = timing_key(1);
    let mut facts = CaptureFacts::default();
    assert_eq!(facts.resolve_module_id(&first).unwrap(), plan::ModuleId(0));
    assert_eq!(facts.resolve_module_id(&first).unwrap(), plan::ModuleId(0));
    assert_eq!(facts.resolve_module_id(&second).unwrap(), plan::ModuleId(1));
    assert_eq!(facts.module_key(plan::ModuleId(0)), Some(&first));
    assert_eq!(facts.module_key(plan::ModuleId(1)), Some(&second));
}

#[test]
fn capture_facts_bind_candidate_plan_ids_before_extension() {
    let (first, _, _, first_key) = engine_with_overlay(20);
    let mut facts = CaptureFacts::default();
    let mut initial = first.publish.plan.clone();
    facts
        .bind_plan_module_ids(&mut initial, &first.publish.modules, &[], &first.publish.pinned)
        .unwrap();
    let stable = initial.modules[0].id;
    assert_eq!(stable, plan::ModuleId(0));
    assert_eq!(initial.slots[0].module_ids, [stable]);
    let mut reload = first.publish.plan.clone();
    facts
        .bind_plan_module_ids(&mut reload, &first.publish.modules, &[], &first.publish.pinned)
        .unwrap();
    assert_eq!(reload.modules[0].id, stable);
    assert_eq!(facts.module_key(stable), Some(&first_key));
    let (different, _, _, different_key) = engine_with_overlay(21);
    let mut different_plan = different.publish.plan.clone();
    facts
        .bind_plan_module_ids(
            &mut different_plan,
            &different.publish.modules,
            &[],
            &different.publish.pinned,
        )
        .unwrap();
    assert_eq!(different_plan.modules[0].id, plan::ModuleId(1));
    assert_eq!(different_plan.slots[0].module_ids, [plan::ModuleId(1)]);
    assert_eq!(facts.module_key(plan::ModuleId(1)), Some(&different_key));
}

/// Task 9.2b defect F. A capture-stable module ID is not the plan-local
/// one: any provider discovered ahead of this one takes the lower ID — a
/// capacity-*refused* provider included, since it is still a discovered
/// module with an exact identity. Binding renames the plan's modules and
/// its slots' owners; the aggregate cells name the same modules and must be
/// renamed with them. Leaving them on the pre-bind ID makes the next
/// extension read one provider under two IDs as two rivals and latch
/// `module_ambiguous` on every one of its cells — lane 03's 68 ambiguous
/// slots with no competing co-owner anywhere.
#[test]
fn rebinding_a_provider_to_its_stable_id_is_not_a_second_rival_owner() {
    let (engine, _, _, _) = engine_with_overlay(50);
    let mut facts = CaptureFacts::default();
    // Another provider this capture discovered first holds ModuleId(0).
    facts.resolve_module_id(&timing_key(0)).unwrap();
    let mut committed = engine.publish.plan.clone();
    assert_eq!(committed.modules[0].id, plan::ModuleId(0));
    facts
        .bind_plan_module_ids(&mut committed, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    assert_eq!(committed.modules[0].id, plan::ModuleId(1));
    let mut rebuilt = engine.publish.plan.clone();
    facts
        .bind_plan_module_ids(&mut rebuilt, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    committed
        .extend_exact_with_stable_module_ids(rebuilt)
        .unwrap();
    assert_eq!(
        committed.module_ambiguous, 0,
        "one provider under one stable ID is one owner, not two rivals"
    );
}

#[test]
fn live_candidate_reuses_an_exact_provider_id_after_an_empty_interval() {
    let (mut engine, first_raw, _, _) = engine_with_overlay(30);
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    let first_pins = engine.publish.pinned.clone();
    let empty = engine
        .live_candidate(PinnedObjects::empty(), Vec::new(), Vec::new())
        .unwrap();
    engine.publish.plan = empty.plan;
    engine.publish.pinned = empty.pinned;
    engine.publish.modules = empty.modules;
    let reload = engine
        .live_candidate(first_pins, vec![first_raw], Vec::new())
        .unwrap();
    assert_eq!(reload.plan.modules[0].id, plan::ModuleId(0));
    let (different, different_raw, _, _) = engine_with_overlay(31);
    let new_identity = engine
        .live_candidate(different.publish.pinned, vec![different_raw], Vec::new())
        .unwrap();
    assert_eq!(new_identity.plan.modules[0].id, plan::ModuleId(1));
}

#[test]
fn unchanged_rebuild_after_module_removal_keeps_retired_history_without_aborting() {
    let (mut engine, _, _, _) = engine_with_overlay(70);
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    let view = engine.publish.modules[0].scanned.view;
    let removed: BTreeSet<ProcessViewId> = BTreeSet::from([view]);
    let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
    let retired = engine
        .inventory_candidate(&removed, &[], &[], Vec::new(), &empty)
        .unwrap();
    assert!(
        !retired.plan.is_active(0),
        "the exited provider retires its slot"
    );
    assert!(
        retired.plan.modules.is_empty(),
        "no modules survive the exit"
    );
    engine.publish.plan = retired.plan;
    engine.publish.pinned = retired.pinned;
    engine.publish.modules = retired.modules;
    engine.publish.plan_rebuild_stable = true;
    let result = engine.inventory_candidate(&empty, &[], &[], Vec::new(), &empty);
    assert!(
        result.is_ok(),
        "retired history must not abort the capture: {:?}",
        result.err()
    );
}

#[test]
fn generational_candidate_carries_active_provider_across_view_removal() {
    let dir = tempfile::tempdir().expect("scope dir");
    std::fs::write(dir.path().join("cgroup.procs"), "").expect("cgroup.procs");
    let cgroup = crate::scope::cgroup(dir.path()).expect("scope");
    for scope in [crate::attach::Scope::System, cgroup] {
        let (mut engine, _, object, _) = engine_with_overlay(71);
        engine.inputs.scope = scope.clone();
        engine
            .publish.capture_facts
            .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
            .unwrap();
        assert!(
            engine.publish.plan.is_active(0),
            "the fixture starts attached for {scope:?}"
        );
        let view = engine.publish.modules[0].scanned.view;
        let removed: BTreeSet<ProcessViewId> = BTreeSet::from([view]);
        let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
        let carried = engine
            .inventory_candidate(&removed, &[], &[], Vec::new(), &empty)
            .unwrap();
        assert!(
            carried.plan.is_active(0),
            "generational scope keeps attached slots when only their scan view exits ({scope:?})"
        );
        assert!(
            !carried.plan.modules.is_empty(),
            "the provider module survives the exit ({scope:?})"
        );
        assert!(
            carried.pinned.summary(object).is_some(),
            "the pin survives with the slots ({scope:?})"
        );
        assert!(
            carried.delta.retire.is_empty(),
            "no retire without an accepted removal decision ({scope:?})"
        );
    }
}

#[test]
fn generational_removal_carry_stays_claimless_across_unrelated_refresh() {
    // System scope only: cgroup scope preserves carried ids across
    // refreshes explicitly, which masks the purge below; the
    // claimlessness invariant itself is scope-independent.
    // Candidate 1 is a removal carry: the exited view's provider module
    // rides for its still-attached object WITHOUT ownership claims
    // under the retired view (resolvable but claimless is the carried
    // shape). Candidate 2 is an unrelated owner's refresh with an empty
    // preserve set and no newcomer waiting: nothing maps the carried
    // object, so the proven-unmapped carrier drops and the object
    // detaches with a removal decision, reclaiming the carrier-only
    // pin with its last row. The retired view stays claimless
    // throughout: a rebind that files claims under the retired view
    // would break the derived carried classification.
    let raw_a = overlay_module(overlay_key(86));
    let raw_b = overlay_module(overlay_key(87));
    // Distinct kernel files and pin ctimes: fixtures sharing /dev/null
    // with one ctime are one (pin, sha) overlay observation, and the
    // canonicalizer would fold the two providers into one object before
    // the rebind under test.
    let dir = tempfile::tempdir().expect("backing dir");
    let mut pins = overlay_pins(&[(raw_a.key, OVERLAY_SHA, 1)]);
    overlay_reback(&mut pins, &overlay_backing_file(&dir, "a.so"));
    let mut pins_b = overlay_pins(&[(raw_b.key, OVERLAY_SHA, 2)]);
    overlay_reback(&mut pins_b, &overlay_backing_file(&dir, "b.so"));
    assert!(pins.absorb(pins_b).is_empty());
    // Strict-bind evidence: the synthetic entries use fake offsets no
    // real ELF proves, so backfill function-start proof for the rebuild
    // choke (which binds strictly); claim authority is unaffected.
    pins.prove_scanned_entries_for_test(&[raw_a.clone(), raw_b.clone()]);
    let (modules, skipped) = bind_scanned_modules(&[raw_a, raw_b], &mut pins);
    assert!(skipped.is_empty(), "{skipped:?}");
    assert_ne!(
        modules[0].object, modules[1].object,
        "the two providers stay distinct objects"
    );
    let mut engine = Engine::empty();
    engine.inputs.scope = crate::attach::Scope::System;
    engine.publish.plan = plan::build_from_reconciled_modules(&modules);
    engine.publish.pinned = pins;
    engine.publish.modules = modules;
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    let view_a = engine.publish.modules[0].scanned.view;
    let view_b = engine.publish.modules[1].scanned.view;
    let object_a = engine.publish.modules[0].object;
    let slot_active = |candidate: &LiveCandidate, object: PinnedObjectId| {
        candidate
            .plan
            .slots
            .iter()
            .any(|slot| candidate.plan.is_active(slot.index) && slot.object == object)
    };
    assert!(
        engine
            .publish.plan
            .slots
            .iter()
            .any(|slot| engine.publish.plan.is_active(slot.index) && slot.object == object_a),
        "the fixture starts attached"
    );
    let removed: BTreeSet<ProcessViewId> = BTreeSet::from([view_a]);
    let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
    let carried = engine
        .inventory_candidate(&removed, &[], &[], Vec::new(), &empty)
        .unwrap();
    assert!(
        slot_active(&carried, object_a),
        "generational scope keeps the attached slot when only its scan view exits"
    );
    assert!(
        carried
            .modules
            .iter()
            .any(|module| module.object == object_a),
        "the provider module survives the exit"
    );
    assert!(
        carried.pinned.summary(object_a).is_some(),
        "the pin survives with the slots"
    );
    assert!(
        carried.pinned.view_claims(view_a).is_none(),
        "the removal carry files no claims under the retired view"
    );
    assert!(
        carried.pinned.carried_ids().contains(&object_a),
        "the carried pin reads as carried coverage"
    );
    engine.publish.plan = carried.plan;
    engine.publish.pinned = carried.pinned;
    engine.publish.modules = carried.modules;
    // Empty preserve set: System scope with no newcomers waiting (pinned
    // so the purge below cannot pass vacuously behind a preserve).
    assert!(
        engine.newcomer.newcomer_first_seen.is_empty(),
        "no newcomers wait, so the refresh preserves nothing"
    );
    let refreshed = vec![(view_b, Vec::new(), PinnedObjects::empty())];
    let next = engine
        .inventory_candidate(&empty, &refreshed, &[], Vec::new(), &empty)
        .unwrap();
    assert!(
        next.pinned.summary(object_a).is_none(),
        "the refresh reclaims the carrier-only pin with its last row"
    );
    assert!(
        next.modules.iter().all(|module| module.object != object_a),
        "the refresh drops the proven-unmapped carrier"
    );
    assert!(
        !slot_active(&next, object_a),
        "the dropped carrier detaches its slot on the refresh"
    );
    // A later rebuild must not re-claim the carried view: the refresh
    // rebind files claims for every bound module, so the retired view
    // must own none — otherwise a refilled claim under the dead view
    // would corrupt custody even as the pin reclaims.
    assert!(
        next.pinned.view_claims(view_a).is_none(),
        "the refresh files no claims under the previously carried view"
    );
    assert!(
        !next.pinned.carried_ids().contains(&object_a),
        "the reclaimed pin leaves carried coverage"
    );
    assert!(
        next.built_by_full_rebuild,
        "the refresh rebuilds (no cached-plan shortcut)"
    );
    // A second empty-preserve refresh keeps the detached state and
    // the carry claimless; stale retirement keeps the slot retired
    // without resurrecting the pin.
    engine.publish.plan = next.plan;
    engine.publish.pinned = next.pinned;
    engine.publish.modules = next.modules;
    assert!(
        engine.newcomer.newcomer_first_seen.is_empty(),
        "no newcomers wait, so the second refresh preserves nothing"
    );
    let refreshed_again = vec![(view_b, Vec::new(), PinnedObjects::empty())];
    let third = engine
        .inventory_candidate(&empty, &refreshed_again, &[], Vec::new(), &empty)
        .unwrap();
    assert!(
        third.pinned.summary(object_a).is_none(),
        "the second refresh keeps the carrier-only pin reclaimed"
    );
    assert!(
        third.modules.iter().all(|module| module.object != object_a),
        "the carrier stays dropped after the second refresh"
    );
    assert!(
        !slot_active(&third, object_a),
        "the slot stays detached across the second refresh"
    );
    assert!(
        third.pinned.view_claims(view_a).is_none(),
        "the second refresh files no claims under the carried view"
    );
    assert!(
        !third.pinned.carried_ids().contains(&object_a),
        "the reclaimed pin stays out of carried coverage"
    );
    let stale: BTreeSet<ProcessViewId> = BTreeSet::from([view_a]);
    let mut session = ScriptedSession::default();
    let mut outcome = super::ApplyOutcome::default();
    let mut staled = third;
    engine.retire_stale_candidate_sources(&mut session, &mut staled, &stale, &mut outcome);
    assert!(
        !slot_active(&staled, object_a),
        "stale retirement keeps the detached slot retired"
    );
    assert!(
        staled.pinned.summary(object_a).is_none(),
        "stale retirement keeps the reclaimed pin gone (no resurrection, no crash)"
    );
    assert!(
        staled
            .modules
            .iter()
            .all(|module| module.object != object_a),
        "stale retirement keeps the carrier dropped"
    );
}

#[test]
fn carried_coverage_survives_stale_retirement_after_real_carry() {
    // The stale-retirement guard reads the derived carried
    // classification (`carried_ids`): it must see the removal carry as
    // carried, not as claimed-by-a-dead-view. Unlike the staged twin,
    // this one runs the real assembly → bind path before retiring.
    let (mut engine, _, object, _) = engine_with_overlay(88);
    engine.inputs.scope = crate::attach::Scope::System;
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    assert!(engine.publish.plan.is_active(0), "the fixture starts attached");
    let view = engine.publish.modules[0].scanned.view;
    let removed: BTreeSet<ProcessViewId> = BTreeSet::from([view]);
    let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
    let mut carried = engine
        .inventory_candidate(&removed, &[], &[], Vec::new(), &empty)
        .unwrap();
    assert!(
        carried.pinned.summary(object).is_some(),
        "the carry keeps the pin resolvable"
    );
    let stale: BTreeSet<ProcessViewId> = BTreeSet::from([view]);
    let mut session = ScriptedSession::default();
    let mut outcome = super::ApplyOutcome::default();
    engine.retire_stale_candidate_sources(&mut session, &mut carried, &stale, &mut outcome);
    assert!(
        carried.plan.is_active(0),
        "stale retirement keeps slots carried by a real removal"
    );
    assert!(
        carried.pinned.summary(object).is_some(),
        "stale retirement keeps the pin carried by a real removal"
    );
    assert!(
        !carried.modules.is_empty(),
        "stale retirement keeps the module carried by a real removal"
    );
}

#[test]
fn owned_run_conservative_replay_keeps_carried_pins_claimless() {
    // The conservative carry has the same rebind shape as the inventory
    // one: retired views' modules ride for still-attached objects, and
    // the replay rebind must not file ownership claims under the retired
    // view for them. A later replay with no live cover and no newcomer
    // waiting drops the proven-unmapped carrier and detaches,
    // reclaiming the carrier-only pin with its last row while the
    // retired view stays claimless.
    let dir = tempfile::tempdir().expect("scope dir");
    std::fs::write(dir.path().join("cgroup.procs"), "").expect("cgroup.procs");
    let cgroup = crate::scope::cgroup(dir.path()).expect("scope");
    let (mut engine, _, object, _) = engine_with_overlay(89);
    engine.inputs.scope = cgroup;
    engine.owned_run.owned_run_pid = Some(424242);
    // Production replays freshen newcomer marks first, which walks the
    // scope and stashes the walk verdict; the fixture's empty cgroup
    // walks complete with no newcomers, so the replays prove absence.
    engine.carried.last_scope_walk_complete = true;
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    assert!(engine.publish.plan.is_active(0), "the fixture starts attached");
    let view = engine.publish.modules[0].scanned.view;
    let retirements: BTreeSet<ProcessViewId> = BTreeSet::from([view]);
    let keys: BTreeSet<ObjectKey> = BTreeSet::new();
    let carried = engine.conservative_candidate(&retirements, &keys).unwrap();
    assert!(
        carried.plan.is_active(0),
        "an owned run keeps attached slots across the replay"
    );
    assert!(
        !carried.plan.modules.is_empty(),
        "the provider module survives the replay"
    );
    assert!(
        carried.pinned.summary(object).is_some(),
        "the pin survives with the slots"
    );
    assert!(
        carried.pinned.view_claims(view).is_none(),
        "the replay files no claims under the retired view"
    );
    assert!(
        carried.pinned.carried_ids().contains(&object),
        "the replayed pin reads as carried coverage"
    );
    // A later replay takes the first replay's carried module as an
    // already-carried input: with no live cover and no newcomer
    // waiting, the proven-unmapped carrier drops and the object
    // detaches, still filing no claims under the carried view.
    engine.publish.plan = carried.plan;
    engine.publish.pinned = carried.pinned;
    engine.publish.modules = carried.modules;
    // Production releases the exited member's view id once its rows
    // ride as carrier, which clears its scan custody; without the
    // release the stale custody aliases the pin and the later replay
    // cannot reclaim it. Replicates the custody-clearing half of the
    // id release (the id bookkeeping is inert in this fixture).
    engine.publish.pinned.clear_view_scan_records(view);
    let later = engine
        .conservative_candidate(&BTreeSet::new(), &keys)
        .unwrap();
    assert!(
        later.pinned.summary(object).is_none(),
        "a later replay reclaims the carrier-only pin with its last row"
    );
    assert!(
        later.plan.modules.is_empty(),
        "the later replay drops the proven-unmapped carrier"
    );
    assert!(
        !later.plan.is_active(0),
        "the dropped carrier detaches its slot on the later replay"
    );
    assert!(
        later.pinned.view_claims(view).is_none(),
        "the later replay files no claims under the already-carried view"
    );
    assert!(
        !later.pinned.carried_ids().contains(&object),
        "the reclaimed pin leaves carried coverage"
    );
}
fn real_mount_provider_engine() -> (Engine, ScannedModule, PinnedObjectId) {
    let view = ProcessView::open(ProcessViewId::for_test(90), std::process::id()).unwrap();
    let mut module = crate::discovery::identity::test_fixture::small_owned_module(&view);
    let key = module.key;
    let path = module.path.clone();
    module.decoder_abi = Some(if usize::BITS == 64 {
        ElfAbi::Lp64
    } else {
        ElfAbi::Ilp32
    });
    module.exports = vec!["C_GetFunctionList".into()];
    module.tables = vec![ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: vec![ScannedEntry {
            name: "C_Initialize",
            object: key,
            object_path: path,
            file_offset: 0x1000,
        }],
        null_entries: vec![],
        unpinned: vec![],
        address: 0x7000,
        file_offset: Some(0),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    }];
    let mut pins = pin_test_modules(&view, std::slice::from_ref(&module));
    let object = pins
        .id_for_scanned(&module, module.key, &module.path)
        .expect("the real-mount fixture resolves");
    let (modules, skipped) = bind_scanned_modules(std::slice::from_ref(&module), &mut pins);
    assert!(skipped.is_empty(), "{skipped:?}");
    assert_eq!(modules.len(), 1, "the real-mount fixture binds");
    let mut engine = Engine::empty();
    engine.publish.plan = plan::build_from_reconciled_modules(&modules);
    engine.publish.pinned = pins;
    engine.publish.modules = modules;
    (engine, module, object)
}

#[test]
fn owned_run_conservative_replay_keeps_real_mount_scan_custody() {
    // The overlay twins stage namespace tuples directly. This twin pins a
    // real file through the production scanner, so its raw proof carries
    // the host's real mount namespace before retirement. The carried pin
    // must keep that scan custody (proof) while dropping claims.
    let dir = tempfile::tempdir().expect("scope dir");
    std::fs::write(dir.path().join("cgroup.procs"), "").expect("cgroup.procs");
    let cgroup = crate::scope::cgroup(dir.path()).expect("scope");
    let (mut engine, module, object) = real_mount_provider_engine();
    let view = module.view;
    assert_eq!(
        module.mount_namespace,
        current_mount_namespace(),
        "the fixture is tied to a real mount namespace"
    );
    assert!(
        engine.publish.pinned.module_aliased_under(&module, view),
        "the production pin files scan custody before retirement"
    );
    engine.inputs.scope = cgroup;
    engine.owned_run.owned_run_pid = Some(424242);
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    assert!(engine.publish.plan.is_active(0), "the fixture starts attached");
    let retirements: BTreeSet<ProcessViewId> = BTreeSet::from([view]);
    let keys: BTreeSet<ObjectKey> = BTreeSet::new();
    let carried = engine.conservative_candidate(&retirements, &keys).unwrap();
    assert!(carried.plan.is_active(0), "the real-mount slot rides");
    assert!(
        carried.pinned.summary(object).is_some(),
        "the real-mount pin stays resolvable"
    );
    assert!(
        carried.pinned.module_aliased_under(&module, view),
        "the carried pin keeps its scan custody"
    );
    assert!(
        carried.pinned.view_claims(view).is_none(),
        "scan custody is proof, not a derived ownership claim"
    );
    assert!(
        carried.pinned.carried_ids().contains(&object),
        "the real-mount pin reads as carried coverage"
    );
}

#[test]
fn loader_rebind_keeps_carried_provider_claimless() {
    // A loader scan that rebuilds the candidate after a generational
    // removal carry must not file ownership claims under the retired
    // view either: the carried provider keeps its exact attached targets
    // without the dead view owning them, so later purges still spare
    // its pins. The full-rebuild assert pins the test to the rebind
    // path (a cached-plan shortcut would pass vacuously).
    let fixture = LoaderPlanningFixture::new();
    let mut engine = fixture.cold_engine();
    let victim = ProcessViewId::for_test(220);
    let object = engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == victim)
        .expect("the victim provider is bound")
        .object;
    let removed: BTreeSet<ProcessViewId> = BTreeSet::from([victim]);
    let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
    let carried = engine
        .inventory_candidate(&removed, &[], &[], Vec::new(), &empty)
        .unwrap();
    assert!(
        carried
            .plan
            .slots
            .iter()
            .any(|slot| { carried.plan.is_active(slot.index) && slot.object == object }),
        "the carry keeps the victim's slots attached"
    );
    engine.publish.plan = carried.plan;
    engine.publish.pinned = carried.pinned;
    engine.publish.modules = carried.modules;
    engine.view_table.views.retain(|view| view.id() != victim);
    let (candidate, loader) = fixture.candidate(&mut engine, false);
    assert!(
        candidate.built_by_full_rebuild,
        "the loader scan rebuilds (no cached-plan shortcut)"
    );
    assert!(
        candidate.pinned.summary(loader).is_some(),
        "the exact loader pin survives"
    );
    assert!(
        candidate.pinned.view_claims(victim).is_none(),
        "the loader rebind files no claims under the retired view"
    );
    assert!(
        candidate.pinned.summary(object).is_some(),
        "the carried pin stays resolvable across the loader scan"
    );
    assert!(
        candidate
            .modules
            .iter()
            .any(|module| module.object == object),
        "the carried module stays bound across the loader scan"
    );
}

#[test]
fn claimless_rebuild_binds_carried_modules_without_claiming_them() {
    // The choke-point mechanism every rebind-carry site shares: modules
    // bound under a claimless view resolve their exact attached targets
    // (both modules bind, both slots stay attached) but file no
    // ownership claims, so the carried pins read as carried coverage.
    // Live views in the same rebuild keep their claims.
    let raw_a = overlay_module(overlay_key(92));
    let raw_b = overlay_module(overlay_key(93));
    // Distinct kernel files and pin ctimes: fixtures sharing /dev/null
    // with one ctime are one (pin, sha) overlay observation, and the
    // canonicalizer would fold the two providers into one object before
    // the rebind under test.
    let dir = tempfile::tempdir().expect("backing dir");
    let mut pins = overlay_pins(&[(raw_a.key, OVERLAY_SHA, 1)]);
    overlay_reback(&mut pins, &overlay_backing_file(&dir, "a.so"));
    let mut pins_b = overlay_pins(&[(raw_b.key, OVERLAY_SHA, 2)]);
    overlay_reback(&mut pins_b, &overlay_backing_file(&dir, "b.so"));
    assert!(pins.absorb(pins_b).is_empty());
    // Strict-bind evidence: the synthetic entries use fake offsets no
    // real ELF proves, so backfill function-start proof for the rebuild
    // choke (which binds strictly); claim authority is unaffected.
    pins.prove_scanned_entries_for_test(&[raw_a.clone(), raw_b.clone()]);
    let (modules, skipped) = bind_scanned_modules(&[raw_a, raw_b], &mut pins);
    assert!(skipped.is_empty(), "{skipped:?}");
    assert_ne!(
        modules[0].object, modules[1].object,
        "the two providers stay distinct objects"
    );
    let mut engine = Engine::empty();
    engine.inputs.scope = crate::attach::Scope::System;
    engine.publish.plan = plan::build_from_reconciled_modules(&modules);
    engine.publish.pinned = pins;
    engine.publish.modules = modules;
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    let view_a = engine.publish.modules[0].scanned.view;
    let view_b = engine.publish.modules[1].scanned.view;
    let object_a = engine.publish.modules[0].object;
    let object_b = engine.publish.modules[1].object;
    let raw_modules: Vec<_> = engine
        .publish.modules
        .iter()
        .map(|module| module.scanned.clone())
        .collect();
    // Tick events with view_a retired and view_b fresh: the choke denies
    // the former and authorizes the latter (the old claimless-set shape).
    let fresh = BTreeSet::from([view_b]);
    let retired = BTreeSet::from([view_a]);
    let candidate = engine
        .live_candidate_with_events(
            engine.publish.pinned.clone(),
            raw_modules,
            Vec::new(),
            &BTreeSet::new(),
            &fresh,
            &retired,
            None,
        )
        .unwrap();
    assert_eq!(candidate.modules.len(), 2, "both modules bind");
    for object in [object_a, object_b] {
        assert!(
            candidate
                .plan
                .slots
                .iter()
                .any(|slot| candidate.plan.is_active(slot.index) && slot.object == object),
            "the rebuild keeps every bound module attached"
        );
        assert!(
            candidate.pinned.summary(object).is_some(),
            "every bound pin stays resolvable"
        );
    }
    assert!(
        candidate.pinned.view_claims(view_a).is_none(),
        "the claimless view owns no claims"
    );
    assert!(
        candidate.pinned.carried_ids().contains(&object_a),
        "the claimless view's pins read as carried coverage"
    );
    assert!(
        candidate.pinned.view_claims(view_b).is_some(),
        "the live view keeps its claims"
    );
    assert!(
        !candidate.pinned.carried_ids().contains(&object_b),
        "the live view's claimed pins are not carried"
    );
}

#[test]
fn generational_fast_path_carries_pins_for_active_slots_across_view_removal() {
    let dir = tempfile::tempdir().expect("scope dir");
    std::fs::write(dir.path().join("cgroup.procs"), "").expect("cgroup.procs");
    let cgroup = crate::scope::cgroup(dir.path()).expect("scope");
    for scope in [crate::attach::Scope::System, cgroup] {
        let (mut engine, _, object, _) = engine_with_overlay(72);
        engine.inputs.scope = scope.clone();
        engine
            .publish.capture_facts
            .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
            .unwrap();
        assert!(
            engine.publish.plan.is_active(0),
            "the fixture starts attached for {scope:?}"
        );
        // Module-less churn: the removed view owns no modules (its scan
        // yielded no tables) but still claims the provider pin, so the tick
        // takes the fast path that skips the plan rebuild.
        let view = engine.publish.modules[0].scanned.view;
        engine.publish.modules.clear();
        engine.publish.plan_rebuild_stable = true;
        let removed: BTreeSet<ProcessViewId> = BTreeSet::from([view]);
        let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
        let carried = engine
            .inventory_candidate(&removed, &[], &[], Vec::new(), &empty)
            .unwrap();
        assert!(
            !carried.built_by_full_rebuild,
            "module-less churn takes the fast path ({scope:?})"
        );
        assert!(
            carried.pinned.summary(object).is_some(),
            "the fast path keeps pins for attached objects ({scope:?})"
        );
        assert!(
            carried.plan.is_active(0),
            "no retire on the fast path ({scope:?})"
        );
    }
}

#[test]
fn generational_stale_retirement_keeps_carried_coverage() {
    // Carried coverage (resolvable pins without ownership claims) survives
    // stale retirement: dropping it here would undo the generational
    // carry on the very next apply.
    let dir = tempfile::tempdir().expect("scope dir");
    std::fs::write(dir.path().join("cgroup.procs"), "").expect("cgroup.procs");
    let cgroup = crate::scope::cgroup(dir.path()).expect("scope");
    for scope in [crate::attach::Scope::System, cgroup] {
        let (mut engine, _, object, _) = engine_with_overlay(73);
        engine.inputs.scope = scope.clone();
        engine
            .publish.capture_facts
            .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
            .unwrap();
        assert!(
            engine.publish.plan.is_active(0),
            "the fixture starts attached for {scope:?}"
        );
        let mut candidate = seed_loop_candidate(engine.publish.plan.clone(), engine.publish.pinned.clone());
        candidate.modules = engine.publish.modules.clone();
        let view = engine.publish.modules[0].scanned.view;
        // Except-carry shape: resolvable, claimless.
        candidate.pinned.retire_view_except_proven(
            view,
            RetirementProof::Exited,
            &BTreeSet::from([object]),
        );
        assert!(
            candidate.pinned.view_claims(view).is_none(),
            "the fixture stages carried coverage ({scope:?})"
        );
        assert!(
            candidate.pinned.summary(object).is_some(),
            "the fixture keeps it resolvable ({scope:?})"
        );
        let stale: BTreeSet<ProcessViewId> = BTreeSet::from([view]);
        let mut session = ScriptedSession::default();
        let mut outcome = super::ApplyOutcome::default();
        engine.retire_stale_candidate_sources(&mut session, &mut candidate, &stale, &mut outcome);
        assert!(
            candidate.plan.is_active(0),
            "stale retirement keeps carried slots ({scope:?})"
        );
        assert!(
            candidate.pinned.summary(object).is_some(),
            "stale retirement keeps the carried pin ({scope:?})"
        );
        assert!(
            !candidate.modules.is_empty(),
            "stale retirement keeps the carried module ({scope:?})"
        );
    }
}

#[test]
fn generational_stale_retirement_drops_claimed_sources() {
    // Claimed sources still retire (U-07's unpublished newcomers are
    // claimed, so they still drop): only carried (resolvable, claimless)
    // coverage survives.
    let (mut engine, module, object, _) = engine_with_overlay(83);
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    assert!(engine.publish.plan.is_active(0), "the fixture starts attached");
    let view = engine.publish.modules[0].scanned.view;
    let mut candidate = seed_loop_candidate(engine.publish.plan.clone(), engine.publish.pinned.clone());
    candidate.modules = engine.publish.modules.clone();
    crate::discovery::identity::test_fixture::record_scan_ownership(
        &mut candidate.pinned,
        view,
        module.key,
        &module.path,
    );
    assert!(
        candidate.pinned.view_claims(view).is_some(),
        "the fixture stages claimed sources"
    );
    let stale: BTreeSet<ProcessViewId> = BTreeSet::from([view]);
    let mut session = ScriptedSession::default();
    let mut outcome = super::ApplyOutcome::default();
    engine.retire_stale_candidate_sources(&mut session, &mut candidate, &stale, &mut outcome);
    assert!(
        !candidate.plan.is_active(0),
        "stale retirement retires claimed slots"
    );
    assert!(
        candidate.pinned.summary(object).is_none(),
        "stale retirement drops the claimed pin"
    );
    assert!(
        candidate.modules.is_empty(),
        "stale retirement drops the claimed module"
    );
}
