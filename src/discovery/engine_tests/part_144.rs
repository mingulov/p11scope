
/// E1 × retirement, through retirement + application: removing live R
/// with carry commits — the carry installs claimless with L intact and
/// the slot attached.
fn mo_entry_e1_retirement() -> MoEntryOutcome {
    let parts = mo_shared_pin_parts();
    let mut pins = parts.pins;
    let (bound, skipped) =
        bind_scanned_modules(&[parts.module_r, parts.module_l.clone()], &mut pins);
    assert!(skipped.is_empty(), "{skipped:?}");
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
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
    let view_l = ProcessViewId::for_test(MO_VIEW_L);
    let object = parts.object;
    assert_eq!(mo_generation_markers(&engine), 0);
    let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
    let candidate = engine
        .inventory_candidate(&BTreeSet::from([view_r]), &[], &[], Vec::new(), &empty)
        .unwrap();
    let mut session = ScriptedSession::with_records([], 0);
    let mut additions = true;
    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut additions, false, &[])
        .unwrap();
    assert!(outcome.accepted(), "the removal carry commits");
    mo_assert_retired_claimless(&engine.publish.pinned, "committed removal carry");
    mo_assert_live_owner(
        &engine.publish.pinned,
        &engine.publish.modules,
        &engine.publish.plan,
        view_l,
        object,
        "committed removal carry",
    );
    mo_assert_carried_pin(
        &engine.publish.pinned,
        &engine.publish.modules,
        &engine.publish.plan,
        object,
        false,
        "committed removal carry",
    );
    MoEntryOutcome {
        committed: true,
        generation_markers: mo_generation_markers(&engine),
    }
}

/// Owned-run conservative fixture: view 89 with an attached provider,
/// listed live.
fn mo_entry_e2_engine() -> (tempfile::TempDir, Engine, PinnedObjectId, ProcessViewId) {
    let dir = tempfile::tempdir().expect("scope dir");
    std::fs::write(dir.path().join("cgroup.procs"), "").expect("cgroup.procs");
    let cgroup = crate::scope::cgroup(dir.path()).expect("scope");
    let (mut engine, _, object, _) = engine_with_overlay(89);
    engine.inputs.scope = cgroup;
    engine.owned_run.owned_run_pid = Some(424242);
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    assert!(engine.publish.plan.is_active(0), "the fixture starts attached");
    let view = ProcessViewId::for_test(89);
    engine
        .view_table.views
        .push(ProcessView::open(view, std::process::id()).unwrap());
    (dir, engine, object, view)
}

/// E2 × retirement, through the production replay entry: retiring live
/// R commits the carry.
fn mo_entry_e2_retirement() -> MoEntryOutcome {
    let (_dir, mut engine, object, view) = mo_entry_e2_engine();
    assert_eq!(mo_generation_markers(&engine), 0);
    engine.retire.pending_retirements.insert(view);
    let mut session = ScriptedSession::with_records([], 0);
    let mut additions = true;
    let mut pending = PendingViewRetirements::new();
    let outcome = engine.replay_pending_conservative(&mut session, &mut additions, &mut pending);
    assert!(outcome.accepted(), "the retirement replay commits");
    assert!(
        engine.publish.plan.is_active(0),
        "the replay keeps the slot attached"
    );
    assert!(
        engine.publish.pinned.view_claims(view).is_none(),
        "the replay files no claims under the retired view"
    );
    assert!(
        engine.publish.pinned.summary(object).is_some(),
        "the replayed pin stays resolvable"
    );
    // E1 custody: the owned-run harvest files a reserved-owner pins-only
    // alias on the replayed pin by design (transient-member persistence),
    // so the pin reads claimed-but-resolvable rather than carried-claimless.
    let learned = engine
        .publish.pinned
        .view_claims(Engine::RUN_LEARNED_VIEW_ID)
        .expect("the replayed pin rides E1 custody under the reserved learned owner");
    assert!(
        learned.pins.contains(&object),
        "the reserved learned owner holds the replayed pin"
    );
    assert!(
        learned.tables.is_empty() && learned.targets.is_empty(),
        "the learned custody is a pins-only alias"
    );
    MoEntryOutcome {
        committed: true,
        generation_markers: mo_generation_markers(&engine),
    }
}

/// E2 × carried, through the production replay entry: a later replay
/// drops the proven-unmapped carrier (no live cover, no newcomer
/// waiting) and commits the detach, reclaiming the carrier-only pin
/// with its last row. No retired numeric view rides, so the currency
/// check has nothing to refuse.
fn mo_entry_e2_carried() -> MoEntryOutcome {
    let (_dir, mut engine, object, view) = mo_entry_e2_engine();
    let keys: BTreeSet<ObjectKey> = BTreeSet::new();
    let carried = engine
        .conservative_candidate(&BTreeSet::from([view]), &keys)
        .unwrap();
    engine.publish.plan = carried.plan;
    engine.publish.pinned = carried.pinned;
    engine.publish.modules = carried.modules;
    engine.view_table.views.retain(|candidate| candidate.id() != view);
    // Production releases the exited member's view id once its rows
    // ride as carrier, which clears its scan custody; without the
    // release the stale custody aliases the pin and the detach commit
    // cannot reclaim it. Replicates the custody-clearing half of the
    // id release (the id bookkeeping is inert in this fixture).
    engine.publish.pinned.clear_view_scan_records(view);
    assert!(
        engine.publish.modules.iter().any(|module| {
            module.scanned.view == Engine::CARRIED_VIEW_ID && module.object == object
        }),
        "the replay carries under the reserved carrier"
    );
    assert!(
        engine.publish.pinned.summary(object).is_some(),
        "the riding pin stays resolvable while the carrier reports"
    );
    assert!(
        engine.publish.pinned.carried_ids().contains(&object),
        "the riding pin reads as carried coverage while the carrier reports"
    );
    assert_eq!(mo_generation_markers(&engine), 0);
    let mut session = ScriptedSession::with_records([], 0);
    let mut additions = true;
    let mut pending = PendingViewRetirements::new();
    let outcome = engine.replay_pending_conservative(&mut session, &mut additions, &mut pending);
    assert!(outcome.accepted(), "the detach replay commits");
    assert!(
        engine.publish.modules.iter().all(|module| module.object != object),
        "the commit drops the proven-unmapped carrier"
    );
    assert!(
        !engine.publish.plan.is_active(0),
        "the commit retires the detached slot"
    );
    assert!(
        engine.publish.pinned.view_claims(view).is_none(),
        "the replay files no claims under the carried view"
    );
    assert!(
        engine.publish.pinned.summary(object).is_none(),
        "the detach commit reclaims the carrier-only pin"
    );
    assert!(
        !engine.publish.pinned.carried_ids().contains(&object),
        "the reclaimed pin leaves carried coverage"
    );
    MoEntryOutcome {
        committed: true,
        generation_markers: mo_generation_markers(&engine),
    }
}

/// E4 × carried, through the production lowering entry: refuses at the
/// currency check (the D2 guard shape, asserting the outcome bits).
fn mo_entry_e4_carried() -> MoEntryOutcome {
    let (mut engine, _object) = mo_shared_engine();
    let observed = ProcessViewId::for_test(MO_VIEW_FRESH);
    engine
        .view_table.views
        .push(ProcessView::open(observed, std::process::id()).unwrap());
    let lowered = overlay_module(overlay_key(u64::from(MO_VIEW_FRESH)));
    let slots_before = engine.publish.plan.slots.len();
    assert_eq!(mo_generation_markers(&engine), 0);
    engine.apply_knobs.capture_candidates_for_test = true;
    mo_apply_lowered(&mut engine, &lowered, 1003);
    assert!(
        engine
            .publish.modules
            .iter()
            .all(|module| module.scanned.view != observed),
        "the refused lowering commits nothing"
    );
    assert_eq!(
        engine.publish.plan.slots.len(),
        slots_before,
        "the refused lowering leaves the plan untouched"
    );
    let captured = mo_captured_carried_candidate(&engine);
    mo_assert_discarded_candidate_ownership(
        captured,
        &BTreeSet::from([ProcessViewId::for_test(MO_VIEW_L), observed]),
        &BTreeMap::new(),
        "discarded lowering",
    );
    MoEntryOutcome {
        committed: false,
        generation_markers: mo_generation_markers(&engine),
    }
}

/// E4 × healthy, through the production lowering entry: commits.
fn mo_entry_e4_healthy() -> MoEntryOutcome {
    let (mut engine, _object) = mo_shared_engine();
    engine
        .publish.modules
        .retain(|module| module.scanned.view != ProcessViewId::for_test(MO_VIEW_R));
    let observed = ProcessViewId::for_test(MO_VIEW_FRESH);
    engine
        .view_table.views
        .push(ProcessView::open(observed, std::process::id()).unwrap());
    let lowered = overlay_module(overlay_key(u64::from(MO_VIEW_FRESH)));
    assert_eq!(mo_generation_markers(&engine), 0);
    mo_apply_lowered(&mut engine, &lowered, 1003);
    assert!(
        engine
            .publish.modules
            .iter()
            .any(|module| module.scanned.view == observed),
        "the healthy lowering commits"
    );
    MoEntryOutcome {
        committed: true,
        generation_markers: mo_generation_markers(&engine),
    }
}

/// E5 × carried, through the production rescan entry: refuses at the
/// currency check (the D2 guard shape, asserting the outcome bits).
fn mo_entry_e5_carried() -> MoEntryOutcome {
    let mut engine = e07_engine();
    let parts = mo_sole_pin_parts();
    mo_commit_into_e07(
        &mut engine,
        parts.pins,
        vec![parts.module_r, parts.module_b.clone()],
    );
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(MO_VIEW_B), std::process::id()).unwrap());
    let context = e07_loader_context(&mut engine, ProcessViewId::for_test(0));
    let mut session = ScriptedSession::with_records([], 0);
    let mut additions = true;
    let mut pending = PendingViewRetirements::new();
    assert_eq!(mo_generation_markers(&engine), 0);
    engine.apply_knobs.capture_candidates_for_test = true;
    let outcome = e07_rescan(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
    );
    assert!(
        matches!(outcome, DiscoveryRecordOutcome::Applied { .. }),
        "the entry returns normally"
    );
    assert!(
        engine.publish.plan.slots.is_empty(),
        "the refused rescan leaves the empty plan untouched"
    );
    assert_eq!(
        engine.publish.modules.len(),
        2,
        "the refused rescan commits no found modules"
    );
    let captured = mo_captured_carried_candidate(&engine);
    mo_assert_discarded_candidate_ownership(
        captured,
        &BTreeSet::from([ProcessViewId::for_test(0), ProcessViewId::for_test(MO_VIEW_B)]),
        &BTreeMap::new(),
        "discarded rescan",
    );
    // The rowless scanned view keeps its scan pins only: no tables, no
    // targets, and exactly the context's loader pin.
    let loader = engine
        .loader_registry
        .context(context)
        .expect("the rescan context survives")
        .spec
        .loader;
    let scan = captured
        .pinned
        .view_claims(ProcessViewId::for_test(0))
        .expect("the scanned view keeps its scan pins");
    assert!(
        scan.tables.is_empty() && scan.targets.is_empty(),
        "the rowless scanned view files no grant"
    );
    assert_eq!(
        scan.pins,
        vec![loader],
        "the rowless scanned view keeps its loader pin"
    );
    MoEntryOutcome {
        committed: false,
        generation_markers: mo_generation_markers(&engine),
    }
}

/// E5 × healthy, through the production rescan entry: the rescan runs
/// end to end and applies cleanly — no refusal, no spurious commit
/// (this harness stages no found modules, so a healthy rescan has
/// nothing to commit; the scan-attempt counter proves the entry ran).
fn mo_entry_e5_healthy() -> MoEntryOutcome {
    let mut engine = e07_engine();
    let context = e07_loader_context(&mut engine, ProcessViewId::for_test(0));
    let mut session = ScriptedSession::with_records([], 0);
    let mut additions = true;
    let mut pending = PendingViewRetirements::new();
    assert_eq!(mo_generation_markers(&engine), 0);
    assert_eq!(engine.loader.loader_memory_scan_attempts, 0);
    let outcome = e07_rescan(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
    );
    assert!(
        matches!(outcome, DiscoveryRecordOutcome::Applied { .. }),
        "the entry returns normally"
    );
    assert_eq!(
        engine.loader.loader_memory_scan_attempts, 1,
        "the healthy rescan ran its memory scan"
    );
    assert!(
        engine.publish.plan.slots.is_empty() && engine.publish.modules.is_empty(),
        "the clean rescan commits nothing spurious"
    );
    MoEntryOutcome {
        committed: false,
        generation_markers: mo_generation_markers(&engine),
    }
}

/// E6 × carried, through the production staging entry: refuses at the
/// currency check (the D2 guard shape, asserting the outcome bits).
fn mo_entry_e6_carried() -> MoEntryOutcome {
    let (mut engine, _object) = mo_shared_engine();
    engine.learn.learned_unapplied = true;
    let modules_before = engine.publish.modules.clone();
    let plan_before = engine.publish.plan.clone();
    assert_eq!(mo_generation_markers(&engine), 0);
    engine.apply_knobs.capture_candidates_for_test = true;
    let mut session = ScriptedSession::with_records([], 0);
    engine.apply_learned_staging(&mut session);
    assert!(
        engine.learn.learned_unapplied,
        "the refused apply leaves the latch set"
    );
    assert_eq!(
        engine.publish.modules, modules_before,
        "the refused apply commits no modules"
    );
    assert_eq!(
        engine.publish.plan, plan_before,
        "the refused apply leaves the plan untouched"
    );
    let captured = mo_captured_carried_candidate(&engine);
    mo_assert_discarded_candidate_ownership(
        captured,
        &BTreeSet::from([ProcessViewId::for_test(MO_VIEW_L)]),
        &BTreeMap::new(),
        "discarded staging",
    );
    MoEntryOutcome {
        committed: false,
        generation_markers: mo_generation_markers(&engine),
    }
}

/// E6 × healthy, through the production staging entry: commits (the
/// accepted apply clears the latch itself).
fn mo_entry_e6_healthy() -> MoEntryOutcome {
    let (mut engine, _object) = mo_shared_engine();
    engine
        .publish.modules
        .retain(|module| module.scanned.view != ProcessViewId::for_test(MO_VIEW_R));
    engine.learn.learned_unapplied = true;
    assert_eq!(mo_generation_markers(&engine), 0);
    let mut session = ScriptedSession::with_records([], 0);
    engine.apply_learned_staging(&mut session);
    assert!(
        !engine.learn.learned_unapplied,
        "the healthy staging clears the latch"
    );
    MoEntryOutcome {
        committed: true,
        generation_markers: mo_generation_markers(&engine),
    }
}

/// E6 × unset latch: the entry returns early, staging nothing and
/// recording no refusal — the no-attempt control proving the witness
/// distinguishes an attempt from an early return.
fn mo_entry_e6_no_latch() -> MoEntryOutcome {
    let (mut engine, _object) = mo_shared_engine();
    let modules_before = engine.publish.modules.clone();
    let plan_before = engine.publish.plan.clone();
    engine.apply_knobs.capture_candidates_for_test = true;
    let mut session = ScriptedSession::with_records([], 0);
    engine.apply_learned_staging(&mut session);
    assert!(
        engine.apply_knobs.captured_candidates_for_test.is_empty(),
        "no staging work attempts no apply"
    );
    assert!(
        !engine.learn.learned_unapplied,
        "the latch stays unset without staging work"
    );
    assert_eq!(
        engine.publish.modules, modules_before,
        "no staging work commits no modules"
    );
    assert_eq!(
        engine.publish.plan, plan_before,
        "no staging work leaves the plan untouched"
    );
    MoEntryOutcome {
        committed: false,
        generation_markers: mo_generation_markers(&engine),
    }
}

/// R and L sharing one real provider file: the same-open-file shape
/// with kernel-verifiable pins, so the live assessment's
/// `check_unchanged` passes (overlay pins fabricate their metadata and
/// would trip it before the claim block).
struct MoRealSharedPin {
    module_r: ScannedModule,
    module_l: ScannedModule,
    pins: PinnedObjects,
}

fn mo_real_shared_pin_parts() -> (tempfile::TempDir, MoRealSharedPin) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("provider.so");
    std::fs::copy("/usr/bin/true", &path).unwrap();
    let mut pins = PinnedObjects::empty();
    let mut modules = Vec::new();
    for view in [MO_VIEW_R, MO_VIEW_L] {
        let retained = ProcessView::open(ProcessViewId::for_test(view), std::process::id()).unwrap();
        let key = crate::discovery::identity::view_object_key(
            &retained,
            &path,
            &mut CaptureWorkBudget::default(),
        )
        .unwrap();
        let mut scanned = overlay_module(key);
        scanned.view = ProcessViewId::for_test(view);
        scanned.mount_namespace = retained.mount_namespace();
        scanned.path = path.to_str().unwrap().into();
        for table in &mut scanned.tables {
            for entry in &mut table.entries {
                entry.object = key;
                entry.object_path = scanned.path.clone();
            }
        }
        let (view_pins, skipped) = pin_scanned_view_objects(
            &retained,
            std::slice::from_ref(&scanned),
            &mut CaptureWorkBudget::default(),
        )
        .unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        let absorb_skips = pins.absorb(view_pins);
        assert!(absorb_skips.is_empty(), "{absorb_skips:?}");
        modules.push(scanned);
    }
    let module_r = modules[0].clone();
    let module_l = modules[1].clone();
    record_scan_ownership(&mut pins, module_l.view, module_l.key, &module_l.path);
    let object_r = pins
        .id_for_scanned(&module_r, module_r.key, &module_r.path)
        .expect("R's pin resolves");
    let object_l = pins
        .id_for_scanned(&module_l, module_l.key, &module_l.path)
        .expect("L's pin resolves");
    assert_eq!(object_r, object_l, "both views resolve one canonical pin");
    assert!(
        pins.check_unchanged().unwrap_or(false),
        "real pins verify unchanged"
    );
    (
        dir,
        MoRealSharedPin {
            module_r,
            module_l,
            pins,
        },
    )
}

/// A live selection record reaching the claim block: exact-standard
/// request and result over the fixture provider's real mapping. The
/// decoded table itself comes from the scripted session read below
/// (the production seam for live table bytes).
fn mo_entry_selection_record(engine: &Engine, binding: SelectionBindingFact) -> DiscoveryRecord {
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_INTERFACE_RETURN;
    record.pid_tgid = u64::from(engine.view_table.views[0].pid()) << 32;
    record.case_id = DISCOVERY_NAME_EXACT_STANDARD;
    record.interface_index = DISCOVERY_VERSION_V3_0;
    record.name_class = DISCOVERY_NAME_EXACT_STANDARD;
    record.selection_version_class = DISCOVERY_VERSION_V3_0;
    record.table_ptr = selection_provider_address(engine, binding);
    record.binding_id = binding.id;
    record
}

/// Script the session's live table read (the production seam at
/// `process_selection_record_inner`): the provider's real mapping plus
/// a standard (3,0) table, so the record reaches the claim block.
fn mo_entry_script_table_read(
    engine: &Engine,
    session: &mut ScriptedSession,
    binding: SelectionBindingFact,
) {
    let provider = engine.publish.pinned.summary(binding.object).unwrap().key;
    let mapping =
        parse_maps(&std::fs::read(format!("/proc/{}/maps", engine.view_table.views[0].pid())).unwrap())
            .unwrap()
            .into_iter()
            .find(|mapping| ObjectKey::of(mapping) == provider)
            .unwrap();
    session.selection_table_read = Some((
        mapping,
        selection_only_table(
            engine,
            binding,
            0x20,
            &[("C_Initialize", 0x100)],
            Vec::new(),
        ),
    ));
}

/// E7 × carried, through the production selection entry: the claim
/// rebuild rides R, the apply refuses at the currency check, and no
/// claim authorizes.
fn mo_entry_e7_carried() -> MoEntryOutcome {
    let (_fixture, mut engine, mut session, first_binding) = attached_selection_route();
    let (_dir, parts) = mo_real_shared_pin_parts();
    let skips = engine.publish.pinned.absorb(parts.pins);
    assert!(skips.is_empty(), "{skips:?}");
    let bound = mo_bind_and_carry(
        &mut engine.publish.pinned,
        &[parts.module_r, parts.module_l.clone()],
    );
    engine.publish.modules.extend(bound);
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(MO_VIEW_L), std::process::id()).unwrap());
    mo_entry_script_table_read(&engine, &mut session, first_binding);
    let record = mo_entry_selection_record(&engine, first_binding);
    let selection_view = engine.view_table.views[0].id();
    // The selection row's recorded scan layer, snapshotted from the
    // committed pins the entry clones: the row itself carries no
    // tables, so its grant appends only its object pin.
    let selection_scan = mo_scan_layer(&engine.publish.pinned, selection_view);
    let modules_before = engine.publish.modules.clone();
    let slots_before = engine.publish.plan.slots.clone();
    assert_eq!(mo_generation_markers(&engine), 0);
    engine.apply_knobs.capture_candidates_for_test = true;
    let mut additions = true;
    let mut pending = PendingViewRetirements::new();
    // The production selection entry itself (dispatch routes here):
    // driving it directly isolates selection's apply from the
    // dispatch-level lowering, so the witness below is selection's own.
    let outcome = engine
        .process_selection_record_with_session(
            &QueuedDiscoveryRecord {
                record,
                terminal_owner: None,
                terminal_exports: Vec::new(),
            },
            &mut session,
            &mut additions,
            &mut pending,
        )
        .unwrap();
    assert_eq!(
        outcome,
        DiscoveryRecordOutcome::applied(false, true),
        "the refused selection authorizes no claim"
    );
    assert!(
        engine.selection.selection_claims.is_empty(),
        "the refused selection commits no claim"
    );
    assert_eq!(
        engine.publish.modules, modules_before,
        "the refused selection commits no modules"
    );
    assert_eq!(
        engine.publish.plan.slots, slots_before,
        "the refused selection attaches no slots"
    );
    mo_assert_retired_claimless(&engine.publish.pinned, "refused selection");
    assert!(
        engine
            .publish.pinned
            .view_claims(ProcessViewId::for_test(MO_VIEW_L))
            .is_some(),
        "the live co-owner keeps its claims"
    );
    let captured = mo_captured_carried_candidate(&engine);
    mo_assert_discarded_candidate_ownership(
        captured,
        &BTreeSet::from([selection_view, ProcessViewId::for_test(MO_VIEW_L)]),
        &BTreeMap::from([(selection_view, selection_scan)]),
        "discarded selection",
    );
    MoEntryOutcome {
        committed: false,
        generation_markers: mo_generation_markers(&engine),
    }
}

/// E7 × healthy, through the production selection entry: the claim
/// authorizes and commits.
fn mo_entry_e7_healthy() -> MoEntryOutcome {
    let (_fixture, mut engine, mut session, first_binding) = attached_selection_route();
    mo_entry_script_table_read(&engine, &mut session, first_binding);
    let record = mo_entry_selection_record(&engine, first_binding);
    assert_eq!(mo_generation_markers(&engine), 0);
    let mut additions = true;
    let mut pending = PendingViewRetirements::new();
    let outcome = engine
        .process_selection_record_with_session(
            &QueuedDiscoveryRecord {
                record,
                terminal_owner: None,
                terminal_exports: Vec::new(),
            },
            &mut session,
            &mut additions,
            &mut pending,
        )
        .unwrap();
    assert_eq!(
        outcome,
        DiscoveryRecordOutcome::applied(true, true),
        "the healthy selection authorizes its claim"
    );
    let committed = !engine.selection.selection_claims.is_empty();
    assert!(committed, "the healthy selection commits its claim");
    MoEntryOutcome {
        committed,
        generation_markers: mo_generation_markers(&engine),
    }
}

#[test]
fn merge_ownership_entry_outcomes_follow_the_case_table() {
    // One executable case table over production entries × input shapes:
    // every entry commits its healthy input and refuses its
    // carried-riding input at the currency check (D2) — the refusal
    // witnessed by the generation marker, never a silent no-op — except
    // E2's carried-riding replay, which drops the proven-unmapped
    // carrier and commits the detach (no retired numeric view rides, so
    // D2 has nothing to refuse). E5's
    // healthy cell is the empty-scan control (the rescan runs — its
    // memory-scan attempt is witnessed — and honestly commits nothing
    // because the harness stages no found modules); the committing E5
    // positive is `late_provider_loader_rescans_keep_stable_slots`,
    // which rescans a real dlopen'd provider through the same entry.
    // E3/E8/E9 are named, not driven: E3's loader assembly is covered
    // at its build boundary by the E3 custody tests; E8 commits without
    // a generation check (`merge_ownership_e8_release_*` drive the real
    // entry and commit); E9's reconciliation commits in the inventory
    // harness (`merge_ownership_e9_*`).
    let cases = [
        MoEntryCase {
            name: "E1 carried-riding refresh refuses",
            run: mo_entry_e1_carried,
            expect_committed: false,
            expect_markers: 1,
        },
        MoEntryCase {
            name: "E1 removal carry commits",
            run: mo_entry_e1_retirement,
            expect_committed: true,
            expect_markers: 0,
        },
        MoEntryCase {
            name: "E2 unmapped-carrier replay commits the detach",
            run: mo_entry_e2_carried,
            expect_committed: true,
            expect_markers: 0,
        },
        MoEntryCase {
            name: "E2 retirement replay commits",
            run: mo_entry_e2_retirement,
            expect_committed: true,
            expect_markers: 0,
        },
        MoEntryCase {
            name: "E4 carried lowering refuses",
            run: mo_entry_e4_carried,
            expect_committed: false,
            expect_markers: 1,
        },
        MoEntryCase {
            name: "E4 healthy lowering commits",
            run: mo_entry_e4_healthy,
            expect_committed: true,
            expect_markers: 0,
        },
        MoEntryCase {
            name: "E5 carried rescan refuses",
            run: mo_entry_e5_carried,
            expect_committed: false,
            expect_markers: 1,
        },
        MoEntryCase {
            name: "E5 healthy rescan applies cleanly",
            run: mo_entry_e5_healthy,
            expect_committed: false,
            expect_markers: 0,
        },
        MoEntryCase {
            name: "E6 carried staging refuses",
            run: mo_entry_e6_carried,
            expect_committed: false,
            expect_markers: 1,
        },
        MoEntryCase {
            name: "E6 healthy staging commits",
            run: mo_entry_e6_healthy,
            expect_committed: true,
            expect_markers: 0,
        },
        MoEntryCase {
            name: "E6 unset latch stages nothing",
            run: mo_entry_e6_no_latch,
            expect_committed: false,
            expect_markers: 0,
        },
        MoEntryCase {
            name: "E7 carried selection refuses",
            run: mo_entry_e7_carried,
            expect_committed: false,
            expect_markers: 1,
        },
        MoEntryCase {
            name: "E7 healthy selection commits",
            run: mo_entry_e7_healthy,
            expect_committed: true,
            expect_markers: 0,
        },
    ];
    for case in cases {
        let outcome = (case.run)();
        assert_eq!(
            outcome.committed, case.expect_committed,
            "{}: commit bit",
            case.name
        );
        assert_eq!(
            outcome.generation_markers, case.expect_markers,
            "{}: currency-refusal witness",
            case.name
        );
    }
}

fn mo_merge_key() -> ObjectKey {
    ObjectKey {
        device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
        inode: 42,
    }
}

/// One 68-slot 3.2 legacy prefix, the `remapped_legacy_prefix_...` shape:
/// same normalized content at any address, so two rows at distinct
/// addresses are one remapped table.
fn mo_merge_table(key: ObjectKey, path: &str, address: u64, proof: bool) -> ScannedTable {
    let entries = pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .enumerate()
        .map(|(index, field)| ScannedEntry {
            name: field.name,
            object: key,
            object_path: path.into(),
            file_offset: 0x1000 + (index as u64) * 8,
        })
        .collect::<Vec<_>>();
    assert_eq!(entries.len(), 68);
    ScannedTable {
        version: (3, 2),
        walk: "known_prefix",
        entries,
        null_entries: vec![],
        unpinned: vec![],
        address,
        file_offset: Some(0),
        live_return: false,
        manifest_supported: false,
        extension_impossible: proof,
    }
}

fn mo_merge_interface(index: usize, table: Option<usize>) -> ScannedInterface {
    ScannedInterface {
        index,
        name_class: "exact_standard",
        name_lossy: None,
        name_private: None,
        flags: 0,
        table,
    }
}

fn mo_merge_module(
    view: ProcessViewId,
    key: ObjectKey,
    path: &str,
    tables: Vec<ScannedTable>,
    interfaces: Vec<ScannedInterface>,
) -> ScannedModule {
    ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        view,
        mount_namespace: mo_mount_namespace(view.get()),
        key,
        path: path.into(),
        tables_scan_finished: true,
        tables_decode_stopped: false,
        decoder_abi: None,
        exports: vec![],
        tables,
        interfaces,
    }
}
