
/// Midfinal round-2 residual, item 1 (P1 remainder): a declined view must
/// not lose selection-derived slots without an accepted removal. The final
/// inventory rebuild drops selection claims/tables when the retained pin
/// reads stale; their sole-owned endpoints then enter `delta.retire`, and
/// the deferral currency exemption would let that reduced candidate commit.
/// The decline decision must survive into the rebuild, so the deferred tick
/// keeps claims, tables, contexts and slots.
#[test]
fn midfinal_res2_declined_inventory_keeps_selection_derived_slots() {
    let (fixture, mut engine, mut session, binding) = attached_selection_route();
    let pid = engine.view_table.views[0].pid();
    let view = engine.view_table.views[0].id();
    let provider = engine
        .publish.pinned
        .owned_timing_key(binding.object)
        .expect("the binding provider pins a timing key");
    let table = selection_only_table(
        &engine,
        binding,
        0x20,
        &[("C_Initialize", 0x100)],
        Vec::new(),
    );
    let result = SelectionRequest {
        name: SelectionNameClass::ExactStandard,
        version: SelectionVersionClass::V3_0,
        flags: 0,
    };
    let (claims, tables, pending) = engine
        .propose_selection_claim(&binding, provider, &table, &result)
        .expect("the consistent selection claim is proposed");
    let raw_modules: Vec<ScannedModule> = engine
        .publish.modules
        .iter()
        .map(|module| module.scanned.clone())
        .collect();
    // Empty claimless set, preserved exactly: authorize every ridden view.
    let fresh: BTreeSet<ProcessViewId> = raw_modules.iter().map(|module| module.view).collect();
    let candidate = engine
        .live_candidate_with_selection(
            engine.publish.pinned.clone(),
            raw_modules,
            claims,
            tables,
            pending,
            &fresh,
            &BTreeSet::new(),
        )
        .expect("the selection candidate builds");
    assert!(
        engine
            .apply_candidate(&mut session, candidate, &mut true, false, &[])
            .expect("the selection candidate applies")
            .accepted()
    );
    assert_eq!(
        engine.selection.selection_claims.len(),
        1,
        "precondition: the claim is admitted"
    );
    assert_eq!(
        engine
            .publish.plan
            .slots
            .iter()
            .filter(|slot| slot.file_offset == 0x100 && engine.publish.plan.is_active(slot.index))
            .count(),
        1,
        "precondition: the selection target holds one active slot"
    );
    let claims_before = engine.selection.selection_claims.clone();
    let tables_before = engine.selection.selection_tables.clone();
    let contexts_before = engine.loader_registry.ids_for_view(view);
    assert!(
        !contexts_before.is_empty(),
        "precondition: the attached view owns loader contexts"
    );
    let slots_before = engine.publish.plan.active_slot_count();

    engine.view_table.views[0] = crate::process::unprovable_process_view_for_test(view, pid)
        .expect("an unprovable pin over the live child");
    assert!(
        !engine.view_table.views[0].still_the_same(),
        "precondition: the pin reads stale while the child lives"
    );
    // The scan quantum is wall time: a busy machine can use it up, and then
    // the request rightly waits for the next tick.
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    assert!(
        engine.request_refresh(pid, None),
        "the refresh request is accepted"
    );
    apply_ordinary_batch(&mut engine, &mut session, Vec::new())
        .expect("a deferred inventory tick never fails the capture");
    assert!(
        engine.view_table.views.iter().any(|retained| retained.id() == view),
        "the deferred view stays retained"
    );
    assert_eq!(
        engine.selection.selection_claims, claims_before,
        "the deferred view keeps its selection claims without an accepted removal"
    );
    assert_eq!(
        engine.selection.selection_tables, tables_before,
        "the deferred view keeps its selection tables without an accepted removal"
    );
    assert_eq!(
        engine.loader_registry.ids_for_view(view),
        contexts_before,
        "the deferred view keeps its loader contexts"
    );
    assert_eq!(
        engine.publish.plan.active_slot_count(),
        slots_before,
        "the deferred view keeps its slots"
    );
    assert!(
        !engine
            .retire.retirement_intents
            .values()
            .any(|cause| *cause == RetirementCause::GenerationLost),
        "a live generation is never loss: {:?}",
        engine.retire.retirement_intents
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live discovery generation"
                && skip.reason.contains("contradicted or unprovable")),
        "the deferral is marked: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.refresh_queue.is_empty(),
        "the serviced request completes instead of sticking: {:?}",
        engine.refresh_queue
    );
    drop(fixture);
}

/// Midfinal round-2 residual, item 1 positive twin: an accepted removal
/// still retires selection-derived coverage through the same inventory
/// path. A proven exit drops the view, its claims, tables, contexts and
/// slots exactly once.
#[test]
fn midfinal_res2_accepted_removal_retires_selection_derived_slots() {
    let (mut fixture, mut engine, mut session, binding) = attached_selection_route();
    let view = engine.view_table.views[0].id();
    let provider = engine
        .publish.pinned
        .owned_timing_key(binding.object)
        .expect("the binding provider pins a timing key");
    let table = selection_only_table(
        &engine,
        binding,
        0x20,
        &[("C_Initialize", 0x100)],
        Vec::new(),
    );
    let result = SelectionRequest {
        name: SelectionNameClass::ExactStandard,
        version: SelectionVersionClass::V3_0,
        flags: 0,
    };
    let (claims, tables, pending) = engine
        .propose_selection_claim(&binding, provider, &table, &result)
        .expect("the consistent selection claim is proposed");
    let raw_modules: Vec<ScannedModule> = engine
        .publish.modules
        .iter()
        .map(|module| module.scanned.clone())
        .collect();
    // Empty claimless set, preserved exactly: authorize every ridden view.
    let fresh: BTreeSet<ProcessViewId> = raw_modules.iter().map(|module| module.view).collect();
    let candidate = engine
        .live_candidate_with_selection(
            engine.publish.pinned.clone(),
            raw_modules,
            claims,
            tables,
            pending,
            &fresh,
            &BTreeSet::new(),
        )
        .expect("the selection candidate builds");
    assert!(
        engine
            .apply_candidate(&mut session, candidate, &mut true, false, &[])
            .expect("the selection candidate applies")
            .accepted()
    );
    assert_eq!(
        engine.selection.selection_claims.len(),
        1,
        "precondition: the claim is admitted"
    );

    fixture.child.kill().expect("kill the child");
    fixture.child.wait().expect("reap the child");
    assert!(
        !engine.view_table.views[0].still_the_same(),
        "precondition: the reaped child reads stale"
    );
    apply_ordinary_batch(&mut engine, &mut session, Vec::new())
        .expect("a proven exit after selection ends gracefully");
    assert!(
        engine.expected_target_exit(),
        "the exit finalized: {:?}",
        engine.retire.retirement_intents
    );
    assert!(
        engine.view_table.views.iter().all(|retained| retained.id() != view),
        "the exited view is gone"
    );
    assert!(
        engine.selection.selection_claims.is_empty(),
        "the accepted removal retires the selection claims"
    );
    assert!(
        engine.selection.selection_tables.is_empty(),
        "the accepted removal retires the selection tables"
    );
    assert!(
        engine.loader_registry.ids_for_view(view).is_empty(),
        "the exited view released its loader contexts"
    );
    assert_eq!(
        engine.publish.plan.active_slot_count(),
        0,
        "the ended target retired its slots"
    );
    assert!(
        engine.retire.retirement_intents.is_empty(),
        "no retirement stays queued: {:?}",
        engine.retire.retirement_intents
    );
}

/// Midfinal round-2 residual, item 2 (new P2): a declined view must not
/// authorize fresh attachment retries. A previously failed (inactive)
/// endpoint rebuilds as `delta.new`, but the deferral currency exemption
/// must not let it attach without generation revalidation: the retry waits
/// while the retained coverage commits unchanged.
///
/// Round-3 extension (item B): repeated deferral ticks must not leak slot
/// allocations (the allocation count stays stable, not just the active
/// set), and the same engine recovers after withholding — once the
/// generation is proven, the retry attaches with capacity intact.
#[test]
fn midfinal_res2_declined_inventory_withholds_failed_endpoint_retry() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let first = system_scope_build_fixture(dir.path(), "withhold-retry");
    let driver = system_scope_build_driver(dir.path());
    let mut child_a = system_scope_spawn_loaded(&driver, &first);
    let pid_a = child_a.pid();
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &[pid_a]);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let mut engine = Engine::discover(
        &e06_cgroup_args(scope_dir.path(), vec![first.clone()], Some(16)),
        &scope,
        None,
    )
    .expect("cgroup scope discovers the child");
    let id_a = engine
        .view_table.views
        .iter()
        .find(|view| view.pid() == pid_a)
        .expect("the child is admitted")
        .id();
    let module_id = engine
        .plan()
        .modules
        .iter()
        .find(|module| module.path.ends_with("withhold-retry.so"))
        .expect("the plan names the provider")
        .id;
    let retry_key: (crate::discovery::identity::PinnedObjectId, u64) = {
        let slot = engine
            .plan()
            .slots
            .iter()
            .find(|slot| {
                slot.module_ids.as_slice() == [module_id] && engine.publish.plan.is_active(slot.index)
            })
            .expect("the provider holds an active slot");
        (slot.object, slot.file_offset)
    };
    let retry_index = engine
        .plan()
        .slots
        .iter()
        .find(|slot| {
            slot.object == retry_key.0
                && slot.file_offset == retry_key.1
                && engine.publish.plan.is_active(slot.index)
        })
        .expect("the retry target is active")
        .index;
    engine.publish.plan.deactivate(retry_index);
    assert!(
        !engine.publish.plan.is_active(retry_index),
        "precondition: the failed endpoint is inactive"
    );
    let active_before = engine.publish.plan.active_slot_count();
    let alloc_before = engine.publish.plan.slots.len();
    let contexts_before = engine.loader_registry.ids_for_view(id_a);
    let position = engine
        .view_table.views
        .iter()
        .position(|view| view.id() == id_a)
        .expect("the child's retained position");
    engine.view_table.views[position] = crate::process::unprovable_process_view_for_test(id_a, pid_a)
        .expect("an unprovable pin over the live child");
    assert!(
        !engine.view_table.views[position].still_the_same(),
        "precondition: the pin reads stale while the child lives"
    );
    assert!(
        engine.request_refresh(pid_a, None),
        "the refresh request is accepted"
    );

    let mut session = ScriptedSession::with_records([], 0);
    let mut collect: Box<DiscoveryCollector<'_>> = Box::new(Engine::collect_discovery_records);
    let mut tick_now = crate::attach::monotonic_ns;
    let mut run_tick = |engine: &mut Engine, session: &mut ScriptedSession| {
        engine.refresh_inventory(
            session,
            &mut true,
            &mut Vec::new(),
            &mut PendingViewRetirements::new(),
            &mut *collect,
            &mut PauseClosure::new(true),
            &mut tick_now,
        )
    };
    run_tick(&mut engine, &mut session).expect("the deferring tick applies");
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live discovery generation"
                && skip.reason.contains("contradicted or unprovable")),
        "the deferral is marked: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.view_table.views.iter().any(|retained| retained.id() == id_a),
        "the deferred view stays retained"
    );
    assert!(
        engine
            .publish.plan
            .slots
            .iter()
            .filter(|slot| {
                slot.object == retry_key.0
                    && slot.file_offset == retry_key.1
                    && engine.publish.plan.is_active(slot.index)
            })
            .count()
            == 0,
        "the declined view's failed endpoint does not reattach without a proven generation"
    );
    assert_eq!(
        engine.publish.plan.active_slot_count(),
        active_before,
        "the retained coverage commits unchanged"
    );
    assert_eq!(
        engine.publish.plan.slots.len(),
        alloc_before,
        "the withheld retry releases its cell instead of consuming lifetime capacity"
    );
    assert_eq!(
        engine.loader_registry.ids_for_view(id_a),
        contexts_before,
        "the deferred view keeps its loader contexts"
    );
    for tick in 2..=3 {
        assert!(
            engine.request_refresh(pid_a, None),
            "tick {tick}: the refresh request is accepted"
        );
        run_tick(&mut engine, &mut session)
            .unwrap_or_else(|error| panic!("tick {tick}: the deferring tick applies: {error:?}"));
        assert!(
            engine
                .publish.plan
                .slots
                .iter()
                .filter(|slot| {
                    slot.object == retry_key.0
                        && slot.file_offset == retry_key.1
                        && engine.publish.plan.is_active(slot.index)
                })
                .count()
                == 0,
            "tick {tick}: the retry keeps waiting while the generation stays unproven"
        );
        assert_eq!(
            engine.publish.plan.active_slot_count(),
            active_before,
            "tick {tick}: the retained coverage commits unchanged"
        );
        assert_eq!(
            engine.publish.plan.slots.len(),
            alloc_before,
            "tick {tick}: repeated deferral ticks hold the allocation count stable"
        );
    }
    let position = engine
        .view_table.views
        .iter()
        .position(|view| view.id() == id_a)
        .expect("the deferred view's retained position");
    engine.view_table.views[position] =
        ProcessView::open(id_a, pid_a).expect("a proven pin over the live child");
    assert!(
        engine.view_table.views[position].still_the_same(),
        "the healed generation reads current"
    );
    assert!(
        engine.request_refresh(pid_a, None),
        "the recovery refresh request is accepted"
    );
    run_tick(&mut engine, &mut session).expect("the recovery tick applies");
    assert!(
        engine.view_table.views.iter().any(|retained| retained.id() == id_a),
        "the proven view stays retained"
    );
    assert_eq!(
        engine
            .publish.plan
            .slots
            .iter()
            .filter(|slot| {
                slot.object == retry_key.0
                    && slot.file_offset == retry_key.1
                    && engine.publish.plan.is_active(slot.index)
            })
            .count(),
        1,
        "withholding recovers: the proven generation reattaches its failed endpoint"
    );
    assert_eq!(
        engine.publish.plan.slots.len(),
        alloc_before + 1,
        "the recovered retry consumes exactly one cell for one attached endpoint"
    );
    child_a.reap().expect("reap the child");
}

/// Midfinal round-2 residual, item 2 positive twin: the same failed
/// endpoint retries through the same inventory path once its generation is
/// proven. A healthy pin plus a refresh request reattaches the inactive
/// endpoint instead of withholding it.
#[test]
fn midfinal_res2_proven_generation_retries_failed_endpoint() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let first = system_scope_build_fixture(dir.path(), "retry-proven");
    let driver = system_scope_build_driver(dir.path());
    let mut child_a = system_scope_spawn_loaded(&driver, &first);
    let pid_a = child_a.pid();
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &[pid_a]);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let mut engine = Engine::discover(
        &e06_cgroup_args(scope_dir.path(), vec![first.clone()], Some(16)),
        &scope,
        None,
    )
    .expect("cgroup scope discovers the child");
    let id_a = engine
        .view_table.views
        .iter()
        .find(|view| view.pid() == pid_a)
        .expect("the child is admitted")
        .id();
    let module_id = engine
        .plan()
        .modules
        .iter()
        .find(|module| module.path.ends_with("retry-proven.so"))
        .expect("the plan names the provider")
        .id;
    let retry_key: (crate::discovery::identity::PinnedObjectId, u64) = {
        let slot = engine
            .plan()
            .slots
            .iter()
            .find(|slot| {
                slot.module_ids.as_slice() == [module_id] && engine.publish.plan.is_active(slot.index)
            })
            .expect("the provider holds an active slot");
        (slot.object, slot.file_offset)
    };
    let retry_index = engine
        .plan()
        .slots
        .iter()
        .find(|slot| {
            slot.object == retry_key.0
                && slot.file_offset == retry_key.1
                && engine.publish.plan.is_active(slot.index)
        })
        .expect("the retry target is active")
        .index;
    engine.publish.plan.deactivate(retry_index);
    assert!(
        !engine.publish.plan.is_active(retry_index),
        "precondition: the failed endpoint is inactive"
    );
    assert!(
        engine.request_refresh(pid_a, None),
        "the refresh request is accepted"
    );

    let mut session = ScriptedSession::with_records([], 0);
    let mut collect: Box<DiscoveryCollector<'_>> = Box::new(Engine::collect_discovery_records);
    let mut tick_now = crate::attach::monotonic_ns;
    engine
        .refresh_inventory(
            &mut session,
            &mut true,
            &mut Vec::new(),
            &mut PendingViewRetirements::new(),
            &mut *collect,
            &mut PauseClosure::new(true),
            &mut tick_now,
        )
        .expect("the retrying tick applies");
    assert!(
        engine.view_table.views.iter().any(|retained| retained.id() == id_a),
        "the healthy view stays retained"
    );
    assert_eq!(
        engine
            .publish.plan
            .slots
            .iter()
            .filter(|slot| {
                slot.object == retry_key.0
                    && slot.file_offset == retry_key.1
                    && engine.publish.plan.is_active(slot.index)
            })
            .count(),
        1,
        "the proven generation reattaches its failed endpoint through the same path"
    );
    child_a.reap().expect("reap the child");
}

/// Midfinal round-3 residual, item A fixture: one table on the shared
/// provider object (`/provider.so`) with entries at `offsets`, owned by
/// `view`. Both peers describe the SAME provider file; they differ only in
/// which endpoints their tables contain.
fn midfinal_res3_provider_module(view: ProcessViewId, offsets: &[u64]) -> ReconciledModule {
    let key = ObjectKey {
        device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
        inode: 42,
    };
    let object = PinnedObjectId(100);
    ReconciledModule {
        exports: Default::default(),
        getter_present: false,
        witness_fault: false,
        object,
        entry_objects: vec![offsets.iter().map(|_| object).collect()],
        forward_verified: vec![offsets.iter().map(|_| false).collect()],
        scanned: ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view,
            mount_namespace: current_mount_namespace(),
            key,
            path: "/provider.so".into(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: Some(ElfAbi::Lp64),
            exports: vec!["C_GetFunctionList".into()],
            tables: vec![ScannedTable {
                version: (2, 40),
                walk: "full",
                entries: offsets
                    .iter()
                    .map(|offset| ScannedEntry {
                        name: "C_Sign",
                        object: key,
                        object_path: "/provider.so".into(),
                        file_offset: *offset,
                    })
                    .collect(),
                null_entries: vec![],
                unpinned: vec![],
                address: 0x7000,
                file_offset: Some(0),
                live_return: false,
                manifest_supported: false,
                extension_impossible: false,
            }],
            interfaces: vec![],
        },
    }
}

/// Midfinal round-3 residual, item A (Sol re-re-review): the withholding
/// filter must key ownership by contribution to the EXACT endpoint, not by
/// provider object. Declined view A contributes inactive endpoint E; healthy
/// view B scans the same provider but has no table containing E. The planner
/// merges both into one provider module, but B's provider-level scan must
/// not make E eligible: E is withheld for a proven generation while the
/// shared endpoint F stays attached. The withheld cell is released rather
/// than leaked into lifetime slot capacity (item B).
#[test]
fn midfinal_res3_tableless_provider_peer_does_not_authorize_retry() {
    const E_OFF: u64 = 0x10;
    const F_OFF: u64 = 0x20;
    let object = PinnedObjectId(100);
    let view_a = ProcessViewId::for_test(0);
    let view_b = ProcessViewId::for_test(1);
    let module_a = midfinal_res3_provider_module(view_a, &[E_OFF, F_OFF]);
    let module_b = midfinal_res3_provider_module(view_b, &[F_OFF]);
    let mut baseline = plan::build_from_reconciled_modules(&[module_a.clone(), module_b.clone()]);
    assert_eq!(
        baseline.modules.len(),
        1,
        "premise: the planner merges one provider object into one module"
    );
    let retry_index = baseline
        .slots
        .iter()
        .find(|slot| slot.object == object && slot.file_offset == E_OFF)
        .expect("premise: the provider plans endpoint E")
        .index;
    let shared_index = baseline
        .slots
        .iter()
        .find(|slot| slot.object == object && slot.file_offset == F_OFF)
        .expect("premise: the provider plans the shared endpoint F")
        .index;
    baseline.deactivate(retry_index);
    assert!(
        !baseline.is_active(retry_index),
        "premise: the failed endpoint is inactive"
    );
    let alloc_before = baseline.slots.len();
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &[]);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let mut engine = Engine::discover(
        &e06_cgroup_args(scope_dir.path(), vec![], Some(16)),
        &scope,
        None,
    )
    .expect("an empty cgroup still captures");
    engine.publish.plan = baseline;
    let rebuilt = plan::build_from_reconciled_modules(&[module_a.clone(), module_b.clone()]);
    let mut candidate_plan = engine.publish.plan.clone();
    let delta = candidate_plan
        .extend_exact_with_stable_module_ids(rebuilt)
        .expect("the failed endpoint rebuilds");
    assert_eq!(
        delta
            .new
            .iter()
            .map(|slot| (slot.object, slot.file_offset))
            .collect::<Vec<_>>(),
        [(object, E_OFF)],
        "premise: the failed endpoint rebuilds as delta.new"
    );
    let mut candidate = LiveCandidate {
        pinned: PinnedObjects::empty(),
        modules: vec![module_a, module_b],
        plan: candidate_plan,
        delta,
        views: [view_a, view_b].into_iter().collect(),
        corroboration: Vec::new(),
        manifest_fallbacks: Vec::new(),
        selection_claims: BTreeMap::new(),
        selection_tables: BTreeMap::new(),
        selection_admission: None,
        manifest_selection_admissions: Vec::new(),
        manifest_inventory_slots: BTreeMap::new(),
        loader_plan_proof: None,
        exec_preservations: Vec::new(),
        exec_completions: Vec::new(),
        asked_getters: BTreeSet::new(),
        built_by_full_rebuild: false,
        left_out: false,
        modules_unchanged: false,
    };
    let declined: BTreeSet<ProcessViewId> = [view_a].into_iter().collect();
    engine.withhold_declined_retry_targets(&mut candidate, &declined);
    assert!(
        candidate.delta.new.is_empty(),
        "B's provider-level scan must not qualify E: delta.new still holds {:?}",
        candidate
            .delta
            .new
            .iter()
            .map(|slot| (slot.object, slot.file_offset))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        candidate
            .plan
            .slots
            .iter()
            .filter(|slot| {
                slot.object == object
                    && slot.file_offset == E_OFF
                    && candidate.plan.is_active(slot.index)
            })
            .count(),
        0,
        "the declined view's endpoint does not reattach on a tableless peer's scan"
    );
    assert!(
        candidate.plan.is_active(shared_index),
        "the shared endpoint both views contribute stays attached"
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.reason.contains("withheld for a proven generation")),
        "the withhold is marked: {:?}",
        engine.publish.counters.object_skips
    );
    assert_eq!(
        candidate.plan.slots.len(),
        alloc_before,
        "the withheld retry releases its allocated cell instead of consuming lifetime capacity"
    );
}

/// Midfinal round-3 residual, item A positive twin: the same retry attaches
/// when the healthy peer proves the EXACT target. View B's table contains E,
/// so B's contribution qualifies the endpoint and the delta is untouched.
#[test]
fn midfinal_res3_exact_target_contribution_from_healthy_peer_attaches() {
    const E_OFF: u64 = 0x10;
    const F_OFF: u64 = 0x20;
    let object = PinnedObjectId(100);
    let view_a = ProcessViewId::for_test(0);
    let view_b = ProcessViewId::for_test(1);
    let module_a = midfinal_res3_provider_module(view_a, &[E_OFF, F_OFF]);
    let module_b = midfinal_res3_provider_module(view_b, &[E_OFF, F_OFF]);
    let mut baseline = plan::build_from_reconciled_modules(&[module_a.clone(), module_b.clone()]);
    assert_eq!(
        baseline.modules.len(),
        1,
        "premise: the planner merges one provider object into one module"
    );
    let retry_index = baseline
        .slots
        .iter()
        .find(|slot| slot.object == object && slot.file_offset == E_OFF)
        .expect("premise: the provider plans endpoint E")
        .index;
    baseline.deactivate(retry_index);
    assert!(
        !baseline.is_active(retry_index),
        "premise: the failed endpoint is inactive"
    );
    let alloc_before = baseline.slots.len();
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &[]);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let mut engine = Engine::discover(
        &e06_cgroup_args(scope_dir.path(), vec![], Some(16)),
        &scope,
        None,
    )
    .expect("an empty cgroup still captures");
    engine.publish.plan = baseline;
    let rebuilt = plan::build_from_reconciled_modules(&[module_a.clone(), module_b.clone()]);
    let mut candidate_plan = engine.publish.plan.clone();
    let delta = candidate_plan
        .extend_exact_with_stable_module_ids(rebuilt)
        .expect("the failed endpoint rebuilds");
    assert_eq!(
        delta
            .new
            .iter()
            .map(|slot| (slot.object, slot.file_offset))
            .collect::<Vec<_>>(),
        [(object, E_OFF)],
        "premise: the failed endpoint rebuilds as delta.new"
    );
    let mut candidate = LiveCandidate {
        pinned: PinnedObjects::empty(),
        modules: vec![module_a, module_b],
        plan: candidate_plan,
        delta,
        views: [view_a, view_b].into_iter().collect(),
        corroboration: Vec::new(),
        manifest_fallbacks: Vec::new(),
        selection_claims: BTreeMap::new(),
        selection_tables: BTreeMap::new(),
        selection_admission: None,
        manifest_selection_admissions: Vec::new(),
        manifest_inventory_slots: BTreeMap::new(),
        loader_plan_proof: None,
        exec_preservations: Vec::new(),
        exec_completions: Vec::new(),
        asked_getters: BTreeSet::new(),
        built_by_full_rebuild: false,
        left_out: false,
        modules_unchanged: false,
    };
    let declined: BTreeSet<ProcessViewId> = [view_a].into_iter().collect();
    engine.withhold_declined_retry_targets(&mut candidate, &declined);
    assert_eq!(
        candidate
            .delta
            .new
            .iter()
            .map(|slot| (slot.object, slot.file_offset))
            .collect::<Vec<_>>(),
        [(object, E_OFF)],
        "a proven exact-target contribution still attaches"
    );
    assert!(
        !engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.reason.contains("withheld for a proven generation")),
        "no withhold is marked when a healthy peer proves the target: {:?}",
        engine.publish.counters.object_skips
    );
    assert_eq!(
        candidate.plan.slots.len(),
        alloc_before + 1,
        "the proven retry keeps exactly its one reallocated cell"
    );
}

// Collected Finish debt controls below observe original transport identities
// and real lifecycle consequences. These snapshots never feed authority back
// into Engine and never manufacture a terminal batch or retirement ticket.
#[derive(Debug, PartialEq, Eq)]
struct CollectedFinishDebtOriginal {
    kind: u8,
    pid_tgid: u64,
    at: u64,
    case: u8,
    owner: Option<LoaderContextId>,
}

fn collected_finish_terminal_originals(engine: &Engine) -> Vec<CollectedFinishDebtOriginal> {
    engine
        .terminal.terminal_batch
        .as_ref()
        .into_iter()
        .flat_map(|batch| &batch.records)
        .map(|queued| CollectedFinishDebtOriginal {
            kind: queued.record.kind,
            pid_tgid: queued.record.pid_tgid,
            at: queued.record.hook_ts_ns,
            case: queued.record.case_id,
            owner: queued.terminal_owner,
        })
        .collect()
}

fn collected_finish_leader_exit(pid: u32) -> DiscoveryRecord {
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_LEADER_EXIT;
    record.pid_tgid = (u64::from(pid) << 32) | u64::from(pid);
    record.hook_ts_ns = crate::attach::monotonic_ns().unwrap();
    assert!(valid_discovery_record(&record));
    record
}
