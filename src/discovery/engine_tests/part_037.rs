
#[test]
fn counter_policies_create_no_selection_bindings() {
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        let (_fixture, mut engine, mut session) = initial_export_route();
        engine.publish.modules[0].scanned.exports = vec!["C_GetInterface".into()];
        session.capture_policy = Some(CapturePolicy::Counter(mode));
        session.dynamic_attach_reports_added = true;
        let mut additions_allowed = true;
        let mut pending = PendingViewRetirements::new();
        let mut closure = PauseClosure::new(true);

        engine.attach_initial_exports(
            &mut session,
            &mut additions_allowed,
            &mut pending,
            &mut closure,
        );

        assert!(session.dynamic_attach_calls.is_empty(), "{mode:?}");
        assert!(engine.selection.selection_bindings.is_empty(), "{mode:?}");
        assert_eq!(engine.selection.next_selection_binding_id, Some(1));
        assert!(closure.required_complete());
        assert!(!engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject.contains("selection") || skip.reason.contains("selection")
        }));
    }
}

#[test]
fn selection_binding_ids_never_reuse() {
    let mut engine = Engine::empty();
    let context = LoaderContextId::from_case_id(0);

    let ordinary = engine
        .selection_binding_candidate(
            context,
            ProcessViewId::for_test(1),
            PinnedObjectId(2),
            0x10,
            3,
            plan::ModuleId(0),
        )
        .unwrap();
    assert_eq!(ordinary.id, 1);
    engine.selection.selection_bindings.insert(ordinary.id, ordinary);
    engine
        .selection.selection_bindings
        .get_mut(&ordinary.id)
        .unwrap()
        .retired = true;
    assert!(engine.selection.selection_bindings.remove(&ordinary.id).is_some());

    let replacement = engine
        .selection_binding_candidate(
            context,
            ProcessViewId::for_test(1),
            PinnedObjectId(3),
            0x20,
            3,
            plan::ModuleId(0),
        )
        .unwrap();
    assert!(replacement.id > ordinary.id);
    engine
        .selection.selection_bindings
        .insert(replacement.id, replacement);

    engine.selection.next_selection_binding_id = Some(u64::MAX);

    let last = engine
        .selection_binding_candidate(
            context,
            ProcessViewId::for_test(1),
            PinnedObjectId(2),
            0x10,
            3,
            plan::ModuleId(0),
        )
        .unwrap();
    assert_eq!(last.id, u64::MAX);
    engine.selection.selection_bindings.insert(last.id, last);
    assert_eq!(
        engine
            .selection_binding_candidate(
                context,
                ProcessViewId::for_test(1),
                PinnedObjectId(2),
                0x10,
                3,
                plan::ModuleId(0),
            )
            .unwrap()
            .id,
        u64::MAX,
        "the same physical attachment reuses its retained ID"
    );
    assert!(
        engine
            .selection_binding_candidate(
                context,
                ProcessViewId::for_test(1),
                PinnedObjectId(2),
                0x20,
                3,
                plan::ModuleId(0),
            )
            .is_none(),
        "exhaustion refuses rather than wrapping to zero"
    );
    assert_eq!(engine.selection.next_selection_binding_id, None);
}

#[test]
fn selection_binding_start_failure_restores_capture_state() {
    let mut engine = Engine::empty();
    let binding = engine
        .selection_binding_candidate(
            LoaderContextId::from_case_id(0),
            ProcessViewId::for_test(1),
            PinnedObjectId(2),
            0x10,
            3,
            plan::ModuleId(0),
        )
        .unwrap();
    engine.selection.selection_bindings.insert(binding.id, binding);
    let snapshot = engine.begin_start_capture_attempt().unwrap();
    assert!(engine.selection.selection_bindings.is_empty());
    assert_eq!(engine.selection.next_selection_binding_id, Some(1));
    let attempted = engine
        .selection_binding_candidate(
            LoaderContextId::from_case_id(1),
            ProcessViewId::for_test(4),
            PinnedObjectId(5),
            0x20,
            3,
            plan::ModuleId(0),
        )
        .unwrap();
    engine.selection.selection_bindings.insert(attempted.id, attempted);

    let error = engine
        .finish_start_capture_attempt::<()>(snapshot, Err(anyhow!("late start failure")))
        .unwrap_err();

    assert_eq!(error.to_string(), "late start failure");
    assert_eq!(
        engine.selection.selection_bindings,
        [(1, binding)].into_iter().collect()
    );
    assert_eq!(engine.selection.next_selection_binding_id, Some(2));
}

#[test]
fn selection_postcheck_failure_retains_attached_binding() {
    let (_fixture, mut engine, mut session) = initial_export_route();
    engine.publish.modules[0].scanned.exports = vec!["C_GetInterface".into()];
    let view = engine.view_table.views[0].id();
    session.dynamic_attach_reports_added = true;
    session.lose_generation_at_dynamic_attach(engine.view_table.views[0].pid());
    let mut additions_allowed = true;
    let mut pending = PendingViewRetirements::new();
    let mut closure = PauseClosure::new(true);

    engine.attach_initial_exports(
        &mut session,
        &mut additions_allowed,
        &mut pending,
        &mut closure,
    );

    assert_eq!(engine.selection.selection_bindings.len(), 1);
    let binding = *engine.selection.selection_bindings.values().next().unwrap();
    assert!(binding.attached);
    assert_eq!(binding.coverage, SelectionCoverageState::Uncovered);
    assert!(
        session
            .dynamic_attach_calls
            .contains(&DynamicExportIdentity {
                object: binding.object,
                file_offset: binding.file_offset,
                cookie: binding.id,
                abi: binding.abi,
            })
    );
    assert!(!additions_allowed);
    assert!(pending.contains_key(&view));
    assert!(!closure.required_complete());
}

#[test]
fn owned_run_selection_coverage() {
    let (_fixture, mut engine, _session, binding) = attached_selection_route();
    let provider = binding.provider;
    assert_eq!(binding.coverage, SelectionCoverageState::Uncovered);
    assert_eq!(engine.selection_coverage(plan::ModuleId(u32::MAX), &Default::default()), None);
    assert_eq!(
        engine.selection_coverage(provider, &Default::default()),
        Some(SelectionCoverageVerdict::AbsentUncovered)
    );
    engine
        .selection.selection_bindings
        .get_mut(&binding.id)
        .unwrap()
        .observed = true;
    assert_eq!(
        engine.selection_coverage(provider, &Default::default()),
        Some(SelectionCoverageVerdict::Observed)
    );
    engine
        .selection.selection_bindings
        .get_mut(&binding.id)
        .unwrap()
        .observed = false;

    let generation = std::num::NonZeroU64::new(7).unwrap();
    engine.mark_owned_selection_pending(generation);
    assert_eq!(
        engine.selection.selection_bindings[&binding.id].coverage,
        SelectionCoverageState::OwnedPending(generation)
    );
    assert_eq!(
        engine.selection_coverage(provider, &Default::default()),
        Some(SelectionCoverageVerdict::AbsentUncovered)
    );
    engine.open_owned_selection(binding.id);
    assert_eq!(
        engine.selection.selection_bindings[&binding.id].coverage,
        SelectionCoverageState::OwnedOpen(generation)
    );

    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_INTERFACE_RETURN;
    record.pid_tgid = u64::from(engine.view_table.views[0].pid()) << 32;
    record.case_id = DISCOVERY_NAME_EXACT_STANDARD;
    record.interface_index = DISCOVERY_VERSION_V3_0;
    record.return_rv = 7;
    record.binding_id = binding.id;
    assert_eq!(
        engine.process_selection_record(&QueuedDiscoveryRecord {
            record,
            terminal_owner: None,
            terminal_exports: Vec::new(),
        }),
        DiscoveryRecordOutcome::applied(false, true)
    );
    assert!(engine.selection.selection_bindings[&binding.id].observed);
    assert_eq!(
        engine.selection_coverage(provider, &Default::default()),
        Some(SelectionCoverageVerdict::Observed)
    );
    let uncovered = SelectionBindingFact {
        id: binding.id + 1,
        observed: false,
        answers: 0,
        coverage: SelectionCoverageState::Uncovered,
        ..binding
    };
    engine.selection.selection_bindings.insert(uncovered.id, uncovered);
    assert_eq!(
        engine.selection_coverage(provider, &Default::default()),
        Some(SelectionCoverageVerdict::ObservedUncovered)
    );
    engine.selection.selection_bindings.remove(&uncovered.id);

    engine.close_owned_selection(binding.id);
    assert_eq!(
        engine.selection.selection_bindings[&binding.id].coverage,
        SelectionCoverageState::OwnedClosed(generation)
    );

    engine
        .selection.selection_bindings
        .get_mut(&binding.id)
        .unwrap()
        .observed = false;
    engine
        .selection.selection_bindings
        .get_mut(&binding.id)
        .unwrap()
        .coverage = SelectionCoverageState::OwnedOpen(generation);
    engine.finish_owned_selection_coverage(true);
    assert_eq!(
        engine.selection.selection_bindings[&binding.id].coverage,
        SelectionCoverageState::OwnedClosed(generation)
    );
    assert_eq!(
        engine.selection_coverage(provider, &Default::default()),
        Some(SelectionCoverageVerdict::AbsentCovered)
    );

    engine
        .selection.selection_bindings
        .get_mut(&binding.id)
        .unwrap()
        .coverage = SelectionCoverageState::OwnedOpen(generation);
    engine.finish_owned_selection_coverage(false);
    assert_eq!(
        engine.selection.selection_bindings[&binding.id].coverage,
        SelectionCoverageState::Uncovered
    );
    assert_eq!(
        engine.selection_coverage(provider, &Default::default()),
        Some(SelectionCoverageVerdict::AbsentUncovered)
    );
}

#[test]
fn public_selection_coverage_uses_the_private_four_state_reducer() {
    let (_fixture, mut engine, _session, binding) = attached_selection_route();
    let generation = NonZeroU64::new(1).unwrap();
    let cases = [
        (false, SelectionCoverageState::Uncovered, "absent_uncovered"),
        (
            false,
            SelectionCoverageState::OwnedClosed(generation),
            "absent_covered",
        ),
        (
            true,
            SelectionCoverageState::OwnedClosed(generation),
            "observed",
        ),
    ];
    for (observed, coverage, expected) in cases {
        let retained = engine.selection.selection_bindings.get_mut(&binding.id).unwrap();
        retained.observed = observed;
        retained.coverage = coverage;
        let public = engine.interface_selection(&Default::default());
        assert_eq!(public.providers[0].coverage, expected);
    }
    let mut silent = binding;
    silent.id = binding.id + 1;
    silent.observed = false;
    silent.coverage = SelectionCoverageState::Uncovered;
    engine.selection.selection_bindings.insert(silent.id, silent);
    engine
        .selection.selection_bindings
        .get_mut(&binding.id)
        .unwrap()
        .observed = true;
    assert_eq!(
        engine.interface_selection(&Default::default()).providers[0].coverage,
        "observed_uncovered"
    );
}

#[test]
fn selection_ring_loss_invalidates_silent_coverage() {
    let (_fixture, mut engine, mut session, binding) = attached_selection_route();
    let generation = std::num::NonZeroU64::new(9).unwrap();
    engine.mark_owned_selection_pending(generation);
    engine.open_owned_selection(binding.id);
    assert_eq!(
        engine.selection.selection_bindings[&binding.id].coverage,
        SelectionCoverageState::OwnedOpen(generation)
    );

    session.counters.ring_loss = 1;
    engine.update_counter_snapshot(&session).unwrap();
    assert_eq!(
        engine.selection.selection_bindings[&binding.id].coverage,
        SelectionCoverageState::Uncovered
    );
    assert_eq!(
        engine.selection_coverage(binding.provider, &Default::default()),
        Some(SelectionCoverageVerdict::AbsentUncovered)
    );

    engine.mark_owned_selection_pending(generation);
    assert_eq!(
        engine.selection.selection_bindings[&binding.id].coverage,
        SelectionCoverageState::Uncovered,
        "a loss known before prearm cannot mint covered silence"
    );

    engine.publish.counter_snapshot.ring_loss = 0;
    session.counters.ring_loss = 0;
    engine.mark_owned_selection_pending(generation);
    engine.open_owned_selection(binding.id);
    engine.finish_owned_selection_coverage(true);
    assert_eq!(
        engine.selection.selection_bindings[&binding.id].coverage,
        SelectionCoverageState::OwnedClosed(generation)
    );
    session.counters.ring_loss = 1;
    engine.update_counter_snapshot(&session).unwrap();
    assert_eq!(
        engine.selection.selection_bindings[&binding.id].coverage,
        SelectionCoverageState::Uncovered,
        "loss discovered after closure invalidates the historical proof"
    );
}

#[test]
fn selection_abi_refusal_invalidates_silent_coverage() {
    let (_fixture, mut engine, mut session, binding) = attached_selection_route();
    let generation = NonZeroU64::new(10).unwrap();
    engine.mark_owned_selection_pending(generation);
    engine.open_owned_selection(binding.id);

    session.counters.abi_refusals = 1;
    engine.update_counter_snapshot(&session).unwrap();
    assert_eq!(
        engine.selection.selection_bindings[&binding.id].coverage,
        SelectionCoverageState::Uncovered
    );

    engine.mark_owned_selection_pending(generation);
    assert_eq!(
        engine.selection.selection_bindings[&binding.id].coverage,
        SelectionCoverageState::Uncovered,
        "an unsupported target ABI cannot mint covered silence"
    );
}

#[test]
fn selection_counter_regression_invalidates_silent_coverage() {
    let (_fixture, mut engine, mut session, binding) = attached_selection_route();
    let generation = NonZeroU64::new(13).unwrap();
    engine.mark_owned_selection_pending(generation);
    engine.open_owned_selection(binding.id);
    engine.publish.counter_snapshot.loader_hits = 2;
    session.counters.loader_hits = 1;
    session.counters.ring_loss = 1;

    engine.update_counter_snapshot(&session).unwrap();

    assert_eq!(
        engine.selection.selection_bindings[&binding.id].coverage,
        SelectionCoverageState::Uncovered
    );
}

#[test]
fn selection_bindings_isolate_provider_attribution_and_refusal() {
    let (_child, mut engine, modules) = engine_with_one_accepted_provider();
    let mut session = ScriptedSession::default();
    let mut additions_allowed = true;
    engine
        .arm_loader_or_partial(
            0,
            &mut session,
            &mut additions_allowed,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    let context = engine.loader_registry.ids_for_view(engine.view_table.views[0].id())[0];
    let candidate = peer_candidate(&mut engine, &modules);
    assert!(
        engine
            .apply_candidate(&mut session, candidate, &mut additions_allowed, false, &[])
            .unwrap()
            .accepted()
    );
    let first = engine
        .publish.modules
        .iter()
        .find(|module| module.object == engine.publish.plan.modules[0].object)
        .unwrap()
        .object;
    let second = engine
        .publish.modules
        .iter()
        .find(|module| module.object != first)
        .unwrap()
        .object;
    let first_provider = engine.publish.pinned.owned_timing_key(first).unwrap();
    let first_id = engine
        .publish.plan
        .modules
        .iter()
        .find(|module| module.object == first)
        .unwrap()
        .id;
    let second_id = engine
        .publish.plan
        .modules
        .iter()
        .find(|module| module.object == second)
        .unwrap()
        .id;
    let generation = NonZeroU64::new(17).unwrap();
    let interface_hook = engine.inputs.hooks.id("C_GetInterface").unwrap();
    let first_binding = SelectionBindingFact {
        id: 1,
        context,
        view: engine.view_table.views[0].id(),
        object: first,
        file_offset: 0x10,
        hook_id: interface_hook,
        abi: HookAbi::Interface,
        attached: true,
        retired: false,
        provider: first_id,
        observed: false,
        answers: 0,
        coverage: SelectionCoverageState::OwnedOpen(generation),
    };
    let second_binding = SelectionBindingFact {
        id: 2,
        object: second,
        provider: second_id,
        coverage: SelectionCoverageState::OwnedOpen(generation),
        ..first_binding
    };
    engine
        .selection.selection_bindings
        .extend([(1, first_binding), (2, second_binding)]);

    for (binding_id, module) in [(1, first_id), (2, second_id)] {
        let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.kind = DISCOVERY_KIND_INTERFACE_RETURN;
        record.pid_tgid = u64::from(engine.view_table.views[0].pid()) << 32;
        record.case_id = DISCOVERY_NAME_EXACT_STANDARD;
        record.interface_index = DISCOVERY_VERSION_V3_0;
        record.return_rv = 1;
        record.binding_id = binding_id;
        assert_eq!(
            engine.process_selection_record(&QueuedDiscoveryRecord {
                record,
                terminal_owner: None,
                terminal_exports: Vec::new(),
            }),
            DiscoveryRecordOutcome::applied(false, true)
        );
        assert_eq!(
            engine
                .publish.capture_facts
                .history
                .selections
                .last()
                .unwrap()
                .module,
            module
        );
    }

    let table_key = SelectionTableKey {
        view: engine.view_table.views[0].id(),
        provider: first_provider.clone(),
        version: SelectionVersionClass::V3_0,
        flags: 0,
    };
    let claim = SelectionClaim {
        target: plan::AttachKey {
            object: first,
            file_offset: 0x100,
        },
        object_path: String::new(),
    };
    let mut key = SelectionClaimKey {
        binding_id: 1,
        view: table_key.view,
        context: context.get(),
        hook_owner: first,
        provider: first_provider,
        selected_object: first,
        table_file_offset: 0x20,
        version: table_key.version,
        flags: table_key.flags,
        name: "C_Initialize",
        file_offset: 0x100,
    };
    let mut claims: BTreeMap<SelectionClaimKey, SelectionClaim> =
        [(key.clone(), claim.clone())].into_iter().collect();
    key.table_file_offset = 0x28;
    claims.insert(key, claim);
    let table = SelectionTableFact {
        object: first,
        file_offset: 0x20,
        targets: vec![plan::SelectionTableTarget::provider_local(
            first,
            String::new(),
            0x100,
            "C_Initialize",
        )],
    };
    let pending = PendingSelectionAdmission {
        key: table_key.clone(),
        table: table.clone(),
        previous_claims: BTreeMap::new(),
        previous_tables: BTreeMap::new(),
    };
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
            [(table_key, table)].into_iter().collect(),
            pending,
            &fresh,
            &BTreeSet::new(),
        )
        .unwrap();
    assert!(candidate.plan.slots.len() >= engine.publish.plan.slots.len());
    assert_eq!(
        engine.selection.selection_bindings[&1].coverage,
        SelectionCoverageState::Uncovered
    );
    assert_eq!(
        engine.selection.selection_bindings[&2].coverage,
        SelectionCoverageState::OwnedOpen(generation)
    );
}

#[test]
fn interface_list_truncation_preserves_selection_coverage() {
    let (_fixture, mut engine, mut session, binding) = attached_selection_route();
    let generation = NonZeroU64::new(19).unwrap();
    engine.mark_owned_selection_pending(generation);
    engine.open_owned_selection(binding.id);
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN;
    record.pid_tgid = u64::from(engine.view_table.views[0].pid()) << 32;
    record.interface_index = 0;
    record.announced_count = u32::from(DISCOVERY_INTERFACES) + 1;
    let mut additions_allowed = true;
    let mut pending = PendingViewRetirements::new();
    let _ =
        engine.process_export_record(&record, &mut session, &mut additions_allowed, &mut pending);

    assert_eq!(engine.intake.discovery_truncated, 1);
    assert_eq!(
        engine.selection.selection_bindings[&binding.id].coverage,
        SelectionCoverageState::OwnedOpen(generation)
    );
}

#[test]
fn attributed_selection_loss_does_not_poison_another_provider() {
    let (_fixture, mut engine, _session, binding) = attached_selection_route();
    let generation = NonZeroU64::new(11).unwrap();
    engine.mark_owned_selection_pending(generation);
    engine.open_owned_selection(binding.id);
    let unrelated = SelectionBindingFact {
        id: binding.id + 1,
        provider: plan::ModuleId(binding.provider.0 + 1),
        coverage: SelectionCoverageState::OwnedOpen(generation),
        ..binding
    };
    engine.selection.selection_bindings.insert(unrelated.id, unrelated);

    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_INTERFACE_RETURN;
    record.pid_tgid = u64::from(engine.view_table.views[0].pid()) << 32;
    record.case_id = u8::MAX;
    record.binding_id = binding.id;
    assert_eq!(
        engine.process_selection_record(&QueuedDiscoveryRecord {
            record,
            terminal_owner: None,
            terminal_exports: Vec::new(),
        }),
        DiscoveryRecordOutcome::Rejected(RecordRejection::SelectionUnattributed)
    );
    assert_eq!(
        engine.selection.selection_bindings[&binding.id].coverage,
        SelectionCoverageState::Uncovered
    );
    assert_eq!(
        engine.selection.selection_bindings[&unrelated.id].coverage,
        SelectionCoverageState::OwnedOpen(generation)
    );
}

#[test]
fn c_get_interface_selection_never_mutates_inventory() {
    let (_fixture, mut engine, mut session) = initial_export_route();
    session.dynamic_attach_reports_added = true;
    let mut additions_allowed = true;
    let mut pending = PendingViewRetirements::new();
    let mut closure = PauseClosure::new(true);
    engine.attach_initial_exports(
        &mut session,
        &mut additions_allowed,
        &mut pending,
        &mut closure,
    );
    let binding = *engine.selection.selection_bindings.values().next().unwrap();
    let before_plan = engine.publish.plan.clone();
    let before_modules = engine.publish.modules.clone();
    let before_discovery = engine.publish.discovery.clone();
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_INTERFACE_RETURN;
    record.pid_tgid = u64::from(engine.view_table.views[0].pid()) << 32;
    record.case_id = DISCOVERY_NAME_NULL;
    record.return_rv = 1;
    record.binding_id = binding.id;
    assert!(valid_discovery_record(&record));

    let outcome = engine
        .dispatch_discovery_record(
            QueuedDiscoveryRecord {
                record,
                terminal_owner: None,
                terminal_exports: Vec::new(),
            },
            &mut session,
            &mut additions_allowed,
            &mut pending,
            &mut BTreeSet::new(),
            &mut Vec::new(),
        )
        .unwrap();

    assert_eq!(outcome, DiscoveryRecordOutcome::applied(false, true));
    assert_eq!(engine.publish.plan, before_plan);
    assert_eq!(engine.publish.modules, before_modules);
    assert_eq!(engine.publish.discovery, before_discovery);

    engine
        .selection.selection_bindings
        .get_mut(&binding.id)
        .unwrap()
        .retired = true;
    engine.loader_registry.tombstone(binding.context).unwrap();
    let identity = DynamicExportIdentity {
        object: binding.object,
        file_offset: binding.file_offset,
        cookie: binding.id,
        abi: binding.abi,
    };
    assert_eq!(
        engine
            .process_selection_record(&tagged_by_authority(binding.context, &[identity], record,)),
        DiscoveryRecordOutcome::applied(false, true),
        "the exact terminal export snapshot remains historical authority"
    );
    let skips = engine.publish.counters.object_skips.len();
    let ordinary = engine.process_selection_record(&QueuedDiscoveryRecord {
        record,
        terminal_owner: None,
        terminal_exports: Vec::new(),
    });
    assert_eq!(
        ordinary,
        DiscoveryRecordOutcome::Rejected(RecordRejection::SelectionUnattributed),
        "a delayed ordinary record fails closed after retirement"
    );
    assert_eq!(engine.publish.counters.object_skips.len(), skips + 1);
}

#[test]
fn c_get_interface_selection_tuples_are_capture_bounded_and_counted() {
    let (_fixture, mut engine, _session, binding) = attached_selection_route();
    let before_plan = engine.publish.plan.clone();
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_INTERFACE_RETURN;
    record.pid_tgid = u64::from(engine.view_table.views[0].pid()) << 32;
    record.case_id = DISCOVERY_NAME_EXACT_STANDARD;
    record.interface_index = DISCOVERY_VERSION_V3_0;
    record.name_class = DISCOVERY_NAME_EXACT_STANDARD;
    record.selection_version_class = DISCOVERY_VERSION_V3_0;
    record.table_ptr = selection_provider_address(&engine, binding);
    record.binding_id = binding.id;
    let queued = |record| QueuedDiscoveryRecord {
        record,
        terminal_owner: None,
        terminal_exports: Vec::new(),
    };

    for flags in 0..16 {
        record.request_flags = flags;
        assert_eq!(
            engine.process_selection_record(&queued(record)),
            DiscoveryRecordOutcome::applied(false, true)
        );
    }
    assert_eq!(engine.publish.capture_facts.history.selections.len(), 16);
    assert!(engine.publish.capture_facts.history.selections[0].result.is_some());
    assert!(
        engine.publish.capture_facts.history.selections[0]
            .inventory_matches
            .is_empty()
    );
    record.request_flags = 0;
    engine.process_selection_record(&queued(record));
    assert_eq!(engine.publish.capture_facts.history.selections[0].count, 2);
    engine.publish.capture_facts.history.selections[0].count = u64::MAX;
    engine.process_selection_record(&queued(record));
    assert_eq!(engine.publish.capture_facts.history.selections[0].count, u64::MAX);

    record.request_flags = 16;
    engine.process_selection_record(&queued(record));
    assert_eq!(engine.publish.capture_facts.history.selections.len(), 16);
    assert!(engine.publish.capture_facts.history.selection_truncated);
    assert_eq!(
        engine.publish.plan, before_plan,
        "selection tuples never mutate inventory"
    );
    assert!(engine.selection.selection_claims.is_empty());
    assert!(engine.selection.selection_tables.is_empty());
}

#[test]
fn selection_tuple_bound_is_global_across_modules() {
    let mut facts = CaptureFacts::default();
    for index in 0..=MAX_LIVE_SELECTION_TUPLES {
        facts.record_selection(
            LiveSelectionTuple {
                module: plan::ModuleId(index as u32),
                request: SelectionRequest {
                    name: SelectionNameClass::Null,
                    version: SelectionVersionClass::Null,
                    flags: index as u64,
                },
                rv: 1,
                result: None,
                inventory_matches: vec![],
                authority: SelectionAuthority::None,
                count: 1,
            },
            false,
        );
    }
    assert_eq!(facts.history.selections.len(), MAX_LIVE_SELECTION_TUPLES);
    assert!(facts.history.selection_truncated);
}

#[test]
fn task_8d_selection_authority_is_part_of_exact_tuple_identity_and_bound() {
    let tuple = LiveSelectionTuple {
        module: plan::ModuleId(1),
        request: SelectionRequest {
            name: SelectionNameClass::ExactStandard,
            version: SelectionVersionClass::V3_0,
            flags: 0,
        },
        rv: 0,
        result: None,
        inventory_matches: Vec::new(),
        authority: SelectionAuthority::SelectionCountOnly,
        count: 1,
    };
    let mut facts = CaptureFacts::default();
    facts.record_selection(tuple.clone(), false);
    facts.record_selection(
        LiveSelectionTuple {
            authority: SelectionAuthority::None,
            ..tuple.clone()
        },
        false,
    );
    assert_eq!(facts.history.selections.len(), 2);
    assert_eq!(
        facts
            .history
            .selections
            .iter()
            .map(|tuple| (tuple.authority, tuple.count))
            .collect::<Vec<_>>(),
        [
            (SelectionAuthority::SelectionCountOnly, 1),
            (SelectionAuthority::None, 1),
        ]
    );

    let mut bounded = CaptureFacts::default();
    for flags in 0..MAX_LIVE_SELECTION_TUPLES {
        bounded.record_selection(
            LiveSelectionTuple {
                request: SelectionRequest {
                    flags: flags as u64,
                    ..tuple.request
                },
                authority: SelectionAuthority::None,
                ..tuple.clone()
            },
            false,
        );
    }
    assert!(bounded.can_record_selection(&LiveSelectionTuple {
        authority: SelectionAuthority::None,
        ..tuple.clone()
    }));
    assert!(
        !bounded.can_record_selection_claim(&LiveSelectionTuple {
            authority: SelectionAuthority::None,
            ..tuple.clone()
        }),
        "authority-distinct tuple is the seventeenth identity"
    );
    bounded.record_selection(tuple, false);
    assert_eq!(bounded.history.selections.len(), MAX_LIVE_SELECTION_TUPLES);
    assert!(bounded.history.selection_truncated);
}
