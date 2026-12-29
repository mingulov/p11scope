
#[test]
fn terminal_loader_batch_route_seeds_without_dynamic_attach() {
    let (_fixture, mut engine, context, record, mut session) = armed_seed_route(1);
    engine
        .begin_terminal_drain(context, Vec::new(), || Ok::<(), anyhow::Error>(()))
        .unwrap()
        .unwrap();
    engine.retain_terminal_batch([record], true, 0).unwrap();
    let mut collect = Engine::collect_discovery_records;
    let terminal = engine
        .apply_discovery_batch_with(&mut session, Vec::new(), 0, true, true, &mut collect, None)
        .unwrap();

    assert!(terminal.required_complete);
    assert!(engine.loader_registry.context(context).is_none());
    assert!(session.dynamic_attach_calls.is_empty());
    assert_eq!(
        session
            .attached_slots
            .iter()
            .filter(|count| **count > 0)
            .count(),
        1,
        "the terminal replay does not attach a duplicate static seed"
    );
    assert_eq!(
        engine
            .publish.plan
            .slots
            .iter()
            .filter(|slot| engine.publish.plan.is_active(slot.index))
            .count(),
        3
    );
}

#[test]
fn loader_batch_route_seed_target_failure_deactivates_slot() {
    let (_fixture, mut engine, _context, record, mut session) = armed_seed_route(1);
    session.fail_target_slots([0]);

    let outcome = apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();

    assert!(!outcome.required_complete);
    assert!(!engine.publish.plan.is_active(0));
    assert_eq!(engine.publish.plan.slots[0].descriptor_index, 0);
    assert_eq!(engine.publish.plan.slots[0].names, ["C_GetFunctionList"]);
    assert_eq!(engine.publish.plan.entries_seen, 0);
    assert!(engine.publish.plan.surfaces.is_empty());
    assert_eq!(
        session
            .attached_slots
            .iter()
            .filter(|count| **count > 0)
            .count(),
        1
    );
    assert!(session.detached_slots.contains(&1));
}

#[test]
fn failed_detach_blocks_fresh_attachment_in_a_later_loader_batch() {
    let (_fixture, mut engine, context, record, mut session) = armed_seed_route(2);
    let loader_identity = *session
        .dynamic_loader_links
        .first()
        .expect("the loader route owns its initial dynamic link");
    let export_target = (loader_identity.1, loader_identity.2);
    let export_cookie = u64::MAX;
    assert!(
        !session
            .attach_dynamic_export(
                context,
                engine.view_table.views[0].pid(),
                export_target,
                export_cookie,
                HookAbi::FunctionList,
                &engine.publish.pinned,
            )
            .unwrap()
            .0
    );
    let detach_calls_before = session.detached_slot_indices.len();
    session.fail_target_slots([0]);
    session.fail_slot_detaches([false, true]);

    let first = apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
    assert!(!first.required_complete);
    assert_eq!(
        session.detach_failures(),
        ["scripted one-shot slot detach failed"]
    );
    assert!(!engine.publish.plan.is_active(0));
    let first_target = session
        .preflight_targets
        .borrow()
        .iter()
        .flatten()
        .copied()
        .find(|(slot, _, _)| *slot == 0)
        .expect("the first batch proposed slot 0");
    let static_attempts = session
        .attached_slots
        .iter()
        .filter(|count| **count > 0)
        .count();
    assert_eq!(
        static_attempts, 1,
        "the first batch attempted one nonempty static attachment"
    );
    let dynamic_attempts = session.dynamic_attach_calls.len();
    let cleanup_attempts = session.detached_slot_indices.clone();
    assert_eq!(
        cleanup_attempts[detach_calls_before..],
        [Vec::new(), vec![0]],
        "the failed detach was the exact cleanup of failed slot 0"
    );

    let second = apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();

    assert!(!second.required_complete);
    let later_target = session
        .preflight_targets
        .borrow()
        .iter()
        .flatten()
        .copied()
        .find(|(slot, _, _)| *slot == 3)
        .expect("the later batch proposed a fresh slot ID");
    assert_eq!(
        (later_target.1, later_target.2),
        (first_target.1, first_target.2),
        "the later batch rediscovered the same object and offset"
    );
    assert_eq!(
        session
            .attached_slots
            .iter()
            .filter(|count| **count > 0)
            .count(),
        static_attempts,
        "the persistent failed-detach evidence blocks a later static attach"
    );
    assert_eq!(session.dynamic_attach_calls.len(), dynamic_attempts);
    assert_eq!(session.detached_slot_indices, cleanup_attempts);
    assert_eq!(
        session.detach_failures(),
        ["scripted one-shot slot detach failed"]
    );

    session.preflight_targets(&[], &engine.publish.pinned).unwrap();
    session
        .attach_targets(&[], &engine.publish.pinned, &std::collections::BTreeSet::new())
        .unwrap();
    assert_eq!(session.attached_slots.last(), Some(&0));
    assert_eq!(
        session
            .attach_dynamic_export(
                context,
                engine.view_table.views[0].pid(),
                export_target,
                export_cookie,
                HookAbi::FunctionList,
                &engine.publish.pinned,
            )
            .unwrap(),
        (false, None),
        "an existing dynamic export remains a no-op after admission closes"
    );
    assert!(
        !session
            .attach_dynamic_loader(
                loader_identity.0,
                engine.view_table.views[0].pid(),
                loader_identity.1,
                loader_identity.2,
                loader_identity.3,
                &engine.publish.pinned,
            )
            .unwrap(),
        "an existing loader link remains a no-op after admission closes"
    );
    session.detach_slots(&[]).unwrap();
    assert_eq!(session.detached_slot_indices.last(), Some(&Vec::new()));
}

#[test]
fn scripted_dynamic_retirement_removes_only_the_selected_context_ownership() {
    let (_fixture, engine, context, _record, mut session) = armed_seed_route(2);
    let loader_identity = session.dynamic_loader_links[0];
    let export_target = (loader_identity.1, loader_identity.2);
    let export_cookie = u64::MAX;
    let other_context = LoaderContextId::from_case_id(7);

    for owner in [context, other_context] {
        session
            .attach_dynamic_export(
                owner,
                engine.view_table.views[0].pid(),
                export_target,
                export_cookie,
                HookAbi::FunctionList,
                &engine.publish.pinned,
            )
            .unwrap();
        session
            .attach_dynamic_loader(
                owner,
                engine.view_table.views[0].pid(),
                loader_identity.1,
                loader_identity.2,
                loader_identity.3,
                &engine.publish.pinned,
            )
            .unwrap();
    }
    let export_attempts = session.dynamic_attach_calls.len();
    let loader_attempts = session.dynamic_loader_attach_calls;

    assert!(!session.detach_dynamic_context(context).1);
    assert_eq!(
        session
            .attach_dynamic_export(
                other_context,
                engine.view_table.views[0].pid(),
                export_target,
                export_cookie,
                HookAbi::FunctionList,
                &engine.publish.pinned,
            )
            .unwrap(),
        (false, None),
        "another context retains its valid export-link no-op"
    );
    assert!(
        !session
            .attach_dynamic_loader(
                other_context,
                engine.view_table.views[0].pid(),
                loader_identity.1,
                loader_identity.2,
                loader_identity.3,
                &engine.publish.pinned,
            )
            .unwrap(),
        "another context retains its valid loader-link no-op"
    );
    assert_eq!(session.dynamic_attach_calls.len(), export_attempts);
    assert_eq!(session.dynamic_loader_attach_calls, loader_attempts);

    session
        .attach_dynamic_export(
            context,
            engine.view_table.views[0].pid(),
            export_target,
            export_cookie,
            HookAbi::FunctionList,
            &engine.publish.pinned,
        )
        .unwrap();
    session
        .attach_dynamic_loader(
            context,
            engine.view_table.views[0].pid(),
            loader_identity.1,
            loader_identity.2,
            loader_identity.3,
            &engine.publish.pinned,
        )
        .unwrap();
    assert_eq!(session.dynamic_attach_calls.len(), export_attempts + 1);
    assert_eq!(session.dynamic_loader_attach_calls, loader_attempts + 1);
}

#[test]
fn scripted_failed_dynamic_retirement_refuses_retired_identity_but_keeps_other_context() {
    let (_fixture, engine, context, _record, mut session) = armed_seed_route(2);
    let loader_identity = session.dynamic_loader_links[0];
    let export_target = (loader_identity.1, loader_identity.2);
    let export_cookie = u64::MAX;
    let other_context = LoaderContextId::from_case_id(7);

    for owner in [context, other_context] {
        session
            .attach_dynamic_export(
                owner,
                engine.view_table.views[0].pid(),
                export_target,
                export_cookie,
                HookAbi::FunctionList,
                &engine.publish.pinned,
            )
            .unwrap();
        session
            .attach_dynamic_loader(
                owner,
                engine.view_table.views[0].pid(),
                loader_identity.1,
                loader_identity.2,
                loader_identity.3,
                &engine.publish.pinned,
            )
            .unwrap();
    }
    let export_attempts = session.dynamic_attach_calls.len();
    let loader_attempts = session.dynamic_loader_attach_calls;
    session.detach_failed = true;

    assert!(session.detach_dynamic_context(context).1);
    assert_eq!(
        session
            .attach_dynamic_export(
                context,
                engine.view_table.views[0].pid(),
                export_target,
                export_cookie,
                HookAbi::FunctionList,
                &engine.publish.pinned,
            )
            .unwrap_err()
            .to_string(),
        "new producer attachment is refused after a detach bookkeeping failure; start a new session"
    );
    match session
        .attach_dynamic_loader(
            context,
            engine.view_table.views[0].pid(),
            loader_identity.1,
            loader_identity.2,
            loader_identity.3,
            &engine.publish.pinned,
        )
        .unwrap_err()
    {
        DynamicLoaderAttachFailure::Registry(error) => assert_eq!(
            error.to_string(),
            "new producer attachment is refused after a detach bookkeeping failure; start a new session"
        ),
        error => panic!("retired loader identity had the wrong refusal cause: {error}"),
    }
    assert_eq!(
        session
            .attach_dynamic_export(
                other_context,
                engine.view_table.views[0].pid(),
                export_target,
                export_cookie,
                HookAbi::FunctionList,
                &engine.publish.pinned,
            )
            .unwrap(),
        (false, None)
    );
    assert!(
        !session
            .attach_dynamic_loader(
                other_context,
                engine.view_table.views[0].pid(),
                loader_identity.1,
                loader_identity.2,
                loader_identity.3,
                &engine.publish.pinned,
            )
            .unwrap()
    );
    assert_eq!(session.dynamic_attach_calls.len(), export_attempts);
    assert_eq!(session.dynamic_loader_attach_calls, loader_attempts);
}

#[test]
fn exact_pinned_executable_export_collects_one_count_only_seed() {
    let (_fixture, view, module, pins) = loaded_seed_provider();
    let mut engine = Engine::empty();
    let candidate = engine
        .live_candidate(pins, vec![module.clone()], Vec::new())
        .unwrap();
    let object = candidate
        .pinned
        .id_for_scanned(&module, module.key, &module.path)
        .unwrap();
    let collected = engine.collect_dynamic_export_work(
        LoaderContextId::from_case_id(0),
        std::slice::from_ref(&module),
        &candidate.pinned,
        &ScriptedSession::default(),
        false,
        &[],
    );

    assert!(collected.required_seed_complete);
    assert_eq!(collected.count_only_seeds.len(), 1);
    assert_eq!(collected.count_only_seeds[0].object, object);
    assert_eq!(collected.count_only_seeds[0].object_path, module.path);
    assert_eq!(collected.dynamic.len(), 1);
    assert_eq!(collected.dynamic[0].object, object);
    let cookie = collected.dynamic[0].cookie;
    assert_eq!(cookie >> 32, u64::from(object.0));
    assert_eq!((cookie >> 24) as u8, 0);
    assert_eq!(
        cookie as u32 & 0x00ff_ffff,
        engine.inputs.hooks.id("C_GetFunctionList").unwrap()
    );
    let other_context = engine.collect_dynamic_export_work(
        LoaderContextId::from_case_id(1),
        std::slice::from_ref(&module),
        &candidate.pinned,
        &ScriptedSession::default(),
        false,
        &[],
    );
    assert_eq!((other_context.dynamic[0].cookie >> 24) as u8, 1);
    assert_ne!(other_context.dynamic[0].cookie, cookie);
    assert!(
        candidate
            .plan
            .modules
            .iter()
            .any(|summary| summary.object == object)
    );
    assert_eq!(view.id(), module.view);
}

#[test]
fn overflowing_export_cookie_id_refuses_dynamic_work_with_partial_evidence() {
    let (_fixture, _view, module, pins) = loaded_seed_provider();
    let mut engine = Engine::empty();
    engine.inputs.hooks = HookRegistry::with_overflowing_export_cookie_id();
    assert_eq!(engine.inputs.hooks.id("C_GetFunctionList"), Some(0x0100_0000));
    let candidate = engine
        .live_candidate(pins, vec![module.clone()], Vec::new())
        .unwrap();
    let object = candidate
        .pinned
        .id_for_scanned(&module, module.key, &module.path)
        .unwrap();
    let overflow_subject = "live export hook";
    let overflow_reason = "an export hook identity did not fit the checked attachment cookie";
    assert!(
        !engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| { skip.subject == overflow_subject && skip.reason == overflow_reason })
    );

    let collected = engine.collect_dynamic_export_work(
        LoaderContextId::from_case_id(0),
        std::slice::from_ref(&module),
        &candidate.pinned,
        &ScriptedSession::default(),
        false,
        &[],
    );

    assert!(collected.dynamic.is_empty());
    assert!(!collected.required_seed_complete);
    assert_eq!(collected.count_only_seeds.len(), 1);
    assert_eq!(collected.count_only_seeds[0].object, object);
    assert_eq!(collected.count_only_seeds[0].object_path, module.path);
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| { skip.subject == overflow_subject && skip.reason == overflow_reason })
    );
}

#[test]
fn seed_for_unadmitted_closure_skips_the_owner_check() {
    // A proxy closure array awaiting publication is deliberately
    // unadmitted (0 published tables): its C_GetFunctionList seed can
    // hook nothing, and the closure gap already discloses the
    // non-coverage. The seed must skip benignly instead of failing the
    // batch (which would kill pause protection for the whole capture).
    let mut closure = p11kit_like_64_table_module();
    closure.interfaces.clear();
    let mut engine = Engine::empty();
    let mut seed_pins = overlay_pins(&[(closure.key, OVERLAY_SHA, 1)]);
    own_all_raws(&mut seed_pins);
    engine.publish.pinned = seed_pins;
    let (modules, skipped) =
        bind_scanned_modules(std::slice::from_ref(&closure), &mut engine.publish.pinned);
    assert!(skipped.is_empty(), "{skipped:?}");
    let mut counters = DiscoveryCounters::default();
    let plan = build_current_plan(
        &modules,
        &[],
        &[],
        &engine.publish.pinned,
        &mut counters,
        &KnownModules::new(),
        &BTreeSet::new(),
        0,
        0,
        false,
        plan::AdmissionScope::Named,
        false,
        p11scope_ebpf_common::MAX_SLOTS,
    )
    .expect("a named capture beside an unpublished closure alone starts");
    assert!(plan.slots.is_empty(), "the closure takes no slot");
    assert_eq!(plan.modules_skipped.len(), 1, "{:?}", plan.modules_skipped);
    assert!(
        plan::is_closure_awaiting_publication(&plan.modules_skipped[0].reason),
        "the skip names the awaiting closure: {}",
        plan.modules_skipped[0].reason
    );
    let seed = CountOnlySeedWork {
        name: "C_GetFunctionList",
        object: modules[0].object,
        object_path: closure.path.clone(),
        file_offset: 60384,
    };
    assert!(
        seed_object_is_unadmitted_closure(&plan, &seed),
        "the closure seed skips benignly"
    );
}

#[test]
fn seed_for_admitted_provider_keeps_the_owner_check() {
    // The downgrade applies only to deliberately unadmitted objects:
    // a seed for an admitted provider module keeps the exact owner
    // requirement.
    let mut closure = p11kit_like_64_table_module();
    closure.interfaces.clear();
    let mut provider = overlay_module(overlay_key(58));
    provider.tables[0].entries = overlay_entries(&provider, first_offsets(68));
    let mut engine = Engine::empty();
    let mut candidate_pins = overlay_pins(&[(closure.key, OVERLAY_SHA, 1)]);
    let mut provider_pins = overlay_pins(&[(provider.key, "c3a91d07", 1)]);
    own_all_raws(&mut candidate_pins);
    own_all_raws(&mut provider_pins);
    let skipped = candidate_pins.absorb(provider_pins);
    let candidate = engine
        .live_candidate(
            candidate_pins,
            vec![closure.clone(), provider.clone()],
            skipped,
        )
        .expect("the provider beside the closure rebuilds");
    let provider_object = candidate
        .pinned
        .id_for_scanned(&provider, provider.key, &provider.path)
        .expect("the provider is pinned");
    assert!(
        candidate
            .plan
            .modules
            .iter()
            .any(|summary| summary.object == provider_object),
        "the provider is admitted"
    );
    let seed = CountOnlySeedWork {
        name: "C_GetFunctionList",
        object: provider_object,
        object_path: provider.path.clone(),
        file_offset: 60384,
    };
    assert!(
        !seed_object_is_unadmitted_closure(&candidate.plan, &seed),
        "an admitted provider seed keeps the owner check"
    );
}

#[test]
fn seed_for_unknown_or_refused_object_keeps_the_owner_check() {
    // Unknown objects and non-closure refusals (capacity, safety)
    // still fail: only the awaiting-publication closure downgrades.
    let mut closure = p11kit_like_64_table_module();
    closure.interfaces.clear();
    let mut engine = Engine::empty();
    let mut seed_pins = overlay_pins(&[(closure.key, OVERLAY_SHA, 1)]);
    own_all_raws(&mut seed_pins);
    engine.publish.pinned = seed_pins;
    let (modules, skipped) =
        bind_scanned_modules(std::slice::from_ref(&closure), &mut engine.publish.pinned);
    assert!(skipped.is_empty(), "{skipped:?}");
    let mut counters = DiscoveryCounters::default();
    let mut plan = build_current_plan(
        &modules,
        &[],
        &[],
        &engine.publish.pinned,
        &mut counters,
        &KnownModules::new(),
        &BTreeSet::new(),
        0,
        0,
        false,
        plan::AdmissionScope::Named,
        false,
        p11scope_ebpf_common::MAX_SLOTS,
    )
    .expect("a named capture beside an unpublished closure alone starts");
    let unknown = CountOnlySeedWork {
        name: "C_GetFunctionList",
        object: modules[0].object,
        object_path: "/opt/unknown-provider.so".to_string(),
        file_offset: 60384,
    };
    assert!(
        !seed_object_is_unadmitted_closure(&plan, &unknown),
        "an unknown object keeps the owner check"
    );
    plan.modules_skipped.push(crate::discovery::scan::Skipped {
        subject: "/opt/capped-provider.so".to_string(),
        reason: "module needs 5 more; only 3 attach slots are available".to_string(),
    });
    let refused = CountOnlySeedWork {
        name: "C_GetFunctionList",
        object: modules[0].object,
        object_path: "/opt/capped-provider.so".to_string(),
        file_offset: 60384,
    };
    assert!(
        !seed_object_is_unadmitted_closure(&plan, &refused),
        "a non-closure refusal keeps the owner check"
    );
}

/// A seed-loop candidate around a hand-built plan: seed placement
/// reads only the plan and the delta, so the remaining candidate
/// state stays empty.
fn seed_loop_candidate(plan: plan::AttachPlan, pinned: PinnedObjects) -> LiveCandidate {
    LiveCandidate {
        pinned,
        modules: Vec::new(),
        plan,
        delta: plan::AttachDelta {
            new: Vec::new(),
            replace: Vec::new(),
            retire: Vec::new(),
        },
        views: BTreeSet::new(),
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
    }
}

#[test]
fn seed_loop_skips_an_unadmitted_closure_seed_benignly() {
    // Loop-level twin of `seed_for_unadmitted_closure_skips_the_owner_check`:
    // the unadmitted-closure seed goes through the real seed loop, not just
    // the predicate, so removing the skip from the loop fails this test.
    let mut closure = p11kit_like_64_table_module();
    closure.interfaces.clear();
    let mut engine = Engine::empty();
    let mut seed_pins = overlay_pins(&[(closure.key, OVERLAY_SHA, 1)]);
    own_all_raws(&mut seed_pins);
    engine.publish.pinned = seed_pins;
    let (modules, skipped) =
        bind_scanned_modules(std::slice::from_ref(&closure), &mut engine.publish.pinned);
    assert!(skipped.is_empty(), "{skipped:?}");
    let mut counters = DiscoveryCounters::default();
    let plan = build_current_plan(
        &modules,
        &[],
        &[],
        &engine.publish.pinned,
        &mut counters,
        &KnownModules::new(),
        &BTreeSet::new(),
        0,
        0,
        false,
        plan::AdmissionScope::Named,
        false,
        p11scope_ebpf_common::MAX_SLOTS,
    )
    .expect("a named capture beside an unpublished closure alone starts");
    let seed = CountOnlySeedWork {
        name: "C_GetFunctionList",
        object: modules[0].object,
        object_path: closure.path.clone(),
        file_offset: 60384,
    };
    let mut candidate = seed_loop_candidate(plan, engine.publish.pinned);
    let mut loop_engine = Engine::empty();
    let complete = loop_engine.place_count_only_seeds(&mut candidate, &[seed], true);
    assert!(complete, "the closure seed leaves the batch complete");
    assert!(
        candidate.delta.new.is_empty(),
        "the closure seed takes no slot"
    );
    assert!(
        loop_engine.publish.counters.object_skips.is_empty(),
        "the closure seed marks no partial: {:?}",
        loop_engine.publish.counters.object_skips
    );
}

#[test]
fn seed_loop_still_fails_a_non_closure_seed_without_an_owner() {
    // Twin: a seed no closure skip covers still fails the batch loudly
    // through the same loop, with the owner partial recorded. The seed
    // names a genuinely unknown object: the terminal rule decides by
    // object identity, so the closure's own object would place terminal
    // whatever path it carries.
    let mut closure = p11kit_like_64_table_module();
    closure.interfaces.clear();
    let mut engine = Engine::empty();
    let mut seed_pins = overlay_pins(&[(closure.key, OVERLAY_SHA, 1)]);
    own_all_raws(&mut seed_pins);
    engine.publish.pinned = seed_pins;
    let (modules, skipped) =
        bind_scanned_modules(std::slice::from_ref(&closure), &mut engine.publish.pinned);
    assert!(skipped.is_empty(), "{skipped:?}");
    let mut counters = DiscoveryCounters::default();
    let plan = build_current_plan(
        &modules,
        &[],
        &[],
        &engine.publish.pinned,
        &mut counters,
        &KnownModules::new(),
        &BTreeSet::new(),
        0,
        0,
        false,
        plan::AdmissionScope::Named,
        false,
        p11scope_ebpf_common::MAX_SLOTS,
    )
    .expect("a named capture beside an unpublished closure alone starts");
    let seed = CountOnlySeedWork {
        name: "C_GetFunctionList",
        object: PinnedObjectId(u32::MAX),
        object_path: "/opt/unknown-provider.so".to_string(),
        file_offset: 60384,
    };
    let mut candidate = seed_loop_candidate(plan, engine.publish.pinned);
    let mut loop_engine = Engine::empty();
    let complete = loop_engine.place_count_only_seeds(&mut candidate, &[seed], true);
    assert!(
        !complete,
        "a non-closure seed without an owner fails the batch"
    );
    assert!(
        candidate.delta.new.is_empty(),
        "the failed seed takes no slot"
    );
    assert_eq!(loop_engine.publish.counters.object_skips.len(), 1);
    let skipped = &loop_engine.publish.counters.object_skips[0];
    assert_eq!(skipped.subject, "live export hook");
    assert!(
        skipped
            .reason
            .contains("had no unique candidate module owner"),
        "unexpected partial: {skipped:?}"
    );
}

#[test]
fn expired_deadline_names_live_export_snapshot_refusal() {
    let (_fixture, _view, module, pins) = loaded_seed_provider();
    let mut engine = Engine::empty();
    let candidate = engine
        .live_candidate(pins, vec![module.clone()], Vec::new())
        .unwrap();
    engine.budget.set_deadline(Some(0));
    let collected = engine.collect_dynamic_export_work(
        LoaderContextId::from_case_id(0),
        std::slice::from_ref(&module),
        &candidate.pinned,
        &ScriptedSession::default(),
        false,
        &[],
    );

    assert!(!collected.required_seed_complete);
    assert!(collected.count_only_seeds.is_empty());
    assert!(collected.dynamic.is_empty());
    assert_eq!(engine.budget.attempted_io_bytes(), 0);
    assert!(engine.publish.counters.object_skips.iter().any(|skip| {
        skip.subject == "live export hook" && skip.reason.contains(SCAN_DEADLINE_REASON)
    }));
}

#[test]
fn absent_pinned_export_marks_seed_incomplete_without_allocating_a_slot() {
    let (mut modules, pins) = pinned_owned_fixture();
    let mut module = modules.pop().unwrap();
    module.exports = vec!["C_GetFunctionList".into()];
    let mut engine = Engine::empty();
    let candidate = engine
        .live_candidate(pins, vec![module.clone()], Vec::new())
        .unwrap();
    let collected = engine.collect_dynamic_export_work(
        LoaderContextId::from_case_id(0),
        std::slice::from_ref(&module),
        &candidate.pinned,
        &ScriptedSession::default(),
        false,
        &[],
    );

    assert!(!collected.required_seed_complete);
    assert!(collected.count_only_seeds.is_empty());
    assert!(collected.dynamic.is_empty());
    assert!(engine.publish.counters.object_skips.iter().any(|skip| {
        skip.subject == "live export hook"
            && !skip.reason.contains(&module.path)
            && !skip.reason.contains("offset")
    }));
}

#[test]
fn static_seed_attach_failure_detaches_and_deactivates_seed_slot() {
    let (_fixture, view, module, pins) = loaded_seed_provider();
    let mut engine = Engine::empty();
    engine.view_table.views.push(view);
    let mut candidate = engine
        .live_candidate(pins, vec![module.clone()], Vec::new())
        .unwrap();
    let object = candidate
        .pinned
        .id_for_scanned(&module, module.key, &module.path)
        .unwrap();
    let collected = engine.collect_dynamic_export_work(
        LoaderContextId::from_case_id(0),
        std::slice::from_ref(&module),
        &candidate.pinned,
        &ScriptedSession::default(),
        false,
        &[],
    );
    let seed = &collected.count_only_seeds[0];
    let owner = candidate
        .plan
        .modules
        .iter()
        .find(|summary| summary.object == object)
        .unwrap()
        .id;
    let slot = candidate
        .plan
        .add_provisional_getter(plan::ProvisionalGetter {
            name: "C_GetFunctionList",
            module: owner,
            object: seed.object,
            object_path: seed.object_path.clone(),
            file_offset: seed.file_offset,
        })
        .unwrap()
        .unwrap();
    candidate.delta.new.push(slot.clone());

    let mut session = ScriptedSession::default();
    session.fail_target_slots([slot.index]);
    let mut additions_allowed = true;
    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut additions_allowed, false, &[])
        .unwrap();

    assert!(!outcome.required_complete());
    assert_eq!(session.attached_slots, [1]);
    assert_eq!(session.detached_slots, [0, 1]);
    assert!(!engine.publish.plan.is_active(slot.index));
    assert_eq!(engine.publish.plan.slots[slot.index as usize].descriptor_index, 0);
    assert_eq!(
        engine.publish.plan.slots[slot.index as usize].names,
        ["C_GetFunctionList"]
    );
    assert_eq!(engine.publish.plan.entries_seen, 0);
    assert!(engine.publish.plan.surfaces.is_empty());
}

/// The bytes of the library, and the same ones with `C_GetFunctionList` at the
/// address of `C_GetInterfaceList`.
fn library_with_moved_symbol(path: &str) -> (Vec<u8>, Vec<u8>) {
    use object::{Object as _, ObjectSymbol as _};
    let right = std::fs::read(path).unwrap();
    let address = |name: &str| {
        let library = object::File::parse(&*right).unwrap();
        let symbol = library.dynamic_symbols().find(|symbol| symbol.name() == Ok(name));
        symbol.unwrap().address().to_le_bytes()
    };
    let (from, to) = (address("C_GetFunctionList"), address("C_GetInterfaceList"));
    let mut moved = right.clone();
    let words = moved.as_chunks_mut::<8>().0.iter_mut();
    words.filter(|word| **word == from).for_each(|word| *word = to);
    assert_ne!(right, moved);
    (right, moved)
}

/// Writes into the file as it is, so that its programs and p11scope still have
/// the same one open.
fn overwrite_in_place(path: &str, bytes: &[u8]) {
    use std::os::unix::fs::FileExt as _;
    // A change in the same tick of the kernel's clock would not show.
    std::thread::sleep(std::time::Duration::from_millis(20));
    let file = std::fs::File::options().write(true).open(path).unwrap();
    file.write_all_at(bytes, 0).unwrap();
}

/// Other bytes that stood in the library only while its symbols were read must
/// not place a hook: the check before the attachment finds the right ones again.
#[test]
fn a_library_overwritten_while_its_symbols_are_read_gets_no_wrong_hook() {
    use crate::discovery::scan::{ReadMoment, hook_elf_reads_for_test};
    let (_fixture, _view, module, pins) = loaded_seed_provider();
    let mut engine = Engine::empty();
    let candidate = engine
        .live_candidate(pins, vec![module.clone()], Vec::new())
        .unwrap();
    let (right, moved) = library_with_moved_symbol(&module.path);
    let offset = ElfSnapshot::read(&std::fs::File::open(&module.path).unwrap())
        .unwrap()
        .defined_symbol("C_GetFunctionList")
        .unwrap()
        .unwrap()
        .file_offset;
    let path = module.path.clone();
    let mut reads = 0;
    hook_elf_reads_for_test(Some(Box::new(move |moment| {
        reads += 1;
        match (reads, moment) {
            (1, ReadMoment::Before) => overwrite_in_place(&path, &moved),
            (2, ReadMoment::After) => overwrite_in_place(&path, &right),
            _ => {}
        }
    })));
    let collected = engine.collect_dynamic_export_work(
        LoaderContextId::from_case_id(0),
        std::slice::from_ref(&module),
        &candidate.pinned,
        &ScriptedSession::default(),
        false,
        &[],
    );
    hook_elf_reads_for_test(None);

    assert_eq!(candidate.pinned.check_unchanged_soon(), Ok(true));
    assert_eq!(collected.dynamic[0].file_offset, offset);
    assert_eq!(collected.count_only_seeds[0].file_offset, offset);
}

/// A library that never holds still is named and read again in the next pass.
#[test]
fn a_library_that_changes_at_every_read_is_named_and_asked_for_again() {
    use crate::discovery::scan::{ReadMoment, hook_elf_reads_for_test};
    let (_fixture, view, module, pins) = loaded_seed_provider();
    let pid = view.pid();
    let mut engine = Engine::empty();
    let candidate = engine
        .live_candidate(pins, vec![module.clone()], Vec::new())
        .unwrap();
    engine.view_table.views.push(view);
    let (right, moved) = library_with_moved_symbol(&module.path);
    let path = module.path.clone();
    hook_elf_reads_for_test(Some(Box::new(move |moment| {
        let bytes = match moment {
            ReadMoment::Before => &moved,
            ReadMoment::After => &right,
        };
        overwrite_in_place(&path, bytes);
    })));
    let collected = engine.collect_dynamic_export_work(
        LoaderContextId::from_case_id(0),
        std::slice::from_ref(&module),
        &candidate.pinned,
        &ScriptedSession::default(),
        false,
        &[],
    );
    hook_elf_reads_for_test(None);

    assert!(collected.dynamic.is_empty() && collected.count_only_seeds.is_empty());
    assert!(!collected.required_seed_complete);
    let rows = &engine.publish.counters.object_skips;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].reason, "the file changed every time it was read");
    assert!(engine.refresh_queue.get(&pid).is_some());
}
