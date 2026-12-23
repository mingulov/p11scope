
/// Whole new module at capacity, tick path: the tick-commit twin of the
/// direct-extension capacity test — a rebuilt snapshot whose whole new
/// module would push lifetime allocation past the budget is refused by
/// the fallback and committed through the tick apply, never an abort.
#[test]
fn tick_refuses_a_whole_new_module_at_capacity_without_aborting() {
    let capacity = p11scope_ebpf_common::MAX_SLOTS;
    let (mut engine, raw) = engine_admitting_overlay(70, capacity - 100);
    engine
        .view_table.views
        .push(ProcessView::open(raw.view, std::process::id()).unwrap());
    let view_id = engine.view_table.views[0].id();
    let mut kept = raw.clone();
    kept.tables[0].entries = overlay_entries(&raw, first_offsets(capacity - 100 - 68));
    let new = with_endpoints(overlay_module(overlay_key(71)), 101);
    let mut pins = engine.publish.pinned.clone();
    let mut new_pins = overlay_pins(&[(new.key, OVERLAY_SHA, 1)]);
    own_all_raws(&mut new_pins);
    let skipped = pins.absorb(new_pins);
    assert!(skipped.is_empty(), "{skipped:?}");
    let (modules, skipped) = bind_scanned_modules(&[kept, new.clone()], &mut pins);
    assert!(skipped.is_empty(), "{skipped:?}");
    let mut rebuilt = plan::build_from_reconciled_modules(&modules);
    assert_eq!(rebuilt.slots.len(), 2045);
    let binding_losses = engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut rebuilt, &modules, &engine.inputs.manifests, &pins)
        .unwrap();
    assert!(binding_losses.is_empty(), "{binding_losses:?}");
    let mut plan = engine.publish.plan.clone();
    let delta = plan
        .extend_exact_with_stable_module_ids(rebuilt)
        .unwrap_or_else(|error| {
            panic!("at capacity a whole new module is a counted refusal, not an abort: {error}")
        });
    assert_eq!(
        delta.retire.len(),
        68,
        "the prior cells outside the rebuilt snapshot retire"
    );
    assert!(
        delta.new.is_empty(),
        "the overflowing new object is dropped whole"
    );
    let candidate = LiveCandidate {
        pinned: pins,
        modules,
        plan,
        delta,
        views: [view_id].into_iter().collect(),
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
        built_by_full_rebuild: true,
        left_out: false,
        modules_unchanged: false,
    };
    let mut additions_allowed = true;
    let outcome = engine
        .apply_candidate(
            &mut ScriptedSession::default(),
            candidate,
            &mut additions_allowed,
            false,
            &[],
        )
        .unwrap();
    assert_eq!(outcome.disposition, ApplyDisposition::Accepted);
    assert_eq!(engine.publish.plan.slots.len(), capacity as usize - 100);
    assert_eq!(
        engine.publish.plan.active_slot_count(),
        capacity as usize - 100 - 68
    );
    let new_object = engine
        .publish.pinned
        .id_for_scanned(&new, new.key, &new.path)
        .expect("the new module is pinned");
    assert!(
        engine
            .publish.plan
            .slots
            .iter()
            .all(|slot| slot.object != new_object),
        "the new object owns no cell"
    );
    let refusals: Vec<_> = engine.publish.plan.refused_modules_typed().collect();
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    let (object, refused, kind) = refusals[0];
    assert_eq!(object, new_object);
    assert_eq!(refused.subject, new.path);
    assert_eq!(kind, plan::RefusalKind::CapacityWhole);
    assert_eq!(
        plan::whole_refusal_needed_count(&refused.reason),
        Some(101),
        "the refusal carries its counted demand: {}",
        refused.reason
    );
    assert_eq!(engine.publish.plan.modules_skipped.len(), 1);
    assert_eq!(engine.publish.plan.modules_skipped[0].subject, new.path);
}

#[test]
fn post_mutation_generation_loss_never_owns_the_cell_it_allocated() {
    let (child, mut engine, modules) = engine_with_one_accepted_provider();
    let accepted_owner = engine.publish.plan.module_of_slot(0);
    let candidate = peer_candidate(&mut engine, &modules);
    let mut session = ScriptedSession::losing_generation_at_attach(child.pid());
    let mut additions = true;

    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut additions, false, &[])
        .unwrap();

    assert!(!outcome.stale_views.is_empty(), "the generation was lost");
    assert_eq!(
        engine.publish.plan.slots.len(),
        2,
        "an allocated endpoint is never given back"
    );
    assert!(!engine.publish.plan.is_active(0));
    assert!(!engine.publish.plan.is_active(1));
    assert_eq!(
        engine.publish.plan.module_of_slot(1),
        None,
        "a cell this candidate allocated but never got accepted owns nothing"
    );
    assert_eq!(
        engine.publish.plan.module_of_slot(0),
        accepted_owner,
        "an owner already accepted before the candidate stays valid"
    );
    assert_eq!(engine.publish.plan.module_ambiguous, 0);
    assert_eq!(
        engine.publish.pinned.pinned().count(),
        0,
        "the stale view's live pins are cleaned"
    );
    assert!(engine.publish.modules.is_empty());
    assert!(!additions);
    assert!(!outcome.required_complete());
}

fn rebuild_timing_owners(
    pins: &PinnedObjects,
    plan: &plan::AttachPlan,
) -> BTreeMap<plan::ModuleId, PinnedTimingKey> {
    plan.modules
        .iter()
        .filter_map(|module| {
            pins.owned_timing_key(module.object)
                .map(|key| (module.id, key))
        })
        .collect()
}

#[test]
fn rebuild_report_recompletions_record_reactivation_for_siblings() {
    let (mut plan, pins) = plan_with_pins(2, 0);
    let owners = rebuild_timing_owners(&pins, &plan);
    let key = owners.get(&plan::ModuleId(0)).cloned().unwrap();
    let mut engine = Engine::empty();
    let mut outcome = ApplyOutcome::default();

    engine.apply_group_rebuild(
        &mut plan,
        &owners,
        &pins,
        DetachOutcome {
            pending: None,
            recompleted: vec![(1, Some(50))],
            rebuild_failures: Vec::new(),
            rebuilt_groups: 1,
        },
        &mut outcome,
    );

    assert!(plan.is_active(0));
    assert!(plan.is_active(1));
    assert_eq!(outcome.static_completions.len(), 1);
    assert_eq!(
        outcome.static_completions[0],
        (BTreeSet::from([key]), Some(50))
    );
    assert!(outcome.static_failures.is_empty());
    assert_eq!(engine.multi_rebuild_gaps(), 1);
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| skip.subject
            == "multi group rebuild"
            && skip.reason
                == "one or more groups rebuilt; calls in flight across the rebuild window may pair entry and return across attachment generations"),
        "the rebuild window publishes pairing uncertainty: {:?}",
        engine.publish.counters.object_skips
    );
}

#[test]
fn rebuild_report_failures_deactivate_and_record_loss() {
    let (mut plan, pins) = plan_with_pins(2, 0);
    let owners = rebuild_timing_owners(&pins, &plan);
    let key = owners.get(&plan::ModuleId(0)).cloned().unwrap();
    let mut engine = Engine::empty();
    let mut outcome = ApplyOutcome::default();

    engine.apply_group_rebuild(
        &mut plan,
        &owners,
        &pins,
        DetachOutcome {
            pending: None,
            recompleted: Vec::new(),
            rebuild_failures: vec![(1, "p11_return refused".into())],
            rebuilt_groups: 1,
        },
        &mut outcome,
    );

    assert!(plan.is_active(0));
    assert!(!plan.is_active(1));
    assert!(outcome.static_completions.is_empty());
    assert_eq!(outcome.static_failures, BTreeSet::from([key]));
    let failed_slot = plan.slots.iter().find(|slot| slot.index == 1).unwrap();
    assert!(
        outcome.static_failure_targets.iter().any(|target| {
            target.hook.object == failed_slot.object
                && target.hook.file_offset == failed_slot.file_offset
        }),
        "the failed survivor's exact site is recorded: {:?}",
        outcome.static_failure_targets
    );
    assert_eq!(engine.multi_rebuild_gaps(), 1);
    assert!(
        engine.publish.counters.object_skips.iter().any(
            |skip| skip.subject == "multi group rebuild" && skip.reason.contains("deactivated")
        ),
        "failed survivors deactivate with a published reason: {:?}",
        engine.publish.counters.object_skips
    );
}

#[test]
fn rebuild_report_for_unknown_slot_publishes_defensive_partial() {
    let (mut plan, pins) = plan_with_pins(2, 0);
    let owners = rebuild_timing_owners(&pins, &plan);
    let mut engine = Engine::empty();
    let mut outcome = ApplyOutcome::default();

    engine.apply_group_rebuild(
        &mut plan,
        &owners,
        &pins,
        DetachOutcome {
            pending: None,
            recompleted: vec![(99, Some(7))],
            rebuild_failures: vec![(98, "gone".into())],
            rebuilt_groups: 1,
        },
        &mut outcome,
    );

    assert!(plan.is_active(0));
    assert!(plan.is_active(1));
    assert!(outcome.static_completions.is_empty());
    assert!(outcome.static_failures.is_empty());
    assert_eq!(engine.multi_rebuild_gaps(), 1);
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.reason.contains("no plan entry")),
        "an unrecordable reactivation is never silent: {:?}",
        engine.publish.counters.object_skips
    );
}

#[test]
fn empty_rebuild_report_is_a_no_op() {
    let (mut plan, pins) = plan_with_pins(2, 0);
    let owners = rebuild_timing_owners(&pins, &plan);
    let mut engine = Engine::empty();
    let mut outcome = ApplyOutcome::default();

    engine.apply_group_rebuild(&mut plan, &owners, &pins, DetachOutcome::default(), &mut outcome);

    assert!(outcome.static_completions.is_empty());
    assert!(outcome.static_failures.is_empty());
    assert_eq!(engine.multi_rebuild_gaps(), 0);
    assert!(engine.publish.counters.object_skips.is_empty());
    assert!(plan.is_active(0) && plan.is_active(1));
}

#[test]
fn failed_attach_rebuild_report_reactivates_surviving_sibling() {
    let (_child, mut engine, modules) = engine_with_one_accepted_provider();
    let candidate = peer_candidate(&mut engine, &modules);
    let sibling = candidate.plan.slots[0].index;
    let failing = candidate.delta.new[0].index;
    let mut session = ScriptedSession::default();
    session.fail_target_slots([failing]);
    session.report_slot_rebuilds([
        DetachOutcome::default(),
        DetachOutcome {
            pending: None,
            recompleted: vec![(sibling, Some(77))],
            rebuild_failures: Vec::new(),
            rebuilt_groups: 1,
        },
    ]);
    let mut additions = true;

    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut additions, false, &[])
        .unwrap();

    assert_eq!(session.detached_slots, vec![0, 1]);
    assert!(engine.publish.plan.is_active(sibling));
    assert!(!engine.publish.plan.is_active(failing));
    assert!(
        outcome
            .static_completions
            .iter()
            .any(|(_, at)| *at == Some(77)),
        "the sibling reactivation time is recorded"
    );
    assert_eq!(engine.multi_rebuild_gaps(), 1);
    assert!(additions, "a clean rebuild blocks no additions");
}

#[test]
fn retired_slot_rebuild_report_reactivates_surviving_sibling() {
    let (_child, mut engine, modules) = engine_with_one_accepted_provider();
    let peer = peer_candidate(&mut engine, &modules);
    let mut session = ScriptedSession::default();
    let mut additions = true;
    engine
        .apply_candidate(&mut session, peer, &mut additions, false, &[])
        .unwrap();
    assert!(engine.publish.plan.is_active(0));
    assert!(engine.publish.plan.is_active(1));
    // A candidate without the peer retires slot 1; the detach reports the
    // group rebuild that reattached slot 0.
    let candidate = engine
        .live_candidate(engine.publish.pinned.clone(), modules[..1].to_vec(), Vec::new())
        .unwrap();
    assert_eq!(candidate.delta.retire.len(), 1);
    let mut session = ScriptedSession::default();
    session.report_slot_rebuilds([DetachOutcome {
        pending: None,
        recompleted: vec![(0, Some(88))],
        rebuild_failures: Vec::new(),
        rebuilt_groups: 1,
    }]);
    let mut additions = true;
    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut additions, false, &[])
        .unwrap();

    assert!(engine.publish.plan.is_active(0));
    assert!(!engine.publish.plan.is_active(1));
    assert!(
        outcome
            .static_completions
            .iter()
            .any(|(_, at)| *at == Some(88)),
        "the sibling reactivation time is recorded"
    );
    assert_eq!(engine.multi_rebuild_gaps(), 1);
}

#[test]
fn generation_loss_cleanup_finishes_after_one_failed_detach() {
    let (child, mut engine, modules) = engine_with_one_accepted_provider();
    let accepted_owner = engine.publish.plan.module_of_slot(0);
    let candidate = peer_candidate(&mut engine, &modules);
    let mut session = ScriptedSession::losing_generation_at_attach(child.pid());
    session.fail_slot_detaches([false, false, true]);
    let mut additions = true;

    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut additions, false, &[])
        .unwrap();

    assert_eq!(
        session.detached_slots.len(),
        3,
        "the failed one-shot cleanup detach was not retried"
    );
    assert_eq!(session.detached_slots[2], 2, "both endpoints were retired");
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live discovery detach"),
        "{:?}",
        engine.publish.counters.object_skips
    );
    assert_eq!(engine.publish.plan.module_of_slot(1), None);
    assert_eq!(engine.publish.plan.module_of_slot(0), accepted_owner);
    assert_eq!(
        engine.publish.pinned.pinned().count(),
        0,
        "cleanup finished past the detach failure"
    );
    assert!(engine.publish.modules.is_empty());
    assert!(!additions);
    assert!(!outcome.required_complete());
}

#[test]
fn a_history_preparation_failure_never_enters_the_link_mutation() {
    let (child, mut engine, modules) = engine_with_one_accepted_provider();
    let candidate = peer_candidate(&mut engine, &modules);
    let plan = engine.publish.plan.clone();
    let pins = engine.publish.pinned.pinned().count();
    // The accepted manifest history lost its source ordinals, so no
    // candidate of this Engine can publish provider history.
    engine.inputs.manifest_ordinals.push(0);
    let mut session = ScriptedSession::default();
    let mut additions = true;

    let error = engine
        .apply_candidate(&mut session, candidate, &mut additions, false, &[])
        .err()
        .expect("history preparation refuses the candidate");

    assert!(
        format!("{error:#}").contains("source ordinals"),
        "{error:#}"
    );
    assert!(
        session.detached_slots.is_empty() && session.attached_slots.is_empty(),
        "the link-mutation closure was never entered"
    );
    assert_eq!(engine.publish.plan, plan, "the accepted plan is unchanged");
    assert_eq!(engine.publish.pinned.pinned().count(), pins);
    assert!(additions, "a pre-mutation refusal keeps the additions gate");
    child.close();
}

#[test]
fn a_post_mutation_retirement_is_not_an_accepted_candidate() {
    let (child, mut engine, modules) = engine_with_one_accepted_provider();
    let view = engine.view_table.views[0].id();
    let candidate = peer_candidate(&mut engine, &modules);
    let mut session = ScriptedSession::losing_generation_at_attach(child.pid());
    let mut additions = true;

    let retired = engine
        .apply_candidate(&mut session, candidate, &mut additions, false, &[])
        .unwrap();

    assert_eq!(
        retired.disposition,
        ApplyDisposition::ConservativeRetirement,
        "a conservative post-mutation retirement is not an accepted candidate"
    );
    assert!(!retired.accepted());
    let mut closure = PauseClosure::new(true);
    closure.observe_apply(&retired);
    assert!(
        !closure.required_complete(),
        "a retired candidate cannot confirm pause completeness"
    );
    let mut pending = PendingViewRetirements::new();
    engine.retire.pending_retirements.insert(view);
    engine.queue_conservative_outcome(
        &retired,
        &[view].into_iter().collect(),
        &BTreeSet::new(),
        &mut pending,
    );
    assert!(
        engine.retire.pending_retirements.is_empty(),
        "conservative cleanup clears the retry intent it consumed"
    );

    let refused_candidate = engine
        .live_candidate(engine.publish.pinned.clone(), Vec::new(), Vec::new())
        .unwrap();
    let mut refusing = ScriptedSession::refusing_preflight();
    let refused = engine
        .apply_candidate(&mut refusing, refused_candidate, &mut additions, false, &[])
        .unwrap();

    assert!(refused.refused());
    engine.retire.pending_retirements.insert(view);
    engine.queue_conservative_outcome(
        &refused,
        &[view].into_iter().collect(),
        &BTreeSet::new(),
        &mut pending,
    );
    assert_eq!(
        engine.retire.pending_retirements,
        [view].into_iter().collect(),
        "a refusal retains the retry intent it never consumed"
    );
}

#[test]
fn a_failed_start_returns_its_own_error_after_restoring_publication() {
    let (mut engine, _, _, _) = engine_with_overlay(58);
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    engine.publish_current_capture_facts().unwrap();
    let owner = engine.publish.plan.module_of_slot(0);
    let snapshot = engine.begin_start_capture_attempt().unwrap();

    // A post-link rebuild has to re-derive this registry; restoration must
    // not depend on it, and must never speak over the original failure.
    engine
        .publish.capture_facts
        .module_keys
        .insert(plan::ModuleId(0), timing_key(0));

    let result: Result<()> =
        engine.finish_start_capture_attempt(snapshot, Err(anyhow!("late loader failure")));

    assert_eq!(
        format!("{}", result.unwrap_err()),
        "late loader failure",
        "restoration must not obscure the original start failure"
    );
    assert_eq!(engine.publish.plan.module_of_slot(0), owner);
    assert!(engine.publish.capture_facts.staged.is_none());
    assert_eq!(engine.publish.discovery.modules.len(), 1);
}

#[test]
fn closed_additions_gate_loses_every_unperformed_exact_owner() {
    let first_id = plan::ModuleId(3);
    let second_id = plan::ModuleId(4);
    let first = timing_key(0);
    let second = timing_key(1);
    let duplicate = timing_key(2);
    let slots = vec![
        plan::Slot {
            index: 0,
            descriptor_index: 0,
            object: PinnedObjectId(7),
            object_path: "/opt/first.so".into(),
            file_offset: 0x10,
            names: vec!["C_Sign".into()],
            aliased: false,
            semantics: p11scope_ebpf_common::SlotSemantics::COUNT_ONLY,
            semantic_authorized: false,
            semantic_ambiguous: false,
            fork_safe: false,
            module_ids: vec![first_id],
        },
        plan::Slot {
            index: 1,
            descriptor_index: 0,
            object: PinnedObjectId(8),
            object_path: "/opt/second.so".into(),
            file_offset: 0x20,
            names: vec!["C_Verify".into()],
            aliased: false,
            semantics: p11scope_ebpf_common::SlotSemantics::COUNT_ONLY,
            semantic_authorized: false,
            semantic_ambiguous: false,
            fork_safe: false,
            module_ids: vec![second_id],
        },
    ];
    let delta = plan::AttachDelta {
        new: vec![slots[0].clone()],
        replace: vec![slots[1].clone()],
        retire: Vec::new(),
    };
    let mut candidate_plan = plan::AttachPlan::from_slots(slots);
    let mut outcome = ApplyOutcome::default();
    let owners = [(first_id, first.clone()), (second_id, second.clone())]
        .into_iter()
        .collect();
    block_unperformed_static(&mut candidate_plan, &delta, &owners, &PinnedObjects::empty(), &mut outcome);

    assert_eq!(
        outcome.static_failures,
        [first.clone(), second.clone()].into_iter().collect(),
        "an already-closed gate owns every skipped new/replacement slot"
    );
    assert!(!candidate_plan.is_active(0));
    assert!(!candidate_plan.is_active(1));

    let mut timings = CausalTimings::default();
    for module in [&first, &second, &duplicate] {
        timings.observe(module, 10);
    }
    timings.complete(&duplicate, 15);
    lose_unperformed_dynamic_work(
        &mut timings,
        &[
            dynamic_export_work(first.clone(), false),
            dynamic_export_work(second.clone(), false),
            dynamic_export_work(duplicate.clone(), true),
        ],
    );
    for module in [&first, &second] {
        timings.complete(module, 30);
        assert_eq!(
            timings.gap_ns(module),
            None,
            "later work cannot substitute for required work skipped by the closed gate"
        );
    }
    assert_eq!(
        timings.gap_ns(&duplicate),
        Some(5),
        "an already-attached dynamic pair is not unperformed work"
    );
}

#[test]
fn refused_dynamic_only_candidate_loses_its_exact_owner() {
    let module = timing_key(0);
    let mut timings = CausalTimings::default();
    timings.observe(&module, 10);
    let refused = ApplyOutcome {
        missing_contexts: vec![LoaderContextId::from_case_id(0)],
        ..ApplyOutcome::default()
    };
    let work = [dynamic_export_work(module.clone(), false)];

    if refused.accepted() {
        timings.complete(&module, 20);
    } else {
        lose_unperformed_dynamic_work(&mut timings, &work);
    }
    timings.complete(&module, 30);

    assert_eq!(
        timings.gap_ns(&module),
        None,
        "a later attach cannot substitute for dynamic work skipped by candidate refusal"
    );
}

#[test]
fn tagged_terminal_export_snapshot_preserves_only_the_exact_duplicate() {
    let object = PinnedObjectId(7);
    let module = timing_key(0);
    let context = LoaderContextId::from_case_id(0);
    let exact = crate::attach::DynamicExportIdentity {
        object,
        file_offset: 0x10,
        cookie: export_attach_cookie(object.0, (context.get() - 1) as u8, 1).unwrap(),
        abi: HookAbi::FunctionList,
    };
    let snapshot = vec![exact];
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_LOADER;
    record.case_id = 0;
    let queued = tagged_by_authority(context, &snapshot, record);
    assert_eq!(queued.terminal_owner, Some(context));
    assert_eq!(queued.terminal_exports, snapshot);

    let mut timings = CausalTimings::default();
    timings.observe(&module, 10);
    timings.complete(&module, 20);
    let duplicate = DynamicExportWork {
        context,
        module: Some(module.clone()),
        object,
        file_offset: exact.file_offset,
        cookie: exact.cookie,
        abi: exact.abi,
        already_attached: queued.terminal_exports.contains(&exact),
        selection_binding: None,
    };
    lose_unperformed_dynamic_work(&mut timings, std::slice::from_ref(&duplicate));
    assert_eq!(timings.gap_ns(&module), Some(10));

    let absent = DynamicExportWork {
        file_offset: 0x20,
        already_attached: queued
            .terminal_exports
            .contains(&crate::attach::DynamicExportIdentity {
                file_offset: 0x20,
                ..exact
            }),
        ..duplicate.clone()
    };
    lose_unperformed_dynamic_work(&mut timings, std::slice::from_ref(&absent));
    assert_eq!(timings.gap_ns(&module), None);

    record.case_id = 1;
    let other = tagged_by_authority(context, &snapshot, record);
    assert_eq!(other.terminal_owner, None);
    assert!(other.terminal_exports.is_empty());
}

#[test]
fn terminal_authority_tags_every_matching_record_in_the_owned_batch() {
    let owner = LoaderContextId::from_case_id(2);
    let export = DynamicExportIdentity {
        object: PinnedObjectId(7),
        file_offset: 0x10,
        cookie: 1,
        abi: HookAbi::FunctionList,
    };
    let mut matching: DiscoveryRecord = unsafe { std::mem::zeroed() };
    matching.kind = DISCOVERY_KIND_LOADER;
    matching.case_id = (owner.get() - 1) as u8;
    let mut unrelated = matching;
    unrelated.case_id = unrelated.case_id.wrapping_add(1);
    let mut records = [matching, matching, unrelated].map(|record| QueuedDiscoveryRecord {
        record,
        terminal_owner: None,
        terminal_exports: Vec::new(),
    });
    let authority = TerminalAuthority {
        owner,
        exports: vec![export],
    };

    assert!(authority.tag_matching(&mut records));
    assert_eq!(
        records
            .iter()
            .map(|record| record.terminal_owner)
            .collect::<Vec<_>>(),
        [Some(owner), Some(owner), None]
    );
    assert_eq!(records[0].terminal_exports, [export]);
    assert_eq!(records[1].terminal_exports, [export]);
    assert!(records[2].terminal_exports.is_empty());
}

#[test]
fn terminal_authority_tags_selection_by_binding_not_request_class() {
    let owner = LoaderContextId::from_case_id(2);
    let export = DynamicExportIdentity {
        object: PinnedObjectId(7),
        file_offset: 0x10,
        cookie: 41,
        abi: HookAbi::Interface,
    };
    let mut matching: DiscoveryRecord = unsafe { std::mem::zeroed() };
    matching.kind = DISCOVERY_KIND_INTERFACE_RETURN;
    matching.case_id = DISCOVERY_NAME_NULL;
    matching.binding_id = export.cookie;
    let mut wrong_binding = matching;
    wrong_binding.binding_id += 1;
    let mut records = [matching, wrong_binding].map(|record| QueuedDiscoveryRecord {
        record,
        terminal_owner: None,
        terminal_exports: Vec::new(),
    });

    assert!(
        (TerminalAuthority {
            owner,
            exports: vec![export],
        })
        .tag_matching(&mut records)
    );
    assert_eq!(records[0].terminal_owner, Some(owner));
    assert_eq!(records[0].terminal_exports, [export]);
    assert_eq!(records[1].terminal_owner, None);
    assert!(records[1].terminal_exports.is_empty());
}

#[test]
fn predispatch_failure_returns_the_exact_batch_for_one_retry() {
    let record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    let records = vec![QueuedDiscoveryRecord {
        record,
        terminal_owner: None,
        terminal_exports: Vec::new(),
    }];

    let (error, retained) = match begin_discovery_batch(records, Err(anyhow!("counter read"))) {
        Err(retained) => retained,
        Ok(_) => panic!("predispatch failure must keep ownership unconsumed"),
    };
    assert!(error.to_string().contains("counter read"));
    assert_eq!(retained.len(), 1);

    let dispatching = match begin_discovery_batch(retained, Ok(())) {
        Ok(dispatching) => dispatching,
        Err(_) => panic!("the retained batch must begin exactly once"),
    };
    assert_eq!(dispatching.len(), 1);
}

#[test]
fn generic_batches_cannot_consume_or_tag_terminal_authority() {
    let owner = LoaderContextId::from_case_id(2);
    let authority = TerminalAuthority {
        owner,
        exports: Vec::new(),
    };
    let mut engine = Engine::empty();
    engine.terminal.terminal_journal = Some(TerminalJournal {
        owner,
        dispatch_started: false,
        retry_used: false,
    });
    engine.terminal.terminal_batch = Some(TerminalBatch::empty(authority));
    let queued = |case_id| {
        let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.kind = DISCOVERY_KIND_LOADER;
        record.case_id = case_id;
        QueuedDiscoveryRecord {
            record,
            terminal_owner: None,
            terminal_exports: Vec::new(),
        }
    };
    let unrelated = [queued(((owner.get() - 1) as u8).wrapping_add(1))];
    let matching = queued((owner.get() - 1) as u8);

    assert_eq!(unrelated[0].terminal_owner, None);
    engine
        .retain_terminal_batch([matching.record, matching.record], true, 0)
        .unwrap();
    assert!(
        engine
            .terminal.terminal_batch
            .as_ref()
            .unwrap()
            .records
            .iter()
            .all(|record| record.terminal_owner == Some(owner))
    );
    assert!(engine.terminal.terminal_journal.is_some());
}

#[test]
fn a_second_terminal_authority_is_rejected_without_replacing_the_first() {
    let (registry, first) = prepared_loader_registry();
    let second = LoaderContextId::from_case_id(2);
    let mut engine = Engine::empty();
    engine.loader_registry = registry;
    engine.loader_registry.mark_attached(first).unwrap();
    let deferred = engine
        .begin_terminal_drain(first, Vec::new(), || Err::<(), _>(anyhow!("deferred")))
        .unwrap();
    assert!(deferred.is_err());

    let error = engine
        .begin_terminal_drain(second, Vec::new(), || Ok(()))
        .unwrap_err();

    assert!(error.to_string().contains("already pending"), "{error:#}");
    assert_eq!(
        engine
            .terminal.terminal_journal
            .as_ref()
            .map(|journal| journal.owner),
        Some(first)
    );
}

#[test]
fn fallible_terminal_drain_keeps_tombstoned_authority_for_retry() {
    let (registry, context) = prepared_loader_registry();
    let export = DynamicExportIdentity {
        object: PinnedObjectId(7),
        file_offset: 0x10,
        cookie: 1,
        abi: HookAbi::FunctionList,
    };
    let mut engine = Engine::empty();
    engine.loader_registry = registry;
    engine.loader_registry.mark_attached(context).unwrap();

    let drained = engine
        .begin_terminal_drain(context, vec![export], || Err::<(), _>(anyhow!("deferred")))
        .unwrap();

    assert!(drained.is_err());
    assert!(engine.loader_registry.is_tombstoned(context));
    let batch = engine.terminal.terminal_batch.as_ref().unwrap();
    assert_eq!(batch.authority.owner, context);
    assert_eq!(batch.authority.exports, [export]);
    assert!(!batch.complete());

    assert!(engine.terminal.terminal_batch.is_some());
    assert!(engine.terminal.terminal_journal.is_some());
    engine.loader_registry.remove(context).unwrap();
}
