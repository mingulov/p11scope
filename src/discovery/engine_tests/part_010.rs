
/// Revival refresh: a retired slot clears for revival only after the
/// session reports it physically detached on two consecutive refreshes
/// and proves its counts final — the drain barrier, scripted.
#[test]
fn revival_refresh_clears_detached_finalized_slots_after_two_observations() {
    let slots: Vec<plan::Slot> = (0..2u32)
        .map(|index| plan::Slot {
            index,
            descriptor_index: 0,
            object: PinnedObjectId(43),
            object_path: "/opt/revive.so".into(),
            file_offset: u64::from(index) * 8,
            names: vec!["C_Sign".into()],
            aliased: false,
            semantics: p11scope_ebpf_common::SlotSemantics::COUNT_ONLY,
            semantic_authorized: false,
            semantic_ambiguous: false,
            fork_safe: false,
            module_ids: vec![plan::ModuleId(0)],
        })
        .collect();
    let mut engine = Engine::empty();
    engine.publish.plan = plan::AttachPlan::from_slots(slots);
    engine.publish.plan.deactivate(0);
    engine.publish.plan.deactivate(1);
    let key = |position: usize| plan::AttachKey::of(&engine.publish.plan.slots[position]);
    let (key0, key1) = (key(0), key(1));
    let mut session = ScriptedSession::default();
    session.scripted_revival_detached = BTreeSet::from([0, 1]);
    session.scripted_revival_finalized = BTreeSet::from([0]);
    // First observation: nothing clears yet.
    engine.refresh_revivable(&session);
    assert!(
        engine.publish.plan.revivable().is_empty(),
        "one observation is not a barrier"
    );
    // Second observation: the detached and finalized slot clears; the
    // detached-but-unfinalized one stays out.
    engine.refresh_revivable(&session);
    assert_eq!(
        engine.publish.plan.revivable().get(&key0),
        Some(&plan::RetiredPositions::at(false, 0)),
        "detached twice plus finalized clears"
    );
    assert!(
        !engine.publish.plan.revivable().contains_key(&key1),
        "unfinalized counts never clear"
    );
    // Finalizing the second slot clears it on the next refresh.
    session.scripted_revival_finalized.insert(1);
    engine.refresh_revivable(&session);
    assert_eq!(engine.publish.plan.revivable().len(), 2);
}

/// N1 (tier-3 review of port3 fix1, rv1): a withheld semantic cell
/// re-clears revivable with its semantic shape, not count-only. The
/// refresh used to record every withheld seed count-only, so a
/// withheld semantic generation disagreed with the retirement memory
/// and `validate_slot_index` failed every later rebuild. The
/// count-only seed beside it pins the unchanged shape.
#[test]
fn withheld_semantic_cell_revival_keeps_its_semantic_shape() {
    let (descriptor, ambiguous) = crate::kinds::descriptor_index(&["C_Sign".to_string()]);
    assert!(
        !ambiguous && descriptor != 0,
        "the twin needs a semantic descriptor"
    );
    let slot = |index: u32, semantic: bool| plan::Slot {
        index,
        descriptor_index: if semantic { descriptor } else { 0 },
        object: PinnedObjectId(43),
        object_path: "/opt/revive.so".into(),
        file_offset: u64::from(index) * 8,
        names: vec!["C_Sign".into()],
        aliased: false,
        semantics: crate::kinds::DESCRIPTORS[if semantic { descriptor } else { 0 } as usize],
        semantic_authorized: semantic,
        semantic_ambiguous: false,
        fork_safe: false,
        module_ids: vec![plan::ModuleId(0)],
    };
    let mut engine = Engine::empty();
    engine.publish.plan = plan::AttachPlan::from_slots(vec![slot(0, true), slot(1, false)]);
    engine.publish.plan.deactivate(0);
    engine.publish.plan.deactivate(1);
    let key = |position: usize| plan::AttachKey::of(&engine.publish.plan.slots[position]);
    let (sem_key, co_key) = (key(0), key(1));
    assert_eq!(
        engine.publish.plan.retired_keys().get(&sem_key),
        Some(&plan::RetiredPositions::at(true, 0)),
        "deactivate remembers the real shape"
    );
    engine.retire.withheld_revivable.insert(sem_key, 0);
    engine.retire.withheld_revivable.insert(co_key, 1);
    engine.refresh_revivable(&ScriptedSession::default());
    assert_eq!(
        engine.publish.plan.revivable().get(&sem_key),
        Some(&plan::RetiredPositions::at(true, 0)),
        "a withheld semantic cell re-clears semantic"
    );
    assert_eq!(
        engine.publish.plan.revivable().get(&co_key),
        Some(&plan::RetiredPositions::at(false, 1)),
        "a withheld count-only cell still re-clears count-only"
    );
    engine
        .publish.plan
        .validate_slot_index()
        .expect("revival agrees with the retirement memory");
}

/// An awaiting-publication gap ranks below a counted capacity refusal in the
/// engine history the report renders. A closure that starts unpublished
/// records "nothing published yet"; when it later publishes tables but the
/// published set is refused for capacity, the capacity refusal replaces the
/// stale gap — and a later unpublished gap never clobbers the counted
/// high-water mark back. The provider holds room for one published table
/// (104) but not four (416), so the crowded rebuild refuses the published
/// union while the unpublished rebuild still reports no demand.
#[test]
fn a_counted_capacity_refusal_replaces_the_unpublished_closure_gap() {
    let published_source = p11kit_like_64_table_module();
    let mut closure = published_source.clone();
    // Nothing published: every table is an unresolved lookalike.
    closure.interfaces.clear();
    let mut pins = overlay_pins(&[(closure.key, OVERLAY_SHA, 1)]);
    own_all_raws(&mut pins);
    let mut engine = Engine::empty();
    engine.publish.pinned = pins;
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
        &mut BTreeSet::new(),
        &BTreeSet::new(),
        0,
        0,
        false,
        plan::AdmissionScope::Named,
        false,
        p11scope_ebpf_common::MAX_SLOTS,
    )
    .expect("a named capture beside an unpublished closure alone starts");
    assert_eq!(plan.modules_skipped.len(), 1, "{:?}", plan.modules_skipped);
    assert!(
        plan::is_closure_awaiting_publication(&plan.modules_skipped[0].reason),
        "starts unpublished: {}",
        plan.modules_skipped[0].reason
    );
    engine.publish.plan = plan;
    engine.publish.modules = modules;
    engine.publish.counters = counters;
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(
        engine.publish.discovery.modules_skipped.len(),
        1,
        "{:?}",
        engine.publish.discovery.modules_skipped
    );
    assert!(
        plan::is_closure_awaiting_publication(&engine.publish.discovery.modules_skipped[0].reason),
        "the unpublished gap is published: {}",
        engine.publish.discovery.modules_skipped[0].reason
    );
    // The closure publishes four linked tables while a provider crowds the
    // budget: the published 416 no longer fit beside the provider's hold,
    // while one table still would.
    let crowded = p11scope_ebpf_common::MAX_SLOTS - 312;
    let mut provider = overlay_module(overlay_key(58));
    provider.tables[0].entries = overlay_entries(&provider, first_offsets(crowded));
    let mut published = closure.clone();
    let link = published_source.interfaces[0].clone();
    published.interfaces = vec![link.clone(), link.clone(), link.clone(), link];
    for (index, interface) in published.interfaces.iter_mut().enumerate() {
        interface.index = index;
        interface.table = Some(60 + index);
    }
    let mut candidate_pins = engine.publish.pinned.clone();
    let mut provider_pins = overlay_pins(&[(provider.key, "c3a91d07", 1)]);
    own_all_raws(&mut provider_pins);
    let skipped = candidate_pins.absorb(provider_pins);
    candidate_pins.prove_scanned_entries_for_test(&[published.clone(), provider.clone()]);
    let candidate = engine
        .live_candidate(
            candidate_pins,
            vec![published.clone(), provider.clone()],
            skipped,
        )
        .expect("the crowded rebuild");
    let provider_object = candidate
        .pinned
        .id_for_scanned(&provider, provider.key, &provider.path)
        .expect("the provider is pinned");
    let slots_of = |object| {
        candidate
            .plan
            .slots
            .iter()
            .filter(|slot| slot.object == object)
            .count()
    };
    assert_eq!(
        slots_of(provider_object),
        crowded as usize,
        "the provider crowds the budget"
    );
    let refusal = candidate
        .plan
        .modules_skipped
        .iter()
        .find(|skip| plan::is_closure_array_refusal(&skip.reason))
        .expect("the crowded closure is refused");
    assert_eq!(
        plan::whole_refusal_needed_count(&refusal.reason),
        Some(416),
        "published but crowded is a counted capacity refusal: {}",
        refusal.reason
    );
    engine.publish.plan = candidate.plan;
    engine.publish.pinned = candidate.pinned;
    engine.publish.modules = candidate.modules;
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(
        engine.publish.discovery.modules_skipped.len(),
        1,
        "{:?}",
        engine.publish.discovery.modules_skipped
    );
    assert!(
        engine.publish.discovery.modules_skipped[0]
            .reason
            .starts_with("module needs 416 more;"),
        "the capacity refusal replaces the stale unpublished gap: {}",
        engine.publish.discovery.modules_skipped[0].reason
    );
    // And not the reverse: when the closure unpublishes again, the counted
    // high-water mark stays published.
    let mut unpublished = published.clone();
    unpublished.interfaces.clear();
    let candidate = engine
        .live_candidate(
            engine.publish.pinned.clone(),
            vec![unpublished, provider],
            Vec::new(),
        )
        .expect("the unpublished rebuild");
    let refusal = candidate
        .plan
        .modules_skipped
        .iter()
        .find(|skip| plan::is_closure_array_refusal(&skip.reason))
        .expect("the closure gap stays named");
    assert!(
        plan::is_closure_awaiting_publication(&refusal.reason),
        "unpublished again in the live plan: {}",
        refusal.reason
    );
    engine.publish.plan = candidate.plan;
    engine.publish.pinned = candidate.pinned;
    engine.publish.modules = candidate.modules;
    engine.publish_current_capture_facts().unwrap();
    assert!(
        engine.publish.discovery.modules_skipped[0]
            .reason
            .starts_with("module needs 416 more;"),
        "the counted refusal is the high-water mark: {}",
        engine.publish.discovery.modules_skipped[0].reason
    );
}

/// Renaming an awaiting-publication gap's display text must not change the
/// pause-seed decision: a seed with no plan owner stays terminal for the
/// cycle whatever the gap says.
#[test]
fn awaiting_seed_decision_survives_a_gap_rewording() {
    let published_source = p11kit_like_64_table_module();
    let mut closure = published_source.clone();
    closure.interfaces.clear();
    let mut pins = overlay_pins(&[(closure.key, OVERLAY_SHA, 1)]);
    own_all_raws(&mut pins);
    let mut engine = Engine::empty();
    let mut candidate = engine
        .live_candidate(pins, vec![closure.clone()], Vec::new())
        .expect("the unpublished rebuild");
    let object = candidate
        .pinned
        .id_for_scanned(&closure, closure.key, &closure.path)
        .expect("the closure is pinned");
    assert_eq!(
        candidate.plan.modules_skipped.len(),
        1,
        "{:?}",
        candidate.plan.modules_skipped
    );
    assert!(
        plan::is_closure_awaiting_publication(&candidate.plan.modules_skipped[0].reason),
        "starts unpublished: {}",
        candidate.plan.modules_skipped[0].reason
    );
    let seed = CountOnlySeedWork {
        object,
        object_path: closure.path.clone(),
        file_offset: 0x10000,
    };
    assert!(
        seed_without_owner_is_terminal(&candidate, &seed),
        "the unpublished seed is terminal before the rewording"
    );
    for skipped in &mut candidate.plan.modules_skipped {
        skipped.reason = "a reworded gap that names no rule".to_string();
    }
    assert!(
        seed_without_owner_is_terminal(&candidate, &seed),
        "renaming the gap text must not make the seed incomplete: {:?}",
        candidate.plan.modules_skipped
    );
}

/// The loader route with an owned seed completes: the real
/// armed-seed batch path, not the predicate alone.
#[test]
fn loader_route_with_an_owned_seed_completes() {
    let (_fixture, mut engine, _context, record, mut session) = armed_seed_route(1);
    let outcome = apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
    assert!(
        outcome.required_complete,
        "an owned seed via the loader route completes"
    );
}

/// An awaiting layer's real collected seed stays terminal: the export
/// file provides C_GetFunctionList (so collection succeeds) while the
/// closure description is unpublished (so the plan refuses awaiting).
#[test]
fn awaiting_layer_seed_from_real_export_collects_and_stays_terminal() {
    let (_fixture, _view, provider_module, provider_pins) = loaded_seed_provider();
    let mut closure = p11kit_like_64_table_module();
    closure.interfaces.clear();
    closure.key = provider_module.key;
    closure.path = provider_module.path.clone();
    closure.exports = provider_module.exports.clone();
    closure.view = provider_module.view;
    closure.mount_namespace = provider_module.mount_namespace;
    closure.mapped_identity = provider_module.mapped_identity;
    let mut engine = Engine::empty();
    let candidate = engine
        .live_candidate(provider_pins, vec![closure.clone()], Vec::new())
        .expect("the unpublished rebuild");
    let object = candidate
        .pinned
        .id_for_scanned(&closure, closure.key, &closure.path)
        .expect("the closure is pinned");
    assert_eq!(
        candidate.plan.modules_skipped.len(),
        1,
        "{:?}",
        candidate.plan.modules_skipped
    );
    assert!(
        candidate.plan.object_awaits_publication(object),
        "the closure refuses awaiting: {:?}",
        candidate.plan.modules_skipped
    );
    let collected = engine.collect_dynamic_export_work(
        LoaderContextId::from_case_id(0),
        std::slice::from_ref(&closure),
        &candidate.pinned,
        &ScriptedSession::default(),
        false,
        &[],
    );
    assert!(collected.required_seed_complete);
    assert_eq!(collected.count_only_seeds.len(), 1);
    assert_eq!(collected.count_only_seeds[0].object, object);
    let mut owners = candidate
        .plan
        .modules
        .iter()
        .filter(|module| module.object == collected.count_only_seeds[0].object);
    assert!(
        owners.next().is_none(),
        "the awaiting seed has no plan owner: it takes the seed loop's ownerless branch"
    );
    assert!(
        seed_without_owner_is_terminal(&candidate, &collected.count_only_seeds[0]),
        "the awaiting layer's real seed is terminal"
    );
}

/// Negative twin: a capacity-refused provider's ownerless seed stays
/// incomplete (required_complete == false via the seed loop).
#[test]
fn capacity_refused_provider_seed_without_owner_stays_incomplete() {
    let mut provider = overlay_module(overlay_key(58));
    provider.tables[0].entries = overlay_entries(
        &provider,
        first_offsets(p11scope_ebpf_common::MAX_SLOTS + 1),
    );
    let mut pins = overlay_pins(&[(provider.key, OVERLAY_SHA, 1)]);
    own_all_raws(&mut pins);
    pins.prove_scanned_entries_for_test(std::slice::from_ref(&provider));
    let mut engine = Engine::empty();
    let candidate = engine
        .live_candidate(pins, vec![provider.clone()], Vec::new())
        .expect("the over-budget rebuild");
    let object = candidate
        .pinned
        .id_for_scanned(&provider, provider.key, &provider.path)
        .expect("the provider is pinned");
    assert_eq!(
        candidate.plan.modules_skipped.len(),
        1,
        "{:?}",
        candidate.plan.modules_skipped
    );
    assert!(
        !candidate.plan.object_awaits_publication(object),
        "a crowded provider is capacity, never awaiting: {:?}",
        candidate.plan.modules_skipped
    );
    let seed = CountOnlySeedWork {
        object,
        object_path: provider.path.clone(),
        file_offset: 0x10000,
    };
    assert!(
        !seed_without_owner_is_terminal(&candidate, &seed),
        "a capacity-refused seed stays incomplete: {:?}",
        candidate.plan.modules_skipped
    );
}

/// The start gate keeps reading gap text for hand-built plans (which
/// carry gaps without refused records): awaiting text starts PARTIAL,
/// a reworded gap is fatal. Pins the disclosed fallback.
#[test]
fn start_gate_falls_back_to_gap_text_for_hand_built_plans() {
    let mut plan = plan_with(0, 1);
    assert_eq!(plan.refused_modules_typed().count(), 0);
    plan.modules_skipped[0].reason = format!(
        "none is published yet {}",
        plan::CLOSURE_ARRAY_NOTE_DETAILED
    );
    assert!(
        plan::is_closure_awaiting_publication(&plan.modules_skipped[0].reason),
        "awaiting text: {}",
        plan.modules_skipped[0].reason
    );
    assert_eq!(
        refusal_error(&plan),
        None,
        "awaiting text starts PARTIAL via the fallback"
    );
    plan.modules_skipped[0].reason = "a reworded gap that names no rule".to_string();
    assert!(
        !plan::is_closure_awaiting_publication(&plan.modules_skipped[0].reason),
        "reworded text names no rule"
    );
    let error = refusal_error(&plan).expect("a reworded hand-built gap is fatal via the fallback");
    assert!(error.contains("nothing to attach"), "{error}");
}
fn unpublished_closure_seed() -> (Engine, LiveCandidate, CountOnlySeedWork) {
    let published_source = p11kit_like_64_table_module();
    let mut closure = published_source.clone();
    closure.interfaces.clear();
    let mut pins = overlay_pins(&[(closure.key, OVERLAY_SHA, 1)]);
    own_all_raws(&mut pins);
    pins.prove_scanned_entries_for_test(std::slice::from_ref(&closure));
    let mut engine = Engine::empty();
    let candidate = engine
        .live_candidate(pins, vec![closure.clone()], Vec::new())
        .expect("the unpublished rebuild");
    let object = candidate
        .pinned
        .id_for_scanned(&closure, closure.key, &closure.path)
        .expect("the closure is pinned");
    assert!(
        plan::is_closure_awaiting_publication(&candidate.plan.modules_skipped[0].reason),
        "starts unpublished: {}",
        candidate.plan.modules_skipped[0].reason
    );
    let seed = CountOnlySeedWork {
        object,
        object_path: closure.path.clone(),
        file_offset: 0x10000,
    };
    (engine, candidate, seed)
}

/// A loader cycle whose only incompleteness is an unpublished closure
/// completes: the awaiting seed places terminal, never partial.
#[test]
fn loader_seed_for_an_unpublished_closure_places_terminal() {
    let (_, mut candidate, seed) = unpublished_closure_seed();
    assert_eq!(
        place_count_only_seed(&mut candidate, &seed),
        SeedPlacement::Terminal,
        "the unpublished closure's seed is terminal for the cycle"
    );
}
fn refused_closure_seed() -> (Engine, LiveCandidate, CountOnlySeedWork) {
    let published_source = p11kit_like_64_table_module();
    let closure = published_source.clone();
    let crowded = p11scope_ebpf_common::MAX_SLOTS - 312;
    let mut provider = overlay_module(overlay_key(58));
    provider.tables[0].entries = overlay_entries(&provider, first_offsets(crowded));
    let mut published = closure.clone();
    let link = published_source.interfaces[0].clone();
    published.interfaces = vec![link.clone(), link.clone(), link.clone(), link];
    for (index, interface) in published.interfaces.iter_mut().enumerate() {
        interface.index = index;
        interface.table = Some(60 + index);
    }
    let mut engine = Engine::empty();
    let mut candidate_pins = overlay_pins(&[(closure.key, OVERLAY_SHA, 1)]);
    let mut provider_pins = overlay_pins(&[(provider.key, "c3a91d07", 1)]);
    own_all_raws(&mut candidate_pins);
    own_all_raws(&mut provider_pins);
    let skipped = candidate_pins.absorb(provider_pins);
    candidate_pins.prove_scanned_entries_for_test(&[published.clone(), provider.clone()]);
    let candidate = engine
        .live_candidate(candidate_pins, vec![published, provider], skipped)
        .expect("the crowded rebuild");
    let object = candidate
        .pinned
        .id_for_scanned(&closure, closure.key, &closure.path)
        .expect("the closure is pinned");
    assert!(
        candidate
            .plan
            .modules_skipped
            .iter()
            .any(|skip| plan::is_closure_array_refusal(&skip.reason)),
        "the crowded closure is refused: {:?}",
        candidate.plan.modules_skipped
    );
    assert!(
        !candidate.plan.object_awaits_publication(object),
        "a refused closure awaits nothing"
    );
    let seed = CountOnlySeedWork {
        object,
        object_path: closure.path.clone(),
        file_offset: 0x10000,
    };
    (engine, candidate, seed)
}

/// ...but a seed the solver selected aside stays partial: the exemption
/// never masks a solver-selected loss.
#[test]
fn loader_seed_for_a_refused_closure_stays_partial() {
    let (_, mut candidate, seed) = refused_closure_seed();
    assert!(
        matches!(
            place_count_only_seed(&mut candidate, &seed),
            SeedPlacement::Partial(_)
        ),
        "the refused closure's seed stays partial"
    );
}

/// The pause-completeness twin: terminal seeds never poison the cycle's
/// required-complete, so a cycle whose only incompleteness is an
/// unpublished closure completes; a partial seed clears it and marks the
/// named gap.
#[test]
fn loader_terminal_seeds_keep_required_complete() {
    let (mut engine, mut candidate, seed) = unpublished_closure_seed();
    let kept = engine.place_count_only_seeds(&mut candidate, &[seed], true);
    assert!(
        kept,
        "terminal seeds must not poison the cycle's required-complete"
    );
    assert!(
        engine.publish.counters.object_skips.is_empty(),
        "a terminal seed marks no partial gap: {:?}",
        engine.publish.counters.object_skips
    );
}

#[test]
fn loader_partial_seed_clears_required_complete() {
    let (mut engine, mut candidate, seed) = refused_closure_seed();
    let kept = engine.place_count_only_seeds(&mut candidate, &[seed], true);
    assert!(
        !kept,
        "a partial seed must clear the cycle's required-complete"
    );
    assert_eq!(
        engine.publish.counters.object_skips.len(),
        1,
        "the partial seed marks its named gap"
    );
}

#[test]
fn start_attempt_stages_initial_facts_before_active_cleanup() {
    let (mut engine, _, _, _) = engine_with_overlay(56);
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    assert!(engine.publish.capture_facts.history.modules.is_empty());
    let snapshot = engine.begin_start_capture_attempt().unwrap();
    engine.publish.plan = plan::build_from_reconciled_modules(&[]);
    engine.publish.pinned = PinnedObjects::empty();
    engine.publish.modules.clear();
    engine.publish_current_capture_facts().unwrap();
    engine
        .finish_start_capture_attempt(snapshot, Ok(()))
        .unwrap();
    assert_eq!(engine.publish.discovery.modules.len(), 1);
    assert_eq!(engine.publish.plan.entries_seen, 1);
}

#[test]
fn failed_start_restores_prior_aggregate_owner_after_cleanup() {
    let (mut engine, _, _, _) = engine_with_overlay(54);
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    engine.publish_current_capture_facts().unwrap();
    let owner = engine.publish.plan.module_of_slot(0);
    let snapshot = engine.begin_start_capture_attempt().unwrap();
    let mut shared = engine.publish.plan.slots[0].clone();
    shared.module_ids.push(plan::ModuleId(99));
    let candidate = plan::AttachPlan::from_slots(vec![shared]);
    assert!(engine.latch_candidate_ambiguity(&candidate));
    assert_eq!(engine.publish.plan.module_of_slot(0), None);
    let cleanup_ran = Cell::new(false);
    cleanup_ran.set(true);
    let result: Result<()> =
        engine.finish_start_capture_attempt(snapshot, Err(anyhow!("late loader failure")));
    assert!(result.is_err());
    assert!(cleanup_ran.get());
    assert_eq!(engine.publish.plan.module_of_slot(0), owner);
    assert_eq!(engine.publish.plan.module_ambiguous, 0);
    assert_eq!(engine.publish.discovery.modules.len(), 1);
}

#[test]
fn interface_truncation_is_recorded_once_for_a_17_entry_invocation() {
    use p11scope_ebpf_common::DISCOVERY_INTERFACES;
    let records: Vec<DiscoveryRecord> = (0..DISCOVERY_INTERFACES)
        .map(|index| {
            let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
            record.kind = DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN;
            record.interface_index = index;
            record.announced_count = u32::from(DISCOVERY_INTERFACES) + 1;
            record
        })
        .collect();
    assert_eq!(
        records
            .iter()
            .filter(|record| interface_list_is_truncated(record))
            .count(),
        1,
        "only index zero owns the finite userspace truncation contribution"
    );
}

#[test]
fn causal_gap_stays_none_after_loss_then_later_record() {
    let module = timing_key(0);
    let mut timings = CausalTimings::default();
    timings.invalidate();
    timings.observe(&module, 20);
    timings.complete(&module, 50);
    assert_eq!(timings.gap_ns(&module), None);
    let mut intact = CausalTimings::default();
    intact.observe(&module, 20);
    intact.observe(&module, 40);
    intact.complete(&module, 50);
    assert_eq!(
        intact.gap_ns(&module),
        Some(30),
        "a later hit cannot replace the first accepted causal timestamp"
    );
}

#[test]
fn causal_timing_does_not_follow_a_reused_candidate_module_id() {
    let first = timing_key(0);
    let second = timing_key(1);
    assert_ne!(first, second);
    let mut timings = CausalTimings::default();
    timings.observe(&first, 10);
    timings.lose(&first);
    timings.observe(&second, 20);
    timings.complete(&second, 30);
    timings.observe(&first, 40);
    timings.complete(&first, 50);
    assert_eq!(timings.gap_ns(&second), Some(10));
    assert_eq!(
        timings.gap_ns(&first),
        None,
        "the refused physical module keeps its loss after reappearance"
    );
}

#[test]
fn live_overlay_peer_keeps_one_stable_slot_without_new_attach_work() {
    let (mut engine, first, original, _) = engine_with_overlay(104);
    let second = overlay_module(overlay_key(102));
    let mut candidate_pins = engine.publish.pinned.clone();
    let mut second_pins = overlay_pins(&[(second.key, OVERLAY_SHA, 1)]);
    own_all_raws(&mut second_pins);
    let skipped = candidate_pins.absorb(second_pins);
    candidate_pins.prove_scanned_entries_for_test(&[first.clone(), second.clone()]);
    let candidate = engine
        .live_candidate(candidate_pins, vec![first.clone(), second.clone()], skipped)
        .unwrap();
    assert_eq!(
        candidate
            .pinned
            .id_for_scanned(&first, first.key, &first.path),
        Some(original)
    );
    assert_eq!(
        candidate
            .pinned
            .id_for_scanned(&second, second.key, &second.path),
        Some(original),
        "the later overlay peer must use the already committed canonical ID"
    );
    assert_eq!(candidate.plan.modules.len(), 1);
    assert_eq!(candidate.plan.slots.len(), 1);
    assert!(candidate.delta.new.is_empty());
    assert_eq!(engine.publish.counters.object_skips.len(), 1);
}

#[test]
fn same_key_overlay_uncertainty_keeps_causal_timing_null() {
    let (mut engine, module, _, kept_timing) = engine_with_overlay(102);
    engine.timings.observe(&kept_timing, 10);
    engine.timings.complete(&kept_timing, 20);
    assert_eq!(engine.timings.gap_ns(&kept_timing), Some(10));
    // The peer from another mount table is another overlay instance (another
    // file); the same file would take the same-open-file path with no skip.
    let dir = tempfile::tempdir().unwrap();
    let mut incoming = overlay_view_pin(&module, 999, OVERLAY_SHA, 1, true);
    overlay_reback(&mut incoming, &overlay_backing_file(&dir, "peer.so"));
    own_all_raws(&mut incoming);
    let incoming_object = incoming
        .id_for_scanned(&module, module.key, &module.path)
        .unwrap();
    let incoming_timing = incoming.owned_timing_key(incoming_object).unwrap();
    assert_ne!(kept_timing, incoming_timing);
    let mut candidate_pins = engine.publish.pinned.clone();
    let skipped = candidate_pins.absorb(incoming);
    assert_eq!(skipped.len(), 1, "the accepted heuristic stays explicit");
    let candidate = engine
        .live_candidate(candidate_pins, vec![module.clone()], skipped)
        .unwrap();
    let observed = candidate_timing_keys(&candidate, std::slice::from_ref(&module));
    engine.observe_causal_timing(&observed, 30);
    engine.complete_causal_timing(&observed, Some(40));
    engine.timings.observe(&incoming_timing, 35);
    engine.timings.complete(&incoming_timing, 45);
    assert_eq!(engine.timings.gap_ns(&kept_timing), None);
    assert_eq!(engine.timings.gap_ns(&incoming_timing), None);
}

#[test]
fn causal_completion_tracks_the_last_new_required_attachment() {
    let module = timing_key(0);
    let mut timings = CausalTimings::default();
    timings.observe(&module, 10);
    timings.complete(&module, 12);
    timings.observe(&module, 20);
    timings.complete(&module, 25);
    assert_eq!(
        timings.gap_ns(&module),
        Some(15),
        "completion advances after later genuinely new required work"
    );
}

#[test]
fn accepted_causal_observation_is_independent_from_candidate_work() {
    let (raw_modules, mut pinned) = pinned_owned_fixture();
    let modules = reconcile_for_test(&raw_modules, &mut pinned);
    let mut engine = Engine::empty();
    engine.publish.plan = plan::build_from_reconciled_modules(&modules);
    engine.publish.pinned = pinned;
    engine.publish.modules = modules;
    let candidate = engine
        .live_candidate(engine.publish.pinned.clone(), raw_modules.clone(), Vec::new())
        .unwrap();
    assert!(candidate.delta.new.is_empty());
    assert!(candidate.delta.replace.is_empty());
    let observed = candidate_timing_keys(&candidate, &raw_modules);
    assert_eq!(observed.len(), 1, "the stable duplicate still has an owner");
    engine.observe_causal_timing(&observed, 10);
    assert_eq!(engine.timings.gap_ns(observed.first().unwrap()), None);
    engine.observe_causal_timing(&observed, 30);
    engine.record_apply_timing(&ApplyOutcome {
        static_completions: vec![(observed.clone(), Some(40))],
        ..ApplyOutcome::default()
    });
    assert_eq!(
        engine.timings.gap_ns(observed.first().unwrap()),
        Some(30),
        "later work keeps the earlier accepted observation"
    );
    engine.observe_causal_timing(&observed, 50);
    assert_eq!(engine.timings.gap_ns(observed.first().unwrap()), Some(30));
    engine.invalidate_causal_timing();
    engine.observe_causal_timing(&observed, 60);
    engine.complete_causal_timing(&observed, Some(70));
    assert_eq!(engine.timings.gap_ns(observed.first().unwrap()), None);
}

#[test]
fn each_module_uses_its_own_immediate_attach_completion() {
    let first = timing_key(0);
    let second = timing_key(1);
    let mut engine = Engine::empty();
    engine.timings.observe(&first, 10);
    engine.timings.observe(&second, 10);
    engine.complete_causal_timing(&[first.clone()].into_iter().collect(), Some(20));
    engine.complete_causal_timing(&[second.clone()].into_iter().collect(), Some(35));
    assert_eq!(engine.timings.gap_ns(&first), Some(10));
    assert_eq!(engine.timings.gap_ns(&second), Some(25));
}

#[test]
fn generation_precheck_reports_exact_missing_view_ids() {
    let current = ProcessView::open(ProcessViewId::for_test(2), std::process::id()).unwrap();
    let expected: BTreeSet<_> = [ProcessViewId::for_test(9)].into_iter().collect();
    let requested: BTreeSet<_> = [current.id(), ProcessViewId::for_test(9)].into_iter().collect();
    assert_eq!(
        stale_process_views(&[current], &[], &requested),
        expected,
        "callers need the exact stale identity for terminal cleanup and refresh"
    );
}

#[test]
fn lifecycle_records_bind_once_to_the_admitted_process_view() {
    let view = ProcessView::open(ProcessViewId::for_test(12), std::process::id()).unwrap();
    let admitted = view.admitted_ns();
    let pid = view.pid();
    assert_eq!(
        lifecycle_retirement(
            &[view],
            pid,
            admitted.saturating_sub(1),
            DISCOVERY_KIND_LEADER_EXIT,
        ),
        None,
        "a delayed record from before this retained generation cannot retire it"
    );
    let view = ProcessView::open(ProcessViewId::for_test(13), std::process::id()).unwrap();
    assert_eq!(
        lifecycle_retirement(&[view], pid, u64::MAX, DISCOVERY_KIND_EXEC),
        Some((ProcessViewId::for_test(13), RetirementCause::ExecRefresh))
    );
    let view = ProcessView::open(ProcessViewId::for_test(14), std::process::id()).unwrap();
    assert_eq!(
        lifecycle_retirement(&[view], pid, u64::MAX, DISCOVERY_KIND_LEADER_EXIT),
        Some((ProcessViewId::for_test(14), RetirementCause::ExpectedRemoval))
    );
}

/// A later finding never weakens a view's retirement cause and a stronger
/// one replaces it: a generation lost while an expected removal is carried
/// out is still named as lost.
#[test]
fn a_stronger_retirement_finding_replaces_the_queued_cause() {
    use RetirementCause::{ExecRefresh, ExpectedRemoval, GenerationLost};
    let view = ProcessViewId::for_test(4);
    for (queued, found, kept) in [
        (ExpectedRemoval, GenerationLost, GenerationLost),
        (ExecRefresh, ExpectedRemoval, ExpectedRemoval),
        (GenerationLost, ExpectedRemoval, GenerationLost),
        (ExecRefresh, ExecRefresh, ExecRefresh),
    ] {
        let mut engine = Engine::empty();
        engine.retire.intend(view, queued);
        engine.retire.intend(view, found);
        assert_eq!(engine.retire.intent(view), Some(kept), "{queued:?} then {found:?}");
    }
}
