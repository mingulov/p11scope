
#[test]
fn selection_unknown_result_flags_remain_factual_without_authority() {
    let (_fixture, mut engine, _session, binding) = attached_selection_route();
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_INTERFACE_RETURN;
    record.pid_tgid = u64::from(engine.view_table.views[0].pid()) << 32;
    record.case_id = DISCOVERY_NAME_EXACT_STANDARD;
    record.interface_index = DISCOVERY_VERSION_V3_0;
    record.name_class = DISCOVERY_NAME_EXACT_STANDARD;
    record.selection_version_class = DISCOVERY_VERSION_V3_0;
    record.interface_flags = p11scope_ebpf_common::DISCOVERY_INTERFACE_FLAGS_OTHER;
    record.table_ptr = selection_provider_address(&engine, binding);
    record.binding_id = binding.id;

    assert_eq!(
        engine.process_selection_record(&QueuedDiscoveryRecord {
            record,
            terminal_owner: None,
            terminal_exports: Vec::new(),
        }),
        DiscoveryRecordOutcome::applied(false, true)
    );
    assert_eq!(
        engine.publish.capture_facts.history.selections[0]
            .result
            .as_ref()
            .unwrap()
            .flags,
        p11scope_ebpf_common::DISCOVERY_INTERFACE_FLAGS_OTHER
    );
    assert!(engine.selection.selection_claims.is_empty());
    assert!(engine.selection.selection_tables.is_empty());
    assert!(!engine.publish.capture_facts.history.selection_truncated);
}

#[test]
fn c_get_interface_selection_exact_match_keeps_inventory_aliases() {
    let (_fixture, mut engine, _session, binding) = attached_selection_route();
    let pid = engine.view_table.views[0].pid();
    let provider = engine.publish.pinned.summary(binding.object).unwrap().key;
    let maps = parse_maps(&std::fs::read(format!("/proc/{pid}/maps")).unwrap()).unwrap();
    let map_index = MapIndex::new(&maps).expect("the target maps snapshot is valid");
    let address = maps
        .iter()
        .find(|mapping| ObjectKey::of(mapping) == provider)
        .unwrap()
        .start;
    let table_file_offset = match map_index.resolve(address) {
        Resolved::File { file_offset, .. } => file_offset,
        _ => unreachable!(),
    };
    engine.publish.modules[0].scanned.tables.push(ScannedTable {
        version: (3, 0),
        walk: "full",
        entries: Vec::new(),
        null_entries: vec!["C_Initialize"],
        unpinned: Vec::new(),
        address,
        file_offset: Some(table_file_offset),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    });
    engine.publish.modules[0].entry_objects.push(Vec::new());
    engine.publish.modules[0].forward_verified.push(Vec::new());
    engine.publish.modules[0].scanned.interfaces.extend([
        ScannedInterface {
            index: 0,
            name_class: "exact_standard",
            name_lossy: None,
            name_private: Some(b"PKCS 11".to_vec()),
            flags: 0,
            table: Some(0),
        },
        ScannedInterface {
            index: 1,
            name_class: "exact_standard",
            name_lossy: None,
            name_private: Some(b"PKCS 11".to_vec()),
            flags: 1,
            table: Some(0),
        },
    ]);
    engine.publish_current_capture_facts().unwrap();
    let before_plan = engine.publish.plan.clone();

    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_INTERFACE_RETURN;
    record.pid_tgid = u64::from(pid) << 32;
    record.case_id = DISCOVERY_NAME_EXACT_STANDARD;
    record.interface_index = DISCOVERY_VERSION_V3_0;
    record.request_flags = 1;
    record.name_class = DISCOVERY_NAME_EXACT_STANDARD;
    record.selection_version_class = DISCOVERY_VERSION_V3_0;
    record.interface_flags = 1;
    record.table_ptr = address;
    record.binding_id = binding.id;
    assert_eq!(
        engine.process_selection_record(&QueuedDiscoveryRecord {
            record,
            terminal_owner: None,
            terminal_exports: Vec::new(),
        }),
        DiscoveryRecordOutcome::applied(false, true)
    );

    let tuple = engine.publish.capture_facts.history.selections.last().unwrap();
    assert_eq!(tuple.inventory_matches.len(), 3);
    assert_eq!(
        tuple
            .inventory_matches
            .iter()
            .filter(|matched| matched.name_agrees)
            .count(),
        2,
        "legacy has no name while both interface aliases remain distinct"
    );
    assert!(
        tuple
            .inventory_matches
            .iter()
            .all(|matched| matched.version_agrees)
    );
    let provider_module = tuple.module;
    assert_eq!(engine.publish.plan, before_plan);

    record.name_class = DISCOVERY_NAME_UNREADABLE;
    engine.process_selection_record(&QueuedDiscoveryRecord {
        record,
        terminal_owner: None,
        terminal_exports: Vec::new(),
    });
    assert!(
        engine.publish.capture_facts.history.selections[1]
            .inventory_matches
            .iter()
            .all(|matched| !matched.name_agrees),
        "unreadable classifications never agree"
    );

    record.name_class = DISCOVERY_NAME_EXACT_STANDARD;
    let losses = engine.publish.capture_facts.history.losses.len();
    record.table_ptr = maps
        .iter()
        .find(|mapping| ObjectKey::of(mapping) != provider)
        .unwrap()
        .start;
    engine.process_selection_record(&QueuedDiscoveryRecord {
        record,
        terminal_owner: None,
        terminal_exports: Vec::new(),
    });
    let foreign = engine.publish.capture_facts.history.selections.last().unwrap();
    assert_eq!(
        foreign.module, provider_module,
        "the hook owner stays the provider"
    );
    assert!(
        foreign.inventory_matches.is_empty(),
        "a returned pointer in another object never becomes an inventory match"
    );
    assert_eq!(engine.publish.capture_facts.history.losses.len(), losses + 1);
    assert!(
        engine.publish.capture_facts.history.losses.values().any(|loss| {
            loss.reason == "a successful selection result matched no inventory table"
        })
    );

    record.table_ptr = address;
    let original_key = engine
        .publish.capture_facts
        .history
        .selection_inventory
        .keys()
        .next()
        .unwrap()
        .clone();
    let surfaces = engine
        .publish.capture_facts
        .history
        .selection_inventory
        .remove(&original_key)
        .unwrap();
    let mut wrong_offset = original_key;
    wrong_offset.file_offset = wrong_offset.file_offset.saturating_add(1);
    engine
        .publish.capture_facts
        .history
        .selection_inventory
        .insert(wrong_offset, surfaces);
    engine.process_selection_record(&QueuedDiscoveryRecord {
        record,
        terminal_owner: None,
        terminal_exports: Vec::new(),
    });
    let unmatched = engine
        .publish.capture_facts
        .history
        .selections
        .iter()
        .find(|tuple| {
            tuple.result.is_some()
                && tuple.inventory_matches.is_empty()
                && tuple.request.flags == record.request_flags
        })
        .unwrap();
    assert_eq!(
        unmatched.count, 2,
        "the same inode and address cannot recover a stale table offset"
    );
}

#[test]
fn selection_facts_follow_capture_stage_commit_and_rollback() {
    let tuple = LiveSelectionTuple {
        module: plan::ModuleId(7),
        request: SelectionRequest {
            name: SelectionNameClass::Null,
            version: SelectionVersionClass::Null,
            flags: 0,
        },
        rv: 1,
        result: None,
        inventory_matches: Vec::new(),
        authority: SelectionAuthority::None,
        count: 1,
    };
    let mut facts = CaptureFacts::default();
    let provider = timing_key(0);
    let selection_surfaces = |start: usize, count: usize| {
        canonical_inventory_keys(
            (start..start + count)
                .map(|offset| InventorySurfaceBase {
                    provider: provider.clone(),
                    table_file_offset: offset as u64,
                    kind: InventorySurfaceKind::Interface,
                    name: PrivateSelectionName::ExactStandard,
                    version: SelectionVersionClass::V3_0,
                    flags: 0,
                    manifest_identity: None,
                })
                .collect(),
        )
    };
    let baseline_surfaces = facts.history.selection_surfaces.clone();
    let baseline_inventory = facts.history.selection_inventory.clone();
    let baseline_losses = facts.history.losses.clone();
    facts.begin_stage().unwrap();
    assert_eq!(
        admit_inventory_keys(
            facts.visible_history_mut(),
            selection_surfaces(0, MAX_LIVE_SELECTION_SURFACES),
        )
        .len(),
        MAX_LIVE_SELECTION_SURFACES
    );
    assert!(
        admit_inventory_keys(
            facts.visible_history_mut(),
            selection_surfaces(MAX_LIVE_SELECTION_SURFACES, 1),
        )
        .is_empty()
    );
    for flags in 0..17 {
        let mut distinct = tuple.clone();
        distinct.request.flags = flags;
        facts.record_selection(distinct, false);
    }
    let mut other_provider = tuple.clone();
    other_provider.module = plan::ModuleId(8);
    facts.record_selection(other_provider, false);
    assert_eq!(facts.visible_history().selections.len(), 16);
    assert!(facts.visible_history().selection_truncated);
    assert_eq!(facts.visible_history().losses.len(), 1);
    facts.rollback_stage();
    assert!(facts.history.selections.is_empty());
    assert_eq!(facts.history.selection_surfaces, baseline_surfaces);
    assert_eq!(facts.history.selection_inventory, baseline_inventory);
    assert_eq!(facts.history.losses, baseline_losses);
    assert!(!facts.history.selection_truncated);

    facts.begin_stage().unwrap();
    assert_eq!(
        admit_inventory_keys(
            facts.visible_history_mut(),
            selection_surfaces(0, MAX_LIVE_SELECTION_SURFACES),
        )
        .len(),
        MAX_LIVE_SELECTION_SURFACES
    );
    assert!(
        admit_inventory_keys(
            facts.visible_history_mut(),
            selection_surfaces(MAX_LIVE_SELECTION_SURFACES, 1),
        )
        .is_empty()
    );
    for flags in 0..17 {
        let mut distinct = tuple.clone();
        distinct.request.flags = flags;
        facts.record_selection(distinct, false);
    }
    let mut other_provider = tuple;
    other_provider.module = plan::ModuleId(8);
    facts.record_selection(other_provider, false);
    facts.commit_stage().unwrap();
    assert_eq!(
        facts.history.selection_surfaces.len(),
        MAX_LIVE_SELECTION_SURFACES
    );
    assert_eq!(facts.history.selections.len(), 16);
    assert!(facts.history.selection_truncated);
    assert_eq!(facts.history.losses.len(), 1);
}

#[test]
fn terminal_selection_success_survives_view_loss_as_unmatched_fact() {
    let (_fixture, mut engine, _session, binding) = attached_selection_route();
    engine
        .selection.selection_bindings
        .get_mut(&binding.id)
        .unwrap()
        .retired = true;
    engine.loader_registry.tombstone(binding.context).unwrap();
    engine.view_table.views.clear();
    let identity = DynamicExportIdentity {
        object: binding.object,
        file_offset: binding.file_offset,
        cookie: binding.id,
        abi: binding.abi,
    };
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_INTERFACE_RETURN;
    record.case_id = DISCOVERY_NAME_EXACT_STANDARD;
    record.interface_index = DISCOVERY_VERSION_V3_0;
    record.name_class = DISCOVERY_NAME_EXACT_STANDARD;
    record.selection_version_class = DISCOVERY_VERSION_V3_0;
    record.table_ptr = 0x1000;
    record.binding_id = binding.id;

    assert_eq!(
        engine
            .process_selection_record(&tagged_by_authority(binding.context, &[identity], record,)),
        DiscoveryRecordOutcome::applied(false, true)
    );
    let tuple = engine.publish.capture_facts.history.selections.last().unwrap();
    assert!(tuple.result.is_some());
    assert!(tuple.inventory_matches.is_empty());
    assert!(engine.publish.capture_facts.history.losses.values().any(|loss| {
        loss.reason == "a terminal selection result had no stable live table assessment"
    }));
    assert!(engine.selection.selection_claims.is_empty());
    assert!(engine.selection.selection_tables.is_empty());
}

#[test]
fn selection_occurrences_keep_canonical_null_and_alias_ordinals() {
    let mut engine = Engine::empty();
    let provider = timing_key(0);
    let table = ScannedTable {
        version: (3, 0),
        walk: "full",
        entries: vec![
            ScannedEntry {
                name: "C_Finalize",
                object: plan::TEST_OBJECT,
                object_path: "/provider.so".into(),
                file_offset: 0x40,
            },
            ScannedEntry {
                name: "C_GetInfo",
                object: plan::TEST_OBJECT,
                object_path: "/provider.so".into(),
                file_offset: 0x40,
            },
        ],
        null_entries: vec!["C_Initialize"],
        unpinned: Vec::new(),
        address: 0,
        file_offset: Some(0x20),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };

    engine.record_selection_occurrences(plan::ModuleId(7), provider, &table);

    let occurrences: Vec<_> = engine
        .publish.capture_facts
        .history
        .decoded
        .iter()
        .filter_map(|occurrence| match occurrence {
            DecodedOccurrence::Selection {
                ordinal,
                name,
                object,
                ..
            } => Some((*ordinal, *name, object.is_some())),
            _ => None,
        })
        .collect();
    assert_eq!(occurrences.len(), 3);
    assert!(occurrences.contains(&(
        crate::kinds::function_id("C_Initialize").unwrap() as u16,
        "C_Initialize",
        false,
    )));
    assert!(occurrences.contains(&(
        crate::kinds::function_id("C_Finalize").unwrap() as u16,
        "C_Finalize",
        true,
    )));
    assert!(occurrences.contains(&(
        crate::kinds::function_id("C_GetInfo").unwrap() as u16,
        "C_GetInfo",
        true,
    )));
}

#[test]
fn selection_semantic_key_reuses_same_table_and_refuses_changed_targets() {
    let (_fixture, mut engine, _session, binding) = attached_selection_route();
    let provider = engine.publish.pinned.owned_timing_key(binding.object).unwrap();
    let result = SelectionRequest {
        name: SelectionNameClass::ExactStandard,
        version: SelectionVersionClass::V3_0,
        flags: 0,
    };
    let first = selection_only_table(
        &engine,
        binding,
        0x20,
        &[("C_Initialize", 0x100), ("C_Finalize", 0x108)],
        Vec::new(),
    );
    let (claims, tables, _) = engine
        .propose_selection_claim(&binding, provider.clone(), &first, &result)
        .unwrap();
    engine.selection.selection_claims = claims.clone();
    engine.selection.selection_tables = tables.clone();

    let (same_claims, same_tables, _) = engine
        .propose_selection_claim(&binding, provider.clone(), &first, &result)
        .unwrap();
    assert_eq!(same_claims, claims);
    assert_eq!(same_tables, tables);

    engine.selection.selection_claims.clear();
    assert_eq!(engine.selection.selection_tables, tables);

    let changed = selection_only_table(
        &engine,
        binding,
        0x20,
        &[("C_Initialize", 0x100), ("C_Finalize", 0x110)],
        Vec::new(),
    );
    assert!(
        engine
            .propose_selection_claim(&binding, provider, &changed, &result)
            .is_none()
    );
    assert!(engine.selection.selection_claims.is_empty());
    assert_eq!(engine.selection.selection_tables, tables);
    assert!(engine.publish.capture_facts.history.selection_truncated);

    // A refused authority says so as well.
    engine.publish.capture_facts.history.selection_truncated = false;
    let key = tables.keys().next().expect("one table is known").clone();
    engine.refuse_selection_authority_for(&key, "twin refusal");
    assert!(engine.publish.capture_facts.history.selection_truncated);
}

#[test]
fn selection_table_partial_attach_rolls_back_the_successful_prefix() {
    let (_fixture, mut engine, mut session, binding) = attached_selection_route();
    let provider = engine.publish.pinned.owned_timing_key(binding.object).unwrap();
    let table = selection_only_table(
        &engine,
        binding,
        0x20,
        &[("C_Initialize", 0x100), ("C_Finalize", 0x108)],
        Vec::new(),
    );
    let result = SelectionRequest {
        name: SelectionNameClass::ExactStandard,
        version: SelectionVersionClass::V3_0,
        flags: 0,
    };
    let (claims, tables, pending) = engine
        .propose_selection_claim(&binding, provider, &table, &result)
        .unwrap();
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
        .unwrap();
    assert_eq!(candidate.delta.new.len(), 2);
    let successful_prefix = candidate.delta.new[0].index;
    let failed = candidate.delta.new[1].index;
    session.fail_target_slots([failed]);
    session.failed_cleanup_slot_indices.clear();

    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut true, false, &[])
        .unwrap();

    assert!(!outcome.selection_authorized);
    assert!(engine.selection.selection_claims.is_empty());
    assert!(engine.selection.selection_tables.is_empty());
    assert!(
        engine
            .publish.plan
            .slots
            .iter()
            .filter(|slot| matches!(slot.file_offset, 0x100 | 0x108))
            .all(|slot| !engine.publish.plan.is_active(slot.index))
    );
    assert_eq!(session.attached_slots.last(), Some(&2));
    assert_eq!(
        session.detached_slots.iter().rev().take(2).sum::<usize>(),
        2
    );
    assert_eq!(
        session.failed_cleanup_slot_indices,
        vec![vec![failed], vec![successful_prefix]],
        "both the failed target and the successful unaccepted prefix are cleanup, not retirement of accepted coverage"
    );
}

#[test]
fn selection_candidate_preflight_refusal_keeps_claims_and_latch_unchanged() {
    let (_fixture, mut engine, _session, binding) = attached_selection_route();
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
        .propose_selection_claim(
            &binding,
            engine.publish.pinned.owned_timing_key(binding.object).unwrap(),
            &table,
            &result,
        )
        .unwrap();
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
        .unwrap();
    let before_plan = engine.publish.plan.clone();
    let mut session = ScriptedSession::refusing_preflight();

    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut true, false, &[])
        .unwrap();

    assert!(!outcome.selection_authorized);
    assert_eq!(engine.publish.plan, before_plan);
    assert!(engine.selection.selection_claims.is_empty());
    assert!(engine.selection.selection_tables.is_empty());
    assert!(session.attached_slots.is_empty());
}

#[test]
fn selection_rollback_does_not_restore_a_latch_after_generation_loss() {
    let (_fixture, mut engine, _session, binding) = attached_selection_route();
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
    let provider = engine.publish.pinned.owned_timing_key(binding.object).unwrap();
    let (_, latched, _) = engine
        .propose_selection_claim(&binding, provider.clone(), &table, &result)
        .unwrap();
    engine.selection.selection_tables = latched;
    let (claims, tables, pending) = engine
        .propose_selection_claim(&binding, provider, &table, &result)
        .unwrap();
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
        .unwrap();
    let mut session = ScriptedSession::losing_generation_at_attach(engine.view_table.views[0].pid());

    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut true, false, &[])
        .unwrap();

    assert!(!outcome.selection_authorized);
    assert!(engine.selection.selection_claims.is_empty());
    assert!(engine.selection.selection_tables.is_empty());
}

#[test]
fn selection_inventory_keys_are_canonical_bounded_and_pruned() {
    let (_fixture, engine, _session, binding) = attached_selection_route();
    let provider = engine.publish.pinned.owned_timing_key(binding.object).unwrap();
    let base = |table_file_offset, name, flags| InventorySurfaceBase {
        provider: provider.clone(),
        table_file_offset,
        kind: InventorySurfaceKind::Interface,
        name,
        version: SelectionVersionClass::V3_0,
        flags,
        manifest_identity: None,
    };
    let first = base(0x20, PrivateSelectionName::Other(b"alpha".to_vec()), 0);
    let second = base(0x20, PrivateSelectionName::Other(b"beta".to_vec()), 1);
    assert_eq!(
        canonical_inventory_keys(vec![first.clone(), second.clone()]),
        canonical_inventory_keys(vec![second.clone(), first.clone()]),
        "enumeration order does not change canonical aliases"
    );
    assert_ne!(
        canonical_inventory_keys(vec![first.clone()]),
        canonical_inventory_keys(vec![second.clone()]),
        "private names and flags remain part of alias identity"
    );
    assert_ne!(
        canonical_inventory_keys(vec![first.clone()]),
        canonical_inventory_keys(vec![base(
            0x28,
            PrivateSelectionName::Other(b"alpha".to_vec()),
            0,
        )]),
        "the same apparent alias at another table offset stays distinct"
    );
    let duplicates = canonical_inventory_keys(vec![first.clone(), first]);
    assert_eq!(duplicates[0].duplicate, 0);
    assert_eq!(duplicates[1].duplicate, 1);

    let mut history = CaptureHistory::default();
    let first_512 = (0..MAX_LIVE_SELECTION_SURFACES)
        .map(|offset| base(offset as u64, PrivateSelectionName::ExactStandard, 0))
        .collect();
    assert_eq!(
        admit_inventory_keys(&mut history, canonical_inventory_keys(first_512)).len(),
        MAX_LIVE_SELECTION_SURFACES
    );
    let overflow = canonical_inventory_keys(vec![base(
        MAX_LIVE_SELECTION_SURFACES as u64,
        PrivateSelectionName::ExactStandard,
        0,
    )]);
    assert!(admit_inventory_keys(&mut history, overflow).is_empty());
    assert_eq!(
        history.selection_surfaces.len(),
        MAX_LIVE_SELECTION_SURFACES
    );
    assert!(history.selection_truncated);
    assert_eq!(history.losses.len(), 1);

    let surface = history.selection_surfaces.iter().next().unwrap().clone();
    for view in [ProcessViewId::for_test(1), ProcessViewId::for_test(2)] {
        history.selection_inventory.insert(
            ExactSelectionTable {
                view,
                provider: provider.clone(),
                address: 0x1000,
                file_offset: 0,
            },
            vec![surface.clone()],
        );
    }
    prune_selection_inventory(&mut history, &[ProcessViewId::for_test(2)].into_iter().collect());
    assert_eq!(history.selection_inventory.len(), 1);
    assert!(
        history
            .selection_inventory
            .keys()
            .all(|table| table.view == ProcessViewId::for_test(2))
    );

    let before = parse_maps(b"00001000-00002000 r--p 00000000 08:01 9 /opt/provider.so\n").unwrap();
    let remapped =
        parse_maps(b"00001000-00002000 r--p 00001000 08:01 9 /opt/provider.so\n").unwrap();
    assert!(!stable_selection_mapping(before.first(), remapped.first()));
}

#[test]
fn selection_assessment_rejects_remap_view_loss_and_pin_change() {
    // The bracket's verdict paired with the call order it took: the events
    // are the point of this test, since a bracket that reaches the right
    // answer without reading maps twice is not the bracket.
    type AssessOutcome = (Result<(Option<MapEntry>, Resolved), ()>, Vec<&'static str>);
    fn assess(
        table_ptr: u64,
        before: Vec<MapEntry>,
        after: Vec<MapEntry>,
        view_same: bool,
        pin_same: bool,
    ) -> AssessOutcome {
        let mut snapshots = [before, after].into_iter();
        let events = std::cell::RefCell::new(Vec::new());
        let result = selection_mapping_bracket(
            table_ptr,
            || {
                events.borrow_mut().push("maps");
                snapshots.next().ok_or(())
            },
            || {
                events.borrow_mut().push("view");
                view_same
            },
            || {
                events.borrow_mut().push("pin");
                pin_same
            },
        );
        // RefCell::replace, not into_inner: releases are reserved
        // for custody transfers (gate rule); this just moves names out.
        (result, events.replace(Vec::new()))
    }

    let stable = parse_maps(b"00001000-00002000 r--p 00000000 08:01 9 /opt/provider.so\n").unwrap();
    let remapped =
        parse_maps(b"00001000-00002000 r--p 00001000 08:01 9 /opt/provider.so\n").unwrap();
    let (result, events) = assess(0x1000, stable.clone(), remapped, true, true);
    assert!(result.is_err());
    assert_eq!(events, ["maps", "maps", "view", "pin"]);
    assert!(
        assess(0x1000, stable.clone(), stable.clone(), false, true)
            .0
            .is_err()
    );
    assert!(
        assess(0x1000, stable.clone(), stable.clone(), true, false)
            .0
            .is_err()
    );

    let (absent, events) = assess(0x3000, stable.clone(), stable.clone(), true, true);
    assert_eq!(absent, Ok((None, Resolved::Unmapped)));
    assert_eq!(events, ["maps", "maps", "view", "pin"]);

    let invalid = vec![
        MapEntry {
            start: 0x1000,
            end: 0x3000,
            file_offset: 0,
            permissions: *b"r--p",
            device: Device { major: 8, minor: 1 },
            inode: 9,
            raw_path: Some(b"/opt/provider.so".to_vec()),
        },
        MapEntry {
            start: 0x2000,
            end: 0x4000,
            file_offset: 0,
            permissions: *b"rw-p",
            device: Device { major: 0, minor: 0 },
            inode: 0,
            raw_path: None,
        },
    ];
    let (invalid_a, events) = assess(0x1000, invalid.clone(), stable.clone(), true, true);
    assert!(invalid_a.is_err());
    assert_eq!(events, ["maps"]);

    let (invalid_b, events) = assess(0x1000, stable, invalid, true, true);
    assert!(invalid_b.is_err());
    assert_eq!(events, ["maps", "maps"]);
}

#[test]
fn initial_export_generation_loss_queues_retirement_before_readiness() {
    let (_fixture, mut engine, mut session) = initial_export_route();
    let view = engine.view_table.views[0].id();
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

    assert!(!additions_allowed);
    assert!(pending.contains_key(&view));
    assert!(!closure.required_complete());
}

#[test]
fn rt_add_deferral_state_table_keeps_zero_ambiguous_and_defers_add_delete() {
    for (state, read_failures, expected_pending, expected_memory_scans) in
        [(0, 0, 0, 1), (0, 1, 0, 1), (1, 0, 1, 0), (2, 0, 1, 0)]
    {
        let (_fixture, mut engine, _context, mut record, mut session) = armed_seed_route(1);
        record.announced_count = state;
        session.counters.loader_state_read_failures = read_failures;

        apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();

        assert_eq!(
            engine.loader.pending_loader_scans.len(),
            expected_pending,
            "r_state={state}, read_failures={read_failures}"
        );
        assert_eq!(
            engine.loader.loader_memory_scan_attempts, expected_memory_scans,
            "r_state={state}, read_failures={read_failures}"
        );
        if state == 0 {
            let aggregate = engine.loader_discovery();
            assert_eq!(aggregate.dlopen_timing.qualified_pre_constructor, 0);
            assert_eq!(aggregate.dlopen_timing.known_pre_relocation, 0);
            assert_eq!(aggregate.dlopen_timing.unproven, 1);
            assert_eq!(aggregate.state_read_failures, read_failures);
        }
    }
}

/// Mutation caught: scanning before queuing `RT_ADD` races the loader, and
/// returning before the rest of the handler fails to arm standard exports.
#[test]
fn rt_add_deferral_authenticated_add_accounts_and_arms_without_memory_scan() {
    let (_fixture, mut engine, context, mut record, mut session) = armed_seed_route(1);
    record.announced_count = 1;

    let outcome = apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();

    assert!(outcome.required_complete);
    assert_eq!(engine.loader.loader_records_accepted, 1);
    assert_eq!(engine.loader.loader_memory_scan_attempts, 0);
    assert_eq!(session.dynamic_attach_calls.len(), 3);
    assert_eq!(
        engine
            .loader.pending_loader_scans
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        [PendingLoaderScanKey {
            view: ProcessViewId::for_test(0),
            context,
        }]
    );
    assert!(engine.loader.pending_loader_scans.len() <= crate::discovery::loader::MAX_LOADER_CONTEXTS);
}
