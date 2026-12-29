#[test]
fn manifest_selection_tables_enter_the_attach_transaction() {
    let (_fixture, view, mut module, mut pins) = loaded_seed_provider();
    let provider = pins.pinned().next().unwrap();
    let path = provider.path.to_string();
    let starts = function_starts(Path::new(&path));
    let base = starts[0];
    module.tables.push(ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: vec![ScannedEntry {
            name: "C_Initialize",
            object: provider.key,
            object_path: path.clone(),
            file_offset: base,
        }],
        null_entries: Vec::new(),
        unpinned: Vec::new(),
        address: 0,
        file_offset: Some(base),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    });

    let mut manifest = valid_manifest_for(&[PathBuf::from(&path)], &[0; 67]);
    for (index, function) in manifest.surfaces[0].functions.iter_mut().enumerate() {
        function.resolution = Resolution::Resolved {
            object: 0,
            file_offset: starts[index],
        };
    }
    let manifest_pins = pin_manifest_objects(&manifest).unwrap();
    assert!(pins.absorb(manifest_pins).is_empty());

    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Pid(view.pid());
    engine.view_table.ids.set_next(1);
    engine.view_table.views.push(view);
    engine.inputs.manifests.push(manifest.clone());
    engine.inputs.manifest_ordinals.push(0);
    let mut session = ScriptedSession::default();
    let initial = engine
        .live_candidate(pins, vec![module.clone()], Vec::new())
        .unwrap();
    engine
        .apply_candidate(&mut session, initial, &mut true, false, &[])
        .unwrap();
    let shared_inventory = starts[10];
    let inventory = engine
        .publish.plan
        .slots
        .iter_mut()
        .find(|slot| slot.file_offset == shared_inventory)
        .unwrap();
    assert_ne!(inventory.index, 0);
    inventory.descriptor_index = 0;
    inventory.semantics = p11scope_ebpf_common::SlotSemantics::COUNT_ONLY;
    let inventory = inventory.clone();
    let inventory_tables = engine.publish.plan.modules[0].tables.clone();
    let extra = starts[80];
    let removed_inventory = starts[1];
    manifest.surfaces[0]
        .functions
        .iter_mut()
        .find(|function| {
            matches!(
                function.resolution,
                Resolution::Resolved { file_offset, .. } if file_offset == removed_inventory
            )
        })
        .unwrap()
        .resolution = Resolution::NullPointer;

    let mut selection = manifest_selection_evidence(
        Version { major: 3, minor: 0 },
        &[
            ("C_Finalize", shared_inventory),
            ("C_GetInfo", extra),
            ("C_GetSlotList", starts[81]),
            ("C_GetMechanismList", starts[82]),
        ],
    );
    let mut survivor = manifest_selection_evidence(
        Version { major: 3, minor: 1 },
        &[("C_GetInfo", shared_inventory), ("C_GetSlotList", extra)],
    );
    survivor.tables[0].id = 1;
    for query in &mut survivor.queries {
        if query.selection_table.is_some() {
            query.selection_table = Some(1);
        }
    }
    let survivor_query = survivor
        .queries
        .into_iter()
        .find(|query| query.selection_table == Some(1))
        .unwrap();
    let survivor_key = (survivor_query.selector, survivor_query.request.flags);
    *selection
        .queries
        .iter_mut()
        .find(|query| (query.selector, query.request.flags) == survivor_key)
        .unwrap() = survivor_query;
    selection.tables.push(survivor.tables.pop().unwrap());
    manifest.selection_evidence = selection;
    let problems = crate::manifest_input::validate_structure(&manifest);
    assert!(problems.is_empty(), "{problems:?}");
    engine.inputs.manifests[0] = manifest;
    let candidate = engine
        .live_candidate(engine.publish.pinned.clone(), vec![module], Vec::new())
        .unwrap();

    assert_eq!(candidate.delta.new.len(), 3, "null entries do not attach");
    assert_eq!(
        candidate
            .plan
            .slots
            .iter()
            .filter(|slot| slot.file_offset == shared_inventory)
            .count(),
        1,
        "inventory and selection share one physical slot"
    );
    for slot in
        candidate.plan.slots.iter().filter(
            |slot| matches!(slot.file_offset, offset if offset >= extra && offset <= starts[82]),
        )
    {
        assert_eq!(
            slot.semantics,
            p11scope_ebpf_common::SlotSemantics::COUNT_ONLY
        );
        assert!(!slot.semantic_authorized);
    }
    assert_eq!(candidate.plan.modules[0].tables, inventory_tables);
    let inventory_key = plan::AttachKey {
        object: inventory.object,
        file_offset: inventory.file_offset,
    };
    let rebuilt_inventory = candidate
        .manifest_inventory_slots
        .get(&inventory_key)
        .unwrap();
    assert_ne!(
        rebuilt_inventory.index, inventory.index,
        "removing an earlier target must compact the pre-reconciliation snapshot"
    );
    assert!(
        candidate
            .delta
            .retire
            .iter()
            .any(|slot| slot.file_offset == removed_inventory)
    );
    let committed_inventory = candidate
        .plan
        .slots
        .iter()
        .find(|slot| slot.file_offset == shared_inventory)
        .unwrap()
        .clone();
    assert_eq!(committed_inventory.index, inventory.index);
    assert_eq!(committed_inventory.descriptor_index, 0);
    assert_eq!(
        committed_inventory.semantics,
        p11scope_ebpf_common::SlotSemantics::COUNT_ONLY
    );
    let evidence = evidence_verdict(&candidate.plan, &candidate.pinned, &engine.publish.counters);
    assert!(evidence.semantic_unverified_slots > 0);
    assert_eq!(
        serde_json::to_value(&evidence).unwrap()["completeness"],
        "PARTIAL"
    );

    let earlier = candidate
        .delta
        .new
        .iter()
        .find(|slot| slot.file_offset == starts[81])
        .unwrap()
        .index;
    let later = candidate
        .delta
        .new
        .iter()
        .find(|slot| slot.file_offset == starts[82])
        .unwrap()
        .index;
    assert_ne!(earlier, later);
    session.fail_target_slots([later]);
    engine
        .apply_candidate(&mut session, candidate, &mut true, false, &[])
        .unwrap();

    let mut expected_inventory = committed_inventory;
    expected_inventory.names.clone_from(&inventory.names);
    expected_inventory.names.push("C_GetInfo".into());
    expected_inventory.names.sort();
    expected_inventory.names.dedup();
    expected_inventory.aliased = expected_inventory.names.len() >= 2;
    assert_eq!(
        engine
            .publish.plan
            .slots
            .iter()
            .find(|slot| slot.file_offset == shared_inventory)
            .unwrap(),
        &expected_inventory,
        "rollback removes only the failed manifest alias from inventory"
    );
    let shared = engine
        .publish.plan
        .slots
        .iter()
        .find(|slot| slot.file_offset == extra)
        .unwrap();
    assert!(engine.publish.plan.is_active(shared.index));
    assert_eq!(shared.names, ["C_GetSlotList"]);
    assert!(
            engine
                .publish.plan
                .slots
                .iter()
                .filter(|slot| matches!(slot.file_offset, offset if offset == starts[81] || offset == starts[82]))
                .all(|slot| !engine.publish.plan.is_active(slot.index)),
            "a later failure rolls back the successful selection-only prefix"
        );
    assert_eq!(session.detached_slots.last(), Some(&1));
    assert_eq!(session.detached_slot_indices.last(), Some(&vec![earlier]));
    assert_eq!(session.attached_slots.last(), Some(&3));
    let evidence = evidence_verdict(&engine.publish.plan, &engine.publish.pinned, &engine.publish.counters);
    assert_eq!(
        serde_json::to_value(&evidence).unwrap()["completeness"],
        "PARTIAL"
    );
    assert!(
        engine
            .publish.plan
            .skipped
            .iter()
            .any(|skip| skip.subject == "offline interface selection")
    );
}
#[test]
fn manifest_selection_tables_lower_during_initial_rebuild() {
    let dir = tempfile::tempdir().unwrap();
    let provider = dir.path().join("provider.so");
    std::fs::copy("/bin/sh", &provider).unwrap();
    let starts = function_starts(&provider);
    let mut manifest = valid_manifest_for(std::slice::from_ref(&provider), &[0; 67]);
    manifest.selection_evidence =
        manifest_selection_evidence(Version { major: 3, minor: 0 }, &[("C_GetInfo", starts[80])]);
    let problems = crate::manifest_input::validate_structure(&manifest);
    assert!(problems.is_empty(), "{problems:?}");

    let mut discovered = lifecycle_discovered(Vec::new());
    discovered
        .inputs.manifest_inputs
        .push(manifest_input_from_pinning("initial.json", manifest));
    rebuild_discovered(&mut discovered).unwrap();

    let slot = discovered
        .publish.plan
        .slots
        .iter()
        .find(|slot| slot.file_offset == starts[80])
        .expect("initial manifest selection target enters the starting plan");
    assert_eq!(
        slot.semantics,
        p11scope_ebpf_common::SlotSemantics::COUNT_ONLY
    );
    assert!(!slot.semantic_authorized);
    assert_eq!(discovered.publish.plan.modules[0].tables.len(), 1);
}
#[test]
fn manifest_selection_table_without_a_candidate_provider_adds_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let provider = dir.path().join("provider.so");
    std::fs::copy("/bin/sh", &provider).unwrap();
    let starts = function_starts(&provider);
    let mut manifest = valid_manifest_for(std::slice::from_ref(&provider), &[0; 67]);
    manifest.selection_evidence =
        manifest_selection_evidence(Version { major: 3, minor: 0 }, &[("C_GetInfo", starts[80])]);
    let problems = crate::manifest_input::validate_structure(&manifest);
    assert!(problems.is_empty(), "{problems:?}");
    let pins = pin_manifest_objects(&manifest).unwrap();
    let mut plan = plan::build_from_reconciled_modules(&[]);
    let allocated = plan.clone();

    let (admissions, refused) = lower_manifest_selection_tables(
        &mut plan,
        &allocated,
        std::slice::from_ref(&manifest),
        &[0],
        &pins,
    );

    assert!(admissions.is_empty());
    assert!(refused.is_empty());
    assert!(plan.slots.is_empty());
}

#[test]
fn structurally_valid_orphan_table_record_is_rejected_and_never_lowered() {
    let dir = tempfile::tempdir().unwrap();
    let provider = dir.path().join("provider.so");
    std::fs::copy("/bin/sh", &provider).unwrap();
    let starts = function_starts(&provider);
    let mut manifest = valid_manifest_for(std::slice::from_ref(&provider), &[0; 67]);
    manifest.selection_evidence =
        manifest_selection_evidence(Version { major: 3, minor: 0 }, &[("C_GetInfo", starts[80])]);
    let pins = pin_manifest_objects(&manifest).unwrap();
    let mut orphan = manifest.selection_evidence.tables[0].clone();
    orphan.id = 1;
    orphan
        .functions
        .iter_mut()
        .find(|function| function.name == "C_GetInfo")
        .unwrap()
        .resolution = Resolution::Resolved {
        object: 0,
        file_offset: starts[90],
    };
    manifest.selection_evidence.tables.push(orphan);
    // The table record itself is fully valid. Schema v5 deliberately makes
    // the containing document invalid solely because no authoritative
    // query references it, so no valid orphan document exists to accept.
    assert_eq!(
        crate::manifest_input::validate_structure(&manifest),
        ["selection table 1 is orphaned"]
    );
    let mut plan = plan::build_from_sources(&[], std::slice::from_ref(&manifest), &pins);
    let allocated = plan.clone();

    let (admissions, refused) = lower_manifest_selection_tables(
        &mut plan,
        &allocated,
        std::slice::from_ref(&manifest),
        &[7],
        &pins,
    );

    assert_eq!(
        admissions
            .iter()
            .map(|admission| admission.source)
            .collect::<Vec<_>>(),
        [(7, 0)]
    );
    assert!(refused.is_empty());
    assert!(plan.slots.iter().all(|slot| slot.file_offset != starts[90]));
}

/// 6.07c item 16: KEM ordinals stay unwalked outside a resolved
/// 3.2 extent. v3.0 selection evidence never lists the KEM names;
/// all-NULL KEM resolutions lower no KEM targets while neighbors
/// survive; a partial 3.2 extent preserves its neighbors.
#[test]
fn manifest_selection_kem_ordinals_need_resolved_32_extent() {
    // Catalog structure: KEM lives only in the 3.2 extra fields,
    // past the v3.0 walk extent.
    let v30: Vec<&str> = pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .chain(pkcs11_module::FUNCTION_LIST_3_0_EXTRA_FIELDS)
        .map(|field| field.name)
        .collect();
    assert_eq!(v30.len(), 92, "v3.0 walks ordinals 0..92");
    assert!(!v30.contains(&"C_EncapsulateKey"));
    assert!(!v30.contains(&"C_DecapsulateKey"));
    let extra32: Vec<&str> = pkcs11_module::FUNCTION_LIST_3_2_EXTRA_FIELDS
        .iter()
        .map(|field| field.name)
        .collect();
    assert!(extra32.contains(&"C_EncapsulateKey"));
    assert!(extra32.contains(&"C_DecapsulateKey"));

    // v3.0 evidence lists no KEM function: nothing to lower.
    let evidence30 =
        manifest_selection_evidence(Version { major: 3, minor: 0 }, &[("C_GetInfo", 0x1000)]);
    assert!(
        !evidence30.tables[0].functions.iter().any(|function| {
            function.name == "C_EncapsulateKey" || function.name == "C_DecapsulateKey"
        }),
        "v3.0 selection never names KEM"
    );

    // v3.2 evidence with all-NULL KEM resolutions lowers the resolved
    // neighbor only: no KEM target enters the plan.
    let dir = tempfile::tempdir().unwrap();
    let provider = dir.path().join("provider.so");
    std::fs::copy("/bin/sh", &provider).unwrap();
    let starts = function_starts(&provider);
    let mut manifest = valid_manifest_for(std::slice::from_ref(&provider), &[0; 67]);
    manifest.selection_evidence =
        manifest_selection_evidence(Version { major: 3, minor: 2 }, &[("C_GetInfo", starts[80])]);
    let problems = crate::manifest_input::validate_structure(&manifest);
    assert!(problems.is_empty(), "{problems:?}");
    let pins = pin_manifest_objects(&manifest).unwrap();
    let mut plan = plan::build_from_sources(&[], std::slice::from_ref(&manifest), &pins);
    let allocated = plan.clone();
    let (admissions, refused) = lower_manifest_selection_tables(
        &mut plan,
        &allocated,
        std::slice::from_ref(&manifest),
        &[0],
        &pins,
    );
    assert!(refused.is_empty());
    assert!(!admissions.is_empty(), "the neighbor admits");
    assert!(
        plan.slots.iter().all(|slot| {
            !slot
                .names
                .iter()
                .any(|name| name == "C_EncapsulateKey" || name == "C_DecapsulateKey")
        }),
        "NULL KEM resolutions lower no KEM targets"
    );
    assert!(
        plan.slots
            .iter()
            .any(|slot| slot.names.iter().any(|name| name == "C_GetInfo")),
        "the resolved neighbor survives"
    );

    // Partial 3.2 extent: one resolved KEM target lowers alongside
    // its neighbor; the NULL sibling stays out.
    let mut manifest = valid_manifest_for(std::slice::from_ref(&provider), &[0; 67]);
    manifest.selection_evidence = manifest_selection_evidence(
        Version { major: 3, minor: 2 },
        &[("C_GetInfo", starts[80]), ("C_EncapsulateKey", starts[96])],
    );
    let problems = crate::manifest_input::validate_structure(&manifest);
    assert!(problems.is_empty(), "{problems:?}");
    let pins = pin_manifest_objects(&manifest).unwrap();
    let mut plan = plan::build_from_sources(&[], std::slice::from_ref(&manifest), &pins);
    let allocated = plan.clone();
    let (_, refused) = lower_manifest_selection_tables(
        &mut plan,
        &allocated,
        std::slice::from_ref(&manifest),
        &[0],
        &pins,
    );
    assert!(refused.is_empty());
    assert!(
        plan.slots
            .iter()
            .any(|slot| slot.names.iter().any(|name| name == "C_EncapsulateKey")),
        "the resolved KEM target lowers"
    );
    assert!(
        plan.slots
            .iter()
            .any(|slot| slot.names.iter().any(|name| name == "C_GetInfo")),
        "the neighbor survives the partial extent"
    );
    assert!(
        plan.slots
            .iter()
            .all(|slot| { !slot.names.iter().any(|name| name == "C_DecapsulateKey") }),
        "the NULL KEM sibling stays out"
    );
}
#[test]
fn stale_manifest_selection_does_not_transfer_to_scan_replacement() {
    let dir = tempfile::tempdir().unwrap();
    let provider = dir.path().join("provider.so");
    std::fs::copy("/bin/sh", &provider).unwrap();
    let starts = function_starts(&provider);
    let paths = vec![provider.clone()];
    let targets = vec![0; 67];
    let mut manifest = valid_manifest_for(&paths, &targets);
    manifest.selection_evidence =
        manifest_selection_evidence(Version { major: 3, minor: 0 }, &[("C_GetInfo", starts[80])]);
    let problems = crate::manifest_input::validate_structure(&manifest);
    assert!(problems.is_empty(), "{problems:?}");
    let scan = scanned_manifest_replacement(&paths, &targets);
    let scan_pins = pin_scan(&scan);
    std::fs::remove_file(&provider).unwrap();
    let input = manifest_input_from_pinning("stale-selection.json", manifest);
    assert_eq!(input.stale[0].reason, ManifestStaleReason::OpenStale);
    let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
    let mut discovered = lifecycle_discovered(vec![view]);
    discovered.view_table.scan_inputs.insert(
        ProcessViewId::for_test(0),
        ScanInput {
            modules: vec![scan],
            pins: scan_pins,
            counters: DiscoveryCounters::default(),
        },
    );
    discovered.inputs.manifest_inputs.push(input);

    rebuild_discovered(&mut discovered).unwrap();

    assert!(discovered.inputs.manifests.is_empty());
    assert_eq!(discovered.publish.plan.modules.len(), 1);
    assert_eq!(discovered.publish.plan.modules[0].source, "scan");
    assert!(
        discovered
            .publish.plan
            .slots
            .iter()
            .any(|slot| slot.file_offset == starts[0]),
        "the exact scan replacement was accepted"
    );
    assert!(
        discovered
            .publish.plan
            .slots
            .iter()
            .all(|slot| slot.file_offset != starts[80]),
        "the scan replacement cannot inherit stale offline selection authority"
    );
}
fn selection_provider_address(engine: &Engine, binding: SelectionBindingFact) -> u64 {
    let provider = engine.publish.pinned.summary(binding.object).unwrap().key;
    parse_maps(&std::fs::read(format!("/proc/{}/maps", engine.view_table.views[0].pid())).unwrap())
        .unwrap()
        .into_iter()
        .find(|mapping| ObjectKey::of(mapping) == provider)
        .unwrap()
        .start
}
/// [`armed_seed_route`] plus a retained provider: the engine already
/// discovered and holds the seed module when the loader record arrives —
/// the live shape of a no-change hit (a failed or refcount open resolves
/// against retained state, it does not discover the provider).
fn armed_seed_route_with_retained_provider(
    loader_hits: u64,
) -> (
    LoadedSeedProvider,
    Engine,
    LoaderContextId,
    DiscoveryRecord,
    ScriptedSession,
) {
    let (fixture, engine, mut session) = initial_export_route();
    session.counters.loader_hits = loader_hits;
    let pid = engine.view_table.views[0].pid();
    let context = engine.loader_registry.ids_for_view(ProcessViewId::for_test(0))[0];
    let spec = engine
        .loader_registry
        .context(context)
        .unwrap()
        .spec
        .clone();
    let mapping = spec.mapping.as_ref().unwrap();
    let mut record = loader_record_for(context, pid);
    record.table_ptr = mapping.start + (spec.hook.file_offset - mapping.file_offset);
    record.hook_ts_ns = engine.view_table.views[0].admitted_ns();
    assert!(
        !engine.publish.modules.is_empty(),
        "the route must retain the seed provider or no-change twins are vacuous"
    );
    (fixture, engine, context, record, session)
}
fn armed_seed_route(
    loader_hits: u64,
) -> (
    LoadedSeedProvider,
    Engine,
    LoaderContextId,
    DiscoveryRecord,
    ScriptedSession,
) {
    let (fixture, view, _module, _pins) = loaded_seed_provider();
    let pid = view.pid();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Pid(pid);
    engine.view_table.ids.set_next(1);
    engine.view_table.views.push(view);
    let mut session = ScriptedSession::default();
    session.counters.loader_hits = loader_hits;
    engine
        .arm_loader_or_partial(
            0,
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    let context = engine.loader_registry.ids_for_view(ProcessViewId::for_test(0))[0];
    let spec = engine
        .loader_registry
        .context(context)
        .unwrap()
        .spec
        .clone();
    let mapping = spec.mapping.as_ref().unwrap();
    let mut record = loader_record_for(context, pid);
    record.table_ptr = mapping.start + (spec.hook.file_offset - mapping.file_offset);
    record.hook_ts_ns = engine.view_table.views[0].admitted_ns();
    (fixture, engine, context, record, session)
}
#[test]
fn loader_readiness_requires_committed_attachment_and_exact_session_link() {
    let (_fixture, mut engine, context, _record, mut session) = armed_seed_route(0);
    assert_eq!(engine.active_loader_hook_count(&session), 1);
    let link = session.dynamic_loader_links[0];
    for wrong in [
        (LoaderContextId::from_case_id(200), link.1, link.2, link.3),
        (link.0, PinnedObjectId(u32::MAX), link.2, link.3),
        (link.0, link.1, link.2 + 1, link.3),
        (link.0, link.1, link.2, link.3 ^ 1),
    ] {
        session.dynamic_loader_links = vec![wrong];
        assert_eq!(engine.active_loader_hook_count(&session), 0, "{wrong:?}");
    }
    session.dynamic_loader_links.clear();
    session
        .attach_dynamic_export(
            context,
            engine.view_table.views[0].pid(),
            (link.1, link.2),
            link.3,
            HookAbi::FunctionList,
            &engine.publish.pinned,
        )
        .unwrap();
    assert_eq!(
        engine.active_loader_hook_count(&session),
        0,
        "a different program is not a loader hook"
    );
    session.dynamic_loader_links = vec![link];
    assert_eq!(engine.active_loader_hook_count(&session), 1);
    engine.loader_registry.tombstone(context).unwrap();
    assert!(
        engine
            .loader_registry
            .context(context)
            .unwrap()
            .was_attached
    );
    assert_eq!(engine.active_loader_hook_count(&session), 0);
}
#[test]
fn loader_readiness_prepared_context_with_installed_link_is_not_committed() {
    let (_fixture, mut engine, context, _record, mut session) = armed_seed_route(0);
    let spec = engine
        .loader_registry
        .context(context)
        .unwrap()
        .spec
        .clone();
    engine.loader_registry.tombstone(context).unwrap();
    let prepared = engine.loader_registry.preflight(spec.clone()).unwrap();
    let cookie = prepared.cookie();
    let pending = engine.loader_registry.prepare(prepared).unwrap();
    session
        .attach_dynamic_loader(
            pending,
            engine.view_table.views[0].pid(),
            spec.loader,
            spec.hook.file_offset,
            cookie,
            &engine.publish.pinned,
        )
        .unwrap();
    assert_eq!(engine.active_loader_hook_count(&session), 0);
    engine.loader_registry.mark_attached(pending).unwrap();
    assert_eq!(engine.active_loader_hook_count(&session), 1);
}
#[test]
fn loader_readiness_refuses_retiring_gone_or_unowned_views() {
    let (mut fixture, mut engine, context, _record, session) = armed_seed_route(0);
    assert_eq!(engine.active_loader_hook_count(&session), 1);
    let view = engine.view_table.views[0].id();
    engine.queue_retirement(
        view,
        RetirementCause::ExecRefresh,
        &mut PendingViewRetirements::new(),
    );
    let before = engine.budget.attempted_io_bytes();
    assert_eq!(engine.active_loader_hook_count(&session), 0);
    assert_eq!(engine.budget.attempted_io_bytes(), before);
    engine.retire.retirement_intents.clear();
    assert_eq!(engine.active_loader_hook_count(&session), 1);
    let pin = engine.publish.pinned.clone();
    engine
        .publish.pinned
        .retire_view_only_if_proven_gone(view, RetirementProof::Exited)
        .unwrap();
    assert_eq!(engine.active_loader_hook_count(&session), 0);
    engine.publish.pinned = pin;
    let owner = engine.view_table.views.pop().unwrap();
    assert_eq!(engine.active_loader_hook_count(&session), 0);
    engine.view_table.views.push(owner);
    assert_eq!(engine.active_loader_hook_count(&session), 1);
    fixture.child.kill().unwrap();
    fixture.child.wait().unwrap();
    assert!(!engine.view_table.views[0].still_the_same());
    assert!(
        engine
            .loader_registry
            .context(context)
            .unwrap()
            .was_attached
    );
    assert_eq!(engine.active_loader_hook_count(&session), 0);
}
#[test]
fn loader_readiness_counts_two_independent_current_contexts() {
    let (mut fixture, mut engine, first, _record, mut session) = armed_seed_route(0);
    let pid = fixture.spawn_peer();
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(1), pid).unwrap());
    engine.inputs.scope = Scope::System;
    engine
        .arm_loader_for_view(
            1,
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    assert_eq!(session.dynamic_loader_links.len(), 2);
    assert_eq!(engine.active_loader_hook_count(&session), 2);
    engine.loader_registry.tombstone(first).unwrap();
    assert_eq!(engine.active_loader_hook_count(&session), 1);
}
#[test]
fn loader_readiness_revalidates_the_current_held_loader_mapping() {
    let (_fixture, mut engine, original, _record, mut session) = armed_seed_route(0);
    let original_spec = engine
        .loader_registry
        .context(original)
        .unwrap()
        .spec
        .clone();
    engine.loader_registry.tombstone(original).unwrap();
    let mut shifted = original_spec.mapping.clone().unwrap();
    shifted.start += 1;
    for (mapping, expected) in [(None, 1), (Some(shifted), 0)] {
        let mut spec = original_spec.clone();
        spec.mapping = mapping;
        let prepared = engine.loader_registry.preflight(spec.clone()).unwrap();
        let cookie = prepared.cookie();
        let context = engine.loader_registry.prepare(prepared).unwrap();
        session
            .attach_dynamic_loader(
                context,
                engine.view_table.views[0].pid(),
                spec.loader,
                spec.hook.file_offset,
                cookie,
                &engine.publish.pinned,
            )
            .unwrap();
        engine.loader_registry.mark_attached(context).unwrap();
        assert_eq!(engine.active_loader_hook_count(&session), expected);
        engine.loader_registry.tombstone(context).unwrap();
    }
}
#[test]
fn loader_readiness_rechecks_original_pin_after_current_locator() {
    use std::os::unix::fs::PermissionsExt as _;
    use std::rc::Rc;
    let (_fixture, view, _module, _pins) = loaded_seed_provider_with_owned_loader(true);
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Pid(view.pid());
    engine.view_table.views.push(view);
    let mut session = ScriptedSession::default();
    engine
        .arm_loader_or_partial(
            0,
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    assert_eq!(engine.active_loader_hook_count(&session), 1);
    let link = session.dynamic_loader_links[0];
    let loader = link.1;
    let file = engine.publish.pinned.file_for(loader).unwrap().try_clone().unwrap();
    let before = FileSnapshot::read(&file).unwrap();
    assert!(engine.publish.pinned.object_unchanged(loader).unwrap());
    let mode = file.metadata().unwrap().permissions().mode();
    let queried = Rc::new(Cell::new(false));
    let changed = queried.clone();
    *session.before_dynamic_loader_query.borrow_mut() = Some(Box::new(move || {
        file.set_permissions(std::fs::Permissions::from_mode(mode ^ 0o010))
            .unwrap();
        assert_ne!(FileSnapshot::read(&file).unwrap(), before);
        changed.set(true);
    }));
    let count = engine.active_loader_hook_count(&session);
    assert!(
        queried.get(),
        "the metadata change must follow the first original-pin check"
    );
    assert_eq!(session.dynamic_loader_links, [link]);
    assert!(engine.view_table.views[0].still_the_same());
    assert!(!engine.publish.pinned.object_unchanged(loader).unwrap());
    assert_eq!(
        count, 0,
        "matching new locator snapshots cannot replace the original pin"
    );
}
/// Real direct-ELF child, pre-exec loader pin and post-exec identity check;
/// only kernel link installation and ring delivery use the scripted seam.
fn mapped_loader_record(engine: &mut Engine, context: LoaderContextId) -> DiscoveryRecord {
    let spec = engine
        .loader_registry
        .context(context)
        .unwrap()
        .spec
        .clone();
    let key = engine.publish.pinned.summary(spec.loader).unwrap().key;
    let view = engine
        .view_table.views
        .iter()
        .find(|view| view.id() == spec.view)
        .unwrap();
    let maps = Engine::read_maps(view, &mut engine.budget).unwrap();
    let mapping = maps
        .iter()
        .find(|mapping| {
            ObjectKey::of(mapping) == key
                && mapping.permissions[2] == b'x'
                && spec.hook.file_offset >= mapping.file_offset
                && spec.hook.file_offset - mapping.file_offset < mapping.end - mapping.start
        })
        .unwrap();
    let mut record = loader_record_for(context, view.pid());
    record.table_ptr = mapping.start + spec.hook.file_offset - mapping.file_offset;
    record.hook_ts_ns = crate::attach::monotonic_ns().unwrap();
    record
}
fn owned_prearmed_seed_route(
    revalidate: bool,
) -> (
    LoadedSeedProvider,
    OwnedChild,
    Engine,
    LoaderContextId,
    DiscoveryRecord,
    ScriptedSession,
) {
    let (fixture, _, _, _) = loaded_seed_provider();
    let mut child = OwnedChild::spawn(
        fixture._dir.path().join("seed-runner").into_os_string(),
        vec![
            fixture
                ._dir
                .path()
                .join("seed-provider.so")
                .into_os_string(),
        ],
    )
    .unwrap();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Pid(child.pid());
    engine.view_table.ids.set_next(1);
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(0), child.pid()).unwrap());
    let mut session = ScriptedSession::default();
    session.dynamic_loader_reports_added = true;
    assert!(matches!(
        engine
            .arm_owned_loader_before_release(
                &child,
                &mut session,
                &mut true,
                &mut PendingViewRetirements::new()
            )
            .unwrap(),
        OwnedLoaderPrearmOutcome::Armed
    ));
    let context = engine.loader_registry.ids_for_view(ProcessViewId::for_test(0))[0];
    engine.record_loader_arm(ProcessViewId::for_test(0), true);
    child.release().unwrap();
    let exec = exec_record_for(child.pid());
    if revalidate {
        engine
            .revalidate_owned_session_with(
                &child,
                &mut session,
                &mut Engine::collect_discovery_records,
            )
            .unwrap();
    }
    assert!(session.detached.is_empty());
    // Wait for the provider's real mapping, not an arbitrary settle sleep.
    let provider = fixture._dir.path().join("seed-provider.so");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !std::fs::read_to_string(format!("/proc/{}/maps", child.pid()))
        .unwrap()
        .contains(provider.to_str().unwrap())
    {
        assert!(std::time::Instant::now() < deadline);
        std::thread::yield_now();
    }
    (fixture, child, engine, context, exec, session)
}

/// The program is released without the early hook, and the reason is named.
#[test]
fn an_owned_loader_that_changes_at_every_read_does_not_stop_the_run() {
    let (fixture, _, _, _) = loaded_seed_provider_with_owned_loader(true);
    let runner = fixture._dir.path().join("seed-runner").into_os_string();
    let child = OwnedChild::spawn(runner, Vec::new()).unwrap();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Pid(child.pid());
    let view = ProcessView::open(ProcessViewId::for_test(0), child.pid()).unwrap();
    engine.view_table.views.push(view);
    touch_at_every_elf_read(fixture._dir.path().join("seed-loader.so"));
    let armed = engine.arm_owned_loader_before_release(
        &child,
        &mut ScriptedSession::default(),
        &mut true,
        &mut PendingViewRetirements::new(),
    );
    crate::discovery::scan::hook_elf_reads_for_test(None);
    assert!(matches!(armed, Ok(OwnedLoaderPrearmOutcome::Unavailable)));
    let rows = &engine.publish.counters.object_skips;
    assert_eq!(rows[0].reason, "the file changed every time it was read");
}
