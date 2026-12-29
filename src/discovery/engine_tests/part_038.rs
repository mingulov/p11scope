
#[test]
fn task_8d_public_selection_projection_preserves_authority_distinct_tuples() {
    let mut engine = Engine::empty();
    let stable = plan::ModuleId(0);
    let mut module = merged_module(vec!["scan"]);
    module.id = stable;
    engine.publish.capture_facts.history.modules.insert(stable, module);
    let tuple = LiveSelectionTuple {
        module: stable,
        request: SelectionRequest {
            name: SelectionNameClass::ExactStandard,
            version: SelectionVersionClass::V3_0,
            flags: 0,
        },
        rv: 0,
        result: None,
        inventory_matches: Vec::new(),
        authority: SelectionAuthority::None,
        count: 2,
    };
    engine.publish.capture_facts.history.selections.extend([
        tuple.clone(),
        LiveSelectionTuple {
            authority: SelectionAuthority::SelectionCountOnly,
            ..tuple
        },
    ]);

    let tuples = engine.interface_selection(&Default::default()).tuples;
    assert_eq!(tuples.len(), 2);
    assert!(
        tuples
            .iter()
            .any(|tuple| { tuple.authority == SelectionAuthority::None && tuple.count == 2 })
    );
    assert!(tuples.iter().any(|tuple| {
        tuple.authority == SelectionAuthority::SelectionCountOnly && tuple.count == 2
    }));
}

#[test]
fn selection_claim_cap_is_checked_before_production_candidate_application() {
    let (_fixture, mut engine, mut session, binding) = attached_selection_route();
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
            &engine,
            binding,
            0x20,
            &[("C_Initialize", 0x100)],
            Vec::new(),
        ),
    ));
    let tuple = LiveSelectionTuple {
        module: binding.provider,
        request: SelectionRequest {
            name: SelectionNameClass::ExactStandard,
            version: SelectionVersionClass::V3_0,
            flags: 0,
        },
        rv: 0,
        result: Some(SelectionRequest {
            name: SelectionNameClass::ExactStandard,
            version: SelectionVersionClass::V3_0,
            flags: 0,
        }),
        inventory_matches: Vec::new(),
        authority: SelectionAuthority::None,
        count: 1,
    };
    engine.publish.capture_facts.history.selections.push(tuple.clone());
    for flags in 1..MAX_LIVE_SELECTION_TUPLES {
        engine
            .publish.capture_facts
            .history
            .selections
            .push(LiveSelectionTuple {
                request: SelectionRequest {
                    flags: flags as u64,
                    ..tuple.request
                },
                ..tuple.clone()
            });
    }
    let before_calls = session.attached_slots.len();
    let before_batches = session.attached_slots.clone();
    let before_functions = engine.publish.plan.slots.len();
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_INTERFACE_RETURN;
    record.pid_tgid = u64::from(engine.view_table.views[0].pid()) << 32;
    record.case_id = DISCOVERY_NAME_EXACT_STANDARD;
    record.interface_index = DISCOVERY_VERSION_V3_0;
    record.name_class = DISCOVERY_NAME_EXACT_STANDARD;
    record.selection_version_class = DISCOVERY_VERSION_V3_0;
    record.table_ptr = 1;
    record.binding_id = binding.id;
    let outcome = engine
        .dispatch_discovery_record(
            QueuedDiscoveryRecord {
                record,
                terminal_owner: None,
                terminal_exports: Vec::new(),
            },
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
            &mut BTreeSet::new(),
            &mut Vec::new(),
        )
        .unwrap();

    assert_eq!(
        outcome,
        DiscoveryRecordOutcome::applied(true, true),
        "unavailable observation metadata can change without admitting a selection claim"
    );
    assert_eq!(
        engine.publish.plan.slots.len(),
        before_functions,
        "no function is admitted"
    );
    let unavailable = engine
        .publish.modules
        .iter()
        .flat_map(|module| &module.scanned.tables)
        .find(|table| table.address == 1 && table.live_return)
        .expect("the attributed unavailable observation is retained explicitly");
    assert_eq!(unavailable.decoded_slot_count(), 0);
    assert!(unavailable.entries.is_empty() && unavailable.null_entries.is_empty());
    assert_eq!(unavailable.walk, "known_prefix");
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.reason.contains("metadata") && skip.reason.contains("unreadable"))
    );
    assert_eq!(
        &session.attached_slots[..before_calls],
        before_batches.as_slice()
    );
    assert_eq!(
        &session.attached_slots[before_calls..],
        &[0],
        "metadata-only application invokes one empty batch; Session returns before native target preparation"
    );
    assert_eq!(
        session.attached_slots.iter().sum::<usize>(),
        before_batches.iter().sum::<usize>(),
        "no physical target work was added"
    );
    assert!(engine.selection.selection_claims.is_empty());
    assert!(engine.selection.selection_tables.is_empty());
    assert_eq!(engine.publish.capture_facts.history.selections.len(), 16);
    assert_eq!(engine.publish.capture_facts.history.selections[0].count, 2);
    assert!(
        !engine.publish.capture_facts.history.selections.iter().any(|known| {
            known.authority == SelectionAuthority::SelectionCountOnly
                && known.request == tuple.request
        })
    );
}

#[test]
fn exhausted_selection_authority_keeps_a_readable_opaque_table_count_only() {
    let (_fixture, mut engine, mut session) =
        initial_export_route_from_seed(loaded_seed_provider_with_seed_table(false, true));
    session.dynamic_attach_reports_added = true;
    engine.attach_initial_exports(
        &mut session,
        &mut true,
        &mut PendingViewRetirements::new(),
        &mut PauseClosure::new(true),
    );
    let binding = *engine.selection.selection_bindings.values().next().unwrap();
    let provider = engine.publish.pinned.summary(binding.object).unwrap();
    let file = engine.publish.pinned.file_for(binding.object).unwrap();
    let offset = ElfSnapshot::read(&file)
        .unwrap()
        .defined_symbol("seed_selection_table")
        .unwrap()
        .unwrap()
        .file_offset;
    let maps = parse_maps(&std::fs::read(format!("/proc/{}/maps", engine.view_table.views[0].pid())).unwrap())
        .unwrap();
    let mapping = maps
        .iter()
        .find(|mapping| {
            ObjectKey::of(mapping) == provider.key
                && offset
                    .checked_sub(mapping.file_offset)
                    .is_some_and(|delta| delta < mapping.end - mapping.start)
        })
        .unwrap();
    let address = mapping.start + offset - mapping.file_offset;
    let tuple = LiveSelectionTuple {
        module: binding.provider,
        request: SelectionRequest {
            name: SelectionNameClass::ExactStandard,
            version: SelectionVersionClass::Null,
            flags: 0,
        },
        rv: 0,
        result: Some(SelectionRequest {
            name: SelectionNameClass::Other,
            version: SelectionVersionClass::Other,
            flags: 0,
        }),
        inventory_matches: Vec::new(),
        authority: SelectionAuthority::None,
        count: 1,
    };
    for flags in 0..MAX_LIVE_SELECTION_TUPLES {
        engine
            .publish.capture_facts
            .history
            .selections
            .push(LiveSelectionTuple {
                request: SelectionRequest {
                    flags: flags as u64,
                    ..tuple.request
                },
                ..tuple.clone()
            });
    }
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_INTERFACE_RETURN;
    record.pid_tgid = u64::from(engine.view_table.views[0].pid()) << 32;
    record.case_id = DISCOVERY_NAME_EXACT_STANDARD;
    record.interface_index = DISCOVERY_VERSION_NULL;
    record.name_class = DISCOVERY_NAME_OTHER;
    record.selection_version_class = DISCOVERY_VERSION_OTHER;
    record.table_ptr = address;
    record.binding_id = binding.id;
    assert!(
        valid_discovery_record(&record),
        "real opaque transport carries an address, not fabricated prefix words"
    );
    let before_calls = session.attached_slots.len();
    let outcome = engine
        .dispatch_discovery_record(
            QueuedDiscoveryRecord {
                record,
                terminal_owner: None,
                terminal_exports: Vec::new(),
            },
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
            &mut BTreeSet::new(),
            &mut Vec::new(),
        )
        .unwrap();
    assert_eq!(outcome, DiscoveryRecordOutcome::applied(true, true));
    assert_eq!(
        engine.publish.plan.slots.len(),
        1,
        "one fresh readable non-NULL word becomes a count target"
    );
    assert_eq!(engine.publish.plan.slots[0].names, ["unknown"]);
    assert_eq!(
        session.attached_slots[before_calls..].iter().sum::<usize>(),
        1
    );
    let table = engine
        .publish.modules
        .iter()
        .flat_map(|module| &module.scanned.tables)
        .find(|table| table.address == address && table.live_return)
        .unwrap();
    assert_eq!(table.version, (7, 231));
    assert_eq!(table.decoded_slot_count(), 68);
    assert_eq!(table.entries[0].name, "C_WaitForSlotEvent");
    assert_eq!(table.null_entries.len(), 67);
    assert_eq!(table.walk, "full");
    assert!(engine.selection.selection_claims.is_empty() && engine.selection.selection_tables.is_empty());
    assert_eq!(
        engine.publish.capture_facts.history.selections.len(),
        MAX_LIVE_SELECTION_TUPLES
    );
    assert_eq!(engine.publish.capture_facts.history.selections[0].count, 2);
    assert!(
        engine
            .publish.capture_facts
            .history
            .selections
            .iter()
            .all(|known| known.authority == SelectionAuthority::None)
    );
}

#[test]
fn public_selection_projection_is_sorted_bounded_and_address_free() {
    let mut engine = Engine::empty();
    let first = timing_key(1);
    let second = timing_key(2);
    engine
        .publish.capture_facts
        .module_ids
        .insert(first.clone(), plan::ModuleId(0));
    engine
        .publish.capture_facts
        .module_ids
        .insert(second.clone(), plan::ModuleId(1));
    for id in [plan::ModuleId(0), plan::ModuleId(1)] {
        let mut module = merged_module(vec!["scan"]);
        module.id = id;
        engine.publish.capture_facts.history.modules.insert(id, module);
    }
    let surface = |provider, offset, name| InventorySurfaceKey {
        base: InventorySurfaceBase {
            provider,
            table_file_offset: offset,
            kind: InventorySurfaceKind::Interface,
            name,
            version: SelectionVersionClass::V3_0,
            flags: 0,
            manifest_identity: None,
        },
        duplicate: 0,
    };
    let first_surface = surface(
        first.clone(),
        10,
        PrivateSelectionName::Other(b"private-name-canary".to_vec()),
    );
    let later_surface = surface(first, 20, PrivateSelectionName::ExactStandard);
    engine
        .publish.capture_facts
        .history
        .selection_surfaces
        .insert(surface(second, 1, PrivateSelectionName::ExactStandard));
    engine
        .publish.capture_facts
        .history
        .selection_surfaces
        .insert(first_surface.clone());
    engine
        .publish.capture_facts
        .history
        .selection_surfaces
        .insert(later_surface.clone());
    let tuple = LiveSelectionTuple {
        module: plan::ModuleId(0),
        request: SelectionRequest {
            name: SelectionNameClass::ExactStandard,
            version: SelectionVersionClass::V3_0,
            flags: 0,
        },
        rv: 0,
        result: Some(SelectionRequest {
            name: SelectionNameClass::ExactStandard,
            version: SelectionVersionClass::V3_0,
            flags: 0,
        }),
        inventory_matches: vec![
            LiveInventoryMatch {
                surface: later_surface.clone(),
                name_agrees: true,
                version_agrees: false,
            },
            LiveInventoryMatch {
                surface: first_surface.clone(),
                name_agrees: true,
                version_agrees: true,
            },
            LiveInventoryMatch {
                surface: later_surface,
                name_agrees: false,
                version_agrees: true,
            },
            LiveInventoryMatch {
                surface: first_surface,
                name_agrees: true,
                version_agrees: true,
            },
        ],
        authority: SelectionAuthority::Inventory,
        count: u64::MAX,
    };
    engine.publish.capture_facts.history.selections.push(tuple.clone());
    engine.publish.capture_facts.history.selections.push(tuple);

    let selection = engine.interface_selection(&Default::default());
    assert_eq!(
        selection
            .inventory_surfaces
            .iter()
            .map(|row| row.module)
            .collect::<Vec<_>>(),
        [0, 0, 1]
    );
    assert_eq!(
        selection.tuples[0]
            .inventory_matches
            .iter()
            .map(|matched| (matched.surface, matched.name_agrees, matched.version_agrees))
            .collect::<Vec<_>>(),
        [(0, true, true), (1, false, false)]
    );
    assert!(selection.selection_truncated);
    assert_eq!(selection.tuples[0].authority, SelectionAuthority::None);
    assert_eq!(selection.tuples[0].count, u64::MAX);
    assert_eq!(selection.tuples.len(), 1);
    let value = serde_json::to_value(&selection).unwrap();
    assert_eq!(
        value["tuples"][0]["inventory_matches"],
        serde_json::json!([
            {"surface": 0, "name_agrees": true, "version_agrees": true},
            {"surface": 1, "name_agrees": false, "version_agrees": false},
        ])
    );
    let json = serde_json::to_string(&value).unwrap();
    assert!(!json.contains("private-name-canary"));
    assert!(!json.contains("feed"));
}

#[test]
fn public_selection_module_rows_stop_at_exactly_512_dense_indices() {
    let (_fixture, _source, _session, binding) = attached_selection_route();
    for (count, truncated) in [(512, false), (513, true)] {
        let mut engine = Engine::empty();
        for index in 0..count {
            let stable = plan::ModuleId(index as u32);
            let mut module = merged_module(vec!["scan"]);
            module.id = stable;
            engine.publish.capture_facts.history.modules.insert(stable, module);
            engine
                .publish.capture_facts
                .history
                .standard_exports
                .insert(stable, BTreeSet::from([StandardExportFact::Present]));
            let mut retained = binding;
            retained.id = index as u64 + 1;
            retained.provider = stable;
            retained.observed = true;
            engine.selection.selection_bindings.insert(retained.id, retained);
        }

        let selection = engine.interface_selection(&Default::default());
        let expected = (0..512.min(count as u32)).collect::<Vec<_>>();
        assert_eq!(
            selection
                .providers
                .iter()
                .map(|row| row.module)
                .collect::<Vec<_>>(),
            expected
        );
        assert_eq!(
            selection
                .standard_exports
                .iter()
                .map(|row| row.module)
                .collect::<Vec<_>>(),
            expected
        );
        assert_eq!(selection.selection_truncated, truncated);
    }
}

#[test]
fn public_module_indices_are_dense_after_stable_id_zero_is_refused() {
    let (_fixture, _source, _session, binding) = attached_selection_route();
    let mut engine = Engine::empty();
    let refused = timing_key(0);
    let first = timing_key(1);
    let second = timing_key(2);
    assert_eq!(
        engine.publish.capture_facts.resolve_module_id(&refused).unwrap(),
        plan::ModuleId(0)
    );
    assert_eq!(
        engine.publish.capture_facts.resolve_module_id(&first).unwrap(),
        plan::ModuleId(1)
    );
    assert_eq!(
        engine.publish.capture_facts.resolve_module_id(&second).unwrap(),
        plan::ModuleId(2)
    );

    for (stable, public, key) in [
        (plan::ModuleId(1), 0, first),
        (plan::ModuleId(2), 1, second),
    ] {
        let mut module = merged_module(vec!["scan"]);
        module.id = stable;
        engine.publish.capture_facts.history.modules.insert(stable, module);
        assert_eq!(engine.publish.capture_facts.module_ids[&key], stable);
        engine
            .publish.capture_facts
            .history
            .standard_exports
            .insert(stable, BTreeSet::from([StandardExportFact::Present]));
        let mut retained = binding;
        retained.id = u64::from(stable.0) + 10;
        retained.provider = stable;
        retained.observed = true;
        engine.selection.selection_bindings.insert(retained.id, retained);
        assert_eq!(
            engine.selection_coverage(stable, &Default::default()),
            Some(SelectionCoverageVerdict::Observed)
        );
        assert_eq!(public, usize::try_from(stable.0 - 1).unwrap());
    }
    engine
        .publish.capture_facts
        .history
        .selections
        .push(LiveSelectionTuple {
            module: plan::ModuleId(2),
            request: SelectionRequest {
                name: SelectionNameClass::Null,
                version: SelectionVersionClass::Null,
                flags: 0,
            },
            rv: 1,
            result: None,
            inventory_matches: vec![],
            authority: SelectionAuthority::None,
            count: 1,
        });

    let selection = engine.interface_selection(&Default::default());
    assert_eq!(
        selection
            .providers
            .iter()
            .map(|row| row.module)
            .collect::<Vec<_>>(),
        [0, 1]
    );
    assert_eq!(
        selection
            .standard_exports
            .iter()
            .map(|row| row.module)
            .collect::<Vec<_>>(),
        [0, 1]
    );
    assert!(
        selection
            .standard_exports
            .iter()
            .all(|row| row.status == "present")
    );
    assert_eq!(selection.tuples[0].module, 1);
}

#[test]
fn invalid_selection_cross_reference_is_dropped_and_truncated() {
    let mut engine = Engine::empty();
    let provider = timing_key(1);
    let foreign = timing_key(2);
    engine
        .publish.capture_facts
        .module_ids
        .insert(provider.clone(), plan::ModuleId(1));
    engine
        .publish.capture_facts
        .module_ids
        .insert(foreign.clone(), plan::ModuleId(2));
    let mut module = merged_module(vec!["scan"]);
    module.id = plan::ModuleId(1);
    engine
        .publish.capture_facts
        .history
        .modules
        .insert(module.id, module);
    let mut second_module = merged_module(vec!["scan"]);
    second_module.id = plan::ModuleId(2);
    engine
        .publish.capture_facts
        .history
        .modules
        .insert(second_module.id, second_module);
    let foreign_surface = InventorySurfaceKey {
        base: InventorySurfaceBase {
            provider: foreign,
            table_file_offset: 1,
            kind: InventorySurfaceKind::Interface,
            name: PrivateSelectionName::ExactStandard,
            version: SelectionVersionClass::V3_0,
            flags: 0,
            manifest_identity: None,
        },
        duplicate: 0,
    };
    engine
        .publish.capture_facts
        .history
        .selection_surfaces
        .insert(foreign_surface.clone());
    engine
        .publish.capture_facts
        .history
        .selection_surfaces
        .insert(InventorySurfaceKey {
            base: InventorySurfaceBase {
                provider: timing_key(0),
                table_file_offset: 2,
                kind: InventorySurfaceKind::Legacy,
                name: PrivateSelectionName::Legacy,
                version: SelectionVersionClass::V2_40,
                flags: 0,
                manifest_identity: None,
            },
            duplicate: 0,
        });
    engine
        .publish.capture_facts
        .history
        .selections
        .push(LiveSelectionTuple {
            module: plan::ModuleId(1),
            request: SelectionRequest {
                name: SelectionNameClass::ExactStandard,
                version: SelectionVersionClass::V3_0,
                flags: 0,
            },
            rv: 0,
            result: Some(SelectionRequest {
                name: SelectionNameClass::ExactStandard,
                version: SelectionVersionClass::V3_0,
                flags: 0,
            }),
            inventory_matches: vec![LiveInventoryMatch {
                surface: foreign_surface,
                name_agrees: true,
                version_agrees: true,
            }],
            authority: SelectionAuthority::Inventory,
            count: 1,
        });
    engine
        .publish.capture_facts
        .history
        .selections
        .push(LiveSelectionTuple {
            module: plan::ModuleId(0),
            request: SelectionRequest {
                name: SelectionNameClass::Null,
                version: SelectionVersionClass::Null,
                flags: 0,
            },
            rv: 1,
            result: None,
            inventory_matches: vec![],
            authority: SelectionAuthority::None,
            count: 1,
        });

    let selection = engine.interface_selection(&Default::default());
    assert_eq!(selection.inventory_surfaces.len(), 1);
    assert_eq!(selection.inventory_surfaces[0].module, 1);
    assert_eq!(selection.tuples.len(), 1);
    assert!(selection.tuples[0].inventory_matches.is_empty());
    assert_eq!(selection.tuples[0].authority, SelectionAuthority::None);
    assert!(selection.selection_truncated);
}

#[test]
fn optional_export_absence_is_complete_independently_of_table_version() {
    let (_fixture, mut engine, _session, _binding) = attached_selection_route();
    let original_modules = engine.publish.modules.clone();
    for version in [(2, 40), (3, 0), (3, 1), (3, 2), (0, 0), (255, 255)] {
        let mut modules = original_modules.clone();
        for module in &mut modules {
            module
                .scanned
                .exports
                .retain(|name| name != "C_GetInterface");
            module.scanned.tables = vec![ScannedTable {
                version,
                walk: "full",
                entries: Vec::new(),
                null_entries: pkcs11_module::FUNCTION_LIST_FIELDS
                    .iter()
                    .map(|field| field.name)
                    .collect(),
                unpinned: Vec::new(),
                address: 0,
                file_offset: None,
                live_return: true,
                manifest_supported: false,
                extension_impossible: false,
            }];
            module.entry_objects = vec![Vec::new()];
            module.forward_verified = vec![Vec::new()];
        }
        engine.publish.capture_facts.history = CaptureHistory::default();
        engine
            .publish.capture_facts
            .merge_current(
                &engine.publish.plan,
                &engine.publish.pinned,
                &modules,
                &[],
                &[],
                &engine.publish.counters,
                &crate::prearm_module::PrearmState::empty(),
                &BTreeMap::new(),
            )
            .unwrap();
        let exports = engine.interface_selection(&Default::default()).standard_exports;
        assert!(
            !exports.is_empty(),
            "version {version:?} lost the absence fact"
        );
        assert!(
            exports
                .iter()
                .all(|export| export.status == "legacy_absent"),
            "version {version:?}: {exports:?}"
        );
        let mut evidence = evidence_verdict(engine.plan(), engine.pinned(), &engine.publish.counters);
        evidence.slots = 1;
        evidence.interface_selection = render::InterfaceSelection {
            standard_exports: exports,
            ..Default::default()
        };
        evidence.verdict();
        assert_eq!(evidence.completeness, "COMPLETE", "version {version:?}");
    }
}

#[test]
fn capture_history_preserves_the_effective_short_manifest_walk() {
    let (_fixture, engine, _session, _binding) = attached_selection_route();
    let summary = engine.publish.pinned.pinned().next().unwrap();
    let path = summary.path.to_string();
    let pins = pin_as_manifest_object(&path);
    let mut manifest = manifest_naming(&path, Some(summary.sha256.to_string()));
    manifest.surfaces[0].version = Some(p11scope_manifest::manifest::Version {
        major: 2,
        minor: 40,
    });
    manifest.surfaces[0].functions = pkcs11_module::FUNCTION_LIST_FIELDS[..67]
        .iter()
        .map(|field| p11scope_manifest::manifest::FunctionRecord {
            name: field.name.into(),
            resolution: Resolution::NullPointer,
        })
        .collect();
    retarget_to_pins(&mut manifest, &[], &PinnedObjects::empty(), &pins);
    let manifests = [manifest];
    let mut facts = CaptureFacts::default();
    let counters = DiscoveryCounters::default();
    let mut plan = plan::build_from_reconciled_modules(&[]);
    facts
        .bind_plan_module_ids(&mut plan, &[], &manifests, &pins)
        .unwrap();
    facts
        .merge_current(
            &plan,
            &pins,
            &[],
            &manifests,
            &[0],
            &counters,
            &crate::prearm_module::PrearmState::empty(),
            &BTreeMap::new(),
        )
        .unwrap();
    let surfaces = facts.history.surfaces.values().collect::<Vec<_>>();
    assert_eq!(surfaces.len(), 1);
    assert_eq!(surfaces[0].functions, 67);
    assert_eq!(surfaces[0].walk, "known_prefix");
}

#[test]
fn retained_standard_export_facts_project_through_public_selection() {
    let (_fixture, mut engine, _session, _binding) = attached_selection_route();
    engine.publish.capture_facts.history.standard_exports.clear();
    for id in 1..5 {
        let id = plan::ModuleId(id);
        let mut module = merged_module(vec!["manifest", "scan"]);
        module.id = id;
        engine.publish.capture_facts.history.modules.insert(id, module);
    }
    let history = &mut engine.publish.capture_facts.history;
    history.standard_exports.insert(
        plan::ModuleId(0),
        BTreeSet::from([StandardExportFact::Present]),
    );
    history.standard_exports.insert(
        plan::ModuleId(1),
        BTreeSet::from([StandardExportFact::Absent]),
    );
    history.standard_exports.insert(
        plan::ModuleId(2),
        BTreeSet::from([StandardExportFact::Absent]),
    );
    history.standard_exports.insert(
        plan::ModuleId(3),
        BTreeSet::from([StandardExportFact::Outside]),
    );
    history.standard_exports.insert(
        plan::ModuleId(4),
        BTreeSet::from([StandardExportFact::Absent, StandardExportFact::Present]),
    );

    let selection = engine.interface_selection(&Default::default());
    assert_eq!(
        selection
            .standard_exports
            .iter()
            .map(|export| (export.module, export.status))
            .collect::<Vec<_>>(),
        [
            (0, "present"),
            (1, "legacy_absent"),
            (2, "legacy_absent"),
            (3, "outside_module"),
            (4, "unresolved"),
        ]
    );
    let mut evidence = evidence_verdict(engine.plan(), engine.pinned(), &engine.publish.counters);
    evidence.slots = 1;
    evidence.verdict();
    assert_eq!(evidence.completeness, "COMPLETE");
    evidence.interface_selection = selection;
    evidence.verdict();
    assert_eq!(evidence.completeness, "PARTIAL");
}

#[test]
fn standard_export_reducer_is_order_independent_and_fail_closed() {
    let present = BTreeSet::from([StandardExportFact::Present]);
    let absent = BTreeSet::from([StandardExportFact::Absent]);
    let outside = BTreeSet::from([StandardExportFact::Outside]);
    let conflicting = BTreeSet::from([StandardExportFact::Present, StandardExportFact::Absent]);
    assert_eq!(standard_export_status(Some(&present)), "present");
    assert_eq!(standard_export_status(Some(&outside)), "outside_module");
    assert_eq!(standard_export_status(Some(&absent)), "legacy_absent");
    assert_eq!(standard_export_status(None), "unresolved");
    assert_eq!(standard_export_status(Some(&BTreeSet::new())), "unresolved");
    assert_eq!(standard_export_status(Some(&conflicting)), "unresolved");
}

#[test]
fn selection_result_flags_publish_only_a_finite_class() {
    // "SECRET!!" as a u64: 8 bytes a caller could aim *ppInterface at.
    const HOSTILE: u64 = 0x5345_4352_4554_2121;
    let tuple = |flags: u64| render::SelectionTuple {
        module: 0,
        request: SelectionRequest {
            name: SelectionNameClass::ExactStandard,
            version: SelectionVersionClass::V3_0,
            flags: 1,
        },
        rv: 0,
        result: Some(SelectionRequest {
            name: SelectionNameClass::ExactStandard,
            version: SelectionVersionClass::V3_0,
            flags,
        }),
        table_match: false,
        inventory_matches: Vec::new(),
        authority: SelectionAuthority::None,
        count: 1,
    };
    for (flags, class) in [
        (0, "zero"),
        (cryptoki_sys::CKF_INTERFACE_FORK_SAFE, "fork_safe"),
        (
            p11scope_ebpf_common::DISCOVERY_INTERFACE_FLAGS_OTHER,
            "other",
        ),
        (HOSTILE, "other"),
        (u64::MAX, "other"),
    ] {
        let json = serde_json::to_value(tuple(flags)).unwrap();
        assert_eq!(json["result"]["flags"], class, "{flags:#x}");
        // Request flags stay the caller's scalar argument.
        assert_eq!(json["request"]["flags"], 1);
        let text = json.to_string();
        assert!(
            !text.contains(&HOSTILE.to_string()),
            "raw word leaked: {text}"
        );
        assert!(!text.contains("SECRET"), "raw bytes leaked: {text}");
    }
    let json = serde_json::to_value(render::SelectionTuple {
        result: None,
        ..tuple(0)
    })
    .unwrap();
    assert!(json["result"].is_null());
}
