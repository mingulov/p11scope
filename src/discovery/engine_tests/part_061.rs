
fn scanned_manifest_replacement(paths: &[PathBuf], targets: &[u32]) -> ScannedModule {
    let facts: Vec<_> = paths.iter().map(|path| object_facts(path)).collect();
    ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        view: ProcessViewId::for_test(0),
        mount_namespace: current_mount_namespace(),
        key: facts[0].0,
        path: paths[0].display().to_string(),
        tables_scan_finished: false,
        tables_decode_stopped: false,
        decoder_abi: Some(ElfAbi::Lp64),
        exports: vec!["C_GetFunctionList".into()],
        tables: vec![ScannedTable {
            version: (2, 0),
            walk: "full",
            entries: pkcs11_module::FUNCTION_LIST_FIELDS[..67]
                .iter()
                .zip(targets)
                .map(|(field, object)| ScannedEntry {
                    name: field.name,
                    object: facts[*object as usize].0,
                    object_path: paths[*object as usize].display().to_string(),
                    file_offset: facts[*object as usize].2,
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
    }
}

fn manifest_input_from_pinning(path: &str, manifest: Manifest) -> ManifestInput {
    let pinning = pin_manifest_objects_deferred(&manifest).unwrap();
    ManifestInput {
        path: PathBuf::from(path),
        manifest,
        pins: pinning.pins,
        stale: pinning.stale,
    }
}

fn pin_scan(module: &ScannedModule) -> PinnedObjects {
    let (mut pins, skipped) = pin_scanned_objects(
        std::process::id(),
        std::slice::from_ref(module),
        &mut CaptureWorkBudget::default(),
    )
    .unwrap();
    assert!(skipped.is_empty(), "{skipped:?}");
    // Synthetic entries use fake offsets; prove them so engine-logic tests
    // keep binding under the strict rule.
    pins.prove_scanned_entries_for_test(std::slice::from_ref(module));
    pins
}

#[test]
fn discovery_open_stale_manifest_object_uses_only_the_exact_scanned_replacement() {
    let dir = tempfile::tempdir().unwrap();
    let provider = dir.path().join("provider.so");
    std::fs::copy("/bin/sh", &provider).unwrap();
    let paths = vec![provider.clone()];
    let targets = vec![0; 67];
    let manifest = valid_manifest_for(&paths, &targets);
    let scan = scanned_manifest_replacement(&paths, &targets);
    let scan_offset = scan.tables[0].entries[0].file_offset;
    let scan_pins = pin_scan(&scan);
    std::fs::remove_file(&provider).unwrap();
    let input = manifest_input_from_pinning("open-stale.json", manifest);
    assert_eq!(input.stale[0].reason, ManifestStaleReason::OpenStale);

    let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
    let stale_view = view.id();
    let mut discovered = discovered_from_inputs(vec![view], vec![scan], scan_pins, vec![input]);

    assert_eq!(discovered.publish.plan.modules[0].source, "scan");
    assert_eq!(discovered.publish.plan.slots.len(), 1);
    assert_eq!(discovered.publish.plan.slots[0].file_offset, scan_offset);
    assert!(!discovered.publish.plan.slots[0].semantic_authorized);
    assert_eq!(
        discovered.publish.plan.slots[0].semantics,
        p11scope_ebpf_common::SlotSemantics::COUNT_ONLY
    );
    assert_eq!(discovered.publish.counters.manifest_fallbacks.len(), 1);
    assert_eq!(discovered.publish.counters.uncorroborated, 1);
    assert_eq!(discovered.publish.discovery.manifest_object_fallbacks.len(), 1);

    // Never-stop: losing the replacement view gaps the stale object instead
    // of aborting the rebuild.
    remove_stale_views(&mut discovered, &[stale_view])
        .expect("stale fallback loss gaps the object");
    assert!(
        discovered.publish.plan.slots.is_empty(),
        "no replacement leaves nothing to attach: {:?}",
        discovered.publish.plan.slots
    );
    assert!(
        !discovered.publish.counters.object_skips.is_empty(),
        "the lost replacement is a recorded gap"
    );
}

#[test]
fn discovery_open_stale_manifest_object_ignores_diverging_manifest_entries() {
    // Controller ruling 2026-11-12 05:25, clause 2: the stale
    // manifest's entries are never used. Every manifest entry
    // diverges from the scanned table (a valid executable offset,
    // but not a scanned one); the fallback still proves by
    // names/version, the slot lands on the exact scanned target and
    // stays count-only.
    let dir = tempfile::tempdir().unwrap();
    let provider = dir.path().join("provider.so");
    std::fs::copy("/bin/sh", &provider).unwrap();
    let file = scopekit_heldfile::open_object(&provider).unwrap();
    let inspected = p11scope_manifest::identity::inspect_file(&file).unwrap();
    let scan_offset = inspected.executable_ranges[0].0;
    let divergent = inspected
        .executable_ranges
        .iter()
        .find_map(|(start, end)| {
            (*start..*end)
                .step_by(8)
                .find(|offset| *offset != scan_offset)
        })
        .expect("the fixture has a second executable offset");
    let paths = vec![provider.clone()];
    let targets = vec![0; 67];
    let mut manifest = valid_manifest_for(&paths, &targets);
    for function in &mut manifest.surfaces[0].functions {
        let Resolution::Resolved { file_offset, .. } = &mut function.resolution else {
            unreachable!()
        };
        *file_offset = divergent;
    }
    let scan = scanned_manifest_replacement(&paths, &targets);
    assert_eq!(scan.tables[0].entries[0].file_offset, scan_offset);
    let scan_pins = pin_scan(&scan);
    std::fs::remove_file(&provider).unwrap();
    let input = manifest_input_from_pinning("open-stale-divergent.json", manifest);
    assert_eq!(input.stale[0].reason, ManifestStaleReason::OpenStale);

    let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
    let discovered = discovered_from_inputs(vec![view], vec![scan], scan_pins, vec![input]);

    assert_eq!(discovered.publish.plan.modules[0].source, "scan");
    assert_eq!(discovered.publish.plan.slots.len(), 1);
    assert_eq!(discovered.publish.plan.slots[0].file_offset, scan_offset);
    assert!(
        !discovered.publish.plan.slots[0].semantic_authorized,
        "diverging stale entries grant no semantic authority"
    );
    assert_eq!(
        discovered.publish.plan.slots[0].semantics,
        p11scope_ebpf_common::SlotSemantics::COUNT_ONLY
    );
    assert_eq!(discovered.publish.counters.manifest_fallbacks.len(), 1);
}

#[test]
fn discovery_identity_stale_object_with_invalid_offset_is_skipped_before_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let provider = dir.path().join("provider.so");
    std::fs::copy("/bin/sh", &provider).unwrap();
    let paths = vec![provider.clone()];
    let targets = vec![0; 67];
    let mut manifest = valid_manifest_for(&paths, &targets);
    for function in &mut manifest.surfaces[0].functions {
        let Resolution::Resolved { file_offset, .. } = &mut function.resolution else {
            unreachable!()
        };
        *file_offset = 0xdead_beef;
    }
    std::fs::copy("/bin/true", &provider).unwrap();
    // Never-stop: invalid offsets gap the object, siblings continue.
    let pinning = pin_manifest_objects_deferred(&manifest)
        .expect("invalid offsets gap the object before stale fallback");
    assert_eq!(pinning.pins.pinned().count(), 0);
    assert_eq!(pinning.skipped.len(), 1);
    assert!(
        pinning.skipped[0]
            .reason
            .contains("outside every executable"),
        "{:?}",
        pinning.skipped
    );
}

#[test]
fn discovery_complementary_partial_tables_do_not_cover_one_stale_surface() {
    let dir = tempfile::tempdir().unwrap();
    let provider = dir.path().join("provider.so");
    build_fixture_so(&provider, FIXTURE_ORIGINAL);
    let paths = vec![provider.clone()];
    let targets = vec![0; 67];
    let manifest = valid_manifest_for(&paths, &targets);
    replace_fixture_with_changed_elf(&provider);
    let mut scan = scanned_manifest_replacement(&paths, &targets);
    let mut second = scan.tables[0].clone();
    let midpoint = scan.tables[0].entries.len() / 2;
    second.entries = scan.tables[0].entries.split_off(midpoint);
    second.address += 0x1000;
    scan.tables.push(second);
    let pins = pin_scan(&scan);
    let input = manifest_input_from_pinning("partial-tables.json", manifest);
    let mut discovered = lifecycle_discovered(vec![
        ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap(),
    ]);
    discovered.view_table.scan_inputs.insert(
        ProcessViewId::for_test(0),
        ScanInput {
            modules: vec![scan],
            pins,
            counters: DiscoveryCounters::default(),
        },
    );
    discovered.inputs.manifest_inputs.push(input);

    // Never-stop: uncovered stale surfaces gap instead of aborting the
    // rebuild; the partial tables still prove nothing.
    rebuild_discovered(&mut discovered)
        .expect("two partial tables cannot manufacture one complete proof, so the surface gaps");
    assert!(
        !discovered.publish.counters.object_skips.is_empty(),
        "the uncovered stale surface is a recorded gap"
    );
    assert!(
        !discovered.publish.plan.modules.is_empty()
            && discovered.publish.plan.modules.iter().all(|m| !m.corroborated),
        "the partial tables prove nothing: no corroborated module: {:?}",
        discovered.publish.plan.modules
    );
    assert!(
        discovered
            .publish.plan
            .modules
            .iter()
            .all(|m| !m.source.contains("manifest")),
        "the skipped manifest lends no claim to the plan: {:?}",
        discovered.publish.plan.modules
    );
}

#[test]
fn discovery_one_duplicate_table_cannot_prove_two_manifest_surfaces() {
    let dir = tempfile::tempdir().unwrap();
    let provider = dir.path().join("provider.so");
    build_fixture_so(&provider, FIXTURE_ORIGINAL);
    let paths = vec![provider.clone()];
    let targets = vec![0; 67];
    let mut manifest = valid_manifest_for(&paths, &targets);
    manifest.interface_list = Acquisition::Ok;
    manifest.surfaces[0] = SurfaceRecord {
        source: SurfaceSource::LegacyFunctionList,
        acquisition: Acquisition::Absent,
        version: None,
        walk: WalkOutcome::NotWalked,
        functions: vec![],
    };
    let functions: Vec<_> = pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .chain(pkcs11_module::FUNCTION_LIST_3_0_EXTRA_FIELDS)
        .map(|field| FunctionRecord {
            name: field.name.into(),
            resolution: Resolution::Resolved {
                object: 0,
                file_offset: object_facts(&provider).2,
            },
        })
        .collect();
    let interface = |index| SurfaceRecord {
        source: SurfaceSource::Interface {
            index,
            raw_name_hex: Some("504b4353203131".into()),
            name_lossy: Some("PKCS 11".into()),
            name_error: None,
            flags: 0,
            classification: InterfaceClassification::ExactStandard,
        },
        acquisition: Acquisition::Ok,
        version: Some(Version { major: 3, minor: 0 }),
        walk: WalkOutcome::Full,
        functions: functions.clone(),
    };
    manifest.surfaces.extend([interface(0), interface(1)]);
    replace_fixture_with_changed_elf(&provider);
    let mut scan = scanned_manifest_replacement(&paths, &targets);
    let (key, _, offset) = object_facts(&provider);
    scan.tables[0].version = (3, 0);
    scan.tables[0].entries = pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .chain(pkcs11_module::FUNCTION_LIST_3_0_EXTRA_FIELDS)
        .flat_map(|field| {
            std::iter::repeat_n(
                ScannedEntry {
                    name: field.name,
                    object: key,
                    object_path: provider.display().to_string(),
                    file_offset: offset,
                },
                2,
            )
        })
        .collect();
    let pins = pin_scan(&scan);
    let input = manifest_input_from_pinning("duplicate-table.json", manifest);
    let mut discovered = lifecycle_discovered(vec![
        ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap(),
    ]);
    discovered.view_table.scan_inputs.insert(
        ProcessViewId::for_test(0),
        ScanInput {
            modules: vec![scan],
            pins,
            counters: DiscoveryCounters::default(),
        },
    );
    discovered.inputs.manifest_inputs.push(input);

    // Never-stop: a table that cannot cover two surfaces gaps the stale
    // surface instead of aborting the rebuild; reuse still proves nothing.
    rebuild_discovered(&mut discovered)
        .expect("one table cannot be reused for two manifest surfaces, so the surface gaps");
    assert!(
        !discovered.publish.counters.object_skips.is_empty(),
        "the uncovered stale surface is a recorded gap"
    );
    assert!(
        !discovered.publish.plan.modules.is_empty()
            && discovered.publish.plan.modules.iter().all(|m| !m.corroborated),
        "the reused table proves nothing: no corroborated module: {:?}",
        discovered.publish.plan.modules
    );
    assert!(
        discovered
            .publish.plan
            .modules
            .iter()
            .all(|m| !m.source.contains("manifest")),
        "the skipped manifest lends no claim to the plan: {:?}",
        discovered.publish.plan.modules
    );
}

#[test]
fn discovery_stale_module_requires_coverage_for_unresolved_claims() {
    let dir = tempfile::tempdir().unwrap();
    let provider = dir.path().join("provider.so");
    build_fixture_so(&provider, FIXTURE_ORIGINAL);
    let paths = vec![provider.clone()];
    let targets = vec![0; 67];
    let mut manifest = valid_manifest_for(&paths, &targets);
    manifest.surfaces[0].functions[66].resolution = Resolution::NullPointer;
    replace_fixture_with_changed_elf(&provider);
    let mut scan = scanned_manifest_replacement(&paths, &targets);
    scan.tables[0].entries.pop();
    let pins = pin_scan(&scan);
    let input = manifest_input_from_pinning("unresolved-claim.json", manifest);
    let mut discovered = lifecycle_discovered(vec![
        ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap(),
    ]);
    discovered.view_table.scan_inputs.insert(
        ProcessViewId::for_test(0),
        ScanInput {
            modules: vec![scan],
            pins,
            counters: DiscoveryCounters::default(),
        },
    );
    discovered.inputs.manifest_inputs.push(input);

    // Never-stop: an uncovered stale module gaps instead of aborting
    // the rebuild; the discarded records still prove nothing.
    rebuild_discovered(&mut discovered)
        .expect("discarded unresolved records still require table coverage, so the module gaps");
    assert!(
        !discovered.publish.counters.object_skips.is_empty(),
        "the uncovered stale module is a recorded gap"
    );
    assert!(
        !discovered.publish.plan.modules.is_empty()
            && discovered.publish.plan.modules.iter().all(|m| !m.corroborated),
        "the discarded records prove nothing: no corroborated module: {:?}",
        discovered.publish.plan.modules
    );
    assert!(
        discovered
            .publish.plan
            .modules
            .iter()
            .all(|m| !m.source.contains("manifest")),
        "the skipped manifest lends no claim to the plan: {:?}",
        discovered.publish.plan.modules
    );
}

#[test]
fn discovery_mixed_manifest_drops_only_the_stale_dependency_claims() {
    let dir = tempfile::tempdir().unwrap();
    let provider = dir.path().join("provider.so");
    let replaced = dir.path().join("replaced.so");
    let fresh = dir.path().join("fresh.so");
    for path in [&provider, &fresh] {
        build_fixture_so(path, FIXTURE_ORIGINAL);
    }
    // The stale object carries the scan's cross-object bootstrap forward,
    // so it must genuinely define C_GetFunctionList (F2 fail-closed
    // contract); the manifest and the scan claim its true definition
    // offset rather than the executable-range start.
    build_fixture_so_with_bootstrap(&replaced, FIXTURE_ORIGINAL);
    let bootstrap_offset = fixture_bootstrap_offset(&replaced);
    let paths = vec![provider.clone(), replaced.clone(), fresh.clone()];
    let mut targets = vec![0; 67];
    targets[0] = 1;
    targets[1] = 2;
    targets[2] = 2;
    targets[3] = 1;
    let mut manifest = valid_manifest_for(&paths, &targets);
    assert_eq!(
        manifest.surfaces[0].functions[3].name, "C_GetFunctionList",
        "the catalog order pins which stale claim is the bootstrap"
    );
    match &mut manifest.surfaces[0].functions[3].resolution {
        Resolution::Resolved { file_offset, .. } => *file_offset = bootstrap_offset,
        resolution => panic!("the stale bootstrap claim must resolve: {resolution:?}"),
    }
    let stale_offset = object_facts(&replaced).2;
    let fresh_offset = object_facts(&fresh).2;
    manifest.alias_groups = vec![
        AliasGroup {
            object: 1,
            file_offset: stale_offset,
            entries: vec![
                AliasEntry {
                    surface: 0,
                    name: manifest.surfaces[0].functions[0].name.clone(),
                },
                AliasEntry {
                    surface: 0,
                    name: manifest.surfaces[0].functions[3].name.clone(),
                },
            ],
        },
        AliasGroup {
            object: 2,
            file_offset: fresh_offset,
            entries: vec![
                AliasEntry {
                    surface: 0,
                    name: manifest.surfaces[0].functions[1].name.clone(),
                },
                AliasEntry {
                    surface: 0,
                    name: manifest.surfaces[0].functions[2].name.clone(),
                },
            ],
        },
    ];

    replace_fixture_with_changed_elf(&replaced);
    let mut scan_targets = targets.clone();
    scan_targets[1] = 0;
    scan_targets[2] = 0;
    let mut scan = scanned_manifest_replacement(&paths, &scan_targets);
    assert_eq!(
        scan.tables[0].entries[3].name, "C_GetFunctionList",
        "the catalog order pins which scan entry is the bootstrap"
    );
    scan.tables[0].entries[3].file_offset = bootstrap_offset;
    scan.tables[0].entries[4].file_offset += 1;
    let scan_pins = pin_scan(&scan);
    let input = manifest_input_from_pinning("mixed-valid.json", manifest);
    assert_eq!(input.stale.len(), 1);
    assert_eq!(input.stale[0].object, 1);

    let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
    let discovered = discovered_from_inputs(vec![view], vec![scan], scan_pins, vec![input]);

    assert_eq!(discovered.publish.counters.manifest_fallbacks.len(), 1);
    assert_eq!(discovered.publish.discovery.manifest_object_fallbacks.len(), 1);
    assert_eq!(discovered.inputs.manifests.len(), 1);
    let filtered = &discovered.inputs.manifests[0];
    assert_eq!(filtered.surfaces.len(), 1);
    assert_eq!(filtered.surfaces[0].walk, WalkOutcome::Full);
    assert_eq!(filtered.surfaces[0].functions.len(), 67);
    for index in [0, 3] {
        assert!(matches!(
            &filtered.surfaces[0].functions[index].resolution,
            Resolution::UnusableFile { reason, path_hex }
                if reason == "superseded by exact scan fallback" && path_hex.is_empty()
        ));
    }
    for index in [1, 2] {
        assert!(matches!(
            filtered.surfaces[0].functions[index].resolution,
            Resolution::Resolved { object: 1, file_offset } if file_offset == fresh_offset
        ));
    }
    assert_eq!(
        filtered
            .objects
            .iter()
            .map(|object| (object.id, object.path.as_str()))
            .collect::<Vec<_>>(),
        vec![
            (0, provider.to_str().unwrap()),
            (1, fresh.to_str().unwrap())
        ]
    );
    assert_eq!(
        filtered
            .provenance_objects
            .iter()
            .map(|object| object.path.as_str())
            .collect::<Vec<_>>(),
        vec![provider.to_str().unwrap(), fresh.to_str().unwrap()]
    );
    assert_eq!(filtered.alias_groups.len(), 1);
    assert_eq!(filtered.alias_groups[0].object, 1);
    assert_eq!(filtered.alias_groups[0].entries.len(), 2);
    let module_objects = &discovered.publish.discovery.modules[0].objects;
    let sources_for = |path: &Path| {
        let key = object_facts(path).0;
        module_objects
            .iter()
            .find(|object| {
                object.dev == (key.device.major, key.device.minor) && object.ino == key.inode
            })
            .map(|object| object.sources.as_slice())
    };
    assert_eq!(
        sources_for(&provider),
        Some(["scan", "manifest"].as_slice())
    );
    assert_eq!(sources_for(&replaced), Some(["scan"].as_slice()));
    assert_eq!(sources_for(&fresh), Some(["manifest"].as_slice()));
    assert_eq!(
        discovered.publish.plan.entries_seen, 72,
        "62 exact scan/manifest claims count once; distinct claims remain"
    );
    assert_eq!(discovered.publish.plan.surfaces.len(), 2);
    assert_eq!(
        discovered.publish.plan.modules[0]
            .tables
            .iter()
            .map(|table| (table.source, table.entries))
            .collect::<Vec<_>>(),
        vec![("scan", 67), ("manifest", 67)]
    );
    assert_eq!(
        discovered
            .publish.plan
            .skipped
            .iter()
            .filter(|skip| skip.reason == "superseded by exact scan fallback")
            .count(),
        2
    );
}

#[test]
fn discovery_dependency_fallback_rejects_an_unrelated_modules_table() {
    let dir = tempfile::tempdir().unwrap();
    let provider = dir.path().join("provider.so");
    let replaced = dir.path().join("replaced.so");
    let unrelated = dir.path().join("unrelated.so");
    for path in [&provider, &replaced, &unrelated] {
        build_fixture_so(path, FIXTURE_ORIGINAL);
    }
    let paths = vec![provider.clone(), replaced.clone()];
    let mut manifest_targets = vec![0; 67];
    manifest_targets[0] = 1;
    let manifest = valid_manifest_for(&paths, &manifest_targets);

    replace_fixture_with_changed_elf(&replaced);
    let owner_scan = scanned_manifest_replacement(&paths, &vec![0; 67]);
    let unrelated_scan = scanned_manifest_replacement(&[unrelated, replaced], &manifest_targets);
    let modules = vec![owner_scan, unrelated_scan];
    let (pins, skipped) = pin_scanned_objects(
        std::process::id(),
        &modules,
        &mut CaptureWorkBudget::default(),
    )
    .unwrap();
    assert!(skipped.is_empty(), "{skipped:?}");
    let input = manifest_input_from_pinning("unrelated.json", manifest);
    assert_eq!(input.stale.len(), 1);

    let mut discovered = lifecycle_discovered(vec![
        ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap(),
    ]);
    discovered.view_table.scan_inputs.insert(
        ProcessViewId::for_test(0),
        ScanInput {
            modules,
            pins,
            counters: DiscoveryCounters::default(),
        },
    );
    discovered.inputs.manifest_inputs.push(input);

    // Never-stop: the stale object gaps instead of aborting the
    // rebuild; the unrelated table still cannot replace its dependency.
    rebuild_discovered(&mut discovered).expect(
        "only the exact manifest module's scan view may replace its dependency, so the stale object gaps",
    );
    assert!(
        discovered
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.reason.contains("stale manifest object 1")
                && skip.reason.contains("has no scanned replacement")),
        "the uncovered stale object is a recorded gap: {:?}",
        discovered.publish.counters.object_skips
    );
    assert!(
        discovered.publish.counters.notes.is_empty(),
        "no fallback to the unrelated table was taken: {:?}",
        discovered.publish.counters.notes
    );
}

#[test]
fn discovery_fallback_fails_when_the_proof_module_is_refused_at_capacity() {
    let dir = tempfile::tempdir().unwrap();
    let provider = dir.path().join("provider.so");
    let replaced = dir.path().join("replaced.so");
    let unrelated = dir.path().join("unrelated.so");
    for path in [&provider, &replaced, &unrelated] {
        build_fixture_so(path, FIXTURE_ORIGINAL);
    }
    let paths = vec![provider.clone(), replaced.clone()];
    let mut targets = vec![0; 67];
    targets[0] = 1;
    let manifest = valid_manifest_for(&paths, &targets);
    replace_fixture_with_changed_elf(&replaced);

    let mut proof_module = scanned_manifest_replacement(&paths, &targets);
    let (provider_key, _, _) = object_facts(&provider);
    proof_module.tables[0]
        .entries
        .extend(
            (0..p11scope_ebpf_common::MAX_SLOTS).map(|index| ScannedEntry {
                name: "C_Initialize",
                object: provider_key,
                object_path: provider.display().to_string(),
                file_offset: 0x1000_0000 + u64::from(index),
            }),
        );
    let unrelated_module = scanned_manifest_replacement(&[unrelated, replaced], &targets);
    let modules = vec![proof_module, unrelated_module];
    let (mut pins, skipped) = pin_scanned_objects(
        std::process::id(),
        &modules,
        &mut CaptureWorkBudget::default(),
    )
    .unwrap();
    assert!(skipped.is_empty(), "{skipped:?}");
    // Synthetic entries use fake offsets; prove them so the strict rebuild
    // binds and the capacity-refusal logic under test is reached.
    pins.prove_scanned_entries_for_test(&modules);
    let input = manifest_input_from_pinning("capacity-proof.json", manifest);
    let mut discovered = lifecycle_discovered(vec![
        ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap(),
    ]);
    discovered.view_table.scan_inputs.insert(
        ProcessViewId::for_test(0),
        ScanInput {
            modules,
            pins,
            counters: DiscoveryCounters::default(),
        },
    );
    discovered.inputs.manifest_inputs.push(input);

    let error = rebuild_discovered(&mut discovered)
        .expect_err("an unrelated admitted module using the dependency cannot preserve the proof");
    assert!(error.to_string().contains("proof"), "{error:#}");
}

#[test]
fn discovery_fallback_binding_rejects_a_proof_table_lost_during_reconciliation() {
    let dir = tempfile::tempdir().unwrap();
    let provider = dir.path().join("provider.so");
    build_fixture_so(&provider, FIXTURE_ORIGINAL);
    let paths = vec![provider.clone()];
    let targets = vec![0; 67];
    let manifest = valid_manifest_for(&paths, &targets);
    replace_fixture_with_changed_elf(&provider);
    let scan = scanned_manifest_replacement(&paths, &targets);
    let mut pins = pin_scan(&scan);
    let input = manifest_input_from_pinning("reconciliation-loss.json", manifest);
    let proof = scanned_replacement(
        &input.manifest,
        &input.stale[0],
        std::slice::from_ref(&scan),
        &pins,
        &input.pins,
    )
    .expect("the pristine scan table proves the pending fallback");
    let (mut reconciled, _, _) = reconcile_scanned_modules(std::slice::from_ref(&scan), &mut pins);
    reconciled[0].scanned.tables.clear();
    reconciled[0].entry_objects.clear();
    reconciled[0].forward_verified.clear();

    assert!(
        bind_fallback_proof(&proof, &reconciled).is_none(),
        "a candidate locator is not proof after its exact table is gone"
    );
}

#[test]
fn discovery_open_stale_sole_source_is_gapped_after_scan_availability_is_known() {
    let dir = tempfile::tempdir().unwrap();
    let provider = dir.path().join("provider.so");
    std::fs::copy("/bin/sh", &provider).unwrap();
    let manifest = valid_manifest_for(std::slice::from_ref(&provider), &vec![0; 67]);
    std::fs::remove_file(&provider).unwrap();
    let input = manifest_input_from_pinning("sole-source.json", manifest);
    let mut discovered = lifecycle_discovered(Vec::new());
    discovered.inputs.manifest_inputs.push(input);

    // Never-stop: no scan replacement gaps the stale object, siblings continue.
    rebuild_discovered(&mut discovered).expect("sole stale source gaps");
    assert!(discovered.publish.plan.slots.is_empty());
    assert!(
        !discovered.publish.counters.object_skips.is_empty(),
        "the stale sole source is a recorded gap"
    );
}

#[test]
fn discovery_mixed_manifest_cannot_hide_a_stale_sole_source_object() {
    let dir = tempfile::tempdir().unwrap();
    let provider = dir.path().join("provider.so");
    let replaced = dir.path().join("replaced.so");
    let sole = dir.path().join("sole.so");
    for path in [&provider, &replaced, &sole] {
        build_fixture_so(path, FIXTURE_ORIGINAL);
    }
    let mut targets = vec![0; 67];
    targets[0] = 1;
    targets[1] = 2;
    let manifest = valid_manifest_for(
        &[provider.clone(), replaced.clone(), sole.clone()],
        &targets,
    );
    replace_fixture_with_changed_elf(&replaced);
    std::fs::remove_file(&sole).unwrap();

    let mut scan_targets = targets.clone();
    scan_targets[1] = 0;
    let scan = scanned_manifest_replacement(&[provider, replaced], &scan_targets);
    let scan_pins = pin_scan(&scan);
    let input = manifest_input_from_pinning("mixed.json", manifest);
    assert_eq!(input.stale.len(), 2);
    let mut discovered = lifecycle_discovered(vec![
        ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap(),
    ]);
    discovered.view_table.scan_inputs.insert(
        ProcessViewId::for_test(0),
        ScanInput {
            modules: vec![scan],
            pins: scan_pins,
            counters: DiscoveryCounters::default(),
        },
    );
    discovered.inputs.manifest_inputs.push(input);

    // Never-stop: the sole object without a replacement gaps while the
    // replaced object still falls back to its scanned table.
    rebuild_discovered(&mut discovered).expect("sole stale gaps, replaced falls back");
    assert!(
        !discovered.publish.counters.object_skips.is_empty(),
        "the stale sole source is a recorded gap"
    );
}

#[derive(Debug)]
struct FakeSession(std::rc::Rc<std::cell::RefCell<Vec<&'static str>>>);

impl Drop for FakeSession {
    fn drop(&mut self) {
        self.0.borrow_mut().push("drop");
    }
}

/// Mutation caught: starting before the precheck would attach against a raw,
/// potentially recycled named PID.
#[test]
fn named_generation_change_before_attach_never_starts_a_session() {
    let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
    let stale = view.id();
    let mut discovered = lifecycle_discovered(vec![view]);
    let starts = Cell::new(0);
    let error = start_retained_with(
        &mut discovered,
        true,
        |_| vec![stale],
        |_, _| {
            starts.set(starts.get() + 1);
            Ok(FakeSession(Default::default()))
        },
    )
    .expect_err("a named generation change is fatal");
    assert!(error.to_string().contains("before attach"), "{error:#}");
    assert_eq!(starts.get(), 0, "no attach action may follow the mismatch");
}

/// Mutation caught: returning the new session before the postcheck would make its
/// ring/maps consumable; failing without dropping it would leave its links live.
#[test]
fn named_generation_change_during_attach_drops_before_event_consumption() {
    let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
    let stale = view.id();
    let mut discovered = lifecycle_discovered(vec![view]);
    let checks = Cell::new(0);
    let log = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let error = start_retained_with(
        &mut discovered,
        true,
        |_| {
            checks.set(checks.get() + 1);
            (checks.get() == 2).then_some(stale).into_iter().collect()
        },
        |_, _| {
            log.borrow_mut().push("start");
            Ok(FakeSession(std::rc::Rc::clone(&log)))
        },
    )
    .expect_err("a named generation change is fatal");
    assert!(error.to_string().contains("while attaching"), "{error:#}");
    assert_eq!(*log.borrow(), ["start", "drop"]);
    assert!(!log.borrow().contains(&"consume"));
}
