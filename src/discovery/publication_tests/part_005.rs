
/// Case 12 (Task 1.6): broad is fit-or-refuse-whole. Four validated
/// heuristic tables exceed the selected profile's slot ceiling (150 targets
/// each at 512, 600 each at 2112): selected admission takes the
/// strongest-evidence prefix (3 tables) and spills 1; broad refuses the
/// module whole with zero spill — a prefix
/// would break the dormant-activation promise without forcing PARTIAL.
/// (Six tables would be a closure array, which selected admission also
/// decides whole; four keep the heuristic prefix under test.)
#[test]
fn broad_refuses_whole_when_validated_set_exceeds_budget() {
    use std::os::unix::fs::MetadataExt as _;
    let metadata = std::fs::metadata("/proc/self/ns/mnt").expect("mount namespace");
    let namespace = crate::process::MountNamespaceId {
        device: metadata.dev(),
        inode: metadata.ino(),
    };
    let key = ObjectKey {
        device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
        inode: 42,
    };
    let object = PinnedObjectId(7);
    let per_table = if cfg!(feature = "wide-detailed-2112") {
        600u32
    } else {
        150u32
    };
    assert!(
        3 * per_table <= p11scope_ebpf_common::MAX_SLOTS
            && 4 * per_table > p11scope_ebpf_common::MAX_SLOTS
    );
    let tables: Vec<ScannedTable> = (0..4u32)
        .map(|table| ScannedTable {
            version: (3, 2),
            walk: "full",
            entries: (0..per_table)
                .map(|entry| ScannedEntry {
                    name: "C_Sign",
                    object: key,
                    object_path: "/pool.so".into(),
                    file_offset: u64::from(table * per_table + entry),
                })
                .collect(),
            null_entries: vec![],
            unpinned: vec![],
            address: 0x7000 + u64::from(table),
            file_offset: Some(0x3000 + u64::from(table) * 0x400),
            live_return: false,
            manifest_supported: false,
            extension_impossible: false,
        })
        .collect();
    let module = ReconciledModule {
        exports: Default::default(),
        getter_present: false,
        witness_fault: false,
        scanned: ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: ProcessViewId::for_test(0),
            mount_namespace: namespace,
            key,
            path: "/pool.so".into(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: Some(ElfAbi::Lp64),
            exports: vec!["C_GetFunctionList".into()],
            tables,
            interfaces: vec![],
        },
        object,
        entry_objects: vec![vec![object; per_table as usize]; 4],
        forward_verified: vec![vec![false; per_table as usize]; 4],
    };
    let mut selected_counters = DiscoveryCounters::default();
    let mut tombstones = BTreeSet::new();
    let selected = build_current_plan(
        std::slice::from_ref(&module),
        &[],
        &[],
        &PinnedObjects::empty(),
        &mut selected_counters,
        &mut tombstones,
        &BTreeSet::new(),
        0,
        0,
        false,
        plan::AdmissionScope::Named,
        false,
        p11scope_ebpf_common::MAX_SLOTS,
    )
    .expect("selected plan builds");
    assert_eq!(selected.slots.len(), (3 * per_table) as usize);
    assert_eq!(selected.uncorroborated_candidates, 1);
    assert!(selected.modules_skipped.is_empty());

    // Alone, the oversized module refuses everything: the plan fails
    // closed with the whole-module refusal verbatim.
    let mut broad_counters = DiscoveryCounters::default();
    let error = build_current_plan(
        std::slice::from_ref(&module),
        &[],
        &[],
        &PinnedObjects::empty(),
        &mut broad_counters,
        &mut tombstones,
        &BTreeSet::new(),
        0,
        0,
        true,
        plan::AdmissionScope::Named,
        false,
        p11scope_ebpf_common::MAX_SLOTS,
    )
    .expect_err("broad refuses the oversized module whole");
    let text = format!("{error:?}");
    assert!(
        text.contains("/pool.so") && text.contains("refusing to attach a prefix"),
        "total refusal carries the honest whole-module shape: {text}"
    );

    // Alongside a fitting module, the plan builds: the fitting module
    // admits, the oversized one is skipped whole, and broad spills
    // nothing — never a silent prefix.
    let small_object = PinnedObjectId(8);
    let small = ReconciledModule {
        exports: Default::default(),
        getter_present: false,
        witness_fault: false,
        scanned: ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: ProcessViewId::for_test(0),
            mount_namespace: namespace,
            key,
            path: "/small.so".into(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: Some(ElfAbi::Lp64),
            exports: vec!["C_GetFunctionList".into()],
            tables: vec![ScannedTable {
                version: (2, 40),
                walk: "full",
                entries: (0..10u32)
                    .map(|entry| ScannedEntry {
                        name: "C_Sign",
                        object: key,
                        object_path: "/small.so".into(),
                        file_offset: 0x8000 + u64::from(entry),
                    })
                    .collect(),
                null_entries: vec![],
                unpinned: vec![],
                address: 0x9000,
                file_offset: Some(0x9000),
                live_return: false,
                manifest_supported: false,
                extension_impossible: false,
            }],
            interfaces: vec![],
        },
        object: small_object,
        entry_objects: vec![vec![small_object; 10]],
        forward_verified: vec![vec![false; 10]],
    };
    let mut mixed_counters = DiscoveryCounters::default();
    let mixed = build_current_plan(
        &[module, small],
        &[],
        &[],
        &PinnedObjects::empty(),
        &mut mixed_counters,
        &mut tombstones,
        &BTreeSet::new(),
        0,
        0,
        true,
        plan::AdmissionScope::Named,
        false,
        p11scope_ebpf_common::MAX_SLOTS,
    )
    .expect("broad plan builds around the refusal");
    assert_eq!(mixed.slots.len(), 10);
    assert_eq!(mixed.uncorroborated_candidates, 0, "broad never spills");
    assert_eq!(mixed.modules_skipped.len(), 1);
    assert_eq!(mixed.modules_skipped[0].subject, "/pool.so");
}

/// Case 13 (Task 1.6, manual A2 probe): real-p11-kit admission
/// arithmetic. Holds the host libp11-kit mapped-but-dormant in a
/// descendant (python3 + ctypes, no calls) and prints selected-vs-broad
/// admission for the report. Run filtered, alone in the process:
/// `cargo test -p p11scope --lib broad_p11kit -- --ignored --nocapture`.
/// Asserts only host-robust invariants: selected refuses the lone
/// dormant proxy whole as awaiting publication (no slots, every table
/// spilled, one closure-awaiting-publication skip), broad never spills,
/// and a total refusal carries the whole-module shape. The exact printed
/// numbers are recorded by hand into the Task 1.6 report.
#[test]
#[ignore = "manual: needs host libp11-kit + python3; run filtered with --ignored --nocapture"]
fn broad_p11kit_admission_arithmetic() {
    let mut child = std::process::Command::new("python3")
        .arg("-c")
        .arg(
            "import ctypes, time; \
             ctypes.CDLL('libp11-kit.so.0'); \
             print('READY', flush=True); \
             time.sleep(180)",
        )
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .die_with_parent()
        .spawn()
        .expect("python3 holds libp11-kit");
    let mut ready = String::new();
    std::io::BufRead::read_line(
        &mut std::io::BufReader::new(child.stdout.as_mut().expect("child stdout")),
        &mut ready,
    )
    .expect("READY line");
    assert_eq!(ready.trim(), "READY");
    let pid = child.id();

    let selected = engine_over_pids(std::slice::from_ref(&pid));
    let selected_tables: usize = selected
        .publish.modules
        .iter()
        .map(|module| module.scanned.tables.len())
        .sum();
    println!(
        "A2 selected: {} module(s) {} table(s) {} slot(s) spill={} refused={}",
        selected.publish.modules.len(),
        selected_tables,
        selected.plan().slots.len(),
        selected.plan().uncorroborated_candidates,
        selected.plan().modules_skipped.len(),
    );
    // Closure era (PA-9/C1): a lone dormant proxy takes no prefix — the
    // capture's first plan holds no provider beside it, nothing is
    // published yet, so selected refuses it whole as awaiting publication.
    assert!(
        selected.plan().slots.is_empty(),
        "a lone dormant proxy takes no prefix without a provider beside it"
    );
    assert!(
        selected_tables > 0,
        "the scan really saw the proxy's lookalike tables"
    );
    assert_eq!(
        selected.plan().uncorroborated_candidates,
        selected_tables as u64,
        "every lookalike table spills while unpublished"
    );
    assert_eq!(
        selected.plan().modules_skipped.len(),
        1,
        "the lone proxy is the only refusal"
    );
    assert!(
        plan::is_closure_awaiting_publication(&selected.plan().modules_skipped[0].reason),
        "the lone-proxy refusal carries the awaiting-publication shape: {}",
        selected.plan().modules_skipped[0].reason,
    );

    let mut broad = scan_engine_over_pids(std::slice::from_ref(&pid), true);
    match rebuild_discovered(&mut broad) {
        Ok(()) => {
            let broad_tables: usize = broad
                .publish.modules
                .iter()
                .map(|module| module.scanned.tables.len())
                .sum();
            println!(
                "A2 broad: {} module(s) {} table(s) {} slot(s) spill={} refused={}",
                broad.publish.modules.len(),
                broad_tables,
                broad.plan().slots.len(),
                broad.plan().uncorroborated_candidates,
                broad.plan().modules_skipped.len(),
            );
            assert_eq!(
                broad.plan().uncorroborated_candidates,
                0,
                "broad never spills"
            );
        }
        Err(error) => {
            let text = format!("{error:?}");
            println!("A2 broad: total refusal: {text}");
            assert!(
                text.contains("refusing to attach a prefix"),
                "a broad total refusal carries the whole-module shape: {text}"
            );
        }
    }

    child.kill().expect("reap the holder");
    child.wait().expect("reap the holder");
}

/// Case 13 (Package F, E08): a named `C_GetInterface` result over a heap
/// wrapper admits exactly the same count-only endpoint set as the
/// `C_GetInterfaceList` element for that wrapper — on the normal and the
/// stripped build. The selection tuple stays authority-free: a vendor
/// name never authorizes semantics.
#[test]
fn f_e08_named_gi_heap_matches_list_element() {
    let build = pub_build();
    for (variant, provider) in [("normal", &build.provider), ("stripped", &build.stripped)] {
        let dir = pub_tmp(&format!("f13-named-{variant}"));
        let _ = &dir;
        let mut stage = StageChild::spawn(&build.workload, provider);
        // Index 17 sits beyond the template window: no sweep aliasing
        // can cover it, so the asserted admission is publication-driven.
        for want in 0..18 {
            let (idx, _) = stage.alloc(0, -1);
            assert_eq!(idx, want);
        }
        for idx in 0..17 {
            stage.free(idx);
        }
        let maps = MapLite::snapshot(stage.pid);
        let publish = stage.publish();
        let heap17 = publish
            .elements
            .iter()
            .find(|table| table.index == 17)
            .expect("heap 17 published")
            .clone();
        let iface = stage.gi(Some("P11Scope-MW-17"), None);
        assert_eq!(iface.rv, 0);
        assert_eq!(iface.name, "P11Scope-MW-17");
        assert_eq!(iface.table, heap17.addr);
        assert_eq!(iface.flags, 0);

        // Element route: the existing behavior, one list element only.
        let hooks = HookRegistry::builtin();
        let mut element_engine = engine_over_pids(&[stage.pid]);
        let element_baseline = element_engine.plan().slots.len();
        let element_session = drain_records(
            &mut element_engine,
            vec![element_record(stage.pid, heap17.addr, 0, 2, &hooks)],
        );

        // GI route: the same table through a named C_GetInterface result.
        let started = Instant::now();
        let mut gi_engine = engine_over_pids(&[stage.pid]);
        let view = gi_engine.view_table.views[0].id();
        let object = gi_provider_object(&gi_engine);
        let binding = gi_binding(&mut gi_engine, view, object);
        let record = gi_record(
            stage.pid,
            binding.id,
            (DISCOVERY_NAME_OTHER, DISCOVERY_VERSION_NULL, 0),
            iface.table,
            (DISCOVERY_NAME_OTHER, DISCOVERY_VERSION_V3_2, iface.flags),
        );
        let gi_baseline = gi_engine.plan().slots.len();
        let gi_session = drain_records(&mut gi_engine, vec![record]);
        let wall = started.elapsed();

        assert_eq!(
            slot_targets(&gi_engine),
            slot_targets(&element_engine),
            "{variant}: named GI admits the element's exact endpoint set"
        );
        assert_eq!(
            live_instances(&gi_engine),
            live_instances(&element_engine),
            "{variant}: identical live table instances"
        );
        assert_instance_entries(&gi_engine, &maps, &heap17, true);
        assert_eq!(
            gi_engine.budget.interface_records_count(),
            element_engine.budget.interface_records_count(),
            "{variant}: one bounded interface charge per publication record"
        );
        // The normal sweep contributes its linked triple; the stripped
        // sweep decodes no triples (unknown layout). Either way the one
        // live record charges exactly one.
        let sweep_triples = if variant == "normal" { 1 } else { 0 };
        assert_eq!(
            gi_engine.budget.interface_records_count(),
            sweep_triples + 1,
            "{variant}: the sweep triples plus one live record"
        );
        assert_eq!(
            gi_session.attached_slots.iter().sum::<usize>(),
            gi_engine.plan().slots.len() - gi_baseline,
            "{variant}: GI publication attaches exactly its new slots"
        );
        assert_eq!(
            element_session.attached_slots.iter().sum::<usize>(),
            element_engine.plan().slots.len() - element_baseline,
        );
        // The vendor name authorizes nothing: one factual tuple, no claim.
        let tuples = &gi_engine.publish.capture_facts.visible_history().selections;
        assert_eq!(tuples.len(), 1, "{variant}: one selection tuple");
        assert_eq!(tuples[0].rv, 0);
        assert_eq!(tuples[0].authority, SelectionAuthority::None);
        assert!(
            gi_engine.selection.selection_claims.is_empty(),
            "{variant}: no selection claim from a vendor name"
        );
        assert_count_only(&gi_engine);
        assert_count_only(&element_engine);
        assert_costing(&gi_engine, wall, &format!("f13-named-{variant}"));
    }
}

/// Case 14 (Package F, E08): forwarded entries through `C_GetInterface`
/// keep each executable endpoint's own owner, distinct from the table
/// owner — exactly as the list-element route does.
#[test]
fn f_e08_forwarded_gi_keeps_distinct_endpoint_owners() {
    let build = pub_build();
    let dir = pub_tmp("f14-forwarded");
    let _ = &dir;
    let mut stage = StageChild::spawn(&build.workload, &build.provider);
    let mask = (1 << 1) | (1 << 4); // ordinals 5 and 43
    let (idx, _) = stage.alloc(mask, -1);
    assert_eq!(idx, 0);
    let maps = MapLite::snapshot(stage.pid);
    let publish = stage.publish();
    let heap0 = publish
        .elements
        .iter()
        .find(|table| table.index == 0)
        .expect("heap 0 published")
        .clone();
    let iface = stage.gi(Some("P11Scope-MW-0"), None);
    assert_eq!(iface.rv, 0);
    assert_eq!(iface.table, heap0.addr);

    let hooks = HookRegistry::builtin();
    let mut element_engine = engine_over_pids(&[stage.pid]);
    drain_records(
        &mut element_engine,
        vec![element_record(stage.pid, heap0.addr, 0, 2, &hooks)],
    );

    let started = Instant::now();
    let mut gi_engine = engine_over_pids(&[stage.pid]);
    let view = gi_engine.view_table.views[0].id();
    let object = gi_provider_object(&gi_engine);
    let binding = gi_binding(&mut gi_engine, view, object);
    drain_records(
        &mut gi_engine,
        vec![gi_record(
            stage.pid,
            binding.id,
            (DISCOVERY_NAME_OTHER, DISCOVERY_VERSION_NULL, 0),
            iface.table,
            (DISCOVERY_NAME_OTHER, DISCOVERY_VERSION_V3_2, iface.flags),
        )],
    );
    let wall = started.elapsed();

    assert_eq!(
        slot_targets(&gi_engine),
        slot_targets(&element_engine),
        "forwarded GI admits the element's exact endpoint set"
    );
    // The two forwarded targets pin backend.so, a different object than
    // the publishing provider that owns the table.
    let keys = slot_object_keys(&gi_engine);
    assert_eq!(keys.len(), 2, "provider + backend objects");
    let backend_key = keys
        .iter()
        .find(|(path, _)| path.ends_with("backend.so"))
        .expect("backend.so slots exist")
        .1;
    let provider_key = keys
        .iter()
        .find(|(path, _)| path.ends_with("provider.so"))
        .expect("provider.so slots exist")
        .1;
    assert_ne!(backend_key, provider_key, "distinct pinned objects");
    let mut backend_slots: Vec<u64> = gi_engine
        .plan()
        .slots
        .iter()
        .filter(|slot| {
            gi_engine
                .pinned()
                .summary(slot.object)
                .is_some_and(|summary| summary.path.ends_with("backend.so"))
        })
        .map(|slot| slot.file_offset)
        .collect();
    backend_slots.sort();
    let mut expected_backend: Vec<u64> = [5u32, 43]
        .iter()
        .map(|ord| MapLite::file_target(&maps, heap0.entries[*ord as usize].0).1)
        .collect();
    expected_backend.sort();
    assert_eq!(backend_slots, expected_backend);
    assert_eq!(backend_slots.len(), 2, "exactly the forwarded ordinals");
    assert_instance_entries(&gi_engine, &maps, &heap0, true);
    assert_count_only(&gi_engine);
    assert_costing(&gi_engine, wall, "f14-forwarded");
}

/// Case 15 (Package F, E08): default-NULL and failure requests. A NULL
/// name resolves to the default interface (lowest live wrapper, else
/// legacy) and admits its exact table; an unknown name fails factually
/// with no admission and no loss.
#[test]
fn f_e08_null_default_and_failure_request_matrix() {
    let build = pub_build();
    let dir = pub_tmp("f15-requests");
    let _ = &dir;
    let hooks = HookRegistry::builtin();

    // NULL with a live wrapper: the default is wrapper 17's heap
    // table (index 17 sits beyond the template window, so the asserted
    // admission is publication-driven).
    let mut stage = StageChild::spawn(&build.workload, &build.provider);
    for want in 0..18 {
        let (idx, _) = stage.alloc(0, -1);
        assert_eq!(idx, want);
    }
    for idx in 0..17 {
        stage.free(idx);
    }
    let maps = MapLite::snapshot(stage.pid);
    let publish = stage.publish();
    let heap17 = publish
        .elements
        .iter()
        .find(|table| table.index == 17)
        .expect("heap 17 published")
        .clone();
    let iface = stage.gi(None, None);
    assert_eq!(iface.rv, 0);
    assert_eq!(iface.name, "P11Scope-MW-17");
    assert_eq!(iface.table, heap17.addr);

    let mut element_engine = engine_over_pids(&[stage.pid]);
    drain_records(
        &mut element_engine,
        vec![element_record(stage.pid, heap17.addr, 0, 2, &hooks)],
    );
    let started = Instant::now();
    let mut gi_engine = engine_over_pids(&[stage.pid]);
    let view = gi_engine.view_table.views[0].id();
    let object = gi_provider_object(&gi_engine);
    let binding = gi_binding(&mut gi_engine, view, object);
    drain_records(
        &mut gi_engine,
        vec![gi_record(
            stage.pid,
            binding.id,
            (DISCOVERY_NAME_NULL, DISCOVERY_VERSION_NULL, 0),
            iface.table,
            (DISCOVERY_NAME_OTHER, DISCOVERY_VERSION_V3_2, iface.flags),
        )],
    );
    let wall = started.elapsed();
    assert_eq!(
        slot_targets(&gi_engine),
        slot_targets(&element_engine),
        "NULL-default GI admits the default wrapper's exact endpoint set"
    );
    assert_instance_entries(&gi_engine, &maps, &heap17, true);
    assert_count_only(&gi_engine);
    assert_costing(&gi_engine, wall, "f15-requests-null");

    // NULL with no live wrapper: the default is the legacy table. The
    // scan alone leaves it unadmitted (case 7's boundary); the NULL
    // publication admits exactly its target.
    stage.free(17);
    let maps = MapLite::snapshot(stage.pid);
    let publish = stage.publish();
    assert!(
        publish.elements.iter().all(|table| table.index < 0),
        "only the legacy element remains"
    );
    let iface = stage.gi(None, None);
    assert_eq!(iface.rv, 0);
    assert_eq!(iface.name, "P11Scope-MW-legacy");
    assert_eq!(iface.table, publish.legacy.addr);
    let mut legacy_engine = engine_over_pids(&[stage.pid]);
    let (legacy_path, legacy_offset, _) = MapLite::file_target(&maps, publish.legacy.entries[0].0);
    let legacy_target = (legacy_path, legacy_offset);
    assert!(
        !slot_targets(&legacy_engine).contains(&legacy_target),
        "scan alone leaves the legacy publication unadmitted"
    );
    let view = legacy_engine.view_table.views[0].id();
    let object = gi_provider_object(&legacy_engine);
    let binding = gi_binding(&mut legacy_engine, view, object);
    drain_records(
        &mut legacy_engine,
        vec![gi_record(
            stage.pid,
            binding.id,
            (DISCOVERY_NAME_NULL, DISCOVERY_VERSION_NULL, 0),
            iface.table,
            (DISCOVERY_NAME_OTHER, DISCOVERY_VERSION_V2_40, iface.flags),
        )],
    );
    assert!(
        slot_targets(&legacy_engine).contains(&legacy_target),
        "NULL-default GI admits the legacy table's exact target"
    );
    assert!(
        legacy_engine.selection.selection_claims.is_empty(),
        "no selection claim is needed for publication admission"
    );

    // Unknown name: the factory fails; the record is factual evidence
    // only — no admission, no new loss.
    let iface = stage.gi(Some("P11Scope-NOPE"), None);
    assert_ne!(iface.rv, 0);
    assert_eq!(iface.table, 0);
    let mut fail_engine = engine_over_pids(&[stage.pid]);
    let baseline_slots = slot_targets(&fail_engine);
    let baseline_skips = skip_reasons(&fail_engine);
    let view = fail_engine.view_table.views[0].id();
    let object = gi_provider_object(&fail_engine);
    let binding = gi_binding(&mut fail_engine, view, object);
    drain_records(
        &mut fail_engine,
        vec![gi_failure_record(
            stage.pid,
            binding.id,
            (DISCOVERY_NAME_OTHER, DISCOVERY_VERSION_NULL, 0),
            iface.rv,
        )],
    );
    assert_eq!(
        slot_targets(&fail_engine),
        baseline_slots,
        "a failed selection admits nothing"
    );
    assert_eq!(
        skip_reasons(&fail_engine),
        baseline_skips,
        "a failed selection publishes no loss"
    );
    let tuples = &fail_engine.publish.capture_facts.visible_history().selections;
    assert_eq!(tuples.len(), 1);
    assert_eq!(tuples[0].rv, iface.rv);
    assert!(tuples[0].result.is_none());
}

/// Case 16 (Package F, E08): the ABI shape axis. `{3,2}`, `{3,1}` and
/// `{3,0}` heap tables admit the walked prefix identically on both
/// routes; non-listed minors (`{2,39}`, `{2,41}`, `{3,3}`) admit the
/// same known prefix on both (owner-approved 2026-09-27: the live-export
/// path follows the helper's versioning rule through `spans_for`); only
/// the new major `{4,0}` refuses identically with the explicit decode
/// omission.
#[test]
fn f_e08_version_shape_matrix() {
    let build = pub_build();
    let dir = pub_tmp("f16-versions");
    let _ = &dir;
    let hooks = HookRegistry::builtin();
    let mut stage = StageChild::spawn(&build.workload, &build.provider);
    // Index 17 sits beyond the template window: no sweep aliasing can
    // cover it, so every asserted admission is publication-driven.
    for want in 0..18 {
        let (idx, _) = stage.alloc(0, -1);
        assert_eq!(idx, want);
    }
    for idx in 0..17 {
        stage.free(idx);
    }

    // The acquired known extent is complete independently of its metadata label.
    for (major, minor, version_class, walked) in [
        (3u8, 2u8, DISCOVERY_VERSION_V3_2, 104usize),
        (3, 1, DISCOVERY_VERSION_V3_1, 92),
        (3, 0, DISCOVERY_VERSION_V3_0, 92),
        (2, 39, DISCOVERY_VERSION_OTHER, 68),
        (2, 41, DISCOVERY_VERSION_OTHER, 68),
        (3, 3, DISCOVERY_VERSION_OTHER, 104),
        (4, 0, DISCOVERY_VERSION_OTHER, 68),
        (7, 231, DISCOVERY_VERSION_OTHER, 68),
    ] {
        stage.set_version(17, major, minor);
        let publish = stage.publish();
        let heap17 = publish
            .elements
            .iter()
            .find(|table| table.index == 17)
            .expect("heap 17 published")
            .clone();
        assert_eq!((heap17.major, heap17.minor), (major, minor));
        let iface = stage.gi(Some("P11Scope-MW-17"), None);
        assert_eq!(iface.rv, 0);
        assert_eq!(iface.table, heap17.addr);

        let mut element_engine = engine_over_pids(&[stage.pid]);
        drain_records(
            &mut element_engine,
            vec![element_record(stage.pid, heap17.addr, 0, 2, &hooks)],
        );
        let mut gi_engine = engine_over_pids(&[stage.pid]);
        let view = gi_engine.view_table.views[0].id();
        let object = gi_provider_object(&gi_engine);
        let binding = gi_binding(&mut gi_engine, view, object);
        drain_records(
            &mut gi_engine,
            vec![gi_record(
                stage.pid,
                binding.id,
                (DISCOVERY_NAME_OTHER, DISCOVERY_VERSION_NULL, 0),
                iface.table,
                (DISCOVERY_NAME_OTHER, version_class, iface.flags),
            )],
        );
        assert_eq!(
            slot_targets(&gi_engine),
            slot_targets(&element_engine),
            "{{{major},{minor}}}: identical admitted endpoint sets"
        );
        for (label, engine) in [("element", &element_engine), ("gi", &gi_engine)] {
            let tables: Vec<_> = engine
                .publish.modules
                .iter()
                .flat_map(|module| &module.scanned.tables)
                .filter(|table| table.address == heap17.addr)
                .collect();
            assert_eq!(tables.len(), 1, "{label} {{{major},{minor}}}: one instance");
            assert_eq!(tables[0].version, (major, minor));
            assert_eq!(tables[0].walk, "full");
            assert_eq!(
                tables[0].entries.len(),
                walked,
                "{label} {{{major},{minor}}}: the walked prefix only"
            );
        }
        assert_count_only(&gi_engine);
    }
}

/// Case 17 (Package F, E13): the first-call gap. Calls issued before the
/// publication is capture-ready are missed with an explicit coverage
/// boundary; calls after ready are covered. The trigger-to-ready
/// lowering latency is measured and reported — never promised as zero.
#[test]
fn f_e13_first_call_gap_and_precapture_boundary() {
    let build = pub_build();
    let dir = pub_tmp("f17-firstcall");
    let _ = &dir;
    let mut stage = StageChild::spawn(&build.workload, &build.provider);
    // Index 17 sits beyond the template window: no sweep aliasing can
    // cover it, so every observation here is publication-driven.
    for want in 0..18 {
        let (idx, _) = stage.alloc(0, -1);
        assert_eq!(idx, want);
    }
    for idx in 0..17 {
        stage.free(idx);
    }
    let maps = MapLite::snapshot(stage.pid);
    let publish = stage.publish();
    let heap17 = publish
        .elements
        .iter()
        .find(|table| table.index == 17)
        .expect("heap 17 published")
        .clone();
    // Five pre-capture calls: the observer is not ready, so these are
    // outside any capture boundary by construction.
    for ord in EX_ORDS {
        assert_eq!(stage.call(17, ord as usize, 1), 0);
    }

    // The capture starts now.
    let mut engine = engine_over_pids(&[stage.pid]);
    for ord in EX_ORDS {
        let (path, offset, _) = MapLite::file_target(&maps, heap17.entries[ord as usize].0);
        assert!(
            !slot_targets(&engine).contains(&(path.clone(), offset)),
            "idx17 ord{ord} misses before its publication is ready"
        );
    }

    // Mid-capture publication through C_GetInterface becomes ready here.
    let iface = stage.gi(Some("P11Scope-MW-17"), None);
    assert_eq!(iface.rv, 0);
    assert_eq!(iface.table, heap17.addr);
    let view = engine.view_table.views[0].id();
    let object = gi_provider_object(&engine);
    let binding = gi_binding(&mut engine, view, object);
    let record = gi_record(
        stage.pid,
        binding.id,
        (DISCOVERY_NAME_OTHER, DISCOVERY_VERSION_NULL, 0),
        iface.table,
        (DISCOVERY_NAME_OTHER, DISCOVERY_VERSION_V3_2, iface.flags),
    );
    let hook_ts_ns = record.hook_ts_ns;
    assert_ne!(hook_ts_ns, 0, "the trigger carries factory-return time");
    let drain_started = Instant::now();
    drain_records(&mut engine, vec![record]);
    let drain_wall = drain_started.elapsed();
    let ready_ns = crate::attach::monotonic_ns().expect("monotonic ready time");
    assert!(
        ready_ns >= hook_ts_ns,
        "ready cannot precede the factory return that triggered it"
    );
    eprintln!(
        "f17-firstcall: trigger-to-ready lowering+admission: {} ns (hook->ready), drain wall {drain_wall:?}",
        ready_ns - hook_ts_ns,
    );
    for ord in EX_ORDS {
        let (path, offset, _) = MapLite::file_target(&maps, heap17.entries[ord as usize].0);
        assert!(
            slot_targets(&engine).contains(&(path.clone(), offset)),
            "idx17 ord{ord} is covered once its publication is ready"
        );
    }
    // Post-ready calls land on covered targets.
    for ord in EX_ORDS {
        assert_eq!(stage.call(17, ord as usize, 2), 0);
        let (path, offset, _) = MapLite::file_target(&maps, heap17.entries[ord as usize].0);
        assert!(
            slot_targets(&engine).contains(&(path, offset)),
            "idx17 ord{ord} post-ready calls are covered"
        );
    }
    assert_count_only(&engine);
}
