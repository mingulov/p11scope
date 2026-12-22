
/// Case 3: five active wrappers. Index 4 sits beyond the K=4 heuristic
/// window; publication must admit all five closure sets exactly.
#[test]
fn five_active_wrappers_admit_all_closure_sets() {
    let build = pub_build();
    let dir = pub_tmp("t3-five");
    let mut stage = StageChild::spawn(&build.workload, &build.provider);
    for want in 0..5 {
        let (idx, _) = stage.alloc(0, -1);
        assert_eq!(idx, want, "first-free allocation order");
    }
    let maps = MapLite::snapshot(stage.pid);
    let backends = stage.backend_addrs();
    let templates = stage.templates().expect("normal build shows its pool");
    let publish = stage.publish();
    let heap_indices: Vec<i64> = publish
        .elements
        .iter()
        .filter(|table| table.index >= 0)
        .map(|table| table.index)
        .collect();
    assert_eq!(heap_indices, vec![0, 1, 2, 3, 4]);
    assert_eq!(publish.elements.len(), 6, "five heaps + legacy element");
    assert_contract_syms(&publish, &[]);

    let oracle = run_oracle(&build, &build.provider, "five", 0, &dir);
    assert_eq!(oracle["total"].as_u64().unwrap(), 120);

    let started = Instant::now();
    let mut engine = engine_over_pids(&[stage.pid]);
    assert_eq!(engine.plan().slots.len(), 27, "scan-only baseline");
    let hooks = HookRegistry::builtin();
    let mut records = publish_records(stage.pid, &publish, &hooks);
    records.push(gfl_record(stage.pid, &publish.legacy, &hooks));
    let session = drain_records(&mut engine, records);
    let wall = started.elapsed();

    // Exact target set: five heaps + legacy + visible templates. The
    // templates alias heaps 0–3, so only index 4 adds new closures.
    let visible = file_backed_templates(&maps, &templates);
    assert_eq!(visible.len(), 4);
    let mut printed = vec![publish.legacy.clone()];
    printed.extend(
        publish
            .elements
            .iter()
            .filter(|table| table.index >= 0)
            .cloned(),
    );
    printed.extend(visible.iter().map(|table| (*table).clone()));
    assert_eq!(slot_targets(&engine), printed_targets(&maps, &printed));
    assert_eq!(engine.plan().slots.len(), 34);
    assert_eq!(slot_object_keys(&engine).len(), 1, "provider only");

    // Opaque index4 callbacks admit beyond the heuristic window while their
    // standard API names remain unproven.
    let heap4 = publish
        .elements
        .iter()
        .find(|table| table.index == 4)
        .expect("heap 4 published");
    for ord in EX_ORDS {
        let (addr, sym) = &heap4.entries[ord as usize];
        assert_eq!(*sym, format!("mw_closure_{ord}_4"));
        let (path, offset, _) = MapLite::file_target(&maps, *addr);
        let names = &actual_slot_names(&engine)[&(path.clone(), offset)];
        assert_eq!(
            *names,
            vec!["unknown".to_string()],
            "idx4 ord{ord} has no standard-layout naming proof"
        );
    }

    let mut expected_live = vec![(publish.legacy.addr, (2, 40), true, false)];
    expected_live.extend(
        publish
            .elements
            .iter()
            .filter(|table| table.index >= 0)
            .map(|table| (table.addr, (3, 2), true, false)),
    );
    assert_eq!(live_instances(&engine), sorted_live(expected_live));
    for table in publish.elements.iter().filter(|table| table.index >= 0) {
        assert_instance_entries(&engine, &maps, table, true);
    }
    assert_instance_entries(&engine, &maps, &publish.legacy, true);
    let linkage_none: Vec<&str> = engine
        .plan()
        .modules
        .iter()
        .flat_map(|module| &module.tables)
        .filter(|table| table.file_offset.is_none())
        .map(|table| table.linkage)
        .collect();
    assert_eq!(
        linkage_none,
        [vec!["heuristic"; 5], vec!["live_return"]].concat()
    );

    let template_auth = |_index: i64| false;
    let mut claimants: Vec<(&TablePrint, bool)> = vec![(&publish.legacy, true)];
    claimants.extend(
        publish
            .elements
            .iter()
            .filter(|table| table.index >= 0)
            .map(|table| (table, false)),
    );
    claimants.extend(
        visible
            .iter()
            .map(|table| (*table, template_auth(table.index))),
    );
    assert_eq!(
        actual_slot_names(&engine),
        expected_slot_names(&maps, &claimants)
    );

    // Workload counts: 60 wrapper calls land on admitted slots; the 60
    // nested backend calls are the explicit gap.
    let coverage = split_coverage(&maps, &publish, &backends, &oracle);
    assert_eq!(coverage.admitted.len(), 30, "five indices x six closures");
    assert!(
        coverage
            .admitted
            .iter()
            .all(|target| slot_targets(&engine).contains(target)),
        "every wrapper call is admitted"
    );
    assert_eq!(coverage.nested_backend.len(), 6, "six backend entry points");
    assert!(
        coverage
            .nested_backend
            .iter()
            .all(|target| !slot_targets(&engine).contains(target)),
        "nested backend stays unadmitted"
    );

    assert_eq!(engine.plan().uncorroborated_candidates, 0);
    assert!(engine.plan().skipped.is_empty());
    let piece: Vec<(String, String, u64)> = printed
        .iter()
        .flat_map(|table| table_piece(table, &maps))
        .collect();
    assert_eq!(engine.plan().entries_seen, occurrence_distinct(&[piece]));
    assert_eq!(engine.plan().entries_seen, 416 + 5 * 104 + 68);

    assert_eq!(engine.budget.table_candidates_count(), 10);
    assert_eq!(
        engine.budget.decoded_table_entries_count(),
        416 + 5 * 104 + 68
    );
    // The sweep's triple plus six live list elements.
    assert_eq!(engine.budget.interface_records_count(), 7);
    assert_eq!(
        session.attached_slots.iter().sum::<usize>(),
        engine.plan().slots.len() - 27,
        "publication attaches exactly its new slots"
    );
    assert_count_only(&engine);
    assert_costing(&engine, wall, "t3-five");
}

/// Case 4: two processes use different indices of one inode. Occupancy
/// is process-local: the admitted set is the union across validated
/// views, pinned to one shared object identity.
#[test]
fn two_processes_union_indices_of_one_inode() {
    let build = pub_build();
    let dir = pub_tmp("t4-pair");
    let metadata = std::fs::metadata(&build.provider).unwrap();
    let ino = metadata.ino();

    // Pair A: indices {0,1}. Pair B: indices {5,6}.
    let mut stage_a = StageChild::spawn(&build.workload, &build.provider);
    for want in 0..2 {
        let (idx, _) = stage_a.alloc(0, -1);
        assert_eq!(idx, want);
    }
    let mut stage_b = StageChild::spawn(&build.workload, &build.provider);
    for want in 0..7 {
        let (idx, _) = stage_b.alloc(0, -1);
        assert_eq!(idx, want);
    }
    for idx in 0..5 {
        stage_b.free(idx);
    }
    assert_ne!(stage_a.pid, stage_b.pid, "two distinct processes");
    let maps_a = MapLite::snapshot(stage_a.pid);
    let maps_b = MapLite::snapshot(stage_b.pid);
    let backends_a = stage_a.backend_addrs();
    let backends_b = stage_b.backend_addrs();
    let publish_a = stage_a.publish();
    let publish_b = stage_b.publish();
    let indices_a: Vec<i64> = publish_a
        .elements
        .iter()
        .filter(|table| table.index >= 0)
        .map(|table| table.index)
        .collect();
    let indices_b: Vec<i64> = publish_b
        .elements
        .iter()
        .filter(|table| table.index >= 0)
        .map(|table| table.index)
        .collect();
    assert_eq!(indices_a, vec![0, 1]);
    assert_eq!(indices_b, vec![5, 6]);
    assert_contract_syms(&publish_a, &[]);
    assert_contract_syms(&publish_b, &[]);
    let templates = stage_a.templates().expect("normal build shows its pool");
    let visible = file_backed_templates(&maps_a, &templates);
    assert_eq!(visible.len(), 4);

    let oracle_a = run_oracle(&build, &build.provider, "pair_a", 0, &dir);
    let oracle_b = run_oracle(&build, &build.provider, "pair_b", 0, &dir);
    assert_eq!(oracle_a["total"].as_u64().unwrap(), 52);
    assert_eq!(oracle_b["total"].as_u64().unwrap(), 52);

    let started = Instant::now();
    let mut engine = engine_over_pids(&[stage_a.pid, stage_b.pid]);
    assert_eq!(engine.plan().slots.len(), 27, "scan-only baseline");
    assert_eq!(engine.publish.modules.len(), 2, "one reconciled module per view");
    // Same inode under both views: capture-local identity agrees.
    let keys: Vec<(u64, u64, u64)> = engine
        .publish.modules
        .iter()
        .map(|module| {
            (
                module.scanned.key.device.major,
                module.scanned.key.device.minor,
                module.scanned.key.inode,
            )
        })
        .collect();
    assert_eq!(keys[0], keys[1], "one inode across views");
    assert_eq!(keys[0].2, ino, "the fixture provider inode");
    // The engine's maps parse agrees with the test's independent parse for
    // the provider mapping in each child. st_dev is deliberately not
    // compared: on btrfs subvolumes the kernel reports a different
    // anonymous device via stat than via /proc/pid/maps for the same file,
    // so only the inode ties the two worlds together.
    for (label, maps) in [("a", &maps_a), ("b", &maps_b)] {
        let mapping = maps
            .iter()
            .find(|mapping| mapping.path == build.provider.to_string_lossy())
            .unwrap_or_else(|| panic!("child {label} maps the fixture provider"));
        assert_eq!(mapping.ino, ino, "child {label} maps the built inode");
        assert_eq!(
            (keys[0].0, keys[0].1),
            (mapping.dev_major, mapping.dev_minor),
            "child {label}: engine maps parse agrees with the independent parse",
        );
    }
    let hooks = HookRegistry::builtin();
    let mut records = publish_records(stage_a.pid, &publish_a, &hooks);
    records.push(gfl_record(stage_a.pid, &publish_a.legacy, &hooks));
    records.extend(publish_records(stage_b.pid, &publish_b, &hooks));
    records.push(gfl_record(stage_b.pid, &publish_b.legacy, &hooks));
    let session = drain_records(&mut engine, records);
    let wall = started.elapsed();

    // Union: idx0,1,5,6 heaps + one legacy + shared templates —
    // 36 closures + 3 shared + 1 legacy.
    let mut printed_a = vec![publish_a.legacy.clone()];
    printed_a.extend(
        publish_a
            .elements
            .iter()
            .filter(|table| table.index >= 0)
            .cloned(),
    );
    let mut printed_b = vec![publish_b.legacy.clone()];
    printed_b.extend(
        publish_b
            .elements
            .iter()
            .filter(|table| table.index >= 0)
            .cloned(),
    );
    let visible_owned: Vec<TablePrint> = visible.iter().map(|table| (*table).clone()).collect();
    let mut expected = printed_targets(&maps_a, &printed_a);
    expected.extend(printed_targets(&maps_b, &printed_b));
    expected.extend(printed_targets(&maps_a, &visible_owned));
    assert_eq!(slot_targets(&engine), expected);
    assert_eq!(engine.plan().slots.len(), 40);
    assert_eq!(engine.plan().modules.len(), 1, "one inode, one module");
    assert_eq!(slot_object_keys(&engine).len(), 1, "provider only");

    // Per-view provenance: each view's heaps carry their own returns.
    let mut expected_live = vec![
        (publish_a.legacy.addr, (2, 40), true, false),
        (publish_b.legacy.addr, (2, 40), true, false),
    ];
    for table in publish_a
        .elements
        .iter()
        .chain(publish_b.elements.iter())
        .filter(|table| table.index >= 0)
    {
        expected_live.push((table.addr, (3, 2), true, false));
    }
    assert_eq!(live_instances(&engine), sorted_live(expected_live));

    // Names from both views' claimants (template offsets coincide).
    let template_auth = |_index: i64| false;
    let mut names_a = expected_slot_names(&maps_a, &{
        let mut claimants_a: Vec<(&TablePrint, bool)> = vec![(&publish_a.legacy, true)];
        claimants_a.extend(
            publish_a
                .elements
                .iter()
                .filter(|table| table.index >= 0)
                .map(|table| (table, false)),
        );
        claimants_a.extend(
            visible
                .iter()
                .map(|table| (*table, template_auth(table.index))),
        );
        claimants_a
    });
    let names_b = expected_slot_names(&maps_b, &{
        let mut claimants_b: Vec<(&TablePrint, bool)> = vec![(&publish_b.legacy, true)];
        claimants_b.extend(
            publish_b
                .elements
                .iter()
                .filter(|table| table.index >= 0)
                .map(|table| (table, false)),
        );
        claimants_b
    });
    for (target, labels) in names_b {
        let entry = names_a.entry(target).or_default();
        for label in labels {
            if !entry.contains(&label) {
                entry.push(label);
            }
        }
        entry.sort();
        if entry.len() > 1 {
            entry.retain(|label| label != "unknown");
        }
    }
    assert_eq!(actual_slot_names(&engine), names_a);

    // Workload counts per process: 26 + 26 wrapper calls admitted, the
    // nested halves explicit.
    for (maps, publish, backends, oracle) in [
        (&maps_a, &publish_a, &backends_a, &oracle_a),
        (&maps_b, &publish_b, &backends_b, &oracle_b),
    ] {
        let coverage = split_coverage(maps, publish, backends, oracle);
        assert_eq!(coverage.admitted.len(), 12, "two indices x six closures");
        assert!(
            coverage
                .admitted
                .iter()
                .all(|target| slot_targets(&engine).contains(target)),
            "every wrapper call is admitted"
        );
        assert!(
            coverage
                .nested_backend
                .iter()
                .all(|target| !slot_targets(&engine).contains(target)),
            "nested backend stays unadmitted"
        );
    }

    assert_eq!(engine.plan().uncorroborated_candidates, 0);
    assert!(engine.plan().skipped.is_empty());
    // Template (name, path, offset) triples are view-independent: one
    // inode, one layout.
    let template_piece: Vec<(String, String, u64)> = visible
        .iter()
        .flat_map(|table| table_piece(table, &maps_a))
        .collect();
    let piece_a: Vec<(String, String, u64)> = printed_a
        .iter()
        .flat_map(|table| table_piece(table, &maps_a))
        .chain(template_piece.clone())
        .collect();
    let piece_b: Vec<(String, String, u64)> = printed_b
        .iter()
        .flat_map(|table| table_piece(table, &maps_b))
        .chain(template_piece)
        .collect();
    assert_eq!(
        engine.plan().entries_seen,
        occurrence_distinct(&[piece_a, piece_b])
    );

    // Cardinality: the second view's scan repeats deduplicate on file
    // identity (4 scan charges total); each view's heap tables charge
    // their own runtime identities.
    assert_eq!(engine.budget.table_candidates_count(), 10);
    // 416 scan + 416 live heaps + 136 live legacy (one per view).
    assert_eq!(engine.budget.decoded_table_entries_count(), 416 + 416 + 136);
    // One shared sweep triple (deduped across views on file identity) plus six live list elements.
    assert_eq!(engine.budget.interface_records_count(), 7);
    assert_eq!(
        session.attached_slots.iter().sum::<usize>(),
        engine.plan().slots.len() - 27,
        "publication attaches exactly its new slots"
    );
    assert_count_only(&engine);
    assert_costing(&engine, wall, "t4-pair");
}

/// Case 5: direct backend forwarding. The published heap table's
/// ordinals 5 and 43 point into backend.so — a different object than
/// the publishing provider — and both must admit with exact identity.
#[test]
fn direct_backend_forwarding_admits_cross_object_targets() {
    let build = pub_build();
    let dir = pub_tmp("t5-forward");
    let mut stage = StageChild::spawn(&build.workload, &build.provider);
    let mask = (1 << 1) | (1 << 4); // ordinals 5 and 43
    let (idx, _) = stage.alloc(mask, -1);
    assert_eq!(idx, 0);
    let maps = MapLite::snapshot(stage.pid);
    let backends = stage.backend_addrs();
    let templates = stage.templates().expect("normal build shows its pool");
    let publish = stage.publish();
    assert_eq!(publish.elements.len(), 2, "heap 0 + legacy element");
    assert_contract_syms(&publish, &[(0, mask)]);
    let heap0 = publish
        .elements
        .iter()
        .find(|table| table.index == 0)
        .expect("heap 0 published");

    let oracle = run_oracle(&build, &build.provider, "forward", 0, &dir);
    assert_eq!(oracle["total"].as_u64().unwrap(), 20);

    let started = Instant::now();
    let mut engine = engine_over_pids(&[stage.pid]);
    assert_eq!(engine.plan().slots.len(), 27, "scan-only baseline");
    let hooks = HookRegistry::builtin();
    let mut records = publish_records(stage.pid, &publish, &hooks);
    records.push(gfl_record(stage.pid, &publish.legacy, &hooks));
    let session = drain_records(&mut engine, records);
    let wall = started.elapsed();

    let visible = file_backed_templates(&maps, &templates);
    assert_eq!(visible.len(), 4);
    let mut printed = vec![publish.legacy.clone(), heap0.clone()];
    printed.extend(visible.iter().map(|table| (*table).clone()));
    assert_eq!(slot_targets(&engine), printed_targets(&maps, &printed));
    assert_eq!(engine.plan().slots.len(), 30);
    assert_eq!(engine.plan().modules.len(), 1, "provider module only");

    // Cross-object identity: the two forwarded targets pin backend.so,
    // a different object than the publishing provider.
    let keys = slot_object_keys(&engine);
    assert_eq!(keys.len(), 2, "provider + backend objects");
    assert!(
        keys.contains_key(&build.backend.to_string_lossy().to_string()),
        "backend.so pins the exact fixture file"
    );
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
    let backend_slots: Vec<u64> = engine
        .plan()
        .slots
        .iter()
        .filter(|slot| {
            engine
                .pinned()
                .summary(slot.object)
                .is_some_and(|summary| summary.path.ends_with("backend.so"))
        })
        .map(|slot| slot.file_offset)
        .collect();
    let mut expected_backend: Vec<u64> = [5u32, 43]
        .iter()
        .map(|ord| MapLite::file_target(&maps, heap0.entries[*ord as usize].0).1)
        .collect();
    expected_backend.sort();
    let mut backend_slots_sorted = backend_slots.clone();
    backend_slots_sorted.sort();
    assert_eq!(backend_slots_sorted, expected_backend);
    assert_eq!(backend_slots.len(), 2, "exactly the forwarded ordinals");

    assert_eq!(
        live_instances(&engine),
        sorted_live(vec![
            (publish.legacy.addr, (2, 40), true, false),
            (heap0.addr, (3, 2), true, false),
        ])
    );
    assert_instance_entries(&engine, &maps, heap0, true);
    assert_instance_entries(&engine, &maps, &publish.legacy, true);

    // The swept templates carry no exact_standard interface link and no
    // live-return or manifest evidence of their own, so none of them
    // are authorized (U-15; F-T2-1).
    let template_auth = |_index: i64| false;
    let mut claimants: Vec<(&TablePrint, bool)> = vec![(&publish.legacy, true), (heap0, false)];
    claimants.extend(
        visible
            .iter()
            .map(|table| (*table, template_auth(table.index))),
    );
    assert_eq!(
        actual_slot_names(&engine),
        expected_slot_names(&maps, &claimants)
    );

    // Workload counts: 7 wrapper + 6 direct backend calls admitted; the
    // 7 nested backend calls are the explicit gap.
    let coverage = split_coverage(&maps, &publish, &backends, &oracle);
    assert_eq!(coverage.admitted.len(), 6, "four closures + two backend");
    assert!(
        coverage
            .admitted
            .iter()
            .all(|target| slot_targets(&engine).contains(target)),
        "every wrapper and direct call is admitted"
    );
    assert_eq!(coverage.nested_backend.len(), 4, "four nested entry points");
    assert!(
        coverage
            .nested_backend
            .iter()
            .all(|target| !slot_targets(&engine).contains(target)),
        "nested backend stays unadmitted"
    );

    assert_eq!(engine.plan().uncorroborated_candidates, 0);
    assert!(engine.plan().skipped.is_empty());
    let piece: Vec<(String, String, u64)> = printed
        .iter()
        .flat_map(|table| table_piece(table, &maps))
        .collect();
    assert_eq!(engine.plan().entries_seen, occurrence_distinct(&[piece]));
    assert_eq!(engine.plan().entries_seen, 588);

    assert_eq!(engine.budget.table_candidates_count(), 6);
    assert_eq!(engine.budget.decoded_table_entries_count(), 588);
    // The sweep's triple plus two live list elements.
    assert_eq!(engine.budget.interface_records_count(), 3);
    assert_eq!(
        session.attached_slots.iter().sum::<usize>(),
        engine.plan().slots.len() - 27,
        "publication attaches exactly its new slots"
    );
    assert_count_only(&engine);
    assert_costing(&engine, wall, "t5-forward");
}

/// Case 6: allocation, free, and reuse during capture. Index 17
/// publishes, is freed, and index 0 reuses its allocation; both
/// generations admit (historical allocations are retained), the reused
/// address decodes to its new content, and the second legacy
/// publication deduplicates on its runtime identity.
#[test]
fn reuse_during_capture_retains_history_and_costs_exactly() {
    let build = pub_build();
    let dir = pub_tmp("t6-reuse");
    let mut stage = StageChild::spawn(&build.workload, &build.provider);
    for want in 0..18 {
        let (idx, _) = stage.alloc(0, -1);
        assert_eq!(idx, want);
    }
    for idx in 0..17 {
        stage.free(idx);
    }
    let maps_a = MapLite::snapshot(stage.pid);
    let backends = stage.backend_addrs();
    let templates = stage.templates().expect("normal build shows its pool");
    let publish_a = stage.publish();
    let heap17 = publish_a
        .elements
        .iter()
        .find(|table| table.index == 17)
        .expect("heap 17 published")
        .clone();

    let started = Instant::now();
    let mut engine = engine_over_pids(&[stage.pid]);
    assert_eq!(engine.plan().slots.len(), 27, "scan-only baseline");
    let hooks = HookRegistry::builtin();
    let mut batch1 = publish_records(stage.pid, &publish_a, &hooks);
    batch1.push(gfl_record(stage.pid, &publish_a.legacy, &hooks));
    let session1 = drain_records(&mut engine, batch1);
    assert_eq!(engine.plan().slots.len(), 34, "heap 17 admitted");
    assert_eq!(engine.budget.table_candidates_count(), 6);
    let slots_batch1 = slot_targets(&engine);

    // Free 17, reuse the allocation for index 0, publish again.
    stage.free(17);
    let (reused, _) = stage.alloc(0, -1);
    assert_eq!(reused, 0, "first free index wins");
    let maps_b = MapLite::snapshot(stage.pid);
    // Mapping stability across the free + realloc between snapshots:
    // every template classifies identically under both.
    for table in &templates {
        let file_backed = |maps: &[MapLite]| {
            MapLite::containing(maps, table.addr).is_some_and(|mapping| mapping.ino != 0)
        };
        assert_eq!(
            file_backed(&maps_a),
            file_backed(&maps_b),
            "template {} is stably placed",
            table.index
        );
    }
    let publish_b = stage.publish();
    let heap0 = publish_b
        .elements
        .iter()
        .find(|table| table.index == 0)
        .expect("heap 0 published")
        .clone();
    assert_contract_syms(&publish_b, &[]);
    eprintln!(
        "t6-reuse: heap17 addr {:#x}, heap0 addr {:#x}, reused={}",
        heap17.addr,
        heap0.addr,
        heap17.addr == heap0.addr
    );
    let mut batch2 = publish_records(stage.pid, &publish_b, &hooks);
    batch2.push(gfl_record(stage.pid, &publish_b.legacy, &hooks));
    let session2 = drain_records(&mut engine, batch2);
    let wall = started.elapsed();

    // History is retained: batch-1 slots survive, and index 0's
    // instance carries its new content even where the address was
    // reused (its targets alias template 0, so no new slots join).
    let visible = file_backed_templates(&maps_b, &templates);
    assert_eq!(visible.len(), 4);
    let mut printed = vec![publish_a.legacy.clone(), heap17.clone(), heap0.clone()];
    printed.extend(visible.iter().map(|table| (*table).clone()));
    assert_eq!(slot_targets(&engine), printed_targets(&maps_b, &printed));
    assert_eq!(engine.plan().slots.len(), 34);
    assert!(
        slots_batch1
            .iter()
            .all(|target| slot_targets(&engine).contains(target)),
        "batch-1 allocations are retained, never returned"
    );
    assert_instance_entries(&engine, &maps_b, &heap0, true);
    assert_instance_entries(&engine, &maps_b, &heap17, true);
    assert_instance_entries(&engine, &maps_b, &publish_a.legacy, true);
    assert_eq!(
        live_instances(&engine),
        sorted_live(vec![
            (publish_a.legacy.addr, (2, 40), true, false),
            (heap17.addr, (3, 2), true, false),
            (heap0.addr, (3, 2), true, false),
        ])
    );

    // The second legacy publication (same view, address, content)
    // deduplicates: only heap 0 charges a new candidate.
    assert_eq!(engine.budget.table_candidates_count(), 7);
    assert_eq!(
        engine.budget.decoded_table_entries_count(),
        588 + 104,
        "batch1 588 + heap 0"
    );
    // The sweep's triple plus four live list elements across batches.
    assert_eq!(engine.budget.interface_records_count(), 5);
    assert_eq!(
        session1.attached_slots.iter().sum::<usize>(),
        34 - 27,
        "batch 1 attaches its new slots"
    );
    assert_eq!(
        session2.attached_slots.iter().sum::<usize>(),
        0,
        "batch 2 adds an aliased instance: nothing new to attach"
    );

    // Workload counts from the reuse scenario: index 17's calls plus
    // the single index-0 call, all on admitted slots.
    let oracle = run_oracle(&build, &build.provider, "reuse", 0, &dir);
    assert_eq!(oracle["total"].as_u64().unwrap(), 28);
    assert_eq!(oracle["reused"].as_i64().unwrap(), 0);
    let mut combined_elements = publish_a.elements.clone();
    combined_elements.push(heap0.clone());
    let combined = PublishBlock {
        legacy: publish_a.legacy.clone(),
        elements: combined_elements,
    };
    let coverage = split_coverage(&maps_b, &combined, &backends, &oracle);
    assert!(
        coverage
            .admitted
            .iter()
            .all(|target| slot_targets(&engine).contains(target)),
        "every wrapper call is admitted"
    );

    assert_eq!(engine.plan().uncorroborated_candidates, 0);
    assert_count_only(&engine);
    assert_costing(&engine, wall, "t6-reuse");
}

/// Case 7: a table published before capture. Publication the capture
/// never observes must stay unresolved inventory: heuristic templates
/// only, no heap tables, no legacy, no live returns anywhere — the
/// honest gap Task 1.6 starts from. A guard: passes pre- and post-fix.
#[test]
fn pre_capture_publication_stays_unresolved() {
    let build = pub_build();
    let dir = pub_tmp("t7-precapture");
    let mut stage = StageChild::spawn(&build.workload, &build.provider);
    for want in 0..5 {
        let (idx, _) = stage.alloc(0, -1);
        assert_eq!(idx, want);
    }
    // Publication happens BEFORE the capture starts.
    let maps = MapLite::snapshot(stage.pid);
    let templates = stage.templates().expect("normal build shows its pool");
    let publish = stage.publish();
    assert_eq!(
        publish
            .elements
            .iter()
            .filter(|table| table.index >= 0)
            .count(),
        5,
        "five heap tables really were published"
    );

    let oracle = run_oracle(&build, &build.provider, "five", 0, &dir);
    assert_eq!(oracle["total"].as_u64().unwrap(), 120);

    // The capture starts now and observes no live records at all.
    let started = Instant::now();
    let engine = engine_over_pids(&[stage.pid]);
    let wall = started.elapsed();

    let visible = file_backed_templates(&maps, &templates);
    assert_eq!(visible.len(), 4);
    let owned: Vec<TablePrint> = visible.iter().map(|table| (*table).clone()).collect();
    assert_eq!(slot_targets(&engine), printed_targets(&maps, &owned));
    assert_eq!(engine.plan().slots.len(), 27);
    assert!(
        engine
            .publish.modules
            .iter()
            .flat_map(|module| &module.scanned.tables)
            .all(|table| table.file_offset.is_some()),
        "every instance is sweep-decoded; nothing published admits"
    );
    assert!(
        engine
            .plan()
            .modules
            .iter()
            .flat_map(|module| &module.tables)
            .all(|table| table.linkage == "interface" || table.linkage == "heuristic"),
        "no live-return linkage without observed publication"
    );
    // The missed legacy publication is a concrete gap: its slot is absent.
    let (_, legacy_offset, _) = MapLite::file_target(&maps, publish.legacy.entries[0].0);
    assert!(
        engine
            .plan()
            .slots
            .iter()
            .all(|slot| slot.file_offset != legacy_offset),
        "unobserved legacy publication admits nothing"
    );
    // Index 4's closures (beyond the window, unpublished-to-us) miss;
    // indices 0–3 observe through their aliasing templates.
    let heap4 = publish
        .elements
        .iter()
        .find(|table| table.index == 4)
        .expect("heap 4 published");
    for ord in EX_ORDS {
        let (path, offset, _) = MapLite::file_target(&maps, heap4.entries[ord as usize].0);
        assert!(
            !slot_targets(&engine).contains(&(path, offset)),
            "idx4 ord{ord} misses without publication"
        );
    }
    for idx in 0..4 {
        let heap = publish
            .elements
            .iter()
            .find(|table| table.index == idx)
            .expect("heap published");
        for ord in EX_ORDS {
            let (path, offset, _) = MapLite::file_target(&maps, heap.entries[ord as usize].0);
            assert!(
                slot_targets(&engine).contains(&(path, offset)),
                "idx{idx} ord{ord} observes via its template"
            );
        }
    }

    assert_eq!(engine.plan().uncorroborated_candidates, 0);
    assert_eq!(engine.plan().entries_seen, 416);
    assert_eq!(engine.budget.table_candidates_count(), 4);
    assert_eq!(engine.budget.decoded_table_entries_count(), 416);
    // The sweep's own interface triple (template[0]'s link) charges one
    // interface record; no live records were observed.
    assert_eq!(engine.budget.interface_records_count(), 1);
    assert_count_only(&engine);
    assert_costing(&engine, wall, "t7-precapture");
}
