
/// Case 8: an unknown p11-kit build. The stripped provider hides its
/// pool symbol and packs occupancy as a bitmap — publication-driven
/// admission needs neither, and admits the identical target set.
#[test]
fn unknown_build_admits_by_publication_without_layout() {
    let build = pub_build();
    let dir = pub_tmp("t8-stripped");
    let mut stage = StageChild::spawn(&build.workload, &build.stripped);
    for want in 0..5 {
        let (idx, _) = stage.alloc(0, -1);
        assert_eq!(idx, want);
    }
    let maps = MapLite::snapshot(stage.pid);
    let backends = stage.backend_addrs();
    assert!(
        stage.templates().is_none(),
        "stripped build hides its layout"
    );
    let publish = stage.publish();
    let heap_indices: Vec<i64> = publish
        .elements
        .iter()
        .filter(|table| table.index >= 0)
        .map(|table| table.index)
        .collect();
    assert_eq!(heap_indices, vec![0, 1, 2, 3, 4]);
    assert!(
        publish
            .elements
            .iter()
            .flat_map(|table| &table.entries)
            .all(|(_, sym)| sym == "-"),
        "stripped builds print no entry symbols"
    );

    let oracle = run_oracle(&build, &build.stripped, "five", 0, &dir);
    assert_eq!(oracle["total"].as_u64().unwrap(), 120);
    assert_eq!(oracle["build_variant"].as_str().unwrap(), "stripped");
    assert!(!oracle["layout_known"].as_bool().unwrap());
    let normal = run_oracle(&build, &build.provider, "five", 0, &dir);
    assert_eq!(
        oracle["counts"], normal["counts"],
        "counts are build-invariant"
    );

    let started = Instant::now();
    let mut engine = engine_over_pids(&[stage.pid]);
    let scan_baseline = engine.plan().slots.len();
    let sweep_interface_records = engine.budget.interface_records_count();
    let baseline_targets = slot_targets(&engine);
    eprintln!("t8-stripped: scan-only baseline is {scan_baseline} slots");
    // The stripped fixture's file tail may decode incidental tables depending
    // on the compiler and linker layout. This case tests publication, so retain
    // the exact pre-publication set and require the independently printed live
    // targets to be the only additions. Numeric offsets from one compiler are
    // not an oracle for another build.
    let legacy_extent =
        publish.legacy.addr..publish.legacy.addr + 8 + 8 * publish.legacy.nentry as u64;
    assert!(
        legacy_extent
            .clone()
            .all(|addr| MapLite::containing(&maps, addr).is_some_and(|mapping| mapping.ino != 0)),
        "stripped legacy sits in the file page; re-derive the merge arm if this moves"
    );
    let (legacy_path, legacy_offset, _) = MapLite::file_target(&maps, publish.legacy.entries[0].0);
    assert_eq!(
        baseline_targets
            .iter()
            .map(|(path, _)| path.clone())
            .collect::<std::collections::BTreeSet<_>>(),
        std::collections::BTreeSet::from([build.stripped.to_string_lossy().to_string()]),
        "every baseline slot pins the exact stripped fixture file"
    );
    assert!(
        baseline_targets.contains(&(legacy_path, legacy_offset)),
        "the legacy target stays in the baseline set"
    );
    let hooks = HookRegistry::builtin();
    let mut records = publish_records(stage.pid, &publish, &hooks);
    records.push(gfl_record(stage.pid, &publish.legacy, &hooks));
    let session = drain_records(&mut engine, records);
    let wall = started.elapsed();

    // The published set is layout-independent and exact; the heuristic
    // template remainder is whatever this layout's file tail decodes.
    let mut published = vec![publish.legacy.clone()];
    published.extend(
        publish
            .elements
            .iter()
            .filter(|table| table.index >= 0)
            .cloned(),
    );
    let published_targets = printed_targets(&maps, &published);
    assert_eq!(published_targets.len(), 34, "five heaps + legacy, exact");
    assert!(
        published_targets
            .iter()
            .all(|target| slot_targets(&engine).contains(target)),
        "every published target admits without layout knowledge"
    );
    // No extras or lost baseline slots: compare against the state before
    // publication plus the child's independent printed-target oracle.
    let mut union = published_targets.clone();
    union.extend(baseline_targets);
    assert_eq!(slot_targets(&engine), union, "no unaccounted slots");
    assert_eq!(
        engine.plan().uncorroborated_candidates,
        0,
        "the merged legacy bypasses; nothing heuristic spills"
    );
    eprintln!(
        "t8-stripped: {} slots, {} sweep-decoded tables, spill {}",
        engine.plan().slots.len(),
        engine
            .publish.modules
            .iter()
            .flat_map(|module| &module.scanned.tables)
            .filter(|table| table.file_offset.is_some())
            .count(),
        engine.plan().uncorroborated_candidates,
    );
    // The stripped opaque interface admits callbacks with unknown API names.
    let heap4 = publish
        .elements
        .iter()
        .find(|table| table.index == 4)
        .expect("heap 4 published");
    for ord in EX_ORDS {
        let (path, offset, _) = MapLite::file_target(&maps, heap4.entries[ord as usize].0);
        let names = &actual_slot_names(&engine)[&(path, offset)];
        assert_eq!(
            *names,
            vec!["unknown".to_string()],
            "stripped idx4 ord{ord} has no standard-layout naming proof"
        );
    }
    // The file-backed legacy merges (scan + live are one instance with
    // the live return unioned on), so the heap-instance list carries the
    // five wrappers only.
    let at_legacy: Vec<&ScannedTable> = engine
        .publish.modules
        .iter()
        .flat_map(|module| &module.scanned.tables)
        .filter(|table| table.address == publish.legacy.addr)
        .collect();
    assert_eq!(
        at_legacy.len(),
        1,
        "scan and live instances of one static table merge"
    );
    assert!(at_legacy[0].live_return);
    assert!(at_legacy[0].file_offset.is_some());
    assert_instance_entries(&engine, &maps, &publish.legacy, true);
    let expected_live: Vec<(u64, (u8, u8), bool, bool)> = publish
        .elements
        .iter()
        .filter(|table| table.index >= 0)
        .map(|table| (table.addr, (3, 2), true, false))
        .collect();
    assert_eq!(live_instances(&engine), sorted_live(expected_live));
    for table in publish.elements.iter().filter(|table| table.index >= 0) {
        assert_instance_entries(&engine, &maps, table, true);
    }

    // Workload counts resolve exactly as on the normal build.
    let coverage = split_coverage(&maps, &publish, &backends, &oracle);
    assert_eq!(coverage.admitted.len(), 30);
    assert!(
        coverage
            .admitted
            .iter()
            .all(|target| slot_targets(&engine).contains(target)),
        "every wrapper call is admitted"
    );

    // Six real list-element records join the independently captured initial
    // sweep count; opaque source associations do not fabricate sweep triples.
    assert_eq!(
        engine.budget.interface_records_count(),
        6 + sweep_interface_records
    );
    assert!(
        session.attached_slots.iter().sum::<usize>() == engine.plan().slots.len() - scan_baseline,
        "publication attaches exactly its new slots"
    );
    assert_count_only(&engine);
    assert_costing(&engine, wall, "t8-stripped");
}

/// A manifest that structurally agrees with the legacy-static tables
/// but records a stale identity, forcing the exact-target fallback
/// proof (and `manifest_supported`) rather than direct admission.
fn stale_ls_manifest(
    path: &str,
    entries: &[(String, u64)],
    device: (u64, u64),
    inode: u64,
) -> Manifest {
    let stale_identity = ObjectIdentity {
        kind: IdentityKind::GnuBuildId,
        value: Some("00".into()),
        sha256: Some("00".repeat(32)),
        reusable: true,
        note: None,
    };
    Manifest {
        schema: SCHEMA.to_string(),
        module_path: path.to_string(),
        objects: vec![ObjectRecord {
            id: 0,
            path: path.to_string(),
            identity: stale_identity.clone(),
        }],
        provenance_objects: vec![ProvenanceObject {
            path: path.to_string(),
            device_major: device.0,
            device_minor: device.1,
            inode,
            identity: stale_identity,
        }],
        interface_list: Acquisition::Absent,
        // One legacy surface: the manifest schema allows no more. It
        // binds the first covering table; that table bypasses K=4 while
        // the other four fit the heuristic cap — spill 1 becomes 0.
        surfaces: vec![SurfaceRecord {
            source: SurfaceSource::LegacyFunctionList,
            acquisition: Acquisition::Ok,
            version: Some(Version {
                major: 2,
                minor: 40,
            }),
            walk: WalkOutcome::Full,
            functions: entries
                .iter()
                .map(|(name, offset)| FunctionRecord {
                    name: name.clone(),
                    resolution: Resolution::Resolved {
                        object: 0,
                        file_offset: *offset,
                    },
                })
                .collect(),
        }],
        vendor_interfaces: vec![],
        alias_groups: vec![],
        selection_evidence: Default::default(),
        getters: Vec::new(),
    }
}

/// Case 9: a non-p11-kit legacy static table. Five file-backed static
/// tables: scan-only admits the fitting family whole with unknown names; a
/// stale manifest's exact-target fallback binds one table (bypass +
/// authorized names + linkage "manifest"); a live return merges with the
/// scan instance (bypass + linkage "live_return").
/// Guards: static behavior that must survive the heap work.
#[test]
fn legacy_static_table_scan_manifest_and_live() {
    let build = pub_build();
    let dir = pub_tmp("t9-ls");
    // PA-9/C1 sidecar: one small provider preloaded into the holder, so the
    // first plan holds a non-closure provider beside the five-table closure
    // array and whole admission applies; the closure stays unnamed. The
    // sidecar makes no calls, so the exact call bytes below are unaffected.
    let sidecar_c =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/legacy-static/sidecar.c");
    let sidecar = dir.join("sidecar.so");
    // `-I tests/fixtures` serves the shared `pkcs11-types.h` the
    // sidecar fixture includes.
    let mut args: Vec<std::ffi::OsString> = [
        "-std=c11",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-fPIC",
        "-shared",
        "-Wl,-z,defs",
        "-I",
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures"),
        "-o",
    ]
    .iter()
    .map(std::ffi::OsString::from)
    .collect();
    args.push(sidecar.clone().into());
    args.push(sidecar_c.into());
    pub_gcc(&args);
    let log = dir.join("ls.log");
    let holder = LsChild::spawn(
        &build.lshold,
        &build.ls_provider,
        &log,
        "0,1,2,0,43",
        Some(&sidecar),
    );
    assert_eq!(
        holder.calls,
        vec![(0, 0), (1, 0), (2, 0), (0, 0), (43, 0)],
        "scripted calls return CKR_OK"
    );
    let log_lines: Vec<String> = std::fs::read_to_string(&log)
        .expect("read call log")
        .lines()
        .map(str::to_string)
        .collect();
    let expected_log: Vec<String> = [0, 1, 2, 0, 43]
        .iter()
        .map(|ord| format!("{} {} legacy L{ord} 0 direct 0", holder.pid, holder.pid))
        .collect();
    assert_eq!(log_lines, expected_log, "exact call bytes");
    let maps = MapLite::snapshot(holder.pid);
    let table0 = holder.publish.legacy.clone();
    assert_eq!(table0.nentry, 68);
    for (ord, (_, sym)) in table0.entries.iter().enumerate() {
        assert_eq!(*sym, format!("ls_fn_{ord}"), "distinct entry points");
    }
    let ls_entries: Vec<(String, u64)> = table0
        .entries
        .iter()
        .enumerate()
        .map(|(ord, (addr, _))| {
            (
                pkcs11_module::function_name(ord)
                    .expect("catalog covers legacy ordinals")
                    .to_string(),
                MapLite::file_target(&maps, *addr).1,
            )
        })
        .collect();

    // 9a: scan-only. Five heuristic tables, a closure array that fits,
    // so the family admits whole beside the preloaded sidecar provider.
    let started = Instant::now();
    let engine_a = engine_over_pids(&[holder.pid]);
    assert_eq!(engine_a.publish.modules.len(), 2);
    let scan_tables = &engine_a
        .publish.modules
        .iter()
        .find(|module| module.scanned.tables.len() == 5)
        .expect("the five-table closure beside the sidecar")
        .scanned
        .tables;
    assert_eq!(scan_tables.len(), 5, "all five static tables decode");
    for table in scan_tables {
        assert_eq!(table.version, (2, 40));
        assert_eq!(table.entries.len(), 68);
        assert!(table.file_offset.is_some(), "file-backed placement");
        assert!(!table.live_return);
        assert!(!table.manifest_supported);
    }
    let mut scan_addrs: Vec<u64> = scan_tables.iter().map(|table| table.address).collect();
    scan_addrs.sort();
    scan_addrs.dedup();
    assert_eq!(scan_addrs.len(), 5, "five distinct instances");
    // Slot targets for the ls closure only; the sidecar's 68 land under
    // its own path.
    let ls_targets: BTreeSet<(String, u64)> = slot_targets(&engine_a)
        .into_iter()
        .filter(|(path, _)| path.ends_with("ls/provider.so"))
        .collect();
    // 68 ls targets plus the sidecar's 68.
    assert_eq!(engine_a.plan().slots.len(), 68 + 68);
    assert_eq!(
        ls_targets,
        printed_targets(&maps, std::slice::from_ref(&table0))
    );
    assert!(
        engine_a
            .plan()
            .slots
            .iter()
            .all(|slot| slot.names.as_slice() == ["unknown"]),
        "scan-only heuristic tables stay unknown"
    );
    let linkage_a: Vec<&str> = engine_a
        .plan()
        .modules
        .iter()
        .find(|module| module.tables.len() == 5)
        .expect("the five-table closure beside the sidecar")
        .tables
        .iter()
        .map(|table| table.linkage)
        .collect();
    assert_eq!(linkage_a, vec!["heuristic"; 5], "no sweep triples here");
    assert_eq!(
        engine_a.plan().uncorroborated_candidates,
        0,
        "the fitting family admits whole, nothing spills"
    );
    // Five ls tables plus the sidecar's one, 68 entries each.
    assert_eq!(engine_a.plan().entries_seen, 6 * 68);
    assert_eq!(engine_a.budget.table_candidates_count(), 6);
    assert_eq!(engine_a.budget.decoded_table_entries_count(), 6 * 68);
    // The scripted calls land on admitted slots.
    for ord in [0, 1, 2, 43] {
        let (path, offset, _) = MapLite::file_target(&maps, table0.entries[ord].0);
        assert!(
            ls_targets.contains(&(path, offset)),
            "called ordinal {ord} is admitted"
        );
    }
    // Scan-only: five heuristic ls tables plus the heuristic sidecar
    // (sc_fn_* stubs, no standard exports or interfaces) stay count-only.
    assert_count_only(&engine_a);

    // 9b: a stale manifest's exact-target fallback supports all five.
    let mut engine_b = engine_over_pids(&[holder.pid]);
    let scanned_key = engine_b
        .publish.modules
        .iter()
        .find(|module| module.scanned.tables.len() == 5)
        .expect("the five-table closure beside the sidecar")
        .scanned
        .key;
    let metadata = std::fs::metadata(&build.ls_provider).unwrap();
    assert_eq!(
        scanned_key.inode,
        metadata.ino(),
        "rendered inode is st_ino"
    );
    let manifest = stale_ls_manifest(
        &build.ls_provider.to_string_lossy(),
        &ls_entries,
        (scanned_key.device.major, scanned_key.device.minor),
        scanned_key.inode,
    );
    let pinning = pin_manifest_objects_deferred(&manifest).expect("manifest pins");
    assert_eq!(pinning.stale.len(), 1, "one stale object");
    assert!(
        matches!(
            pinning.stale[0].reason,
            ManifestStaleReason::IdentityMismatch
        ),
        "stale by identity, not by locator"
    );
    engine_b.inputs.manifest_inputs.push(ManifestInput {
        path: PathBuf::from("ls-stale.json"),
        manifest,
        pins: pinning.pins,
        stale: pinning.stale,
    });
    rebuild_discovered(&mut engine_b).expect("fallback proof completes");
    let ls_scanned_b = &engine_b
        .publish.modules
        .iter()
        .find(|module| module.scanned.tables.len() == 5)
        .expect("the five-table closure beside the sidecar")
        .scanned;
    let supported: Vec<u64> = ls_scanned_b
        .tables
        .iter()
        .filter(|table| table.manifest_supported)
        .map(|table| table.address)
        .collect();
    assert_eq!(
        supported.len(),
        1,
        "the single surface binds exactly one table"
    );
    assert!(
        ls_scanned_b.tables.iter().all(|table| !table.live_return),
        "no live evidence was observed"
    );
    let ls_plan_b = engine_b
        .plan()
        .modules
        .iter()
        .find(|module| module.tables.len() == 5)
        .expect("the five-table closure beside the sidecar");
    let mut linkage_b: Vec<&str> = ls_plan_b.tables.iter().map(|table| table.linkage).collect();
    linkage_b.sort();
    assert_eq!(
        linkage_b,
        vec![
            "heuristic",
            "heuristic",
            "heuristic",
            "heuristic",
            "manifest"
        ],
        "manifest is the strongest evidence on the bound table"
    );
    assert_eq!(
        engine_b.plan().uncorroborated_candidates,
        0,
        "the bound table plus four heuristic tables all admit"
    );
    // 68 ls targets plus the sidecar's 68; only the ls slots carry
    // manifest-authorized names.
    assert_eq!(engine_b.plan().slots.len(), 68 + 68);
    for slot in engine_b
        .plan()
        .slots
        .iter()
        .filter(|slot| slot.module_ids.contains(&ls_plan_b.id))
    {
        assert_eq!(slot.names.len(), 1, "one ordinal label per target");
        assert_ne!(slot.names[0], "unknown", "manifest authorizes names");
    }
    assert_eq!(engine_b.publish.counters.manifest_fallbacks.len(), 1);
    // Controller ruling 2026-11-12 05:25: the stale manifest lends
    // the bound table names only, never semantics. The five-table
    // closure passes no layout leg on its own (sole/getter legs
    // need exactly one static table; no linkage or export
    // agreement), so the ls slots stay count-only with the
    // heuristic sidecar.
    for slot in engine_b.plan().slots.iter() {
        if slot.object_path.ends_with("ls/provider.so") {
            assert!(
                !slot.semantic_authorized && slot.descriptor_index == 0,
                "stale-bound ls slot stays count-only: {slot:?}"
            );
        } else {
            assert!(
                slot.object_path.contains("sidecar.so"),
                "slot belongs to ls or sidecar: {slot:?}"
            );
            assert!(
                !slot.semantic_authorized && slot.descriptor_index == 0,
                "heuristic sidecar slot stays count-only: {slot:?}"
            );
        }
    }

    // 9c: a live return merges with its scan instance and bypasses.
    let mut engine_c = engine_over_pids(&[holder.pid]);
    let hooks = HookRegistry::builtin();
    let session_c = drain_records(&mut engine_c, vec![gfl_record(holder.pid, &table0, &hooks)]);
    let wall = started.elapsed();
    let ls_scanned_c = &engine_c
        .publish.modules
        .iter()
        .find(|module| module.scanned.tables.len() == 5)
        .expect("the five-table closure beside the sidecar")
        .scanned;
    let at_published: Vec<&ScannedTable> = ls_scanned_c
        .tables
        .iter()
        .filter(|table| table.address == table0.addr)
        .collect();
    assert_eq!(
        at_published.len(),
        1,
        "scan and live instances of one static table merge"
    );
    assert!(at_published[0].live_return);
    assert!(at_published[0].file_offset.is_some());
    assert_eq!(ls_scanned_c.tables.len(), 5);
    let ls_plan_c = engine_c
        .plan()
        .modules
        .iter()
        .find(|module| module.tables.len() == 5)
        .expect("the five-table closure beside the sidecar");
    let mut linkage_c: Vec<&str> = ls_plan_c.tables.iter().map(|table| table.linkage).collect();
    linkage_c.sort();
    assert_eq!(
        linkage_c,
        vec![
            "heuristic",
            "heuristic",
            "heuristic",
            "heuristic",
            "live_return"
        ],
        "the published table bypasses; the rest stay heuristic"
    );
    assert_eq!(engine_c.plan().uncorroborated_candidates, 0);
    // 68 ls targets plus the sidecar's 68; only the ls slots carry
    // live-authorized names.
    assert_eq!(engine_c.plan().slots.len(), 68 + 68);
    for slot in engine_c
        .plan()
        .slots
        .iter()
        .filter(|slot| slot.module_ids.contains(&ls_plan_c.id))
    {
        assert_eq!(slot.names.len(), 1);
        assert_ne!(slot.names[0], "unknown", "the live return authorizes names");
    }
    assert_eq!(
        engine_c.budget.table_candidates_count(),
        6,
        "the live lower deduplicates on the scan's file identity"
    );
    assert_eq!(
        session_c.attached_slots.iter().sum::<usize>(),
        0,
        "the merge adds no new slots to attach"
    );
    // Live return stays subset-only in the main plan, so the ls tables
    // stay count-only with the heuristic sidecar.
    assert_count_only(&engine_c);
    assert_costing(&engine_c, wall, "t9-ls");

    holder.release();
}

/// Case 10 (Task 1.6): broad admission on the recognized fixed-family
/// build. Same pre-capture setup as case 7 — five wrappers published
/// before the capture, no live records observed — but broad attaches
/// every validated fixed-family target: the sweep's 4 file-backed
/// templates stay covered, and the 60 anonymous pool tables validate
/// through the shared bracketed reader and admit. Index 4's closures
/// (case 7's honest miss) are admitted here; names stay unauthorized
/// except the sweep's own template[0] interface link.
#[test]
fn broad_fixed_pool_admits_all_validated_templates() {
    let build = pub_build();
    let mut stage = StageChild::spawn(&build.workload, &build.provider);
    for want in 0..5 {
        let (idx, _) = stage.alloc(0, -1);
        assert_eq!(idx, want);
    }
    // Publication happens BEFORE the capture starts.
    let maps = MapLite::snapshot(stage.pid);
    let templates = stage.templates().expect("normal build shows its pool");
    assert_eq!(templates.len(), 64);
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

    // The capture starts now and observes no live records at all.
    let started = Instant::now();
    let engine = engine_over_pids_broad(&[stage.pid], true);
    let wall = started.elapsed();

    assert_eq!(engine.publish.modules.len(), 1);
    let scanned = &engine.publish.modules[0].scanned;
    assert_eq!(
        scanned.tables.len(),
        64,
        "4 swept templates + 60 validated pool tables"
    );
    assert!(
        scanned.tables.iter().all(|table| table.version == (3, 2)),
        "every instance is a fixed-family table"
    );
    // Identity shape (pinned loudly like t8's link order): the pool
    // crosses the file-tail/anonymous-BSS VMA split inside table 4, so
    // tables 0-4 resolve a file identity (0-3 swept, 4 spanning-read)
    // while tables 5-63 are honestly anonymous (cross-view dedup falls
    // back to slot-level union, exact all the same).
    for (index, printed) in templates.iter().enumerate() {
        if index < 5 {
            let (_, expected_offset, _) = MapLite::file_target(&maps, printed.addr);
            let found = scanned
                .tables
                .iter()
                .find(|table| {
                    table.address == printed.addr || table.file_offset == Some(expected_offset)
                })
                .unwrap_or_else(|| panic!("pool table {index} was validated"));
            assert!(
                found.file_offset.is_some(),
                "pool table {index} resolves a file identity"
            );
        } else {
            let found = scanned
                .tables
                .iter()
                .find(|table| table.address == printed.addr)
                .unwrap_or_else(|| panic!("pool table {index} was validated"));
            assert!(
                found.file_offset.is_none(),
                "pool table {index} is honestly anonymous"
            );
        }
    }
    assert!(
        scanned.tables.iter().all(|table| !table.live_return),
        "no live returns were observed"
    );
    // Distinct physical targets: 6 exercised ordinals x 64 per-index
    // closures, plus the 3 implementations every table shares.
    assert_eq!(slot_targets(&engine), printed_targets(&maps, &templates));
    assert_eq!(engine.plan().slots.len(), 384 + 3);
    assert_eq!(engine.plan().uncorroborated_candidates, 0);
    assert_eq!(engine.plan().entries_seen, 64 * 104);
    // Case 7's miss is admitted here: every published heap wrapper's
    // exercised closures resolve to admitted slots.
    for table in publish.elements.iter().filter(|table| table.index >= 0) {
        for ord in EX_ORDS {
            let (path, offset, _) = MapLite::file_target(&maps, table.entries[ord as usize].0);
            assert!(
                slot_targets(&engine).contains(&(path, offset)),
                "heap {} ord{ord} admits under broad",
                table.index,
            );
        }
    }
    // Names: no evidence authorizes any pool table. The sweep's own
    // template[0] interface link is not `exact_standard`, so it no
    // longer authorizes names by itself (U-15; F-T2-1); broad observes
    // no live records here and there is no manifest, so all 64 pool
    // tables are unlinked heuristic evidence (`unknown`).
    let claimants: Vec<(&TablePrint, bool)> =
        templates.iter().map(|table| (table, false)).collect();
    assert_eq!(
        actual_slot_names(&engine),
        expected_slot_names(&maps, &claimants)
    );
    assert_count_only(&engine);
    assert_costing(&engine, wall, "t10-broad");
}

/// Case 11 (Task 1.6): the unknown-layout build is broad's composition
/// boundary. The stripped provider hides `p11scope_fixed`, so the pool
/// pass recognizes nothing and broad admits exactly the selected set —
/// no more, no less. Publication (case 8) stays the only path in.
#[test]
fn broad_stripped_build_adds_nothing_beyond_selected() {
    let build = pub_build();
    let mut stage = StageChild::spawn(&build.workload, &build.stripped);
    for want in 0..5 {
        let (idx, _) = stage.alloc(0, -1);
        assert_eq!(idx, want);
    }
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
    assert!(
        stage.templates().is_none(),
        "stripped build hides its layout"
    );

    let started = Instant::now();
    let broad = engine_over_pids_broad(&[stage.pid], true);
    let wall = started.elapsed();
    let selected = engine_over_pids(&[stage.pid]);

    assert_eq!(broad.publish.modules.len(), 1);
    assert_eq!(
        broad.publish.modules[0].scanned.tables.len(),
        selected.publish.modules[0].scanned.tables.len(),
        "broad recognizes no pool without the symbol"
    );
    assert_eq!(slot_targets(&broad), slot_targets(&selected));
    assert_eq!(
        broad.plan().slots.len(),
        selected.plan().slots.len(),
        "broad admits exactly the selected set on unknown layouts"
    );
    assert_count_only(&broad);
    assert_costing(&broad, wall, "t11-broad-stripped");
}
