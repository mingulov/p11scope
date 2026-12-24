
/// Task 1.2 fixture: the sysprobe 64-table replica as a checked-in synthetic
/// module for the resource-bound test. `docs/sysprobe-2026-09-19/replicate_scan.py`
/// proved one `libp11-kit.so.0.4.8` instance decodes as 64 consecutive 840-byte
/// 3.2 closure templates (file `0x1caf20 + k*840`), each with 104 non-null
/// pointers into `.text` — 6656 entry records that refuse the whole module at
/// the 512 ceiling today. Entry offsets are all distinct (the replica's real
/// duplicates are pointer-value accidents, not structure), so the pre-fix
/// wanted set is 6656 and the module refuses; the resource bound must admit 4
/// tables' worth of slots and spill 60 candidates as evidence instead.
///
/// The single interface triple links the LAST table (index 63): evidence
/// order must admit it despite discovery-last position, while the other
/// three admitted tables stay unlinked — linkage is preferred, never gated,
/// so scan-only capture of never-called legacy providers keeps working. The
/// linked table bypasses the per-object heuristic cap; the global resource
/// bound still limits the total to 4 tables (416 slots).
fn p11kit_like_64_table_module() -> ScannedModule {
    const TABLES: u64 = 64;
    const ENTRIES: u64 = 104;
    const NAMES: [&str; 8] = [
        "C_Initialize",
        "C_Finalize",
        "C_GetInfo",
        "C_GetFunctionList",
        "C_GetSlotList",
        "C_GetSlotInfo",
        "C_GetTokenInfo",
        "C_Sign",
    ];
    let mut raw = overlay_module(overlay_key(57));
    raw.tables = (0..TABLES)
        .map(|table| ScannedTable {
            version: (3, 2),
            walk: "full",
            entries: (0..ENTRIES)
                .map(|entry| {
                    let ordinal = table * ENTRIES + entry;
                    ScannedEntry {
                        name: NAMES[(ordinal % NAMES.len() as u64) as usize],
                        object: raw.key,
                        object_path: raw.path.clone(),
                        file_offset: 0x10000 + ordinal * 8,
                    }
                })
                .collect(),
            null_entries: vec![],
            unpinned: vec![],
            address: 0x7f00_0000 + table * 840,
            file_offset: Some(0x1caf20 + table * 840),
            live_return: false,
            manifest_supported: false,
            extension_impossible: false,
        })
        .collect();
    raw.interfaces = vec![ScannedInterface {
        index: 0,
        name_class: "exact_standard",
        name_lossy: None,
        name_private: Some(b"PKCS 11".to_vec()),
        flags: 0,
        table: Some(63),
    }];
    raw
}

/// Task 1.2 resource-bound test: ordered admission with a per-object cap.
/// The 64-table replica must NOT refuse the module. The linked table bypasses
/// the independent K=4 heuristic cap; the reserve-capped slot bound admits
/// two heuristic tables at 512 (104 linked + 208 heuristic of the 384
/// ceiling) or all four at 2112. Every spill stays explicit.
/// Part 0: the admitted prefix is reported as a partial-coverage record
/// naming the covered templates, not as silence; the reported total counts
/// the linked table beside the heuristic ones.
/// PA-9/C1: the closure holds a sidecar provider in the first plan and is
/// operator-named, so the prefix applies.
#[test]
fn ordered_admission_resource_bound_caps_heuristic_tables_per_object() {
    let admitted_heuristics = if cfg!(feature = "wide-detailed-2112") {
        4u64
    } else {
        2u64
    };
    // Reported attached tables: heuristic plus the linked one.
    let reported_attached = admitted_heuristics + 1;
    // Plus the sidecar provider's single slot: the prefix mechanics under
    // test hold a provider beside the closure, and the closure is
    // operator-named — unlinked templates attach only through the
    // named-prefix path in a per-call capture.
    let expected_slots = ((admitted_heuristics + 1) * 104) as usize + 1;
    let expected_spill = 63 - admitted_heuristics;
    let mut raw = p11kit_like_64_table_module();
    raw.module_hint = Some(PathBuf::from(&raw.path));
    let sidecar = overlay_module(overlay_key(58));
    let mut pins = overlay_pins(&[(raw.key, OVERLAY_SHA, 1), (sidecar.key, OVERLAY_SHA, 1)]);
    own_all_raws(&mut pins);
    let (modules, skipped) = bind_scanned_modules(&[raw, sidecar], &mut pins);
    assert!(skipped.is_empty(), "{skipped:?}");
    let plan = plan::build_from_reconciled_modules(&modules);

    assert_eq!(
        plan.modules_skipped.len(),
        1,
        "the 64-table module stays admitted with a prefix partial, not refused: {:?}",
        plan.modules_skipped
    );
    assert!(
        plan.modules_skipped[0].reason.contains(&format!(
            // M counts every distinct table, linked included (stale "63"
            // predates that redefinition); the doc above already says so.
            "{reported_attached} of 64 template tables attached"
        )) && plan.modules_skipped[0]
            .reason
            .contains("calls through the others are not counted"),
        "{:?}",
        plan.modules_skipped[0]
    );
    assert_eq!(
        plan.slots.len(),
        expected_slots,
        "linked plus admitted heuristic tables become slots under the selected resource bound"
    );
    assert_eq!(
        plan.uncorroborated_candidates, expected_spill,
        "resource-bound spill is counted, never slotted"
    );
    assert_eq!(
        plan.entries_seen, 6657,
        "seen counts every decoded record under the resource bound, admitted or spilled, plus the sidecar's one"
    );

    // Evidence order, not discovery order: the linked table (index 63,
    // decoded last) is admitted via the published bypass; the unlinked
    // tables fill the selected bound and the remainder spills.
    let attached: BTreeSet<u64> = plan.slots.iter().map(|slot| slot.file_offset).collect();
    for table in 0..64u64 {
        let first_entry = 0x10000 + table * 104 * 8;
        assert_eq!(
            attached.contains(&first_entry),
            table < admitted_heuristics || table == 63,
            "table {table} admission follows evidence order under the resource bound"
        );
    }

    // The spill reaches discovery evidence through the publish path, beside
    // the admitted module — never silence, never a refusal.
    let mut engine = Engine::empty();
    engine.publish.plan = plan;
    engine.publish.pinned = pins;
    engine.publish.modules = modules;
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(
        engine.publish.discovery.modules.len(),
        2,
        "closure plus the sidecar provider"
    );
    assert_eq!(
        engine.publish.discovery.modules_skipped.len(),
        1,
        "published evidence carries the prefix partial: {:?}",
        engine.publish.discovery.modules_skipped
    );
    assert!(
        engine.publish.discovery.modules_skipped[0]
            .reason
            .contains("template tables attached"),
        "{:?}",
        engine.publish.discovery.modules_skipped[0]
    );
    assert_eq!(
        engine.publish.discovery.uncorroborated_candidates, expected_spill,
        "published evidence carries the resource-bound spill count"
    );
}

/// Unnamed twin of the resource-bound test: without `--module` the same
/// 64-table layer attaches only its published table 63 beside the sidecar
/// provider — 105 slots, no gap, 63 templates spilled as uncorroborated
/// evidence. Both builds give the same values: published-only admission
/// does not depend on the resource bound.
#[test]
fn ordered_admission_unnamed_closure_attaches_only_its_published_table() {
    let raw = p11kit_like_64_table_module();
    let sidecar = overlay_module(overlay_key(58));
    let mut pins = overlay_pins(&[(raw.key, OVERLAY_SHA, 1), (sidecar.key, OVERLAY_SHA, 1)]);
    own_all_raws(&mut pins);
    let (modules, skipped) = bind_scanned_modules(&[raw, sidecar], &mut pins);
    assert!(skipped.is_empty(), "{skipped:?}");
    let plan = plan::build_from_reconciled_modules(&modules);

    assert_eq!(
        plan.modules_skipped.len(),
        1,
        "published-only admission carries its named partial gap: {:?}",
        plan.modules_skipped
    );
    assert!(
        plan.modules_skipped[0]
            .reason
            .contains("1 of 64 template tables attached")
            && plan.modules_skipped[0]
                .reason
                .contains("(closure_published_only)"),
        "unexpected published-only gap: {:?}",
        plan.modules_skipped[0]
    );
    assert_eq!(
        plan.slots.len(),
        105,
        "table 63 plus the sidecar's one slot"
    );
    assert_eq!(
        plan.uncorroborated_candidates, 63,
        "unpublished templates spill as evidence, never slots"
    );
    assert_eq!(
        plan.entries_seen, 6657,
        "seen counts every decoded record, admitted or spilled, plus the sidecar's one"
    );

    // Evidence order, not discovery order: only the linked table (index
    // 63) attaches, via the published bypass.
    let attached: BTreeSet<u64> = plan.slots.iter().map(|slot| slot.file_offset).collect();
    for table in 0..64u64 {
        let first_entry = 0x10000 + table * 104 * 8;
        assert_eq!(
            attached.contains(&first_entry),
            table == 63,
            "table {table} attaches only when published"
        );
    }
}

/// Task 1.3 mislabel guard on the 64-table replica: every admitted
/// unlinked tables' slots are named `unknown` — never the ordinal PKCS#11
/// labels — while the linked table keeps its names. Every table carries
/// (file_offset, entry count, linkage kind) into published evidence.
/// PA-9/C1: the closure holds a sidecar provider in the first plan and is
/// operator-named, so the prefix (whose labels this guards) applies.
#[test]
fn admitted_heuristic_tables_are_unknown_with_provenance() {
    // Two, like the resource-bound twin: the reserve-capped 384-slot prefix
    // ceiling fits the linked table plus two heuristics (stale "3" predates
    // the reserve cap, which updated the twin's count but missed this one).
    let admitted_heuristics = if cfg!(feature = "wide-detailed-2112") {
        4u64
    } else {
        2u64
    };
    let mut raw = p11kit_like_64_table_module();
    // Operator-named layer: unlinked templates attach only through the
    // named-prefix path in a per-call capture.
    raw.module_hint = Some(PathBuf::from(&raw.path));
    let sidecar = overlay_module(overlay_key(58));
    let mut pins = overlay_pins(&[(raw.key, OVERLAY_SHA, 1), (sidecar.key, OVERLAY_SHA, 1)]);
    own_all_raws(&mut pins);
    let (modules, skipped) = bind_scanned_modules(&[raw, sidecar], &mut pins);
    assert!(skipped.is_empty(), "{skipped:?}");
    let plan = plan::build_from_reconciled_modules(&modules);

    // All admitted unlinked slots, not just the
    // first entries: no ordinal label may survive on an unlinked table.
    let unknown: BTreeSet<u64> = plan
        .slots
        .iter()
        .filter(|slot| slot.names == ["unknown"])
        .map(|slot| slot.file_offset)
        .collect();
    for table in 0..admitted_heuristics {
        for entry in 0..104u64 {
            let offset = 0x10000 + (table * 104 + entry) * 8;
            assert!(
                unknown.contains(&offset),
                "table {table} entry {entry} must be unknown, never an ordinal label"
            );
        }
    }
    // Plus the sidecar's one heuristic slot, unknown like the rest.
    assert_eq!(unknown.len(), (admitted_heuristics * 104) as usize + 1);
    assert_eq!(
        plan.slots.len(),
        ((admitted_heuristics + 1) * 104) as usize + 1
    );

    // Table 63 is interface-linked: ordinal 63*104 % 8 == 0 keeps C_Initialize.
    let linked = plan
        .slots
        .iter()
        .find(|slot| slot.file_offset == 0x10000 + 63 * 104 * 8)
        .unwrap();
    assert_eq!(linked.names, ["C_Initialize"]);

    let closure = plan
        .modules
        .iter()
        .find(|module| module.tables.len() == 64)
        .expect("the 64-table closure beside the sidecar provider");
    let tables = &closure.tables;
    assert_eq!(tables.len(), 64);
    for (index, table) in tables.iter().enumerate() {
        assert_eq!(
            table.file_offset,
            Some(0x1caf20 + index as u64 * 840),
            "table {index} carries its version-word file offset"
        );
        assert_eq!(table.entries, 104);
        assert_eq!(
            table.linkage,
            if index == 63 {
                "interface"
            } else {
                "heuristic"
            },
            "table {index} carries its linkage kind"
        );
    }

    // The provenance reaches discovery evidence through the publish path.
    let mut engine = Engine::empty();
    engine.publish.plan = plan;
    engine.publish.pinned = pins;
    engine.publish.modules = modules;
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    engine.publish_current_capture_facts().unwrap();
    let published = &engine
        .publish.discovery
        .modules
        .iter()
        .find(|module| module.tables.len() == 64)
        .expect("the 64-table closure beside the sidecar provider")
        .tables;
    assert_eq!(published.len(), 64);
    for (index, table) in published.iter().enumerate() {
        assert_eq!(table.file_offset, Some(0x1caf20 + index as u64 * 840));
        assert_eq!(
            table.linkage,
            if index == 63 {
                "interface"
            } else {
                "heuristic"
            }
        );
    }
}

/// Unnamed twin of the mislabel guard: without `--module` only table 63's
/// entries attach beside the sidecar provider — 105 slots — keeping their
/// interface-linked names, while no heuristic table contributes a slot
/// that could carry an ordinal label. Both builds give the same values.
#[test]
fn unnamed_closure_attaches_only_its_published_table_without_heuristic_names() {
    let raw = p11kit_like_64_table_module();
    let sidecar = overlay_module(overlay_key(58));
    let mut pins = overlay_pins(&[(raw.key, OVERLAY_SHA, 1), (sidecar.key, OVERLAY_SHA, 1)]);
    own_all_raws(&mut pins);
    let (modules, skipped) = bind_scanned_modules(&[raw, sidecar], &mut pins);
    assert!(skipped.is_empty(), "{skipped:?}");
    let plan = plan::build_from_reconciled_modules(&modules);

    assert_eq!(
        plan.slots.len(),
        105,
        "table 63 plus the sidecar's one slot"
    );
    let attached: BTreeSet<u64> = plan.slots.iter().map(|slot| slot.file_offset).collect();
    for table in 0..64u64 {
        let first_entry = 0x10000 + table * 104 * 8;
        assert_eq!(
            attached.contains(&first_entry),
            table == 63,
            "table {table} attaches only when published"
        );
    }

    // Table 63 is interface-linked: ordinal 63*104 % 8 == 0 keeps C_Initialize.
    let linked = plan
        .slots
        .iter()
        .find(|slot| slot.file_offset == 0x10000 + 63 * 104 * 8)
        .unwrap();
    assert_eq!(linked.names, ["C_Initialize"]);
}

/// Task 1.3: a table returned by a live provider export carries publication
/// evidence — it keeps its ordinal names and bypasses the unresolved-heuristic
/// cap exactly like an interface-linked table. Five tables stay Heuristic
/// class (a sixth unresolved table would make a closure array, admitted
/// whole since round 1 rather than through K=4).
#[test]
fn live_return_tables_keep_names_and_bypass_the_heuristic_cap() {
    const TABLES: usize = 5;
    const ENTRIES: usize = 4;
    let mut raw = overlay_module(overlay_key(61));
    raw.tables = (0..TABLES)
        .map(|table| ScannedTable {
            version: (2, 40),
            walk: "full",
            entries: (0..ENTRIES)
                .map(|entry| {
                    let ordinal = (table * ENTRIES + entry) as u64;
                    ScannedEntry {
                        name: "C_Sign",
                        object: raw.key,
                        object_path: raw.path.clone(),
                        file_offset: 0x40000 + ordinal * 8,
                    }
                })
                .collect(),
            null_entries: vec![],
            unpinned: vec![],
            address: 0x7f00_1000 + table as u64 * 0x1000,
            file_offset: Some(0x90000 + table as u64 * 0x1000),
            live_return: table == 4,
            manifest_supported: false,
            extension_impossible: false,
        })
        .collect();
    raw.interfaces = vec![];
    let mut pins = overlay_pins(&[(raw.key, OVERLAY_SHA, 1)]);
    own_all_raws(&mut pins);
    let (modules, skipped) = bind_scanned_modules(std::slice::from_ref(&raw), &mut pins);
    assert!(skipped.is_empty(), "{skipped:?}");
    let plan = plan::build_from_reconciled_modules(&modules);

    // Four heuristic tables fill K=4 and the live-return table bypasses it;
    // five tables admit where the cap alone allows four.
    assert!(
        plan.modules_skipped.is_empty(),
        "{:?}",
        plan.modules_skipped
    );
    assert_eq!(plan.slots.len(), 5 * ENTRIES);
    assert_eq!(plan.uncorroborated_candidates, 0);
    let names_of = |table: usize| {
        plan.slots
            .iter()
            .find(|slot| slot.file_offset == 0x40000 + (table * ENTRIES) as u64 * 8)
            .unwrap()
            .names
            .clone()
    };
    for table in 0..4 {
        assert_eq!(names_of(table), ["unknown"]);
    }
    assert_eq!(names_of(4), ["C_Sign"]);
    let tables = &plan.modules[0].tables;
    assert_eq!(tables.len(), 5);
    assert_eq!(tables[4].linkage, "live_return");
    assert!(
        tables[..4].iter().all(|table| table.linkage == "heuristic"),
        "{tables:?}"
    );
}

/// Task 1.2 (a): five disjoint published 2.40 tables bypass the per-object
/// heuristic cap. Each table is interface-linked (published), so K=4 does not
/// apply; with sufficient global budget all 340 slots admit and nothing spills.
#[test]
fn published_tables_bypass_heuristic_cap_with_sufficient_budget() {
    const TABLES: u64 = 5;
    const ENTRIES: u64 = 68;
    const NAMES: [&str; 8] = [
        "C_Initialize",
        "C_Finalize",
        "C_GetInfo",
        "C_GetFunctionList",
        "C_GetSlotList",
        "C_GetSlotInfo",
        "C_GetTokenInfo",
        "C_Sign",
    ];
    let mut raw = overlay_module(overlay_key(57));
    raw.tables = (0..TABLES)
        .map(|table| ScannedTable {
            version: (2, 40),
            walk: "full",
            entries: (0..ENTRIES)
                .map(|entry| {
                    let ordinal = table * ENTRIES + entry;
                    ScannedEntry {
                        name: NAMES[(ordinal % NAMES.len() as u64) as usize],
                        object: raw.key,
                        object_path: raw.path.clone(),
                        file_offset: 0x30000 + ordinal * 8,
                    }
                })
                .collect(),
            null_entries: vec![],
            unpinned: vec![],
            address: 0x7f10_0000 + table * 0x1000,
            file_offset: Some(0x20000 + table * 0x1000),
            live_return: false,
            manifest_supported: false,
            extension_impossible: false,
        })
        .collect();
    raw.interfaces = (0..TABLES as usize)
        .map(|index| ScannedInterface {
            index,
            name_class: "exact_standard",
            name_lossy: None,
            name_private: Some(b"PKCS 11".to_vec()),
            flags: 0,
            table: Some(index),
        })
        .collect();

    let mut pins = overlay_pins(&[(raw.key, OVERLAY_SHA, 1)]);
    own_all_raws(&mut pins);
    let (modules, skipped) = bind_scanned_modules(std::slice::from_ref(&raw), &mut pins);
    assert!(skipped.is_empty(), "{skipped:?}");
    let plan = plan::build_from_reconciled_modules(&modules);

    assert!(
        plan.modules_skipped.is_empty(),
        "five published tables fit the global budget and must admit: {:?}",
        plan.modules_skipped
    );
    assert_eq!(
        plan.slots.len(),
        340,
        "5 published tables x 68 entries all admit past the heuristic cap"
    );
    assert_eq!(
        plan.uncorroborated_candidates, 0,
        "published tables never spill as uncorroborated"
    );
    assert_eq!(plan.entries_seen, 340, "seen counts every published record");
    assert_eq!(plan.modules.len(), 1);
    assert_eq!(
        plan.modules[0].interfaces, 5,
        "all five published interfaces stay visible"
    );

    // Every table admitted: the first entry of each is slotted.
    let attached: BTreeSet<u64> = plan.slots.iter().map(|slot| slot.file_offset).collect();
    for table in 0..TABLES {
        let first_entry = 0x30000 + table * ENTRIES * 8;
        assert!(
            attached.contains(&first_entry),
            "published table {table} admits despite the heuristic cap"
        );
    }
}

/// Task 1.2 (b): the global budget still refuses atomically. With
/// MAX_SLOTS-112 already admitted, a module needing 136 new targets is
/// refused whole; a later small module still fits in the remaining budget.
#[test]
fn global_budget_refuses_oversized_module_atomically_and_admits_later_small_module() {
    fn heuristic_module(
        minor: u64,
        tables: usize,
        entries_per_table: usize,
        entry_base: u64,
    ) -> ScannedModule {
        const NAMES: [&str; 8] = [
            "C_Initialize",
            "C_Finalize",
            "C_GetInfo",
            "C_GetFunctionList",
            "C_GetSlotList",
            "C_GetSlotInfo",
            "C_GetTokenInfo",
            "C_Sign",
        ];
        let mut raw = overlay_module(overlay_key(minor));
        raw.tables = (0..tables)
            .map(|table| ScannedTable {
                version: (3, 2),
                walk: "full",
                entries: (0..entries_per_table)
                    .map(|entry| {
                        let ordinal = (table * entries_per_table + entry) as u64;
                        ScannedEntry {
                            name: NAMES[(ordinal % NAMES.len() as u64) as usize],
                            object: raw.key,
                            object_path: raw.path.clone(),
                            file_offset: entry_base + ordinal * 8,
                        }
                    })
                    .collect(),
                null_entries: vec![],
                unpinned: vec![],
                address: 0x7f00_0000 + minor * 0x100000 + table as u64 * 0x1000,
                file_offset: Some(0x50000 + minor * 0x10000 + table as u64 * 0x1000),
                live_return: false,
                manifest_supported: false,
                extension_impossible: false,
            })
            .collect();
        raw.interfaces = vec![];
        raw
    }

    // Four heuristic tables fill all but 112 slots in either profile.
    let filler_per_table = (p11scope_ebpf_common::MAX_SLOTS as usize - 112) / 4;
    let filler_slots = 4 * filler_per_table;
    assert_eq!(filler_slots + 112, p11scope_ebpf_common::MAX_SLOTS as usize);
    let filler = heuristic_module(57, 4, filler_per_table, 0x100000);
    // Oversized: 1 heuristic table x 136 entries; 136 > 112 remaining.
    let oversized = heuristic_module(58, 1, 136, 0x200000);
    // Small: 1 heuristic table x 2 entries; fits after the refusal.
    let small = heuristic_module(59, 1, 2, 0x300000);

    let mut pins = overlay_pins(&[
        (filler.key, OVERLAY_SHA, 1),
        (oversized.key, OVERLAY_SHA, 1),
        (small.key, OVERLAY_SHA, 1),
    ]);
    own_all_raws(&mut pins);
    let raws = [filler, oversized, small];
    let (modules, skipped) = bind_scanned_modules(&raws, &mut pins);
    assert!(skipped.is_empty(), "{skipped:?}");
    assert_eq!(modules.len(), 3);
    let plan = plan::build_from_reconciled_modules(&modules);

    assert_eq!(
        plan.slots.len(),
        filler_slots + 2,
        "filler plus small admit; the oversized 136 leave no prefix"
    );
    assert_eq!(
        plan.modules.len(),
        2,
        "only the filler and the small module admit"
    );
    assert_eq!(
        plan.modules_skipped.len(),
        1,
        "the oversized module is refused whole: {:?}",
        plan.modules_skipped
    );
    assert!(
        plan.modules_skipped[0].reason.contains("136")
            && plan.modules_skipped[0]
                .reason
                .contains(&format!("{filler_slots} are in use")),
        "refusal names the need and the budget: {:?}",
        plan.modules_skipped[0]
    );
    assert_eq!(
        plan.uncorroborated_candidates, 0,
        "refusal is atomic, not a spill"
    );
    assert_eq!(
        plan.entries_seen,
        filler_slots + 138,
        "seen counts filler + oversized 136 + small 2 despite refusal"
    );

    let attached: BTreeSet<u64> = plan.slots.iter().map(|slot| slot.file_offset).collect();
    assert!(
        attached.contains(&0x100000),
        "filler admits its first entry"
    );
    assert!(
        attached.contains(&0x300000),
        "the later small module still fits after the refusal"
    );
    for offset in (0..136u64).map(|i| 0x200000 + i * 8) {
        assert!(
            !attached.contains(&offset),
            "refused module leaves no prefix at offset {offset:#x}"
        );
    }
}

/// Task 1.2 (c): two ASLR/process views of one provider admit ONE union.
/// Both views decode the same 6 tables (same file offsets, different
/// runtime addresses); distinct tables admit once, scored by the strongest
/// instance, so linkage seen in any view counts. Entry bindings, interface
/// indexes, and exact target pins are preserved per view. Six tables are a
/// closure array by the classifier, so round 1 admits the fitting union
/// whole rather than through the per-object K=4 cap.
/// PA-9/C1: whole needs a provider beside the closure in the first plan,
/// so the build holds a sidecar provider; the union stays unnamed.
#[test]
fn two_views_share_one_per_object_union_preserving_pins_and_interfaces() {
    const TABLES: u64 = 6;
    const ENTRIES: u64 = 10;
    const NAMES: [&str; 8] = [
        "C_Initialize",
        "C_Finalize",
        "C_GetInfo",
        "C_GetFunctionList",
        "C_GetSlotList",
        "C_GetSlotInfo",
        "C_GetTokenInfo",
        "C_Sign",
    ];
    let key = overlay_key(57);
    let template = overlay_module(key);

    // View 1 links the last table; view 2 links nothing, proving linkage
    // observed from any view corroborates the distinct table.
    let mut view1 = template.clone();
    view1.view = ProcessViewId::for_test(100);
    view1.tables = (0..TABLES)
        .map(|table| ScannedTable {
            version: (3, 2),
            walk: "full",
            entries: (0..ENTRIES)
                .map(|entry| {
                    let ordinal = table * ENTRIES + entry;
                    ScannedEntry {
                        name: NAMES[(ordinal % NAMES.len() as u64) as usize],
                        object: key,
                        object_path: view1.path.clone(),
                        file_offset: 0x20000 + ordinal * 8,
                    }
                })
                .collect(),
            null_entries: vec![],
            unpinned: vec![],
            address: 0x7f00_0000 + table * 840,
            file_offset: Some(0x1caf20 + table * 840),
            live_return: false,
            manifest_supported: false,
            extension_impossible: false,
        })
        .collect();
    view1.interfaces = vec![ScannedInterface {
        index: 0,
        name_class: "exact_standard",
        name_lossy: None,
        name_private: Some(b"PKCS 11".to_vec()),
        flags: 0,
        table: Some(5),
    }];

    let mut view2 = template.clone();
    view2.view = ProcessViewId::for_test(101);
    view2.tables = (0..TABLES)
        .map(|table| ScannedTable {
            version: (3, 2),
            walk: "full",
            entries: (0..ENTRIES)
                .map(|entry| {
                    let ordinal = table * ENTRIES + entry;
                    ScannedEntry {
                        name: NAMES[(ordinal % NAMES.len() as u64) as usize],
                        object: key,
                        object_path: view2.path.clone(),
                        file_offset: 0x20000 + ordinal * 8,
                    }
                })
                .collect(),
            null_entries: vec![],
            unpinned: vec![],
            address: 0x7f80_0000 + table * 840,
            file_offset: Some(0x1caf20 + table * 840),
            live_return: false,
            manifest_supported: false,
            extension_impossible: false,
        })
        .collect();
    view2.interfaces = vec![];

    let sidecar = overlay_module(overlay_key(58));
    let mut pins = overlay_pins(&[(key, OVERLAY_SHA, 1), (sidecar.key, OVERLAY_SHA, 1)]);
    // Both views proved the shared file, as two production scans would.
    own_all_raws(&mut pins);
    own_all_raws_under(&mut pins, view1.view);
    own_all_raws_under(&mut pins, view2.view);
    let (modules, skipped) = bind_scanned_modules(&[view1, view2, sidecar], &mut pins);
    assert!(skipped.is_empty(), "{skipped:?}");
    assert_eq!(modules.len(), 3);
    assert_eq!(
        modules[0].object, modules[1].object,
        "two views of one provider bind one pinned object"
    );
    let object = modules[0].object;

    // Entry bindings preserved per view: 6 tables x 10 entries, same object.
    // The sidecar (modules[2]) is not part of the union under test.
    for (view, module) in modules[..2].iter().enumerate() {
        assert_eq!(
            module.entry_objects.len(),
            6,
            "view {view} keeps 6 tables of entry bindings"
        );
        for (table, ids) in module.entry_objects.iter().enumerate() {
            assert_eq!(ids.len(), 10, "view {view} table {table} keeps 10 bindings");
            for id in ids {
                assert_eq!(*id, object, "view {view} table {table} pins the provider");
            }
        }
    }
    // Interface indexes preserved: view 1 links table 5 at index 0.
    assert_eq!(modules[0].scanned.interfaces.len(), 1);
    assert_eq!(modules[0].scanned.interfaces[0].index, 0);
    assert_eq!(modules[0].scanned.interfaces[0].table, Some(5));
    assert!(modules[1].scanned.interfaces.is_empty());
    // ASLR: same file offsets, different runtime addresses.
    assert_eq!(
        modules[0].scanned.tables[0].file_offset, modules[1].scanned.tables[0].file_offset,
        "same provider, same table file offsets"
    );
    assert_ne!(
        modules[0].scanned.tables[0].address, modules[1].scanned.tables[0].address,
        "ASLR remaps runtime addresses across views"
    );

    let plan = plan::build_from_reconciled_modules(&modules);

    assert_eq!(
        plan.modules.len(),
        2,
        "one object is one module; the sidecar is the second"
    );
    assert!(
        plan.modules_skipped.is_empty(),
        "fitting union admits, never refuses: {:?}",
        plan.modules_skipped
    );
    assert_eq!(
        plan.slots.len(),
        61,
        "6 distinct tables x 10 admit once as one union across views, plus the sidecar's one"
    );
    assert_eq!(
        plan.uncorroborated_candidates, 0,
        "fitting union spills nothing"
    );
    assert_eq!(
        plan.entries_seen, 61,
        "seen counts distinct records once across views, plus the sidecar's one"
    );
    let union = plan
        .modules
        .iter()
        .find(|module| module.object == object)
        .expect("the union module beside the sidecar provider");
    assert_eq!(
        union.interfaces, 1,
        "interfaces take the max across views, never the sum"
    );
    assert!(
        plan.surfaces
            .iter()
            .any(|surface| surface.source == "interface[0] exact_standard"),
        "interface index 0 survives the union admission: {:?}",
        plan.surfaces
    );

    // Admitted whole: all 6 tables, deduplicated across views by file offset.
    let attached: BTreeSet<u64> = plan.slots.iter().map(|slot| slot.file_offset).collect();
    for table in 0..TABLES {
        let first_entry = 0x20000 + table * ENTRIES * 8;
        assert!(
            attached.contains(&first_entry),
            "table {table} admission follows the shared evidence order"
        );
    }
    for slot in plan.slots.iter().filter(|slot| slot.object == object) {
        assert_eq!(
            slot.object, object,
            "every slot pins the exact provider object"
        );
    }
    assert!(
        plan.slots.iter().any(|slot| slot.object != object),
        "the sidecar provider holds its slot beside the union"
    );
}
