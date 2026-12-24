
#[test]
fn merge_scanned_module_entry_bounds_live_tables_with_counted_overflow() {
    // The entry path already bounds: a fresh module carrying more live
    // tables than the allowance keeps the first 64 (live first) and
    // drops the rest counted. Unreachable in production (publications
    // carry exactly one table, scans never set live_return), pinned as
    // defense in depth beside the union bound.
    let live_table = |slot: u64| ScannedTable {
        version: (3, 2),
        walk: "full",
        entries: vec![],
        null_entries: vec![],
        unpinned: vec![],
        address: 0x7f00_0000 + slot,
        file_offset: None,
        live_return: true,
        manifest_supported: false,
        extension_impossible: false,
    };
    let module = |tables: Vec<ScannedTable>| ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        view: ProcessViewId::for_test(0),
        mount_namespace: crate::process::MountNamespaceId {
            device: 1,
            inode: 2,
        },
        key: ObjectKey {
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 42,
        },
        path: "/opt/p.so".into(),
        tables_scan_finished: true,
        tables_decode_stopped: false,
        decoder_abi: None,
        exports: vec![],
        tables,
        interfaces: vec![],
    };
    let cap = MAX_MERGED_TABLES_PER_MODULE;
    let mut entered = Vec::new();
    let overflow = merge_scanned_module(
        &mut entered,
        module((0..cap as u64 + 6).map(live_table).collect()),
    );
    assert_eq!(overflow.dropped, 0);
    assert_eq!(
        overflow.live_dropped, 6,
        "entry live overflow drops and counts"
    );
    assert_eq!(entered.len(), 1);
    assert_eq!(entered[0].tables.len(), cap);
    assert!(
        entered[0].tables.iter().all(|t| t.live_return),
        "a live-only entry keeps live tables"
    );
    assert!(
        !entered[0].tables_scan_finished,
        "a truncating skip still clears the finished claim"
    );
}

#[test]
fn merge_scanned_module_keeps_the_proxy_live_table_in_arrival_order() {
    // The exact production arrival order: a 67-heuristic scan files
    // first (3 speculative tables drop counted), then the one observed
    // live publication unions in. The proven table survives with zero
    // live overflow — the shape whose loss counted 0/N proxy-layer
    // calls before the live-survival fix.
    let table = |slot: u64| ScannedTable {
        version: (3, 0),
        walk: "full",
        entries: vec![],
        null_entries: vec![],
        unpinned: vec![],
        address: 0x1000 + slot,
        file_offset: Some(slot),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let live_table = |slot: u64| ScannedTable {
        version: (3, 2),
        walk: "full",
        entries: vec![],
        null_entries: vec![],
        unpinned: vec![],
        address: 0x7f00_0000 + slot,
        file_offset: None,
        live_return: true,
        manifest_supported: false,
        extension_impossible: false,
    };
    let module = |tables: Vec<ScannedTable>| ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        view: ProcessViewId::for_test(0),
        mount_namespace: crate::process::MountNamespaceId {
            device: 1,
            inode: 2,
        },
        key: ObjectKey {
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 42,
        },
        path: "/opt/p.so".into(),
        tables_scan_finished: true,
        tables_decode_stopped: false,
        decoder_abi: None,
        exports: vec![],
        tables,
        interfaces: vec![],
    };
    let cap = MAX_MERGED_TABLES_PER_MODULE;
    let mut merged = Vec::new();
    let overflow = merge_scanned_module(
        &mut merged,
        module((0..cap as u64 + 3).map(table).collect()),
    );
    assert_eq!(overflow.dropped, 3);
    assert_eq!(overflow.live_dropped, 0);
    assert_eq!(merged[0].tables.len(), cap);
    let overflow = merge_scanned_module(&mut merged, module(vec![live_table(1)]));
    assert_eq!(
        overflow.dropped, 0,
        "the one proven table admits with zero overflow"
    );
    assert_eq!(overflow.live_dropped, 0);
    assert_eq!(merged[0].tables.len(), cap + 1);
    assert_eq!(
        merged[0].tables.iter().filter(|t| t.live_return).count(),
        1,
        "the proxy's proven live table survives the merge"
    );
}

#[test]
fn merge_tables_marked_counts_live_overflow_with_a_named_gap() {
    // The engine choke behind every merge path: live overflow counts
    // on its own counter and marks live loss with the named gap, so a
    // dropped observation fails visible (PARTIAL) instead of silent.
    // Heuristic overflow beside it counts without the live gap.
    let table = |slot: u64| ScannedTable {
        version: (3, 0),
        walk: "full",
        entries: vec![],
        null_entries: vec![],
        unpinned: vec![],
        address: 0x1000 + slot,
        file_offset: Some(slot),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let live_table = |slot: u64| ScannedTable {
        version: (3, 2),
        walk: "full",
        entries: vec![],
        null_entries: vec![],
        unpinned: vec![],
        address: 0x7f00_0000 + slot,
        file_offset: None,
        live_return: true,
        manifest_supported: false,
        extension_impossible: false,
    };
    let module = |tables: Vec<ScannedTable>| ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        view: ProcessViewId::for_test(0),
        mount_namespace: crate::process::MountNamespaceId {
            device: 1,
            inode: 2,
        },
        key: ObjectKey {
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 42,
        },
        path: "/opt/p.so".into(),
        tables_scan_finished: true,
        tables_decode_stopped: false,
        decoder_abi: None,
        exports: vec![],
        tables,
        interfaces: vec![],
    };
    let cap = MAX_MERGED_TABLES_PER_MODULE;
    let live_cap = MAX_LIVE_TABLES_PER_MODULE;
    let mut engine = Engine::empty();
    assert_eq!(engine.merge_live_tables_dropped(), 0);
    // A heuristic-only overflow counts without the live gap.
    let mut modules = vec![module((0..cap as u64).map(table).collect())];
    engine.merge_tables_marked(&mut modules, module(vec![table(10_000)]));
    assert_eq!(engine.merge_tables_dropped(), 1);
    assert_eq!(engine.merge_live_tables_dropped(), 0);
    assert!(
        !engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == MERGE_LIVE_OVERFLOW_SUBJECT),
        "heuristic overflow marks no live gap: {:?}",
        engine.publish.counters.object_skips
    );
    // A live overflow counts on its own counter with the named gap.
    let mut full: Vec<ScannedTable> = (0..cap as u64).map(table).collect();
    full.extend((0..live_cap as u64).map(live_table));
    let mut modules = vec![module(full)];
    engine.merge_tables_marked(&mut modules, module(vec![live_table(10_000)]));
    assert_eq!(engine.merge_tables_dropped(), 1);
    assert_eq!(engine.merge_live_tables_dropped(), 1);
    assert!(
        engine.publish.counters.object_skips.contains(&Skipped {
            subject: MERGE_LIVE_OVERFLOW_SUBJECT.into(),
            reason: merge_live_overflow_reason(),
        }),
        "live overflow marks its named gap: {:?}",
        engine.publish.counters.object_skips
    );
}

#[test]
fn normalize_carried_modules_routes_live_overflow_through_the_choke() {
    // The carrier-union twin of the choke pin above: two same-file
    // carriers (64 + 1 live tables) union past the live allowance,
    // and normalize returns the live drop instead of folding it
    // into the heuristic count — so the callers' absorb marks the
    // named live gap instead of losing the observation silently.
    let live_table = |slot: u64| ScannedTable {
        version: (3, 2),
        walk: "full",
        entries: vec![],
        null_entries: vec![],
        unpinned: vec![],
        address: 0x7f00_0000 + slot,
        file_offset: None,
        live_return: true,
        manifest_supported: false,
        extension_impossible: false,
    };
    let carrier = |view: ProcessViewId, tables: Vec<ScannedTable>| ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        view,
        mount_namespace: crate::process::MountNamespaceId {
            device: 1,
            inode: 2,
        },
        key: ObjectKey {
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 42,
        },
        path: "/opt/p.so".into(),
        tables_scan_finished: true,
        tables_decode_stopped: false,
        decoder_abi: None,
        exports: vec![],
        tables,
        interfaces: vec![],
    };
    let live_cap = MAX_LIVE_TABLES_PER_MODULE;
    let first = ProcessViewId::for_test(910);
    let second = ProcessViewId::for_test(911);
    let mut raw = vec![
        carrier(first, (0..live_cap as u64).map(live_table).collect()),
        carrier(second, vec![live_table(10_000)]),
    ];
    let pins = PinnedObjects::empty();
    let overflow = normalize_carried_modules(
        &mut raw,
        &pins,
        &BTreeSet::from([first, second]),
        &BTreeSet::new(),
        false,
    );
    assert_eq!(overflow.dropped, 0);
    assert_eq!(overflow.live_dropped, 1);
    assert_eq!(raw.len(), 1, "same-file carriers union into one row");
    assert_eq!(
        raw[0].tables.iter().filter(|t| t.live_return).count(),
        live_cap,
        "the 65th live table drops past the allowance"
    );
    // The production callers route the sum through the choke: the
    // live counter moves and the named gap marks live loss.
    let mut engine = Engine::empty();
    engine.absorb_merge_overflow(overflow);
    assert_eq!(engine.merge_tables_dropped(), 0);
    assert_eq!(engine.merge_live_tables_dropped(), 1);
    assert!(
        engine.publish.counters.object_skips.contains(&Skipped {
            subject: MERGE_LIVE_OVERFLOW_SUBJECT.into(),
            reason: merge_live_overflow_reason(),
        }),
        "carrier live overflow marks its named gap: {:?}",
        engine.publish.counters.object_skips
    );
}

#[test]
fn live_overflow_reason_is_built_from_the_live_allowance() {
    assert_eq!(
        merge_live_overflow_reason(),
        format!(
            "a live-returned table past the {}-live-tables per-module allowance was dropped; its calls are not counted",
            MAX_LIVE_TABLES_PER_MODULE
        )
    );
}

#[test]
fn live_overflow_reason_renders_any_allowance() {
    // A literal "64" in production still passes the pin above, so
    // this twin renders a non-production allowance (7, not 64)
    // through the parameterized helper and pins the exact text.
    assert_eq!(
        merge_live_overflow_reason_for(7),
        "a live-returned table past the 7-live-tables per-module allowance was dropped; its calls are not counted"
    );
}

#[test]
fn live_table_merge_gap_folds_to_the_generic_discovery_row() {
    // The outer judge only COUNTS this exact folded row
    // (folded-gaps=N, never a failure: the fold is the catch-all
    // for every unclassified discovery gap, and healthy runs carry
    // some). If rendering ever preserves the subject instead, this
    // pin fails first and the note must be re-pointed, never
    // silently blinded.
    let projected = crate::render::capture_skipped_out(&Skipped {
        subject: MERGE_LIVE_OVERFLOW_SUBJECT.into(),
        reason: merge_live_overflow_reason(),
    });
    assert_eq!(projected.name, "discovery subject");
    assert_eq!(projected.reason, "discovery unavailable");
}

#[test]
fn rescan_same_table_new_address_unions_without_reopening_finished() {
    // Mode-B single-row trigger (v0.8.0): the same provider table (same
    // file offset, version and decoded content) re-decoded at a new
    // runtime address — a second mapping of one file, or a re-decode
    // through changed map entries — is one table, not a rival. Runtime
    // addresses are generation-local (`ScannedTable::file_offset` doc:
    // they "never identify a table across remaps"), so the union must
    // keep a single table and preserve the finished scan; twins would
    // defeat the exactly-one-static-table legs, drop every descriptor,
    // and churn the capture through a replace + async-retire hole with
    // no recovery (dead-view currency livelock). A table with different
    // content at the same offset stays a rival (torn read or changed
    // file), as does a table at a genuinely new offset — and tables
    // with unprovable (`None`) offsets never union at all.
    let table = |address: u64, file_offset: Option<u64>, name: &'static str| ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: vec![ScannedEntry {
            name,
            object: ObjectKey {
                device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
                inode: 42,
            },
            object_path: "/opt/p.so".into(),
            file_offset: 0x100,
        }],
        null_entries: vec![],
        unpinned: vec![],
        address,
        file_offset,
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let module = |finished: bool, tables: Vec<ScannedTable>| ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        view: ProcessViewId::for_test(0),
        mount_namespace: crate::process::MountNamespaceId {
            device: 1,
            inode: 2,
        },
        key: ObjectKey {
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 42,
        },
        path: "/opt/p.so".into(),
        tables_scan_finished: finished,
        tables_decode_stopped: !finished,
        decoder_abi: None,
        exports: vec![],
        tables,
        interfaces: vec![],
    };
    // Same key, same content, new address: union, finished preserved,
    // fresher address wins (correct across a remap, harmless for a
    // double mapping while the generation lives).
    let mut merged = vec![module(true, vec![table(0x1000, Some(0), "C_GetSlotList")])];
    merge_scanned_module(
        &mut merged,
        module(true, vec![table(0x2000, Some(0), "C_GetSlotList")]),
    );
    assert_eq!(merged.len(), 1, "same module unions, not twins");
    assert_eq!(
        merged[0].tables.len(),
        1,
        "same table at a new address unions, not rivals"
    );
    assert_eq!(merged[0].tables[0].address, 0x2000);
    assert!(
        merged[0].tables_scan_finished,
        "a same-table re-decode preserves the finished scan"
    );
    // Same offset, different content: still a rival (torn read or a
    // changed file must re-open finished-ness).
    let mut rival = vec![module(true, vec![table(0x1000, Some(0), "C_GetSlotList")])];
    merge_scanned_module(
        &mut rival,
        module(true, vec![table(0x2000, Some(0), "C_GetTokenInfo")]),
    );
    assert_eq!(
        rival[0].tables.len(),
        2,
        "different content at one offset stays rival twins"
    );
    assert!(
        !rival[0].tables_scan_finished,
        "rival content still re-opens finished-ness"
    );
    // Unprovable offsets never union: two static tables with unknown
    // file offsets stay rivals even with identical decoded content.
    let mut unprovable = vec![module(true, vec![table(0x1000, None, "C_GetSlotList")])];
    merge_scanned_module(
        &mut unprovable,
        module(true, vec![table(0x2000, None, "C_GetSlotList")]),
    );
    assert_eq!(
        unprovable[0].tables.len(),
        2,
        "unknown-offset tables stay rival twins"
    );
    assert!(
        !unprovable[0].tables_scan_finished,
        "unprovable twins still re-open finished-ness"
    );
}

#[test]
fn incomplete_rescan_preserves_double_load_detection() {
    // F7d: the revalidated-rescan union preserves positive
    // double-load evidence in both directions — a retained `true`
    // survives an incoming `false` (a partial pass is not fresh
    // evidence of one load), and an incoming `true` lands on a
    // retained `false` (a scan-detected double-load is not lost).
    // Clearing happens only by complete-scan replacement, never by
    // union; `false`+`false` stays `false` (no invention).
    let module = |double_loaded| ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded,
        same_file_loads: u32::from(double_loaded) + 1,
        pre_copy_up: None,
        view: ProcessViewId::for_test(0),
        mount_namespace: crate::process::MountNamespaceId {
            device: 1,
            inode: 2,
        },
        key: ObjectKey {
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 42,
        },
        path: "/opt/p.so".into(),
        tables_scan_finished: false,
        tables_decode_stopped: false,
        decoder_abi: None,
        exports: vec![],
        tables: vec![],
        interfaces: vec![],
    };
    for (retained, incoming, expected) in [
        (true, false, true),
        (false, true, true),
        (true, true, true),
        (false, false, false),
    ] {
        let mut merged = vec![module(retained)];
        merge_scanned_module(&mut merged, module(incoming));
        assert_eq!(merged.len(), 1, "same module unions, not twins");
        assert_eq!(
            merged[0].double_loaded, expected,
            "retained={retained} incoming={incoming}"
        );
    }
}

#[test]
fn incomplete_rescan_unions_the_extension_proof() {
    // The documented merge window: `merge_scanned_module` unions
    // `extension_impossible` like the other monotonic observation flags. A
    // later full-extent decode whose first failure refutes nothing (an
    // equal 68-slot prefix failing at 92..103) cannot clear an earlier
    // proof; only a complete rescan — which rebuilds the view's modules
    // outright — replaces it. This needs a writable table and lasts until
    // that rescan.
    let module = |extension_impossible| ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        view: ProcessViewId::for_test(0),
        mount_namespace: crate::process::MountNamespaceId {
            device: 1,
            inode: 2,
        },
        key: ObjectKey {
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 42,
        },
        path: "/opt/p.so".into(),
        tables_scan_finished: false,
        tables_decode_stopped: false,
        decoder_abi: None,
        exports: vec![],
        tables: vec![ScannedTable {
            version: (3, 2),
            walk: "known_prefix",
            entries: vec![],
            null_entries: vec![],
            unpinned: vec![],
            address: 0x1000,
            file_offset: Some(0),
            live_return: false,
            manifest_supported: false,
            extension_impossible,
        }],
        interfaces: vec![],
    };
    for (retained, incoming, expected) in [
        (true, false, true),
        (false, true, true),
        (true, true, true),
        (false, false, false),
    ] {
        let mut merged = vec![module(retained)];
        merge_scanned_module(&mut merged, module(incoming));
        assert_eq!(merged.len(), 1, "same module unions, not twins");
        assert_eq!(merged[0].tables.len(), 1, "equal tables union, not twins");
        assert_eq!(
            merged[0].tables[0].extension_impossible, expected,
            "retained={retained} incoming={incoming}"
        );
    }
}

#[test]
fn remapped_legacy_prefix_carries_only_the_fresh_extension_proof() {
    // A 3.x 68-slot legacy prefix re-decoded at a new address unions with
    // the retained row (same file offset, version, walk and decoded
    // content), but the union must never carry layout proof the fresh
    // decode lacks: the retained mapping's tail evidence (a fully read
    // tail refuting the wider layouts) says nothing about the fresh
    // mapping's tail (executable anonymous memory leaves the wider
    // layouts possible). The fresh decode's verdict wins on a remap; a
    // same-address re-decode keeps the monotonic union (see
    // `incomplete_rescan_unions_the_extension_proof`).
    // Authority legs: a fresh `exact_standard` interface reindexed onto
    // the union row must not pick up the older layout proof — the merged
    // table stays count-only — while a fresh proof still grants through
    // the linkage leg (no under-authority regression). The getter-present
    // fixture blocks the sole leg, so linkage is the only leg that can
    // grant here.
    let key = ObjectKey {
        device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
        inode: 42,
    };
    let entries = || {
        pkcs11_module::FUNCTION_LIST_FIELDS
            .iter()
            .enumerate()
            .map(|(index, field)| ScannedEntry {
                name: field.name,
                object: key,
                object_path: "/opt/p.so".into(),
                file_offset: 0x1000 + (index as u64) * 8,
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(entries().len(), 68);
    let table = |address: u64, extension_impossible: bool| ScannedTable {
        version: (3, 2),
        walk: "known_prefix",
        entries: entries(),
        null_entries: vec![],
        unpinned: vec![],
        address,
        file_offset: Some(0),
        live_return: false,
        manifest_supported: false,
        extension_impossible,
    };
    let interface = || ScannedInterface {
        index: 0,
        name_class: "exact_standard",
        name_lossy: None,
        name_private: None,
        flags: 0,
        table: Some(0),
    };
    let module = |tables: Vec<ScannedTable>, interfaces: Vec<ScannedInterface>| ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        view: ProcessViewId::for_test(0),
        mount_namespace: crate::process::MountNamespaceId {
            device: 1,
            inode: 2,
        },
        key,
        path: "/opt/p.so".into(),
        tables_scan_finished: true,
        tables_decode_stopped: false,
        decoder_abi: None,
        exports: vec![],
        tables,
        interfaces,
    };
    let authority_of = |scanned: &ScannedModule| {
        let object = PinnedObjectId(42);
        let reconciled = ReconciledModule {
            scanned: scanned.clone(),
            object,
            entry_objects: scanned
                .tables
                .iter()
                .map(|table| vec![object; table.entries.len()])
                .collect(),
            forward_verified: scanned
                .tables
                .iter()
                .map(|table| vec![false; table.entries.len()])
                .collect(),
            exports: std::sync::Arc::from(vec![("C_GetFunctionList".to_string(), 0x1000u64)]),
            getter_present: true,
            witness_fault: false,
        };
        plan::build_from_sources(
            std::slice::from_ref(&reconciled),
            &[],
            &PinnedObjects::empty(),
        )
    };
    // An older proof must not survive a remap onto a fresh unproven
    // decode: the union row sits at the fresh address with the fresh
    // verdict, and the fresh interface lands on it.
    let mut unproven = vec![module(vec![table(0x1000, true)], vec![])];
    merge_scanned_module(
        &mut unproven,
        module(vec![table(0x2000, false)], vec![interface()]),
    );
    assert_eq!(unproven.len(), 1, "same module unions, not twins");
    assert_eq!(
        unproven[0].tables.len(),
        1,
        "same table at a new address unions, not rivals"
    );
    assert_eq!(unproven[0].tables[0].address, 0x2000);
    assert!(
        !unproven[0].tables[0].extension_impossible,
        "a remap union never carries proof the fresh decode lacks"
    );
    assert!(
        unproven[0].tables_scan_finished,
        "a same-table re-decode preserves the finished scan"
    );
    assert_eq!(unproven[0].interfaces.len(), 1);
    assert_eq!(
        unproven[0].interfaces[0].table,
        Some(0),
        "the fresh interface lands on the union row"
    );
    let refused = authority_of(&unproven[0]);
    assert!(
        refused.slots.iter().all(|slot| !slot.semantic_authorized),
        "a fresh interface does not pick up the older layout proof"
    );
    assert!(
        refused.standard_layout_evidence().is_empty(),
        "no leg grants on an unproven remapped prefix"
    );
    assert!(
        refused
            .slots
            .iter()
            .all(|slot| slot.semantics == p11scope_ebpf_common::SlotSemantics::COUNT_ONLY),
        "the unproven remapped prefix stays count-only"
    );
    // The symmetric direction: a fresh proof is honored, not ANDed away.
    let mut proven = vec![module(vec![table(0x1000, false)], vec![])];
    merge_scanned_module(
        &mut proven,
        module(vec![table(0x2000, true)], vec![interface()]),
    );
    assert_eq!(
        proven[0].tables.len(),
        1,
        "same table at a new address unions, not rivals"
    );
    assert!(
        proven[0].tables[0].extension_impossible,
        "a remap union honors the fresh decode's proof"
    );
    let granted = authority_of(&proven[0]);
    assert_eq!(granted.slots.len(), 68);
    assert!(
        granted.slots.iter().all(|slot| slot.semantic_authorized),
        "a freshly proven prefix grants through interface linkage"
    );
    assert_eq!(
        granted.standard_layout_evidence(),
        ["interface linkage"],
        "the recorded basis is the linkage leg — the only leg that can grant here"
    );
    // Reverse provenance: the retained mapping links an exact-standard
    // interface but proves no layout, while the fresh mapping proves
    // the layout but links no interface. Neither grants alone; the
    // union must not combine the old linkage with the fresh proof at
    // the fresh address. The retained association is address-bound and
    // drops on remap (kept unlinked as history), so the merged row
    // stays count-only.
    let retained = module(vec![table(0x1000, false)], vec![interface()]);
    let fresh = module(vec![table(0x2000, true)], vec![]);
    let retained_authority = authority_of(&retained);
    assert_eq!(retained_authority.slots.len(), 68);
    assert!(
        retained_authority
            .slots
            .iter()
            .all(|slot| !slot.semantic_authorized),
        "linkage without layout proof grants nothing"
    );
    assert!(
        retained_authority.standard_layout_evidence().is_empty(),
        "no leg grants on an unproven prefix"
    );
    let fresh_authority = authority_of(&fresh);
    assert_eq!(fresh_authority.slots.len(), 68);
    assert!(
        fresh_authority
            .slots
            .iter()
            .all(|slot| !slot.semantic_authorized),
        "proof without linkage grants nothing here (sole blocked by getter)"
    );
    assert!(
        fresh_authority.standard_layout_evidence().is_empty(),
        "no leg grants on an unlinked prefix"
    );
    let mut reversed = vec![retained];
    merge_scanned_module(&mut reversed, fresh);
    assert_eq!(reversed.len(), 1, "same module unions, not twins");
    assert_eq!(
        reversed[0].tables.len(),
        1,
        "same table at a new address unions, not rivals"
    );
    assert_eq!(reversed[0].tables[0].address, 0x2000);
    assert!(
        reversed[0].tables[0].extension_impossible,
        "a remap union honors the fresh decode's proof"
    );
    assert!(
        reversed[0].tables_scan_finished,
        "a same-table re-decode preserves the finished scan"
    );
    assert!(
        reversed[0].interfaces.iter().any(|i| i.table.is_none()),
        "the retained association unlinks on remap but stays reportable"
    );
    assert!(
        !reversed[0]
            .interfaces
            .iter()
            .any(|i| { i.table == Some(0) && i.name_class == "exact_standard" }),
        "no exact-standard linkage survives the remap without fresh proof"
    );
    let merged_authority = authority_of(&reversed[0]);
    assert_eq!(merged_authority.slots.len(), 68);
    assert!(
        merged_authority
            .slots
            .iter()
            .all(|slot| !slot.semantic_authorized),
        "retained linkage never authorizes a fresh unlinked mapping"
    );
    assert!(
        merged_authority.standard_layout_evidence().is_empty(),
        "no leg grants on the reversed union"
    );
    assert!(
        merged_authority
            .slots
            .iter()
            .all(|slot| slot.semantics == p11scope_ebpf_common::SlotSemantics::COUNT_ONLY),
        "the reversed union stays count-only"
    );
}
