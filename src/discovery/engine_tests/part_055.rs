
#[test]
fn attached_context_is_processed_and_removed_before_same_view_rearm() {
    use scopekit_elf::SymbolFact;
    use scopekit_procfs::maps::Device;

    let mapping = MapEntry {
        start: 0x4000,
        end: 0x5000,
        file_offset: 0x2000,
        permissions: *b"r-xp",
        device: Device { major: 8, minor: 1 },
        inode: 7,
        raw_path: Some(b"/lib/ld.so".to_vec()),
    };
    let mut registry = LoaderRegistry::default();
    let prepared = registry
        .preflight(LoaderContextSpec {
            view: ProcessViewId::for_test(3),
            loader: PinnedObjectId(9),
            mapping: Some(mapping.clone()),
            hook: SymbolFact {
                virtual_address: 0x2100,
                file_offset: 0x2100,
            },
            state_address: None,
        })
        .unwrap();
    let context = registry.prepare(prepared).unwrap();
    registry.mark_attached(context).unwrap();
    let mut queued: DiscoveryRecord = unsafe { std::mem::zeroed() };
    queued.kind = DISCOVERY_KIND_LOADER;
    queued.case_id = (context.get() - 1) as u8;
    queued.table_ptr = 0x4100;
    queued.hook_ts_ns = 10;
    let order = std::cell::RefCell::new(Vec::new());

    order.borrow_mut().push("detach");
    let drained = begin_attached_retirement_with(&mut registry, context, || {
        order.borrow_mut().push("drain");
        Ok((
            vec![queued],
            CounterSnapshot {
                loader_hits: 1,
                ..CounterSnapshot::default()
            },
        ))
    })
    .unwrap();
    let (drained, post_drain_snapshot) = drained.unwrap();
    let mut authority = CounterSnapshot::default();
    assert!(authority.replace_with(post_drain_snapshot));

    assert_eq!(*order.borrow(), ["detach", "drain"]);
    assert_eq!(drained.len(), 1);
    assert_eq!(drained[0].case_id, queued.case_id);
    assert_eq!(drained[0].hook_ts_ns, queued.hook_ts_ns);
    assert_eq!(
        authority.loader_hits, 1,
        "the owned hit has fresh authority"
    );
    let ordinary = QueuedDiscoveryRecord {
        record: queued,
        terminal_owner: None,
        terminal_exports: Vec::new(),
    };
    assert!(
        validate_loader_record_context(
            &mut registry,
            ordinary.terminal_owner,
            &ordinary.record,
            ProcessViewId::for_test(3),
            PinnedObjectId(9),
            &mapping,
        )
        .is_err(),
        "ordinary dispatch cannot revive a tombstone"
    );
    let wrong_owner = Some(LoaderContextId::from_case_id(
        queued.case_id.wrapping_add(1),
    ));
    assert!(
        validate_loader_record_context(
            &mut registry,
            wrong_owner,
            &queued,
            ProcessViewId::for_test(3),
            PinnedObjectId(9),
            &mapping,
        )
        .is_err(),
        "another drain's tag cannot authorize this tombstone"
    );
    let failures = registry.context_failures();
    let terminal = QueuedDiscoveryRecord {
        record: queued,
        terminal_owner: Some(context),
        terminal_exports: Vec::new(),
    };
    validate_loader_record_context(
        &mut registry,
        terminal.terminal_owner,
        &terminal.record,
        ProcessViewId::for_test(3),
        PinnedObjectId(9),
        &mapping,
    )
    .expect("the exact owned terminal drain can resolve its live tombstone");
    assert_eq!(
        registry.context_failures(),
        failures,
        "the tagged terminal hit adds no context failure"
    );
    order.borrow_mut().push("process");
    let mut engine = Engine::empty();
    engine.loader_registry = registry;
    engine.loader_registry.remove(context).unwrap();
    order.borrow_mut().push("remove");
    assert!(
        engine
            .loader_registry
            .ids_for_view(ProcessViewId::for_test(3))
            .is_empty(),
        "the tombstone cannot block same-view replacement arming"
    );
    let prepared = engine
        .loader_registry
        .preflight(LoaderContextSpec {
            view: ProcessViewId::for_test(3),
            loader: PinnedObjectId(9),
            mapping: Some(mapping),
            hook: SymbolFact {
                virtual_address: 0x2100,
                file_offset: 0x2100,
            },
            state_address: None,
        })
        .unwrap();
    let replacement = engine.loader_registry.prepare(prepared).unwrap();
    order.borrow_mut().push("arm");
    assert_ne!(replacement, context, "context IDs are never reused");
    assert_eq!(
        *order.borrow(),
        ["detach", "drain", "process", "remove", "arm"]
    );
}

#[test]
fn serial_terminal_drain_never_claims_another_attached_context() {
    use scopekit_elf::SymbolFact;
    use scopekit_procfs::maps::Device;

    let mapping = MapEntry {
        start: 0x4000,
        end: 0x5000,
        file_offset: 0x2000,
        permissions: *b"r-xp",
        device: Device { major: 8, minor: 1 },
        inode: 7,
        raw_path: Some(b"/lib/ld.so".to_vec()),
    };
    let mut registry = LoaderRegistry::default();
    let mut prepare = |view, loader| {
        let prepared = registry
            .preflight(LoaderContextSpec {
                view,
                loader,
                mapping: Some(mapping.clone()),
                hook: SymbolFact {
                    virtual_address: 0x2100,
                    file_offset: 0x2100,
                },
                state_address: None,
            })
            .unwrap();
        let context = registry.prepare(prepared).unwrap();
        registry.mark_attached(context).unwrap();
        context
    };
    let first = prepare(ProcessViewId::for_test(3), PinnedObjectId(9));
    let second = prepare(ProcessViewId::for_test(4), PinnedObjectId(10));

    registry.tombstone(first).unwrap();
    let mut second_hit: DiscoveryRecord = unsafe { std::mem::zeroed() };
    second_hit.kind = DISCOVERY_KIND_LOADER;
    second_hit.case_id = (second.get() - 1) as u8;
    second_hit.table_ptr = 0x4100;
    second_hit.hook_ts_ns = 10;
    let queued = tagged_by_authority(first, &[], second_hit);
    assert_eq!(
        queued.terminal_owner, None,
        "A's global drain cannot grant terminal authority to B's record"
    );
    let failures = registry.context_failures();
    validate_loader_record_context(
        &mut registry,
        queued.terminal_owner,
        &queued.record,
        ProcessViewId::for_test(4),
        PinnedObjectId(10),
        &mapping,
    )
    .expect("B remains Attached while A's drained batch is dispatched");
    assert_eq!(registry.context_failures(), failures);
    registry.remove(first).unwrap();

    registry.tombstone(second).unwrap();
    let queued = tagged_by_authority(second, &[], second_hit);
    assert_eq!(queued.terminal_owner, Some(second));
    validate_loader_record_context(
        &mut registry,
        queued.terminal_owner,
        &queued.record,
        ProcessViewId::for_test(4),
        PinnedObjectId(10),
        &mapping,
    )
    .expect("B receives terminal authority only from B's own drain");
    registry.remove(second).unwrap();
    assert!(registry.ids_for_view(ProcessViewId::for_test(3)).is_empty());
    assert!(registry.ids_for_view(ProcessViewId::for_test(4)).is_empty());
}

#[test]
fn refresh_preserves_a_loader_arm_plan_change() {
    let mut attempted = Vec::new();
    let changed = arm_refreshed_views_with(&[4, 7], |position| {
        attempted.push(position);
        Ok(position == 7)
    })
    .unwrap();

    assert_eq!(attempted, [4, 7]);
    assert!(changed, "refresh must report a loader-arm plan mutation");
}

#[test]
fn refresh_continues_second_view_after_first_loader_arm_error() {
    let mut attempted = Vec::new();
    let mut partial = 0;
    let changed = arm_refreshed_views_with(&[0, 1], |position| {
        attempted.push(position);
        let result = if position == 0 {
            Err(LoaderArmFailure::ordinary(anyhow!(
                "ordinary per-view map failure"
            )))
        } else {
            Ok(false)
        };
        match loader_arm_outcome(true, result, attribution::global_ledger()) {
            LoaderArmOutcome::OrdinaryFailure(_) => {
                partial += 1;
                Ok(false)
            }
            LoaderArmOutcome::Changed(changed) => Ok(changed),
            _ => unreachable!(),
        }
    })
    .unwrap();

    assert_eq!(attempted, [0, 1]);
    assert_eq!(partial, 1);
    assert!(!changed);
    assert!(
        matches!(
            loader_arm_outcome(
                true,
                Err(LoaderArmFailure::invariant(anyhow!(
                    "registry state transition failed"
                ))),
                attribution::global_ledger()
            ),
            LoaderArmOutcome::Invariant(_)
        ),
        "a true loader-arm invariant remains capture-fatal"
    );

    for changed in [false, true] {
        assert!(
            matches!(
                loader_arm_outcome(false, Ok(changed), attribution::global_ledger()),
                LoaderArmOutcome::GenerationLost {
                    changed: retained,
                    failure: None,
                } if retained == changed
            ),
            "a successful or early-return arm must enter cleanup and retain its change bit"
        );
    }
}

#[test]
fn merge_scanned_modules_retains_names_and_exact_decoder_provenance() {
    let module = |name_lossy, decoder_abi| ScannedModule {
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
        decoder_abi,
        exports: vec![],
        tables: vec![ScannedTable {
            version: (3, 0),
            walk: "full",
            entries: vec![],
            null_entries: vec![],
            unpinned: vec![],
            address: 0x1000,
            file_offset: Some(0),
            live_return: false,
            manifest_supported: false,
            extension_impossible: false,
        }],
        interfaces: vec![ScannedInterface {
            index: 0,
            name_class: "exact_standard",
            name_lossy,
            name_private: Some(b"PKCS 11".to_vec()),
            flags: 7,
            table: Some(0),
        }],
    };

    let mut merged = vec![module(Some("PKCS 11".into()), Some(ElfAbi::Ilp32))];
    merge_scanned_module(&mut merged, module(None, None));

    assert_eq!(merged[0].interfaces.len(), 1);
    assert_eq!(merged[0].decoder_abi, Some(ElfAbi::Ilp32));
    assert_eq!(
        merged[0].interfaces[0].name_lossy.as_deref(),
        Some("PKCS 11")
    );

    let mut mapping_first = vec![module(None, None)];
    merge_scanned_module(&mut mapping_first, module(None, Some(ElfAbi::Ilp32)));
    assert_eq!(mapping_first[0].decoder_abi, Some(ElfAbi::Ilp32));

    merge_scanned_module(&mut mapping_first, module(None, Some(ElfAbi::Lp64)));
    assert_eq!(
        mapping_first.len(),
        2,
        "conflicting exact decoder provenance is never merged away"
    );
}

#[test]
fn live_union_preserves_finished_scan_without_new_static_table() {
    // A live C_GetFunctionList return unioned into a finished
    // single-table scan module must not reopen finished-ness: the
    // observation confirms rather than expands the scan surface, so
    // the static table keeps its sole-complete grant instead of
    // churning the capture through a detach+reattach static episode.
    // A genuinely new static table still re-opens finished-ness.
    let table = |address: u64, file_offset: Option<u64>, live_return: bool| ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: vec![],
        null_entries: vec![],
        unpinned: vec![],
        address,
        file_offset,
        live_return,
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
    let mut confirmed = vec![module(true, vec![table(0x1000, Some(0), false)])];
    merge_scanned_module(
        &mut confirmed,
        module(false, vec![table(0x7f00_0000, Some(0), true)]),
    );
    assert_eq!(confirmed.len(), 1);
    assert_eq!(confirmed[0].tables.len(), 2);
    assert!(
        confirmed[0].tables_scan_finished,
        "a pure-live union preserves the finished scan"
    );
    // A genuinely new static table (a new file offset here — a same-key
    // re-decode at a new address unions instead) still re-opens
    // finished-ness.
    let mut reopened = vec![module(true, vec![table(0x1000, Some(0), false)])];
    merge_scanned_module(
        &mut reopened,
        module(true, vec![table(0x2000, Some(0x500), false)]),
    );
    assert_eq!(reopened[0].tables.len(), 2);
    assert!(
        !reopened[0].tables_scan_finished,
        "a new static table still re-opens finished-ness"
    );
}

#[test]
fn merge_scanned_module_caps_tables_per_module_with_counted_overflow() {
    // A run-long union cannot grow one module's tables without bound:
    // past MAX_MERGED_TABLES_PER_MODULE, fresh tables drop and count
    // instead of appending, and interfaces that pointed at a dropped
    // table keep their row with no table link.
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
        interfaces,
    };
    let interface = |table: Option<usize>| ScannedInterface {
        index: 0,
        name_class: "exact_standard",
        name_lossy: None,
        name_private: None,
        flags: 0,
        table,
    };
    let cap = MAX_MERGED_TABLES_PER_MODULE as u64;
    // A fresh module past the cap truncates on entry and counts the
    // dropped tables; the interface to a dropped table detaches.
    let mut entered = Vec::new();
    let overflow = merge_scanned_module(
        &mut entered,
        module(
            (0..cap + 3).map(table).collect(),
            vec![
                interface(Some(0)),
                interface(Some(MAX_MERGED_TABLES_PER_MODULE)),
            ],
        ),
    );
    assert_eq!(overflow.dropped, 3);
    assert_eq!(overflow.live_dropped, 0);
    assert_eq!(entered.len(), 1);
    assert_eq!(entered[0].tables.len(), MAX_MERGED_TABLES_PER_MODULE);
    assert_eq!(entered[0].interfaces.len(), 2);
    assert_eq!(entered[0].interfaces[0].table, Some(0));
    assert_eq!(entered[0].interfaces[1].table, None);
    assert!(
        !entered[0].tables_scan_finished,
        "a truncating skip clears the finished claim"
    );
    // A union past the cap drops and counts the fresh tables without
    // growing, and re-opens finished-ness like any new static table.
    let mut merged = vec![module((0..cap).map(table).collect(), vec![])];
    let overflow = merge_scanned_module(
        &mut merged,
        module(vec![table(10_000), table(10_001)], vec![]),
    );
    assert_eq!(overflow.dropped, 2);
    assert_eq!(overflow.live_dropped, 0);
    assert_eq!(merged.len(), 1);
    assert_eq!(merged[0].tables.len(), MAX_MERGED_TABLES_PER_MODULE);
    assert!(
        !merged[0].tables_scan_finished,
        "a dropped static table re-opens finished-ness"
    );
    // Identical tables re-merge free: nothing appends, nothing drops.
    let overflow = merge_scanned_module(&mut merged, module((0..cap).map(table).collect(), vec![]));
    assert_eq!(overflow.dropped, 0);
    assert_eq!(overflow.live_dropped, 0);
    assert_eq!(merged[0].tables.len(), MAX_MERGED_TABLES_PER_MODULE);
    // Under the cap nothing changes: fresh tables still append free.
    let mut small = vec![module(vec![table(0)], vec![])];
    let overflow = merge_scanned_module(&mut small, module(vec![table(1)], vec![]));
    assert_eq!(overflow.dropped, 0);
    assert_eq!(overflow.live_dropped, 0);
    assert_eq!(small[0].tables.len(), 2);
}

/// Merging an attempted module with an unattempted twin keeps the
/// attempt: a union never drops either side's positive verdict.
#[test]
fn merge_scanned_module_unions_the_decode_attempt() {
    let module = |attempted: bool| ScannedModule {
        table_decode_attempted: attempted,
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
        tables: vec![],
        interfaces: vec![],
    };
    let mut merged = vec![module(false)];
    merge_scanned_module(&mut merged, module(true));
    assert_eq!(merged.len(), 1);
    assert!(
        merged[0].table_decode_attempted,
        "the union keeps an incoming attempt"
    );
    let mut merged = vec![module(true)];
    merge_scanned_module(&mut merged, module(false));
    assert_eq!(merged.len(), 1);
    assert!(
        merged[0].table_decode_attempted,
        "the union keeps a retained attempt"
    );
}

/// The decode stop verdict ORs: a stop on either side withholds. A
/// stopped scan's exclusion survives a union with a clean scan either
/// way around, two clean scans stay unstopped, and two stopped scans
/// stay stopped.
#[test]
fn merge_scanned_module_ors_the_decode_stopped() {
    let module = |stopped: bool| ScannedModule {
        table_decode_attempted: true,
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
        tables_decode_stopped: stopped,
        decoder_abi: None,
        exports: vec![],
        tables: vec![],
        interfaces: vec![],
    };
    for (existing, incoming, expected) in [
        (true, false, true),
        (false, true, true),
        (false, false, false),
        (true, true, true),
    ] {
        let mut merged = vec![module(existing)];
        merge_scanned_module(&mut merged, module(incoming));
        assert_eq!(merged.len(), 1);
        assert_eq!(
            merged[0].tables_decode_stopped, expected,
            "existing {existing} union incoming {incoming}"
        );
    }
}

/// A clean decode merged with an unattempted shell stays unstopped: a
/// shell that never attempted a decode carries no stop verdict, so the
/// union stays clear either way around — and a stopped decode merged
/// with a shell stays stopped. An AND merge clears the stopped side.
#[test]
fn merge_with_an_unattempted_shell_keeps_the_decode_verdict() {
    let module = |attempted: bool, stopped: bool| ScannedModule {
        table_decode_attempted: attempted,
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
        tables_scan_finished: attempted,
        tables_decode_stopped: stopped,
        decoder_abi: None,
        exports: vec!["C_GetFunctionList".to_string()],
        tables: vec![],
        interfaces: vec![],
    };
    for (existing, incoming, expected) in [
        ((true, false), (false, false), false),
        ((false, false), (true, false), false),
        ((true, true), (false, false), true),
        ((false, false), (true, true), true),
    ] {
        let mut merged = vec![module(existing.0, existing.1)];
        merge_scanned_module(&mut merged, module(incoming.0, incoming.1));
        assert_eq!(merged.len(), 1);
        assert!(
            merged[0].table_decode_attempted,
            "existing {existing:?} union incoming {incoming:?}: the union keeps the clean attempt"
        );
        assert_eq!(
            merged[0].tables_decode_stopped, expected,
            "existing {existing:?} union incoming {incoming:?}: an unattempted shell carries no stop verdict"
        );
    }
}

#[test]
fn merge_scanned_module_keeps_live_tables_past_the_merge_cap() {
    // A live-returned table is proof — an observed export return — not a
    // heuristic guess: the per-module cap bounds speculative tables, and
    // a proven table survives it on both admission paths. Regression: the
    // proxy's live table (1 live + 67 lookalikes) dropped past the cap
    // and the run counted 0/N proxy-layer calls.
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
        interfaces,
    };
    let interface = |table: Option<usize>| ScannedInterface {
        index: 0,
        name_class: "exact_standard",
        name_lossy: None,
        name_private: None,
        flags: 0,
        table,
    };
    let cap = MAX_MERGED_TABLES_PER_MODULE;
    // Site 1: fresh entry with the live table last (the proxy shape: 67
    // heuristics, then the observed table). The proven table sorts first
    // and survives; heuristics fill the rest; the tail drops counted.
    let mut tables: Vec<ScannedTable> = (0..cap as u64 + 3).map(table).collect();
    tables.push(live_table(0));
    let mut entered = Vec::new();
    let overflow =
        merge_scanned_module(&mut entered, module(tables, vec![interface(Some(cap + 3))]));
    assert_eq!(overflow.dropped, 4);
    assert_eq!(overflow.live_dropped, 0);
    assert_eq!(entered.len(), 1);
    assert_eq!(entered[0].tables.len(), cap);
    assert!(
        entered[0].tables[0].live_return,
        "the proven table sorts first and survives entry truncation"
    );
    assert_eq!(
        entered[0].tables.iter().filter(|t| t.live_return).count(),
        1
    );
    assert!(
        entered[0].tables[1..]
            .windows(2)
            .all(|pair| pair[0].address < pair[1].address),
        "the partition is stable: surviving heuristics keep scan order"
    );
    assert_eq!(entered[0].interfaces.len(), 1);
    assert_eq!(
        entered[0].interfaces[0].table,
        Some(0),
        "the live table's interface follows it"
    );
    assert!(
        !entered[0].tables_scan_finished,
        "a truncating skip still clears the finished claim"
    );
    // Site 2: a full module (64 heuristics) admits a fresh live table:
    // proof appends past the speculative cap, nothing drops, and the
    // live-only union preserves the finished scan.
    let mut merged = vec![module((0..cap as u64).map(table).collect(), vec![])];
    assert!(merged[0].tables_scan_finished);
    let overflow = merge_scanned_module(&mut merged, module(vec![live_table(1)], vec![]));
    assert_eq!(overflow.dropped, 0);
    assert_eq!(overflow.live_dropped, 0);
    assert_eq!(merged[0].tables.len(), cap + 1);
    assert!(merged[0].tables[cap].live_return);
    assert!(
        merged[0].tables_scan_finished,
        "a live-only union preserves the finished scan"
    );
    // The cap still binds speculation: a fresh heuristic past a full
    // module drops and counts, even beside a proven table.
    let overflow = merge_scanned_module(&mut merged, module(vec![table(10_000)], vec![]));
    assert_eq!(overflow.dropped, 1);
    assert_eq!(overflow.live_dropped, 0);
    assert_eq!(merged[0].tables.len(), cap + 1);
    assert!(
        !merged[0].tables_scan_finished,
        "a dropped static table re-opens finished-ness"
    );
}

#[test]
fn merge_scanned_module_bounds_live_tables_past_the_live_allowance() {
    // Proof admits past the speculative cap, but run-long live growth
    // stays bounded too: past the live allowance (64, mirroring the
    // speculative cap) fresh live tables drop and count instead of
    // appending. A provider returning a fresh heap table per call must
    // not grow one module without limit.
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
    assert_eq!(
        (cap, live_cap),
        (64, 64),
        "the speculative cap and the live allowance mirror at 64; raise neither silently"
    );
    let mut merged = vec![module((0..cap as u64).map(table).collect())];
    let live: Vec<ScannedTable> = (0..live_cap as u64 + 6).map(live_table).collect();
    let overflow = merge_scanned_module(&mut merged, module(live));
    let live_kept = merged[0].tables.iter().filter(|t| t.live_return).count();
    assert!(
        live_kept <= live_cap,
        "unbounded live returns stay bounded: kept {live_kept} live tables past a full module"
    );
    assert_eq!(overflow.dropped, 0);
    assert_eq!(
        overflow.live_dropped, 6,
        "live overflow past the allowance drops and counts"
    );
    assert_eq!(merged[0].tables.len(), cap + live_cap);
    assert!(
        merged[0].tables_scan_finished,
        "a live-only union preserves the finished scan even when live tables drop"
    );
}
