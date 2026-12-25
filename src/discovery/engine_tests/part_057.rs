
#[test]
fn remap_match_yields_to_the_exact_live_match() {
    // A retained static row must not be rewritten onto a fresh address
    // when an exact live row already sits there: the fresh static
    // re-decode merges into its exact (address-equal, content-equal)
    // live sibling — live flags are observations, not identity — and the
    // older static row stays where the scan found it. Without the
    // exact-first order the merge rewrites the static row onto the live
    // address, leaving two rows at one address and shadowing the live
    // match (the address-based fallback binder refuses ambiguous
    // addresses outright).
    let key = ObjectKey {
        device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
        inode: 42,
    };
    let table = |address: u64, live_return: bool| ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: vec![ScannedEntry {
            name: "C_GetSlotList",
            object: key,
            object_path: "/opt/p.so".into(),
            file_offset: 0x100,
        }],
        null_entries: vec![],
        unpinned: vec![],
        address,
        file_offset: Some(0),
        live_return,
        manifest_supported: false,
        extension_impossible: false,
    };
    let module = |finished: bool, tables: Vec<ScannedTable>, interfaces: Vec<ScannedInterface>| {
        ScannedModule {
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
            tables_scan_finished: finished,
            tables_decode_stopped: !finished,
            decoder_abi: None,
            exports: vec![],
            tables,
            interfaces,
        }
    };
    // Retained static A, then a live observation B of the same content
    // at another address: the live row twins, as observations always do.
    let mut merged = vec![module(true, vec![table(0x1000, false)], vec![])];
    merge_scanned_module(
        &mut merged,
        module(false, vec![table(0x2000, true)], vec![]),
    );
    assert_eq!(merged[0].tables.len(), 2, "the live row twins");
    // A fresh static re-decode at the live address merges into its exact
    // live sibling — it must not rewrite the older static row onto it.
    merge_scanned_module(
        &mut merged,
        module(
            true,
            vec![table(0x2000, false)],
            vec![ScannedInterface {
                index: 0,
                name_class: "exact_standard",
                name_lossy: None,
                name_private: None,
                flags: 0,
                table: Some(0),
            }],
        ),
    );
    assert_eq!(
        merged[0]
            .tables
            .iter()
            .map(|table| (table.address, table.live_return))
            .collect::<Vec<_>>(),
        [(0x1000, false), (0x2000, true)],
        "the static row stays put while the fresh decode joins its exact live match"
    );
    assert_eq!(merged[0].interfaces.len(), 1);
    assert_eq!(
        merged[0].interfaces[0].table,
        Some(1),
        "the fresh interface follows the exact live match, not the static row"
    );
    assert!(
        merged[0].tables_scan_finished,
        "an exact-match union preserves the finished scan"
    );
}

#[test]
fn same_table_redecode_refuses_version_walk_and_hole_mismatches() {
    // The remap union is keyed on the full normalized record: version,
    // walk, decoded entries, NULL holes and moved-aside records must all
    // agree — anything less is a rival (torn read, changed file, or a
    // genuinely different table), never a silent union. Live rows never
    // take the address-insensitive match in either direction: a live
    // observation twins with a static row at another address.
    let key = ObjectKey {
        device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
        inode: 42,
    };
    let entry = ScannedEntry {
        name: "C_GetSlotList",
        object: key,
        object_path: "/opt/p.so".into(),
        file_offset: 0x100,
    };
    let table = || ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: vec![entry.clone()],
        null_entries: vec![],
        unpinned: vec![],
        address: 0x1000,
        file_offset: Some(0),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let module = |table: ScannedTable| ScannedModule {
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
        tables: vec![table],
        interfaces: vec![],
    };
    let rival = |mutate: &dyn Fn(&mut ScannedTable)| {
        let mut merged = vec![module(table())];
        let mut incoming = table();
        incoming.address = 0x2000;
        mutate(&mut incoming);
        merge_scanned_module(&mut merged, module(incoming));
        merged
    };
    let version: &dyn Fn(&mut ScannedTable) = &|incoming| incoming.version = (3, 0);
    let merged = rival(version);
    assert_eq!(
        merged[0].tables.len(),
        2,
        "a version mismatch stays rival twins"
    );
    assert!(
        !merged[0].tables_scan_finished,
        "a version rival still re-opens finished-ness"
    );
    let walk: &dyn Fn(&mut ScannedTable) = &|incoming| incoming.walk = "known_prefix";
    let merged = rival(walk);
    assert_eq!(
        merged[0].tables.len(),
        2,
        "a walk mismatch stays rival twins"
    );
    assert!(
        !merged[0].tables_scan_finished,
        "a walk rival still re-opens finished-ness"
    );
    let holes: &dyn Fn(&mut ScannedTable) =
        &|incoming| incoming.null_entries = vec!["C_GetTokenInfo"];
    let merged = rival(holes);
    assert_eq!(
        merged[0].tables.len(),
        2,
        "a NULL-hole mismatch stays rival twins"
    );
    assert!(
        !merged[0].tables_scan_finished,
        "a hole rival still re-opens finished-ness"
    );
    let moved_aside: &dyn Fn(&mut ScannedTable) = &|incoming| {
        incoming.unpinned = vec![Skipped {
            subject: "C_GetSlotList".into(),
            reason: "moved aside".into(),
        }]
    };
    let merged = rival(moved_aside);
    assert_eq!(
        merged[0].tables.len(),
        2,
        "a moved-aside mismatch stays rival twins"
    );
    assert!(
        !merged[0].tables_scan_finished,
        "a moved-aside rival still re-opens finished-ness"
    );
    // Live rows never take the address-insensitive match, in either
    // direction: both shapes twin.
    let mut merged = vec![module({
        let mut retained = table();
        retained.live_return = true;
        retained
    })];
    let mut incoming = table();
    incoming.address = 0x2000;
    merge_scanned_module(&mut merged, module(incoming));
    assert_eq!(
        merged[0].tables.len(),
        2,
        "a live retained row never takes a static re-decode"
    );
    let mut merged = vec![module(table())];
    let mut incoming = table();
    incoming.address = 0x2000;
    incoming.live_return = true;
    merge_scanned_module(&mut merged, module(incoming));
    assert_eq!(
        merged[0].tables.len(),
        2,
        "a live incoming row never merges into a static row elsewhere"
    );
}

#[test]
fn incomplete_rescan_preserves_highest_load_count() {
    // The count analog of the boolean union above: a retained 3
    // survives an incoming 1 (a partial pass is not fresh evidence
    // of fewer loads), and an incoming 3 lands on a retained 1
    // (a newly detected third load is not lost). Clearing happens
    // only by complete-scan replacement, never by union.
    let module = |same_file_loads| ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: same_file_loads >= 2,
        same_file_loads,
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
        (1u32, 1u32, 1u32),
        (2, 1, 2),
        (1, 2, 2),
        (2, 3, 3),
        (3, 2, 3),
        (3, 3, 3),
    ] {
        let mut merged = vec![module(retained)];
        merge_scanned_module(&mut merged, module(incoming));
        assert_eq!(merged.len(), 1, "same module unions, not twins");
        assert_eq!(
            merged[0].same_file_loads, expected,
            "retained={retained} incoming={incoming}"
        );
    }
}

/// Actual file-backed tables keep the fresh read and every carried word honest.
/// Addresses of two planted export tables (69 words each) inside a small
/// owned provider, dlopen'd once for the process. Historically statics in
/// this test binary — but lowering a record pins the table's own object,
/// and instrumented builds exceed the object limit, so the tables live in
/// a small mapped object instead. Slot 1 of each table points at the
/// fixture's own target; every other slot is a NULL hole.
fn self_export_table_address(index: usize) -> u64 {
    use std::sync::OnceLock;
    struct Planted {
        base: u64,
    }
    // SAFETY: initialized once, never mutated, never unmapped: the handle
    // stays open and the directory stays kept for the process lifetime,
    // like the statics this replaces.
    unsafe impl Send for Planted {}
    unsafe impl Sync for Planted {}
    static PLANTED: OnceLock<Planted> = OnceLock::new();
    let planted = PLANTED.get_or_init(|| {
        use std::os::unix::ffi::OsStrExt as _;

        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("self-export-plant.c");
        let path = dir.path().join("self-export-plant.so");
        std::fs::write(
            &source,
            "unsigned long p11scope_self_export_tables[2][69] = {{1}, {1}};\n\
             unsigned long p11scope_self_export_target(void) { return 0; }\n",
        )
        .unwrap();
        assert!(
            std::process::Command::new("gcc")
                .args(["-shared", "-fPIC", "-o"])
                .arg(&path)
                .arg(&source)
                .status()
                .unwrap()
                .success(),
            "the planted export fixture must compile"
        );
        let cpath = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: an owned file just written by this test; RTLD_LOCAL keeps
        // its symbols out of every other test in this process.
        let handle = unsafe { libc::dlopen(cpath.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        assert!(!handle.is_null(), "the planted export fixture must load");
        let symbol = |name: &str| {
            let name = std::ffi::CString::new(name).unwrap();
            // SAFETY: the arrays and target above; the handle stays open for
            // the process lifetime, and initialization runs once.
            (unsafe { libc::dlsym(handle, name.as_ptr()) }) as *mut u64
        };
        let tables = symbol("p11scope_self_export_tables");
        let target = symbol("p11scope_self_export_target");
        assert!(
            !tables.is_null() && !target.is_null(),
            "the planted records must resolve"
        );
        let words = unsafe { std::slice::from_raw_parts_mut(tables, 2 * 69) };
        words.fill(0);
        for table in words.as_chunks_mut::<69>().0 {
            table[0] = 0x2802;
            table[1] = target as u64;
        }
        let _ = dir.keep();
        Planted {
            base: tables as u64,
        }
    });
    planted.base + index as u64 * 69 * 8
}

fn self_export_fixture(id: ProcessViewId) -> (ProcessView, Vec<MapEntry>, DiscoveryRecord) {
    let pid = std::process::id();
    let address = self_export_table_address(0);
    let view = ProcessView::open(id, pid).unwrap();
    let maps = scopekit_procfs::maps_read::read_maps_file("/proc/self/maps").unwrap();
    let index = MapIndex::new(&maps).unwrap();
    assert!(
        matches!(index.resolve(address), Resolved::File { inode, permissions, .. }
        if inode != 0 && permissions[0] == b'r')
    );
    let record = compatibility_publication_record(address, 0x2802, 68);
    (view, maps, record)
}

/// Task 11 fix round 3 (shadow finding 5): live admission is stop-aware.
/// A structurally valid record used to lower whole through a capture that
/// had already stopped — `admit_table`/`admit_interface` looked only at
/// their own cardinality counters, so a sticky work stop refused nothing
/// and an expired batch deadline was never polled between the snapshot and
/// the decode.
#[test]
fn a_stopped_capture_refuses_a_valid_live_export_record() {
    let (view, maps, record) = self_export_fixture(ProcessViewId::for_test(42));
    let hooks = HookRegistry::builtin();
    let index = MapIndex::new(&maps).expect("a kernel-ordered self snapshot");

    // An expired batch deadline, nothing sticky yet: only an admission
    // clock poll can catch it.
    let mut budget = CaptureWorkBudget::default();
    budget.set_deadline(Some(0));
    assert_eq!(
        lower_export_record(&view, &index, &hooks, &record, &mut budget).unwrap_err(),
        SCAN_DEADLINE_REASON
    );

    // A sticky work stop left by any other consumer of the one budget.
    let mut budget = CaptureWorkBudget::default();
    assert!(
        !budget.charge(u64::MAX),
        "the work ceiling refuses and sticks"
    );
    assert_eq!(
        lower_export_record(&view, &index, &hooks, &record, &mut budget).unwrap_err(),
        WORK_CEILING_REASON
    );

    // The same record still lowers when neither ceiling was reached: the
    // refusals above are the capture's stop, not the fixture's shape.
    let mut budget = CaptureWorkBudget::default();
    assert!(
        lower_export_record(&view, &index, &hooks, &record, &mut budget)
            .unwrap()
            .is_some()
    );

    // And the admission functions refuse the stop themselves, so no caller
    // of theirs can decode new work past the capture's ceiling.
    let mut budget = CaptureWorkBudget::default();
    assert!(budget.admit_table(1) && budget.admit_interface());
    assert!(!budget.charge(u64::MAX));
    assert!(!budget.admit_table(1), "a stopped capture admits no table");
    assert!(
        !budget.admit_interface(),
        "a stopped capture admits no interface"
    );
}

/// Task 11 fix round 3 (shadow-review test blocker 1): the production call
/// site. An ordinary batch carrying the valid self-export record under an
/// expired batch deadline admits no candidate and no slot, and publishes
/// the exact live loss — and the refusal lands before one byte of the
/// target's maps is read.
#[test]
fn an_expired_batch_deadline_admits_no_live_export_record() {
    let refused = {
        let (view, _maps, record) = self_export_fixture(ProcessViewId::for_test(0));
        let mut engine = Engine::empty();
        engine.view_table.ids.set_next(1);
        engine.view_table.views.push(view);
        let mut session = ScriptedSession::default();
        let mut collect = Engine::collect_discovery_records;
        let outcome = engine
            .apply_discovery_batch_with(
                &mut session,
                vec![record],
                0,
                true,
                false,
                &mut collect,
                Some(0),
            )
            .expect("a refused live snapshot is loss, never a batch error");
        assert!(!outcome.required_complete, "the batch is incomplete");
        assert!(engine.publish.plan.slots.is_empty(), "no slot is admitted");
        assert!(engine.publish.modules.is_empty(), "no candidate is admitted");
        assert!(
            engine.publish.counters.object_skips.contains(&Skipped {
                subject: "live discovery record".into(),
                reason: "a structurally valid private record failed exact live resolution".into(),
            }),
            "{:?}",
            engine.publish.counters.object_skips
        );
        assert_eq!(
            engine.budget.attempted_io_bytes(),
            0,
            "the expired deadline refuses the snapshot before a byte is read"
        );
        engine.publish.counters.object_skips.clone()
    };

    // The positive control: the same fixture through the same route with no
    // deadline is admitted, so the refusal above is the deadline's.
    let (view, _maps, record) = self_export_fixture(ProcessViewId::for_test(0));
    let mut engine = Engine::empty();
    engine.view_table.ids.set_next(1);
    engine.view_table.views.push(view);
    // This test binary is larger than the default per-object cap, which
    // would skip its own pin for an unrelated reason.
    engine.budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    let mut session = ScriptedSession::default();
    let mut collect = Engine::collect_discovery_records;
    engine
        .apply_discovery_batch_with(
            &mut session,
            vec![record],
            0,
            true,
            false,
            &mut collect,
            None,
        )
        .expect("an ordinary batch");
    assert_eq!(
        engine.publish.plan.slots.len(),
        1,
        "{:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.budget.attempted_io_bytes() > 0,
        "the snapshot was read"
    );
    assert!(
        !engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| refused.contains(skip)),
        "{:?}",
        engine.publish.counters.object_skips
    );
}

#[test]
fn engine_lowers_export_table_owner_and_prefix() {
    use p11scope_ebpf_common::{
        DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN, DISCOVERY_STATUS_READ_FAILURE,
    };

    let (view, maps, mut record) = self_export_fixture(ProcessViewId::for_test(41));
    let map_index = MapIndex::new(&maps).expect("the self maps snapshot is valid");
    let owner = map_index.containing(record.table_ptr).unwrap();
    let code = map_index.containing(record.pointers[0]).unwrap();

    let hooks = crate::discovery::hooks::HookRegistry::builtin();
    let limits = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let mut budget = CaptureWorkBudget::new(limits);
    let index = MapIndex::new(&maps).expect("a kernel-ordered self snapshot");
    let (lowered, _) = lower_export_record(&view, &index, &hooks, &record, &mut budget)
        .expect("the structurally valid record lowers")
        .expect("one usable pointer gives one table");
    assert_eq!(
        lowered.decoder_abi, None,
        "a kernel export record does not claim userspace decoder provenance"
    );
    assert_eq!(lowered.view, view.id());
    assert_eq!(lowered.key, ObjectKey::of(owner));
    assert_eq!(lowered.tables.len(), 1);
    assert_eq!(lowered.tables[0].entries.len(), 1);
    assert_eq!(lowered.tables[0].entries[0].object, ObjectKey::of(code));

    let mut interface_record = record;
    interface_record.kind = DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN;
    interface_record.symbol_id = 2;
    interface_record.table_ptr = self_export_table_address(1);
    interface_record.interface_index = 3;
    interface_record.announced_count = 4;
    interface_record.name_class = DISCOVERY_NAME_EXACT_STANDARD;
    let (interface, _) = lower_export_record(&view, &index, &hooks, &interface_record, &mut budget)
        .unwrap()
        .unwrap();
    assert_eq!(interface.decoder_abi, None);
    let mut merged = vec![lowered.clone()];
    merge_scanned_module(&mut merged, interface);
    assert_eq!(merged[0].interfaces[0].table, Some(1));

    let mut wrong_hook = record;
    wrong_hook.symbol_id = 2;
    assert!(
        lower_export_record(&view, &index, &hooks, &wrong_hook, &mut budget).is_err(),
        "the retained symbol ABI must agree with the record kind"
    );
    wrong_hook.symbol_id = u32::MAX;
    assert!(
        lower_export_record(&view, &index, &hooks, &wrong_hook, &mut budget).is_err(),
        "unknown private symbol IDs have no hook authority"
    );

    let (mut pins, skipped) =
        pin_scanned_objects(view.pid(), std::slice::from_ref(&lowered), &mut budget).unwrap();
    assert!(skipped.is_empty(), "{skipped:?}");
    let reconciled = reconcile_for_test(&[lowered], &mut pins);
    assert_eq!(
        plan::build_from_reconciled_modules(&reconciled).slots.len(),
        1
    );

    record.status_flags = DISCOVERY_STATUS_READ_FAILURE;
    record.completed_prefix = 1;
    record.usable_n = 1;
    record.pointers[1..].fill(0);
    assert!(
        lower_export_record(&view, &index, &hooks, &record, &mut budget)
            .expect("the completed raw prefix is structurally valid")
            .is_some(),
        "an unavailable tail does not erase the completed word"
    );

    record.status_flags = 0;
    record.usable_n = 1;
    record.table_ptr = maps
        .iter()
        .find(|mapping| mapping.inode == 0 && mapping.permissions[0] == b'r')
        .expect("this process has an anonymous readable mapping")
        .start;
    assert!(
        lower_export_record(&view, &index, &hooks, &record, &mut budget)
            .expect("an anonymous table owner is a count-only outcome")
            .is_none(),
        "an anonymous mapping cannot own a live table"
    );
}

#[test]
fn post_session_rebuild_preserves_canonical_ids() {
    let (modules, canonical) = pinned_owned_fixture();
    let original = canonical
        .id_for_scanned(&modules[0], modules[0].key, &modules[0].path)
        .unwrap();
    let (_, incoming) = pinned_owned_fixture();
    let mut engine = Engine::empty();
    engine.publish.pinned = canonical;
    let mut candidate_pins = engine.publish.pinned.clone();
    let skipped = candidate_pins.absorb(incoming);
    assert!(skipped.is_empty(), "{skipped:?}");
    let candidate = engine
        .live_candidate(candidate_pins, modules.clone(), skipped)
        .unwrap();
    assert_eq!(
        candidate
            .pinned
            .id_for_scanned(&modules[0], modules[0].key, &modules[0].path)
            .unwrap(),
        original,
        "an exact post-session observation reuses the canonical object ID"
    );
    assert_eq!(
        engine.publish.pinned.pinned().count(),
        candidate.pinned.pinned().count()
    );

    let mut preserved = engine.publish.pinned.clone();
    assert!(
        preserved
            .replace_view_pins_proven(
                modules[0].view,
                PinnedObjects::empty(),
                &[original],
                RetirementProof::IdentityChanged
            )
            .is_empty()
    );
    assert_eq!(
        preserved.id_for_scanned(&modules[0], modules[0].key, &modules[0].path),
        Some(original),
        "an active loader context can retain its exact pin across a view rescan"
    );
}

#[test]
fn manifest_pins_are_not_rehashed_by_event() {
    use std::io::{Read as _, Seek as _, SeekFrom};
    use std::os::fd::AsRawFd as _;

    // A small owned fixture, not the test binary: instrumented builds
    // exceed the object limit and refuse every pin.
    let object = crate::discovery::identity::test_fixture::small_owned_object();
    let pins = pin_as_manifest_object(object.to_str().unwrap());
    let id = pins.pinned().next().unwrap().id;
    let file = pins
        .file_for(id)
        .expect("the manifest pin retains its opened file");
    let before = file.metadata().unwrap().ino();
    let mut borrowed = &*file;
    borrowed.seek(SeekFrom::Start(0)).unwrap();
    let mut magic = [0; 4];
    borrowed.read_exact(&mut magic).unwrap();
    assert_eq!(&magic, b"\x7fELF");
    assert_eq!(file.metadata().unwrap().ino(), before);
    let retained_fd = file.as_raw_fd();
    assert!(pins.check_unchanged().unwrap());

    let mut engine = Engine::empty();
    engine.publish.pinned = pins;
    let candidate = engine
        .live_candidate(engine.publish.pinned.clone(), Vec::new(), Vec::new())
        .unwrap();
    assert_eq!(
        candidate.pinned.file_for(id).unwrap().as_raw_fd(),
        retained_fd,
        "an event candidate shares the retained manifest descriptor"
    );
}

#[test]
fn scope_refresh_uses_engine_owned_scope_and_monotonic_view_ids() {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Pid(std::process::id());
    let first = engine.allocate_view_id().unwrap();
    let second = engine.allocate_view_id().unwrap();
    assert_eq!((first, second), (ProcessViewId::for_test(0), ProcessViewId::for_test(1)));
    assert_eq!(scope_pids(&engine.inputs.scope).0, vec![std::process::id()]);

    engine.view_table.ids.set_next(MAX_SCAN_PIDS as u32);
    assert!(engine.allocate_view_id().is_err());
    assert_eq!(engine.view_table.ids.next(), MAX_SCAN_PIDS as u32);
}

#[test]
fn retired_view_ids_are_reused_for_new_generations() {
    let mut engine = Engine::empty();
    engine.view_table.ids.set_next(MAX_SCAN_PIDS as u32);
    assert!(engine.allocate_view_id().is_err());
    engine.release_view_id(ProcessViewId::for_test(7));
    let reused = engine.allocate_view_id().unwrap();
    assert_eq!(reused, ProcessViewId::for_test(7));
    assert!(engine.allocate_view_id().is_err());
}

/// ABC-T3 hardening: a double release is a silent no-op — the retired pool
/// holds the ID once, so the next admissions reuse it exactly once and the
/// ID sequence stays consistent after.
#[test]
fn release_view_id_double_release_is_a_silent_noop() {
    let mut engine = Engine::empty();
    let first = engine.allocate_view_id().unwrap();
    let second = engine.allocate_view_id().unwrap();
    assert_eq!((first, second), (ProcessViewId::for_test(0), ProcessViewId::for_test(1)));
    engine.release_view_id(first);
    engine.release_view_id(first);
    assert_eq!(
        engine.allocate_view_id().unwrap(),
        first,
        "the released ID is reused exactly once"
    );
    assert_eq!(
        engine.allocate_view_id().unwrap(),
        ProcessViewId::for_test(2),
        "no duplicate retired entry mints the ID to a second live view"
    );
}

/// ABC-T3 coverage: removal-to-reuse end to end. Two views are admitted
/// through the real ID lifecycle, one is released via `release_view_id`,
/// and the next admission reuses the exact released ID value — not just a
/// count, the value itself.
#[test]
fn released_view_ids_are_reused_end_to_end() {
    let mut engine = Engine::empty();
    let first = engine.allocate_view_id().unwrap();
    engine.retain_view_id(first).unwrap();
    engine
        .view_table.views
        .push(ProcessView::open(first, std::process::id()).unwrap());
    let second = engine.allocate_view_id().unwrap();
    engine.retain_view_id(second).unwrap();
    engine
        .view_table.views
        .push(ProcessView::open(second, std::process::id()).unwrap());
    assert_eq!((first, second), (ProcessViewId::for_test(0), ProcessViewId::for_test(1)));

    engine.release_view_id(first);
    engine.view_table.views.retain(|view| view.id() != first);

    let reused = engine.allocate_view_id().unwrap();
    assert_eq!(reused, first);
}

/// Task 5 (ABC carry-forward), initial pass. Members that ended before
/// capture start are each allocated a view ID whose open then fails; the
/// ID was dropped without release — one burn per dead member, so a
/// churning cgroup could still exhaust the pool. The drop returns the ID
/// to the retired pool: minted == admitted + retired balances, and the
/// next allocation reuses a released value.
#[test]
fn capture_start_releases_view_ids_for_members_that_ended_before_scan() {
    let pids: Vec<_> = (0..3)
        .map(|_| {
            let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

            let pid = child.pid();
            child.close();
            pid
        })
        .collect();
    let dir = tempfile::tempdir().expect("a scope directory");
    let listing: String = pids.iter().map(|pid| format!("{pid}\n")).collect();
    std::fs::write(dir.path().join("cgroup.procs"), listing).expect("a cgroup.procs");
    let args = CaptureArgs {
        track_short_lived: false,
        verbose: false,
        quiet: false,
        kind: crate::cli::Kind::Profile,
        modules: vec![],
        exclude_modules: vec![],
        manifests: vec![],
        prearm_modules: vec![],
        module_only: vec![],
        forwarding_modules: Vec::new(),
        hooks: HookRegistry::builtin(),
        scope: crate::cli::ScopeArg::Cgroup(dir.path().to_path_buf()),
        metrics: false,
        counter_mode: None,
        select_endpoint: None,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        ring_bytes: None,
        drain_interval: None,
        max_scan_pids: None,
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: BackendSelection::default(),
        count_internal_calls: false,
    };
    let scope = crate::scope::cgroup(dir.path()).expect("open scope directory");

    let mut engine = Engine::discover(&args, &scope, None).expect("an empty cgroup still captures");

    assert!(
        engine.view_table.views.is_empty(),
        "no ended member is admitted: {:?}",
        engine
            .view_table.views
            .iter()
            .map(ProcessView::pid)
            .collect::<Vec<_>>()
    );
    // Pop-before-mint reuses the released ID within the pass, so three
    // ended members burn exactly one mint between them.
    assert_eq!(
        engine.view_table.ids.retired(),
        vec![0],
        "each allocated-but-never-admitted ID returns to the pool"
    );
    assert_eq!(
        engine.view_table.ids.next(), 1,
        "ended members do not advance the mint counter past the recycled ID"
    );
    assert_eq!(
        engine.view_table.ids.next() as usize,
        engine.view_table.views.len() + engine.view_table.ids.retired().len(),
        "minted IDs balance: admitted + retired"
    );
    assert_eq!(
        engine.allocate_view_id().unwrap(),
        ProcessViewId::for_test(0),
        "the next allocation reuses the released ID"
    );
}
