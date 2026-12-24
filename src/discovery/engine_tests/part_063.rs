
#[test]
fn corroboration_marks_the_exact_reconciled_object_not_the_raw_key_peer() {
    let key = ObjectKey {
        device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
        inode: 42,
    };
    let module = |view, object, path: &str, offset| ReconciledModule {
        exports: Default::default(),
        getter_present: false,
        witness_fault: false,
        object,
        entry_objects: vec![vec![object]],
        forward_verified: vec![vec![false]],
        scanned: ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view,
            mount_namespace: current_mount_namespace(),
            key,
            path: path.into(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: Some(ElfAbi::Lp64),
            exports: vec!["C_GetFunctionList".into()],
            tables: vec![ScannedTable {
                version: (2, 40),
                walk: "full",
                entries: vec![ScannedEntry {
                    name: "C_Sign",
                    object: key,
                    object_path: path.into(),
                    file_offset: offset,
                }],
                null_entries: vec![],
                unpinned: vec![],
                address: 0x7000 + offset,
                file_offset: Some(offset),
                live_return: false,
                manifest_supported: false,
                extension_impossible: false,
            }],
            interfaces: vec![],
        },
    };
    let first = module(ProcessViewId::for_test(0), PinnedObjectId(100), "/first.so", 0x10);
    let second = module(ProcessViewId::for_test(0), PinnedObjectId(200), "/second.so", 0x20);
    let mut counters = DiscoveryCounters::default();
    let mut tombstones = BTreeSet::new();
    let plan = build_current_plan(
        &[first, second],
        &[],
        &[],
        &PinnedObjects::empty(),
        &mut counters,
        &mut tombstones,
        // The exact final object, not its equal-key peer, owns the outcome.
        &[PinnedObjectId(200)].into_iter().collect(),
        0,
        0,
        false,
        plan::AdmissionScope::Named,
        false,
        p11scope_ebpf_common::MAX_SLOTS,
    )
    .unwrap();

    let first = plan
        .modules
        .iter()
        .find(|module| module.object == PinnedObjectId(100))
        .unwrap();
    let second = plan
        .modules
        .iter()
        .find(|module| module.object == PinnedObjectId(200))
        .unwrap();
    assert!(!first.corroborated);
    assert_eq!(first.source, "scan");
    assert!(second.corroborated);
    assert_eq!(second.source, "scan+manifest");

    counters
        .corroboration
        .push(([PinnedObjectId(200)].into_iter().collect(), "conflict"));
    assert_eq!(
        corroboration_of(&counters, first),
        ["single_source"],
        "a raw-key peer must not contribute public outcome evidence"
    );
    assert_eq!(
        corroboration_of(&counters, second),
        ["conflict"],
        "the exact reconciled module retains its outcome array"
    );
}

#[test]
fn pending_fallback_outcome_follows_the_final_overlay_canonical_id_without_authority() {
    let key = ObjectKey {
        device: scopekit_procfs::maps::Device {
            major: 0,
            minor: 102,
        },
        inode: 42,
    };
    let module = |view: ProcessViewId, path: &str| ReconciledModule {
        exports: Default::default(),
        getter_present: false,
        witness_fault: false,
        object: PinnedObjectId(200),
        entry_objects: vec![vec![PinnedObjectId(200)]],
        forward_verified: vec![vec![false]],
        scanned: ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view,
            mount_namespace: current_mount_namespace(),
            key,
            path: path.into(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: Some(ElfAbi::Lp64),
            exports: vec!["C_GetFunctionList".into()],
            tables: vec![ScannedTable {
                version: (2, 40),
                walk: "full",
                entries: vec![ScannedEntry {
                    name: "C_Sign",
                    object: key,
                    object_path: path.into(),
                    file_offset: 0x10,
                }],
                null_entries: vec![],
                unpinned: vec![],
                address: 0x7000,
                file_offset: Some(0),
                live_return: false,
                manifest_supported: false,
                extension_impossible: false,
            }],
            interfaces: vec![],
        },
    };
    let first = module(ProcessViewId::for_test(0), "/overlay/first.so");
    let second = module(ProcessViewId::for_test(1), "/overlay/second.so");
    let mut counters = DiscoveryCounters::default();
    let corroborated = bind_pending_corroboration(
        vec![PendingCorroboration {
            owners: vec![OutcomeOwner::Scan(ScanOutcomeLocator::module(
                &second.scanned,
            ))],
            label: "object_fallback",
        }],
        &[first, second],
        &PinnedObjects::empty(),
        &mut counters,
    )
    .unwrap();

    assert!(
        corroborated.is_empty(),
        "a scan-only overlay collapse can bind fallback evidence but never semantic authority"
    );
    assert_eq!(
        counters.corroboration,
        vec![(
            [PinnedObjectId(200)].into_iter().collect(),
            "object_fallback"
        )],
        "the overlay peer's fallback locator binds to its final canonical ID, never a stale pre-remap ID"
    );
}

#[test]
fn pending_corroboration_rebuild_resolves_the_current_final_id() {
    let key = ObjectKey {
        device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
        inode: 42,
    };
    let module = |object| ReconciledModule {
        exports: Default::default(),
        getter_present: false,
        witness_fault: false,
        object,
        entry_objects: vec![vec![object]],
        forward_verified: vec![vec![false]],
        scanned: ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: ProcessViewId::for_test(0),
            mount_namespace: current_mount_namespace(),
            key,
            path: "/stable-view.so".into(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: Some(ElfAbi::Lp64),
            exports: vec!["C_GetFunctionList".into()],
            tables: vec![ScannedTable {
                version: (2, 40),
                walk: "full",
                entries: vec![ScannedEntry {
                    name: "C_Sign",
                    object: key,
                    object_path: "/stable-view.so".into(),
                    file_offset: 0x10,
                }],
                null_entries: vec![],
                unpinned: vec![],
                address: 0x7000,
                file_offset: Some(0),
                live_return: false,
                manifest_supported: false,
                extension_impossible: false,
            }],
            interfaces: vec![],
        },
    };
    let first = module(PinnedObjectId(10));
    let owner = OutcomeOwner::Scan(ScanOutcomeLocator::module(&first.scanned));
    let second = module(PinnedObjectId(20));
    let mut counters = DiscoveryCounters::default();
    let corroborated = bind_pending_corroboration(
        vec![PendingCorroboration {
            owners: vec![owner],
            label: "conflict",
        }],
        &[second],
        &PinnedObjects::empty(),
        &mut counters,
    )
    .unwrap();

    assert_eq!(corroborated, [PinnedObjectId(20)].into_iter().collect());
    assert_eq!(
        counters.corroboration,
        vec![([PinnedObjectId(20)].into_iter().collect(), "conflict")],
        "a rebuild cannot retain an earlier capture-local numeric ID"
    );
}

#[test]
fn legacy_manifest_schemas_are_rejected_with_rediscovery_instruction() {
    for schema in [
        "p11scope-manifest/1",
        "p11scope-manifest/2",
        "p11scope-manifest/3",
        "p11scope-manifest/4",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("m.json");
        std::fs::write(
                &path,
                format!(
                    r#"{{"schema":"{schema}","module_path":"/opt/p.so","objects":[],"interface_list":{{"status":"absent"}},"surfaces":[],"vendor_interfaces":[],"alias_groups":[]}}"#
                ),
            )
            .unwrap();
        let err = read_manifest_file(&path).unwrap_err().to_string();
        assert!(err.contains("rediscover"), "{err}");
    }
}

#[test]
fn manifest_deep_nesting_is_a_typed_refusal() {
    // A --manifest is operator input parsed into a Value: deeply
    // nested bytes must be refused with a typed error, never crash.
    // Plain brackets hit serde_json's recursion limit, which pins
    // the limit active on this path. The RUSTSEC-2026-0650
    // proof-of-concept shape (inert without serde's `raw_value`
    // feature, which this workspace does not enable) parses as an
    // ordinary object and is refused by the schema gate instead; a
    // future serde hardening could refuse it at parse time, and
    // either typed refusal is correct. Both are well under the
    // 16 MiB manifest bound, so the refusals come from the parser
    // and the schema check, not the byte limit.
    let dir = tempfile::tempdir().unwrap();
    let brackets = dir.path().join("brackets.json");
    std::fs::write(
        &brackets,
        format!("{}1{}", "[".repeat(10_000), "]".repeat(10_000)),
    )
    .unwrap();
    let err = read_manifest_file(&brackets).unwrap_err().to_string();
    assert!(err.contains("parsing manifest"), "{err}");
    let probe = dir.path().join("probe.json");
    std::fs::write(
        &probe,
        crate::inventory_diff::input::rustsec_2026_0650_probe(400),
    )
    .unwrap();
    let err = read_manifest_file(&probe).unwrap_err().to_string();
    assert!(
        err.contains("parsing manifest") || err.contains("schema mismatch"),
        "typed manifest refusal, got {err:?}"
    );
}

/// A small owned fixture, represented by empty scan facts and pinned the way
/// a capture pins a provider: one real `PinnedObjects` key, with no
/// privileges. Historically the test binary itself; instrumented builds
/// exceed the object limit, so the shared small fixture stands in. The
/// default budget applies: the fixture is far below every cap.
fn pinned_owned_fixture() -> (Vec<ScannedModule>, PinnedObjects) {
    let object = crate::discovery::identity::test_fixture::small_owned_object();
    let key = object_facts(object).0;
    let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
    let modules = vec![ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        view: view.id(),
        mount_namespace: view.mount_namespace(),
        key,
        path: object.display().to_string(),
        tables_scan_finished: false,
        tables_decode_stopped: false,
        decoder_abi: Some(if usize::BITS == 64 {
            ElfAbi::Lp64
        } else {
            ElfAbi::Ilp32
        }),
        exports: vec![],
        tables: vec![],
        interfaces: vec![],
    }];
    let mut budget = CaptureWorkBudget::default();
    let (pinned, skipped) = pin_scanned_view_objects(&view, &modules, &mut budget).unwrap();
    assert!(
        skipped.is_empty(),
        "the fixture has no pinning loss: {skipped:?}"
    );
    assert_eq!(pinned.pinned().count(), 1, "the hinted fixture is pinned");
    (modules, pinned)
}

/// A valid hook-exporting provider padded to 2 MiB: past a 1 MiB
/// per-object allowance, inside an 8 MiB window. The appended zeros
/// sit past every table, so the image still parses.
fn large_pinnable_provider() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("large-provider.c");
    let path = dir.path().join("large-provider.so");
    std::fs::write(
        &source,
        "unsigned long C_GetFunctionList(void **p){(void)p;return 0;}\n",
    )
    .unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&path)
            .arg(&source)
            .status()
            .unwrap()
            .success()
    );
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(2 << 20)
        .unwrap();
    (dir, path)
}

fn scanned_module_for(view: &ProcessView, path: &std::path::Path) -> ScannedModule {
    let key = object_facts(path).0;
    ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        view: view.id(),
        mount_namespace: view.mount_namespace(),
        key,
        path: path.display().to_string(),
        tables_scan_finished: false,
        tables_decode_stopped: false,
        decoder_abi: Some(if usize::BITS == 64 {
            ElfAbi::Lp64
        } else {
            ElfAbi::Ilp32
        }),
        exports: vec![],
        tables: vec![],
        interfaces: vec![],
    }
}

/// Important-2: identity hashing charges the window only, never the
/// per-object allowance: a 2 MiB provider pins under a 1 MiB
/// per-object allowance with an 8 MiB window.
#[test]
fn provider_pin_charges_hashing_to_the_window_not_the_object() {
    let (_dir, path) = large_pinnable_provider();
    let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
    let modules = vec![scanned_module_for(&view, &path)];
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: 1 << 20,
        total_bytes: 8 << 20,
    });
    let (pinned, skipped) = pin_scanned_view_objects(&view, &modules, &mut budget).unwrap();
    assert!(skipped.is_empty(), "{skipped:?}");
    assert_eq!(pinned.pinned().count(), 1);
    assert!(
        budget.attempted_io_bytes() >= 2 << 20,
        "the full 2 MiB hash must be charged, got {}",
        budget.attempted_io_bytes()
    );
}

/// Important-2: the same window-only hashing under Inventory, and the
/// pin neither stops the pass nor misnames its (absent) ceiling.
#[test]
fn inventory_provider_pin_charges_hashing_to_the_window_not_the_object() {
    use crate::discovery::scan::{
        InventoryDiscoveryLimits, InventoryRetainedLimits, InventoryWindowLimits, WindowId,
    };
    let (_dir, path) = large_pinnable_provider();
    let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
    let modules = vec![scanned_module_for(&view, &path)];
    let window = InventoryWindowLimits::new(8 << 20, 1 << 20, 4096, 32768, 4096).unwrap();
    let retained = InventoryRetainedLimits::new(512, 512, 512, 4, 4, 64 * 1024).unwrap();
    let limits = InventoryDiscoveryLimits::new(1 << 20, window, retained).unwrap();
    let mut budget = CaptureWorkBudget::for_inventory(limits);
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();
    let (pinned, skipped) = pin_scanned_view_objects(&view, &modules, &mut budget).unwrap();
    assert!(skipped.is_empty(), "{skipped:?}");
    assert_eq!(pinned.pinned().count(), 1);
    assert_eq!(budget.stopped_reason(), None);
    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();
}

#[test]
fn coordinator_reuses_one_budget_across_process_scans_and_hashes() {
    use std::os::unix::fs::MetadataExt as _;

    let subject = OwnedMapper::ready();
    let pid = subject.pid();
    let exe = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap();
    let inode = std::fs::metadata(&exe).unwrap().ino();
    let maps_bytes = std::fs::read(format!("/proc/{pid}/maps")).unwrap();
    let maps = scopekit_procfs::maps::parse_maps(&maps_bytes).unwrap();
    let scan_bytes: u64 = maps
        .iter()
        .filter(|m| m.inode == inode && m.permissions[0] == b'r' && m.permissions[2] != b'x')
        .map(|m| m.end - m.start)
        .sum();
    let hash_bytes = std::fs::metadata(&exe).unwrap().len();
    // The scan path charges only the ELF tables it queries, not the whole file.
    let elf_snapshot_bytes = {
        let file = std::fs::File::open(&exe).unwrap();
        let hooks = HookRegistry::builtin();
        let wanted = hooks.names();
        let tables = scopekit_elf::ProofMeter::tallied(|m| {
            scopekit_elf::read_export_facts(&file, &wanted, m)
        })
        .0
        .unwrap()
        .2;
        assert!(
            tables < hash_bytes,
            "the tables must cost less than the {hash_bytes}-byte executable: {tables}"
        );
        tables
    };
    // What the loader fills in is read from the file in every scan.
    let mut loader_bytes = 0;
    {
        let file = std::fs::File::open(&exe).unwrap();
        let of_exe = || maps.iter().filter(|m| m.inode == inode);
        let mappings: Vec<_> = of_exe()
            .map(|m| scopekit_elf::FileMapping {
                start: m.start,
                end: m.end,
                offset: m.file_offset,
            })
            .collect();
        let spans: Vec<_> = of_exe()
            .filter(|m| m.permissions[0] == b'r' && m.permissions[2] != b'x')
            .map(|m| (m.start, m.end - m.start))
            .collect();
        scopekit_elf::read_loader_filled(&file, &mappings, &spans, &mut |bytes| {
            loader_bytes += bytes;
            Ok(())
        })
        .unwrap();
    }
    // Both complete maps snapshots belong to each scan operation.
    let scan_pass = maps_bytes.len() as u64 * 2 + scan_bytes + loader_bytes;
    // The ELF snapshot is read once per capture: the second scan reuses the first
    // scan's cached export facts, so only one copy is budgeted here.
    let limits = ScanLimits {
        per_object_bytes: scan_bytes.max(hash_bytes),
        total_bytes: scan_pass * 2 + elf_snapshot_bytes + hash_bytes,
    };
    let mut budget = CaptureWorkBudget::new(limits);
    let hints = vec![exe];
    let hooks = HookRegistry::builtin();
    let mut counters = DiscoveryCounters::default();
    let first_view = ProcessView::open(ProcessViewId::for_test(0), pid).unwrap();
    let mut stage = crate::timing::StageTimings::new();
    let (_, first) = scan_and_pin(
        &first_view,
        &hints,
        &hooks,
        &mut budget,
        &mut counters,
        false,
        &mut stage,
    )
    .unwrap();
    let second_view = ProcessView::open(ProcessViewId::for_test(1), pid).unwrap();
    let (_, second) = scan_and_pin(
        &second_view,
        &hints,
        &hooks,
        &mut budget,
        &mut counters,
        false,
        &mut stage,
    )
    .unwrap();
    assert_eq!(
        first.pinned().count(),
        1,
        "first pin: attempted_io={} stop={:?} skips={:?}",
        budget.attempted_io_bytes(),
        budget.stopped_reason(),
        counters.object_skips
    );
    assert_eq!(
        second.pinned().count(),
        0,
        "the later scan cannot renew bytes"
    );
    assert!(
        counters
            .object_skips
            .iter()
            .any(|skip| skip.reason.contains("capture attempted-I/O ceiling")),
        "budget exhaustion must remain explicit: {:?}",
        counters.object_skips
    );
    let mut fresh_budget = CaptureWorkBudget::new(limits);
    let mut fresh_counters = DiscoveryCounters::default();
    let fresh_view = ProcessView::open(ProcessViewId::for_test(2), pid).unwrap();
    let (_, fresh) = scan_and_pin(
        &fresh_view,
        &hints,
        &hooks,
        &mut fresh_budget,
        &mut fresh_counters,
        false,
        &mut stage,
    )
    .unwrap();
    assert_eq!(
        fresh.pinned().count(),
        1,
        "the same exact limits permit a first pin: {:?}",
        fresh_counters.object_skips
    );
    assert_eq!(
        std::fs::read(format!("/proc/{pid}/maps")).unwrap(),
        maps_bytes
    );
}

/// The pin `pin_manifest_objects` produces for one manifest object: filed under
/// the path the manifest names (`ObjectRecord.path`, which it opens), keyed by the
/// identity that path resolves to right now.
fn pin_as_manifest_object(object_path: &str) -> PinnedObjects {
    manifest_and_pins_for(object_path).1
}

/// A manifest naming exactly the opened `object_path` (its real identity
/// and provenance, no walked functions) and that manifest's own pins.
fn manifest_and_pins_for(object_path: &str) -> (Manifest, PinnedObjects) {
    let file = scopekit_heldfile::open_object(Path::new(object_path)).unwrap();
    let found = p11scope_manifest::identity::mapping_file_key(&file).unwrap();
    let identity = p11scope_manifest::identity::inspect_file(&file)
        .unwrap()
        .identity;
    let mut manifest = manifest_naming(object_path, identity.sha256.clone());
    manifest.objects[0].identity = identity.clone();
    manifest.provenance_objects[0] = p11scope_manifest::manifest::ProvenanceObject {
        path: object_path.to_string(),
        device_major: found.device_major,
        device_minor: found.device_minor,
        inode: found.inode,
        identity,
    };
    manifest.surfaces[0].acquisition = p11scope_manifest::manifest::Acquisition::Absent;
    manifest.surfaces[0].walk = p11scope_manifest::manifest::WalkOutcome::NotWalked;
    manifest.surfaces[0].functions.clear();
    let pins = pin_manifest_objects(&manifest).unwrap();
    (manifest, pins)
}

/// The pin gate's scoping oracle for the per-attach re-proof: with two
/// pinned files, modifying one in place leaves the other's per-object
/// proof clean while the whole-set proof refuses and latches. The
/// dynamic attach gates consult exactly the attached object's proof, so
/// this behavior is what lets them skip the whole-set re-verification.
#[test]
fn scoped_pin_reproof_ignores_other_objects_but_still_fails_closed() {
    let first = crate::discovery::identity::test_fixture::small_owned_object();
    let dir = tempfile::tempdir().unwrap();
    let second_path = dir.path().join("second-owned-object.so");
    std::fs::copy(first, &second_path).unwrap();
    let mut pins = pin_as_manifest_object(first.to_str().unwrap());
    let other = pin_as_manifest_object(second_path.to_str().unwrap());
    let absorbed = pins.absorb(other);
    assert!(absorbed.is_empty(), "merging two clean pins skips nothing");
    let mut ids: Vec<_> = pins.pinned().map(|summary| summary.id).collect();
    ids.sort();
    assert_eq!(ids.len(), 2, "both fixture files pin");
    // Modify the second file in place (size change): its pin no longer matches.
    std::fs::write(&second_path, b"changed-bytes-for-pin-reproof-test").unwrap();
    let changed: Vec<_> = pins
        .pinned()
        .filter(|summary| summary.path == second_path.to_str().unwrap())
        .map(|summary| summary.id)
        .collect();
    assert_eq!(changed.len(), 1);
    let changed = changed[0];
    let clean = if ids[0] == changed { ids[1] } else { ids[0] };
    assert_eq!(
        pins.check_object_unchanged(clean),
        Ok(true),
        "the untouched object's proof stays clean"
    );
    assert_eq!(
        pins.check_object_unchanged(changed),
        Ok(false),
        "the modified object still refuses"
    );
    assert_eq!(
        pins.check_unchanged(),
        Ok(false),
        "the whole-set proof still refuses"
    );
    assert!(pins.provider_changed(), "the refusal latches");
    assert!(
        pins.change_bracket(changed).is_some(),
        "the modified object carries its bracket"
    );
}

fn entry(name: &'static str, object: ObjectKey, file_offset: u64) -> ScannedEntry {
    ScannedEntry {
        name,
        object,
        object_path: format!("/opt/{}.so", object.inode),
        file_offset,
    }
}

/// An entry whose object could not be pinned has no attach path of its own. Left
/// in the plan it either kills the whole capture (§4.10 says one unusable
/// dependency must not) or, once a manifest is in the same plan, falls back to
/// the *observer's* file at the target's pathname — a different file, silently
/// probed at scan-derived offsets.
#[test]
fn a_table_entry_whose_object_was_not_pinned_never_becomes_a_slot() {
    let (mut modules, mut pinned) = pinned_owned_fixture();
    let pinned_key = pinned.pinned().next().unwrap().key;
    let unpinned_key = ObjectKey {
        device: scopekit_procfs::maps::Device {
            major: 0xffff,
            minor: 0xffff,
        },
        inode: u64::MAX,
    };
    modules[0]
        .tables
        .push(crate::discovery::scan::ScannedTable {
            version: (2, 40),
            walk: "full",
            entries: vec![
                entry("C_Sign", pinned_key, 0x10),
                entry("C_Verify", unpinned_key, 0x20),
            ],
            null_entries: vec![],
            unpinned: vec![],
            address: 0x7000,
            file_offset: Some(0),
            live_return: false,
            manifest_supported: false,
            extension_impossible: false,
        });
    modules[0].tables.last_mut().unwrap().entries[0].object_path = modules[0].path.clone();

    let (reconciled, _, dropped) = reconcile_scanned_modules(&modules, &mut pinned);
    assert_eq!(dropped.len(), 1, "{dropped:?}");
    assert_eq!(dropped[0].subject, "C_Verify");
    assert!(
        dropped[0]
            .reason
            .contains("could not be reconciled to a comparable pinned object"),
        "{dropped:?}"
    );

    let plan = plan::build_from_reconciled_modules(&reconciled);
    assert_eq!(plan.slots.len(), 1, "only the pinned target attaches");
    for slot in &plan.slots {
        assert!(
            pinned.attach_path_for(slot.object).is_ok(),
            "every scanned slot must have a pinned object of its own: {slot:?}"
        );
    }
    // A record the scan decoded and could not use is still a record it saw:
    // dropping it from `entries_seen` would make `slots` vs `table_entries`
    // read as "everything seen was attached". It is reported as a skip too,
    // the same way a NULL entry is, and attributed to its own module.
    assert_eq!(plan.entries_seen, 2, "the dropped entry stays counted");
    assert_eq!(plan.skipped.len(), 1, "{:?}", plan.skipped);
    // Task 1.3: reconciliation keeps the ordinal label internally (above),
    // but the plan presents the unlinked table's entry as `unknown`.
    assert_eq!(plan.skipped[0].subject, "unknown");
    assert_eq!(plan.modules[0].skipped, plan.skipped);
    // The reason the drop is recorded on the table rather than added to the
    // total afterwards: per-surface counts and the total stay one number.
    assert_eq!(
        plan.surfaces.iter().map(|s| s.functions).sum::<usize>(),
        plan.entries_seen,
        "every record counted in table_entries belongs to a surface"
    );
}
