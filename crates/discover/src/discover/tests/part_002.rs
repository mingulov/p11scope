
/// Structural pin (not a behavioral guarantee): every production
/// call edge into the identify machinery spells the shared counter
/// at its call site, one assertion per edge. The haystack is the
/// production files only (the root and its children), so no assertion can match its own literal: a vacuous
/// whole-file search would pass even with the wiring deleted.
/// Behavioral pass/fail cannot attribute edges — every exhausted
/// read fails identically and the pipeline short-circuits — so the
/// wiring shape is pinned here while the callees' counter use is
/// pinned behaviorally by the spend tests above.
#[test]
fn discovery_call_edges_pin_the_shared_counter_wiring() {
    let production = concat!(
        include_str!("../../discover.rs"),
        include_str!("../loaded.rs"),
        include_str!("../memory.rs"),
        include_str!("../surfaces.rs"),
        include_str!("../selection.rs"),
        include_str!("../assembly.rs"),
    );
    let lines: Vec<&str> = production.lines().collect();
    let window_has_counter = |anchor: &str, window: usize| {
        let at = lines
            .iter()
            .position(|line| line.contains(anchor))
            .unwrap_or_else(|| panic!("edge anchor gone: {anchor}"));
        lines[at..(at + window).min(lines.len())]
            .join("\n")
            .contains("&identify_spent")
    };
    for (edge, anchor, window) in [
        (
            "initial module identity",
            "let (module_file_key, module_identity) = identity_and_key(module_path,",
            3,
        ),
        (
            "loaded module key",
            "let module_map_key = loaded_module_key(",
            9,
        ),
        (
            "module revalidation",
            "let current_identity = validated_identity(module_path, module_file_key,",
            3,
        ),
        ("object table", "let mut objects = ObjectTable::new(", 9),
        (
            "selection acquisition",
            "let selection_raw = selection_acquisition(",
            15,
        ),
        (
            "final module identity",
            "let (final_file_key, final_identity) = identity_and_key(module_path,",
            3,
        ),
        (
            "provenance objects",
            "provenance_objects(&final_map_index,",
            4,
        ),
    ] {
        assert!(
            window_has_counter(anchor, window),
            "{edge} must pass the shared counter"
        );
    }
    let entry_at = lines
        .iter()
        .position(|line| line.contains("pub fn discover_with_self_memory("))
        .expect("public entry anchor");
    assert!(
        lines[entry_at..(entry_at + 8).min(lines.len())]
            .join("\n")
            .contains("discover_with_budget(module_path, self_memory,"),
        "the public entry must delegate to the budgeted pipeline"
    );
    // Both selection snapshot closures forward the shared counter:
    // spend alone cannot attribute free rechecks, so each closure
    // is pinned separately.
    let snapshots: Vec<&str> = production
        .split("|| {\n                        stable_selection_maps(")
        .collect();
    assert_eq!(snapshots.len(), 3, "two snapshot closures expected");
    for (n, tail) in snapshots[1..].iter().enumerate() {
        assert!(
            tail.lines()
                .take(8)
                .any(|line| line.contains("identify_spent,")),
            "snapshot closure {} must pass the shared counter",
            n + 1
        );
    }
}

/// `ObjectTable::resolve` identifies dependencies against the table's
/// shared counter, not a fresh one: an exhausted budget turns the
/// target unusable with the limit reason instead of resolving it.
#[test]
fn object_resolve_charges_the_shared_identify_budget() {
    use std::os::unix::ffi::OsStrExt as _;
    let exe = small_owned_elf();
    let len = std::fs::metadata(&exe).unwrap().len();
    let file = scopekit_heldfile::open_object(&exe).unwrap();
    let key = file_key(&file).unwrap();
    let module_key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 7,
    };
    assert_ne!(key, module_key);
    let identity = identity_and_key(&exe, &IdentifyBudget::default())
        .unwrap()
        .1;
    let resolve = |spent: Rc<IdentifyBudget>| {
        let mut objects = ObjectTable::new(
            exe.clone(),
            module_key,
            identity.clone(),
            BTreeSet::from([module_key, key]),
            spent,
        );
        objects.resolve(
            MappedPath::Usable(exe.clone()),
            exe.as_os_str().as_bytes().to_vec(),
            0,
            key,
        )
    };
    let spent = Rc::new(IdentifyBudget::default());
    assert_eq!(
        resolve(Rc::clone(&spent)),
        Resolution::Resolved {
            object: 1,
            file_offset: 0
        }
    );
    assert_eq!(spent.spent.get(), len);
    let spent = Rc::new(IdentifyBudget::exhausted_for_test());
    let resolution = resolve(spent);
    let Resolution::UnusableFile { reason, .. } = resolution else {
        panic!("an exhausted budget must not resolve: {resolution:?}");
    };
    assert_eq!(
        reason,
        format!(
            "cannot identify {} for reuse: read failed: identified objects total more than the {MAX_TOTAL_OBJECT_BYTES}-byte limit",
            exe.display()
        )
    );
}

/// `stable_selection_maps` revalidates the module against the passed
/// counter: an exhausted budget refuses the snapshot. Driven on the
/// owned fixture with scripted maps carrying its key, so no live
/// (tearing) read stands between the test and the exact debit:
/// single attempt.
#[test]
fn stable_selection_maps_charges_the_shared_identify_budget() {
    let exe = small_owned_elf();
    let len = std::fs::metadata(&exe).unwrap().len();
    let file = scopekit_heldfile::open_object(&exe).unwrap();
    let key = file_key(&file).unwrap();
    let identity = identity_and_key(&exe, &IdentifyBudget::default())
        .unwrap()
        .1;
    let maps_bytes = scripted_maps_bytes(&key);
    let spent = IdentifyBudget::default();
    let maps =
        stable_selection_maps(&exe, key, &identity, &spent, &|| Ok(maps_bytes.clone())).unwrap();
    assert!(!maps.is_empty());
    assert_eq!(spent.spent.get(), len);
    let spent = IdentifyBudget::exhausted_for_test();
    assert!(
        stable_selection_maps(&exe, key, &identity, &spent, &|| Ok(maps_bytes.clone())).is_err()
    );
}

/// A torn maps snapshot is read again instead of failing the
/// revalidation: the first scripted read arrives out of order, the
/// second carries the key, and the reader runs exactly twice.
#[test]
fn stable_selection_maps_retries_a_torn_snapshot() {
    let exe = small_owned_elf();
    let file = scopekit_heldfile::open_object(&exe).unwrap();
    let key = file_key(&file).unwrap();
    let identity = identity_and_key(&exe, &IdentifyBudget::default())
        .unwrap()
        .1;
    let valid = scripted_maps_bytes(&key);
    let calls = Cell::new(0u32);
    let maps = stable_selection_maps(&exe, key, &identity, &IdentifyBudget::default(), &|| {
        let n = calls.get();
        calls.set(n + 1);
        Ok(if n == 0 {
            TORN_MAPS.to_vec()
        } else {
            valid.clone()
        })
    })
    .unwrap();
    assert_eq!(calls.get(), 2);
    assert!(!maps.is_empty());
}

/// `provenance_objects` debits the passed counter for every mapping
/// it identifies: with an exhausted budget nothing validates, so the
/// loop ends with no file-backed executable mappings.
/// The provenance wrapper shares the single validation: the same
/// key reached through a second path (a hardlink here; a bind mount
/// in production) streams free instead of debiting again. Kills a
/// wrapper that bypasses the shared budgeted path.
#[test]
fn provenance_same_key_through_two_paths_charges_once() {
    let exe = small_owned_elf();
    let len = std::fs::metadata(&exe).unwrap().len();
    let dir =
        std::env::temp_dir().join(format!("p11scope-discover-hardlink-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let link = dir.join("link.so");
    let _ = std::fs::remove_file(&link);
    std::fs::hard_link(&exe, &link).unwrap();
    let file = scopekit_heldfile::open_object(&exe).unwrap();
    let key = file_key(&file).unwrap();
    let link_file = scopekit_heldfile::open_object(&link).unwrap();
    assert_eq!(file_key(&link_file).unwrap(), key);
    let budget = IdentifyBudget::default();
    validated_provenance_identity(&exe, &file, key, &budget).unwrap();
    assert_eq!(budget.spent.get(), len);
    validated_provenance_identity(&link, &link_file, key, &budget).unwrap();
    assert_eq!(
        budget.spent.get(),
        len,
        "same key through a second path streams free"
    );
}

#[test]
fn provenance_objects_charges_the_shared_identify_budget() {
    let entries = read_self_maps().unwrap();
    let index = validated_map_index(&entries).unwrap();
    let table = |spent: Rc<IdentifyBudget>| ObjectTable {
        module_key: ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: 7,
        },
        approved: BTreeSet::new(),
        ids: BTreeMap::new(),
        records: Vec::new(),
        identify_spent: spent,
    };
    let spent = Rc::new(IdentifyBudget::default());
    let objects = provenance_objects(&index, &table(Rc::clone(&spent)), &spent).unwrap();
    assert!(!objects.is_empty());
    assert!(spent.spent.get() > 0, "provenance reads charge the counter");
    let spent = Rc::new(IdentifyBudget::exhausted_for_test());
    let error = provenance_objects(&index, &table(Rc::clone(&spent)), &spent).unwrap_err();
    assert!(
        error.contains("no file-backed executable mappings"),
        "{error}"
    );
    assert_eq!(spent.spent.get(), MAX_TOTAL_OBJECT_BYTES);
}

/// `loaded_module_key` rechecks the resolved module against the
/// passed counter: an exhausted budget skips every export instead of
/// confirming one. Driven on the dlopened owned fixture at its
/// exported entry address.
#[test]
fn loaded_module_key_recheck_uses_the_shared_budget() {
    let exe = small_owned_elf();
    let lib = unsafe { Library::new(&exe) }.expect("dlopen the owned fixture");
    let entry: libloading::Symbol<unsafe extern "C" fn()> =
        unsafe { lib.get(b"p11scope_discover_small_owned_entry\0") }.expect("owned entry symbol");
    let len = std::fs::metadata(&exe).unwrap().len();
    let module_file = scopekit_heldfile::open_object(&exe).unwrap();
    let module_file_key = file_key(&module_file).unwrap();
    let module_identity = identity_and_key(&exe, &IdentifyBudget::default())
        .unwrap()
        .1;
    let maps = read_self_maps().unwrap();
    let index = validated_map_index(&maps).unwrap();
    let exports = ExportAddresses {
        get_function_list: Some(*entry as usize),
        get_interface_list: None,
        get_interface: None,
    };
    let mut budget = UnboundedProbeBudget;
    let spent = IdentifyBudget::default();
    let found = loaded_module_key_with_probe(
        exports,
        &index,
        module_file_key,
        &module_identity,
        &module_file,
        &KernelSelfMappingProbe,
        &mut budget,
        &spent,
    )
    .unwrap();
    assert_eq!(found, module_file_key);
    assert_eq!(spent.spent.get(), len);
    let spent = IdentifyBudget::exhausted_for_test();
    let error = loaded_module_key_with_probe(
        exports,
        &index,
        module_file_key,
        &module_identity,
        &module_file,
        &KernelSelfMappingProbe,
        &mut budget,
        &spent,
    )
    .unwrap_err();
    assert!(error.contains("no module acquisition export"), "{error}");
}

#[test]
fn loaded_module_key_reports_invalid_snapshot_before_export_absence() {
    let module_key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 7,
    };
    let module_identity = identity_and_key(&small_owned_elf(), &IdentifyBudget::default())
        .unwrap()
        .1;
    let provider = maps::MapEntry {
        start: 0x1000,
        end: 0x2000,
        file_offset: 0,
        permissions: *b"r-xp",
        device: module_key.device,
        inode: module_key.inode,
        raw_path: Some(b"/definitely-not-reachable/provider.so".to_vec()),
    };
    let module_file = scopekit_heldfile::open_object(&small_owned_elf()).unwrap();
    let valid = vec![provider];
    let load = |exports, entries: &[maps::MapEntry]| {
        let index = validated_map_index(entries)?;
        loaded_module_key(
            exports,
            &index,
            module_key,
            &module_identity,
            &module_file,
            &IdentifyBudget::default(),
        )
    };

    assert_eq!(
        load(
            ExportAddresses {
                get_function_list: Some(0x1000),
                ..ExportAddresses::default()
            },
            &valid,
        ),
        Ok(module_key)
    );

    let absent = load(
        ExportAddresses {
            get_function_list: Some(0x9000),
            ..ExportAddresses::default()
        },
        &valid,
    )
    .unwrap_err();
    assert_eq!(
        absent,
        "no module acquisition export maps to the requested file identity"
    );

    let mut invalid = valid;
    invalid.extend([
        maps::MapEntry {
            start: 0x3000,
            end: 0x4000,
            file_offset: 0,
            permissions: *b"rw-p",
            device: Device { major: 0, minor: 0 },
            inode: 0,
            raw_path: None,
        },
        maps::MapEntry {
            start: 0x3800,
            end: 0x4800,
            file_offset: 0,
            permissions: *b"rw-p",
            device: Device { major: 0, minor: 0 },
            inode: 0,
            raw_path: None,
        },
    ]);
    let invalid = load(
        ExportAddresses {
            get_function_list: Some(0x1000),
            ..ExportAddresses::default()
        },
        &invalid,
    )
    .unwrap_err();
    assert!(invalid.contains("invalid /proc maps snapshot"), "{invalid}");
    assert!(
        !invalid.contains("no module acquisition export"),
        "{invalid}"
    );

    let no_exports = load(
        ExportAddresses::default(),
        &[
            maps::MapEntry {
                start: 0x1000,
                end: 0x3000,
                file_offset: 0,
                permissions: *b"rw-p",
                device: Device { major: 0, minor: 0 },
                inode: 0,
                raw_path: None,
            },
            maps::MapEntry {
                start: 0x2000,
                end: 0x4000,
                file_offset: 0,
                permissions: *b"rw-p",
                device: Device { major: 0, minor: 0 },
                inode: 0,
                raw_path: None,
            },
        ],
    )
    .unwrap_err();
    assert!(
        no_exports.contains("invalid /proc maps snapshot"),
        "{no_exports}"
    );
}

/// A scripted self-mapping probe (see `p11scope_manifest::identity`):
/// `overlay`/`btrfs` answer the filesystem questions and `key` answers
/// the kernel-rendered maps key, counting consultations. Real
/// overlayfs/btrfs splits are unmountable without privileges, so unit
/// tests script the kernel side.
struct FakeSelfMappingProbe {
    overlay: bool,
    btrfs: bool,
    key: Option<ObjectKey>,
    overlay_checks: std::cell::Cell<usize>,
    btrfs_checks: std::cell::Cell<usize>,
    probes: std::cell::Cell<usize>,
}

impl FakeSelfMappingProbe {
    fn new(overlay: bool, key: Option<ObjectKey>) -> Self {
        Self {
            overlay,
            btrfs: false,
            key,
            overlay_checks: std::cell::Cell::new(0),
            btrfs_checks: std::cell::Cell::new(0),
            probes: std::cell::Cell::new(0),
        }
    }
}

impl SelfMappingProbe for FakeSelfMappingProbe {
    fn fd_is_on_overlayfs(&self, _file: &File) -> bool {
        self.overlay_checks.set(self.overlay_checks.get() + 1);
        self.overlay
    }

    fn fd_is_on_btrfs(&self, _file: &File) -> bool {
        self.btrfs_checks.set(self.btrfs_checks.get() + 1);
        self.btrfs
    }

    fn kernel_maps_key(&self, _file: &File, _budget: &mut dyn ProbeBudget) -> Option<scopekit_identity::file::keys::MapsFileKey> {
        self.probes.set(self.probes.get() + 1);
        self.key.map(maps_file_key)
    }
}

/// The inode a two-container docker run really produced for one shared
/// image-layer object.
const SPLIT_INODE: u64 = 56_317_450;

/// The fd identity mountinfo gives an overlay file (observed 0:41).
fn split_fd_key() -> ObjectKey {
    ObjectKey {
        device: Device {
            major: 0,
            minor: 41,
        },
        inode: SPLIT_INODE,
    }
}

/// The backing identity a pre-6.8 kernel prints for that fd's mappings:
/// `00:15` is 0:21, the measured 6.1 rendering.
fn split_maps_key() -> ObjectKey {
    ObjectKey {
        device: Device {
            major: 0,
            minor: 21,
        },
        inode: SPLIT_INODE,
    }
}

fn wrong_key() -> ObjectKey {
    ObjectKey {
        device: Device {
            major: 0,
            minor: 43,
        },
        inode: SPLIT_INODE,
    }
}

/// A small owned ELF for tests that need a real pinnable object.
/// The test binary itself pins only while thin, and pinning it trips
/// the coverage self-pin guard, so these tests pin this instead: a
/// gcc-built shared object that is never instrumented, built once per
/// process and shared, and asserted far below the object limit so it
/// stays pinnable under any test profile. Uses the process temp dir
/// so the repo's `TMPDIR` lane override applies.
fn small_owned_elf() -> PathBuf {
    static ELF: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    ELF.get_or_init(|| {
        let dir =
            std::env::temp_dir().join(format!("p11scope-discover-owned-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("small-owned-elf.c");
        let path = dir.join("small-owned-elf.so");
        std::fs::write(
            &source,
            "const char p11scope_discover_small_owned_marker[] = \"SMALL-OWNED-0001\";\n\
                 int p11scope_discover_small_owned_entry(void) { return 0; }\n",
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
            "the small owned fixture must compile"
        );
        let len = std::fs::metadata(&path).unwrap().len();
        assert!(
            len < 64 * 1024 * 1024,
            "the small owned fixture must stay small: {len} bytes"
        );
        path
    })
    .clone()
}

#[test]
fn small_owned_elf_stays_pinnable() {
    let path = small_owned_elf();
    let len = std::fs::metadata(&path).unwrap().len();
    assert!(
        len < 64 * 1024 * 1024,
        "the fixture must stay small under any profile: {len} bytes"
    );
    assert_eq!(path, small_owned_elf());
    let file = scopekit_heldfile::open_object(&path).unwrap();
    let inspected = identity::inspect_file(&file).unwrap();
    assert!(inspected.identity.reusable);
}

/// A real non-empty file for probe fixtures. Uses the process temp dir
/// so the repo's `TMPDIR` lane override applies.
fn probe_tempfile(name: &str) -> (PathBuf, File) {
    let dir = std::env::temp_dir().join(format!(
        "p11scope-discover-probe-{}-{name}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("probed.so");
    std::fs::write(&path, "p11scope-discover-probe:page-one").unwrap();
    let file = File::open(&path).unwrap();
    (dir, file)
}

/// One executable mapping carrying `key` at 0x1000 with an unreachable
/// path, so the reachable-path revalidation never runs and the tests
/// stay hermetic.
fn provider_entry(key: ObjectKey) -> maps::MapEntry {
    maps::MapEntry {
        start: 0x1000,
        end: 0x2000,
        file_offset: 0,
        permissions: *b"r-xp",
        device: key.device,
        inode: key.inode,
        raw_path: Some(b"/definitely-not-reachable/provider.so".to_vec()),
    }
}

fn export_at_1000() -> ExportAddresses {
    ExportAddresses {
        get_function_list: Some(0x1000),
        ..ExportAddresses::default()
    }
}

#[test]
fn loaded_split_probe_equal_keys_accept_without_probing() {
    let (_dir, module_file) = probe_tempfile("loaded-equal");
    let module_identity = identity_and_key(&small_owned_elf(), &IdentifyBudget::default())
        .unwrap()
        .1;
    let entries = vec![provider_entry(split_fd_key())];
    let index = validated_map_index(&entries).unwrap();
    let probe = FakeSelfMappingProbe::new(true, None);
    let mut budget = UnboundedProbeBudget;
    assert_eq!(
        loaded_module_key_with_probe(
            export_at_1000(),
            &index,
            split_fd_key(),
            &module_identity,
            &module_file,
            &probe,
            &mut budget,
            &IdentifyBudget::default(),
        ),
        Ok(split_fd_key())
    );
    assert_eq!(probe.overlay_checks.get(), 0);
    assert_eq!(probe.probes.get(), 0);
}

#[test]
fn loaded_split_probe_overlay_match_accepts_the_maps_key() {
    let (_dir, module_file) = probe_tempfile("loaded-match");
    let module_identity = identity_and_key(&small_owned_elf(), &IdentifyBudget::default())
        .unwrap()
        .1;
    let entries = vec![provider_entry(split_maps_key())];
    let index = validated_map_index(&entries).unwrap();
    let probe = FakeSelfMappingProbe::new(true, Some(split_maps_key()));
    let mut budget = UnboundedProbeBudget;
    assert_eq!(
        loaded_module_key_with_probe(
            export_at_1000(),
            &index,
            split_fd_key(),
            &module_identity,
            &module_file,
            &probe,
            &mut budget,
            &IdentifyBudget::default(),
        ),
        Ok(split_maps_key())
    );
    assert_eq!(probe.probes.get(), 1);
}

#[test]
fn loaded_split_probe_overlay_mismatch_refuses_with_todays_message() {
    let (_dir, module_file) = probe_tempfile("loaded-mismatch");
    let module_identity = identity_and_key(&small_owned_elf(), &IdentifyBudget::default())
        .unwrap()
        .1;
    let entries = vec![provider_entry(split_maps_key())];
    let index = validated_map_index(&entries).unwrap();
    let probe = FakeSelfMappingProbe::new(true, Some(wrong_key()));
    let mut budget = UnboundedProbeBudget;
    assert_eq!(
        loaded_module_key_with_probe(
            export_at_1000(),
            &index,
            split_fd_key(),
            &module_identity,
            &module_file,
            &probe,
            &mut budget,
            &IdentifyBudget::default(),
        )
        .unwrap_err(),
        "no module acquisition export maps to the requested file identity"
    );
}

#[test]
fn loaded_split_probe_non_overlay_mismatch_refuses_without_probing() {
    let (_dir, module_file) = probe_tempfile("loaded-non-overlay");
    let module_identity = identity_and_key(&small_owned_elf(), &IdentifyBudget::default())
        .unwrap()
        .1;
    let entries = vec![provider_entry(split_maps_key())];
    let index = validated_map_index(&entries).unwrap();
    let probe = FakeSelfMappingProbe::new(false, Some(split_maps_key()));
    let mut budget = UnboundedProbeBudget;
    assert_eq!(
        loaded_module_key_with_probe(
            export_at_1000(),
            &index,
            split_fd_key(),
            &module_identity,
            &module_file,
            &probe,
            &mut budget,
            &IdentifyBudget::default(),
        )
        .unwrap_err(),
        "no module acquisition export maps to the requested file identity"
    );
    assert_eq!(probe.overlay_checks.get(), 1);
    assert_eq!(probe.probes.get(), 0);
}

#[test]
fn loaded_split_probe_error_refuses() {
    let (_dir, module_file) = probe_tempfile("loaded-error");
    let module_identity = identity_and_key(&small_owned_elf(), &IdentifyBudget::default())
        .unwrap()
        .1;
    let entries = vec![provider_entry(split_maps_key())];
    let index = validated_map_index(&entries).unwrap();
    let probe = FakeSelfMappingProbe::new(true, None);
    let mut budget = UnboundedProbeBudget;
    assert_eq!(
        loaded_module_key_with_probe(
            export_at_1000(),
            &index,
            split_fd_key(),
            &module_identity,
            &module_file,
            &probe,
            &mut budget,
            &IdentifyBudget::default(),
        )
        .unwrap_err(),
        "no module acquisition export maps to the requested file identity"
    );
}

#[test]
fn validated_split_probe_equal_keys_accept_without_probing() {
    let exe = small_owned_elf();
    let file = scopekit_heldfile::open_object(&exe).unwrap();
    let key = file_key(&file).unwrap();
    let probe = FakeSelfMappingProbe::new(true, None);
    let mut budget = UnboundedProbeBudget;
    assert!(
        validated_file_identity_with_probe(
            &exe,
            &file,
            key,
            &probe,
            &mut budget,
            &IdentifyBudget::default(),
        )
        .unwrap()
        .reusable
    );
    assert_eq!(probe.overlay_checks.get(), 0);
    assert_eq!(probe.probes.get(), 0);
}

#[test]
fn validated_split_probe_overlay_match_accepts_a_split_maps_key() {
    let exe = small_owned_elf();
    let file = scopekit_heldfile::open_object(&exe).unwrap();
    let probe = FakeSelfMappingProbe::new(true, Some(split_maps_key()));
    let mut budget = UnboundedProbeBudget;
    // `expected` is the maps rendering (backing) while the fd resolves
    // to the overlay device, so only the probe bridges them.
    assert!(
        validated_file_identity_with_probe(
            &exe,
            &file,
            split_maps_key(),
            &probe,
            &mut budget,
            &IdentifyBudget::default(),
        )
        .unwrap()
        .reusable
    );
    assert_eq!(probe.probes.get(), 1);
}

#[test]
fn validated_split_probe_mismatch_keeps_todays_message() {
    let exe = small_owned_elf();
    let file = scopekit_heldfile::open_object(&exe).unwrap();
    for probe in [
        FakeSelfMappingProbe::new(true, Some(wrong_key())),
        FakeSelfMappingProbe::new(false, Some(split_maps_key())),
        FakeSelfMappingProbe::new(true, None),
    ] {
        let mut budget = UnboundedProbeBudget;
        let err = validated_file_identity_with_probe(
            &exe,
            &file,
            split_maps_key(),
            &probe,
            &mut budget,
            &IdentifyBudget::default(),
        )
        .unwrap_err();
        assert!(err.contains("device/inode mismatch"), "{err}");
    }
}

#[test]
fn stable_maps_matching_module_accepts_without_probing() {
    let exe = small_owned_elf();
    let (key, identity) = identity_and_key(&exe, &IdentifyBudget::default()).unwrap();
    let probe = FakeSelfMappingProbe::new(true, None);
    let mut budget = UnboundedProbeBudget;
    let maps = stable_selection_maps_with_probe(
        &exe,
        key,
        &identity,
        &probe,
        &mut budget,
        &IdentifyBudget::default(),
        maps::parse_maps(&scripted_maps_bytes(&key)).unwrap(),
    )
    .unwrap();
    assert!(maps.iter().any(|mapping| ObjectKey::of(mapping) == key));
    assert_eq!(probe.probes.get(), 0);
}

#[test]
fn stable_maps_changed_key_refuses() {
    let exe = small_owned_elf();
    let (key, identity) = identity_and_key(&exe, &IdentifyBudget::default()).unwrap();
    let wrong = ObjectKey {
        inode: key.inode.wrapping_add(1),
        ..key
    };
    let probe = FakeSelfMappingProbe::new(true, Some(wrong));
    let mut budget = UnboundedProbeBudget;
    stable_selection_maps_with_probe(
        &exe,
        wrong,
        &identity,
        &probe,
        &mut budget,
        &IdentifyBudget::default(),
        maps::parse_maps(&scripted_maps_bytes(&key)).unwrap(),
    )
    .unwrap_err();
    assert_eq!(probe.probes.get(), 0);
}

#[test]
fn identity_inspection_stays_on_the_opened_inode_after_retarget() {
    let dir = std::env::temp_dir().join(format!(
        "p11scope-discover-retarget-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::create_dir(&dir).unwrap();
    let link = dir.join("provider.so");
    let original = small_owned_elf();
    let replacement = Path::new("/bin/true");
    std::os::unix::fs::symlink(&original, &link).unwrap();
    let file = scopekit_heldfile::open_object(&link).unwrap();
    let key = file_key(&file).unwrap();
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(replacement, &link).unwrap();

    let actual = validated_file_identity(&link, &file, key, &IdentifyBudget::default()).unwrap();
    assert_eq!(actual, identity::identify(&original));
    assert_ne!(actual, identity::identify(replacement));

    std::fs::remove_dir_all(dir).unwrap();
}

fn surface_with(functions: Vec<FunctionRecord>) -> SurfaceRecord {
    SurfaceRecord {
        source: SurfaceSource::LegacyFunctionList,
        acquisition: Acquisition::Ok,
        version: None,
        walk: WalkOutcome::Full,
        functions,
    }
}

fn resolved(name: &str, off: u64) -> FunctionRecord {
    FunctionRecord {
        name: name.into(),
        resolution: Resolution::Resolved {
            object: 0,
            file_offset: off,
        },
    }
}
