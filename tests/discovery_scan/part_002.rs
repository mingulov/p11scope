
use support::DieWithParent as _;

fn serial_guard() -> MutexGuard<'static, ()> {
    static GUARD: OnceLock<Mutex<()>> = OnceLock::new();
    GUARD
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

fn tmp(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn compile(dir: &Path, name: &str, source: &Path, defines: &[&str]) -> PathBuf {
    let so = dir.join(format!("{name}.so"));
    let ok = Command::new("gcc")
        .args(["-shared", "-fPIC", "-o"])
        .arg(&so)
        .arg(source)
        .args(defines)
        .status()
        .unwrap()
        .success();
    assert!(ok, "gcc failed for {name}");
    so
}

fn build_fixture(dir: &Path, name: &str, defines: &[&str]) -> PathBuf {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("crates/discover/tests/fixture/version_matrix.c");
    compile(dir, name, &source, defines)
}

/// dlopen + call C_GetFunctionList so the fixture's static tables are filled,
/// exactly as a real application would before the observer scans it.
fn load_and_populate(so: &Path) -> u64 {
    let c = std::ffi::CString::new(so.to_str().unwrap()).unwrap();
    let handle = unsafe { libc::dlopen(c.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
    assert!(!handle.is_null(), "dlopen {}", so.display());
    let symbol = std::ffi::CString::new("C_GetFunctionList").unwrap();
    let entry = unsafe { libc::dlsym(handle, symbol.as_ptr()) };
    assert!(!entry.is_null(), "C_GetFunctionList missing");
    let entry: extern "C" fn(*mut *mut std::ffi::c_void) -> u64 =
        unsafe { std::mem::transmute(entry) };
    let mut table: *mut std::ffi::c_void = std::ptr::null_mut();
    assert_eq!(
        entry(&mut table),
        0,
        "fixture C_GetFunctionList must succeed"
    );
    table as usize as u64
}

fn scan_self(hints: &[PathBuf]) -> ScanOutcome {
    let hooks = HookRegistry::builtin();
    let mut budget = CaptureWorkBudget::default();
    scan_pid(
        &ScanRequest {
            pid: std::process::id(),
            hints,
            hooks: &hooks,
        },
        &mut budget,
    )
    .expect("scanning our own process must not fail")
}

fn helper_offsets(so: &Path) -> BTreeMap<String, u64> {
    let manifest = p11scope_discover::discover::discover(so).expect("helper discovery");
    let mut out = BTreeMap::new();
    for surface in &manifest.surfaces {
        if !matches!(surface.source, SurfaceSource::LegacyFunctionList) {
            continue;
        }
        for function in &surface.functions {
            if let Resolution::Resolved { file_offset, .. } = function.resolution {
                out.insert(function.name.clone(), file_offset);
            }
        }
    }
    out
}

/// This fixture's helper objects must belong to its acquired executable
/// closure. The IDs below are lookup values, not reconstructed table identity.
fn helper_object_ids(manifest: &Manifest) -> BTreeMap<ObjectKey, u32> {
    let mut ids = BTreeMap::new();
    for object in &manifest.objects {
        let proof = manifest
            .provenance_objects
            .iter()
            .find(|proof| proof.path == object.path)
            .expect("resolved helper object belongs to its executable closure");
        assert_eq!(proof.identity, object.identity);
        assert!(
            ids.insert(
                ObjectKey {
                    device: Device {
                        major: proof.device_major,
                        minor: proof.device_minor
                    },
                    inode: proof.inode,
                },
                object.id
            )
            .is_none(),
            "fixture object IDs must be unambiguous"
        );
    }
    ids
}

/// Independently read exactly the scan's claimed words inside its original
/// file-named VMA. In particular, neither a helper's longer walk nor an adjacent
/// anonymous BSS mapping authorizes adding NULL or absent slots to this read.
fn scanned_word_oracle(
    table: &ScannedTable,
    maps: &[MapEntry],
    object_ids: &BTreeMap<ObjectKey, u32>,
    owner: ObjectKey,
    exports: &BTreeMap<String, u64>,
) -> (Vec<FunctionRecord>, usize, usize) {
    let mapping = maps
        .iter()
        .find(|map| map.start <= table.address && table.address < map.end)
        .expect("scanned header is still mapped");
    assert_eq!(ObjectKey::of(mapping), owner);
    assert_eq!(mapping.permissions[0], b'r');
    assert_ne!(mapping.permissions[2], b'x');
    let width = std::mem::size_of::<usize>();
    let first_word = table.address.checked_add(width as u64).unwrap();
    assert!(
        first_word <= mapping.end,
        "the complete header must be readable"
    );
    let available = usize::try_from((mapping.end - first_word) / width as u64).unwrap();
    let count = table.entries.len() + table.null_entries.len() + table.unpinned.len();
    assert!(
        count > 0 && count <= available,
        "scan cannot claim an unread word"
    );
    assert!(
        table.unpinned.is_empty(),
        "fixture targets are all executable files"
    );
    let mut claimed = BTreeMap::new();
    for entry in &table.entries {
        assert!(
            claimed
                .insert(
                    entry.name,
                    Resolution::Resolved {
                        object: *object_ids
                            .get(&entry.object)
                            .expect("target is in helper closure"),
                        file_offset: entry.file_offset,
                    }
                )
                .is_none(),
            "duplicate observed ordinal"
        );
    }
    for name in &table.null_entries {
        assert!(
            claimed.insert(*name, Resolution::NullPointer).is_none(),
            "NULL cannot duplicate or replace a target ordinal"
        );
    }
    let mut bytes = vec![0u8; count * width];
    std::fs::File::open("/proc/self/mem")
        .unwrap()
        .read_exact_at(&mut bytes, first_word)
        .unwrap();
    let mut observed = Vec::new();
    let mut anchor_limit = 0;
    for ordinal in 0..count {
        let name = pkcs11_module::function_name(ordinal).expect("canonical observed ordinal");
        let mut word = [0u8; 8];
        word[..width].copy_from_slice(&bytes[ordinal * width..(ordinal + 1) * width]);
        let word = u64::from_le_bytes(word);
        let resolution = if word == 0 {
            Resolution::NullPointer
        } else {
            let target = maps
                .iter()
                .find(|map| map.start <= word && word < map.end)
                .expect("fixture function is mapped");
            assert_ne!(target.inode, 0);
            assert_eq!(target.permissions[2], b'x');
            let key = ObjectKey::of(target);
            let offset = target.file_offset + (word - target.start);
            if key == owner && exports.get(name) == Some(&offset) {
                anchor_limit = anchor_limit.max(if ordinal < 68 {
                    68
                } else if ordinal < 92 {
                    92
                } else {
                    104
                });
            }
            Resolution::Resolved {
                object: *object_ids
                    .get(&key)
                    .expect("actual target is in helper closure"),
                file_offset: offset,
            }
        };
        assert_eq!(
            claimed.remove(name),
            Some(resolution.clone()),
            "raw word at ordinal {ordinal} must agree on identity, offset and NULL"
        );
        observed.push(FunctionRecord {
            name: name.to_owned(),
            resolution,
        });
    }
    assert!(
        claimed.is_empty(),
        "no foreign/noncanonical ordinal may be hidden"
    );
    (observed, available, anchor_limit)
}

/// C_GetFunctionList supplies a common acquisition extent, independently
/// of the stored version label. Keep the canonical raw full/prefix count
/// assertions at the call site; compare only the words this typed route read.
fn assert_legacy_shared_words(so: &Path, table: &ScannedTable, owner: ObjectKey) {
    let manifest = p11scope_discover::discover::discover(so).unwrap();
    let typed = manifest
        .surfaces
        .iter()
        .find(|surface| matches!(&surface.source, SurfaceSource::LegacyFunctionList))
        .unwrap();
    assert_eq!(
        typed.version,
        Some(Version {
            major: table.version.0,
            minor: table.version.1
        })
    );
    assert!(matches!(
        &typed.walk,
        WalkOutcome::Full | WalkOutcome::KnownPrefix
    ));
    assert!(!typed.functions.is_empty());
    let maps =
        p11scope_manifest::maps::parse_maps(&std::fs::read("/proc/self/maps").unwrap()).unwrap();
    let hooks = HookRegistry::builtin();
    let exports = p11scope_manifest::elf::exports_matching(
        &p11scope_manifest::identity::open_object(so).unwrap(),
        &hooks.names(),
    )
    .unwrap()
    .into_iter()
    .collect();
    let (observed, _, _) =
        scanned_word_oracle(table, &maps, &helper_object_ids(&manifest), owner, &exports);
    for (raw, acquired) in observed.iter().zip(&typed.functions) {
        assert_eq!(raw, acquired, "shared legacy ordinal must agree exactly");
    }
    // Extra observed positions remain in their original route. In particular
    // the typed common 68 never truncates independently verified raw 92/104,
    // and a raw 67 layout never invents the typed route's ordinal 67 as NULL.
}

/// Fixture-specific interface-fullness oracle, not a general raw-full implies
/// helper-full rule. The main matrix has full interface acquisitions for every
/// recognized raw full layout; the sparse 2.40 twin has an exact full legacy 68.
/// Legacy 3.x common 68 acquisitions instead use assert_legacy_shared_words:
/// those real raw-full 92/104 positives keep every independently read raw word.
/// Compare only shared positions here; raw extras are independently checked by
/// scanned_word_oracle and never inferred NULL in a shorter helper route.
fn matrix_interface_prefix_agrees(
    observed: &[FunctionRecord],
    version: (u8, u8),
    walk: &str,
    helper: &SurfaceRecord,
    available: usize,
    anchor_limit: usize,
) -> bool {
    if helper.version
        != Some(Version {
            major: version.0,
            minor: version.1,
        })
        || !matches!(&helper.walk, WalkOutcome::Full | WalkOutcome::KnownPrefix)
        || observed.is_empty()
        || helper.functions.is_empty()
        || observed.len() > available
        || observed.iter().enumerate().any(|(ordinal, function)| {
            pkcs11_module::function_name(ordinal) != Some(function.name.as_str())
        })
        || observed
            .iter()
            .zip(&helper.functions)
            .any(|(raw, typed)| raw != typed)
    {
        return false;
    }
    match walk {
        "full" => helper.walk == WalkOutcome::Full && observed.len() == helper.functions.len(),
        "known_prefix" if observed.len() == helper.functions.len() => true,
        "known_prefix" => anchor_limit > 0 && observed.len() == available.min(anchor_limit),
        _ => false,
    }
}

#[test]
fn scanned_offsets_equal_the_helpers_for_the_legacy_table() {
    let _guard = serial_guard();
    let dir = tmp("scan-oracle");
    let so = build_fixture(&dir, "oracle", &["-DMATRIX_INTERFACES=0"]);
    load_and_populate(&so);

    let ScanOutcome::Scanned { modules, .. } = scan_self(std::slice::from_ref(&so)) else {
        panic!("/proc/self/mem must always be readable");
    };
    let module = modules
        .iter()
        .find(|m| m.path.ends_with("oracle.so"))
        .expect("the fixture must be discovered");

    let legacy = module
        .tables
        .iter()
        .find(|t| t.version == (2, 40))
        .expect("the 2.40 legacy table must be found");
    let scanned: BTreeMap<String, u64> = legacy
        .entries
        .iter()
        .map(|e| (e.name.to_string(), e.file_offset))
        .collect();

    let expected = helper_offsets(&so);
    assert!(!expected.is_empty(), "the helper must produce an oracle");
    assert_eq!(
        scanned, expected,
        "scanned offsets must equal the helper's exactly"
    );
    assert!(
        legacy.entries.len() >= 60,
        "a 2.40 table has 68 slots: {}",
        legacy.entries.len()
    );
}

#[test]
fn every_supported_version_layout_is_found_with_its_documented_entry_count() {
    let _guard = serial_guard();
    // (major, minor, expected entry+null count) — the N of spec §4.1 step 4.
    for (major, minor, expected) in [(2u8, 0u8, 67usize), (2, 40, 68), (3, 0, 92), (3, 2, 104)] {
        let dir = tmp(&format!("scan-v{major}-{minor}"));
        let so = build_fixture(
            &dir,
            "versioned",
            &[
                &format!("-DLEGACY_MAJOR={major}"),
                &format!("-DLEGACY_MINOR={minor}"),
                "-DMATRIX_INTERFACES=0",
            ],
        );
        let legacy_address = load_and_populate(&so);
        let ScanOutcome::Scanned { modules, .. } = scan_self(std::slice::from_ref(&so)) else {
            panic!("scan must be available");
        };
        let module = modules
            .iter()
            .find(|m| m.path.ends_with("versioned.so"))
            .unwrap();
        let table = module
            .tables
            .iter()
            .find(|t| t.address == legacy_address && t.version == (major, minor))
            .unwrap_or_else(|| panic!("{major}.{minor} table not found"));
        assert_eq!(table.walk, "full", "canonical complete layout stays full");
        assert_eq!(
            table.entries.len() + table.null_entries.len(),
            expected,
            "{major}.{minor} must decode {expected} slots"
        );
        assert_legacy_shared_words(&so, table, module.key);
    }
}

/// OD35: preserve useful future-minor and independently export-anchored
/// unknown-major observations. Version metadata neither proves allocation
/// nor discards a bounded prefix; the actual ordinal/offsets remain exact.
#[test]
fn future_minor_legacy_tables_are_scanned_as_known_prefix() {
    let _guard = serial_guard();
    for (major, minor, expected) in [(2u8, 41u8, 68usize), (3, 9, 104), (4, 0, 68)] {
        let dir = tmp(&format!("scan-future-{major}-{minor}"));
        let so = build_fixture(
            &dir,
            "future",
            &[
                &format!("-DLEGACY_MAJOR={major}"),
                &format!("-DLEGACY_MINOR={minor}"),
                "-DMATRIX_INTERFACES=0",
            ],
        );
        let legacy_address = load_and_populate(&so);
        let ScanOutcome::Scanned {
            modules, skipped, ..
        } = scan_self(std::slice::from_ref(&so))
        else {
            panic!("scan must be available");
        };
        let module = modules
            .iter()
            .find(|m| m.path.ends_with("future.so"))
            .unwrap();
        let table = module
            .tables
            .iter()
            .find(|t| t.address == legacy_address && t.version == (major, minor))
            .unwrap_or_else(|| panic!("{major}.{minor} table not found"));
        assert_eq!(table.walk, "known_prefix");
        assert_eq!(
            table.entries.len() + table.null_entries.len(),
            expected,
            "{major}.{minor} must decode {expected} slots"
        );
        assert_legacy_shared_words(&so, table, module.key);
        assert!(table.null_entries.is_empty());
        assert!(table.unpinned.is_empty());
        assert!(
            skipped
                .iter()
                .all(|skip| !skip.reason.contains("unsupported function-table")),
            "no version skip: {skipped:?}"
        );
    }
}

#[test]
fn sparse_words_keep_null_ordinals_but_unknown_raw_headers_still_need_an_anchor() {
    let _guard = serial_guard();
    for major in [2, 4] {
        let minor = if major == 2 { 40 } else { 0 };
        let dir = tmp(&format!("scan-sparse-major-{major}"));
        let so = build_fixture(
            &dir,
            "sparse",
            &[
                &format!("-DLEGACY_MAJOR={major}"),
                &format!("-DLEGACY_MINOR={minor}"),
                "-DMATRIX_INTERFACES=0",
                "-DSPARSE_LEGACY=3",
            ],
        );
        let address = load_and_populate(&so);
        let manifest = p11scope_discover::discover::discover(&so).unwrap();
        let typed = manifest
            .surfaces
            .iter()
            .find(|surface| matches!(&surface.source, SurfaceSource::LegacyFunctionList))
            .unwrap();
        assert_eq!(typed.version, Some(Version { major, minor }));
        assert_eq!(typed.functions.len(), 68);
        assert_eq!(
            typed.walk,
            if major == 2 {
                WalkOutcome::Full
            } else {
                WalkOutcome::KnownPrefix
            }
        );
        for (ordinal, function) in typed.functions.iter().enumerate() {
            assert_eq!(
                Some(function.name.as_str()),
                pkcs11_module::function_name(ordinal)
            );
            if ordinal == 3 {
                assert!(matches!(function.resolution, Resolution::Resolved { .. }));
            } else {
                assert_eq!(function.resolution, Resolution::NullPointer);
            }
        }
        let ScanOutcome::Scanned { modules, .. } = scan_self(std::slice::from_ref(&so)) else {
            panic!("self scan must be available")
        };
        let module = modules
            .iter()
            .find(|module| module.path.ends_with("sparse.so"))
            .unwrap();
        if major == 4 {
            // SPARSE_LEGACY writes private s03, not the exported getter, at
            // ordinal 3. Typed acquisition stays useful; an unknown raw
            // header alone still cannot invent a table at that address.
            assert!(!module.tables.iter().any(|table| table.address == address));
        } else {
            let table = module
                .tables
                .iter()
                .find(|table| table.address == address)
                .unwrap();
            assert_eq!(table.walk, "full");
            assert_eq!(table.entries.len(), 1);
            assert_eq!(table.null_entries.len(), 67);
            let maps =
                p11scope_manifest::maps::parse_maps(&std::fs::read("/proc/self/maps").unwrap())
                    .unwrap();
            let (observed, available, anchor) = scanned_word_oracle(
                table,
                &maps,
                &helper_object_ids(&manifest),
                module.key,
                &BTreeMap::new(),
            );
            assert!(matrix_interface_prefix_agrees(
                &observed,
                table.version,
                table.walk,
                typed,
                available,
                anchor
            ));
        }
    }
}

/// Cross-route consistency for this fixed matrix: compare shared observed
/// ordinals, not equality of separately acquired extents. The raw scan cannot
/// cross its file-named VMA into anonymous BSS; typed helper reads can. An own
/// export can also anchor more canonical raw positions than the helper's
/// unknown-version common prefix. Unread positions in either route are not NULL.
///
/// The manifest has no table address. This fixture uses version groups only
/// after proving their duplicate helper surfaces agree at every shared position;
/// that is a fixture-specific value oracle, not general table identity.
#[test]
fn scanned_tables_agree_with_the_helper_manifest_for_every_walked_version() {
    let _guard = serial_guard();
    let dir = tmp("scan-manifest-agreement");
    // Canary shape: default legacy 2.40 plus MATRIX_INTERFACES=1.
    let so = build_fixture(&dir, "matrix", &[]);
    load_and_populate(&so);
    let manifest = p11scope_discover::discover::discover(&so).expect("helper discovery");
    // Helper oracle: every (version, slots, walk) triple it walks. One
    // version may appear under several walks (exact and corroborated
    // prefix), so the oracle is a set, not a map.
    let mut helper: BTreeSet<((u8, u8), usize, &'static str)> = BTreeSet::new();
    for surface in &manifest.surfaces {
        let Some(Version { major, minor }) = surface.version else {
            continue;
        };
        let walk = match &surface.walk {
            WalkOutcome::Full => "full",
            WalkOutcome::KnownPrefix => "known_prefix",
            _ => continue, // refused / not-walked / unreadable: nothing to agree on
        };
        helper.insert(((major, minor), surface.functions.len(), walk));
    }
    assert!(
        helper.contains(&((3, 9), 104, "known_prefix")),
        "the helper must walk [3,9] as a 104-slot known prefix: {helper:?}"
    );
    assert!(
        helper.contains(&((4, 0), 68, "known_prefix")),
        "the acquired [4,0] interface keeps its common prefix: {helper:?}"
    );

    let ScanOutcome::Scanned {
        modules, skipped, ..
    } = scan_self(std::slice::from_ref(&so))
    else {
        panic!("scan must be available");
    };
    assert!(
        skipped
            .iter()
            .all(|skip| !skip.reason.contains("unsupported function-table")),
        "no version skip: {skipped:?}"
    );
    let module = modules
        .iter()
        .find(|m| m.path.ends_with("matrix.so"))
        .expect("the fixture must be discovered");
    assert!(!module.tables.is_empty(), "the scan must decode tables");
    let object_ids = helper_object_ids(&manifest);
    let maps =
        p11scope_manifest::maps::parse_maps(&std::fs::read("/proc/self/maps").unwrap()).unwrap();
    let hooks = HookRegistry::builtin();
    let exports = p11scope_manifest::elf::exports_matching(
        &p11scope_manifest::identity::open_object(&so).unwrap(),
        &hooks.names(),
    )
    .unwrap()
    .into_iter()
    .collect::<BTreeMap<_, _>>();
    let walked = manifest
        .surfaces
        .iter()
        .filter(|surface| matches!(&surface.walk, WalkOutcome::Full | WalkOutcome::KnownPrefix))
        .collect::<Vec<_>>();
    for (index, left) in walked.iter().enumerate() {
        for right in &walked[index + 1..] {
            if left.version == right.version {
                assert!(
                    left.functions
                        .iter()
                        .zip(&right.functions)
                        .all(|(a, b)| a == b),
                    "same-version fixture surfaces must not hide ambiguous table values"
                );
            }
        }
    }
    assert!(
        module
            .tables
            .iter()
            .any(|table| table.version == (2, 40) && table.walk == "full")
    );
    let mut canonical = None;
    for table in &module.tables {
        let (observed, available, anchor_limit) =
            scanned_word_oracle(table, &maps, &object_ids, module.key, &exports);
        let matching = walked.iter().copied().find(|surface| {
            matrix_interface_prefix_agrees(&observed, table.version, table.walk, surface, available, anchor_limit)
        }).unwrap_or_else(|| {
            panic!("{:?}: {} observed slots/{} disagree with shared helper positions; VMA words={available}, anchor={anchor_limit}, helper={helper:?}", table.version, observed.len(), table.walk)
        });
        if table.version == (3, 0) && table.walk == "full" {
            canonical = Some((observed, matching, anchor_limit));
        }
    }
    let (complete, typed, anchor_limit) = canonical.expect("matrix has a complete 3.0 oracle twin");
    assert_eq!(complete.len(), 92);
    assert_eq!(typed.functions.len(), 92);
    // Comparator controls use an explicitly shortened observation; they are
    // not another production scan. Real file-tail observations above retain
    // their actual addresses and read bounds (63 on the failing CI host).
    let prefix = &complete[..63];
    let agrees = |words: &[FunctionRecord], walk, available| {
        matrix_interface_prefix_agrees(words, (3, 0), walk, typed, available, anchor_limit)
    };
    assert!(agrees(prefix, "known_prefix", 63));
    assert!(!agrees(prefix, "full", 63));
    assert!(
        !agrees(prefix, "known_prefix", 64),
        "an arbitrary subset is not a VMA/anchor boundary"
    );
    let mut bad_offset = prefix.to_vec();
    if let Resolution::Resolved { file_offset, .. } = &mut bad_offset[0].resolution {
        *file_offset += 1;
    }
    let mut bad_ordinal = prefix.to_vec();
    bad_ordinal[0].name = bad_ordinal[1].name.clone();
    let mut bad_null = prefix.to_vec();
    bad_null[0].resolution = Resolution::NullPointer;
    for changed in [bad_offset, bad_ordinal, bad_null] {
        assert!(!agrees(&changed, "known_prefix", 63));
    }
    let mut invented_null = prefix.to_vec();
    invented_null.push(FunctionRecord {
        name: pkcs11_module::function_name(63).unwrap().to_owned(),
        resolution: Resolution::NullPointer,
    });
    assert!(
        !agrees(&invented_null, "known_prefix", 63),
        "unread ordinal 63 cannot become NULL"
    );
    // Reverse extent twin: this matrix's 4.0 helper observes only its common
    // 68, while the independently verified 3.0 raw vector supplies 92 actual
    // words and the ordinal 68/69 exports. Varying only the metadata label for
    // this comparator control must not erase the extra observed raw words.
    let common = walked
        .iter()
        .copied()
        .find(|surface| surface.version == Some(Version { major: 4, minor: 0 }))
        .unwrap();
    assert_eq!(common.functions.len(), 68);
    assert!(matrix_interface_prefix_agrees(
        &complete,
        (4, 0),
        "known_prefix",
        common,
        92,
        anchor_limit
    ));
    assert!(
        !matrix_interface_prefix_agrees(&complete, (4, 0), "known_prefix", common, 92, 68),
        "extra raw extent needs its own extension anchor"
    );
}

/// A provider-owned, statically initialised `CK_FUNCTION_LIST` plus the
/// `CK_INTERFACE` array that names it — the shape a PKCS#11 v3 provider publishes
/// and hands back by pointer from `C_GetInterface`. `version_matrix.c` cannot serve
/// here: it builds its interface list in the *caller's* buffer, so the triples live
/// on the application heap and never appear in any mapping of the provider object
/// that the scan reads (measured: see the task report).
const INTERFACE_ARRAY_FIXTURE: &str = r#"
typedef unsigned char CK_BYTE;
typedef unsigned long CK_ULONG;
typedef unsigned long CK_RV;
typedef unsigned long CK_FLAGS;
typedef struct { CK_BYTE major; CK_BYTE minor; } CK_VERSION;
typedef struct { char *pInterfaceName; void *pFunctionList; CK_FLAGS flags; } CK_INTERFACE;
typedef struct { CK_VERSION version; void *functions[68]; } Table;

#define CKR_OK 0UL
#define S(n) static CK_RV s##n(void) { return CKR_OK; }
#define S10(m) S(m##0) S(m##1) S(m##2) S(m##3) S(m##4) S(m##5) S(m##6) S(m##7) S(m##8) S(m##9)
S10(0) S10(1) S10(2) S10(3) S10(4) S10(5)
S(60) S(61) S(62) S(63) S(64) S(65) S(66) S(67)
#define L10(m) s##m##0, s##m##1, s##m##2, s##m##3, s##m##4, s##m##5, s##m##6, s##m##7, s##m##8, s##m##9

static Table published_table = {
    {2, 40},
    {L10(0), L10(1), L10(2), L10(3), L10(4), L10(5),
     s60, s61, s62, s63, s64, s65, s66, s67}
};

static char standard_name[] = "PKCS 11";
static char vendor_name[] = "Acme Vendor ABI";

static CK_INTERFACE published[] = {
    {standard_name, &published_table, 0},
    {vendor_name, &published_table, 0x55},
};

void p11scope_set_vendor_name(char *name) { published[1].pInterfaceName = name; }

CK_RV C_GetFunctionList(void **out) {
    if (!out) return 1;
    *out = &published_table;
    return CKR_OK;
}

CK_RV C_GetInterface(void *name, void *version, void **out, CK_FLAGS flags) {
    (void)name; (void)version; (void)flags;
    if (!out) return 1;
    *out = &published[0];
    return CKR_OK;
}
"#;

#[test]
fn interfaces_are_recorded_with_their_name_class() {
    let _guard = serial_guard();
    let dir = tmp("scan-interfaces");
    let source = dir.join("interface_array.c");
    std::fs::write(&source, INTERFACE_ARRAY_FIXTURE).unwrap();
    let so = compile(&dir, "ifaces", &source, &[]);
    load_and_populate(&so);

    let ScanOutcome::Scanned { modules, .. } = scan_self(std::slice::from_ref(&so)) else {
        panic!("scan must be available")
    };
    let module = modules
        .iter()
        .find(|m| m.path.ends_with("ifaces.so"))
        .unwrap();
    assert!(
        !module.tables.is_empty(),
        "the published 2.40 table must be found first: {module:?}"
    );
    assert!(
        module
            .interfaces
            .iter()
            .any(|i| i.name_class == "exact_standard"
                && i.name_lossy.as_deref() == Some("PKCS 11")),
        "the fixture publishes a \"PKCS 11\" interface: {:?}",
        module.interfaces
    );
    assert!(
        module
            .interfaces
            .iter()
            .any(|i| i.name_class == "other" && i.name_lossy.as_deref() == Some("Acme Vendor ABI")),
        "the fixture publishes a vendor-named interface too: {:?}",
        module.interfaces
    );
    // Every accepted triple must name a table this scan actually decoded.
    assert!(
        module
            .interfaces
            .iter()
            .all(|i| i.table.is_some_and(|index| index < module.tables.len())),
        "{:?}",
        module.interfaces
    );
}
