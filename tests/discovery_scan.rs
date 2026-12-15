//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The scan's oracle is the offline helper: for the same provider loaded in this
//! process, every table entry the scan finds must have the offset
//! `p11scope-discover` computes. Both run in-process here; the helper dlopens the
//! fixture (test-only — the observer itself never does).
//!
use p11scope::discovery::hooks::HookRegistry;
use p11scope::discovery::scan::{
    CaptureWorkBudget, ScanLimits, ScanOutcome, ScanRequest, ScannedTable, scan_pid,
};
use p11scope_manifest::manifest::{
    FunctionRecord, Manifest, Resolution, SurfaceRecord, SurfaceSource, Version, WalkOutcome,
};
use p11scope_manifest::maps::{Device, MapEntry, ObjectKey};
use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

mod support;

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

#[test]
fn interface_names_do_not_cross_readable_vmas() {
    let _guard = serial_guard();
    const PREFIX: &[u8] = b"EDGE";
    const ADJACENT: &[u8] = b"ADJACENT_SECRET\0";

    let dir = tmp("scan-interface-vma-boundary");
    let source = dir.join("interface_array.c");
    std::fs::write(&source, INTERFACE_ARRAY_FIXTURE).unwrap();
    let so = compile(&dir, "vma-ifaces", &source, &[]);
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize };
    assert!(page.is_power_of_two());

    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&so)
        .unwrap();
    let first_offset = file.metadata().unwrap().len().next_multiple_of(page as u64);
    file.set_len(first_offset + 3 * page as u64).unwrap();
    file.write_all_at(PREFIX, first_offset + page as u64 - PREFIX.len() as u64)
        .unwrap();
    file.write_all_at(ADJACENT, first_offset + 2 * page as u64)
        .unwrap();

    let reserved = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            2 * page,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(reserved, libc::MAP_FAILED);
    let first = unsafe {
        libc::mmap(
            reserved,
            page,
            libc::PROT_READ,
            libc::MAP_PRIVATE | libc::MAP_FIXED,
            file.as_raw_fd(),
            first_offset as libc::off_t,
        )
    };
    assert_eq!(first, reserved);
    let second_address = unsafe { reserved.cast::<u8>().add(page).cast() };
    let second = unsafe {
        libc::mmap(
            second_address,
            page,
            libc::PROT_READ,
            libc::MAP_PRIVATE | libc::MAP_FIXED,
            file.as_raw_fd(),
            (first_offset + 2 * page as u64) as libc::off_t,
        )
    };
    assert_eq!(second, second_address);
    let name = unsafe { reserved.cast::<u8>().add(page - PREFIX.len()) };

    load_and_populate(&so);
    let path = std::ffi::CString::new(so.to_str().unwrap()).unwrap();
    let handle = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
    assert!(!handle.is_null());
    let symbol = std::ffi::CString::new("p11scope_set_vendor_name").unwrap();
    let setter = unsafe { libc::dlsym(handle, symbol.as_ptr()) };
    assert!(!setter.is_null());
    let setter: extern "C" fn(*mut libc::c_char) = unsafe { std::mem::transmute(setter) };
    setter(name.cast());

    let maps = p11scope_manifest::maps::parse_maps(
        &std::fs::read(format!("/proc/{}/maps", std::process::id())).unwrap(),
    )
    .unwrap();
    let name_address = name as u64;
    let containing = maps
        .iter()
        .find(|entry| entry.start <= name_address && name_address < entry.end)
        .unwrap();
    assert_eq!(containing.end, name_address + PREFIX.len() as u64);
    let adjacent = maps
        .iter()
        .find(|entry| entry.start == containing.end)
        .unwrap();
    assert_eq!(
        (adjacent.device, adjacent.inode),
        (containing.device, containing.inode)
    );

    let outcome = scan_self(std::slice::from_ref(&so));
    assert_eq!(unsafe { libc::munmap(reserved, 2 * page) }, 0);
    let module = outcome
        .modules()
        .iter()
        .find(|module| module.path.ends_with("vma-ifaces.so"))
        .unwrap();
    let boundary = module
        .interfaces
        .iter()
        .find(|interface| interface.flags == 0x55)
        .unwrap();
    assert_eq!(boundary.name_class, "unreadable");
    assert_eq!(boundary.name_lossy, None);

    let text = p11scope::inspect::render_text(
        std::process::id(),
        &outcome,
        &p11scope::discovery::identity::PinnedObjects::empty(),
    );
    assert!(
        !text.contains("EDGE"),
        "unterminated prefix became a name: {text}"
    );
    assert!(
        !text.contains("ADJACENT_SECRET"),
        "adjacent VMA bytes became a name: {text}"
    );
}

#[test]
fn a_table_less_object_and_a_non_elf_hint_produce_no_module_and_no_panic() {
    let _guard = serial_guard();
    let dir = tmp("scan-negative");
    let plain = dir.join("plain.so");
    let c = dir.join("plain.c");
    std::fs::write(&c, "int unrelated(void){return 1;}\n").unwrap();
    assert!(
        Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&plain)
            .arg(&c)
            .status()
            .unwrap()
            .success()
    );
    load_and_populate_ignoring_missing_entry(&plain);

    let ScanOutcome::Scanned { modules, .. } = scan_self(std::slice::from_ref(&plain)) else {
        panic!("scan must be available")
    };
    // The hint is honoured, so the object is identified; it just has nothing in it.
    let module = modules
        .iter()
        .find(|m| m.path.ends_with("plain.so"))
        .expect("a hinted object that is mapped must be identified");
    assert!(
        module.tables.is_empty() && module.interfaces.is_empty() && module.exports.is_empty(),
        "an object with no table must yield no tables: {module:?}"
    );

    let text = dir.join("not-elf.so");
    std::fs::write(&text, b"not an elf at all\n").unwrap();
    let ScanOutcome::Scanned { skipped, .. } = scan_self(std::slice::from_ref(&text)) else {
        panic!("scan must be available")
    };
    // The hint names a file that is not mapped at all: recorded, never fatal.
    assert!(
        skipped.iter().any(|s| s.subject.contains("not-elf.so")),
        "{skipped:?}"
    );
}

fn load_and_populate_ignoring_missing_entry(so: &Path) {
    let c = std::ffi::CString::new(so.to_str().unwrap()).unwrap();
    let handle = unsafe { libc::dlopen(c.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
    assert!(!handle.is_null(), "dlopen {}", so.display());
}

/// A version word at the end of file-backed data does not satisfy the detector's
/// complete-body clause and therefore is not evidence of a truncated table.
#[test]
fn a_table_header_running_past_file_backed_data_is_silently_ignored() {
    let _guard = serial_guard();
    let dir = tmp("scan-truncated");
    let so = build_fixture(&dir, "truncated", &["-DMATRIX_INTERFACES=0"]);
    load_and_populate(&so);
    let ScanOutcome::Scanned {
        modules, skipped, ..
    } = scan_self(std::slice::from_ref(&so))
    else {
        panic!("scan must be available")
    };
    // The tables that do fit are still found, so this is not a wholesale failure.
    let module = modules
        .iter()
        .find(|m| m.path.ends_with("truncated.so"))
        .unwrap();
    assert!(!module.tables.is_empty(), "{module:?}");
    assert!(
        !skipped.iter().any(|s| s.reason.contains("extends past")),
        "a version word without its complete pointer body is not a candidate: {skipped:?}"
    );
}

/// The same obligation with no hint in sight. An object that exports a registry
/// entry point is one the *tool itself* classified as a provider: it reaches
/// `discovery[]` and `capture.modules[]` as a module this capture observed. If
/// its table is built at run time, nothing was ever probed in it — and with no
/// entry to skip, no attach to fail and no counter to raise, a capture that
/// found any other provider publishes COMPLETE over the gap.
#[test]
fn an_unhinted_object_the_tool_called_a_provider_says_when_it_yielded_no_table() {
    let _guard = serial_guard();
    let dir = tmp("scan-unhinted-empty");
    let so = dir.join("tableless.so");
    let c = dir.join("tableless.c");
    std::fs::write(
        &c,
        "unsigned long C_GetFunctionList(void **out){ (void)out; return 5; }\n",
    )
    .unwrap();
    assert!(
        Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&c)
            .status()
            .unwrap()
            .success()
    );
    load_and_populate_ignoring_missing_entry(&so);
    let ScanOutcome::Scanned {
        modules, skipped, ..
    } = scan_self(&[])
    else {
        panic!("scan must be available")
    };
    assert!(
        modules
            .iter()
            .any(|m| m.path.ends_with("tableless.so") && m.tables.is_empty()),
        "the export makes it a module this capture reports: {modules:?}"
    );
    // The no-table reason quotes the module's own path in its discover
    // hint; judge the wording around it, not the fixture directory name.
    let reasons: Vec<String> = skipped
        .iter()
        .filter(|s| s.subject.ends_with("tableless.so"))
        .map(|s| s.reason.replace(s.subject.as_str(), "<module>"))
        .collect();
    assert!(
        reasons.iter().any(|r| r.contains("no function table")),
        "a provider that yielded no table must say so: {skipped:?}"
    );
    assert!(
        !reasons.iter().any(|r| r.contains("hint")),
        "nobody hinted this module; no reason may claim one: {reasons:?}"
    );
}

#[test]
fn a_hinted_object_with_no_table_says_so() {
    let _guard = serial_guard();
    let dir = tmp("scan-hinted-empty");
    let plain = dir.join("empty.so");
    let c = dir.join("empty.c");
    std::fs::write(&c, "int unrelated(void){return 1;}\n").unwrap();
    assert!(
        Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&plain)
            .arg(&c)
            .status()
            .unwrap()
            .success()
    );
    load_and_populate_ignoring_missing_entry(&plain);
    let ScanOutcome::Scanned { skipped, .. } = scan_self(std::slice::from_ref(&plain)) else {
        panic!("scan must be available")
    };
    assert!(
        skipped
            .iter()
            .any(|s| s.subject.ends_with("empty.so") && s.reason.contains("--module hint")),
        "an explicitly named module that yielded nothing must be explained: {skipped:?}"
    );
}

/// The readable non-executable bytes the scan would snapshot for `so`, as the scan
/// itself counts them — used to size a budget that admits exactly one object.
fn readable_data_bytes(so: &Path) -> u64 {
    readable_data_bytes_for(std::process::id(), so)
}

fn readable_data_bytes_for(pid: u32, so: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt as _;
    let inode = std::fs::metadata(so).unwrap().ino();
    let maps =
        p11scope_manifest::maps::parse_maps(&std::fs::read(format!("/proc/{pid}/maps")).unwrap())
            .unwrap();
    maps.iter()
        .filter(|m| m.inode == inode && m.permissions[0] == b'r' && m.permissions[2] != b'x')
        .map(|m| m.end - m.start)
        .sum()
}

fn maps_snapshot_bytes() -> u64 {
    u64::try_from(std::fs::read("/proc/self/maps").unwrap().len())
        .expect("/proc/self/maps length fits in u64")
}

/// The ELF bytes the raw scan charges (structural tables with section-name
/// classification, plus the open's hash-proof meter) — sizes a budget
/// that admits exactly one object.
fn elf_table_bytes(so: &Path) -> u64 {
    let (file, hooks) = (std::fs::File::open(so).unwrap(), HookRegistry::builtin());
    let (wanted, len) = (hooks.names(), file.metadata().unwrap().len());
    let (facts, proof) = p11scope_manifest::elf::ProofMeter::tallied(|m| {
        p11scope_manifest::elf::read_raw_scan_facts_bounded(&file, &wanted, len, m)
    });
    facts.unwrap().structural_bytes + proof.bytes
}

#[test]
fn the_per_capture_byte_cap_accumulates_across_objects() {
    use std::io::Read as _;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let _guard = serial_guard();
    let dir = tmp("scan-capture-cap");
    let first = build_fixture(&dir, "budget-a", &["-DMATRIX_INTERFACES=0"]);
    let second = build_fixture(&dir, "budget-b", &["-DMATRIX_INTERFACES=0"]);
    let driver = dir.join("driver");
    assert!(
        Command::new("gcc")
            .args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-o"])
            .arg(&driver)
            .arg(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/fixtures/live-discovery-driver.c")
            )
            .args(["-ldl", "-pthread"])
            .status()
            .unwrap()
            .success()
    );
    let mut child = support::ChildGuard::new(
        Command::new(&driver)
            .arg("dlopen")
            .args([&first, &second])
            .env_clear()
            .env("P11SCOPE_FIXTURE_INTERFACES", "0")
            .env("P11SCOPE_FIXTURE_POST_GATE", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    let pid = child.child.id();
    let mut stderr = child.child.stderr.take().unwrap();
    let mut readiness = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !readiness.ends_with(b"P11SCOPE_FIXTURE driver done\n") {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(!remaining.is_zero() && readiness.len() < 4096);
        assert!(support::poll_fd(stderr.as_raw_fd(), remaining).unwrap());
        let mut byte = [0];
        assert_eq!(
            stderr.read(&mut byte).unwrap(),
            1,
            "fixture exited before ready"
        );
        readiness.extend_from_slice(&byte);
    }
    let hooks = HookRegistry::builtin();
    let hints = [first.clone(), second.clone()];
    let request = ScanRequest {
        pid,
        hints: &hints,
        hooks: &hooks,
    };
    // The native child blocks with both providers loaded, so test-worker maps
    // cannot alter acquisition costs between these scans. Measure all identity
    // work, then remove the final object's data allowance. The replay cannot
    // finish maps B, so both decoded objects keep with the failure named
    // (data-always, controller R1) — never an empty view.
    let mut calibration_budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: 64 * 1024 * 1024,
        total_bytes: 512 * 1024 * 1024,
    });
    let calibration = scan_pid(&request, &mut calibration_budget).unwrap();
    let calibrated = calibration.modules();
    assert_eq!(calibrated.len(), 2);
    for hint in &hints {
        assert!(calibrated.iter().any(|m| Path::new(&m.path) == hint));
    }
    assert!(
        calibrated
            .iter()
            .all(|m| !m.tables.is_empty() && m.interfaces.is_empty()),
        "both fixtures must have tables and no auxiliary interface reads"
    );
    assert!(
        calibration.skipped().is_empty(),
        "{:?}",
        calibration.skipped()
    );
    let last = &calibrated[1];
    let last_data_bytes = readable_data_bytes_for(pid, Path::new(&last.path));
    assert!(last_data_bytes > 0);
    let total_bytes = calibration_budget
        .attempted_io_bytes()
        .checked_sub(last_data_bytes)
        .expect("the completed scan charged the final object's mapped data");
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: 64 * 1024 * 1024,
        total_bytes,
    });
    let outcome = scan_pid(&request, &mut budget).unwrap();
    let ScanOutcome::Scanned {
        modules, skipped, ..
    } = &outcome
    else {
        panic!("scan must be available")
    };
    // Data-always (controller R1): the IO-starved bracket keeps what the
    // scan decoded. The first-scanned object decoded fully before the
    // allowance ran out; the second keeps unproven and unfinished.
    assert_eq!(
        modules.len(),
        2,
        "both decoded objects keep past an IO-starved bracket: {modules:?}"
    );
    let first_path = Path::new(&calibrated[0].path);
    let first = modules
        .iter()
        .find(|m| Path::new(&m.path) == first_path)
        .expect("the fully decoded object keeps");
    assert!(
        !first.tables.is_empty(),
        "the first object decoded before exhaustion: {first:?}"
    );
    assert!(
        modules.iter().all(|m| !m.tables_scan_finished),
        "kept modules never claim a finished tables scan: {modules:?}"
    );
    assert!(
        skipped
            .iter()
            .any(|skip| skip.reason.contains("capture attempted-I/O ceiling")),
        "{skipped:?}"
    );
    assert!(
        skipped.iter().any(|skip| skip
            .reason
            .starts_with("memory scan refused: final mapping validation unavailable")),
        "{skipped:?}"
    );
    assert_eq!(budget.attempted_io_bytes(), total_bytes);
    child
        .terminate()
        .expect("reap the blocked native scan fixture");
}

#[test]
fn separate_process_scans_cannot_renew_the_capture_byte_budget() {
    let _guard = serial_guard();
    let dir = tmp("scan-shared-capture-cap");
    let first = build_fixture(&dir, "shared-a", &["-DMATRIX_INTERFACES=0"]);
    let second = build_fixture(&dir, "shared-b", &["-DMATRIX_INTERFACES=0"]);
    load_and_populate(&first);
    load_and_populate(&second);
    let object_bytes = readable_data_bytes(&first);
    let elf_bytes = elf_table_bytes(&first).max(elf_table_bytes(&second));
    assert!(elf_bytes < std::fs::metadata(&first).unwrap().len());
    assert_eq!(object_bytes, readable_data_bytes(&second));
    let total_bytes = maps_snapshot_bytes()
        .checked_mul(2)
        .and_then(|bytes| {
            bytes.checked_add(std::fs::read("/proc/self/mountinfo").unwrap().len() as u64)
        })
        .and_then(|bytes| bytes.checked_add(elf_bytes))
        .and_then(|bytes| bytes.checked_add(object_bytes))
        .and_then(|bytes| bytes.checked_add(1)) // room to establish maps B EOF
        .expect("capture byte budget fits in u64");
    let hooks = HookRegistry::builtin();
    let limits = ScanLimits {
        per_object_bytes: 64 * 1024 * 1024,
        total_bytes,
    };
    let mut budget = CaptureWorkBudget::new(limits);
    let first_outcome = scan_pid(
        &ScanRequest {
            pid: std::process::id(),
            hints: &[first],
            hooks: &hooks,
        },
        &mut budget,
    )
    .unwrap();
    let second_outcome = scan_pid(
        &ScanRequest {
            pid: std::process::id(),
            hints: &[second],
            hooks: &hooks,
        },
        &mut budget,
    )
    .unwrap();
    assert!(first_outcome.modules().iter().any(|m| !m.tables.is_empty()));
    assert!(
        second_outcome.modules().iter().all(|m| m.tables.is_empty())
            && second_outcome
                .skipped()
                .iter()
                .any(|skip| skip.reason.contains("capture attempted-I/O ceiling")),
        "a later process scan must not receive a fresh capture allowance: {second_outcome:?}"
    );
}

/// The version-matrix fixture plus a `pad_bytes` *initialized* data tail, so
/// the readable file-backed data exceeds the per-object cap under test. BSS
/// would not do: uninitialized pages are anonymous, not attributed to the
/// object.
fn build_padded_fixture(dir: &Path, name: &str, pad_bytes: u64) -> PathBuf {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("crates/discover/tests/fixture/version_matrix.c");
    let pad = dir.join(format!("{name}-pad.c"));
    std::fs::write(
        &pad,
        format!("char a5_sparse_pad[{pad_bytes}] = {{ 1 }};\n"),
    )
    .unwrap();
    let so = dir.join(format!("{name}.so"));
    let ok = Command::new("gcc")
        .args(["-shared", "-fPIC", "-o"])
        .arg(&so)
        .arg(&source)
        .arg(&pad)
        .arg("-DMATRIX_INTERFACES=0")
        .status()
        .unwrap()
        .success();
    assert!(ok, "gcc failed for {name}");
    so
}

#[test]
fn per_operation_allowance_degrades_as_a_named_gap_not_a_size_refusal() {
    let _guard = serial_guard();
    let dir = tmp("scan-cap");
    // Admit earlier mount-table identity work, then exhaust the allowance
    // one byte short of the full data snapshot (v0.8.0: no whole-size
    // gate; reads degrade incrementally). The sparse export check itself
    // is ungated, so the module is still identified by its exports, and
    // the nearly complete snapshot still decodes its tables.
    // The per-operation allowance also bounds the mount-table read, so the
    // pad must dominate this host's table: a fixed 256 KiB pad failed the
    // precondition below on a host with a larger mountinfo.
    let mountinfo_bytes = u64::try_from(std::fs::read("/proc/self/mountinfo").unwrap().len())
        .expect("mountinfo length fits in u64");
    let so = build_padded_fixture(&dir, "capped", (256 * 1024).max(4 * mountinfo_bytes));
    load_and_populate(&so);
    let file_bytes = std::fs::metadata(&so).unwrap().len();
    let data_bytes = readable_data_bytes(&so);
    assert!(
        data_bytes > 64 * 1024,
        "the pad must dominate: {data_bytes}"
    );
    let per_object_bytes = file_bytes
        .min(data_bytes)
        .checked_sub(1)
        .unwrap()
        .max(mountinfo_bytes);
    assert!(
        per_object_bytes < data_bytes,
        "the allowance must bite the data snapshot: {per_object_bytes} < {data_bytes}"
    );
    let hooks = HookRegistry::builtin();
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes,
        total_bytes: 512 * 1024 * 1024,
    });
    let outcome = scan_pid(
        &ScanRequest {
            pid: std::process::id(),
            hints: std::slice::from_ref(&so),
            hooks: &hooks,
        },
        &mut budget,
    )
    .unwrap();
    let ScanOutcome::Scanned {
        modules, skipped, ..
    } = outcome
    else {
        panic!("scan must be available")
    };
    assert!(
        modules.iter().any(|m| m.path.ends_with("capped.so")),
        "the export check passes, so the module is identified: {modules:?}"
    );
    assert!(
        modules
            .iter()
            .filter(|m| m.path.ends_with("capped.so"))
            .all(|m| !m.tables.is_empty()),
        "a nearly complete snapshot still yields tables: {modules:?}"
    );
    assert!(
        skipped.iter().any(|skip| {
            skip.subject.ends_with("capped.so")
                && skip.reason.contains("per-object I/O allowance reached")
        }),
        "the exhausted allowance keeps its named gap: {skipped:?}"
    );
    assert!(
        skipped
            .iter()
            .all(|skip| !skip.reason.contains("too_large")),
        "no size wording may remain: {skipped:?}"
    );
    let mut exact_budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: data_bytes,
        total_bytes: 512 * 1024 * 1024,
    });
    let exact = scan_pid(
        &ScanRequest {
            pid: std::process::id(),
            hints: std::slice::from_ref(&so),
            hooks: &hooks,
        },
        &mut exact_budget,
    )
    .unwrap();
    assert!(exact.skipped().is_empty(), "{:?}", exact.skipped());
    assert_eq!(exact.modules().len(), 1);
    assert_eq!(Path::new(&exact.modules()[0].path), so);
    assert!(!exact.modules()[0].tables.is_empty());
}

#[test]
fn scan_budget_charges_only_the_prefix_read_before_aggregate_exhaustion() {
    let _guard = serial_guard();
    let dir = tmp("scan-prefix-budget");
    let so = build_fixture(&dir, "prefix-capped", &["-DMATRIX_INTERFACES=0"]);
    load_and_populate(&so);
    let total_bytes = maps_snapshot_bytes()
        .checked_add(elf_table_bytes(&so))
        .and_then(|bytes| bytes.checked_add(readable_data_bytes(&so) - 1))
        .expect("capture byte budget fits in u64");
    let hooks = HookRegistry::builtin();
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: 64 * 1024 * 1024,
        total_bytes,
    });
    let outcome = scan_pid(
        &ScanRequest {
            pid: std::process::id(),
            hints: &[so],
            hooks: &hooks,
        },
        &mut budget,
    )
    .unwrap();
    assert_eq!(
        budget.attempted_io_bytes(),
        total_bytes,
        "only the bytes actually read before the next refused read are charged"
    );
    // Data-always (controller R1): the IO-starved bracket keeps what the
    // scan decoded, unfinished, with the failure named — never an empty view.
    assert_eq!(
        outcome.modules().len(),
        1,
        "the decoded object keeps past an IO-starved bracket: {:?}",
        outcome.modules()
    );
    assert!(
        outcome.modules()[0].tables.is_empty(),
        "the one-byte-short snapshot decoded no table: {:?}",
        outcome.modules()
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.subject == outcome.modules()[0].path
                && skip.reason.contains("capture attempted-I/O ceiling")),
        "the short data read stays named on its module: {:?}",
        outcome.skipped()
    );
    assert!(
        !outcome.modules()[0].tables_scan_finished,
        "a kept module never claims a finished tables scan: {:?}",
        outcome.modules()
    );
    assert!(
        outcome.skipped().iter().any(|skip| skip
            .reason
            .starts_with("memory scan refused: final mapping validation unavailable")),
        "{:?}",
        outcome.skipped()
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains("capture") && skip.reason.contains("ceiling")),
        "the unread remainder must be explicit: {:?}",
        outcome.skipped()
    );
}

/// An unreadable `/proc/<pid>/mem` costs the tables, never the object inventory and
/// never the call (spec §4.1 step 3, §4.9). The target is a same-uid *non-descendant*,
/// which `ptrace_scope >= 1` refuses; the expected outcome is derived from the live
/// configuration rather than assumed, exactly as `proc_access.rs` does.
#[test]
fn an_unreadable_proc_mem_is_reported_as_unavailable_not_as_an_error() {
    let mut decoy = support::MatchingDecoy::spawn().expect("launch matching-command decoy");
    let target = support::SameUidNonDescendant::spawn().expect("launch detached target");
    let pid = target.pid();

    let exe = std::fs::read_link(format!("/proc/{pid}/exe")).expect("target exe link");
    assert!(support::is_sleep(&exe));
    // The launcher proves exec, which can precede relocation/RELRO. This
    // inventory control requires sleep to have finished startup and blocked.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        if stat
            .rsplit_once(") ")
            .is_some_and(|(_, rest)| rest.starts_with("S "))
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "target did not enter sleep"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    let raw_mem_errno = std::fs::File::open(format!("/proc/{pid}/mem"))
        .err()
        .and_then(|error| error.raw_os_error());
    let hooks = HookRegistry::builtin();
    let mut budget = CaptureWorkBudget::default();
    let outcome = scan_pid(
        &ScanRequest {
            pid,
            hints: std::slice::from_ref(&exe),
            hooks: &hooks,
        },
        &mut budget,
    );
    let outcome = outcome.expect("an unreadable /proc/<pid>/mem is never fatal");
    assert!(
        decoy.is_alive().unwrap(),
        "scan target cleanup touched decoy"
    );
    let scope: i32 = std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
        .map(|s| s.trim().parse().unwrap_or(0))
        .unwrap_or(0);
    let is_root = unsafe { libc::geteuid() } == 0;
    let refused = if is_root { scope > 2 } else { scope > 0 };
    eprintln!(
        "MEASURED: euid_root={is_root}, ptrace_scope={scope}, raw_mem_errno={raw_mem_errno:?}, outcome={:?}",
        outcome.unavailable_reason()
    );
    if refused {
        assert!(matches!(raw_mem_errno, Some(libc::EACCES | libc::EPERM)));
    } else {
        assert_eq!(raw_mem_errno, None, "the healthy memory open must succeed");
    }
    assert_eq!(
        outcome.unavailable_reason(),
        refused.then_some("ptrace"),
        "ptrace_scope={scope}, euid_root={is_root}"
    );
    // Either way the hinted object is identified from maps + .dynsym alone.
    let module = outcome
        .modules()
        .iter()
        .find(|m| m.path == exe.display().to_string())
        .unwrap_or_else(|| panic!("{} must still be identified: {outcome:?}", exe.display()));
    if refused {
        assert!(
            module.tables.is_empty() && module.interfaces.is_empty(),
            "no memory was read, so nothing may be claimed: {module:?}"
        );
        assert!(
            outcome
                .skipped()
                .iter()
                .any(|s| s.subject == format!("/proc/{pid}/mem")),
            "the refusal itself must be recorded: {:?}",
            outcome.skipped()
        );
    }
}

#[test]
fn softhsm_if_installed_is_discovered_without_false_positives() {
    let _guard = serial_guard();
    let module = Path::new("/usr/lib/softhsm/libsofthsm2.so");
    if !module.exists() {
        eprintln!("SKIP: SoftHSM2 not installed");
        return;
    }
    load_and_populate(module);
    let ScanOutcome::Scanned { modules, .. } = scan_self(&[module.to_path_buf()]) else {
        panic!("scan must be available")
    };
    let found = modules
        .iter()
        .find(|m| m.path.contains("libsofthsm2.so"))
        .expect("SoftHSM2 must be discovered");
    assert!(
        !found.tables.is_empty(),
        "SoftHSM2 must expose at least one table"
    );
    let expected = helper_offsets(module);
    let mut checked = 0usize;
    for table in &found.tables {
        for entry in &table.entries {
            if let Some(want) = expected.get(entry.name) {
                assert_eq!(
                    entry.file_offset, *want,
                    "{} offset disagrees with the helper",
                    entry.name
                );
                checked += 1;
            }
        }
    }
    eprintln!(
        "softhsm: {} tables, {checked} entries cross-checked against the helper",
        found.tables.len()
    );
    // Without this the loop above could agree with the helper vacuously.
    assert!(
        checked >= 60,
        "a 2.40 table has 68 slots; only {checked} were cross-checked"
    );
}

#[test]
fn inspect_renders_a_scanned_fixture_end_to_end() {
    let _guard = serial_guard();
    let dir = tmp("inspect-e2e");
    let so = build_fixture(&dir, "inspected", &["-DMATRIX_INTERFACES=0"]);
    load_and_populate(&so);
    let hooks = HookRegistry::builtin();
    let mut budget = CaptureWorkBudget::default();
    let outcome = scan_pid(
        &ScanRequest {
            pid: std::process::id(),
            hints: std::slice::from_ref(&so),
            hooks: &hooks,
        },
        &mut budget,
    )
    .unwrap();
    let (pinned, _) = p11scope::discovery::identity::pin_scanned_objects(
        std::process::id(),
        outcome.modules(),
        &mut budget,
    )
    .unwrap();
    let text = p11scope::inspect::render_text(std::process::id(), &outcome, &pinned);
    assert!(text.contains("inspected.so"), "{text}");
    // The per-table version is verbose-only since CLI-1 (concise keeps
    // one line per provider); the same fact through its detail channel.
    let verbose = p11scope::inspect::render_text_with_verbosity(
        std::process::id(),
        &outcome,
        &pinned,
        p11scope::cli::TextVerbosity::Verbose,
    );
    assert!(verbose.contains("2.40"), "{verbose}");
    let json = p11scope::inspect::render_json(std::process::id(), &outcome, &pinned);
    assert_eq!(json["schema"], "p11scope/inspect/v1");
    assert!(
        json["modules"][0]["identity"]["sha256"]
            .as_str()
            .unwrap()
            .len()
            == 64
    );
}
