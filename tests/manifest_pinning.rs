//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
use p11scope::discovery::refresh_queue::RetirementProof;
use p11scope::discovery::scan::{CaptureWorkBudget, ScanLimits};
use p11scope::manifest_input::{MAX_MANIFEST_BYTES, read_manifest};
use p11scope::process::{MountNamespaceId, ProcessView, ProcessViewId};
use p11scope_discover::discover::discover as discover_provider;
use p11scope_manifest::identity::{IdentityKind, ObjectIdentity};
use p11scope_manifest::manifest::*;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use support::DieWithParent as _;

#[allow(dead_code)]
mod support;

#[path = "../src/test_support/split_sources.rs"]
mod split_sources;

static CC_LOCK: Mutex<()> = Mutex::new(());
static DISCOVER_FIXTURE_ID: AtomicUsize = AtomicUsize::new(0);

fn current_mount_namespace() -> MountNamespaceId {
    let metadata = std::fs::metadata("/proc/self/ns/mnt").unwrap();
    MountNamespaceId {
        device: metadata.dev(),
        inode: metadata.ino(),
    }
}

fn tmpdir(name: &str) -> PathBuf {
    let d =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Build a .so with a caller-chosen build-id so two builds differ.
fn cc_so(dir: &Path, name: &str, body: &str) -> PathBuf {
    let _guard = CC_LOCK.lock().unwrap();
    let src = dir.join(format!("{name}.c"));
    std::fs::write(&src, body).unwrap();
    let so = dir.join(format!("{name}.so"));
    assert!(
        Command::new("gcc")
            .args(["-shared", "-fPIC", "-Wl,--build-id=sha1", "-o"])
            .arg(&so)
            .arg(&src)
            .status()
            .unwrap()
            .success()
    );
    so
}

fn discover_fixture(mode: &str) -> PathBuf {
    let _guard = CC_LOCK.lock().unwrap();
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "manifest-discover-{mode}-{}-{}",
        std::process::id(),
        DISCOVER_FIXTURE_ID.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("crates/discover/tests/fixture");
    let helper = dir.join("helper.so");
    let provider = dir.join("provider.so");
    let mut helper_command = Command::new("gcc");
    helper_command
        .args(["-shared", "-fPIC", "-Wl,-soname,helper.so", "-o"])
        .arg(&helper)
        .arg(fixture.join("helper.c"));
    if mode == "outside" {
        let outside = dir.join("outside.c");
        std::fs::write(
            &outside,
            "typedef unsigned long CK_RV; CK_RV C_GetInterface(void*a,void*b,void**c,unsigned long d){(void)a;(void)b;(void)c;(void)d;__builtin_trap();}\n",
        )
        .unwrap();
        helper_command.arg(outside);
    }
    assert!(helper_command.status().unwrap().success());
    let mut provider_command = Command::new("gcc");
    provider_command
        .args(["-shared", "-fPIC", "-o"])
        .arg(&provider)
        .arg(fixture.join("provider.c"))
        .arg(&helper);
    match mode {
        "conflict" => {
            provider_command.arg("-DCONFLICT_FIXTURE=1");
        }
        "post-failure" => {
            provider_command.arg("-DPOST_FAILURE_FIXTURE=1");
        }
        "absent" | "outside" => {
            provider_command.arg("-DNO_GET_INTERFACE=1");
        }
        "unknown-flags" => {
            provider_command.arg("-DUNKNOWN_FLAGS_FIXTURE=1");
        }
        "short-table" => {
            provider_command.arg("-DSHORT_TABLE_FIXTURE=1");
        }
        "interface-only" => {
            provider_command.arg("-DINTERFACE_ONLY_FIXTURE=1");
        }
        "normal" => {}
        other => panic!("unknown fixture mode {other}"),
    }
    assert!(
        provider_command
            .arg(format!("-Wl,-rpath,{}", dir.display()))
            .status()
            .unwrap()
            .success()
    );
    provider
}

fn compatibility_fixture(name: &str, defines: &[String]) -> PathBuf {
    let _guard = CC_LOCK.lock().unwrap();
    let dir = tmpdir("manifest-compatibility");
    let provider = dir.join(format!("{name}.so"));
    assert!(
        Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&provider)
            .arg(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("crates/discover/tests/fixture/version_matrix.c")
            )
            .args(defines)
            .status()
            .unwrap()
            .success()
    );
    provider
}

#[test]
fn provider_compatibility_prefixes_validate_and_plan_without_invented_nulls() {
    for (major, minor, words, populated) in [
        (2, 0, 68, 67),
        (3, 0, 68, 67),
        (3, 1, 68, 67),
        (3, 2, 68, 67),
        (4, 19, 68, 27),
        (0, 255, 68, -1),
        (2, 0, 67, 0),
        (3, 2, 3, 0),
        (3, 2, 0, -1),
    ] {
        let name = format!("legacy-{major}-{minor}-{words}-{populated}");
        let provider = compatibility_fixture(
            &name,
            &[
                format!("-DLEGACY_MAJOR={major}"),
                format!("-DLEGACY_MINOR={minor}"),
                format!("-DMAPPED_LEGACY_WORDS={words}"),
                format!("-DSPARSE_LEGACY={populated}"),
                "-DMATRIX_INTERFACES=0".into(),
                "-DLEGACY_PADDING=1".into(),
            ],
        );
        let manifest = discover_provider(&provider).unwrap();
        let surface = &manifest.surfaces[0];
        assert_eq!(surface.functions.len(), words, "{name}");
        assert_eq!(surface.version, Some(Version { major, minor }));
        let partial = words < 68;
        assert_eq!(
            matches!(surface.walk, WalkOutcome::Unreadable { .. }),
            partial,
            "{name}"
        );
        let problems = p11scope::manifest_input::validate_structure(&manifest);
        assert!(problems.is_empty(), "{name}: {problems:?}");
        let pins = p11scope::discovery::identity::pin_manifest_objects(&manifest).unwrap();
        let plan = p11scope::plan::build_from_sources(&[], std::slice::from_ref(&manifest), &pins);
        assert_eq!(plan.entries_seen, words, "{name}");
        assert_eq!(plan.slots.len(), usize::from(populated >= 0), "{name}");
        assert_eq!(plan.skipped.len(), words - plan.slots.len(), "{name}");
        if let Some(slot) = plan.slots.first() {
            assert!(
                slot.semantic_authorized,
                "{name}: a validated manifest keeps per-function authority"
            );
            assert_eq!(
                slot.names,
                [if populated == 67 {
                    "C_WaitForSlotEvent"
                } else if populated == 27 {
                    "C_FindObjects"
                } else {
                    "C_Initialize"
                }],
                "{name}"
            );
        }
        if partial {
            assert!(plan.surfaces[0].walk.starts_with("unreadable:"), "{name}");
            assert!(
                manifest.selection_evidence.queries.iter().all(|query| query
                    .inventory_matches
                    .iter()
                    .all(|found| found.surface != 0)),
                "{name}: incomplete table cannot grant inventory selection"
            );
        }
    }

    for ((major, minor, bound), words) in [
        (2, 40, 68),
        (3, 0, 92),
        (3, 1, 92),
        (3, 2, 104),
        (4, 19, 68),
    ]
    .into_iter()
    .flat_map(|case| [68, 92, 104].map(|words| (case, words)))
    {
        let name = format!("interface-{major}-{minor}-with-{words}");
        let provider = compatibility_fixture(
            &name,
            &[
                format!("-DINTERFACE_MAJOR={major}"),
                format!("-DINTERFACE_MINOR={minor}"),
                format!("-DMAPPED_V32_WORDS={words}"),
                "-DSINGLE_INTERFACE=1".into(),
                "-DSPARSE_LEGACY=-1".into(),
            ],
        );
        let manifest = discover_provider(&provider).unwrap();
        let problems = p11scope::manifest_input::validate_structure(&manifest);
        assert!(problems.is_empty(), "{name}: {problems:?}");
        // Only this interface has targets; the complete all-NULL legacy table
        // cannot hide loss of the interface's observed entries.
        let pins = p11scope::discovery::identity::pin_manifest_objects(&manifest).unwrap();
        let plan = p11scope::plan::build_from_sources(&[], &[manifest], &pins);
        assert_eq!(plan.entries_seen, 68 + words.min(bound), "{name}");
        assert_eq!(plan.slots.len(), words.min(bound), "{name}");
        assert_eq!(
            plan.surfaces[1].walk.starts_with("unreadable:"),
            words < bound,
            "{name}"
        );
        if words.min(bound) >= 92 {
            assert!(
                plan.slots
                    .iter()
                    .any(|slot| slot.names == ["C_MessageVerifyFinal"]),
                "{name}"
            );
        }
    }
}

#[test]
fn unfamiliar_versions_preserve_legacy_and_interface_inventory_without_selection_claims() {
    let provider = compatibility_fixture(
        "unfamiliar-version",
        &[
            "-DLEGACY_MAJOR=4".into(),
            "-DLEGACY_MINOR=19".into(),
            "-DINTERFACE_MAJOR=4".into(),
            "-DINTERFACE_MINOR=19".into(),
            "-DMAPPED_LEGACY_WORDS=68".into(),
            "-DMAPPED_V32_WORDS=68".into(),
        ],
    );
    let manifest = discover_provider(&provider).unwrap();
    let problems = p11scope::manifest_input::validate_structure(&manifest);
    assert!(problems.is_empty(), "{problems:?}");
    for surface_index in [0, 4] {
        let surface = &manifest.surfaces[surface_index];
        assert_eq!(
            surface.version,
            Some(Version {
                major: 4,
                minor: 19
            })
        );
        assert_eq!(surface.functions.len(), 68);
        assert!(matches!(surface.walk, WalkOutcome::KnownPrefix));
        assert!(manifest.selection_evidence.queries.iter().all(|query| {
            query
                .inventory_matches
                .iter()
                .all(|found| found.surface != surface_index)
        }));
        let mut forged = manifest.clone();
        let query = &mut forged.selection_evidence.queries[0];
        query.rv = 0;
        query.result = Some(SelectionResult {
            name: SelectionNameClass::ExactStandard,
            version: SelectionVersionClass::Other,
            flags: 0,
        });
        query.inventory_matches = vec![SelectionInventoryMatch {
            surface: surface_index,
            name_agrees: surface_index == 4,
            version_agrees: true,
        }];
        query.selection_table = None;
        query.authority = SelectionAuthority::Inventory;
        query.helper_failure = None;
        assert!(
            p11scope::manifest_input::validate_structure(&forged)
                .iter()
                .any(|problem| problem.contains("unavailable inventory surface")),
            "unknown metadata cannot create stronger selection authority"
        );
    }
}

#[test]
fn unreadable_manifest_prefix_requires_canonical_order_without_selection_authority() {
    let path = Path::new("/bin/true");
    let mut manifest = manifest_for(path);
    manifest.surfaces[0] = SurfaceRecord {
        source: SurfaceSource::LegacyFunctionList,
        acquisition: Acquisition::Ok,
        version: Some(Version { major: 3, minor: 2 }),
        walk: WalkOutcome::Unreadable {
            detail: "slot 3 is unavailable".into(),
        },
        functions: vec![
            FunctionRecord {
                name: "C_Initialize".into(),
                resolution: Resolution::NullPointer,
            },
            FunctionRecord {
                name: "C_Finalize".into(),
                resolution: Resolution::NullPointer,
            },
            FunctionRecord {
                name: "C_GetInfo".into(),
                resolution: Resolution::Resolved {
                    object: 0,
                    file_offset: first_executable_offset(path),
                },
            },
        ],
    };
    let problems = p11scope::manifest_input::validate_structure(&manifest);
    assert!(
        problems.is_empty(),
        "canonical unreadable prefix: {problems:?}"
    );
    assert!(p11scope::discovery::identity::pin_manifest_objects(&manifest).is_ok());
    for mutation in [
        "reorder",
        "unknown",
        "full-prefix",
        "empty-detail",
        "missing-object",
        "non-ok",
        "selection",
    ] {
        let mut changed = manifest.clone();
        match mutation {
            "reorder" => changed.surfaces[0].functions.swap(0, 1),
            "unknown" => changed.surfaces[0].functions[1].name = "C_Unknown".into(),
            "full-prefix" => {
                changed.surfaces[0].functions = pkcs11_module::FUNCTION_LIST_FIELDS
                    .iter()
                    .map(|field| FunctionRecord {
                        name: field.name.into(),
                        resolution: Resolution::NullPointer,
                    })
                    .collect()
            }
            "empty-detail" => {
                changed.surfaces[0].walk = WalkOutcome::Unreadable {
                    detail: String::new(),
                }
            }
            "missing-object" => {
                changed.surfaces[0].functions[2].resolution = Resolution::Resolved {
                    object: 99,
                    file_offset: 0,
                }
            }
            "non-ok" => changed.surfaces[0].acquisition = Acquisition::Absent,
            "selection" => {
                changed.selection_evidence = queried_selection_matrix();
                let query = &mut changed.selection_evidence.queries[8];
                query.rv = 0;
                query.result = Some(SelectionResult {
                    name: SelectionNameClass::ExactStandard,
                    version: SelectionVersionClass::V3_2,
                    flags: 0,
                });
                query.inventory_matches = vec![SelectionInventoryMatch {
                    surface: 0,
                    name_agrees: false,
                    version_agrees: true,
                }];
                query.authority = SelectionAuthority::Inventory;
            }
            _ => unreachable!(),
        }
        assert!(
            !p11scope::manifest_input::validate_structure(&changed).is_empty(),
            "{mutation} unexpectedly accepted"
        );
    }
    for missing_metadata in [false, true] {
        let mut prefix = manifest.clone();
        if missing_metadata {
            prefix.surfaces[0].version = None;
        } else {
            prefix.surfaces[0].walk = WalkOutcome::KnownPrefix;
        }
        assert!(p11scope::manifest_input::validate_structure(&prefix).is_empty());
        let pins = p11scope::discovery::identity::pin_manifest_objects(&prefix).unwrap();
        let plan = p11scope::plan::build_from_sources(&[], &[prefix], &pins);
        assert_eq!(plan.entries_seen, 3);
        assert_eq!(plan.slots.len(), 1);
        assert_ne!(plan.surfaces[0].walk, "full");
    }
    let mut changed_hash = manifest.clone();
    changed_hash.objects[0].identity.sha256 = Some("00".repeat(32));
    changed_hash.provenance_objects[0].identity.sha256 = Some("00".repeat(32));
    assert!(p11scope::discovery::identity::pin_manifest_objects(&changed_hash).is_err());
}

fn manifest_for(path: &Path) -> Manifest {
    let provenance = provenance_for(path);
    let id = provenance.identity.clone();
    Manifest {
        schema: SCHEMA.to_string(),
        module_path: path.display().to_string(),
        objects: vec![ObjectRecord {
            id: 0,
            path: path.display().to_string(),
            identity: id,
        }],
        provenance_objects: vec![provenance],
        interface_list: Acquisition::Absent,
        surfaces: vec![SurfaceRecord {
            source: SurfaceSource::LegacyFunctionList,
            acquisition: Acquisition::Absent,
            version: None,
            walk: WalkOutcome::NotWalked,
            functions: vec![],
        }],
        vendor_interfaces: vec![],
        alias_groups: vec![],
        selection_evidence: SelectionEvidence::default(),
        getters: Vec::new(),
    }
}

fn provenance_for(path: &Path) -> ProvenanceObject {
    let file = p11scope_manifest::identity::open_object(path).unwrap();
    let key = p11scope_manifest::identity::mapping_file_key(&file).unwrap();
    ProvenanceObject {
        path: path.display().to_string(),
        device_major: key.device_major,
        device_minor: key.device_minor,
        inode: key.inode,
        identity: p11scope_manifest::identity::inspect_file(&file)
            .unwrap()
            .identity,
    }
}

fn queried_selection_matrix() -> SelectionEvidence {
    let queries = (0..5)
        .flat_map(|selector| {
            (0..2).map(move |flags| SelectionQuery {
                selector,
                request: SelectionRequest {
                    name: match selector {
                        0 => SelectionNameClass::Null,
                        _ => SelectionNameClass::ExactStandard,
                    },
                    version: match selector {
                        0 | 1 => SelectionVersionClass::Null,
                        2 => SelectionVersionClass::V3_0,
                        3 => SelectionVersionClass::V3_1,
                        _ => SelectionVersionClass::V3_2,
                    },
                    flags,
                },
                rv: 7,
                result: None,
                inventory_matches: vec![],
                selection_table: None,
                authority: SelectionAuthority::None,
                helper_failure: None,
            })
        })
        .collect();
    SelectionEvidence {
        acquisition: SelectionAcquisition::Queried,
        queries,
        tables: vec![],
        selection_truncated: false,
    }
}

fn canonical_selection_table(id: u8) -> SelectionTable {
    SelectionTable {
        id,
        version: Version { major: 3, minor: 0 },
        walk: WalkOutcome::Full,
        functions: pkcs11_module::FUNCTION_LIST_FIELDS
            .iter()
            .chain(pkcs11_module::FUNCTION_LIST_3_0_EXTRA_FIELDS.iter())
            .map(|field| FunctionRecord {
                name: field.name.into(),
                resolution: Resolution::NullPointer,
            })
            .collect(),
        semantic_authorized: false,
    }
}

#[test]
fn manifest_v5_selection_matrix_is_exact() {
    let path = Path::new("/bin/true");
    let mut manifest = manifest_for(path);
    manifest.schema = "p11scope-manifest/5".into();
    manifest.selection_evidence = queried_selection_matrix();
    assert!(
        p11scope::manifest_input::validate_structure(&manifest).is_empty(),
        "a v5 manifest with the fixed selection matrix should validate"
    );
}

#[test]
fn emitted_selection_fixtures_validate_as_v5_manifests() {
    for mode in [
        "normal",
        "conflict",
        "post-failure",
        "absent",
        "unknown-flags",
        "outside",
        "short-table",
        "interface-only",
    ] {
        let provider = discover_fixture(mode);
        let manifest = discover_provider(&provider).unwrap();
        let problems = p11scope::manifest_input::validate_structure(&manifest);
        assert!(problems.is_empty(), "{mode} fixture: {problems:?}");
    }
}

#[test]
fn selection_agreement_requires_readable_fields() {
    let path = Path::new("/bin/true");
    let mut base = manifest_for(path);
    base.schema = "p11scope-manifest/5".into();
    base.interface_list = Acquisition::Ok;
    let mut interface = base.surfaces[0].clone();
    interface.source = SurfaceSource::Interface {
        index: 0,
        raw_name_hex: Some("504b4353203131".into()),
        name_lossy: Some("PKCS 11".into()),
        name_error: None,
        flags: 0,
        classification: InterfaceClassification::ExactStandard,
    };
    interface.acquisition = Acquisition::Ok;
    interface.version = Some(Version { major: 3, minor: 0 });
    interface.walk = WalkOutcome::Full;
    interface.functions = canonical_selection_table(0).functions;
    base.surfaces.push(interface);
    base.selection_evidence = queried_selection_matrix();
    let query = &mut base.selection_evidence.queries[0];
    query.rv = 0;
    query.result = Some(SelectionResult {
        name: SelectionNameClass::ExactStandard,
        version: SelectionVersionClass::V3_0,
        flags: 0,
    });
    query.inventory_matches = vec![SelectionInventoryMatch {
        surface: 1,
        name_agrees: true,
        version_agrees: true,
    }];
    query.authority = SelectionAuthority::Inventory;
    let problems = p11scope::manifest_input::validate_structure(&base);
    assert!(
        problems.is_empty(),
        "the readable agreement fixture must be structurally valid: {problems:?}"
    );

    for (name, version, field) in [
        (
            SelectionNameClass::Null,
            SelectionVersionClass::V3_0,
            "name agreement",
        ),
        (
            SelectionNameClass::Unreadable,
            SelectionVersionClass::V3_0,
            "name agreement",
        ),
        (
            SelectionNameClass::ExactStandard,
            SelectionVersionClass::Null,
            "version agreement",
        ),
        (
            SelectionNameClass::ExactStandard,
            SelectionVersionClass::Unreadable,
            "version agreement",
        ),
    ] {
        let mut manifest = base.clone();
        let query = &mut manifest.selection_evidence.queries[0];
        query.result = Some(SelectionResult {
            name,
            version,
            flags: 0,
        });
        assert!(
            p11scope::manifest_input::validate_structure(&manifest)
                .iter()
                .any(|problem| problem.contains(field)),
            "{name:?}/{version:?} incorrectly allowed {field}"
        );
    }
}

#[test]
fn selection_inventory_matches_reject_unacquired_surfaces() {
    let path = Path::new("/bin/true");
    let mut manifest = manifest_for(path);
    manifest.schema = SCHEMA.into();
    manifest.selection_evidence = queried_selection_matrix();
    let query = &mut manifest.selection_evidence.queries[4];
    query.rv = 0;
    query.result = Some(SelectionResult {
        name: SelectionNameClass::ExactStandard,
        version: SelectionVersionClass::V3_0,
        flags: 0,
    });
    query.inventory_matches = vec![SelectionInventoryMatch {
        surface: 0,
        name_agrees: false,
        version_agrees: false,
    }];
    query.authority = SelectionAuthority::Inventory;

    assert!(
        p11scope::manifest_input::validate_structure(&manifest)
            .iter()
            .any(|problem| problem.contains("unavailable inventory surface")),
        "an absent/not-walked legacy surface cannot authorize inventory evidence"
    );
}

#[test]
fn selection_validation_rejects_review_mutations() {
    let path = Path::new("/bin/true");
    let reference_table = |manifest: &mut Manifest, table_id| {
        manifest.selection_evidence = queried_selection_matrix();
        let query = &mut manifest.selection_evidence.queries[4];
        query.rv = 0;
        query.result = Some(SelectionResult {
            name: SelectionNameClass::ExactStandard,
            version: SelectionVersionClass::V3_0,
            flags: 0,
        });
        query.selection_table = Some(table_id);
        query.authority = SelectionAuthority::SelectionCountOnly;
    };

    let mut unknown = serde_json::to_value(manifest_for(path)).unwrap();
    unknown["selection_evidence"]["unknown"] = serde_json::Value::Bool(true);
    assert!(serde_json::from_value::<Manifest>(unknown).is_err());

    let mut bounds = manifest_for(path);
    bounds.selection_evidence = queried_selection_matrix();
    bounds.selection_evidence.queries[0].inventory_matches = (0..17)
        .map(|surface| SelectionInventoryMatch {
            surface,
            name_agrees: false,
            version_agrees: false,
        })
        .collect();
    assert!(
        p11scope::manifest_input::validate_structure(&bounds)
            .iter()
            .any(|problem| problem.contains("more than 16"))
    );

    let mut table_id = manifest_for(path);
    reference_table(&mut table_id, 10);
    table_id.selection_evidence.tables = vec![canonical_selection_table(10)];
    assert!(
        p11scope::manifest_input::validate_structure(&table_id)
            .iter()
            .any(|problem| problem.contains("id 10 is out of range"))
    );

    let mut table_count = manifest_for(path);
    table_count.selection_evidence = queried_selection_matrix();
    table_count.selection_evidence.tables = (0..10)
        .chain(std::iter::once(9))
        .map(canonical_selection_table)
        .collect();
    assert!(
        p11scope::manifest_input::validate_structure(&table_count)
            .iter()
            .any(|problem| problem.contains("11 selection tables"))
    );

    let mut table_layout = manifest_for(path);
    reference_table(&mut table_layout, 0);
    let mut malformed_v3 = canonical_selection_table(0);
    malformed_v3.functions.swap(0, 1);
    table_layout.selection_evidence.tables = vec![malformed_v3];
    assert!(
        p11scope::manifest_input::validate_structure(&table_layout)
            .iter()
            .any(|problem| problem.contains("canonical function layout"))
    );

    let mut null_fields = manifest_for(path);
    null_fields.selection_evidence = queried_selection_matrix();
    null_fields.selection_evidence.queries[0].rv = 0;
    null_fields.selection_evidence.queries[0].authority = SelectionAuthority::Inventory;
    null_fields.selection_evidence.queries[0].helper_failure = Some(SelectionFailure::NullOutput);
    assert!(
        p11scope::manifest_input::validate_structure(&null_fields)
            .iter()
            .any(|problem| problem.contains("null result cross-fields"))
    );

    let mut changed_result = manifest_for(path);
    changed_result.selection_evidence = queried_selection_matrix();
    changed_result.selection_evidence.queries[0].rv = 0;
    changed_result.selection_evidence.queries[0].helper_failure =
        Some(SelectionFailure::ProviderChanged);
    assert!(
        p11scope::manifest_input::validate_structure(&changed_result).is_empty(),
        "provider-change may explain a safely unreadable result"
    );

    let mut unsorted = manifest_for(path);
    unsorted.selection_evidence = queried_selection_matrix();
    unsorted.selection_evidence.queries[0].inventory_matches = vec![
        SelectionInventoryMatch {
            surface: 1,
            name_agrees: false,
            version_agrees: false,
        },
        SelectionInventoryMatch {
            surface: 0,
            name_agrees: false,
            version_agrees: false,
        },
    ];
    assert!(
        p11scope::manifest_input::validate_structure(&unsorted)
            .iter()
            .any(|problem| problem.contains("unsorted"))
    );

    let malformed_table = SelectionTable {
        id: 0,
        version: Version {
            major: 2,
            minor: 40,
        },
        walk: WalkOutcome::Refused,
        functions: vec![FunctionRecord {
            name: "C_Initialize".into(),
            resolution: Resolution::Resolved {
                object: 1,
                file_offset: 0,
            },
        }],
        semantic_authorized: true,
    };
    let mut table_fields = manifest_for(path);
    table_fields.selection_evidence = queried_selection_matrix();
    table_fields.selection_evidence.tables = vec![malformed_table];
    let query = &mut table_fields.selection_evidence.queries[4];
    query.rv = 0;
    query.result = Some(SelectionResult {
        name: SelectionNameClass::ExactStandard,
        version: SelectionVersionClass::V3_0,
        flags: 0,
    });
    query.selection_table = Some(0);
    query.authority = SelectionAuthority::SelectionCountOnly;
    let problems = p11scope::manifest_input::validate_structure(&table_fields);
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("no acquired function inventory"))
    );
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("missing object"))
    );
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("semantic decoding"))
    );
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("table version disagrees"))
    );

    let mut orphan = manifest_for(path);
    orphan.selection_evidence = queried_selection_matrix();
    orphan.selection_evidence.tables = vec![SelectionTable {
        id: 0,
        version: Version { major: 3, minor: 0 },
        walk: WalkOutcome::Full,
        functions: vec![],
        semantic_authorized: false,
    }];
    assert!(
        p11scope::manifest_input::validate_structure(&orphan)
            .iter()
            .any(|problem| problem.contains("orphaned"))
    );

    let mut unexplained = manifest_for(path);
    unexplained.selection_evidence = queried_selection_matrix();
    unexplained.selection_evidence.selection_truncated = true;
    unexplained.selection_evidence.queries[4].rv = 0;
    unexplained.selection_evidence.queries[4].result = Some(SelectionResult {
        name: SelectionNameClass::ExactStandard,
        version: SelectionVersionClass::V3_0,
        flags: 0,
    });
    assert!(
        p11scope::manifest_input::validate_structure(&unexplained)
            .iter()
            .any(|problem| problem.contains("unexplained selection truncation"))
    );
}

#[test]
fn helper_failure_cross_fields_are_exact() {
    let result = |name, version| {
        Some(SelectionResult {
            name,
            version,
            flags: 0,
        })
    };
    let check = |failure, query_result, authority, selection_table, diagnostic: Option<&str>| {
        let mut manifest = manifest_for(Path::new("/bin/true"));
        manifest.schema = "p11scope-manifest/5".into();
        manifest.selection_evidence = queried_selection_matrix();
        if let Some(table_id) = selection_table {
            manifest.selection_evidence.tables = vec![SelectionTable {
                id: table_id,
                version: Version { major: 3, minor: 0 },
                walk: WalkOutcome::Full,
                functions: pkcs11_module::FUNCTION_LIST_FIELDS
                    .iter()
                    .chain(pkcs11_module::FUNCTION_LIST_3_0_EXTRA_FIELDS.iter())
                    .map(|field| FunctionRecord {
                        name: field.name.into(),
                        resolution: Resolution::NullPointer,
                    })
                    .collect(),
                semantic_authorized: false,
            }];
            let reference = &mut manifest.selection_evidence.queries[4];
            reference.rv = 0;
            reference.result = result(
                SelectionNameClass::ExactStandard,
                SelectionVersionClass::V3_0,
            );
            reference.selection_table = Some(table_id);
            reference.authority = SelectionAuthority::SelectionCountOnly;
        }
        let query = &mut manifest.selection_evidence.queries[0];
        query.rv = 0;
        query.result = query_result;
        query.authority = authority;
        query.selection_table = selection_table;
        query.helper_failure = Some(failure);
        let problems = p11scope::manifest_input::validate_structure(&manifest);
        assert_eq!(problems.is_empty(), diagnostic.is_none(), "{problems:?}");
        if let Some(diagnostic) = diagnostic {
            assert!(
                problems.iter().any(|problem| problem.contains(diagnostic)),
                "{problems:?}"
            );
        }
    };
    let none = SelectionAuthority::None;
    let null = result(SelectionNameClass::Null, SelectionVersionClass::Null);

    for failure in [
        SelectionFailure::NullOutput,
        SelectionFailure::UnreadableInterface,
    ] {
        check(failure, None, none, None, None);
        check(
            failure,
            null,
            none,
            None,
            Some("invalid helper failure for a result"),
        );
    }
    check(SelectionFailure::ProviderChanged, None, none, None, None);
    for failure in [
        SelectionFailure::UnreadableName,
        SelectionFailure::UnreadableVersion,
        SelectionFailure::UnreadableTable,
        SelectionFailure::OutsideProvider,
        SelectionFailure::UnresolvedFunction,
    ] {
        check(
            failure,
            None,
            none,
            None,
            Some("successful selection query 0 has no result"),
        );
    }
    for failure in [
        SelectionFailure::NullOutput,
        SelectionFailure::UnreadableInterface,
    ] {
        check(
            failure,
            None,
            none,
            Some(0),
            Some("successful selection query 0 has null result cross-fields"),
        );
    }
    for name in [
        SelectionNameClass::Null,
        SelectionNameClass::ExactStandard,
        SelectionNameClass::Other,
        SelectionNameClass::Unreadable,
    ] {
        check(
            SelectionFailure::UnreadableName,
            result(name, SelectionVersionClass::Null),
            none,
            None,
            (!matches!(
                name,
                SelectionNameClass::Null | SelectionNameClass::Unreadable
            ))
            .then_some("unreadable-name failure disagrees with result"),
        );
    }
    for version in [
        SelectionVersionClass::Null,
        SelectionVersionClass::Unreadable,
        SelectionVersionClass::V2_40,
        SelectionVersionClass::V3_0,
        SelectionVersionClass::V3_1,
        SelectionVersionClass::V3_2,
        SelectionVersionClass::Other,
    ] {
        check(
            SelectionFailure::UnreadableVersion,
            result(SelectionNameClass::Null, version),
            none,
            None,
            (version != SelectionVersionClass::Unreadable)
                .then_some("unreadable-version failure disagrees with result"),
        );
        check(
            SelectionFailure::UnreadableTable,
            result(SelectionNameClass::Null, version),
            none,
            None,
            (!matches!(
                version,
                SelectionVersionClass::Null
                    | SelectionVersionClass::V2_40
                    | SelectionVersionClass::Other
                    | SelectionVersionClass::V3_0
                    | SelectionVersionClass::V3_1
                    | SelectionVersionClass::V3_2
            ))
            .then_some("unreadable-table failure disagrees with result"),
        );
    }
    for failure in [
        SelectionFailure::OutsideProvider,
        SelectionFailure::UnresolvedFunction,
        SelectionFailure::ProviderChanged,
    ] {
        check(failure, null, none, None, None);
    }
    for failure in [
        SelectionFailure::OutsideProvider,
        SelectionFailure::ProviderChanged,
    ] {
        check(
            failure,
            null,
            none,
            Some(0),
            Some("helper failure has a selection table"),
        );
    }
    for failure in [
        SelectionFailure::UnreadableTable,
        SelectionFailure::UnresolvedFunction,
    ] {
        check(
            failure,
            null,
            none,
            Some(0),
            Some("invalid selection-table authority"),
        );
    }
    for (failure, valid_result) in [
        (SelectionFailure::NullOutput, None),
        (SelectionFailure::UnreadableInterface, None),
        (SelectionFailure::UnreadableName, null),
        (
            SelectionFailure::UnreadableVersion,
            result(SelectionNameClass::Null, SelectionVersionClass::Unreadable),
        ),
        (SelectionFailure::UnreadableTable, null),
        (SelectionFailure::OutsideProvider, null),
        (SelectionFailure::UnresolvedFunction, null),
        (SelectionFailure::ProviderChanged, null),
    ] {
        check(
            failure,
            valid_result,
            SelectionAuthority::Inventory,
            None,
            Some(if valid_result.is_none() {
                "null result cross-fields"
            } else {
                "with helper failure has authority"
            }),
        );
    }
}

#[test]
fn manifest_v4_is_rejected_precisely() {
    let mut manifest = manifest_for(Path::new("/bin/true"));
    manifest.schema = "p11scope-manifest/4".into();
    let problems = p11scope::manifest_input::validate_structure(&manifest);
    assert_eq!(problems.len(), 1);
    assert!(problems[0].contains("p11scope-manifest/5"));
}

/// The `(device, inode)` a mapping of this file would show — the key every pin is
/// stored under.
fn manifest_key(path: &Path) -> p11scope_manifest::maps::ObjectKey {
    let file = p11scope_manifest::identity::open_object(path).unwrap();
    let key = p11scope_manifest::identity::mapping_file_key(&file).unwrap();
    p11scope_manifest::maps::ObjectKey {
        device: p11scope_manifest::maps::Device {
            major: key.device_major,
            minor: key.device_minor,
        },
        inode: key.inode,
    }
}

fn first_executable_offset(path: &Path) -> u64 {
    let file = p11scope_manifest::identity::open_object(path).unwrap();
    p11scope_manifest::identity::inspect_file(&file)
        .unwrap()
        .executable_ranges[0]
        .0
}

fn first_non_executable_offset(path: &Path) -> u64 {
    let file = p11scope_manifest::identity::open_object(path).unwrap();
    let inspected = p11scope_manifest::identity::inspect_file(&file).unwrap();
    (0..file.metadata().unwrap().len())
        .find(|offset| !inspected.contains_executable_offset(*offset))
        .expect("fixture has a non-executable file byte")
}

#[test]
fn manifest_input_is_regular_utf8_and_bounded() {
    let d = tmpdir("manifest_pinning_input");
    let directory = d.join("directory");
    std::fs::create_dir_all(&directory).unwrap();
    assert!(
        read_manifest(&directory)
            .unwrap_err()
            .contains("regular file")
    );

    let oversized = d.join("oversized.json");
    let file = std::fs::File::create(&oversized).unwrap();
    file.set_len(MAX_MANIFEST_BYTES + 1).unwrap();
    assert!(read_manifest(&oversized).unwrap_err().contains("limit"));

    let invalid = d.join("invalid.json");
    std::fs::write(&invalid, [0xff]).unwrap();
    assert!(read_manifest(&invalid).unwrap_err().contains("UTF-8"));
}

#[test]
fn matching_identity_is_accepted() {
    let d = tmpdir("manifest_pinning_ok");
    let so = cc_so(&d, "same", "int f(void){return 1;}\n");
    let m = manifest_for(&so);
    assert!(p11scope::discovery::identity::pin_manifest_objects(&m).is_ok());
}

/// A capture pins objects from the scan *and* from every `--manifest`, but
/// `Session::start` takes one set: both must survive the merge, each still
/// reachable by its capture-local pinned ID.
#[test]
fn scan_and_manifest_pins_merge_into_one_set() {
    let d = tmpdir("manifest_pinning_absorb");
    let so = cc_so(&d, "absorbed", "int f(void){return 1;}\n");
    let manifest_pins =
        p11scope::discovery::identity::pin_manifest_objects(&manifest_for(&so)).unwrap();

    let child = ScannedChild::new("manifest_pinning_absorb_scan", None);
    let exe = &child.exe;
    let modules = child.scan();
    let (mut pinned, skipped) = p11scope::discovery::identity::pin_scanned_objects(
        child.pid(),
        &modules,
        &mut CaptureWorkBudget::default(),
    )
    .unwrap();
    assert!(
        skipped.is_empty(),
        "scan pins refused before merge: {skipped:?}"
    );
    let scanned_id = pinned
        .pinned()
        .find(|pin| pin.path == exe.display().to_string())
        .expect("the scanned object must be pinned before the merge")
        .id;
    let scanned_attach = pinned.attach_path_for(scanned_id).unwrap();
    let merge_skips = pinned.absorb(manifest_pins);
    assert!(
        merge_skips.is_empty(),
        "merge refused pins: {merge_skips:?}"
    );

    assert!(
        pinned.pinned().any(|s| s.path == exe.display().to_string()),
        "the scanned object survives the merge"
    );
    assert_eq!(pinned.attach_path_for(scanned_id).unwrap(), scanned_attach);
    assert_eq!(pinned.pinned().count(), 2);
    let key = manifest_key(&so);
    let id = pinned.pinned().find(|pin| pin.key == key).unwrap().id;
    assert_ne!(id, scanned_id, "the manifest receives a distinct local ID");
    let attach = pinned
        .attach_path_for(id)
        .expect("the manifest's object still resolves after the merge");
    assert!(attach.starts_with("/proc/self/fd/"), "{attach:?}");
    assert!(pinned.check_unchanged().unwrap());
}

/// Mutation caught: namespace/provider coalescing must never make one process
/// generation own another generation's private table target or retained fd.
#[test]
fn retiring_one_shared_namespace_view_keeps_only_the_stable_views_claims() {
    use p11scope::discovery::identity::{pin_scanned_view_objects, reconcile_scanned_modules};
    use p11scope::discovery::scan::{ScannedEntry, ScannedModule, ScannedTable};
    use p11scope::process::ProcessView;

    let d = tmpdir("manifest_pinning_view_retirement");
    let provider = cc_so(&d, "provider", "int provider(void){return 1;}\n");
    let target_a = cc_so(&d, "target_a", "int target_a(void){return 2;}\n");
    let target_b = cc_so(&d, "target_b", "int target_b(void){return 3;}\n");
    let namespace = current_mount_namespace();
    let module = |view, name, target: &Path| ScannedModule {
        rx_examined: false,
        table_decode_attempted: false,
        rx_segment_proof: p11scope::discovery::scan::RxSegmentProof::CodeOnly,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        view,
        mount_namespace: namespace,
        key: manifest_key(&provider),
        path: provider.display().to_string(),
        tables_scan_finished: false,
        tables_decode_stopped: false,
        decoder_abi: Some(p11scope_manifest::elf::ElfAbi::Lp64),
        exports: vec!["C_GetFunctionList".into()],
        tables: vec![ScannedTable {
            version: (2, 40),
            walk: "full",
            entries: vec![ScannedEntry {
                name,
                object: manifest_key(target),
                object_path: target.display().to_string(),
                file_offset: first_executable_offset(target),
            }],
            null_entries: vec![],
            unpinned: vec![],
            address: 0x1000,
            file_offset: Some(0),
            live_return: false,
            manifest_supported: false,
            extension_impossible: false,
        }],
        interfaces: vec![],
    };
    let a = module(ProcessViewId(10), "C_Sign", &target_a);
    let b = module(ProcessViewId(11), "C_Verify", &target_b);
    let mut pinned = p11scope::discovery::identity::PinnedObjects::empty();
    for scanned in [&a, &b] {
        let view = ProcessView::open(scanned.view, std::process::id()).unwrap();
        let (local, skipped) = pin_scanned_view_objects(
            &view,
            std::slice::from_ref(scanned),
            &mut CaptureWorkBudget::default(),
        )
        .unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        assert!(pinned.absorb(local).is_empty());
    }
    let modules = vec![a, b];
    let (mut reconciled, _, skipped) = reconcile_scanned_modules(&modules, &mut pinned);
    assert!(skipped.is_empty(), "{skipped:?}");
    let stale_target = pinned.view_claims(ProcessViewId(10)).unwrap().targets[0].0;
    let stable_target = pinned.view_claims(ProcessViewId(11)).unwrap().targets[0].0;
    assert_ne!(stale_target, stable_target);

    let removed = pinned
        .retire_view_only_if_proven_gone(ProcessViewId(10), RetirementProof::Exited)
        .expect("the stale view owns precise claims");
    reconciled.retain(|module| module.scanned.view != ProcessViewId(10));
    let plan = p11scope::plan::build_from_reconciled_modules(&reconciled);

    assert_eq!(
        removed.targets,
        vec![(stale_target, first_executable_offset(&target_a))]
    );
    assert!(pinned.view_claims(ProcessViewId(10)).is_none());
    assert!(pinned.attach_path_for(stale_target).is_err());
    assert!(pinned.attach_path_for(stable_target).is_ok());
    assert_eq!(plan.slots.len(), 1, "the stable view remains eligible");
    // Task 1.3: the stable view's table is unlinked, so its ordinal label is
    // gated to `unknown` — eligibility (the point of this test) is unchanged.
    assert_eq!(plan.slots[0].names, ["unknown"]);
    assert_eq!(plan.slots[0].object, stable_target);
}

/// Mutation caught: recording ownership only after provider reconciliation leaks
/// target pins opened for a view whose provider was rejected.
#[test]
fn retiring_a_rejected_provider_view_removes_its_unplanned_pins_and_raw_aliases() {
    use p11scope::discovery::identity::{pin_scanned_view_objects, reconcile_scanned_modules};
    use p11scope::discovery::scan::{ScannedEntry, ScannedModule, ScannedTable};
    use p11scope::process::ProcessView;

    let d = tmpdir("manifest_pinning_rejected_provider_retirement");
    let provider = cc_so(&d, "rejected_provider", "int provider(void){return 1;}\n");
    let unique = cc_so(&d, "unique_target", "int unique(void){return 2;}\n");
    let shared = cc_so(&d, "shared_target", "int shared(void){return 3;}\n");
    let view_id = ProcessViewId(23);
    let mut rejected_provider = manifest_key(&provider);
    rejected_provider.inode = rejected_provider.inode.wrapping_add(1);
    let module = ScannedModule {
        rx_examined: false,
        table_decode_attempted: false,
        rx_segment_proof: p11scope::discovery::scan::RxSegmentProof::CodeOnly,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        view: view_id,
        mount_namespace: current_mount_namespace(),
        key: rejected_provider,
        path: provider.display().to_string(),
        tables_scan_finished: false,
        tables_decode_stopped: false,
        decoder_abi: Some(p11scope_manifest::elf::ElfAbi::Lp64),
        exports: vec!["C_GetFunctionList".into()],
        tables: vec![ScannedTable {
            version: (2, 40),
            walk: "full",
            entries: vec![
                ScannedEntry {
                    name: "C_Sign",
                    object: manifest_key(&unique),
                    object_path: unique.display().to_string(),
                    file_offset: first_executable_offset(&unique),
                },
                ScannedEntry {
                    name: "C_Verify",
                    object: manifest_key(&shared),
                    object_path: shared.display().to_string(),
                    file_offset: first_executable_offset(&shared),
                },
            ],
            null_entries: vec![],
            unpinned: vec![],
            address: 0x1000,
            file_offset: Some(0),
            live_return: false,
            manifest_supported: false,
            extension_impossible: false,
        }],
        interfaces: vec![],
    };
    let view = ProcessView::open(view_id, std::process::id()).unwrap();
    let (local, skipped) = pin_scanned_view_objects(
        &view,
        std::slice::from_ref(&module),
        &mut CaptureWorkBudget::default(),
    )
    .unwrap();
    assert!(
        skipped
            .iter()
            .any(|skip| skip.reason.contains("identity_mismatch")),
        "the provider must be rejected while its targets pin: {skipped:?}"
    );
    let mut pinned = p11scope::discovery::identity::PinnedObjects::empty();
    pinned.absorb(local);
    pinned.absorb(
        p11scope::discovery::identity::pin_manifest_objects(&manifest_for(&shared)).unwrap(),
    );
    let unique_id = pinned
        .id_for_scanned(
            &module,
            manifest_key(&unique),
            &unique.display().to_string(),
        )
        .expect("the rejected provider's unique target was opened");
    let shared_scan_id = pinned
        .id_for_scanned(
            &module,
            manifest_key(&shared),
            &shared.display().to_string(),
        )
        .expect("the rejected provider's shared target was opened");
    let shared_manifest_id = pinned
        .id_for_manifest(manifest_key(&shared), &shared.display().to_string())
        .expect("the manifest independently owns the shared target");
    assert_eq!(shared_scan_id, shared_manifest_id);
    let (reconciled, _, _) = reconcile_scanned_modules(std::slice::from_ref(&module), &mut pinned);
    assert!(reconciled.is_empty(), "the provider itself was rejected");

    pinned
        .retire_view_only_if_proven_gone(view_id, RetirementProof::Exited)
        .expect("every scan-opened pin is owned before reconciliation");

    assert!(pinned.attach_path_for(unique_id).is_err());
    assert!(
        pinned
            .id_for_scanned(
                &module,
                manifest_key(&shared),
                &shared.display().to_string()
            )
            .is_none(),
        "the retired view's raw alias must be removed even when its fd is shared"
    );
    assert!(pinned.attach_path_for(shared_manifest_id).is_ok());
    assert_eq!(
        pinned.id_for_manifest(manifest_key(&shared), &shared.display().to_string()),
        Some(shared_manifest_id),
        "the retained manifest keeps its exact pin and alias"
    );
}

#[test]
fn changed_object_is_refused_naming_the_file() {
    let d = tmpdir("manifest_pinning_bad");
    let so = cc_so(&d, "changed", "int f(void){return 1;}\n");
    let m = manifest_for(&so);
    // Rebuild with different content → different build-id, same path.
    let _ = cc_so(
        &d,
        "changed",
        "int f(void){return 2;} int g(void){return 3;}\n",
    );
    let err = p11scope::discovery::identity::pin_manifest_objects(&m).unwrap_err();
    assert_eq!(err.len(), 1);
    assert!(err[0].contains("changed.so"), "{err:?}");
    assert!(
        err[0].contains("build") || err[0].contains("identity"),
        "{err:?}"
    );
}

#[test]
fn stale_manifest_objects_are_typed_individually_for_scan_fallback() {
    use p11scope::discovery::identity::{ManifestStaleReason, pin_manifest_objects_deferred};

    let d = tmpdir("manifest_pinning_typed_stale");
    let so = cc_so(&d, "changed", "int f(void){return 1;}\n");
    let m = manifest_for(&so);
    let _ = cc_so(
        &d,
        "changed",
        "int f(void){return 2;} int g(void){return 3;}\n",
    );

    let pinned = pin_manifest_objects_deferred(&m).expect("staleness is deferred, not fatal");
    assert_eq!(pinned.pins.pinned().count(), 0);
    assert_eq!(pinned.stale.len(), 1);
    assert_eq!(pinned.stale[0].object, 0);
    assert_eq!(
        pinned.stale[0].reason,
        ManifestStaleReason::IdentityMismatch
    );
}

#[test]
fn proc_root_manifest_without_its_retained_process_view_fails_closed() {
    let d = tmpdir("manifest_pinning_proc_root_unbound");
    let so = cc_so(&d, "provider", "int f(void){return 1;}\n");
    let locator = PathBuf::from(format!("/proc/{}/root{}", std::process::id(), so.display()));
    let manifest = manifest_for(&locator);

    let errors = p11scope::discovery::identity::pin_manifest_objects(&manifest)
        .expect_err("a proc-root locator without its retained process view is not authoritative");
    assert!(
        errors
            .iter()
            .any(|error| error.contains("no exact retained process view")),
        "{errors:?}"
    );
}

fn retarget_manifest(manifest: &mut Manifest, path: String) {
    manifest.module_path.clone_from(&path);
    manifest.objects[0].path.clone_from(&path);
    manifest.provenance_objects[0].path = path;
}

#[test]
fn proc_root_manifest_uses_its_exact_retained_process_view() {
    use p11scope::discovery::identity::pin_manifest_objects_deferred_in_views;

    let d = tmpdir("manifest_pinning_proc_root_retained");
    let so = cc_so(&d, "provider", "int f(void){return 1;}\n");
    let pid = std::process::id();
    let locator = PathBuf::from(format!("/proc/{pid}/root{}", so.display()));
    let manifest = manifest_for(&locator);
    let view = ProcessView::open(ProcessViewId(17), pid).unwrap();

    let pinning = pin_manifest_objects_deferred_in_views(&manifest, &[view]).unwrap();
    assert!(pinning.stale.is_empty());
    assert_eq!(pinning.pins.pinned().count(), 1);
}

#[test]
fn proc_root_manifest_rejects_ambiguous_spellings() {
    use p11scope::discovery::identity::pin_manifest_objects_deferred_in_views;

    let d = tmpdir("manifest_pinning_proc_root_ambiguous");
    let so = cc_so(&d, "provider", "int f(void){return 1;}\n");
    let pid = std::process::id();
    let canonical = PathBuf::from(format!("/proc/{pid}/root{}", so.display()));
    let base = manifest_for(&canonical);
    let view = ProcessView::open(ProcessViewId(18), pid).unwrap();
    let directory = so.parent().unwrap();
    let file = so.file_name().unwrap().to_str().unwrap();
    let spellings = [
        format!("/proc/self/root{}", so.display()),
        format!("/proc/thread-self/root{}", so.display()),
        format!("/proc/0{pid}/root{}", so.display()),
        format!("//proc/{pid}/root{}", so.display()),
        format!("/proc/{pid}//root{}", so.display()),
        format!("/proc/{pid}/root/{}", so.display()),
        format!("/proc/{pid}/task/{pid}/root{}", so.display()),
        format!("/proc/{pid}/root/proc/self/root{}", so.display()),
        format!("/proc/{pid}/root{}/./{file}", directory.display()),
        format!("/proc/{pid}/root{}/{file}/../{file}", directory.display()),
    ];

    for path in spellings {
        let mut manifest = base.clone();
        retarget_manifest(&mut manifest, path.clone());
        // Never-stop: an ambiguous spelling becomes a gap, not an abort.
        let pinning =
            pin_manifest_objects_deferred_in_views(&manifest, std::slice::from_ref(&view))
                .expect("ambiguous spelling gaps the object");
        assert_eq!(pinning.pins.pinned().count(), 0, "{path}");
        assert_eq!(pinning.skipped.len(), 1, "{path}");
        assert!(
            pinning.skipped[0]
                .reason
                .contains("canonical /proc/<pid>/root"),
            "{path}: {:?}",
            pinning.skipped
        );
    }
}

#[test]
fn proc_root_parent_alias_cannot_erase_the_retained_view_boundary() {
    let pid = std::process::id();
    let mut manifest = manifest_for(Path::new("/bin/sh"));
    retarget_manifest(&mut manifest, format!("/proc/{pid}/root/../bin/sh"));

    let errors = p11scope::discovery::identity::pin_manifest_objects(&manifest)
        .expect_err("normalization must not turn a proc-root alias into a host locator");
    assert!(
        errors
            .iter()
            .any(|error| error.contains("canonical /proc/<pid>/root")),
        "{errors:?}"
    );
}

#[test]
fn proc_root_prefix_alias_cannot_hide_an_erased_view_boundary() {
    let pid = std::process::id();
    let base = manifest_for(Path::new("/bin/sh"));
    for path in [
        format!("/./proc/{pid}/root/../bin/sh"),
        format!("/tmp/../proc/{pid}/root/../bin/sh"),
        format!("/../proc/{pid}/root/../bin/sh"),
        format!("/./proc/{pid}/root/../../../bin/sh"),
    ] {
        let mut manifest = base.clone();
        retarget_manifest(&mut manifest, path.clone());
        let errors = p11scope::discovery::identity::pin_manifest_objects(&manifest)
            .expect_err("a prefixed proc-root alias must not become a host locator");
        assert!(
            errors
                .iter()
                .any(|error| error.contains("canonical /proc/<pid>/root")),
            "{path}: {errors:?}"
        );
    }
}

#[test]
fn proc_root_manifest_rejects_a_pid_not_in_the_retained_views() {
    use p11scope::discovery::identity::pin_manifest_objects_deferred_in_views;

    let d = tmpdir("manifest_pinning_proc_root_wrong_view");
    let so = cc_so(&d, "provider", "int f(void){return 1;}\n");
    let mut child = Command::new("sleep")
        .arg("30")
        .die_with_parent()
        .spawn()
        .unwrap();
    let locator = PathBuf::from(format!("/proc/{}/root{}", child.id(), so.display()));
    let manifest = manifest_for(&locator);
    let observer = ProcessView::open(ProcessViewId(19), std::process::id()).unwrap();

    // Never-stop: an unauthorized locator gaps the object, siblings continue.
    let pinning = pin_manifest_objects_deferred_in_views(&manifest, &[observer])
        .expect("wrong-view locator gaps the object");
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(pinning.pins.pinned().count(), 0);
    assert_eq!(pinning.skipped.len(), 1);
    assert!(
        pinning.skipped[0]
            .reason
            .contains("no exact retained process view"),
        "{:?}",
        pinning.skipped
    );
}

#[test]
fn proc_root_manifest_rejects_a_stale_retained_process_view() {
    use p11scope::discovery::identity::pin_manifest_objects_deferred_in_views;

    let d = tmpdir("manifest_pinning_proc_root_stale_view");
    let so = cc_so(&d, "provider", "int f(void){return 1;}\n");
    let mut child = Command::new("sleep")
        .arg("30")
        .die_with_parent()
        .spawn()
        .unwrap();
    let locator = PathBuf::from(format!("/proc/{}/root{}", child.id(), so.display()));
    let manifest = manifest_for(&locator);
    let view = ProcessView::open(ProcessViewId(20), child.id()).unwrap();
    child.kill().unwrap();
    child.wait().unwrap();

    // Never-stop: a stale view gaps the object, siblings continue.
    let pinning = pin_manifest_objects_deferred_in_views(&manifest, &[view])
        .expect("stale view gaps the object");
    assert_eq!(pinning.pins.pinned().count(), 0);
    assert_eq!(pinning.skipped.len(), 1);
    assert!(
        pinning.skipped[0].reason.contains("exited"),
        "{:?}",
        pinning.skipped
    );
}

#[test]
fn ordinary_host_manifest_behavior_is_unchanged_with_retained_views() {
    use p11scope::discovery::identity::pin_manifest_objects_deferred_in_views;

    let d = tmpdir("manifest_pinning_host_with_views");
    let so = cc_so(&d, "provider", "int f(void){return 1;}\n");
    let manifest = manifest_for(&so);
    let view = ProcessView::open(ProcessViewId(21), std::process::id()).unwrap();

    let pinning = pin_manifest_objects_deferred_in_views(&manifest, &[view]).unwrap();
    assert!(pinning.stale.is_empty());
    assert_eq!(pinning.pins.pinned().count(), 1);
}

#[test]
fn ordinary_host_manifest_forwards_mountinfo_budget() {
    use p11scope::discovery::identity::pin_manifest_objects_deferred_in_views_with_budget;

    let d = tmpdir("manifest_pinning_host_mountinfo_budget");
    let so = cc_so(&d, "provider", "int f(void){return 1;}\n");
    let manifest = manifest_for(&so);
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: 0,
    });
    // Never-stop: budget exhaustion gaps the object, siblings continue.
    let pinning = pin_manifest_objects_deferred_in_views_with_budget(&manifest, &[], &mut budget)
        .expect("exhausted budget gaps the object");
    assert_eq!(pinning.pins.pinned().count(), 0);
    assert_eq!(pinning.skipped.len(), 1);
    assert!(
        pinning.skipped[0].reason.contains("attempted-I/O ceiling"),
        "{:?}",
        pinning.skipped
    );
    assert_eq!(budget.attempted_io_bytes(), 0);
}

#[test]
fn retained_view_manifest_forwards_mountinfo_budget() {
    use p11scope::discovery::identity::pin_manifest_objects_deferred_in_views_with_budget;

    let d = tmpdir("manifest_pinning_retained_mountinfo_budget");
    let so = cc_so(&d, "provider", "int f(void){return 1;}\n");
    let pid = std::process::id();
    let locator = PathBuf::from(format!("/proc/{pid}/root{}", so.display()));
    let manifest = manifest_for(&locator);
    let view = ProcessView::open(ProcessViewId(22), pid).unwrap();
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: 0,
    });
    // Never-stop: budget exhaustion gaps the object, siblings continue.
    let pinning =
        pin_manifest_objects_deferred_in_views_with_budget(&manifest, &[view], &mut budget)
            .expect("exhausted budget gaps the object");
    assert_eq!(pinning.pins.pinned().count(), 0);
    assert_eq!(pinning.skipped.len(), 1);
    assert!(
        pinning.skipped[0].reason.contains("attempted-I/O ceiling"),
        "{:?}",
        pinning.skipped
    );
    assert_eq!(budget.attempted_io_bytes(), 0);
}

#[test]
fn a_missing_locator_is_stale_but_malformed_is_invalid_and_other_open_failures_are_gapped() {
    use p11scope::discovery::identity::{
        ManifestPinError, ManifestStaleReason, pin_manifest_objects_deferred,
    };

    let d = tmpdir("manifest_pinning_typed_open_stale");
    let so = cc_so(&d, "gone", "int f(void){return 1;}\n");
    let m = manifest_for(&so);
    std::fs::remove_file(&so).unwrap();
    let pinned = pin_manifest_objects_deferred(&m).expect("ENOENT is decided after scanning");
    assert_eq!(pinned.stale.len(), 1);
    assert_eq!(pinned.stale[0].reason, ManifestStaleReason::OpenStale);

    let mut malformed = m.clone();
    malformed.module_path = "relative.so".into();
    assert!(matches!(
        pin_manifest_objects_deferred(&malformed),
        Err(ManifestPinError::Invalid(_))
    ));

    let directory = d.join("not-a-file");
    std::fs::create_dir_all(&directory).unwrap();
    let mut non_regular = manifest_for(&PathBuf::from("/bin/sh"));
    non_regular.module_path = directory.display().to_string();
    non_regular.objects[0].path = directory.display().to_string();
    non_regular.provenance_objects[0].path = directory.display().to_string();
    // Never-stop: a non-regular object gaps, siblings continue.
    let pinning = pin_manifest_objects_deferred(&non_regular).expect("non-regular object gaps");
    assert_eq!(pinning.pins.pinned().count(), 0);
    assert_eq!(pinning.skipped.len(), 1);
}

#[test]
fn vanished_object_is_refused() {
    let d = tmpdir("manifest_pinning_gone");
    let so = cc_so(&d, "gone", "int f(void){return 1;}\n");
    let m = manifest_for(&so);
    std::fs::remove_file(&so).unwrap();
    let err = p11scope::discovery::identity::pin_manifest_objects(&m).unwrap_err();
    assert_eq!(err.len(), 1);
}

#[test]
fn non_reusable_identity_is_refused_even_if_unchanged() {
    let d = tmpdir("manifest_pinning_unreusable");
    let so = cc_so(&d, "unreusable", "int f(void){return 1;}\n");
    let mut m = manifest_for(&so);
    m.objects[0].identity = ObjectIdentity {
        kind: IdentityKind::Unavailable,
        value: None,
        sha256: None,
        reusable: false,
        note: Some("read failed".into()),
    };
    let err = p11scope::discovery::identity::pin_manifest_objects(&m).unwrap_err();
    assert_eq!(err.len(), 1);
    assert!(err[0].contains("not reusable"), "{err:?}");
}

#[test]
fn relative_and_duplicate_manifest_objects_are_refused() {
    let d = tmpdir("manifest_pinning_structure");
    let so = cc_so(&d, "structure", "int f(void){return 1;}\n");
    let mut m = manifest_for(&so);
    m.module_path = "structure.so".into();
    m.objects[0].path = "structure.so".into();
    let err = p11scope::discovery::identity::pin_manifest_objects(&m).unwrap_err();
    assert!(
        err.iter().any(|problem| problem.contains("absolute")),
        "{err:?}"
    );

    let mut m = manifest_for(&so);
    m.objects.push(m.objects[0].clone());
    let err = p11scope::discovery::identity::pin_manifest_objects(&m).unwrap_err();
    assert!(
        err.iter()
            .any(|problem| problem.contains("duplicate object id")),
        "{err:?}"
    );
}

#[test]
fn symlink_is_pinned_and_non_executable_offsets_are_refused() {
    let d = tmpdir("manifest_pinning_target_shape");
    let so = cc_so(&d, "target", "int f(void){return 1;}\n");
    let link = d.join("target-link.so");
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(&so, &link).unwrap();
    let mut symlink_manifest = manifest_for(&so);
    symlink_manifest.module_path = link.display().to_string();
    symlink_manifest.objects[0].path = link.display().to_string();
    let pinned = p11scope::discovery::identity::pin_manifest_objects(&symlink_manifest).unwrap();
    // Note the shape: `objects[0].path` is the symlink the operator named, while
    // `provenance_objects[0].path` is what a mapping of it shows — the two pathnames
    // in one manifest that `p11scope-discover` produces for any provider named
    // through a symlink. A pin is filed under the *object's* path and keyed by the
    // identity that path resolves to; `main.rs::retarget_to_pins` relies on exactly
    // that pairing to replace a stale recorded identity with the live one.
    let summary = pinned.pinned().next().expect("one object is pinned");
    assert_eq!(pinned.pinned().count(), 1);
    assert_eq!(summary.path, symlink_manifest.objects[0].path);
    assert_ne!(summary.path, symlink_manifest.provenance_objects[0].path);
    assert_eq!(summary.key, manifest_key(&link));
    let attach = pinned
        .attach_path_for(summary.id)
        .expect("a symlinked object is pinned by the identity it resolves to");
    let replacement = cc_so(&d, "replacement", "int f(void){return 2;}\n");
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(&replacement, &link).unwrap();
    let pinned_metadata = std::fs::metadata(&attach).unwrap();
    let original_metadata = std::fs::metadata(&so).unwrap();
    let replacement_metadata = std::fs::metadata(&replacement).unwrap();
    assert_eq!(
        (pinned_metadata.dev(), pinned_metadata.ino()),
        (original_metadata.dev(), original_metadata.ino())
    );
    assert_ne!(
        (pinned_metadata.dev(), pinned_metadata.ino()),
        (replacement_metadata.dev(), replacement_metadata.ino())
    );

    let mut offset_manifest = manifest_for(&so);
    let non_executable_offset = first_non_executable_offset(&so);
    offset_manifest.surfaces[0] = SurfaceRecord {
        source: SurfaceSource::LegacyFunctionList,
        acquisition: Acquisition::Ok,
        version: Some(Version { major: 2, minor: 0 }),
        walk: WalkOutcome::Full,
        functions: pkcs11_module::FUNCTION_LIST_FIELDS
            .iter()
            .map(|field| FunctionRecord {
                name: field.name.into(),
                resolution: Resolution::Resolved {
                    object: 0,
                    file_offset: if field.name == "C_Initialize" {
                        non_executable_offset
                    } else {
                        first_executable_offset(&so)
                    },
                },
            })
            .collect(),
    };
    let err = p11scope::discovery::identity::pin_manifest_objects(&offset_manifest).unwrap_err();
    assert!(
        err.iter()
            .any(|problem| problem.contains("executable ELF segment")),
        "{err:?}"
    );

    let mut selection_offset_manifest = manifest_for(&so);
    selection_offset_manifest.selection_evidence = queried_selection_matrix();
    selection_offset_manifest.selection_evidence.tables = vec![SelectionTable {
        id: 0,
        version: Version { major: 3, minor: 0 },
        walk: WalkOutcome::Full,
        functions: pkcs11_module::FUNCTION_LIST_FIELDS
            .iter()
            .chain(pkcs11_module::FUNCTION_LIST_3_0_EXTRA_FIELDS.iter())
            .map(|field| FunctionRecord {
                name: field.name.into(),
                resolution: Resolution::Resolved {
                    object: 0,
                    file_offset: if field.name == "C_Initialize" {
                        non_executable_offset
                    } else {
                        first_executable_offset(&so)
                    },
                },
            })
            .collect(),
        semantic_authorized: false,
    }];
    let query = &mut selection_offset_manifest.selection_evidence.queries[4];
    query.rv = 0;
    query.result = Some(SelectionResult {
        name: SelectionNameClass::ExactStandard,
        version: SelectionVersionClass::V3_0,
        flags: 0,
    });
    query.selection_table = Some(0);
    query.authority = SelectionAuthority::SelectionCountOnly;
    let err = p11scope::discovery::identity::pin_manifest_objects(&selection_offset_manifest)
        .unwrap_err();
    assert!(
        err.iter()
            .any(|problem| problem.contains("executable ELF segment")),
        "{err:?}"
    );
}

#[test]
fn reordered_or_unknown_standard_function_names_are_refused() {
    let d = tmpdir("manifest_pinning_names");
    let so = cc_so(&d, "names", "int f(void){return 1;}\n");
    let mut m = manifest_for(&so);
    m.surfaces[0] = SurfaceRecord {
        source: SurfaceSource::LegacyFunctionList,
        acquisition: Acquisition::Ok,
        version: Some(Version { major: 2, minor: 0 }),
        walk: WalkOutcome::Full,
        functions: pkcs11_module::FUNCTION_LIST_FIELDS
            .iter()
            .enumerate()
            .map(|(index, field)| FunctionRecord {
                name: field.name.into(),
                resolution: Resolution::Resolved {
                    object: 0,
                    file_offset: first_executable_offset(&so) + index as u64,
                },
            })
            .collect(),
    };
    m.surfaces[0].functions.swap(0, 1);
    let err = p11scope::discovery::identity::pin_manifest_objects(&m).unwrap_err();
    assert!(
        err.iter()
            .any(|problem| problem.contains("canonical function order")),
        "{err:?}"
    );

    m.surfaces[0].functions.swap(0, 1);
    m.surfaces[0].functions[0].name = "C_Evil".into();
    let err = p11scope::discovery::identity::pin_manifest_objects(&m).unwrap_err();
    assert!(
        err.iter()
            .any(|problem| problem.contains("canonical function order")),
        "{err:?}"
    );
}

#[test]
fn every_supported_table_boundary_passes_structural_reuse_validation() {
    let d = tmpdir("manifest_pinning_versions");
    let so = cc_so(&d, "versions", "int f(void){return 1;}\n");
    let offset = first_executable_offset(&so);
    let all: Vec<&str> = pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .chain(pkcs11_module::FUNCTION_LIST_3_0_EXTRA_FIELDS)
        .chain(pkcs11_module::FUNCTION_LIST_3_2_EXTRA_FIELDS)
        .map(|field| field.name)
        .collect();
    let mut m = manifest_for(&so);
    m.interface_list = Acquisition::Ok;
    for (index, (major, minor, count, prefix, alternate)) in [
        (2, 40, 68, false, false),
        (3, 0, 92, false, false),
        (3, 1, 92, false, false),
        (3, 2, 104, false, false),
        (3, 9, 104, true, false),
        (3, 2, 104, true, true),
        (4, 19, 68, true, false),
    ]
    .into_iter()
    .enumerate()
    {
        m.surfaces.push(SurfaceRecord {
            source: SurfaceSource::Interface {
                index,
                raw_name_hex: Some(
                    if alternate {
                        "416c7465726e617465"
                    } else {
                        "504b4353203131"
                    }
                    .into(),
                ),
                name_lossy: Some(if alternate { "Alternate" } else { "PKCS 11" }.into()),
                name_error: None,
                flags: 0,
                classification: if alternate {
                    InterfaceClassification::CorroboratedStandardPrefix
                } else {
                    InterfaceClassification::ExactStandard
                },
            },
            acquisition: Acquisition::Ok,
            version: Some(Version { major, minor }),
            walk: if prefix {
                WalkOutcome::KnownPrefix
            } else {
                WalkOutcome::Full
            },
            functions: all[..count]
                .iter()
                .map(|name| FunctionRecord {
                    name: (*name).into(),
                    resolution: Resolution::Resolved {
                        object: 0,
                        file_offset: offset,
                    },
                })
                .collect(),
        });
    }
    m.surfaces[0] = SurfaceRecord {
        source: SurfaceSource::LegacyFunctionList,
        acquisition: Acquisition::Ok,
        version: Some(Version { major: 2, minor: 0 }),
        walk: WalkOutcome::Full,
        functions: all[..68]
            .iter()
            .map(|name| FunctionRecord {
                name: (*name).into(),
                resolution: Resolution::Resolved {
                    object: 0,
                    file_offset: offset,
                },
            })
            .collect(),
    };
    assert!(p11scope::discovery::identity::pin_manifest_objects(&m).is_ok());

    let mut mislabeled = m;
    let SurfaceSource::Interface { raw_name_hex, .. } = &mut mislabeled.surfaces[1].source else {
        unreachable!()
    };
    *raw_name_hex = Some("416c7465726e617465".into());
    let err = p11scope::discovery::identity::pin_manifest_objects(&mislabeled).unwrap_err();
    assert!(
        err.iter()
            .any(|problem| problem.contains("exact_standard classification")),
        "{err:?}"
    );
}

#[test]
fn acquisition_evidence_cannot_be_omitted_or_invented() {
    let d = tmpdir("manifest_pinning_acquisition_evidence");
    let so = cc_so(&d, "evidence", "int f(void){return 1;}\n");

    let mut missing_legacy = manifest_for(&so);
    missing_legacy.surfaces.clear();
    let err = p11scope::discovery::identity::pin_manifest_objects(&missing_legacy).unwrap_err();
    assert!(
        err.iter()
            .any(|problem| problem.contains("exactly one legacy")),
        "{err:?}"
    );

    let mut missing_interfaces = manifest_for(&so);
    missing_interfaces.interface_list = Acquisition::Ok;
    let err = p11scope::discovery::identity::pin_manifest_objects(&missing_interfaces).unwrap_err();
    assert!(
        err.iter()
            .any(|problem| problem.contains("interface indices")),
        "{err:?}"
    );
}

#[test]
fn manifest_v5_requires_a_whole_file_provenance_closure() {
    let d = tmpdir("manifest_pinning_missing_provenance_closure");
    let so = cc_so(&d, "missing-closure", "int f(void){return 1;}\n");
    let mut manifest = manifest_for(&so);
    manifest.provenance_objects.clear();

    let errors = p11scope::discovery::identity::pin_manifest_objects(&manifest).unwrap_err();
    assert!(
        errors
            .iter()
            .any(|error| error.contains("provenance objects")),
        "{errors:?}"
    );
}

#[test]
fn byte_identical_aliases_require_an_unambiguous_provenance_relation() {
    let d = tmpdir("manifest_pinning_ambiguous_provenance");
    let so = cc_so(&d, "provider", "int f(void){return 1;}\n");
    let identity = p11scope_manifest::identity::inspect_file(
        &p11scope_manifest::identity::open_object(&so).unwrap(),
    )
    .unwrap()
    .identity;
    let mut m = manifest_for(&so);
    m.module_path = "/aliases/a.so".into();
    m.objects = vec![
        ObjectRecord {
            id: 0,
            path: "/aliases/a.so".into(),
            identity: identity.clone(),
        },
        ObjectRecord {
            id: 1,
            path: "/aliases/b.so".into(),
            identity: identity.clone(),
        },
    ];
    m.provenance_objects = vec![
        ProvenanceObject {
            path: "/real/a.so".into(),
            device_major: 8,
            device_minor: 1,
            inode: 101,
            identity: identity.clone(),
        },
        ProvenanceObject {
            path: "/real/b.so".into(),
            device_major: 8,
            device_minor: 1,
            inode: 102,
            identity,
        },
    ];

    let problems = p11scope::manifest_input::validate_structure(&m);
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("matches multiple provenance objects")),
        "first-digest provenance remained authoritative: {problems:?}"
    );
}

#[test]
fn aggregate_object_bytes_degrade_through_the_batch_gap() {
    let d = tmpdir("manifest_pinning_aggregate_object_bytes");
    let so = cc_so(&d, "small", "int f(void){return 1;}\n");
    let _guard = CC_LOCK.lock().unwrap();
    let mut m = manifest_for(&so);
    for id in 1..=2 {
        let path = d.join(format!("large-{id}.so"));
        let file = std::fs::File::create(&path).unwrap();
        // v0.8.0: the batch allowance is enforced incrementally as
        // identify reads stream, so this aggregate twin streams one
        // allowance worth of bytes before the named gap (no upfront
        // size refusal).
        file.set_len(512 * 1024 * 1024).unwrap();
        m.objects.push(ObjectRecord {
            id,
            path: path.display().to_string(),
            identity: ObjectIdentity {
                kind: IdentityKind::Sha256,
                value: Some("00".repeat(32)),
                sha256: Some("00".repeat(32)),
                reusable: true,
                note: None,
            },
        });
        let key = p11scope_manifest::identity::mapping_file_key(&file).unwrap();
        m.provenance_objects.push(ProvenanceObject {
            path: path.display().to_string(),
            device_major: key.device_major,
            device_minor: key.device_minor,
            inode: key.inode,
            identity: ObjectIdentity {
                kind: IdentityKind::Sha256,
                value: Some("00".repeat(32)),
                sha256: Some("00".repeat(32)),
                reusable: true,
                note: None,
            },
        });
    }
    let err = p11scope::discovery::identity::pin_manifest_objects(&m).unwrap_err();
    assert!(
        err.iter().any(|problem| problem.contains("objects total")),
        "{err:?}"
    );
}

#[test]
fn same_size_overwrite_changes_ctime_and_is_detected() {
    let d = tmpdir("manifest_pinning_same_size_overwrite");
    let so = cc_so(&d, "provider", "int f(void){return 1;}\n");
    let m = manifest_for(&so);
    let pinned = p11scope::discovery::identity::pin_manifest_objects(&m).unwrap();
    assert!(pinned.check_unchanged().unwrap());
    std::thread::sleep(std::time::Duration::from_millis(20)); // ctime granularity margin
    // Overwrite the first byte with itself: size and content unchanged, ctime bumped.
    let first = std::fs::read(&so).unwrap()[0];
    let mut f = std::fs::OpenOptions::new().write(true).open(&so).unwrap();
    std::io::Write::write_all(&mut f, &[first]).unwrap();
    drop(f);
    assert!(
        !pinned.check_unchanged().unwrap(),
        "ctime change must be detected"
    );
}

#[test]
fn replacing_the_file_by_rename_keeps_the_pinned_inode_but_reports_a_change() {
    let d = tmpdir("manifest_pinning_rename_over");
    let so = cc_so(&d, "provider", "int f(void){return 1;}\n");
    let m = manifest_for(&so);
    let pinned = p11scope::discovery::identity::pin_manifest_objects(&m).unwrap();
    let old_bytes = std::fs::read(&so).unwrap();
    let key = manifest_key(&so);
    let id = pinned.pinned().find(|pin| pin.key == key).unwrap().id;
    let attach = pinned.attach_path_for(id).unwrap();
    assert!(attach.starts_with("/proc/self/fd/"));
    std::thread::sleep(std::time::Duration::from_millis(20)); // ctime granularity margin
    let other = cc_so(&d, "other", "int g(void){return 2;}\n");
    std::fs::rename(&other, &so).unwrap(); // new inode at the old path
    // The fd still pins the old inode (aya would attach to the old bytes) …
    assert_eq!(
        std::fs::read(&attach).unwrap(),
        old_bytes,
        "the old inode is what we hold"
    );
    // … but unlinking the old inode bumped its ctime, so the change is reported
    // conservatively (a rename-over is indistinguishable from an in-place write
    // without relying on the settable mtime; the capture continues, PARTIAL).
    assert!(
        !pinned.check_unchanged().unwrap(),
        "rename-over is reported as a change"
    );
}

#[test]
fn a_pid_pin_detects_process_exit() {
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .die_with_parent()
        .spawn()
        .unwrap();
    let pin = p11scope::process::PidPin::open(child.id()).expect("pin a live child");
    assert!(pin.still_the_same());
    child.kill().unwrap();
    child.wait().unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while pin.still_the_same() {
        assert!(
            std::time::Instant::now() < deadline,
            "exit must become visible"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// Scan an owned child's stable mappings. Scanning the test process itself races
/// the observer's temporary ELF/identity mappings (including other test threads),
/// correctly refusing changed mappings before pinning or merging can be tested.
struct ScannedChild {
    child: std::process::Child,
    exe: PathBuf,
}

impl ScannedChild {
    fn new(name: &str, sparse_len: Option<u64>) -> Self {
        use std::io::Read as _;
        use std::os::fd::AsRawFd as _;
        use std::process::Stdio;

        let dir = tmpdir(name);
        let source = dir.join("hold.c");
        let executable = dir.join("hold");
        std::fs::write(
            &source,
            "#include <unistd.h>\nint main(void) { char ready = 'R', stop; if (write(1, &ready, 1) != 1) return 2; return read(0, &stop, 1) == 1 ? 0 : 3; }\n",
        )
        .unwrap();
        {
            let _guard = CC_LOCK.lock().unwrap();
            assert!(
                Command::new("gcc")
                    .arg("-o")
                    .arg(&executable)
                    .arg(&source)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        if let Some(len) = sparse_len {
            // Extend before exec: the tail is outside the loaded ELF segments.
            std::fs::OpenOptions::new()
                .write(true)
                .open(&executable)
                .unwrap()
                .set_len(len)
                .unwrap();
        }
        let mut child = Self {
            child: Command::new(&executable)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .die_with_parent()
                .spawn()
                .unwrap(),
            exe: executable,
        };
        let stdout = child.child.stdout.as_mut().unwrap();
        let mut poll = libc::pollfd {
            fd: stdout.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: the child pipe stays open and poll borrows one initialized fd.
        let ready_events = unsafe { libc::poll(&mut poll, 1, 5000) };
        assert_eq!(ready_events, 1, "child readiness deadline or poll failure");
        assert_ne!(poll.revents & libc::POLLIN, 0, "child closed before ready");
        let mut ready = [0];
        stdout.read_exact(&mut ready).unwrap();
        assert_eq!(ready, [b'R']);
        child.exe = std::fs::read_link(format!("/proc/{}/exe", child.pid())).unwrap();
        child
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn scan(&self) -> Vec<p11scope::discovery::scan::ScannedModule> {
        use p11scope::discovery::hooks::HookRegistry;
        use p11scope::discovery::scan::{ScanOutcome, ScanRequest, scan_pid};

        let outcome = scan_pid(
            &ScanRequest {
                pid: self.pid(),
                hints: std::slice::from_ref(&self.exe),
                hooks: &HookRegistry::builtin(),
            },
            &mut CaptureWorkBudget::default(),
        )
        .unwrap();
        let ScanOutcome::Scanned {
            modules, skipped, ..
        } = outcome
        else {
            panic!("the owned child's memory must be readable: {outcome:?}")
        };
        assert_eq!(
            modules.len(),
            1,
            "the hinted child executable must be selected before testing pinning: {skipped:?}"
        );
        assert_eq!(modules[0].path, self.exe.display().to_string());
        modules
    }
}

impl Drop for ScannedChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn scanned_objects_are_pinned_hashed_and_attachable() {
    let child = ScannedChild::new("manifest_pinning_scanned", None);
    let exe = &child.exe;
    let modules = child.scan();
    let (pinned, skipped) = p11scope::discovery::identity::pin_scanned_objects(
        child.pid(),
        &modules,
        &mut CaptureWorkBudget::default(),
    )
    .unwrap();
    assert!(
        skipped.is_empty(),
        "the stable child must be pinnable: {skipped:?}"
    );
    // The fixture has no function table, so the hint names exactly its executable.
    assert!(
        pinned.pinned().any(|s| s.path == exe.display().to_string()),
        "the hinted executable must be pinned"
    );
    for summary in pinned.pinned() {
        assert_eq!(summary.sha256.len(), 64, "sha256 must be a full digest");
        let attach = pinned.attach_path_for(summary.id).unwrap();
        assert!(attach.starts_with("/proc/self/fd/"), "{attach:?}");
        assert!(
            std::fs::metadata(&attach).is_ok(),
            "the pinned fd must still be open"
        );
    }
    assert!(pinned.check_unchanged().unwrap());
}

#[test]
fn a_retargeted_path_is_skipped_as_an_identity_mismatch() {
    use p11scope::discovery::scan::ScannedModule;
    use p11scope_manifest::maps::{Device, ObjectKey};

    // The path the scan named still resolves — to a different inode than the mapping
    // reported. That is what a retargeted path looks like, and it must never be pinned.
    let exe = std::env::current_exe().unwrap();
    let module = ScannedModule {
        rx_examined: false,
        table_decode_attempted: false,
        rx_segment_proof: p11scope::discovery::scan::RxSegmentProof::CodeOnly,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        view: ProcessViewId(0),
        mount_namespace: current_mount_namespace(),
        key: ObjectKey {
            device: Device { major: 0, minor: 0 },
            inode: std::fs::metadata(&exe).unwrap().ino() + 1,
        },
        path: exe.display().to_string(),
        tables_scan_finished: false,
        tables_decode_stopped: false,
        decoder_abi: None,
        exports: vec![],
        tables: vec![],
        interfaces: vec![],
    };
    let (pinned, skipped) = p11scope::discovery::identity::pin_scanned_objects(
        std::process::id(),
        &[module],
        &mut CaptureWorkBudget::default(),
    )
    .unwrap();
    assert_eq!(pinned.pinned().count(), 0, "a mismatch must not be pinned");
    assert_eq!(skipped.len(), 1, "{skipped:?}");
    assert!(
        skipped[0].reason.starts_with("identity_mismatch"),
        "{:?}",
        skipped[0]
    );
    assert_eq!(skipped[0].subject, exe.display().to_string());
}

fn unlisted_memfd() -> std::fs::File {
    use std::ffi::CString;
    use std::io::Write as _;
    use std::os::fd::FromRawFd as _;

    let name = CString::new("p11scope-identity-unavailable").unwrap();
    // SAFETY: valid NUL-terminated name and supported memfd flags; success returns a
    // uniquely owned descriptor transferred immediately into `File`.
    let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
    assert!(fd >= 0, "memfd_create: {}", std::io::Error::last_os_error());
    let mut memfd = unsafe { std::fs::File::from_raw_fd(fd) };
    memfd.write_all(b"owned identity fixture").unwrap();
    memfd
}

#[test]
fn a_memfd_magic_link_is_refused_before_target_identity() {
    use p11scope::discovery::scan::ScannedModule;
    use p11scope_manifest::maps::{Device, ObjectKey};
    use std::os::fd::AsRawFd as _;

    let memfd = unlisted_memfd();
    let memfd_path = format!("/proc/self/fd/{}", memfd.as_raw_fd());
    let metadata = memfd.metadata().unwrap();
    let module = ScannedModule {
        rx_examined: false,
        table_decode_attempted: false,
        rx_segment_proof: p11scope::discovery::scan::RxSegmentProof::CodeOnly,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        view: ProcessViewId(0),
        mount_namespace: current_mount_namespace(),
        key: ObjectKey {
            device: Device {
                major: 0xffff,
                minor: 0xffff,
            },
            inode: metadata.ino(),
        },
        path: memfd_path.clone(),
        tables_scan_finished: false,
        tables_decode_stopped: false,
        decoder_abi: None,
        exports: vec![],
        tables: vec![],
        interfaces: vec![],
    };
    let (pinned, skipped) = p11scope::discovery::identity::pin_scanned_objects(
        std::process::id(),
        &[module],
        &mut CaptureWorkBudget::default(),
    )
    .unwrap();
    assert_eq!(
        pinned.pinned().count(),
        0,
        "inode-only identity was accepted"
    );
    assert_eq!(skipped.len(), 1, "{skipped:?}");
    assert_eq!(skipped[0].subject, memfd_path);
    assert!(
        skipped[0]
            .reason
            .starts_with("opening object within retained target root:")
            && skipped[0].reason.contains("os error 40"),
        "{:?}",
        skipped[0]
    );
}

#[test]
fn an_unlisted_retained_memfd_never_uses_inode_only_identity() {
    // The exact fd's internal mount is absent from mountinfo. Its real
    // inode remains available, but it cannot supply a comparable maps key.
    let memfd = unlisted_memfd();
    assert_ne!(memfd.metadata().unwrap().ino(), 0);
    let mapping_error = p11scope_manifest::identity::mapping_file_key(&memfd)
        .expect_err("memfd mount identity must be absent from mountinfo");
    assert!(
        mapping_error.contains("missing from the mount table"),
        "{mapping_error}"
    );
    let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
    let mut budget = CaptureWorkBudget::default();
    let error = p11scope::discovery::identity::retained_object_key(&view, &memfd, &mut budget)
        .expect_err("an actual retained inode cannot replace a missing mount identity");
    assert!(
        error.starts_with("mapping identity unavailable:"),
        "{error}"
    );
    assert!(error.contains("missing from the mount table"), "{error}");
    assert!(
        budget.attempted_io_bytes() > 0,
        "the real target mount table was read"
    );
}

#[test]
fn an_object_over_the_byte_budget_is_skipped_with_the_named_gap() {
    // The per-operation allowance also bounds every mount-table read
    // (read_mountinfo_with caps a table at min(per_object_bytes,
    // MAX_MOUNTINFO_BYTES)), and pinning reads the child's mountinfo
    // before it can hash the object. A ~16 KB `hold` made the allowance
    // below smaller than a busy host's mount table, so the case failed on
    // the table, not the object (DR-PINNING-MOUNTINFO-HOST-SIZE).
    // Extend `hold` with a sparse tail past the absolute 64 MiB mount-table
    // ceiling: the allowance then never binds the table before the product's
    // own ceiling does, on any host. Bytes past the ELF's segments are never
    // loaded. v0.8.0: the hash reads to the window allowance, then degrades
    // through the I/O ceiling's named gap (never a size refusal, and the
    // partial digest is never trusted).
    const MOUNT_TABLE_CEILING: u64 = 64 * 1024 * 1024;
    assert!(
        split_sources::read("src/discovery/scan.rs")
            .contains("const MAX_MOUNTINFO_BYTES: u64 = 64 * 1024 * 1024;"),
        "MOUNT_TABLE_CEILING must track scan.rs MAX_MOUNTINFO_BYTES"
    );
    let child = ScannedChild::new("byte-budget-child", Some(MOUNT_TABLE_CEILING + 2));
    let modules = child.scan();
    let exe = &child.exe;
    // Sized from live data: one byte under the object the scan actually reported.
    let len = std::fs::metadata(exe).unwrap().len();
    assert!(
        len - 1 > MOUNT_TABLE_CEILING,
        "hold was not extended: {len}"
    );
    let limits = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: len - 1,
    };
    let (pinned, skipped) = p11scope::discovery::identity::pin_scanned_objects(
        child.pid(),
        &modules,
        &mut CaptureWorkBudget::new(limits),
    )
    .unwrap();
    assert_eq!(
        pinned.pinned().count(),
        0,
        "a partial digest is never trusted"
    );
    assert_eq!(skipped.len(), 1, "{skipped:?}");
    let reason = &skipped[0].reason;
    assert!(
        reason.contains("attempted-I/O ceiling"),
        "the exhausted allowance keeps its named gap: {reason}"
    );
    assert!(
        !reason.contains("too_large") && !reason.contains("limit is"),
        "no size wording may remain: {reason}"
    );
}

#[test]
fn hash_budget_charges_the_prefix_read_before_aggregate_exhaustion() {
    use p11scope::discovery::scan::ScanLimits;

    // As in the per-object case, the budget must fit any allowed mount table
    // before it can exercise the hash. The child's mappings remain small.
    let child = ScannedChild::new("hash-prefix-child", Some(64 * 1024 * 1024 + 2));
    let modules = child.scan();
    let len = std::fs::metadata(&child.exe).unwrap().len();
    let total_bytes = len - 1;
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: len,
        total_bytes,
    });
    let (pinned, skipped) =
        p11scope::discovery::identity::pin_scanned_objects(child.pid(), &modules, &mut budget)
            .unwrap();
    assert_eq!(
        pinned.pinned().count(),
        0,
        "a partial digest is never trusted"
    );
    assert_eq!(
        budget.attempted_io_bytes(),
        total_bytes,
        "the completed prefix remains charged"
    );
    assert!(
        skipped
            .iter()
            .any(|skip| skip.reason.contains("capture") && skip.reason.contains("ceiling")),
        "the unread hash remainder must be explicit: {skipped:?}"
    );
}

#[test]
fn expired_deadline_refuses_pin_hash_before_reading() {
    let child = ScannedChild::new("hash-deadline-child", None);
    let modules = child.scan();
    let view = ProcessView::open(modules[0].view, child.pid()).unwrap();
    let mut budget = CaptureWorkBudget::default();
    budget.set_deadline(Some(0));
    let (pinned, skipped) =
        p11scope::discovery::identity::pin_scanned_view_objects(&view, &modules, &mut budget)
            .unwrap();
    assert_eq!(pinned.pinned().count(), 0);
    assert_eq!(budget.attempted_io_bytes(), 0);
    assert!(
        skipped
            .iter()
            .any(|skip| skip.reason.contains("capture discovery deadline")),
        "the refused hash must name the deadline: {skipped:?}"
    );
}

#[test]
fn expired_deadline_refuses_pin_view_construction_before_reading() {
    let child = ScannedChild::new("pin-construction-deadline-child", None);
    let modules = child.scan();
    let mut budget = CaptureWorkBudget::default();
    budget.set_deadline(Some(0));
    let error =
        p11scope::discovery::identity::pin_scanned_objects(child.pid(), &modules, &mut budget)
            .expect_err("an expired budget cannot construct a process view");
    assert_eq!(
        error,
        "capture discovery deadline reached; remaining provider bytes were not scanned"
    );
    assert_eq!(budget.attempted_io_bytes(), 0);

    let (pinned, skipped) = p11scope::discovery::identity::pin_scanned_objects(
        child.pid(),
        &modules,
        &mut CaptureWorkBudget::default(),
    )
    .unwrap();
    assert!(
        skipped.is_empty(),
        "healthy construction/pinning: {skipped:?}"
    );
    assert_eq!(pinned.pinned().count(), 1);
}

#[test]
fn a_failed_hash_attempt_still_consumes_the_capture_budget() {
    use p11scope::discovery::scan::{ScanLimits, ScannedModule};

    let dir = tmpdir("failed-hash-budget");
    let valid = cc_so(&dir, "valid-budget", "int exported(void) { return 0; }");
    let invalid = dir.join("invalid-budget.so");
    let mut bytes = std::fs::read(&valid).unwrap();
    bytes[..4].copy_from_slice(b"NOPE");
    std::fs::write(&invalid, bytes).unwrap();
    let len = std::fs::metadata(&valid).unwrap().len();
    assert_eq!(len, std::fs::metadata(&invalid).unwrap().len());
    let module = |path: &Path| ScannedModule {
        rx_examined: false,
        table_decode_attempted: false,
        rx_segment_proof: p11scope::discovery::scan::RxSegmentProof::CodeOnly,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        view: ProcessViewId(0),
        mount_namespace: current_mount_namespace(),
        key: manifest_key(path),
        path: path.display().to_string(),
        tables_scan_finished: false,
        tables_decode_stopped: false,
        decoder_abi: None,
        exports: vec![],
        tables: vec![],
        interfaces: vec![],
    };
    let limits = ScanLimits {
        per_object_bytes: len,
        total_bytes: len,
    };
    let mut budget = CaptureWorkBudget::new(limits);
    let (_, failed) = p11scope::discovery::identity::pin_scanned_objects(
        std::process::id(),
        &[module(&invalid)],
        &mut budget,
    )
    .unwrap();
    assert_eq!(failed.len(), 1, "the invalid ELF must fail after its read");
    let (retry, skipped) = p11scope::discovery::identity::pin_scanned_objects(
        std::process::id(),
        &[module(&valid)],
        &mut budget,
    )
    .unwrap();
    assert_eq!(
        retry.pinned().count(),
        0,
        "a retry cannot regain spent bytes"
    );
    assert!(
        skipped
            .iter()
            .any(|skip| skip.reason.contains("capture attempted-I/O ceiling")),
        "the shared budget exhaustion must be explicit: {skipped:?}"
    );
}
