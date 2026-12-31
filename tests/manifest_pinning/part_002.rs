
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
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/discover");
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
                    .join("tests/fixtures/discover/version_matrix.c")
            )
            .args(defines)
            .status()
            .unwrap()
            .success()
    );
    provider
}

/// Real function starts of a fixture file: every place a constructed
/// manifest resolves must be one, or the plan refuses it.
fn function_starts_of(path: &Path) -> Vec<u64> {
    let file = scopekit_heldfile::open_object(path).unwrap();
    p11scope_manifest::identity::inspect_file(&file)
        .unwrap()
        .function_starts
}

/// One canonical function record: `resolved` decides NULL against a
/// distinct real start, so no two resolved slots alias each other.
fn canonical_function(ordinal: usize, resolved: bool, starts: &[u64]) -> FunctionRecord {
    FunctionRecord {
        name: pkcs11_module::function_name(ordinal)
            .expect("canonical ordinal")
            .to_owned(),
        resolution: if resolved {
            Resolution::Resolved {
                object: 0,
                file_offset: starts[ordinal],
            }
        } else {
            Resolution::NullPointer
        },
    }
}

/// The walk a complete table of this legacy version reports: full for an
/// exact layout, otherwise the known prefix.
fn legacy_walk(major: u8, minor: u8) -> WalkOutcome {
    match p11scope_manifest::validate::inventory_tables(
        pkcs11_module::Surface::LegacyFunctionList {
            version: cryptoki_sys::CK_VERSION { major, minor },
        },
    ) {
        pkcs11_module::TableSet::Walk(_) => WalkOutcome::Full,
        _ => WalkOutcome::KnownPrefix,
    }
}

/// The walk and slot count a complete table of this interface version
/// reports: full for an exact layout, otherwise the known prefix.
fn interface_layout(major: u8, minor: u8) -> (WalkOutcome, usize) {
    match p11scope_manifest::validate::inventory_tables(
        pkcs11_module::Surface::StandardInterface {
            version: cryptoki_sys::CK_VERSION { major, minor },
        },
    ) {
        pkcs11_module::TableSet::Walk(spans) => {
            (WalkOutcome::Full, spans.iter().map(|span| span.fields().len()).sum())
        }
        pkcs11_module::TableSet::WalkKnownPrefix(spans) => (
            WalkOutcome::KnownPrefix,
            spans.iter().map(|span| span.fields().len()).sum(),
        ),
        pkcs11_module::TableSet::Refuse => (WalkOutcome::KnownPrefix, 68),
    }
}

fn exact_interface(index: usize) -> SurfaceSource {
    SurfaceSource::Interface {
        index,
        raw_name_hex: Some("504b4353203131".into()),
        name_lossy: Some("PKCS 11".into()),
        name_error: None,
        flags: 0,
        classification: InterfaceClassification::ExactStandard,
    }
}

#[test]
fn provider_compatibility_prefixes_validate_and_plan_without_invented_nulls() {
    let donor = compatibility_fixture("prefix-donor", &["-DMATRIX_INTERFACES=0".into()]);
    let starts = function_starts_of(&donor);
    assert!(starts.len() >= 104, "the donor must offer 104 starts");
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
        let partial = words < 68;
        let walk = if partial {
            WalkOutcome::Unreadable {
                detail: format!("only {words} of 68 words readable"),
            }
        } else {
            legacy_walk(major, minor)
        };
        let functions = (0..words)
            .map(|ordinal| {
                canonical_function(ordinal, i32::try_from(ordinal).unwrap() == populated, &starts)
            })
            .collect();
        let mut manifest = manifest_for(&donor);
        manifest.surfaces[0] = SurfaceRecord {
            source: SurfaceSource::LegacyFunctionList,
            acquisition: Acquisition::Ok,
            version: Some(Version { major, minor }),
            walk,
            functions,
        };
        let problems = p11scope::manifest_input::validate_structure(&manifest);
        assert!(problems.is_empty(), "{name}: {problems:?}");
        let pins = p11scope::discovery::identity::pin_manifest_objects(&manifest).unwrap();
        let plan = manifest_plan(std::slice::from_ref(&manifest), &pins);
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
        let (full_walk, slots) = interface_layout(major, minor);
        assert_eq!(slots, bound, "{name}: the case bound is the layout");
        let take = words.min(bound);
        let walk = if words < bound {
            WalkOutcome::Unreadable {
                detail: format!("only {words} of {bound} words readable"),
            }
        } else {
            full_walk
        };
        let mut manifest = manifest_for(&donor);
        manifest.interface_list = Acquisition::Ok;
        manifest.surfaces[0] = SurfaceRecord {
            source: SurfaceSource::LegacyFunctionList,
            acquisition: Acquisition::Ok,
            version: Some(Version { major: 2, minor: 40 }),
            walk: WalkOutcome::Full,
            functions: (0..68).map(|ordinal| canonical_function(ordinal, false, &starts)).collect(),
        };
        manifest.surfaces.push(SurfaceRecord {
            source: exact_interface(0),
            acquisition: Acquisition::Ok,
            version: Some(Version { major, minor }),
            walk,
            functions: (0..take)
                .map(|ordinal| canonical_function(ordinal, true, &starts))
                .collect(),
        });
        let problems = p11scope::manifest_input::validate_structure(&manifest);
        assert!(problems.is_empty(), "{name}: {problems:?}");
        // Only this interface has targets; the complete all-NULL legacy table
        // cannot hide loss of the interface's observed entries.
        let pins = p11scope::discovery::identity::pin_manifest_objects(&manifest).unwrap();
        let plan = manifest_plan(&[manifest], &pins);
        assert_eq!(plan.entries_seen, 68 + take, "{name}");
        assert_eq!(plan.slots.len(), take, "{name}");
        assert_eq!(
            plan.surfaces[1].walk.starts_with("unreadable:"),
            words < bound,
            "{name}"
        );
        if take >= 92 {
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
    let donor = compatibility_fixture("unfamiliar-donor", &["-DMATRIX_INTERFACES=0".into()]);
    let starts = function_starts_of(&donor);
    let mut manifest = manifest_for(&donor);
    manifest.interface_list = Acquisition::Ok;
    let legacy = SurfaceRecord {
        source: SurfaceSource::LegacyFunctionList,
        acquisition: Acquisition::Ok,
        version: Some(Version { major: 4, minor: 19 }),
        walk: WalkOutcome::KnownPrefix,
        functions: (0..68)
            .map(|ordinal| canonical_function(ordinal, true, &starts))
            .collect(),
    };
    let mut surfaces = vec![legacy];
    for (position, (major, minor)) in [(3, 0), (3, 1), (3, 2)].into_iter().enumerate() {
        surfaces.push(SurfaceRecord {
            source: exact_interface(position),
            acquisition: Acquisition::Ok,
            version: Some(Version { major, minor }),
            walk: WalkOutcome::Unreadable {
                detail: "no words readable".into(),
            },
            functions: vec![],
        });
    }
    surfaces.push(SurfaceRecord {
        source: exact_interface(3),
        acquisition: Acquisition::Ok,
        version: Some(Version { major: 4, minor: 19 }),
        walk: WalkOutcome::KnownPrefix,
        functions: (0..68)
            .map(|ordinal| canonical_function(ordinal, true, &starts))
            .collect(),
    });
    manifest.surfaces = surfaces;
    let problems = p11scope::manifest_input::validate_structure(&manifest);
    assert!(problems.is_empty(), "{problems:?}");
    for surface_index in [0, 4] {
        let mut forged = manifest.clone();
        forged.selection_evidence = queried_selection_matrix();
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
                    file_offset: first_function_start(path),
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
        let plan = manifest_plan(&[prefix], &pins);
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
    let file = scopekit_heldfile::open_object(path).unwrap();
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
    manifest.schema = "p11scope-manifest/6".into();
    manifest.selection_evidence = queried_selection_matrix();
    assert!(
        p11scope::manifest_input::validate_structure(&manifest).is_empty(),
        "a v5 manifest with the fixed selection matrix should validate"
    );
}

/// A manifest the script writes for `provider`, for the selection
/// fixture shapes. Their tables live only at run time, so every one is
/// a getters-only manifest; each must still validate clean.
fn script_manifest(provider: &Path) -> Manifest {
    let out = provider.with_extension("script.json");
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/p11scope-manifest.py");
    let run = Command::new("python3")
        .args(["-I", "-S"])
        .arg(script)
        .arg(provider)
        .arg("-o")
        .arg(&out)
        .output()
        .unwrap();
    assert!(run.status.success(), "{provider:?}: {run:?}");
    serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap()
}

/// The test-only runtime walk (the engine and pre-arm tests use it for
/// fixtures whose tables exist only at run time) produces a manifest
/// that validates, pins and plans: 68 resolved legacy functions, one
/// slot each, every one authorized.
#[test]
fn runtime_walked_matrix_manifest_validates_pins_and_plans() {
    let provider = compatibility_fixture("walker-matrix", &["-DMATRIX_INTERFACES=1".into()]);
    let manifest = runtime_manifest::legacy_manifest(&provider).unwrap();
    assert_eq!(manifest.surfaces.len(), 1);
    assert_eq!(manifest.surfaces[0].functions.len(), 68);
    assert!(
        manifest.surfaces[0]
            .functions
            .iter()
            .all(|function| matches!(function.resolution, Resolution::Resolved { .. })),
        "every matrix slot is set"
    );
    let problems = p11scope::manifest_input::validate_structure(&manifest);
    assert!(problems.is_empty(), "{problems:?}");
    let pins = p11scope::discovery::identity::pin_manifest_objects(&manifest).unwrap();
    let plan = manifest_plan(&[manifest], &pins);
    assert_eq!(plan.entries_seen, 68);
    assert_eq!(plan.slots.len(), 68);
    assert!(plan.slots.iter().all(|slot| slot.semantic_authorized));
}

#[test]
fn script_manifests_for_selection_fixtures_validate() {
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
        let manifest = script_manifest(&provider);
        assert!(
            p11scope::manifest_input::is_getter_only(&manifest),
            "{mode} fixture: the script only sees the getters"
        );
        let problems = p11scope::manifest_input::validate_structure(&manifest);
        assert!(problems.is_empty(), "{mode} fixture: {problems:?}");
    }
}

#[test]
fn selection_agreement_requires_readable_fields() {
    let path = Path::new("/bin/true");
    let mut base = manifest_for(path);
    base.schema = "p11scope-manifest/6".into();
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
