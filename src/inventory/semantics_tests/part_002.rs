/// One 2.40 provider with `C_SignInit` and `C_Sign` resolved, its manifest
/// and its pin.
pub(crate) struct ProviderFixture {
    pub(crate) dir: tempfile::TempDir,
    pub(crate) manifest: Manifest,
    pub(crate) pins: PinnedObjects,
    offsets: [u64; 2],
}

impl ProviderFixture {
    pub(crate) fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("provider.so");
        crate::discovery::identity::write_fixture_library(&path);
        let file = open_object(&path).unwrap();
        let inspected = inspect_file(&file).unwrap();
        let mapping = mapping_file_key(&file).unwrap();
        // A manifest place gets a hook only where a function starts.
        let places = crate::discovery::identity::function_places(&inspected);
        let offsets = [places[0], places[1]];
        let functions =
            match pkcs11_module::tables_for(pkcs11_module::Surface::LegacyFunctionList {
                version: cryptoki_sys::CK_VERSION {
                    major: 2,
                    minor: 40,
                },
            }) {
                pkcs11_module::TableSet::Walk(spans) => spans
                    .iter()
                    .flat_map(|span| span.fields())
                    .map(|field| {
                        let resolution = match field.name {
                            "C_SignInit" => Resolution::Resolved {
                                object: 0,
                                file_offset: offsets[0],
                            },
                            "C_Sign" => Resolution::Resolved {
                                object: 0,
                                file_offset: offsets[1],
                            },
                            _ => Resolution::NullPointer,
                        };
                        FunctionRecord {
                            name: field.name.into(),
                            resolution,
                        }
                    })
                    .collect(),
                _ => panic!("2.40 is a full standard table"),
            };
        let path = path.to_str().unwrap().to_string();
        let manifest = Manifest {
            schema: SCHEMA.into(),
            module_path: path.clone(),
            objects: vec![ObjectRecord {
                id: 0,
                path: path.clone(),
                identity: inspected.identity.clone(),
            }],
            provenance_objects: vec![ProvenanceObject {
                path,
                device_major: mapping.device_major,
                device_minor: mapping.device_minor,
                inode: mapping.inode,
                identity: inspected.identity,
            }],
            interface_list: Acquisition::Absent,
            surfaces: vec![SurfaceRecord {
                source: SurfaceSource::LegacyFunctionList,
                acquisition: Acquisition::Ok,
                version: Some(Version {
                    major: 2,
                    minor: 40,
                }),
                walk: WalkOutcome::Full,
                functions,
            }],
            vendor_interfaces: Vec::new(),
            alias_groups: Vec::new(),
            selection_evidence: Default::default(),
            getters: Vec::new(),
        };
        assert!(crate::manifest_input::validate_structure(&manifest).is_empty());
        let pinning = crate::discovery::identity::pin_manifest_objects_deferred(&manifest).unwrap();
        assert!(pinning.stale.is_empty());
        assert_eq!(pinning.pins.pinned().count(), 1);
        Self {
            dir,
            manifest,
            pins: pinning.pins,
            offsets,
        }
    }

    fn source(&self, names: [&'static str; 2]) -> ReconciledModule {
        // A full 2.40 layout: the two named entries plus NULL holes
        // for every other standard slot, so the decoded slot count
        // matches the version (the standard-layout admission core).
        let null_entries: Vec<&'static str> = pkcs11_module::FUNCTION_LIST_FIELDS
            .iter()
            .map(|field| field.name)
            .filter(|name| !names.contains(name))
            .collect();
        let object = self.pins.pinned().next().unwrap().id;
        let key = self.pins.raw_keys_for(object)[0];
        let view = crate::process::ProcessView::open(
            crate::process::ProcessViewId::for_test(0),
            std::process::id(),
        )
        .unwrap();
        ReconciledModule {
            scanned: ScannedModule {
                table_decode_attempted: false,
                key_is_identity: false,
                module_hint: None,
                mapped_identity: None,
                view: view.id(),
                mount_namespace: view.mount_namespace(),
                key,
                double_loaded: false,
                same_file_loads: 1,
                pre_copy_up: None,
                path: self.manifest.module_path.clone(),
                tables_scan_finished: false,
                tables_decode_stopped: false,
                decoder_abi: None,
                exports: Vec::new(),
                interfaces: Vec::new(),
                tables: vec![ScannedTable {
                    version: (2, 40),
                    walk: "full",
                    entries: names
                        .into_iter()
                        .zip(self.offsets)
                        .map(|(name, file_offset)| ScannedEntry {
                            name,
                            object: key,
                            object_path: self.manifest.module_path.clone(),
                            file_offset,
                        })
                        .collect(),
                    null_entries,
                    unpinned: Vec::new(),
                    address: 0,
                    file_offset: Some(0x40),
                    live_return: true,
                    manifest_supported: false,
                    extension_impossible: false,
                }],
            },
            object,
            entry_objects: vec![vec![object; 2]],
            forward_verified: vec![vec![false; 2]],
            exports: std::sync::Arc::from(Vec::new()),
            getter_present: false,
            witness_fault: false,
        }
    }

    pub(crate) fn subset(&self) -> AttestedSubset {
        let path = self.write_manifest();
        let mut engine = engine_for_test(Vec::new(), Vec::new(), self.pins.clone());
        let prepared = prepare_attested_subset(&mut engine, &[path]);
        let subset = prepared.subset.expect("nonempty validated operator subset");
        assert_eq!(subset.plan().slots.len(), 2);
        assert!(
            subset
                .plan()
                .slots
                .iter()
                .all(|slot| slot.descriptor_index != 0)
        );
        subset
    }

    pub(crate) fn module_key(&self) -> ModuleKey {
        let pin = self.pins.pinned().next().unwrap();
        ModuleKey::physical(
            pin.key.device.major,
            pin.key.device.minor,
            pin.key.inode,
            Some(pin.sha256.to_owned()),
            pin.path,
        )
    }

    pub(crate) fn write_manifest(&self) -> PathBuf {
        let path = self.dir.path().join("operator-input.json");
        std::fs::write(&path, serde_json::to_vec(&self.manifest).unwrap()).unwrap();
        path
    }

    fn with_dependency() -> Self {
        let mut fixture = Self::new();
        let dependency = fixture.dir.path().join("dependency.so");
        std::fs::copy(&fixture.manifest.module_path, &dependency).unwrap();
        let file = open_object(&dependency).unwrap();
        let inspected = inspect_file(&file).unwrap();
        let mapping = mapping_file_key(&file).unwrap();
        let path = dependency.to_str().unwrap().to_string();
        fixture.manifest.objects.push(ObjectRecord {
            id: 1,
            path: path.clone(),
            identity: inspected.identity.clone(),
        });
        fixture.manifest.provenance_objects.push(ProvenanceObject {
            path,
            device_major: mapping.device_major,
            device_minor: mapping.device_minor,
            inode: mapping.inode,
            identity: inspected.identity,
        });
        let sign = fixture.manifest.surfaces[0]
            .functions
            .iter_mut()
            .find(|f| f.name == "C_Sign")
            .unwrap();
        sign.resolution = Resolution::Resolved {
            object: 1,
            file_offset: fixture.offsets[1],
        };
        assert!(crate::manifest_input::validate_structure(&fixture.manifest).is_empty());
        let pinned =
            crate::discovery::identity::pin_manifest_objects_deferred(&fixture.manifest).unwrap();
        assert!(pinned.stale.is_empty());
        assert_eq!(pinned.pins.pinned().count(), 2);
        fixture.pins = pinned.pins;
        fixture
    }

    fn over_capacity_inputs(&self) -> (crate::discovery::engine::Engine, PathBuf, u64) {
        let mut manifest = self.manifest.clone();
        manifest.interface_list = Acquisition::Ok;
        let fields = match pkcs11_module::tables_for(pkcs11_module::Surface::StandardInterface {
            version: cryptoki_sys::CK_VERSION { major: 3, minor: 2 },
        }) {
            pkcs11_module::TableSet::Walk(spans) => spans
                .iter()
                .flat_map(|span| span.fields())
                .map(|field| field.name)
                .collect::<Vec<_>>(),
            _ => panic!("3.2 is a full standard interface"),
        };
        let mut offset = self.offsets[0] + 200;
        // Past Detailed capacity in both profiles: each surface carries
        // every 3.2 interface field (104), so 6 surfaces claim 627 past
        // the default 512, and 22 claim 2,291 past the wide 2,112.
        let extra_surfaces = p11scope_ebpf_common::MAX_SLOTS as usize / fields.len() + 2;
        for index in 0..extra_surfaces {
            let functions = fields
                .iter()
                .map(|name| {
                    let function = FunctionRecord {
                        name: (*name).into(),
                        resolution: Resolution::Resolved {
                            object: 0,
                            file_offset: offset,
                        },
                    };
                    offset += 1;
                    function
                })
                .collect();
            manifest.surfaces.push(SurfaceRecord {
                source: SurfaceSource::Interface {
                    index,
                    raw_name_hex: Some("504b4353203131".into()),
                    name_lossy: Some("PKCS 11".into()),
                    name_error: None,
                    flags: 0,
                    classification: InterfaceClassification::ExactStandard,
                },
                acquisition: Acquisition::Ok,
                version: Some(Version { major: 3, minor: 2 }),
                walk: WalkOutcome::Full,
                functions,
            });
        }
        assert!(crate::manifest_input::validate_structure(&manifest).is_empty());
        let path = self.dir.path().join("large-operator-input.json");
        std::fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        let mut source = self.source(["C_SignInit", "C_Sign"]);
        let key = source.scanned.key;
        for (index, surface) in manifest.surfaces.iter().skip(1).enumerate() {
            let entries = surface
                .functions
                .iter()
                .map(|function| {
                    let Resolution::Resolved { file_offset, .. } = function.resolution else {
                        unreachable!()
                    };
                    let name = fields.iter().find(|name| **name == function.name).unwrap();
                    ScannedEntry {
                        name,
                        object: key,
                        object_path: self.manifest.module_path.clone(),
                        file_offset,
                    }
                })
                .collect::<Vec<_>>();
            source
                .entry_objects
                .push(vec![source.object; entries.len()]);
            source.forward_verified.push(vec![false; entries.len()]);
            source.scanned.tables.push(ScannedTable {
                version: (3, 2),
                walk: "full",
                entries,
                null_entries: Vec::new(),
                unpinned: Vec::new(),
                address: 0,
                file_offset: Some(0x80 + index as u64 * 0x400),
                live_return: false,
                manifest_supported: false,
                extension_impossible: false,
            });
        }
        // A published affecting endpoint without an operator claim is required
        // too. It cannot vanish merely because the selected plan hit capacity.
        let count_only = offset + 100;
        source.entry_objects.push(vec![source.object]);
        source.forward_verified.push(vec![false]);
        source.scanned.tables.push(ScannedTable {
            version: (2, 40),
            walk: "full",
            entries: vec![ScannedEntry {
                name: "C_SignUpdate",
                object: key,
                object_path: self.manifest.module_path.clone(),
                file_offset: count_only,
            }],
            null_entries: Vec::new(),
            unpinned: Vec::new(),
            address: 0,
            file_offset: Some(0x2400),
            live_return: false,
            manifest_supported: false,
            extension_impossible: false,
        });
        (
            engine_for_test(Vec::new(), vec![source], self.pins.clone()),
            path,
            count_only,
        )
    }

    fn inputs(
        &self,
        subset: &AttestedSubset,
    ) -> (
        BTreeMap<u32, RetainedStaticTarget>,
        BTreeSet<StaticEndpoint>,
    ) {
        // Actual return-first attach scheduling and retention; only link I/O is scripted.
        let outcome = attach_targets_with(
            subset.plan().slots.as_slice(),
            CapturePolicy::Allowlisted,
            false,
            |slot| Ok(subset.pins().abi_for(slot.object).unwrap()),
            |_, _, _| Ok(()),
            |_| Some(1),
        )
        .unwrap();
        let targets = subset
            .plan()
            .slots
            .iter()
            .map(|slot| {
                (
                    slot.index,
                    (
                        subset.pins().attach_path_for(slot.object).unwrap(),
                        subset.pins().abi_for(slot.object).unwrap(),
                    ),
                )
            })
            .collect();
        let mut retained = BTreeMap::new();
        retain_from_successful(
            &mut retained,
            &subset.plan().slots,
            &targets,
            &outcome.successful,
        );
        assert_eq!(outcome.completed.len(), subset.plan().slots.len());
        (retained, outcome.successful)
    }

    fn watched(
        &self,
        object: PinnedObjectId,
    ) -> Option<crate::discovery::identity::RetainedInventoryTarget> {
        self.pins.retain_inventory_target(object).ok()
    }
}

#[test]
fn native_semantic_manifest_repeatable_and_mixed_refusal_preserves_counts() {
    let fixture = ProviderFixture::new();
    let valid = fixture.dir.path().join("accepted.json");
    std::fs::write(&valid, serde_json::to_vec(&fixture.manifest).unwrap()).unwrap();
    let invalid = fixture.dir.path().join("invalid.json");
    std::fs::write(&invalid, b"{\"schema\":\"wrong\"}").unwrap();
    let args = [
        "inventory",
        "--pid",
        "42",
        "--manifest",
        valid.to_str().unwrap(),
        "--manifest",
        invalid.to_str().unwrap(),
    ];
    let parsed = crate::cli::parse(args.into_iter().map(std::ffi::OsString::from));
    let Ok(crate::cli::Command::Inventory(args)) = parsed else {
        panic!("repeatable manifests: {parsed:?}");
    };
    assert_eq!(args.manifests, vec![valid.clone(), invalid.clone()]);
    let mut engine = engine_for_test(
        Vec::new(),
        vec![fixture.source(["C_SignInit", "C_Sign"])],
        fixture.pins.clone(),
    );
    let before = engine.plan().clone();
    assert_eq!(
        before.slots.len(),
        2,
        "broad physical endpoints are nonempty"
    );
    let without_input = prepare_attested_subset(&mut engine, &[]);
    let refused_input = prepare_attested_subset(&mut engine, std::slice::from_ref(&invalid));
    let prepared = prepare_attested_subset(&mut engine, &[valid, invalid]);
    assert!(
        prepared.subset.is_some(),
        "valid provider survives another input's refusal"
    );
    assert_eq!(prepared.refusals, vec![SemanticRefusal::ManifestInput]);
    assert!(
        without_input.subset.is_none(),
        "same retained scan without explicit input cannot attest"
    );
    assert!(
        refused_input.subset.is_none(),
        "refused input cannot attest the retained scan"
    );
    assert_eq!(
        engine.plan(),
        &before,
        "semantic refusal cannot rewrite physical counts/admission"
    );
}

#[test]
fn native_semantic_manifest_input_retains_original_after_replacement() {
    let fixture = ProviderFixture::new();
    let path = fixture.write_manifest();
    let mut engine = engine_for_test(
        Vec::new(),
        vec![fixture.source(["C_SignInit", "C_Sign"])],
        fixture.pins.clone(),
    );
    let before = engine.plan().clone();
    let mut inputs = SemanticInputs::new(vec![path.clone()]);
    let original = inputs
        .prepare(&mut engine)
        .subset
        .expect("actual explicit input produces a nonempty subset");
    assert_eq!(original.plan().slots.len(), 2);
    let removed = fixture.dir.path().join("original-input.json");
    std::fs::rename(&path, &removed).unwrap();
    std::fs::write(&path, b"{\"schema\":\"replacement-is-not-attestation\"}").unwrap();
    let replaced = inputs.prepare(&mut engine);
    assert!(
        replaced.subset.is_some(),
        "pathname replacement cannot replace the retained explicit source"
    );
    assert_eq!(replaced.subset.unwrap().plan(), original.plan());
    std::fs::remove_file(&removed).unwrap();
    std::fs::remove_file(&path).unwrap();
    let unlinked = inputs.prepare(&mut engine);
    assert!(
        unlinked.subset.is_some(),
        "unlink does not erase accepted immutable input and held provider pins"
    );
    assert_eq!(unlinked.subset.unwrap().plan(), original.plan());
    assert_eq!(engine.plan(), &before);
}

#[test]
fn native_semantic_unreadable_acquired_surface_refuses_whole_provider() {
    let mut fixture = ProviderFixture::new();
    let interface = SurfaceRecord {
        source: SurfaceSource::Interface {
            index: 0,
            raw_name_hex: Some("504b4353203131".into()),
            name_lossy: Some("PKCS 11".into()),
            name_error: None,
            flags: 0,
            classification: InterfaceClassification::ExactStandard,
        },
        acquisition: Acquisition::Ok,
        version: Some(Version { major: 3, minor: 0 }),
        walk: WalkOutcome::Full,
        functions: pkcs11_module::FUNCTION_LIST_FIELDS
            .iter()
            .chain(pkcs11_module::FUNCTION_LIST_3_0_EXTRA_FIELDS)
            .map(|field| FunctionRecord {
                name: field.name.into(),
                resolution: Resolution::NullPointer,
            })
            .collect(),
    };
    fixture.manifest.interface_list = Acquisition::Ok;
    fixture.manifest.surfaces.push(interface);
    let mut engine = engine_for_test(
        Vec::new(),
        vec![fixture.source(["C_SignInit", "C_Sign"])],
        fixture.pins.clone(),
    );
    let before = engine.plan().clone();
    assert!(crate::manifest_input::validate_structure(&fixture.manifest).is_empty());
    let positive = prepare_attested_subset(&mut engine, &[fixture.write_manifest()]);
    assert_eq!(positive.subset.unwrap().plan().slots.len(), 2);
    let mut admitted = Vec::new();
    for (label, walk, version) in [
        (
            "unreadable",
            WalkOutcome::Unreadable {
                detail: "acquired standard table could not be read".into(),
            },
            None,
        ),
        ("not_walked", WalkOutcome::NotWalked, None),
        (
            "refused_layout",
            WalkOutcome::Refused,
            Some(Version {
                major: 2,
                minor: 30,
            }),
        ),
    ] {
        let surface = &mut fixture.manifest.surfaces[1];
        surface.walk = walk;
        surface.version = version;
        surface.functions.clear();
        assert!(
            crate::manifest_input::validate_structure(&fixture.manifest).is_empty(),
            "{label} is a valid retained input, not a parser rejection"
        );
        let prepared = prepare_attested_subset(&mut engine, &[fixture.write_manifest()]);
        if prepared.subset.is_some() {
            admitted.push(label);
        } else {
            assert_eq!(prepared.refusals, vec![SemanticRefusal::IncompleteProvider]);
        }
        assert_eq!(engine.plan(), &before);
    }
    assert!(
        admitted.is_empty(),
        "acquired missing tables cannot vanish from whole-provider requirements: {admitted:?}"
    );
}

fn selection_only_evidence(name: &str, offset: u64) -> SelectionEvidence {
    let functions = pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .chain(pkcs11_module::FUNCTION_LIST_3_0_EXTRA_FIELDS)
        .map(|field| FunctionRecord {
            name: field.name.into(),
            resolution: if field.name == name {
                Resolution::Resolved {
                    object: 0,
                    file_offset: offset,
                }
            } else {
                Resolution::NullPointer
            },
        })
        .collect();
    let mut queries = Vec::new();
    for selector in 0..5 {
        for flags in 0..=1 {
            let (name, version) = match selector {
                0 => (SelectionNameClass::Null, SelectionVersionClass::Null),
                1 => (
                    SelectionNameClass::ExactStandard,
                    SelectionVersionClass::Null,
                ),
                2 => (
                    SelectionNameClass::ExactStandard,
                    SelectionVersionClass::V3_0,
                ),
                3 => (
                    SelectionNameClass::ExactStandard,
                    SelectionVersionClass::V3_1,
                ),
                _ => (
                    SelectionNameClass::ExactStandard,
                    SelectionVersionClass::V3_2,
                ),
            };
            let request = SelectionRequest {
                name,
                version,
                flags,
            };
            let reachable = selector == 2 && flags == 0;
            queries.push(SelectionQuery {
                selector,
                request,
                rv: if reachable { 0 } else { 1 },
                result: reachable.then_some(request),
                inventory_matches: Vec::new(),
                selection_table: reachable.then_some(0),
                authority: if reachable {
                    SelectionAuthority::SelectionCountOnly
                } else {
                    SelectionAuthority::None
                },
                helper_failure: None,
            });
        }
    }
    SelectionEvidence {
        acquisition: SelectionAcquisition::Queried,
        queries,
        tables: vec![SelectionTable {
            id: 0,
            version: Version { major: 3, minor: 0 },
            walk: WalkOutcome::Full,
            functions,
            semantic_authorized: false,
        }],
        selection_truncated: false,
    }
}

#[test]
fn native_semantic_reachable_selection_preserves_demand_and_rivals() {
    let mut fixture = ProviderFixture::new();
    let mut engine = engine_for_test(
        Vec::new(),
        vec![fixture.source(["C_SignInit", "C_Sign"])],
        fixture.pins.clone(),
    );
    let before = engine.plan().clone();
    let positive = prepare_attested_subset(&mut engine, &[fixture.write_manifest()]);
    assert_eq!(positive.subset.unwrap().plan().slots.len(), 2);
    let mut omitted = Vec::new();
    for (label, offset) in [
        ("additional_endpoint", fixture.offsets[1] + 1),
        ("unattested_alias", fixture.offsets[1]),
    ] {
        fixture.manifest.selection_evidence = selection_only_evidence("C_SignUpdate", offset);
        assert!(
            crate::manifest_input::validate_structure(&fixture.manifest).is_empty(),
            "reachable selection-only table uses the accepted full canonical layout"
        );
        let prepared = prepare_attested_subset(&mut engine, &[fixture.write_manifest()]);
        if let Some(subset) = prepared.subset {
            if !subset.plan().slots.iter().any(|slot| {
                slot.file_offset == offset
                    && slot.descriptor_index == 0
                    && !slot.semantic_authorized
            }) {
                omitted.push(label);
            }
        } else {
            assert_eq!(prepared.refusals, vec![SemanticRefusal::IncompleteProvider]);
        }
        assert_eq!(engine.plan(), &before);
    }
    assert!(
        omitted.is_empty(),
        "reachable selection endpoints and negative alias claims cannot disappear: {omitted:?}"
    );
}

/// DEMO-4: with no manifest requested, the scan preparation mints
/// a subset from scan-discovered tables whose names are authorized
/// by publication evidence (here: a live return). The manifest
/// preparation beside it keeps refusing scan-only authority. A
/// scan table with no name evidence mints nothing.
#[test]
fn native_semantic_scan_subset_mints_without_manifest() {
    use crate::discovery::engine::inventory_coordinator::semantics::prepare_scan_attested_subset;
    let fixture = ProviderFixture::new();
    let scan = fixture.source(["C_SignInit", "C_Sign"]);
    let mut engine = engine_for_test(Vec::new(), vec![scan], fixture.pins.clone());
    let prepared = prepare_scan_attested_subset(&mut engine);
    let subset = prepared
        .subset
        .expect("name-authorized scan tables mint a subset without a manifest");
    assert_eq!(subset.required().len(), 1);
    assert_eq!(subset.plan().slots.len(), 2);
    assert!(
        subset
            .plan()
            .slots
            .iter()
            .all(|slot| slot.descriptor_index != 0 && slot.semantic_authorized),
        "scan-derived slots carry semantics, never count-only"
    );
    // The manifest preparation over the same engine is unchanged.
    let manifest_prepared = prepare_attested_subset(&mut engine, &[]);
    assert!(manifest_prepared.subset.is_none());
    assert_eq!(
        manifest_prepared.refusals,
        vec![SemanticRefusal::Unattested]
    );
    // No name evidence (no live return, no linkage, no exports):
    // nothing mints.
    let mut bare = fixture.source(["C_SignInit", "C_Sign"]);
    bare.scanned.tables[0].live_return = false;
    let mut engine = engine_for_test(Vec::new(), vec![bare], fixture.pins.clone());
    let prepared = prepare_scan_attested_subset(&mut engine);
    assert!(
        prepared.subset.is_none(),
        "bare decode without publication evidence cannot attest names"
    );
}

/// DEMO-4 regression (fedora ff-late-2, 2026-11-05): a `--system`
/// scan also discovers providers that can never mint (the system
/// p11-kit proxy walks `known_prefix`). Their incompleteness is a
/// counted gap for that provider only; the complete provider
/// beside it (the browser's own softokn) must still mint.
#[test]
fn native_semantic_scan_subset_mints_beside_incomplete_provider() {
    use crate::discovery::engine::inventory_coordinator::semantics::prepare_scan_attested_subset;
    let complete = ProviderFixture::new();
    let partial = ProviderFixture::new();
    let good = complete.source(["C_SignInit", "C_Sign"]);
    let mut bad = partial.source(["C_SignInit", "C_Sign"]);
    bad.scanned.tables[0].walk = "known_prefix";
    let mut engine = engine_for_test(Vec::new(), Vec::new(), complete.pins.clone());
    engine.seed_scan_input_for_test_multi(vec![good.scanned, bad.scanned]);
    let prepared = prepare_scan_attested_subset(&mut engine);
    assert!(
        prepared
            .refusals
            .contains(&SemanticRefusal::IncompleteProvider),
        "the partial provider is a counted refusal: {:?}",
        prepared.refusals
    );
    let subset = prepared
        .subset
        .expect("a complete provider mints beside an incomplete one");
    assert_eq!(subset.required().len(), 1, "only the complete provider");
    assert_eq!(subset.plan().slots.len(), 2);
    assert!(
        subset
            .plan()
            .slots
            .iter()
            .all(|slot| slot.descriptor_index != 0 && slot.semantic_authorized),
        "the complete provider's slots carry semantics"
    );
}

/// DEMO-4 regression (fedora ff-late-2, 2026-11-05): the system
/// p11-kit proxy is not merely incomplete, its closure demand
/// (thousands of endpoints) exceeds the Detailed subset's slot
/// space. A provider that can never mint must not consume the
/// subset budget ahead of the complete provider beside it.
#[test]
fn native_semantic_scan_subset_mints_beside_huge_incomplete_provider() {
    use crate::discovery::engine::inventory_coordinator::semantics::prepare_scan_attested_subset;
    // The incomplete provider is created (and so pinned) first:
    // live, the system p11-kit proxy holds the lower object id
    // and wins the subset plan's budget race ahead of softokn.
    let partial = ProviderFixture::new();
    let complete = ProviderFixture::new();
    let mut good = complete.source(["C_SignInit", "C_Sign"]);
    let mut bad = partial.source(["C_SignInit", "C_Sign"]);
    bad.scanned.tables[0].walk = "known_prefix";
    // Grow both providers the way they present live (fedora
    // SUBSETDIAG, 2026-11-05): the incomplete proxy's plan demand
    // is capped near 410 endpoints and admitted first-come,
    // leaving less than the complete provider needs in the
    // 512-slot Detailed space, so the complete provider is
    // refused whole. Here: bad claims 4 tables x 100 endpoints,
    // good needs 160 across two full tables. Every grown table is
    // a full 3.2 layout (104 decoded slots: entries plus NULL
    // holes), the only shape standard-layout admission accepts.
    fn grow(module: &mut ReconciledModule, base: u64, tables: usize, per_table: u64) {
        let template = module.scanned.tables[0].clone();
        let names: Vec<&'static str> = template.entries.iter().map(|entry| entry.name).collect();
        let key = template.entries[0].object;
        let object_path = template.entries[0].object_path.clone();
        let first_walk = module.scanned.tables[0].walk;
        module.scanned.tables.clear();
        for t in 0..tables {
            let mut table = template.clone();
            table.version = (3, 2);
            table.walk = if t == 0 { first_walk } else { "full" };
            table.entries.clear();
            for j in 0..per_table {
                table.entries.push(ScannedEntry {
                    name: names[(j % 2) as usize],
                    object: key,
                    object_path: object_path.clone(),
                    file_offset: base + (t as u64) * per_table + j,
                });
            }
            table.null_entries = pkcs11_module::FUNCTION_LIST_FIELDS
                .iter()
                .map(|field| field.name)
                .cycle()
                .take(104 - per_table as usize)
                .collect();
            module.scanned.tables.push(table);
        }
    }
    grow(&mut bad, partial.offsets[0], 4, 100);
    grow(&mut good, complete.offsets[0], 2, 80);
    let mut engine = engine_for_test(Vec::new(), Vec::new(), complete.pins.clone());
    engine.seed_scan_input_for_test_multi(vec![bad.scanned, good.scanned]);
    let prepared = prepare_scan_attested_subset(&mut engine);
    assert!(
        prepared
            .refusals
            .contains(&SemanticRefusal::IncompleteProvider),
        "the huge partial provider is a counted refusal: {:?}",
        prepared.refusals
    );
    let subset = prepared
        .subset
        .expect("a complete provider mints beside a huge incomplete one");
    assert_eq!(subset.required().len(), 1, "only the complete provider");
    assert_eq!(subset.plan().slots.len(), 160);
    assert!(
        subset
            .plan()
            .slots
            .iter()
            .all(|slot| slot.descriptor_index != 0 && slot.semantic_authorized),
        "the complete provider's slots carry semantics"
    );
}

/// DEMO-4 regression (fedora cr-late-3/4, 2026-11-05): the system
/// p11-kit trust module's function table entries live in
/// libp11-kit.so itself — its required keys are cross-object by
/// construction, so the attested seal's per-provider instance
/// check (`slot.object == provider`) can never accept it. Seeded
/// into the scan subset it refuses the whole seal
/// (`provider_instance_unproven`, surfaced as
/// `semantic_attachment_refused`) on every pass. The scan mint
/// must count it incomplete and mint the own-object provider
/// beside it.
#[test]
fn native_semantic_scan_subset_skips_cross_object_provider() {
    use crate::discovery::engine::inventory_coordinator::semantics::prepare_scan_attested_subset;
    let cross = ProviderFixture::new();
    let complete = ProviderFixture::new();
    let good = complete.source(["C_SignInit", "C_Sign"]);
    let mut bad = cross.source(["C_SignInit", "C_Sign"]);
    // Point the cross provider's entries into the complete
    // provider's object (distinct offsets, so no key is shared).
    let target_key = complete
        .pins
        .raw_keys_for(complete.pins.pinned().next().unwrap().id)[0];
    for (entry, delta) in bad.scanned.tables[0].entries.iter_mut().zip([2u64, 3]) {
        entry.object = target_key;
        entry.object_path = complete.manifest.module_path.clone();
        entry.file_offset = complete.offsets[0] + delta;
    }
    let mut engine = engine_for_test(Vec::new(), Vec::new(), complete.pins.clone());
    engine.seed_scan_input_for_test_multi(vec![bad.scanned, good.scanned]);
    let prepared = prepare_scan_attested_subset(&mut engine);
    assert!(
        prepared
            .refusals
            .contains(&SemanticRefusal::IncompleteProvider),
        "the cross-object provider is a counted refusal: {:?}",
        prepared.refusals
    );
    let subset = prepared
        .subset
        .expect("the own-object provider mints beside a cross-object one");
    assert_eq!(subset.required().len(), 1, "only the own-object provider");
    assert_eq!(subset.plan().slots.len(), 2);
}
