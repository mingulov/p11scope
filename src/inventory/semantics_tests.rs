//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Uses the retained-source planner and the Session's attachment/readback seam.

use super::*;
use crate::discovery::engine::inventory_coordinator::semantics::{
    SemanticInputs, SemanticRefreshAttempt, engine_for_test, prepare_attested_subset,
};
use crate::discovery::identity::{PinnedObjectId, PinnedObjects, ReconciledModule};
use crate::discovery::scan::{ScannedEntry, ScannedModule, ScannedTable};
use crate::fixture_guard::DieWithParent as _;
use crate::inventory_semantics::{
    AttestedSubset, LaneDrainOutcome, SemanticCaptureStatus, SemanticCaptureSummary,
    SemanticRefusal, SemanticStopIo, SemanticStopQuiescence,
};
use p11scope_manifest::identity::{inspect_file, mapping_file_key, open_object};
use p11scope_manifest::manifest::*;

#[path = "semantics_tests/initial_coverage.rs"]
mod initial_coverage;

pub(crate) struct ProviderFixture {
    dir: tempfile::TempDir,
    pub(crate) manifest: Manifest,
    pub(crate) pins: PinnedObjects,
    offsets: [u64; 2],
}

impl ProviderFixture {
    pub(crate) fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("provider.so");
        std::fs::copy("/bin/true", &path).unwrap();
        let file = open_object(&path).unwrap();
        let inspected = inspect_file(&file).unwrap();
        let mapping = mapping_file_key(&file).unwrap();
        let start = inspected
            .executable_ranges
            .iter()
            .find(|(a, b)| b - a > 2)
            .unwrap()
            .0;
        let offsets = [start, start + 1];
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
        let view =
            crate::process::ProcessView::open(crate::process::ProcessViewId(0), std::process::id())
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

    fn subset(&self) -> AttestedSubset {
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

    fn module_key(&self) -> ModuleKey {
        let pin = self.pins.pinned().next().unwrap();
        ModuleKey::physical(
            pin.key.device.major,
            pin.key.device.minor,
            pin.key.inode,
            Some(pin.sha256.to_owned()),
            pin.path,
        )
    }

    fn write_manifest(&self) -> PathBuf {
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

/// Scan authority for argument reads needs interface linkage, a live
/// function-list return or manifest corroboration. Export-name
/// agreement alone (every table entry matches the object's own
/// `.dynsym`) proves names, not the table a caller actually uses: the
/// scan subset must not mint from it, and the provider counts as a
/// refusal. The same table with a live return mints.
#[test]
fn native_semantic_scan_subset_refuses_exports_only_tables() {
    let fixture = ProviderFixture::new();
    let mut exports_only = fixture.source(["C_SignInit", "C_Sign"]);
    exports_only.scanned.tables[0].live_return = false;
    let symbols: Vec<(String, u64)> = exports_only.scanned.tables[0]
        .entries
        .iter()
        .map(|entry| (entry.name.to_string(), entry.file_offset))
        .collect();
    exports_only.exports = std::sync::Arc::from(symbols);
    let plan = crate::plan::build_from_sources_scan_authorized(
        std::slice::from_ref(&exports_only),
        &[],
        &fixture.pins,
    );
    assert!(
        !plan.slots.is_empty(),
        "the exports-only table is still planned (counts)"
    );
    assert!(
        plan.slots.iter().all(|slot| !slot.semantic_authorized),
        "an exports-only table never carries semantic authority"
    );

    let live = fixture.source(["C_SignInit", "C_Sign"]);
    let plan = crate::plan::build_from_sources_scan_authorized(
        std::slice::from_ref(&live),
        &[],
        &fixture.pins,
    );
    assert!(
        !plan.slots.is_empty() && plan.slots.iter().all(|slot| slot.semantic_authorized),
        "the live-return twin carries semantic authority"
    );
}

/// A sole-complete-table module over a fixture's pins: 68-entry 2.x full
/// table, no linkage or live return, export witness agreeing, single load,
/// finished scan. Tests clear the flag for refuse twins; exports always
/// agree so unfinished-ness is the only refusal leg under test.
pub(crate) fn sole_complete_source(fixture: &ProviderFixture) -> ReconciledModule {
    let object = fixture.pins.pinned().next().unwrap().id;
    let key = fixture.pins.raw_keys_for(object)[0];
    let view =
        crate::process::ProcessView::open(crate::process::ProcessViewId(0), std::process::id())
            .unwrap();
    let names: Vec<&'static str> = pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .map(|field| field.name)
        .collect();
    assert_eq!(names.len(), 68);
    let entries: Vec<ScannedEntry> = names
        .into_iter()
        .enumerate()
        .map(|(index, name)| ScannedEntry {
            name,
            object: key,
            object_path: fixture.manifest.module_path.clone(),
            file_offset: 0x1000 + (index as u64) * 8,
        })
        .collect();
    let exports: std::sync::Arc<[(String, u64)]> = std::sync::Arc::from(
        entries
            .iter()
            .map(|entry| (entry.name.to_string(), entry.file_offset))
            .collect::<Vec<_>>(),
    );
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
            path: fixture.manifest.module_path.clone(),
            tables_scan_finished: true,
            tables_decode_stopped: false,
            decoder_abi: Some(p11scope_manifest::elf::ElfAbi::Lp64),
            exports: vec!["C_GetFunctionList".into()],
            tables: vec![ScannedTable {
                version: (2, 40),
                walk: "full",
                entries,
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
        object,
        entry_objects: vec![vec![object; 68]],
        forward_verified: vec![vec![false; 68]],
        exports,
        getter_present: false,
        witness_fault: false,
    }
}

/// The sole-complete grant through the real mint, not just the plan seam:
/// a finished single table mints 68 semantic slots without linkage or live
/// return.
#[test]
fn native_semantic_scan_subset_sole_complete_mints_via_real_seam() {
    use crate::discovery::engine::inventory_coordinator::semantics::prepare_scan_attested_subset;
    let fixture = ProviderFixture::new();
    let sole = sole_complete_source(&fixture);
    let mut engine = engine_for_test(Vec::new(), vec![sole], fixture.pins.clone());
    let prepared = prepare_scan_attested_subset(&mut engine);
    let subset = prepared
        .subset
        .expect("a finished sole complete table mints through the real seam");
    assert_eq!(subset.plan().slots.len(), 68);
    assert!(
        subset
            .plan()
            .slots
            .iter()
            .all(|slot| slot.descriptor_index != 0 && slot.semantic_authorized),
        "sole-complete slots carry semantics"
    );
}

/// Controller ruling 2026-12-05 (bounded interim): the scan mint
/// admitting one provider plans and pins only that provider. The other
/// complete provider in the same scan (a short-lived copy) is neither
/// required nor pinned, so deleting its file cannot fail the start's
/// pinned-object check. Twins: the unrestricted mint takes both and its
/// pins see the deletion; an admission matching nothing mints nothing.
#[test]
fn native_semantic_scan_subset_admitting_pins_only_admitted_providers() {
    use crate::discovery::engine::inventory_coordinator::semantics::SemanticInputs;
    use std::collections::BTreeSet;
    let stayed = ProviderFixture::new();
    let churn = ProviderFixture::new();
    let mut pins = stayed.pins.clone();
    assert!(pins.absorb(churn.pins.clone()).is_empty());
    let module_for = |fixture: &ProviderFixture| {
        let mut module = sole_complete_source(fixture);
        let object = pins
            .id_for_path(&fixture.manifest.module_path)
            .expect("pinned in the union");
        module.object = object;
        module.entry_objects = vec![vec![object; module.scanned.tables[0].entries.len()]];
        module
    };
    let modules = vec![module_for(&stayed), module_for(&churn)];
    let (stayed_id, churn_id) = (modules[0].object, modules[1].object);
    assert_ne!(stayed_id, churn_id);
    let stayed_key = pins.content_key(stayed_id).expect("a digest");
    assert_ne!(Some(stayed_key.clone()), pins.content_key(churn_id));
    let mut engine = engine_for_test(Vec::new(), Vec::new(), pins.clone());
    let full = SemanticInputs::new(Vec::new())
        .prepare_scan(&mut engine, Some((modules.clone(), pins.clone())))
        .subset
        .expect("both providers mint unrestricted");
    assert_eq!(
        full.required().keys().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([stayed_id, churn_id])
    );
    let (admitted, displaced) = SemanticInputs::new(Vec::new()).prepare_scan_admitting(
        &mut engine,
        Some((modules.clone(), pins.clone())),
        &BTreeSet::from([stayed_key]),
    );
    let admitted = admitted.subset.expect("the admitted provider mints");
    let churn_path = pins.summary(churn_id).expect("pinned").path.to_string();
    assert_eq!(
        displaced
            .expect("a minted subset splits its pins")
            .paths_for_test(),
        vec![churn_path],
        "the copy's pin is handed back for the reclaim, not dropped in the mint"
    );
    assert_eq!(
        admitted.required().keys().copied().collect::<Vec<_>>(),
        vec![stayed_id]
    );
    assert_eq!(
        admitted
            .pins()
            .pinned()
            .map(|summary| summary.id)
            .collect::<Vec<_>>(),
        vec![stayed_id],
        "the copy is never pinned"
    );
    assert!(
        admitted
            .plan()
            .slots
            .iter()
            .all(|slot| slot.object == stayed_id),
        "the copy is never planned"
    );
    let (nothing, none_displaced) = SemanticInputs::new(Vec::new()).prepare_scan_admitting(
        &mut engine,
        Some((modules, pins.clone())),
        &BTreeSet::new(),
    );
    assert!(nothing.subset.is_none(), "an empty admission mints nothing");
    assert!(none_displaced.is_none(), "nothing minted, nothing split");
    // The copy goes away: the admitted subset never notices; the
    // unrestricted one would refuse the start.
    std::fs::remove_file(&churn.manifest.module_path).unwrap();
    assert_eq!(admitted.pins().check_unchanged(), Ok(true));
    assert_eq!(full.pins().check_unchanged(), Ok(false));
}

/// A stashed scan that found no provider mints nothing, even when the
/// engine's creation-time modules could seed one; only a missing stash
/// falls back to them.
#[test]
fn empty_stashed_scan_mints_no_provider() {
    let provider = ProviderFixture::new();
    let mut module = sole_complete_source(&provider);
    let pins = provider.pins.clone();
    let object = pins
        .id_for_path(&provider.manifest.module_path)
        .expect("pinned");
    module.object = object;
    module.entry_objects = vec![vec![object; module.scanned.tables[0].entries.len()]];
    let mut engine = engine_for_test(Vec::new(), vec![module], pins.clone());
    let fallback = SemanticInputs::new(Vec::new()).prepare_scan(&mut engine, None);
    assert!(
        fallback.subset.is_some(),
        "no stash: the engine's modules seed the mint"
    );
    let empty = SemanticInputs::new(Vec::new()).prepare_scan(
        &mut engine,
        Some((
            Vec::new(),
            crate::discovery::identity::PinnedObjects::empty(),
        )),
    );
    assert!(
        empty.subset.is_none(),
        "an empty current scan mints nothing"
    );
}

/// The coordinator's start mint follows the seal's admission: with the
/// stayed provider's key it mints, plans and pins only that provider
/// (never the whole scanned set, so deleting the churn copy leaves its
/// pins unchanged); with the admission lifted it mints every complete
/// provider but pins only planned ones (a stray scan pin outside every
/// module is dropped), unlike the settle peek, which keeps every pin.
#[test]
fn coordinator_scan_start_mint_follows_the_seal_admission() {
    use std::collections::BTreeSet;
    let stayed = ProviderFixture::new();
    let churn = ProviderFixture::new();
    let stray = ProviderFixture::new();
    let mut pins = stayed.pins.clone();
    assert!(pins.absorb(churn.pins.clone()).is_empty());
    assert!(pins.absorb(stray.pins.clone()).is_empty());
    let module_for = |fixture: &ProviderFixture| {
        let mut module = sole_complete_source(fixture);
        let object = pins
            .id_for_path(&fixture.manifest.module_path)
            .expect("pinned in the union");
        module.object = object;
        module.entry_objects = vec![vec![object; module.scanned.tables[0].entries.len()]];
        module
    };
    let modules = vec![module_for(&stayed), module_for(&churn)];
    let (stayed_id, churn_id) = (modules[0].object, modules[1].object);
    let stray_id = pins
        .id_for_path(&stray.manifest.module_path)
        .expect("the stray copy is pinned by the scan");
    let stayed_key = pins.content_key(stayed_id).expect("a digest");
    let mut coordinator = InventoryCoordinator::new(
        Scope::Pid(std::process::id()),
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    coordinator.set_scan_mint_sources_for_test((modules, pins));
    let pinned =
        |subset: &crate::discovery::engine::inventory_coordinator::semantics::AttestedSubset| {
            subset
                .pins()
                .pinned()
                .map(|summary| summary.id)
                .collect::<BTreeSet<_>>()
        };
    let peek = coordinator
        .peek_scan_semantic_subset()
        .subset
        .expect("the peek mints");
    assert_eq!(
        pinned(&peek),
        BTreeSet::from([stayed_id, churn_id, stray_id])
    );
    coordinator.set_scan_mint_admission(Some(BTreeSet::from([stayed_key])));
    let admitted = coordinator
        .prepare_scan_semantic_subset()
        .subset
        .expect("the admitted provider mints");
    assert_eq!(
        admitted.required().keys().copied().collect::<Vec<_>>(),
        vec![stayed_id],
        "the start mints only the admitted provider"
    );
    assert_eq!(pinned(&admitted), BTreeSet::from([stayed_id]));
    coordinator.set_scan_mint_admission(None);
    let unrestricted = coordinator
        .prepare_scan_semantic_subset()
        .subset
        .expect("every complete provider mints");
    assert_eq!(
        unrestricted
            .required()
            .keys()
            .copied()
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([stayed_id, churn_id])
    );
    assert_eq!(
        pinned(&unrestricted),
        BTreeSet::from([stayed_id, churn_id]),
        "the unrestricted start drops the stray scan pin"
    );
    std::fs::remove_file(&churn.manifest.module_path).unwrap();
    assert_eq!(admitted.pins().check_unchanged(), Ok(true));
    assert_eq!(unrestricted.pins().check_unchanged(), Ok(false));
}

/// The unrestricted start mint (a floor-less seat: a failed peek or the
/// horizon without a stayed provider) pins only what its plan uses: a
/// scan-pinned object outside every module (live lu26 2026-12-06: an
/// incomplete fixture provider copy) is dropped, so its deletion before
/// attach cannot refuse the start. Twin: the full mint the settle peeks
/// keeps that pin and sees the deletion.
#[test]
fn native_semantic_scan_start_mint_pins_only_planned_providers() {
    use crate::discovery::engine::inventory_coordinator::semantics::SemanticInputs;
    use std::collections::BTreeSet;
    let provider = ProviderFixture::new();
    let stray = ProviderFixture::new();
    let mut pins = provider.pins.clone();
    assert!(pins.absorb(stray.pins.clone()).is_empty());
    let mut module = sole_complete_source(&provider);
    let object = pins
        .id_for_path(&provider.manifest.module_path)
        .expect("pinned in the union");
    let stray_id = pins
        .id_for_path(&stray.manifest.module_path)
        .expect("the stray copy is pinned by the scan");
    assert_ne!(object, stray_id);
    module.object = object;
    module.entry_objects = vec![vec![object; module.scanned.tables[0].entries.len()]];
    let mut engine = engine_for_test(Vec::new(), Vec::new(), pins.clone());
    let full = SemanticInputs::new(Vec::new())
        .prepare_scan(&mut engine, Some((vec![module.clone()], pins.clone())))
        .subset
        .expect("the provider mints");
    let (start, displaced) = SemanticInputs::new(Vec::new())
        .prepare_scan_start(&mut engine, Some((vec![module], pins.clone())));
    let start = start.subset.expect("the start mints the same provider");
    let stray_path = pins.summary(stray_id).expect("pinned").path.to_string();
    assert_eq!(
        displaced
            .expect("a minted subset splits its pins")
            .paths_for_test(),
        vec![stray_path],
        "the stray copy's pin is handed back for the reclaim"
    );
    assert_eq!(
        full.required().keys().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([object])
    );
    assert_eq!(
        start.required().keys().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([object])
    );
    assert_eq!(start.plan().slots.len(), full.plan().slots.len());
    assert_eq!(
        full.pins()
            .pinned()
            .map(|summary| summary.id)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([object, stray_id]),
        "the peek mint keeps every scan pin"
    );
    assert_eq!(
        start
            .pins()
            .pinned()
            .map(|summary| summary.id)
            .collect::<Vec<_>>(),
        vec![object],
        "the start never pins the stray copy"
    );
    std::fs::remove_file(&stray.manifest.module_path).unwrap();
    assert_eq!(start.pins().check_unchanged(), Ok(true));
    assert_eq!(full.pins().check_unchanged(), Ok(false));
}

/// The production settle identity across two real mints whose pin
/// stores number the same two providers differently (absorbed in
/// opposite orders, the live lu26 shifting-id shape): the mint-local ids
/// differ, the peek identities are equal, and each carries its path.
#[test]
fn scan_seal_peek_identities_are_stable_across_reordered_mints() {
    use crate::discovery::engine::inventory_coordinator::semantics::SemanticInputs;
    use std::collections::BTreeSet;
    let first = ProviderFixture::new();
    let second = ProviderFixture::new();
    let mint = |order: [&ProviderFixture; 2]| {
        let mut pins = order[0].pins.clone();
        assert!(pins.absorb(order[1].pins.clone()).is_empty());
        let modules: Vec<_> = order
            .iter()
            .map(|fixture| {
                let mut module = sole_complete_source(fixture);
                let object = pins
                    .id_for_path(&fixture.manifest.module_path)
                    .expect("pinned in the union");
                module.object = object;
                module.entry_objects = vec![vec![object; module.scanned.tables[0].entries.len()]];
                module
            })
            .collect();
        let ids: Vec<PinnedObjectId> = modules.iter().map(|module| module.object).collect();
        let mut engine = engine_for_test(Vec::new(), Vec::new(), pins.clone());
        let subset = SemanticInputs::new(Vec::new())
            .prepare_scan(&mut engine, Some((modules, pins)))
            .subset
            .expect("both providers mint");
        (ids, crate::inventory::scan_seal_peek_identities(&subset))
    };
    let (ids_a, peek_a) = mint([&first, &second]);
    let (ids_b, peek_b) = mint([&second, &first]);
    assert_ne!(
        ids_a[0], ids_b[1],
        "the mints number the first provider differently"
    );
    assert_eq!(peek_a.len(), 2);
    assert_eq!(peek_a, peek_b, "one provider set across reordered mints");
    assert_eq!(
        peek_a.values().cloned().collect::<BTreeSet<_>>(),
        BTreeSet::from([
            first.manifest.module_path.clone(),
            second.manifest.module_path.clone()
        ])
    );
}

/// Blocking twin: the same single table from an unfinished scan refuses
/// through the real mint.
#[test]
fn native_semantic_scan_subset_sole_complete_unfinished_refuses_via_real_seam() {
    use crate::discovery::engine::inventory_coordinator::semantics::prepare_scan_attested_subset;
    let fixture = ProviderFixture::new();
    let mut sole = sole_complete_source(&fixture);
    sole.scanned.tables_scan_finished = false;
    let mut engine = engine_for_test(Vec::new(), vec![sole], fixture.pins.clone());
    let prepared = prepare_scan_attested_subset(&mut engine);
    assert!(
        prepared.subset.is_none(),
        "an unfinished sole table refuses through the real seam"
    );
}

/// A second table candidate refuses the sole grant even when it is
/// exports-only (agreeing exports, no linkage or live return): any second
/// candidate — exports-only or otherwise — fails the exactly-one gate.
#[test]
fn native_semantic_scan_subset_sole_complete_exports_only_second_table_refuses() {
    use crate::discovery::engine::inventory_coordinator::semantics::prepare_scan_attested_subset;
    let fixture = ProviderFixture::new();
    let mut sole = sole_complete_source(&fixture);
    let mut second = sole.scanned.tables[0].clone();
    second.address = 0x8000;
    second.file_offset = Some(0x1000);
    sole.scanned.tables.push(second);
    sole.entry_objects
        .push(vec![sole.object; sole.scanned.tables[0].entries.len()]);
    sole.forward_verified
        .push(vec![false; sole.scanned.tables[0].entries.len()]);
    let mut engine = engine_for_test(Vec::new(), vec![sole], fixture.pins.clone());
    let prepared = prepare_scan_attested_subset(&mut engine);
    assert!(
        prepared.subset.is_none(),
        "an exports-only second table refuses the sole grant"
    );
}

/// Dedupe twin: two views of one object disagree on tables (one sees a
/// single table, the other sees two). Both orders refuse — the mint keeps
/// the maximum, so a truncated single-table view never grants sole.
#[test]
fn native_semantic_scan_subset_sole_complete_one_vs_two_views_refuse_both_orders() {
    use crate::discovery::engine::inventory_coordinator::semantics::SemanticInputs;
    let fixture = ProviderFixture::new();
    let one = sole_complete_source(&fixture);
    let mut two = one.clone();
    let mut second = two.scanned.tables[0].clone();
    second.address = 0x8000;
    second.file_offset = Some(0x1000);
    two.scanned.tables.push(second);
    two.entry_objects
        .push(vec![two.object; two.scanned.tables[0].entries.len()]);
    two.forward_verified
        .push(vec![false; two.scanned.tables[0].entries.len()]);
    for (label, modules) in [
        ("one-first", vec![one.clone(), two.clone()]),
        ("two-first", vec![two.clone(), one.clone()]),
    ] {
        let mut engine = engine_for_test(Vec::new(), Vec::new(), fixture.pins.clone());
        let prepared = SemanticInputs::new(Vec::new())
            .prepare_scan(&mut engine, Some((modules, fixture.pins.clone())));
        assert!(
            prepared.subset.is_none(),
            "{label}: 1-vs-2 views of one object refuse the sole grant"
        );
    }
}

/// A same-count different-content sole view: the same 68-entry 2.x full
/// table decoded at another file offset. Alone it mints (pinned below),
/// so multi-view refusals blame disagreement, never a defective view.
fn sole_variant_source(fixture: &ProviderFixture) -> ReconciledModule {
    let mut variant = sole_complete_source(fixture);
    variant.scanned.tables[0].address = 0x7100;
    variant.scanned.tables[0].file_offset = Some(0x1000);
    variant
}

/// An empty finished view of the same object: this vantage saw no table.
fn sole_empty_source(fixture: &ProviderFixture) -> ReconciledModule {
    let mut empty = sole_complete_source(fixture);
    empty.scanned.tables.clear();
    empty.entry_objects.clear();
    empty.forward_verified.clear();
    empty
}

/// Control: the variant table mints alone through the real mint.
#[test]
fn native_semantic_scan_subset_sole_complete_variant_mints_alone() {
    use crate::discovery::engine::inventory_coordinator::semantics::prepare_scan_attested_subset;
    let fixture = ProviderFixture::new();
    let variant = sole_variant_source(&fixture);
    let mut engine = engine_for_test(Vec::new(), vec![variant], fixture.pins.clone());
    let prepared = prepare_scan_attested_subset(&mut engine);
    let subset = prepared
        .subset
        .expect("a sole-valid variant table mints alone");
    assert_eq!(subset.plan().slots.len(), 68);
}

/// Same-count different-content views refuse in both orders: two
/// finished views describing the one table differently prove nothing
/// about exactly-one.
#[test]
fn native_semantic_scan_subset_sole_complete_content_disagree_refuses_both_orders() {
    use crate::discovery::engine::inventory_coordinator::semantics::SemanticInputs;
    let fixture = ProviderFixture::new();
    let table = sole_complete_source(&fixture);
    let variant = sole_variant_source(&fixture);
    for (label, modules) in [
        ("table-first", vec![table.clone(), variant.clone()]),
        ("variant-first", vec![variant.clone(), table.clone()]),
    ] {
        let mut engine = engine_for_test(Vec::new(), Vec::new(), fixture.pins.clone());
        let prepared = SemanticInputs::new(Vec::new())
            .prepare_scan(&mut engine, Some((modules, fixture.pins.clone())));
        assert!(
            prepared.subset.is_none(),
            "{label}: same-count different-content views refuse the sole grant"
        );
    }
}

/// Sticky disagreement: a disagreeing view refuses in every rotation, not
/// just when it arrives last — a later agreeing view must not OR the
/// finished flag back.
#[test]
fn native_semantic_scan_subset_sole_complete_disagreement_is_sticky_all_rotations() {
    use crate::discovery::engine::inventory_coordinator::semantics::SemanticInputs;
    let fixture = ProviderFixture::new();
    let table = sole_complete_source(&fixture);
    let variant = sole_variant_source(&fixture);
    for (label, modules) in [
        (
            "variant-middle",
            vec![table.clone(), variant.clone(), table.clone()],
        ),
        (
            "variant-first",
            vec![variant.clone(), table.clone(), table.clone()],
        ),
        (
            "variant-last",
            vec![table.clone(), table.clone(), variant.clone()],
        ),
    ] {
        let mut engine = engine_for_test(Vec::new(), Vec::new(), fixture.pins.clone());
        let prepared = SemanticInputs::new(Vec::new())
            .prepare_scan(&mut engine, Some((modules, fixture.pins.clone())));
        assert!(
            prepared.subset.is_none(),
            "{label}: a disagreeing view refuses in every rotation"
        );
    }
}

/// An empty finished view disagrees by count with a single-table view:
/// it refuses in every rotation and never corroborates one alone.
#[test]
fn native_semantic_scan_subset_sole_complete_empty_view_disagreement_is_sticky() {
    use crate::discovery::engine::inventory_coordinator::semantics::SemanticInputs;
    let fixture = ProviderFixture::new();
    let table = sole_complete_source(&fixture);
    let empty = sole_empty_source(&fixture);
    for (label, modules) in [
        (
            "empty-first",
            vec![empty.clone(), table.clone(), table.clone()],
        ),
        (
            "empty-middle",
            vec![table.clone(), empty.clone(), table.clone()],
        ),
        (
            "empty-last",
            vec![table.clone(), table.clone(), empty.clone()],
        ),
        ("empty-then-table", vec![empty.clone(), table.clone()]),
        ("table-then-empty", vec![table.clone(), empty.clone()]),
    ] {
        let mut engine = engine_for_test(Vec::new(), Vec::new(), fixture.pins.clone());
        let prepared = SemanticInputs::new(Vec::new())
            .prepare_scan(&mut engine, Some((modules, fixture.pins.clone())));
        assert!(
            prepared.subset.is_none(),
            "{label}: an empty view refuses beside a single-table view"
        );
    }
}

/// Healthy twin: agreeing finished/unfinished views still mint in both
/// orders — the finished view proves exactly-one and the unfinished one
/// does not refute it.
#[test]
fn native_semantic_scan_subset_sole_complete_finished_and_unfinished_views_mint() {
    use crate::discovery::engine::inventory_coordinator::semantics::SemanticInputs;
    let fixture = ProviderFixture::new();
    let finished = sole_complete_source(&fixture);
    let mut unfinished = sole_complete_source(&fixture);
    unfinished.scanned.tables_scan_finished = false;
    for (label, modules) in [
        ("finished-first", vec![finished.clone(), unfinished.clone()]),
        (
            "unfinished-first",
            vec![unfinished.clone(), finished.clone()],
        ),
    ] {
        let mut engine = engine_for_test(Vec::new(), Vec::new(), fixture.pins.clone());
        let prepared = SemanticInputs::new(Vec::new())
            .prepare_scan(&mut engine, Some((modules, fixture.pins.clone())));
        let subset = prepared.subset.unwrap_or_else(|| {
            panic!("{label}: agreeing finished/unfinished views mint the sole grant")
        });
        assert_eq!(subset.plan().slots.len(), 68);
    }
}

/// Real-seam twin of the exports-only plan test above: export-name
/// agreement alone (no linkage, live return or sole legs) mints nothing
/// through the mint, while the live-return twin mints.
#[test]
fn native_semantic_scan_subset_refuses_exports_only_tables_via_real_seam() {
    use crate::discovery::engine::inventory_coordinator::semantics::prepare_scan_attested_subset;
    let fixture = ProviderFixture::new();
    let mut exports_only = fixture.source(["C_SignInit", "C_Sign"]);
    exports_only.scanned.tables[0].live_return = false;
    let symbols: Vec<(String, u64)> = exports_only.scanned.tables[0]
        .entries
        .iter()
        .map(|entry| (entry.name.to_string(), entry.file_offset))
        .collect();
    exports_only.exports = std::sync::Arc::from(symbols);
    let mut engine = engine_for_test(Vec::new(), vec![exports_only], fixture.pins.clone());
    let prepared = prepare_scan_attested_subset(&mut engine);
    assert!(
        prepared.subset.is_none(),
        "an exports-only table mints nothing through the real seam"
    );
    let live = fixture.source(["C_SignInit", "C_Sign"]);
    let mut engine = engine_for_test(Vec::new(), vec![live], fixture.pins.clone());
    let prepared = prepare_scan_attested_subset(&mut engine);
    let subset = prepared
        .subset
        .expect("the live-return twin mints through the real seam");
    assert_eq!(subset.plan().slots.len(), 2);
}

/// The cross-object twin of the huge-incomplete regression: a
/// cross-object provider can never mint, so it must not consume the
/// 512-slot subset plan either. Created (and so planned) first, its
/// 400 cross-object endpoints (into a third, host object, the
/// libp11-kit shape) left less than the complete provider's 212
/// slots and refused it whole.
#[test]
fn native_semantic_scan_subset_mints_beside_huge_cross_object_provider() {
    use crate::discovery::engine::inventory_coordinator::semantics::prepare_scan_attested_subset;
    let cross = ProviderFixture::new();
    let complete = ProviderFixture::new();
    let host = ProviderFixture::new();
    let mut good = complete.source(["C_SignInit", "C_Sign"]);
    let mut bad = cross.source(["C_SignInit", "C_Sign"]);
    let host_key = host
        .pins
        .raw_keys_for(host.pins.pinned().next().unwrap().id)[0];
    fn grow(
        module: &mut ReconciledModule,
        key: p11scope_manifest::maps::ObjectKey,
        object_path: Option<String>,
        base: u64,
        tables: usize,
        per_table: u64,
    ) {
        let template = module.scanned.tables[0].clone();
        let names: Vec<&'static str> = template.entries.iter().map(|entry| entry.name).collect();
        let object_path = object_path.unwrap_or_else(|| template.entries[0].object_path.clone());
        module.scanned.tables.clear();
        for t in 0..tables {
            let mut table = template.clone();
            // Full 3.2 layouts (104 decoded slots), as above.
            table.version = (3, 2);
            table.walk = "full";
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
    let good_key = good.scanned.tables[0].entries[0].object;
    grow(
        &mut bad,
        host_key,
        Some(host.manifest.module_path.clone()),
        host.offsets[0],
        4,
        100,
    );
    grow(&mut good, good_key, None, complete.offsets[0], 2, 80);
    let mut engine = engine_for_test(Vec::new(), Vec::new(), complete.pins.clone());
    engine.seed_scan_input_for_test_multi(vec![bad.scanned, good.scanned]);
    let prepared = prepare_scan_attested_subset(&mut engine);
    assert!(
        prepared
            .refusals
            .contains(&SemanticRefusal::IncompleteProvider),
        "the cross-object provider stays a counted refusal: {:?}",
        prepared.refusals
    );
    let subset = prepared
        .subset
        .expect("a complete provider mints beside a huge cross-object one");
    assert_eq!(subset.required().len(), 1, "only the complete provider");
    assert_eq!(subset.plan().slots.len(), 160);
}

/// DEMO-4 regression (fedora diag1-3, 2026-11-05): in a live
/// `--system` capture the creation-time `engine.modules` snapshot
/// stays empty; current scanned tables live in the per-view scan
/// inputs passes maintain. The scan mint must source its modules
/// from those current scan inputs, or it silently mints nothing
/// on every pass.
#[test]
fn native_semantic_scan_subset_mints_from_current_scan_inputs() {
    use crate::discovery::engine::inventory_coordinator::semantics::prepare_scan_attested_subset;
    let fixture = ProviderFixture::new();
    let scan = fixture.source(["C_SignInit", "C_Sign"]);
    // Real scan-style pins for the scanned module, exactly as a
    // pass's scan_and_pin retains them (manifest pins bind under a
    // different raw instance and cannot stand in here).
    let (scan_pins, skipped) = crate::discovery::identity::pin_scanned_objects(
        std::process::id(),
        std::slice::from_ref(&scan.scanned),
        &mut crate::discovery::scan::CaptureWorkBudget::default(),
    )
    .unwrap();
    assert!(skipped.is_empty(), "{skipped:?}");
    let mut engine = engine_for_test(Vec::new(), Vec::new(), fixture.pins.clone());
    engine.seed_scan_input_for_test(vec![scan.scanned.clone()], scan_pins);
    let prepared = prepare_scan_attested_subset(&mut engine);
    let subset = prepared
        .subset
        .expect("current scan inputs mint the subset live captures need");
    assert_eq!(subset.required().len(), 1);
    assert_eq!(subset.plan().slots.len(), 2);
}

/// DEMO-4 (fedora cr-late-2): a multi-process browser maps one
/// provider in several views; one view's partial table walk must
/// not poison the provider when another view walked the same
/// tables fully. The scan mint keeps the best entry per object.
#[test]
fn native_semantic_scan_subset_keeps_best_view_per_object() {
    use crate::discovery::engine::inventory_coordinator::semantics::prepare_scan_attested_subset;
    let fixture = ProviderFixture::new();
    let full = fixture.source(["C_SignInit", "C_Sign"]);
    let mut partial = full.clone();
    partial.scanned.tables[0].walk = "partial";
    let mut engine = engine_for_test(Vec::new(), Vec::new(), fixture.pins.clone());
    engine.seed_scan_input_for_test_multi(vec![full.scanned.clone(), partial.scanned.clone()]);
    let prepared = prepare_scan_attested_subset(&mut engine);
    assert!(
        prepared.subset.is_some(),
        "a full view of the provider mints despite a partial sibling view: {:?}",
        prepared.refusals
    );
}

#[test]
fn native_semantic_names_never_attest() {
    let fixture = ProviderFixture::new();
    let positive = fixture.subset();
    assert_eq!(positive.required().len(), 1);
    let scan = fixture.source(["C_SignInit", "C_Sign"]);
    let mut engine = engine_for_test(Vec::new(), vec![scan], fixture.pins.clone());
    assert_eq!(engine.plan().slots.len(), 2);
    let prepared = prepare_attested_subset(&mut engine, &[]);
    assert!(
        prepared.subset.is_none(),
        "published scan names are count authority only"
    );
    assert_eq!(prepared.refusals, vec![SemanticRefusal::Unattested]);
}

#[test]
fn native_semantic_attached_receipt_rejects_foreign_or_forged_slot() {
    let fixture = ProviderFixture::new();
    let subset = fixture.subset();
    let (retained, sides) = fixture.inputs(&subset);
    let domain = crate::attach::capture::NativeDomainId::mint();
    let receipt = seal_attached_subset_with(
        subset,
        domain,
        CapturePolicy::Allowlisted,
        Ok(crate::kinds::DESCRIPTORS.to_vec()),
        &retained,
        &sides,
        |id| fixture.watched(id),
    )
    .unwrap();
    assert!(
        receipt
            .validate_with(
                domain,
                CapturePolicy::Allowlisted,
                Ok(crate::kinds::DESCRIPTORS.to_vec()),
                &retained,
                &sides,
                |id| fixture.watched(id),
                &BTreeSet::new(),
            )
            .is_ok()
    );
    let foreign = crate::attach::capture::NativeDomainId::mint();
    let mut refused = vec![(
        "foreign Session",
        receipt
            .validate_with(
                foreign,
                CapturePolicy::Allowlisted,
                Ok(crate::kinds::DESCRIPTORS.to_vec()),
                &retained,
                &sides,
                |id| fixture.watched(id),
                &BTreeSet::new(),
            )
            .is_err(),
    )];
    for mutation in 0..3 {
        let mut forged = retained.clone();
        let target = forged.values_mut().next().unwrap();
        match mutation {
            0 => target.slot.file_offset += 1,
            1 => target.slot.descriptor_index = 0,
            _ => target.slot.object = PinnedObjectId(u32::MAX),
        }
        refused.push((
            "forged retained target",
            receipt
                .validate_with(
                    domain,
                    CapturePolicy::Allowlisted,
                    Ok(crate::kinds::DESCRIPTORS.to_vec()),
                    &forged,
                    &sides,
                    |id| fixture.watched(id),
                    &BTreeSet::new(),
                )
                .is_err(),
        ));
    }
    for fault in 0..3 {
        let bad_readback = || {
            if fault == 0 {
                return Err(anyhow!("injected descriptor readback failure"));
            }
            let mut values = crate::kinds::DESCRIPTORS.to_vec();
            if fault == 1 {
                values.pop();
            } else {
                values[retained.values().next().unwrap().slot.descriptor_index as usize] =
                    SlotSemantics::COUNT_ONLY;
            }
            Ok(values)
        };
        refused.push((
            "failed/short/changed initial readback",
            seal_attached_subset_with(
                fixture.subset(),
                domain,
                CapturePolicy::Allowlisted,
                bad_readback(),
                &retained,
                &sides,
                |id| fixture.watched(id),
            )
            .is_err(),
        ));
        refused.push((
            "failed/short/changed final readback",
            receipt
                .validate_with(
                    domain,
                    CapturePolicy::Allowlisted,
                    bad_readback(),
                    &retained,
                    &sides,
                    |id| fixture.watched(id),
                    &BTreeSet::new(),
                )
                .is_err(),
        ));
    }
    for policy in [
        CapturePolicy::AggregateOnly,
        CapturePolicy::UnsafeUnvalidatedMetadata,
    ] {
        refused.push((
            "initial nonallowlisted policy",
            seal_attached_subset_with(
                fixture.subset(),
                domain,
                policy,
                Ok(crate::kinds::DESCRIPTORS.to_vec()),
                &retained,
                &sides,
                |id| fixture.watched(id),
            )
            .is_err(),
        ));
        refused.push((
            "final nonallowlisted policy",
            receipt
                .validate_with(
                    domain,
                    policy,
                    Ok(crate::kinds::DESCRIPTORS.to_vec()),
                    &retained,
                    &sides,
                    |id| fixture.watched(id),
                    &BTreeSet::new(),
                )
                .is_err(),
        ));
    }
    assert!(
        refused.iter().all(|(_, refused)| *refused),
        "refusal controls: {refused:?}"
    );
}

/// In-place downgrade (A′) on an attested session: a retained slot
/// narrowed to descriptor 0 with COUNT_ONLY semantics keeps
/// validating while its switch reads set, so later admissions keep
/// working after a downgrade. An unswitched narrowing still refuses,
/// as do a switched slot with semantic semantics or a moved key.
#[test]
fn native_semantic_attached_receipt_admits_a_switched_count_only_slot() {
    let fixture = ProviderFixture::new();
    let subset = fixture.subset();
    let (retained, sides) = fixture.inputs(&subset);
    let domain = crate::attach::capture::NativeDomainId::mint();
    let receipt = seal_attached_subset_with(
        subset,
        domain,
        CapturePolicy::Allowlisted,
        Ok(crate::kinds::DESCRIPTORS.to_vec()),
        &retained,
        &sides,
        |id| fixture.watched(id),
    )
    .unwrap();
    let index = *retained.keys().next().unwrap();
    let descriptors = || Ok(crate::kinds::DESCRIPTORS.to_vec());
    let mut narrowed = retained.clone();
    let target = narrowed.get_mut(&index).unwrap();
    assert_ne!(target.slot.descriptor_index, 0);
    target.slot.descriptor_index = 0;
    target.slot.semantics = SlotSemantics::COUNT_ONLY;
    let switched = BTreeSet::from([index]);
    assert!(
        receipt
            .validate_with(
                domain,
                CapturePolicy::Allowlisted,
                descriptors(),
                &narrowed,
                &sides,
                |id| fixture.watched(id),
                &switched,
            )
            .is_ok(),
        "a switched count-only narrowing keeps validating"
    );
    assert!(
        receipt
            .validate_with(
                domain,
                CapturePolicy::Allowlisted,
                descriptors(),
                &narrowed,
                &sides,
                |id| fixture.watched(id),
                &BTreeSet::new(),
            )
            .is_err(),
        "an unswitched narrowing still refuses"
    );
    let mut semantic = narrowed.clone();
    semantic.get_mut(&index).unwrap().slot.semantics = retained.get(&index).unwrap().slot.semantics;
    assert!(
        receipt
            .validate_with(
                domain,
                CapturePolicy::Allowlisted,
                descriptors(),
                &semantic,
                &sides,
                |id| fixture.watched(id),
                &switched,
            )
            .is_err(),
        "a switched slot with semantic semantics still refuses"
    );
    let mut moved = narrowed.clone();
    moved.get_mut(&index).unwrap().slot.file_offset += 1;
    assert!(
        receipt
            .validate_with(
                domain,
                CapturePolicy::Allowlisted,
                descriptors(),
                &moved,
                &sides,
                |id| fixture.watched(id),
                &switched,
            )
            .is_err(),
        "a switched slot on a moved key still refuses"
    );
}

/// In-place downgrade (A′): the switched arm compares only the ruled
/// fields (attach key, object, object path, ABI pin, descriptor 0,
/// COUNT_ONLY), so a retained slot stored from a real ambiguity
/// merge's `delta.replace` output keeps validating even though the
/// merger rewrote its names, module list, aliasing and ambiguity
/// flags. A full-slot comparison would refuse every attested lane
/// after a real planner downgrade.
#[test]
fn native_semantic_attached_receipt_admits_a_real_merge_replace_output() {
    use crate::plan::{AttachKey, ModuleId};
    let fixture = ProviderFixture::new();
    let subset = fixture.subset();
    let plan = subset.plan().clone();
    assert!(
        plan.slots.len() >= 2
            && plan
                .slots
                .iter()
                .all(|slot| slot.descriptor_index != 0 && slot.module_ids.len() == 1),
        "the sealed plan starts semantic and single-owned"
    );
    assert_eq!(plan.modules.len(), 1, "one owning module");
    // A rival module claims slot 0's exact target: the rebuilt plan
    // looks exactly like a real re-scan — every semantic slot still
    // single-owned — but slot 0 now belongs to a module object the
    // sealed plan never saw, so the real merger (not a hand-built
    // slot) produces the downgrade output. The rival names the same
    // target differently, so the merger also merges names and latches
    // aliasing.
    let mut rebuilt = plan.clone();
    let rival_id = ModuleId(plan.modules.iter().map(|module| module.id.0).max().unwrap() + 1);
    let mut rival = plan.modules[0].clone();
    rival.id = rival_id;
    rival.object = PinnedObjectId(
        plan.modules
            .iter()
            .map(|module| module.object.0)
            .max()
            .unwrap()
            + 1,
    );
    rebuilt.modules.push(rival);
    rebuilt.slots[0].module_ids = vec![rival_id];
    rebuilt.slots[0].names.push("C_Sign".to_string());
    let mut merged = plan.clone();
    let delta = merged.extend_exact(rebuilt).expect("a rival claim merges");
    assert_eq!(
        delta.replace.len(),
        1,
        "only the rival-claimed slot replaces: {}",
        delta
            .replace
            .iter()
            .map(|slot| slot.index.to_string())
            .collect::<Vec<_>>()
            .join(",")
    );
    let replace = delta.replace[0].clone();
    assert_eq!(replace.index, 0);
    assert_eq!(replace.descriptor_index, 0);
    assert_eq!(replace.semantics, SlotSemantics::COUNT_ONLY);
    assert_eq!(AttachKey::of(&replace), AttachKey::of(&plan.slots[0]));
    // The merger evolved exactly the non-ruled fields a full-slot
    // comparison would trip on.
    assert!(
        replace.semantic_ambiguous,
        "the merge marks the replaced slot ambiguous"
    );
    assert_ne!(
        replace.module_ids, plan.slots[0].module_ids,
        "the merge rewrites the owner list"
    );
    assert_ne!(
        replace.names, plan.slots[0].names,
        "the merge merges rival names"
    );
    assert!(
        replace.aliased && !plan.slots[0].aliased,
        "the merge latches aliasing"
    );
    let (retained, sides) = fixture.inputs(&subset);
    let domain = crate::attach::capture::NativeDomainId::mint();
    let receipt = seal_attached_subset_with(
        subset,
        domain,
        CapturePolicy::Allowlisted,
        Ok(crate::kinds::DESCRIPTORS.to_vec()),
        &retained,
        &sides,
        |id| fixture.watched(id),
    )
    .unwrap();
    let mut narrowed = retained.clone();
    narrowed.get_mut(&0).unwrap().slot = replace;
    assert!(
        receipt
            .validate_with(
                domain,
                CapturePolicy::Allowlisted,
                Ok(crate::kinds::DESCRIPTORS.to_vec()),
                &narrowed,
                &sides,
                |id| fixture.watched(id),
                &BTreeSet::from([0]),
            )
            .is_ok(),
        "a switched merge-replace output keeps validating on its ruled fields"
    );
}

/// In-place downgrade (A′): a slot whose switch reads set while its
/// retained descriptor is still semantic refuses — userspace and the
/// narrowed BPF slot disagree (failed read-back without rollback, an
/// inverted guard, or an outside writer), so the attested receipt
/// must not admit it.
#[test]
fn native_semantic_attached_receipt_refuses_a_switched_semantic_slot() {
    let fixture = ProviderFixture::new();
    let subset = fixture.subset();
    let (retained, sides) = fixture.inputs(&subset);
    let domain = crate::attach::capture::NativeDomainId::mint();
    let receipt = seal_attached_subset_with(
        subset,
        domain,
        CapturePolicy::Allowlisted,
        Ok(crate::kinds::DESCRIPTORS.to_vec()),
        &retained,
        &sides,
        |id| fixture.watched(id),
    )
    .unwrap();
    let index = *retained.keys().next().unwrap();
    assert_ne!(
        retained.get(&index).unwrap().slot.descriptor_index,
        0,
        "the retained slot stays semantic"
    );
    assert!(
        receipt
            .validate_with(
                domain,
                CapturePolicy::Allowlisted,
                Ok(crate::kinds::DESCRIPTORS.to_vec()),
                &retained,
                &sides,
                |id| fixture.watched(id),
                &BTreeSet::from([index]),
            )
            .is_err(),
        "a switched slot with a semantic descriptor refuses"
    );
    assert!(
        receipt
            .validate_with(
                domain,
                CapturePolicy::Allowlisted,
                Ok(crate::kinds::DESCRIPTORS.to_vec()),
                &retained,
                &sides,
                |id| fixture.watched(id),
                &BTreeSet::new(),
            )
            .is_ok(),
        "the same unswitched slot still validates"
    );
}

fn publish_frozen_for(
    domain: crate::attach::capture::NativeDomainId,
) -> FrozenObjectDescriptors<BTreeMap<u32, ObjectDescriptorWire>> {
    publish_and_freeze_object_descriptors_with(
        BTreeMap::new(),
        domain,
        |map, index, row| {
            map.insert(index, row);
            Ok(())
        },
        |map| {
            (0..105)
                .map(|index| {
                    map.get(&index)
                        .copied()
                        .ok_or_else(|| anyhow::anyhow!("missing row {index}"))
                })
                .collect()
        },
        |_| Ok(()),
    )
    .unwrap()
}

fn attachment_readback_for<'a>(
    domain: crate::attach::capture::NativeDomainId,
    retained: &'a BTreeMap<u32, RetainedStaticTarget>,
    sides: &'a BTreeSet<StaticEndpoint>,
) -> SemanticAttachmentReadback<'a> {
    SemanticAttachmentReadback {
        domain,
        policy: CapturePolicy::Allowlisted,
        descriptors: Ok(crate::kinds::DESCRIPTORS.to_vec()),
        retained,
        owned_sides: sides,
    }
}

struct SealedFixture {
    receipt: AttachedSemanticSet,
    domain: crate::attach::capture::NativeDomainId,
    retained: BTreeMap<u32, RetainedStaticTarget>,
    sides: BTreeSet<StaticEndpoint>,
}

fn seal_fixture(fixture: &ProviderFixture) -> SealedFixture {
    let domain = crate::attach::capture::NativeDomainId::mint();
    let subset = fixture.subset();
    let (retained, sides) = fixture.inputs(&subset);
    let receipt = seal_attached_subset_with(
        subset,
        domain,
        CapturePolicy::Allowlisted,
        Ok(crate::kinds::DESCRIPTORS.to_vec()),
        &retained,
        &sides,
        |object| fixture.watched(object),
    )
    .unwrap();
    SealedFixture {
        receipt,
        domain,
        retained,
        sides,
    }
}

/// The mixed store: the fixture's eligible `C_SignInit` and ordinary
/// `C_Sign` plus a real same-target `C_DestroyObject`/`C_GetObjectSize`
/// alias pair, all through the retained-source planner.
fn aliased_subset(fixture: &ProviderFixture) -> AttestedSubset {
    let mut manifest = fixture.manifest.clone();
    let third = fixture.offsets[0] + 2;
    for record in &mut manifest.surfaces[0].functions {
        if ["C_DestroyObject", "C_GetObjectSize"].contains(&record.name.as_str()) {
            record.resolution = Resolution::Resolved {
                object: 0,
                file_offset: third,
            };
        }
    }
    let path = fixture.dir.path().join("operator-alias-input.json");
    std::fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    let mut engine = engine_for_test(Vec::new(), Vec::new(), fixture.pins.clone());
    let prepared = prepare_attested_subset(&mut engine, &[path]);
    assert!(
        prepared.subset.is_some(),
        "aliased subset refused: {:?}",
        prepared.refusals
    );
    let subset = prepared.subset.expect("aliased operator subset");
    assert_eq!(subset.plan().slots.len(), 3);
    subset
}

#[test]
fn object_producer_freeze_requires_actual_attached_receipt() {
    let fixture = ProviderFixture::new();
    let sealed = seal_fixture(&fixture);
    let frozen = publish_frozen_for(sealed.domain);
    let table = sealed
        .receipt
        .freeze_object_table_with(
            frozen,
            attachment_readback_for(sealed.domain, &sealed.retained, &sealed.sides),
            |object| fixture.watched(object),
        )
        .unwrap();
    assert_eq!(table.semantic_set().domain, sealed.domain);
    assert_eq!(
        table.descriptors.rows,
        p11scope_ebpf_common::object_wire::publish_object_descriptors()
    );

    // A table frozen for another domain never binds to this receipt.
    let sealed = seal_fixture(&fixture);
    let foreign = publish_frozen_for(crate::attach::capture::NativeDomainId::mint());
    let result = sealed.receipt.freeze_object_table_with(
        foreign,
        attachment_readback_for(sealed.domain, &sealed.retained, &sealed.sides),
        |object| fixture.watched(object),
    );
    assert!(matches!(
        result,
        Err(SemanticRefusal::Attachment(AttachmentSite::FreezeDomain))
    ));
}

#[test]
fn object_producer_freeze_rejects_foreign_domain_provider_and_abi() {
    let fixture = ProviderFixture::new();
    // Forged retained facts refuse at the freeze revalidation.
    for mutate in [
        |retained: &mut RetainedStaticTarget| retained.slot.file_offset ^= 1,
        |retained: &mut RetainedStaticTarget| retained.slot.descriptor_index ^= 1,
        |retained: &mut RetainedStaticTarget| {
            retained.slot.object = PinnedObjectId(u32::MAX);
        },
    ] {
        let sealed = seal_fixture(&fixture);
        let mut retained = sealed.retained.clone();
        mutate(retained.get_mut(&0).unwrap());
        let result = sealed.receipt.freeze_object_table_with(
            publish_frozen_for(sealed.domain),
            attachment_readback_for(sealed.domain, &retained, &sealed.sides),
            |object| fixture.watched(object),
        );
        assert!(matches!(
            result,
            Err(SemanticRefusal::Attachment(AttachmentSite::SealSlot))
        ));
    }
    // A foreign domain, an unwatched provider and a wrong ABI refuse.
    let sealed = seal_fixture(&fixture);
    let result = sealed.receipt.freeze_object_table_with(
        publish_frozen_for(sealed.domain),
        attachment_readback_for(
            crate::attach::capture::NativeDomainId::mint(),
            &sealed.retained,
            &sealed.sides,
        ),
        |object| fixture.watched(object),
    );
    assert!(matches!(
        result,
        Err(SemanticRefusal::Attachment(
            AttachmentSite::SealDomainPolicy
        ))
    ));
    let sealed = seal_fixture(&fixture);
    let result = sealed.receipt.freeze_object_table_with(
        publish_frozen_for(sealed.domain),
        attachment_readback_for(sealed.domain, &sealed.retained, &sealed.sides),
        |_| None,
    );
    assert!(matches!(
        result,
        Err(SemanticRefusal::ProviderInstanceUnproven(
            UnprovenSite::SealWatchedMissing
        ))
    ));
    let sealed = seal_fixture(&fixture);
    let mut retained = sealed.retained.clone();
    retained.get_mut(&0).unwrap().abi = if retained[&0].abi == ElfAbi::Lp64 {
        ElfAbi::Ilp32
    } else {
        ElfAbi::Lp64
    };
    let result = sealed.receipt.freeze_object_table_with(
        publish_frozen_for(sealed.domain),
        attachment_readback_for(sealed.domain, &retained, &sealed.sides),
        |object| fixture.watched(object),
    );
    assert!(matches!(
        result,
        Err(SemanticRefusal::Attachment(AttachmentSite::SealAbi))
    ));
}

#[test]
fn object_producer_freeze_refuses_incomplete_required_extension() {
    let fixture = ProviderFixture::new();
    // A required slot missing from retention refuses.
    let sealed = seal_fixture(&fixture);
    let mut retained = sealed.retained.clone();
    retained.remove(&1);
    let result = sealed.receipt.freeze_object_table_with(
        publish_frozen_for(sealed.domain),
        attachment_readback_for(sealed.domain, &retained, &sealed.sides),
        |object| fixture.watched(object),
    );
    assert!(matches!(
        result,
        Err(SemanticRefusal::Attachment(AttachmentSite::SealRetained))
    ));
    // A required slot missing a probe side refuses.
    let sealed = seal_fixture(&fixture);
    let mut sides = sealed.sides.clone();
    sides.remove(&(0, ProbeSide::Entry));
    let result = sealed.receipt.freeze_object_table_with(
        publish_frozen_for(sealed.domain),
        attachment_readback_for(sealed.domain, &sealed.retained, &sides),
        |object| fixture.watched(object),
    );
    assert!(matches!(
        result,
        Err(SemanticRefusal::Attachment(AttachmentSite::SealEntrySide))
    ));
}

#[test]
fn object_producer_freeze_preserves_eligible_neighbors_of_refused_slots() {
    use crate::kinds::AliasAgreement;
    use crate::plan::ObjectSlotEligibility;
    let fixture = ProviderFixture::new();
    let subset = aliased_subset(&fixture);
    let (retained, sides) = fixture.inputs(&subset);
    let domain = crate::attach::capture::NativeDomainId::mint();
    let receipt = seal_attached_subset_with(
        subset,
        domain,
        CapturePolicy::Allowlisted,
        Ok(crate::kinds::DESCRIPTORS.to_vec()),
        &retained,
        &sides,
        |object| fixture.watched(object),
    )
    .unwrap();
    let table = receipt
        .freeze_object_table_with(
            publish_frozen_for(domain),
            attachment_readback_for(domain, &retained, &sides),
            |object| fixture.watched(object),
        )
        .unwrap();
    let slots = &table.semantic_set().subset.plan().slots;
    let eligible = slots
        .iter()
        .find(|slot| slot.names == ["C_SignInit"])
        .unwrap()
        .index;
    let ordinary = slots
        .iter()
        .find(|slot| slot.names == ["C_Sign"])
        .unwrap()
        .index;
    let alias = slots
        .iter()
        .find(|slot| {
            slot.names.contains(&"C_DestroyObject".to_string())
                && slot.names.contains(&"C_GetObjectSize".to_string())
        })
        .unwrap()
        .index;
    let fresh = || attachment_readback_for(domain, &retained, &sides);
    let (cookie, abi) = table
        .eligible_slot_with(eligible, fresh(), |object| fixture.watched(object))
        .unwrap();
    assert_eq!(cookie, crate::kinds::function_id("C_SignInit").unwrap() + 1);
    assert_eq!(
        abi,
        fixture
            .pins
            .abi_for(slots[eligible as usize].object)
            .unwrap()
    );
    assert!(matches!(
        table.eligible_slot_with(ordinary, fresh(), |object| fixture.watched(object)),
        Err(SemanticRefusal::Descriptor)
    ));
    assert!(matches!(
        table.eligible_slot_with(alias, fresh(), |object| fixture.watched(object)),
        Err(SemanticRefusal::Descriptor)
    ));
    assert_eq!(
        table.slots.get(&alias),
        Some(&(
            ObjectSlotEligibility::Refused {
                reason: SemanticRefusal::Descriptor,
                agreement: AliasAgreement::ObjectDisagree,
            },
            abi,
        ))
    );
}

#[test]
fn object_producer_frozen_eligibility_revalidates_current_attachment() {
    let fixture = ProviderFixture::new();
    let sealed = seal_fixture(&fixture);
    let table = sealed
        .receipt
        .freeze_object_table_with(
            publish_frozen_for(sealed.domain),
            attachment_readback_for(sealed.domain, &sealed.retained, &sealed.sides),
            |object| fixture.watched(object),
        )
        .unwrap();
    let fresh = || attachment_readback_for(sealed.domain, &sealed.retained, &sealed.sides);
    assert!(
        table
            .eligible_slot_with(0, fresh(), |object| fixture.watched(object))
            .is_ok()
    );
    // Forged facts, a foreign domain and failed table readback refuse,
    // even though the freeze itself succeeded.
    let mut retained = sealed.retained.clone();
    retained.get_mut(&0).unwrap().slot.file_offset ^= 1;
    assert!(
        table
            .eligible_slot_with(
                0,
                attachment_readback_for(sealed.domain, &retained, &sealed.sides),
                |object| fixture.watched(object),
            )
            .is_err()
    );
    assert!(
        table
            .eligible_slot_with(
                0,
                attachment_readback_for(
                    crate::attach::capture::NativeDomainId::mint(),
                    &sealed.retained,
                    &sealed.sides
                ),
                |object| fixture.watched(object),
            )
            .is_err()
    );
    let mut failed = attachment_readback_for(sealed.domain, &sealed.retained, &sealed.sides);
    failed.descriptors = Err(anyhow::anyhow!("descriptors unreadable"));
    assert!(
        table
            .eligible_slot_with(0, failed, |object| fixture.watched(object))
            .is_err()
    );
    // Slots outside the frozen binding refuse.
    assert!(matches!(
        table.eligible_slot_with(99, fresh(), |object| fixture.watched(object)),
        Err(SemanticRefusal::Attachment(AttachmentSite::FrozenSlot))
    ));
}

#[test]
fn native_semantic_partial_affecting_set_refuses() {
    let fixture = ProviderFixture::new();
    let complete = fixture.subset();
    let (retained, sides) = fixture.inputs(&complete);
    let domain = crate::attach::capture::NativeDomainId::mint();
    assert!(
        seal_attached_subset_with(
            complete,
            domain,
            CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &retained,
            &sides,
            |id| fixture.watched(id)
        )
        .is_ok()
    );
    let (mut engine, path, count_only) = fixture.over_capacity_inputs();
    let before = engine.plan().clone();
    assert!(
        before.slots.len() > p11scope_ebpf_common::MAX_SLOTS as usize,
        "complete provider claims exceed the actual Detailed capacity"
    );
    assert!(
        before
            .slots
            .iter()
            .any(|slot| slot.file_offset == count_only && slot.descriptor_index == 0),
        "the pre-admission population contains the required count-only affecting endpoint"
    );
    let too_large_manifest = prepare_attested_subset(&mut engine, &[path]);
    assert!(
        too_large_manifest.subset.is_none(),
        "existing planner already refuses an operator manifest that itself exceeds capacity whole"
    );
    let prepared = prepare_attested_subset(&mut engine, &[fixture.write_manifest()]);
    if let Some(subset) = &prepared.subset {
        assert!(
            !subset.plan().slots.is_empty(),
            "actual planner admitted a nonempty operator prefix"
        );
        assert!(subset.plan().slots.len() < before.slots.len());
        assert!(
            !subset
                .plan()
                .slots
                .iter()
                .any(|slot| slot.file_offset == count_only),
            "actual prefix omitted the independently required count-only endpoint"
        );
    }
    assert!(
        prepared.subset.is_none(),
        "required claims must be preserved before admission; plan.slots cannot certify its own truncated prefix"
    );
    assert_eq!(
        engine.plan(),
        &before,
        "Detailed refusal cannot change broad physical claims"
    );
    for missing in 0..2 {
        let subset = fixture.subset();
        let (mut partial, mut sides) = fixture.inputs(&subset);
        if missing == 0 {
            partial.pop_last();
        } else {
            sides.pop_last();
        }
        assert!(
            seal_attached_subset_with(
                subset,
                domain,
                CapturePolicy::Allowlisted,
                Ok(crate::kinds::DESCRIPTORS.to_vec()),
                &partial,
                &sides,
                |id| fixture.watched(id)
            )
            .is_err(),
            "one retained endpoint/side missing must refuse the whole affecting set"
        );
    }
    for missing in 0..3 {
        let mut unresolved = ProviderFixture::new();
        let mut source = unresolved.source(["C_SignInit", "C_Sign"]);
        if missing < 2 {
            for function in &mut unresolved.manifest.surfaces[0].functions {
                if function.name == "C_SignUpdate" {
                    function.resolution = if missing == 0 {
                        Resolution::Unmapped
                    } else {
                        Resolution::UnusableFile {
                            reason: "null pointer".into(),
                            path_hex: String::new(),
                        }
                    };
                }
            }
        } else {
            source.scanned.tables[0]
                .unpinned
                .push(crate::plan::Skipped {
                    subject: "C_SignUpdate".into(),
                    reason: "no retained file identity for non-null affecting target".into(),
                });
        }
        assert!(crate::manifest_input::validate_structure(&unresolved.manifest).is_empty());
        let mut engine = engine_for_test(Vec::new(), vec![source], unresolved.pins.clone());
        let before = engine.plan().clone();
        assert_eq!(before.slots.len(), 2, "known endpoints remain nonempty");
        let prepared = prepare_attested_subset(&mut engine, &[unresolved.write_manifest()]);
        assert!(
            prepared.subset.is_none(),
            "a non-null affecting manifest/scan entry without a retained target cannot silently disappear"
        );
        assert_eq!(prepared.refusals, vec![SemanticRefusal::IncompleteProvider]);
        assert_eq!(engine.plan(), &before);
    }
}

#[test]
fn native_semantic_unattested_overlap_stays_count_only() {
    let fixture = ProviderFixture::new();
    assert_eq!(fixture.subset().plan().slots.len(), 2);
    // A second physical provider publishes the same two targets. Selecting the
    // operator-attested first provider must not erase this unattested rival.
    let other = ProviderFixture::new();
    let mut pins = fixture.pins.clone();
    assert!(pins.absorb(other.pins.clone()).is_empty());
    assert_eq!(pins.pinned().count(), 2);
    let first_object = fixture.pins.pinned().next().unwrap().id;
    let target_key = pins.raw_keys_for(first_object)[0];
    let mut rival = other.source(["C_SignInit", "C_Sign"]);
    rival.object = pins
        .id_for_manifest(rival.scanned.key, &rival.scanned.path)
        .unwrap();
    assert_ne!(rival.object, first_object);
    rival.entry_objects = vec![vec![first_object; 2]];
    rival.forward_verified = vec![vec![false; 2]];
    for entry in &mut rival.scanned.tables[0].entries {
        entry.object = target_key;
        entry.object_path = fixture.manifest.module_path.clone();
    }
    let path = fixture.write_manifest();
    let mut engine = engine_for_test(
        Vec::new(),
        vec![fixture.source(["C_SignInit", "C_Sign"]), rival],
        pins,
    );
    let before = engine.plan().clone();
    let prepared = prepare_attested_subset(&mut engine, &[path]);
    assert!(
        prepared.subset.is_none(),
        "attested selection cannot erase a rival or claim a complete affecting set"
    );
    assert_eq!(prepared.refusals, vec![SemanticRefusal::IncompleteProvider]);
    assert_eq!(engine.plan(), &before);
    assert_eq!(before.slots.len(), 2);
    assert_eq!(before.modules.len(), 2);
    assert!(before.slots.iter().all(|slot| slot.module_ids.len() == 2));
}

#[test]
fn native_semantic_provider_pin_must_equal_watched_pin() {
    let fixture = ProviderFixture::new();
    let domain = crate::attach::capture::NativeDomainId::mint();
    let subset = fixture.subset();
    let (retained, sides) = fixture.inputs(&subset);
    assert!(
        seal_attached_subset_with(
            subset,
            domain,
            CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &retained,
            &sides,
            |id| fixture.watched(id)
        )
        .is_ok()
    );
    let dependency = ProviderFixture::with_dependency();
    let subset = dependency.subset();
    let (retained, sides) = dependency.inputs(&subset);
    assert!(
        seal_attached_subset_with(
            subset,
            domain,
            CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &retained,
            &sides,
            |id| dependency.watched(id)
        )
        .is_err(),
        "a provider's table entry in a dependency cannot prove its own load instance"
    );
    // Byte-identical ELF and reused capture-local ID are not the held provider.
    let other = ProviderFixture::new();
    assert_eq!(
        fixture.pins.pinned().next().unwrap().id,
        other.pins.pinned().next().unwrap().id
    );
    assert_eq!(
        fixture.manifest.objects[0].identity,
        other.manifest.objects[0].identity
    );
    let subset = fixture.subset();
    let (retained, sides) = fixture.inputs(&subset);
    assert!(
        seal_attached_subset_with(
            subset,
            domain,
            CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &retained,
            &sides,
            |id| other.watched(id)
        )
        .is_err(),
        "equal bytes/different inode and equal local ID cannot supply provider identity"
    );
    let subset = fixture.subset();
    let (retained, sides) = fixture.inputs(&subset);
    std::fs::OpenOptions::new()
        .write(true)
        .open(&fixture.manifest.module_path)
        .unwrap()
        .set_len(1)
        .unwrap();
    assert!(
        seal_attached_subset_with(
            subset,
            domain,
            CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &retained,
            &sides,
            |id| fixture.watched(id)
        )
        .is_err(),
        "stale held pin"
    );
}

// ---- H3 Task 3: retained-custody caller bindings ----

use crate::attach::Scope;
use crate::attach::capture::{
    CaptureHealth, CapturePhase, CookieQuery, DiscoveryBatch, DomainCookie, ExecCoverage,
    ExtendReceipt, NativeDomainId, ScopeCustody, WitnessBatch, WitnessRow,
};
use crate::discovery::caller_registry::{
    AdmissionState, CallerId, ImageAuthority, MappingState, ModuleInfo, ModuleKey, OsProcessSource,
    RegistryLimits,
};
use crate::discovery::engine::inventory_coordinator::InventoryCoordinator;
use crate::discovery::engine::inventory_coordinator::NativeBatch;
use crate::discovery::engine::inventory_coordinator::semantics::SemanticBindingRefusal;
use crate::discovery::hooks::HookRegistry;
use crate::discovery::instances::{MAX_INSTANCES, MAX_PENDING};
use crate::discovery::inventory_attach_set::{AttachObjectId, EndpointId};
use crate::discovery::native_binding::{BoundImage, NativeIdentity, UnboundReason};
use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
use crate::process::PidPin;
use p11scope_ebpf_common::ImageIdentity;
use std::collections::HashMap;

/// Scripted cookie answers keyed by pid: the query travels through the
/// retained pin, the answer is programmed per domain. Queries are logged
/// so tests prove which domain's evidence actually decided.
#[derive(Default)]
struct ScriptedPidIdentity {
    answers: HashMap<(u32, NativeDomainId), CookieQuery>,
    queries: Vec<(u32, NativeDomainId)>,
}

impl NativeIdentity<PidPin> for ScriptedPidIdentity {
    fn owner_image(&mut self, _pid: u32) -> Option<BoundImage> {
        None
    }

    fn query_cookie(&mut self, domain: NativeDomainId, pin: &PidPin) -> CookieQuery {
        self.queries.push((pin.pid(), domain));
        self.answers
            .get(&(pin.pid(), domain))
            .cloned()
            .unwrap_or(CookieQuery::NoCookie)
    }
}

std::thread_local! {
    static SIGHT_NS: std::cell::Cell<u64> = const { std::cell::Cell::new(1_005) };
}

fn sight_clock() -> Option<u64> {
    SIGHT_NS.with(|clock| Some(clock.get()))
}

fn set_sight(ns: u64) {
    SIGHT_NS.with(|clock| clock.set(ns));
}

struct BindingScene {
    coordinator: InventoryCoordinator<OsProcessSource>,
    identity: ScriptedPidIdentity,
    detailed: NativeDomainId,
    inventory: NativeDomainId,
    foreign: NativeDomainId,
    module: ModuleKey,
}

fn stage_witness_read(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    identity: &mut ScriptedPidIdentity,
    domain: NativeDomainId,
    rows: Vec<WitnessRow>,
    at_ns: u64,
) {
    let batch = WitnessBatch {
        domain,
        phase: CapturePhase::Active,
        rows,
        integrity: Vec::new(),
        integrity_total: 0,
        visited: 0,
        sweep_completed: true,
        sweeps_completed: 1,
        row_bound_reached: false,
        deadline_reached: false,
        read_failures: Vec::new(),
        unrecorded_rows: 0,
        sweep_gaps: false,
        counts: Vec::new(),
        refresh_sweep_completed: true,
        refresh_sweep_gaps: false,
        refresh_deadline_reached: false,
        refresh_sweeps_completed: 1,
        seen_rows: 0,
        pair_limit: 65_536,
        health: CaptureHealth {
            discovery_counters: Some([0; 5]),
            ..CaptureHealth::default()
        },
        health_regression: None,
        health_unproven: None,
        health_baseline_ns: 0,
        health_read_ns: at_ns,
        rows_anchor_ns: at_ns + 1,
        rows_read_ns: at_ns + 1,
        counts_read_ns: at_ns + 1,
        changed_objects: Vec::new(),
        custody: ScopeCustody::System,
        custody_proven_ns: None,
        lifecycle_proven_ns: u64::MAX,
        lifecycle_loss: None,
        unsettled: false,
    };
    coordinator.stage_native(NativeBatch::Witness(Box::new(batch)), identity, at_ns + 2);
}

fn stage_lifecycle_drain(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    identity: &mut ScriptedPidIdentity,
    domain: NativeDomainId,
    at_ns: u64,
) {
    let batch = DiscoveryBatch::scripted(domain, Vec::new(), at_ns);
    coordinator.stage_native(NativeBatch::Lifecycle(batch), identity, at_ns + 1);
}

impl BindingScene {
    fn new() -> Self {
        let mut coordinator = InventoryCoordinator::new(
            Scope::Pid(std::process::id()),
            HookRegistry::builtin(),
            Vec::new(),
            vec![],
            OsProcessSource,
            RegistryLimits::default_limits(),
        )
        .unwrap();
        let detailed = NativeDomainId::mint();
        let inventory = NativeDomainId::mint();
        let foreign = NativeDomainId::mint();
        for domain in [detailed, inventory, foreign] {
            coordinator.note_extend_receipt(
                &ExtendReceipt {
                    activated_roots: true,
                    exec_coverage: Some(ExecCoverage::scripted(domain, 0)),
                    ..ExtendReceipt::default()
                },
                crate::discovery::engine::inventory_coordinator::ReceiptKind::Pass,
            );
        }
        coordinator.set_semantic_binding_clock(sight_clock);
        Self {
            coordinator,
            identity: ScriptedPidIdentity::default(),
            detailed,
            inventory,
            foreign,
            // Mapping-key consistency is what matters here, not the
            // filesystem: nonzero so the key is identifiable.
            module: ModuleKey::physical(7, 7, 777, None, "/task3/provider.so"),
        }
    }

    fn admit(&mut self, pid: u32, at_ns: u64) -> CallerId {
        self.coordinator
            .adapter_mut()
            .admit(pid, ImageAuthority::ScanPinned, at_ns)
            .unwrap()
    }

    fn map(&mut self, caller: CallerId, pid: u32, at_ns: u64) {
        let info = ModuleInfo {
            path: "/task3/provider.so".into(),
            key: self.module.clone(),
            double_loaded: false,
            build_id: None,
            identity_source: Some("task3".into()),
            admission: AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(1),
            admission_reasons: Vec::new(),
        };
        self.coordinator
            .registry_mut()
            .note_mapping(caller, pid, info, at_ns);
        self.coordinator.commit_batch(false).unwrap();
    }

    fn answer(&mut self, pid: u32, domain: NativeDomainId, ticket: u64) {
        self.identity.answers.insert(
            (pid, domain),
            CookieQuery::Cookie(DomainCookie::scripted(domain, ticket)),
        );
    }

    fn witness_read(&mut self, domain: NativeDomainId, rows: Vec<WitnessRow>, at_ns: u64) {
        let Self {
            coordinator,
            identity,
            ..
        } = self;
        stage_witness_read(coordinator, identity, domain, rows, at_ns);
    }

    fn drain(&mut self, domain: NativeDomainId, at_ns: u64) {
        let Self {
            coordinator,
            identity,
            ..
        } = self;
        stage_lifecycle_drain(coordinator, identity, domain, at_ns);
    }

    /// Rows, then both horizons, then publish: decided by return.
    fn bind_image(&mut self, domain: NativeDomainId, rows: Vec<(u64, u64, u32, u64)>, at_ns: u64) {
        let rows = rows
            .into_iter()
            .map(|(ticket, exec, tgid, t0)| {
                WitnessRow::scripted(
                    domain,
                    ticket,
                    exec,
                    AttachObjectId::scripted(0),
                    EndpointId(0),
                    tgid,
                    t0,
                )
            })
            .collect();
        self.witness_read(domain, rows, at_ns);
        self.drain(domain, at_ns + 10);
        self.witness_read(domain, Vec::new(), at_ns + 20);
        self.coordinator.commit_batch(false).unwrap();
    }

    fn bind(
        &mut self,
        caller: CallerId,
        module: &ModuleKey,
        domain: NativeDomainId,
        image: ImageIdentity,
    ) -> Result<(), SemanticBindingRefusal> {
        let Self {
            coordinator,
            identity,
            ..
        } = self;
        coordinator.bind_semantic_caller(caller, module.clone(), domain, image, identity)
    }

    fn detailed_queries(&self) -> usize {
        self.identity
            .queries
            .iter()
            .filter(|(_, domain)| *domain == self.detailed)
            .count()
    }
}

#[test]
fn native_semantic_domain_binding_uses_retained_custody() {
    assert_eq!(MAX_PENDING, 1_024, "one tick serves at most 1,024 targets");
    assert_eq!(
        MAX_INSTANCES, 4_096,
        "the default binding cap holds 4,096 callers"
    );
    set_sight(1_005);
    let mut scene = BindingScene::new();
    let pid = std::process::id();
    let module = scene.module.clone();
    let (detailed, inventory, foreign) = (scene.detailed, scene.inventory, scene.foreign);
    let caller = scene.admit(pid, 50);
    scene.map(caller, pid, 60);
    let mid = scene.coordinator.registry().module_id_for(&module).unwrap();
    assert_eq!(
        scene
            .coordinator
            .registry()
            .edge(caller, mid)
            .unwrap()
            .mapping,
        MappingState::Mapped,
        "complete mapping transaction first"
    );
    let image = ImageIdentity {
        task_cookie: 7,
        exec_id: 1,
    };

    // Equal numeric cookies in the Inventory producer never bridge: the
    // Detailed binding refuses with no Detailed image bound and no query.
    scene.answer(pid, inventory, 7);
    scene.bind_image(inventory, vec![(7, 1, pid, 100)], 1_000);
    assert_eq!(
        scene.bind(caller, &module, detailed, image),
        Err(SemanticBindingRefusal::ImageUnproven(
            UnboundReason::ExecAmbiguous
        )),
        "Inventory-bound cookie 7 cannot satisfy a Detailed binding"
    );
    assert_eq!(
        scene.detailed_queries(),
        0,
        "no Detailed evidence was even consulted"
    );

    // An undecided Detailed row is not proof either: pending rows wait.
    scene.answer(pid, detailed, 7);
    let row = WitnessRow::scripted(
        detailed,
        7,
        1,
        AttachObjectId::scripted(0),
        EndpointId(0),
        pid,
        100,
    );
    scene.witness_read(detailed, vec![row], 2_000);
    assert_eq!(
        scene.bind(caller, &module, detailed, image),
        Err(SemanticBindingRefusal::ImageUnproven(
            UnboundReason::ExecAmbiguous
        )),
        "pending Detailed rows are not a bound image"
    );

    // A foreign producer binding the same numeric cookie changes nothing.
    scene.answer(pid, foreign, 7);
    scene.bind_image(foreign, vec![(7, 1, pid, 100)], 3_000);
    assert_eq!(
        scene.bind(caller, &module, detailed, image),
        Err(SemanticBindingRefusal::ImageUnproven(
            UnboundReason::ExecAmbiguous
        )),
        "foreign-bound cookie 7 cannot satisfy a Detailed binding"
    );

    // The Detailed domain's own decided image binds the correct caller.
    scene.drain(detailed, 2_010);
    scene.witness_read(detailed, Vec::new(), 2_020);
    scene.coordinator.commit_batch(false).unwrap();
    let before = scene.detailed_queries();
    assert_eq!(scene.bind(caller, &module, detailed, image), Ok(()));
    assert_eq!(
        scene.detailed_queries() - before,
        2,
        "sight, mapping read, re-sight: the mapping is bracketed by two fresh queries"
    );
    let bound = scene
        .coordinator
        .semantic_bindings()
        .get(caller)
        .expect("accepted binding is retained");
    assert_eq!(bound.caller(), caller);
    assert_eq!(bound.reference_single_provider_module(), &module);
    assert_eq!(bound.domain(), detailed);
    assert_eq!(bound.image(), image);

    // Re-proving reuses the one stable Arc: no second duplication.
    let stable = bound.pin();
    let before = scene.detailed_queries();
    assert_eq!(scene.bind(caller, &module, detailed, image), Ok(()));
    assert_eq!(
        scene.detailed_queries() - before,
        2,
        "reuse still requires fresh same-custody evidence"
    );
    assert!(
        Arc::ptr_eq(
            &stable,
            &scene
                .coordinator
                .semantic_bindings()
                .get(caller)
                .unwrap()
                .pin()
        ),
        "one stable Arc per accepted caller"
    );

    // A wrong physical target refuses: a fresh caller without a complete
    // mapping cannot bind at all, while the established binding wins over
    // a contradictory second module rather than misattributing its calls.
    let unmapped_child = OwnedStoppedChild::new();
    let unmapped = scene.admit(unmapped_child.id(), 70);
    scene.answer(unmapped_child.id(), detailed, 31);
    scene.bind_image(detailed, vec![(31, 1, unmapped_child.id(), 80)], 900);
    // Sight between admission and horizons so the mapping check decides.
    set_sight(905);
    assert_eq!(
        scene.bind(
            unmapped,
            &module,
            detailed,
            ImageIdentity {
                task_cookie: 31,
                exec_id: 1
            }
        ),
        Err(SemanticBindingRefusal::MappingIncomplete)
    );
    assert_eq!(
        scene.bind(
            unmapped,
            &ModuleKey::Unidentified {
                path: "/task3/unknown.so".into()
            },
            detailed,
            ImageIdentity {
                task_cookie: 31,
                exec_id: 1
            }
        ),
        Err(SemanticBindingRefusal::MappingIncomplete)
    );
    set_sight(1_005);
    let other = ModuleKey::physical(7, 7, 778, None, "/task3/other.so");
    assert_eq!(
        scene.bind(caller, &other, detailed, image),
        Err(SemanticBindingRefusal::ModuleConflict)
    );
    assert_eq!(
        scene.bind(
            caller,
            &ModuleKey::Unidentified {
                path: "/task3/unknown.so".into()
            },
            detailed,
            image
        ),
        Err(SemanticBindingRefusal::ModuleConflict)
    );

    // Uncertainty refuses until the remap completes; the Arc survives.
    scene
        .coordinator
        .registry_mut()
        .note_member_unscanned(caller);
    scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        scene.bind(caller, &module, detailed, image),
        Err(SemanticBindingRefusal::MappingIncomplete)
    );
    scene.map(caller, pid, 4_000);
    assert_eq!(scene.bind(caller, &module, detailed, image), Ok(()));
    assert!(
        Arc::ptr_eq(
            &stable,
            &scene
                .coordinator
                .semantic_bindings()
                .get(caller)
                .unwrap()
                .pin()
        ),
        "remap recovery keeps the stable Arc"
    );

    // A stale caller refuses: the pid no longer names its incarnation, so
    // a reused pid number can never inherit the binding.
    let child = OwnedStoppedChild::new();
    let retired = scene.admit(child.id(), 200);
    scene.map(retired, child.id(), 210);
    scene.answer(child.id(), detailed, 21);
    scene.bind_image(detailed, vec![(21, 1, child.id(), 300)], 3_000);
    assert_eq!(
        scene.bind(
            retired,
            &module,
            detailed,
            ImageIdentity {
                task_cookie: 21,
                exec_id: 1
            }
        ),
        Ok(())
    );
    drop(child);
    scene.coordinator.adapter_mut().reconcile(
        &std::collections::BTreeSet::new(),
        &mut |_| ImageAuthority::ScanPinned,
        4_000,
    );
    scene.coordinator.commit_batch(false).unwrap();
    assert!(
        scene.coordinator.adapter().record(retired).unwrap().retired,
        "the reaped child retires"
    );
    assert_eq!(
        scene.bind(
            retired,
            &module,
            detailed,
            ImageIdentity {
                task_cookie: 21,
                exec_id: 1
            }
        ),
        Err(SemanticBindingRefusal::NoLiveCaller)
    );

    // A new exec ends the old incarnation: the old caller refuses, the
    // successor binds only its own fresh image with a distinct Arc.
    scene.bind_image(detailed, vec![(7, 2, pid, 400)], 5_000);
    assert!(
        scene.coordinator.adapter().record(caller).unwrap().retired,
        "the later exec sequence retires the old incarnation"
    );
    let successor = scene.coordinator.adapter().live_id(pid).unwrap();
    assert_ne!(successor, caller);
    assert_eq!(
        scene.bind(caller, &module, detailed, image),
        Err(SemanticBindingRefusal::NoLiveCaller)
    );
    let image2 = ImageIdentity {
        task_cookie: 7,
        exec_id: 2,
    };
    scene.bind_image(detailed, vec![(7, 2, pid, 6_100)], 6_000);
    scene.map(successor, pid, 6_100);
    // The sighting must postdate the successor's admission but predate
    // its horizons, exactly like a production re-poll.
    set_sight(5_500);
    assert_eq!(scene.bind(successor, &module, detailed, image2), Ok(()));
    assert!(
        !Arc::ptr_eq(
            &stable,
            &scene
                .coordinator
                .semantic_bindings()
                .get(successor)
                .unwrap()
                .pin()
        ),
        "the successor incarnation holds distinct custody"
    );
    assert_eq!(
        scene.bind(successor, &module, detailed, image),
        Err(SemanticBindingRefusal::ImageUnproven(
            UnboundReason::ExecAmbiguous
        )),
        "a contradictory image cannot attach to the successor"
    );

    // The persistent cursor rotates fairly: five siblings plus the three
    // retained slots take turns, never a fixed prefix.
    let mut children = Vec::new();
    let mut siblings = Vec::new();
    for index in 0u64..5 {
        let child = OwnedStoppedChild::new();
        let sibling = scene.admit(child.id(), 7_000 + index);
        scene.map(sibling, child.id(), 7_100 + index);
        scene.answer(child.id(), detailed, 100 + index);
        children.push(child);
        siblings.push(sibling);
    }
    let rows = siblings
        .iter()
        .enumerate()
        .map(|(index, sibling)| {
            let pid = scene.coordinator.adapter().record(*sibling).unwrap().pid;
            (100 + index as u64, 1, pid, 7_200 + index as u64)
        })
        .collect();
    scene.bind_image(detailed, rows, 7_300);
    set_sight(7_100);
    for (index, sibling) in siblings.iter().enumerate() {
        assert_eq!(
            scene.bind(
                *sibling,
                &module,
                detailed,
                ImageIdentity {
                    task_cookie: 100 + index as u64,
                    exec_id: 1
                }
            ),
            Ok(())
        );
    }
    assert_eq!(scene.coordinator.semantic_bindings().len(), 8);
    let first: Vec<CallerId> = scene
        .coordinator
        .semantic_bindings_mut()
        .windowed(2)
        .iter()
        .map(|binding| binding.caller())
        .collect();
    let second: Vec<CallerId> = scene
        .coordinator
        .semantic_bindings_mut()
        .windowed(2)
        .iter()
        .map(|binding| binding.caller())
        .collect();
    let third: Vec<CallerId> = scene
        .coordinator
        .semantic_bindings_mut()
        .windowed(2)
        .iter()
        .map(|binding| binding.caller())
        .collect();
    assert_eq!(first, vec![caller, retired]);
    assert_eq!(third.len(), 2);
    assert_ne!(first, second, "the cursor advances past the first window");
    assert_ne!(second, third, "every window serves a fresh slice");
    for sibling in siblings.iter().copied() {
        assert!(
            scene.coordinator.semantic_bindings().get(sibling).is_some(),
            "rotation keeps the caller index exact"
        );
    }
    assert_eq!(
        scene
            .coordinator
            .semantic_bindings_mut()
            .bindings_for_tick()
            .len(),
        8,
        "one tick serves every accepted binding under the cap"
    );

    // The binding capacity refuses visibly without disturbing siblings.
    scene.coordinator.semantic_bindings_mut().reference_limit(8);
    let child = OwnedStoppedChild::new();
    let extra = scene.admit(child.id(), 8_000);
    scene.map(extra, child.id(), 8_100);
    scene.answer(child.id(), detailed, 200);
    scene.bind_image(detailed, vec![(200, 1, child.id(), 8_200)], 8_300);
    set_sight(8_100);
    assert_eq!(
        scene.bind(
            extra,
            &module,
            detailed,
            ImageIdentity {
                task_cookie: 200,
                exec_id: 1
            }
        ),
        Err(SemanticBindingRefusal::Capacity)
    );
    assert_eq!(scene.coordinator.semantic_bindings().len(), 8);
    children.push(child);

    // Refusal codes render for the audited path; pin every variant.
    let codes = [
        (SemanticBindingRefusal::NoLiveCaller, "no_live_caller"),
        (
            SemanticBindingRefusal::MappingIncomplete,
            "mapping_incomplete",
        ),
        (SemanticBindingRefusal::DomainConflict, "domain_conflict"),
        (SemanticBindingRefusal::ModuleConflict, "module_conflict"),
        (
            SemanticBindingRefusal::ImageUnproven(UnboundReason::ExecAmbiguous),
            UnboundReason::ExecAmbiguous.code(),
        ),
        (SemanticBindingRefusal::Capacity, "capacity"),
    ];
    for (refusal, code) in codes {
        assert_eq!(refusal.code(), code);
    }

    // Stale custody never refreshes on an old answer: flipping the
    // Detailed cookie refuses until the true proof returns, and the
    // recovered binding keeps its original Arc.
    let sibling = siblings[0];
    let sibling_pid = scene.coordinator.adapter().record(sibling).unwrap().pid;
    let sibling_stable = scene
        .coordinator
        .semantic_bindings()
        .get(sibling)
        .unwrap()
        .pin();
    set_sight(7_100);
    scene.answer(sibling_pid, detailed, 555);
    assert_eq!(
        scene.bind(
            sibling,
            &module,
            detailed,
            ImageIdentity {
                task_cookie: 100,
                exec_id: 1
            }
        ),
        Err(SemanticBindingRefusal::ImageUnproven(
            UnboundReason::CookieMismatch
        ))
    );
    scene.answer(sibling_pid, detailed, 100);
    assert_eq!(
        scene.bind(
            sibling,
            &module,
            detailed,
            ImageIdentity {
                task_cookie: 100,
                exec_id: 1
            }
        ),
        Ok(())
    );
    assert!(
        Arc::ptr_eq(
            &sibling_stable,
            &scene
                .coordinator
                .semantic_bindings()
                .get(sibling)
                .unwrap()
                .pin()
        ),
        "refresh reuses the stable Arc"
    );
}

// ---- H3 Task 3: bounded pending ownership and lane shells ----

use crate::attach::BackendSelection;
use crate::inventory_semantics::{AttestedSemanticLane, LaneNegative, SemanticBatch};
use crate::semantic_capture::TickReport;

fn gap_subjects(scene: &BindingScene) -> Vec<String> {
    scene
        .coordinator
        .registry()
        .gaps()
        .iter()
        .map(|gap| gap.subject.clone())
        .collect()
}

#[test]
fn native_semantic_pending_batch_bounds_and_refuses() {
    set_sight(1_005);
    let mut scene = BindingScene::new();
    let pid = std::process::id();
    let caller = scene.admit(pid, 50);
    scene.map(caller, pid, 60);
    let mid = scene
        .coordinator
        .registry()
        .module_id_for(&scene.module.clone())
        .unwrap();

    // An empty commit without a lane is a no-op: no gaps, no disturbance.
    scene.coordinator.commit_batch(false).unwrap();
    assert!(gap_subjects(&scene).is_empty());

    // One staged quantum without a lane cannot validate: it is refused
    // loudly through the audited path, never silently kept or published.
    let batch = SemanticBatch::scripted(scene.detailed, Vec::new(), 100);
    {
        let scene_ref = &mut scene;
        scene_ref.coordinator.stage_native(
            NativeBatch::Semantic(batch),
            &mut scene_ref.identity,
            200,
        );
    }
    scene.coordinator.commit_batch(false).unwrap();
    assert!(
        gap_subjects(&scene)
            .iter()
            .any(|subject| subject == "semantic batch dropped without lane authority"),
        "unvalidated batches refuse loudly, got {:?}",
        gap_subjects(&scene)
    );

    // A second quantum while one is still unpublished refuses at staging.
    let first = SemanticBatch::scripted(scene.detailed, Vec::new(), 300);
    let second = SemanticBatch::scripted(scene.detailed, Vec::new(), 400);
    {
        let scene_ref = &mut scene;
        scene_ref.coordinator.stage_native(
            NativeBatch::Semantic(first),
            &mut scene_ref.identity,
            500,
        );
        scene_ref.coordinator.stage_native(
            NativeBatch::Semantic(second),
            &mut scene_ref.identity,
            600,
        );
    }
    scene.coordinator.commit_batch(false).unwrap();
    let subjects = gap_subjects(&scene);
    assert!(
        subjects
            .iter()
            .any(|subject| subject == "semantic collection backpressure"),
        "backpressured collections refuse at staging, got {subjects:?}"
    );

    // Broad Inventory is preserved through every refusal.
    assert_eq!(
        scene
            .coordinator
            .registry()
            .edge(caller, mid)
            .unwrap()
            .mapping,
        MappingState::Mapped
    );
    // `commit_batch_with_semantics` with `None` delegates identically.
    let batch = SemanticBatch::scripted(scene.detailed, Vec::new(), 700);
    {
        let scene_ref = &mut scene;
        scene_ref.coordinator.stage_native(
            NativeBatch::Semantic(batch),
            &mut scene_ref.identity,
            800,
        );
    }
    // `commit_batch_with_semantics` with `None` delegates identically:
    // identical gaps coalesce with a repeat count.
    let dropped = |scene: &BindingScene| {
        let index = gap_subjects(scene)
            .iter()
            .position(|subject| subject == "semantic batch dropped without lane authority")
            .unwrap();
        scene.coordinator.registry().gap_repeats()[index]
    };
    let before = dropped(&scene);
    scene
        .coordinator
        .commit_batch_with_semantics(false, None)
        .unwrap();
    assert_eq!(dropped(&scene), before + 1);
}

#[test]
fn native_semantic_lane_shell_documents_task5_wiring() {
    let fixture = ProviderFixture::new();
    let subset = fixture.subset();
    let mut lane = AttestedSemanticLane::start(
        subset,
        &Scope::Pid(std::process::id()),
        BackendSelection::Auto,
    )
    .expect("an attested subset starts the shell lane");
    assert_eq!(lane.subset().plan().slots.len(), 2);
    assert!(
        matches!(lane.tick(&[]), Err(SemanticRefusal::Unavailable)),
        "Task 5 owns H0 driving; the shell never invents calls"
    );
    // The shell consumes cuts and serves scripted barriers in tests;
    // production runs the H0 atomic fault cut here instead.
    let cut = lane.apply_physical_gaps(Vec::new()).unwrap();
    assert!(cut.into_parts().2.is_empty());
    assert!(lane.recorded_gaps().is_empty());
    lane.script_cut_barrier(41);
    let cut = lane.apply_physical_gaps(Vec::new()).unwrap();
    assert_eq!(
        cut.into_parts().2,
        vec![LaneNegative::CutBarrier { ordinal: 41 }]
    );
    lane.fail_cut_once();
    assert!(
        matches!(
            lane.apply_physical_gaps(Vec::new()),
            Err(SemanticRefusal::Unavailable)
        ),
        "a failed cut refuses"
    );
    assert!(
        matches!(
            SemanticBatch::from_tick_report(
                lane.domain(),
                TickReport::default(),
                vec![LaneNegative::CutBarrier { ordinal: 1 }; 65],
                0,
            ),
            Err(SemanticRefusal::Unavailable)
        ),
        "lane negatives stay bounded"
    );
}

// ---- H3 Task 3: evidence-adapter conversion ----

use crate::discovery::caller_registry::instance_input::{
    self as instance, AdmittedInstanceCall, CallEvidence, CallStanding, ConversionRefusal,
    InstanceLifecycle, InstanceReason, admit_call_from_evidence, admit_registration_from_coverage,
    finalize_invalidation, tail_loss_from_negative,
};
use crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding;
use crate::discovery::instances::{
    CallFacts, EntryIp, EpochReading, InstanceId, InstanceRouter, MapRange, Route, RouterLimits,
    StableObservation,
};
use crate::inventory_semantics::{LaneCollectionRefusal, LaneCoverage};
use crate::semantic_capture::{Endpoint, InvalidationScope};
use p11scope_ebpf_common::capture;
use p11scope_ebpf_common::{Event, InstanceStamp, instance::STAMP_VALID};

fn refusal<T>(result: Result<T, ConversionRefusal>) -> Result<(), ConversionRefusal> {
    result.map(|_| ())
}

fn real_router_ids(domain: NativeDomainId, count: usize) -> Vec<InstanceId> {
    let mut router = InstanceRouter::new(domain, RouterLimits::default());
    let ranges = (0..count)
        .map(|n| {
            let base = 0x7000_0000 + n as u64 * 0x10000;
            MapRange::new(base, base + 0x3000, 0, true)
        })
        .collect();
    router.observe_legacy(StableObservation {
        file_slot: 0,
        reading: EpochReading {
            cookie: 71,
            local: 1,
            global: 0,
            fault: 0,
            record_flags: 0,
            sticky: 0,
        },
        ranges,
        fence: 0,
    });
    (0..count)
        .map(|n| {
            let stamp = InstanceStamp {
                epoch: 1,
                file_slot_plus1: 1,
                flags: STAMP_VALID,
                ..InstanceStamp::default()
            };
            match router.route(CallFacts {
                token: n as u64 + 1,
                domain,
                image: ImageIdentity {
                    task_cookie: 71,
                    exec_id: 0,
                },
                entry: stamp,
                ret: stamp,
                ip: EntryIp::new(0x7000_0000 + n as u64 * 0x10000 + 0x1000),
                attached_offset: Some(0x1000),
            }) {
                Route::Joined(id) => id,
                other => panic!("fixture must route a real instance: {other:?}"),
            }
        })
        .collect()
}

struct ConversionScene {
    scene: BindingScene,
    // Live TempDir guard: the lane's attested subset pins files under
    // it, so the fixture must outlive the scene.
    #[allow(dead_code)]
    fixture: ProviderFixture,
    lane: AttestedSemanticLane,
    caller: CallerId,
    image: ImageIdentity,
    init_slot: u32,
    sign_slot: u32,
    ids: Vec<InstanceId>,
}

impl ConversionScene {
    fn new() -> Self {
        set_sight(1_005);
        let mut scene = BindingScene::new();
        let pid = std::process::id();
        let fixture = ProviderFixture::new();
        scene.module = fixture.module_key();
        let caller = scene.admit(pid, 50);
        scene.map(caller, pid, 60);
        let image = ImageIdentity {
            task_cookie: 7,
            exec_id: 1,
        };
        // The lane starts first: bindings, coverages and batches all
        // carry the lane's own domain.
        let lane =
            AttestedSemanticLane::start(fixture.subset(), &Scope::Pid(pid), BackendSelection::Auto)
                .expect("shell lane starts");
        let detailed = lane.domain();
        scene.coordinator.note_extend_receipt(
            &ExtendReceipt {
                activated_roots: true,
                exec_coverage: Some(ExecCoverage::scripted(detailed, 0)),
                ..ExtendReceipt::default()
            },
            crate::discovery::engine::inventory_coordinator::ReceiptKind::Pass,
        );
        scene.answer(pid, detailed, 7);
        scene.bind_image(detailed, vec![(7, 1, pid, 100)], 1_000);
        let module = scene.module.clone();
        assert_eq!(scene.bind(caller, &module, detailed, image), Ok(()));
        let mut init_slot = None;
        let mut sign_slot = None;
        for slot in &lane.subset().plan().slots {
            if slot.names.len() == 1 && slot.names[0] == "C_SignInit" {
                init_slot = Some(slot.index);
            }
            if slot.names.len() == 1 && slot.names[0] == "C_Sign" {
                sign_slot = Some(slot.index);
            }
        }
        Self {
            scene,
            fixture,
            lane,
            caller,
            image,
            init_slot: init_slot.expect("attested C_SignInit slot"),
            sign_slot: sign_slot.expect("attested C_Sign slot"),
            ids: real_router_ids(detailed, 10),
        }
    }

    fn detailed(&self) -> NativeDomainId {
        self.lane.domain()
    }

    fn binding(&self) -> &SemanticCallerBinding {
        self.scene
            .coordinator
            .semantic_bindings()
            .get(self.caller)
            .unwrap()
    }

    fn endpoint(&self, slot_index: u32) -> Endpoint {
        let slot = self
            .lane
            .subset()
            .plan()
            .slots
            .iter()
            .find(|slot| slot.index == slot_index)
            .unwrap();
        Endpoint {
            object: slot.object,
            file_slot: 0,
            offset: slot.file_offset,
        }
    }

    fn coverage(&self, ids: Vec<InstanceId>) -> LaneCoverage {
        LaneCoverage::scripted(
            self.detailed(),
            self.image,
            self.endpoint(self.init_slot),
            ids,
        )
    }

    fn event(
        &self,
        slot_index: u32,
        session: u64,
        mechanism: u64,
        capture: u32,
        ts_ns: u64,
    ) -> Event {
        Event {
            slot: slot_index,
            session,
            mechanism,
            capture,
            rv: 0,
            ts_ns,
            ..Default::default()
        }
    }

    fn init_event(&self, ts_ns: u64) -> Event {
        self.event(
            self.init_slot,
            7,
            0x000d,
            capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL,
            ts_ns,
        )
    }

    fn sign_event(&self, ts_ns: u64) -> Event {
        self.event(
            self.sign_slot,
            7,
            0,
            capture::MECHANISM_NONE | capture::OUTPUT_NON_NULL,
            ts_ns,
        )
    }

    fn evidence(
        &self,
        token: u64,
        router: InstanceId,
        slot_index: u32,
        event: Event,
    ) -> CallEvidence {
        CallEvidence::scripted(
            self.detailed(),
            self.image,
            token,
            router,
            Some(self.endpoint(slot_index)),
            event,
        )
    }

    fn register(
        &mut self,
        coverage: &LaneCoverage,
        router: InstanceId,
        observed_ns: u64,
        boundary: Option<u64>,
    ) {
        let input = {
            let binding = self.binding();
            admit_registration_from_coverage(
                coverage,
                binding,
                self.lane.subset(),
                router,
                observed_ns,
                boundary,
            )
            .expect("scripted coverage registers")
        };
        self.scene.coordinator.registry_mut().note_instance(input);
    }

    fn convert(
        &self,
        evidence: CallEvidence,
        standing: CallStanding<'_>,
        barrier: Option<u64>,
    ) -> AdmittedInstanceCall {
        admit_call_from_evidence(
            evidence,
            self.binding(),
            self.lane.subset(),
            standing,
            barrier,
        )
        .expect("scripted evidence converts")
    }

    fn feed(&mut self, evidence: CallEvidence, standing: CallStanding<'_>, barrier: Option<u64>) {
        let input = {
            let binding = self.binding();
            admit_call_from_evidence(evidence, binding, self.lane.subset(), standing, barrier)
                .expect("scripted evidence converts")
        };
        self.scene
            .coordinator
            .registry_mut()
            .observe_instance_semantic(input);
    }

    fn commit(&mut self) {
        self.scene.coordinator.commit_batch(false).unwrap();
    }

    fn commit_with_lane(&mut self) {
        let Self { scene, lane, .. } = self;
        scene
            .coordinator
            .commit_batch_with_semantics(false, Some(lane))
            .unwrap();
    }

    fn edge_rows(&self) -> Vec<(Option<u64>, u64, bool, u64, u64)> {
        self.scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .map(|row| {
                let started = row.semantics.as_ref().map(|s| s.started()).unwrap_or(0);
                let completed = row.semantics.as_ref().map(|s| s.completed()).unwrap_or(0);
                (
                    row.api_returns,
                    row.historical_only_returns,
                    row.lossy,
                    started,
                    completed,
                )
            })
            .collect()
    }

    fn edge_reasons(&self, index: usize) -> Vec<InstanceReason> {
        self.scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .nth(index)
            .expect("published edge")
            .reasons
            .iter()
            .copied()
            .collect()
    }

    fn instance_states(&self) -> Vec<InstanceLifecycle> {
        self.scene
            .coordinator
            .registry()
            .instances()
            .map(|record| record.state)
            .collect()
    }

    fn gap_pairs(&self) -> Vec<(String, String)> {
        self.scene
            .coordinator
            .registry()
            .gaps()
            .iter()
            .map(|gap| (gap.subject.clone(), gap.reason.clone()))
            .collect()
    }

    fn prove_and_mark_tail(&mut self) {
        let detailed = self.detailed();
        let image = self.image;
        let caller = self.caller;
        self.scene
            .coordinator
            .reference_prove_image(detailed, image);
        self.scene.coordinator.reference_mark_tail(caller);
    }
}

#[test]
fn native_semantic_convert_admits_registered_call() {
    let mut conv = ConversionScene::new();
    let (r0, r1, r2) = (conv.ids[0], conv.ids[1], conv.ids[2]);

    // A registered Init/Sign pair reduces to one completed operation, and
    // nothing is visible before publication.
    let coverage = conv.coverage(vec![r0]);
    conv.register(&coverage, r0, 100, None);
    assert_eq!(
        conv.scene.coordinator.registry().instances().count(),
        0,
        "staged registrations stay invisible until publish"
    );
    let init = conv.evidence(1, r0, conv.init_slot, conv.init_event(110));
    conv.feed(init, CallStanding::Current(&coverage), None);
    let sign = conv.evidence(2, r0, conv.sign_slot, conv.sign_event(120));
    conv.feed(sign, CallStanding::Current(&coverage), None);
    conv.commit();
    assert_eq!(conv.edge_rows(), vec![(Some(2), 0, false, 1, 1)]);
    assert_eq!(
        conv.scene
            .coordinator
            .registry()
            .instances()
            .next()
            .unwrap()
            .state,
        InstanceLifecycle::Observed
    );
    // No duplicate legacy reduction: the physical edge keeps no reducer.
    let mid = conv
        .scene
        .coordinator
        .registry()
        .module_id_for(&conv.scene.module.clone())
        .unwrap();
    let edge = conv
        .scene
        .coordinator
        .registry()
        .edge(conv.caller, mid)
        .unwrap();
    assert_eq!(edge.mapping, MappingState::Mapped);
    assert!(
        edge.semantics.is_none(),
        "instance calls never feed the legacy physical reducer"
    );

    // An inherited registration boundary fences without a fresh loss: the
    // calls arrive with current standing yet stay historical-only, and the
    // inherited boundary discloses loss on the new record.
    let coverage1 = conv.coverage(vec![r1]);
    conv.register(&coverage1, r1, 200, Some(4));
    let init = conv.evidence(3, r1, conv.init_slot, conv.init_event(210));
    conv.feed(init, CallStanding::Current(&coverage1), None);
    let sign = conv.evidence(4, r1, conv.sign_slot, conv.sign_event(220));
    conv.feed(sign, CallStanding::Current(&coverage1), None);
    conv.commit();
    assert_eq!(
        conv.edge_rows()[1],
        (Some(2), 2, true, 0, 0),
        "inherited boundary keeps the pair historical-only"
    );

    // A same-publication barrier converts directly to historical-only;
    // history-only reduction discloses loss on the record.
    let coverage2 = conv.coverage(vec![r2]);
    conv.register(&coverage2, r2, 300, None);
    let init = conv.evidence(5, r2, conv.init_slot, conv.init_event(310));
    conv.feed(init, CallStanding::Current(&coverage2), Some(6));
    let sign = conv.evidence(6, r2, conv.sign_slot, conv.sign_event(320));
    conv.feed(sign, CallStanding::Current(&coverage2), Some(6));
    conv.commit();
    assert_eq!(
        conv.edge_rows()[2],
        (Some(2), 2, true, 0, 0),
        "a call at or before the barrier is historical even when current"
    );

    // A late Init after the completed Final cannot restart the machine:
    // conversion admits what it cannot know, the registry's ordering
    // guard keeps it history-only and discloses the loss.
    let late = conv.evidence(1, r0, conv.init_slot, conv.init_event(410));
    conv.feed(late, CallStanding::Current(&coverage), None);
    conv.commit();
    assert_eq!(
        conv.edge_rows()[0],
        (Some(3), 1, true, 1, 1),
        "late Init counts but never restarts"
    );
}

#[test]
fn native_semantic_convert_refuses_unproven_call() {
    let conv = ConversionScene::new();
    let r0 = conv.ids[0];
    let coverage = conv.coverage(vec![r0]);
    let binding = conv.binding();
    let subset = conv.lane.subset();
    let good = conv.evidence(1, r0, conv.init_slot, conv.init_event(110));

    // Identity mismatches refuse before any descriptor work.
    let mut event = conv.init_event(110);
    let foreign_domain = NativeDomainId::mint();
    let foreign = CallEvidence::scripted(
        foreign_domain,
        conv.image,
        1,
        r0,
        Some(conv.endpoint(conv.init_slot)),
        event,
    );
    assert_eq!(
        refusal(admit_call_from_evidence(
            foreign,
            binding,
            subset,
            CallStanding::Current(&coverage),
            None
        )),
        Err(ConversionRefusal::Domain)
    );
    let rival_image = ImageIdentity {
        task_cookie: 7,
        exec_id: 99,
    };
    let rival = CallEvidence::scripted(
        conv.detailed(),
        rival_image,
        1,
        r0,
        Some(conv.endpoint(conv.init_slot)),
        event,
    );
    assert_eq!(
        refusal(admit_call_from_evidence(
            rival,
            binding,
            subset,
            CallStanding::Current(&coverage),
            None
        )),
        Err(ConversionRefusal::Custody)
    );
    let unpositioned = CallEvidence::scripted(
        conv.detailed(),
        conv.image,
        0,
        r0,
        Some(conv.endpoint(conv.init_slot)),
        event,
    );
    assert_eq!(
        refusal(admit_call_from_evidence(
            unpositioned,
            binding,
            subset,
            CallStanding::Current(&coverage),
            None
        )),
        Err(ConversionRefusal::Position)
    );

    // Endpoint and slot proofs must agree exactly.
    let no_endpoint = CallEvidence::scripted(conv.detailed(), conv.image, 1, r0, None, event);
    assert_eq!(
        refusal(admit_call_from_evidence(
            no_endpoint,
            binding,
            subset,
            CallStanding::Current(&coverage),
            None
        )),
        Err(ConversionRefusal::Slot)
    );
    event = conv.init_event(110);
    event.slot = 99;
    let unknown_slot = CallEvidence::scripted(
        conv.detailed(),
        conv.image,
        1,
        r0,
        Some(conv.endpoint(conv.init_slot)),
        event,
    );
    assert_eq!(
        refusal(admit_call_from_evidence(
            unknown_slot,
            binding,
            subset,
            CallStanding::Current(&coverage),
            None
        )),
        Err(ConversionRefusal::Slot)
    );
    let mut endpoint = conv.endpoint(conv.init_slot);
    endpoint.object = PinnedObjectId(4_242);
    let wrong_object = CallEvidence::scripted(
        conv.detailed(),
        conv.image,
        1,
        r0,
        Some(endpoint),
        conv.init_event(110),
    );
    assert_eq!(
        refusal(admit_call_from_evidence(
            wrong_object,
            binding,
            subset,
            CallStanding::Current(&coverage),
            None
        )),
        Err(ConversionRefusal::Slot)
    );
    endpoint = conv.endpoint(conv.init_slot);
    endpoint.offset += 1;
    let wrong_offset = CallEvidence::scripted(
        conv.detailed(),
        conv.image,
        1,
        r0,
        Some(endpoint),
        conv.init_event(110),
    );
    assert_eq!(
        refusal(admit_call_from_evidence(
            wrong_offset,
            binding,
            subset,
            CallStanding::Current(&coverage),
            None
        )),
        Err(ConversionRefusal::Slot)
    );

    // Coverage must name this partition: image, file and id all match.
    let wrong_image = LaneCoverage::scripted(
        conv.detailed(),
        rival_image,
        conv.endpoint(conv.init_slot),
        vec![r0],
    );
    assert_eq!(
        refusal(admit_call_from_evidence(
            conv.evidence(1, r0, conv.init_slot, conv.init_event(110)),
            binding,
            subset,
            CallStanding::Current(&wrong_image),
            None
        )),
        Err(ConversionRefusal::Coverage)
    );
    let mut wrong_file = conv.endpoint(conv.init_slot);
    wrong_file.file_slot = 9;
    let wrong_file = LaneCoverage::scripted(conv.detailed(), conv.image, wrong_file, vec![r0]);
    assert_eq!(
        refusal(admit_call_from_evidence(
            conv.evidence(1, r0, conv.init_slot, conv.init_event(110)),
            binding,
            subset,
            CallStanding::Current(&wrong_file),
            None
        )),
        Err(ConversionRefusal::Coverage)
    );
    let missing_id = conv.coverage(vec![conv.ids[1]]);
    assert_eq!(
        refusal(admit_call_from_evidence(
            good,
            binding,
            subset,
            CallStanding::Current(&missing_id),
            None
        )),
        Err(ConversionRefusal::Coverage)
    );
    assert_eq!(
        refusal(admit_registration_from_coverage(
            &coverage,
            binding,
            subset,
            conv.ids[1],
            100,
            None
        )),
        Err(ConversionRefusal::Coverage),
        "only ids the coverage carries can register"
    );
    assert_eq!(
        refusal(admit_registration_from_coverage(
            &coverage,
            binding,
            subset,
            r0,
            100,
            Some(0)
        )),
        Err(ConversionRefusal::Position)
    );

    // Historical standing converts without coverage: old facts stay
    // admissible as history with a finite reason.
    let historical = conv.evidence(1, r0, conv.init_slot, conv.init_event(110));
    assert!(
        admit_call_from_evidence(
            historical,
            binding,
            subset,
            CallStanding::Historical(InstanceReason::SemanticLoss),
            None
        )
        .is_ok()
    );

    // `prepare` admits no unauthorized slots in reachable shapes (it
    // refuses the subset instead): no endpoint, unknown slot index, and
    // object/offset mismatch all refuse above. The conversion's
    // authorized/unambiguous/count-only checks are defense-in-depth above
    // those proven Slot paths, pinned by scripted descriptor shapes in
    // `native_semantic_convert_refuses_unauthorized_descriptor_shapes`.
}

#[test]
fn native_semantic_convert_maps_invalidations_and_tail_losses() {
    // A fault-era cut ends live operations unknown while history stays.
    let mut conv = ConversionScene::new();
    let (p0, s0) = (conv.ids[0], conv.ids[2]);
    let coverage = conv.coverage(vec![p0, s0]);
    conv.register(&coverage, p0, 100, None);
    conv.register(&coverage, s0, 100, None);
    let init = conv.evidence(1, p0, conv.init_slot, conv.init_event(110));
    conv.feed(init, CallStanding::Current(&coverage), None);
    conv.commit();
    assert_eq!(conv.edge_rows()[0], (Some(1), 0, false, 1, 0));
    let (losses, retirements) = finalize_invalidation(
        &InvalidationScope::FaultEra,
        Some(5),
        conv.detailed(),
        None,
        &[],
    )
    .unwrap();
    assert!(retirements.is_empty());
    assert_eq!(losses.len(), 1);
    for loss in losses {
        conv.scene
            .coordinator
            .registry_mut()
            .note_instance_semantic_loss(loss);
    }
    conv.commit();
    let rows = conv.edge_rows();
    assert_eq!(rows[0], (Some(1), 0, true, 1, 0));
    assert!(rows[1].2, "the domain cut is deliberately wide");
    assert!(
        conv.scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .next()
            .unwrap()
            .reasons
            .contains(&InstanceReason::SemanticLoss)
    );

    // Image retirement names its scope; a missing position dominates
    // every scope into permanent domain authority refusal.
    let mut conv = ConversionScene::new();
    let p0 = conv.ids[0];
    let coverage = conv.coverage(vec![p0]);
    conv.register(&coverage, p0, 100, None);
    conv.commit();
    let (losses, retirements) = finalize_invalidation(
        &InvalidationScope::ImageRetired(conv.image),
        Some(6),
        conv.detailed(),
        None,
        &[],
    )
    .unwrap();
    assert!(retirements.is_empty());
    assert_eq!(losses.len(), 1);
    for loss in losses {
        conv.scene
            .coordinator
            .registry_mut()
            .note_instance_semantic_loss(loss);
    }
    conv.commit();
    assert!(
        conv.scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .next()
            .unwrap()
            .reasons
            .contains(&InstanceReason::ImageRetired)
    );
    let rows = conv.scene.coordinator.registry().instances().count();
    let (losses, _) = finalize_invalidation(
        &InvalidationScope::File {
            image: conv.image,
            file_slot: 0,
        },
        None,
        conv.detailed(),
        None,
        &[],
    )
    .unwrap();
    assert_eq!(losses.len(), 1);
    for loss in losses {
        conv.scene
            .coordinator
            .registry_mut()
            .note_instance_semantic_loss(loss);
    }
    conv.commit();
    let fresh = conv.coverage(vec![conv.ids[1]]);
    conv.register(&fresh, conv.ids[1], 200, None);
    conv.commit();
    assert_eq!(
        conv.scene.coordinator.registry().instances().count(),
        rows,
        "exhaustion refuses new registration"
    );
    assert!(
        conv.scene
            .coordinator
            .registry()
            .gaps()
            .iter()
            .any(|gap| gap.subject == "instance semantics refused"
                && gap.reason == "authority_exhausted"),
        "exhaustion refusal is disclosed, got {:?}",
        conv.scene.coordinator.registry().gaps()
    );
    assert_eq!(
        refusal(finalize_invalidation(
            &InvalidationScope::FaultEra,
            Some(0),
            conv.detailed(),
            None,
            &[]
        )),
        Err(ConversionRefusal::Position)
    );

    // A fresh disjoint partition retires exactly the superseded ids: the
    // sibling stays observed with no fake retirement.
    let mut conv = ConversionScene::new();
    let (p0, p1, s0, f0) = (conv.ids[0], conv.ids[1], conv.ids[2], conv.ids[3]);
    let old = conv.coverage(vec![p0, p1]);
    conv.register(&old, p0, 100, None);
    conv.register(&old, p1, 100, None);
    let sibling = conv.coverage(vec![s0]);
    conv.register(&sibling, s0, 100, None);
    conv.commit();
    let fresh = conv.coverage(vec![f0]);
    let binding_image = conv.image;
    let (losses, retirements) = {
        let binding = conv.binding();
        assert_eq!(binding.image(), binding_image);
        finalize_invalidation(
            &InvalidationScope::InstancesRetired {
                image: conv.image,
                file_slot: 0,
                ids: vec![p0, p1],
            },
            Some(7),
            conv.detailed(),
            Some(binding),
            std::slice::from_ref(&fresh),
        )
        .unwrap()
    };
    assert!(losses.is_empty());
    assert_eq!(retirements.len(), 2);
    for retirement in retirements {
        conv.scene
            .coordinator
            .registry_mut()
            .retire_instance(retirement);
    }
    conv.commit();
    let states: Vec<InstanceLifecycle> = conv
        .scene
        .coordinator
        .registry()
        .instances()
        .map(|row| row.state)
        .collect();
    assert_eq!(
        states,
        vec![
            InstanceLifecycle::Retired,
            InstanceLifecycle::Retired,
            InstanceLifecycle::Observed
        ]
    );

    // Without a fresh partition the same observation is exact loss, not
    // retirement: the sibling is untouched.
    let mut conv = ConversionScene::new();
    let (p0, s0) = (conv.ids[0], conv.ids[2]);
    let old = conv.coverage(vec![p0]);
    conv.register(&old, p0, 100, None);
    let sibling = conv.coverage(vec![s0]);
    conv.register(&sibling, s0, 100, None);
    conv.commit();
    let (losses, retirements) = {
        let binding = conv.binding();
        finalize_invalidation(
            &InvalidationScope::InstancesRetired {
                image: conv.image,
                file_slot: 0,
                ids: vec![p0],
            },
            Some(7),
            conv.detailed(),
            Some(binding),
            &[],
        )
        .unwrap()
    };
    assert!(retirements.is_empty());
    assert_eq!(losses.len(), 1);
    for loss in losses {
        conv.scene
            .coordinator
            .registry_mut()
            .note_instance_semantic_loss(loss);
    }
    conv.commit();
    let rows = conv.edge_rows();
    assert!(rows[0].2);
    assert!(!rows[1].2, "exact loss spares the sibling");

    // Lane negatives: a cut barrier stages domain loss, a refused
    // collection is no H2 loss at all.
    assert!(matches!(
        tail_loss_from_negative(conv.detailed(), &LaneNegative::CutBarrier { ordinal: 0 }),
        Some(Err(ConversionRefusal::Position))
    ));
    for (reason, code) in [
        (LaneCollectionRefusal::Backpressure, "backpressure"),
        (LaneCollectionRefusal::CollectionFailed, "collection_failed"),
    ] {
        assert_eq!(reason.code(), code);
        assert!(
            tail_loss_from_negative(conv.detailed(), &LaneNegative::CollectionRefused { reason })
                .is_none(),
            "collection refusals never mint instance losses"
        );
    }
    let loss = tail_loss_from_negative(conv.detailed(), &LaneNegative::CutBarrier { ordinal: 9 })
        .unwrap()
        .unwrap();
    conv.scene
        .coordinator
        .registry_mut()
        .note_instance_semantic_loss(loss);
    conv.commit();
    assert!(
        conv.scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .all(|row| row.lossy),
        "the tail barrier fences every unpublished instance"
    );
}

// ---- H3 Task 3: physical-gap finalization fencing ----

#[test]
fn native_semantic_physical_gap_finalization_fences_unpublished_calls() {
    let mut conv = ConversionScene::new();
    let (r0, r1) = (conv.ids[0], conv.ids[1]);

    // A published pair reduces cleanly before any physical cut.
    let coverage = conv.coverage(vec![r0]);
    conv.register(&coverage, r0, 100, None);
    conv.feed(
        conv.evidence(1, r0, conv.init_slot, conv.init_event(110)),
        CallStanding::Current(&coverage),
        None,
    );
    conv.feed(
        conv.evidence(2, r0, conv.sign_slot, conv.sign_event(120)),
        CallStanding::Current(&coverage),
        None,
    );
    conv.commit();
    assert_eq!(conv.edge_rows(), vec![(Some(2), 0, false, 1, 1)]);
    assert_eq!(conv.instance_states(), vec![InstanceLifecycle::Observed]);

    // Conversion admits the call pre-cut (admission evidence only): the
    // converted input drops without staging, so this leg cannot evidence
    // finalizer fencing of a pre-minted call.
    // TASK5-CARRYOVER: preminted-through-finalizer fencing needs the
    // H0-driven batch test once the lane loop stages queued calls.
    let preminted = conv.convert(
        conv.evidence(3, r0, conv.init_slot, conv.init_event(130)),
        CallStanding::Current(&coverage),
        None,
    );
    drop(preminted);
    conv.prove_and_mark_tail();
    conv.lane.script_cut_barrier(2);
    conv.commit_with_lane();
    assert_eq!(
        conv.lane.take_recorded_gaps().len(),
        1,
        "one proven bound caller mints exactly one gap"
    );
    assert_eq!(
        conv.scene.coordinator.registry().instances().count(),
        1,
        "an unstaged input stages no record"
    );
    assert_eq!(conv.edge_rows(), vec![(Some(2), 0, true, 1, 1)]);
    assert_eq!(conv.edge_reasons(0), vec![InstanceReason::SemanticLoss]);
    assert_eq!(
        conv.instance_states(),
        vec![InstanceLifecycle::Uncertain],
        "the cut invalidates with the flesh intact"
    );

    // Replaying the same cut never re-invalidates: the fence is sticky
    // and the disclosure stays exactly once.
    conv.prove_and_mark_tail();
    conv.lane.script_cut_barrier(2);
    conv.commit_with_lane();
    assert_eq!(conv.lane.take_recorded_gaps().len(), 1);
    assert_eq!(conv.edge_rows(), vec![(Some(2), 0, true, 1, 1)]);
    assert_eq!(conv.edge_reasons(0), vec![InstanceReason::SemanticLoss]);

    // A fresh pair above the barrier recovers: it reduces through the
    // fence while the inherited loss stays disclosed.
    let coverage1 = conv.coverage(vec![r1]);
    conv.register(&coverage1, r1, 500, None);
    conv.feed(
        conv.evidence(5, r1, conv.init_slot, conv.init_event(510)),
        CallStanding::Current(&coverage1),
        None,
    );
    conv.feed(
        conv.evidence(6, r1, conv.sign_slot, conv.sign_event(520)),
        CallStanding::Current(&coverage1),
        None,
    );
    conv.commit_with_lane();
    assert!(conv.lane.take_recorded_gaps().is_empty());
    assert_eq!(
        conv.edge_rows()[1],
        (Some(2), 0, true, 1, 1),
        "fresh calls reduce; the inherited cut stays disclosed"
    );
    assert_eq!(
        conv.instance_states(),
        vec![InstanceLifecycle::Uncertain, InstanceLifecycle::Observed],
        "reducing flesh revives the record; the edge keeps the disclosure"
    );
    assert_eq!(conv.edge_reasons(1), vec![InstanceReason::SemanticLoss]);

    // A late Init after the completed Final counts but never restarts:
    // the cut fence keeps it historical-only.
    conv.feed(
        conv.evidence(1, r0, conv.init_slot, conv.init_event(610)),
        CallStanding::Current(&coverage),
        None,
    );
    conv.commit_with_lane();
    assert_eq!(
        conv.edge_rows()[0],
        (Some(3), 1, true, 1, 1),
        "late Init counts but never restarts"
    );
    assert_eq!(
        conv.edge_reasons(0),
        vec![
            InstanceReason::SemanticLoss,
            InstanceReason::BeforeSemanticBoundary
        ]
    );

    // An unknown instance never fences its way in: no record, honest
    // refusal through the audited path.
    let r9 = conv.ids[9];
    let coverage9 = conv.coverage(vec![r9]);
    let gaps_before = conv.gap_pairs().len();
    conv.feed(
        conv.evidence(9, r9, conv.init_slot, conv.init_event(710)),
        CallStanding::Current(&coverage9),
        None,
    );
    conv.commit_with_lane();
    assert_eq!(
        conv.scene.coordinator.registry().instances().count(),
        2,
        "unknown calls never mint records"
    );
    assert!(
        conv.gap_pairs()[gaps_before..].contains(&(
            "instance semantics refused".into(),
            "instance_unproven".into()
        )),
        "unknown calls refuse honestly, got {:?}",
        conv.gap_pairs()
    );

    // An empty tick stages nothing: no gaps, no cuts, no disturbance.
    let gaps_before = conv.gap_pairs().len();
    conv.commit_with_lane();
    assert_eq!(conv.gap_pairs().len(), gaps_before);
    assert!(conv.lane.take_recorded_gaps().is_empty());

    // A tail mark for an unbound caller mints nothing and refuses
    // nothing: only bound callers carry gaps.
    conv.scene
        .coordinator
        .reference_mark_tail(crate::discovery::caller_registry::CallerId(999_999));
    conv.commit_with_lane();
    assert_eq!(conv.gap_pairs().len(), gaps_before);
    assert!(conv.lane.take_recorded_gaps().is_empty());
}

#[test]
fn native_semantic_physical_gap_refuses_before_first_scan() {
    // No accepted H0 scan proves the image yet: no mint, no cut, only
    // conservative audited disclosure, while broad Inventory continues.
    let mut conv = ConversionScene::new();
    conv.scene.coordinator.reference_mark_tail(conv.caller);
    conv.commit_with_lane();
    assert!(conv.lane.take_recorded_gaps().is_empty());
    assert!(
        conv.gap_pairs().contains(&(
            "semantic gap refused before first scan".into(),
            "no accepted H0 scan proves this image yet; the physical uncertainty stands \
             without a semantic cut"
                .into()
        )),
        "pre-first-scan gaps refuse conservatively, got {:?}",
        conv.gap_pairs()
    );
    let mid = conv
        .scene
        .coordinator
        .registry()
        .module_id_for(&conv.scene.module.clone())
        .unwrap();
    assert_eq!(
        conv.scene
            .coordinator
            .registry()
            .edge(conv.caller, mid)
            .unwrap()
            .mapping,
        MappingState::Mapped
    );

    // A superseded exec proves nothing either: the proof must name the
    // binding's exact current image.
    let gaps_before = conv.gap_pairs().len();
    conv.scene.coordinator.reference_prove_image(
        conv.detailed(),
        ImageIdentity {
            task_cookie: 7,
            exec_id: 99,
        },
    );
    conv.scene.coordinator.reference_mark_tail(conv.caller);
    conv.commit_with_lane();
    assert!(conv.lane.take_recorded_gaps().is_empty());
    assert_eq!(conv.gap_pairs().len(), gaps_before);
}

#[test]
fn native_semantic_physical_gap_cut_failure_ends_domain_authority() {
    // A failed cut ends semantic authority in the domain permanently:
    // later quanta refuse loudly while broad Inventory continues.
    let mut conv = ConversionScene::new();
    conv.prove_and_mark_tail();
    conv.lane.fail_cut_once();
    conv.commit_with_lane();
    assert!(
        conv.gap_pairs().contains(&(
            "semantic authority ended for domain".into(),
            "the physical cut failed; new semantic authority in this domain refuses permanently"
                .into()
        )),
        "cut failure ends the domain loudly, got {:?}",
        conv.gap_pairs()
    );
    let batch = SemanticBatch::scripted(conv.detailed(), Vec::new(), 700);
    {
        let scene = &mut conv.scene;
        scene
            .coordinator
            .stage_native(NativeBatch::Semantic(batch), &mut scene.identity, 800);
    }
    conv.commit_with_lane();
    assert!(
        conv.gap_pairs().contains(&(
            "semantic batch refused for an ended domain".into(),
            "the domain's semantic authority ended permanently; the batch was refused through \
             the audited path"
                .into()
        )),
        "ended domains refuse later quanta, got {:?}",
        conv.gap_pairs()
    );
    let mid = conv
        .scene
        .coordinator
        .registry()
        .module_id_for(&conv.scene.module.clone())
        .unwrap();
    assert_eq!(
        conv.scene
            .coordinator
            .registry()
            .edge(conv.caller, mid)
            .unwrap()
            .mapping,
        MappingState::Mapped
    );
}

// ---- H3 Task 3: cgroup provisional remap ----

use crate::discovery::engine::inventory_coordinator::tests::cgroup_provider_scene;
use crate::inspect_system::inventory_cgroup::ScopedCollectionOutcome;
use crate::scope::inventory_cgroup::{CgroupWalkLimits, CgroupWalkState, CollectionControl};

struct CgroupScene {
    dir: tempfile::TempDir,
    child: OwnedStoppedChild,
    coordinator: InventoryCoordinator<OsProcessSource>,
    // Live TempDir guard: the lane's attested subset pins files under
    // it, so the fixture must outlive the scene.
    #[allow(dead_code)]
    fixture: ProviderFixture,
    lane: AttestedSemanticLane,
    caller: CallerId,
    module: ModuleKey,
}

impl CgroupScene {
    fn new() -> Self {
        set_sight(2_005);
        let (dir, child, mut coordinator) = cgroup_provider_scene();
        let pid = child.id();
        coordinator.set_semantic_binding_clock(sight_clock);
        let fixture = ProviderFixture::new();
        // The shell ignores scope/backend; Task 5 starts the Session.
        let mut lane =
            AttestedSemanticLane::start(fixture.subset(), &Scope::Pid(pid), BackendSelection::Auto)
                .expect("shell lane starts");
        let detailed = lane.domain();
        // Pass 1: admit, deep-scan and map the held provider child.
        Self::run_pass(
            &mut coordinator,
            &mut lane,
            CgroupWalkLimits::default(),
            1_000,
        );
        let caller = coordinator
            .adapter()
            .live_id(pid)
            .expect("pass 1 admits the held child");
        let mid = coordinator
            .registry()
            .edges_of(caller)
            .find(|edge| edge.mapping == MappingState::Mapped)
            .map(|edge| edge.module)
            .expect("pass 1 maps the provider module");
        let module = coordinator
            .registry()
            .module(mid)
            .expect("retained module")
            .key
            .clone();
        // Detailed binder proof for the semantic binding.
        coordinator.note_extend_receipt(
            &ExtendReceipt {
                activated_roots: true,
                exec_coverage: Some(ExecCoverage::scripted(detailed, 0)),
                ..ExtendReceipt::default()
            },
            crate::discovery::engine::inventory_coordinator::ReceiptKind::Pass,
        );
        let mut identity = ScriptedPidIdentity::default();
        identity.answers.insert(
            (pid, detailed),
            CookieQuery::Cookie(DomainCookie::scripted(detailed, 7)),
        );
        // The row's t0 must not predate the caller's pass-1 admission.
        let rows = vec![WitnessRow::scripted(
            detailed,
            7,
            1,
            AttachObjectId::scripted(0),
            EndpointId(0),
            pid,
            1_500,
        )];
        stage_witness_read(&mut coordinator, &mut identity, detailed, rows, 2_000);
        stage_lifecycle_drain(&mut coordinator, &mut identity, detailed, 2_010);
        stage_witness_read(&mut coordinator, &mut identity, detailed, Vec::new(), 2_020);
        coordinator.commit_batch(false).unwrap();
        let image = ImageIdentity {
            task_cookie: 7,
            exec_id: 1,
        };
        coordinator
            .bind_semantic_caller(caller, module.clone(), detailed, image, &mut identity)
            .expect("bound caller with a mapped provider module");
        coordinator.reference_prove_image(detailed, image);
        Self {
            dir,
            child,
            coordinator,
            fixture,
            lane,
            caller,
            module,
        }
    }

    fn run_pass(
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        lane: &mut AttestedSemanticLane,
        limits: CgroupWalkLimits,
        now_ns: u64,
    ) -> ScopedCollectionOutcome {
        let collection = coordinator
            .cgroup_collector(
                CgroupWalkState::default(),
                limits,
                CollectionControl::new(None),
                None,
                crate::scope::inventory_cgroup::CollectionProgress::new(),
            )
            .unwrap()();
        coordinator
            .apply_cgroup_collection(collection, now_ns)
            .unwrap();
        coordinator
            .commit_batch_with_semantics(false, Some(lane))
            .unwrap();
        coordinator
            .take_cgroup_completion()
            .expect("committed pass completes")
            .outcome
    }

    fn pass(&mut self, limits: CgroupWalkLimits, now_ns: u64) -> ScopedCollectionOutcome {
        let Self {
            coordinator, lane, ..
        } = self;
        Self::run_pass(coordinator, lane, limits, now_ns)
    }

    fn set_procs(&self, pid: Option<u32>) {
        let contents = pid.map_or(String::new(), |pid| format!("{pid}\n"));
        std::fs::write(self.dir.path().join("cgroup.procs"), contents).unwrap();
    }

    fn mapping(&self) -> MappingState {
        let mid = self
            .coordinator
            .registry()
            .module_id_for(&self.module)
            .unwrap();
        self.coordinator
            .registry()
            .edge(self.caller, mid)
            .unwrap()
            .mapping
    }

    fn mapping_reason(&self) -> Option<String> {
        let mid = self
            .coordinator
            .registry()
            .module_id_for(&self.module)
            .unwrap();
        self.coordinator
            .registry()
            .edge(self.caller, mid)
            .unwrap()
            .mapping_reason
            .clone()
    }

    fn gap_pairs(&self) -> Vec<(String, String)> {
        self.coordinator
            .registry()
            .gaps()
            .iter()
            .map(|gap| (gap.subject.clone(), gap.reason.clone()))
            .collect()
    }
}

#[test]
fn native_semantic_cgroup_physical_remap_does_not_renew_suspended_semantics() {
    let mut scene = CgroupScene::new();
    let pid = scene.child.id();

    // A complete same-custody pass suppresses the provisional marker:
    // the edge stays mapped and no tail gap mints.
    let outcome = scene.pass(CgroupWalkLimits::default(), 3_000);
    assert_eq!(outcome, ScopedCollectionOutcome::Complete);
    assert_eq!(scene.mapping(), MappingState::Mapped);
    assert!(scene.lane.recorded_gaps().is_empty());
    assert!(
        !scene
            .gap_pairs()
            .iter()
            .any(|(subject, _)| subject == "semantic gap refused before first scan"),
        "a proven image never refuses, got {:?}",
        scene.gap_pairs()
    );

    // A mapped edge alone never suppresses: an empty census stages the
    // genuine uncertainty even though the publication completes.
    scene.lane.script_cut_barrier(50);
    scene.set_procs(None);
    let outcome = scene.pass(CgroupWalkLimits::default(), 4_000);
    assert_eq!(outcome, ScopedCollectionOutcome::Complete);
    assert_eq!(
        scene.mapping(),
        MappingState::Uncertain,
        "the unscanned member demotes despite a complete publication"
    );
    assert_eq!(
        scene.mapping_reason().as_deref(),
        Some("member was not scanned this pass; the mapping is neither confirmed nor refuted")
    );
    assert_eq!(
        scene.lane.recorded_gaps().len(),
        1,
        "the unresolved marker mints exactly one tail cut"
    );
    assert_eq!(
        scene.coordinator.registry().instance_negative_occupied(),
        1,
        "the tail cut fences the semantic domain"
    );

    // Remap recovers without erasing gaps: the edge maps again, the
    // marker suppresses, and the earlier cut stands untouched.
    scene.set_procs(Some(pid));
    let outcome = scene.pass(CgroupWalkLimits::default(), 5_000);
    assert_eq!(outcome, ScopedCollectionOutcome::Complete);
    assert_eq!(scene.mapping(), MappingState::Mapped);
    assert_eq!(
        scene.lane.recorded_gaps().len(),
        1,
        "recovery mints no new cut and erases none"
    );
    assert_eq!(
        scene.coordinator.registry().instance_negative_occupied(),
        1,
        "the earlier cut fence persists through recovery"
    );

    // The shell cannot supply a new owner receipt. Physical remap alone
    // must not renew current semantic authority or another cut episode.
    assert!(
        !scene
            .coordinator
            .semantic_bindings()
            .get(scene.caller)
            .unwrap()
            .scope_current()
    );
    scene.set_procs(None);
    let outcome = scene.pass(CgroupWalkLimits::default(), 6_000);
    assert_eq!(outcome, ScopedCollectionOutcome::Complete);
    assert_eq!(scene.mapping(), MappingState::Uncertain);
    assert_eq!(scene.lane.recorded_gaps().len(), 1);

    // Physical recovery again: the original semantic suspension still holds.
    scene.set_procs(Some(pid));
    let outcome = scene.pass(CgroupWalkLimits::default(), 7_000);
    assert_eq!(outcome, ScopedCollectionOutcome::Complete);
    assert_eq!(scene.mapping(), MappingState::Mapped);
    assert_eq!(scene.lane.recorded_gaps().len(), 1);

    // A failed publication stages through the other branch: the
    // transaction gap discloses the failure and the marker stands.
    let failed = CgroupWalkLimits {
        work_units: 0,
        ..CgroupWalkLimits::default()
    };
    let outcome = scene.pass(failed, 8_000);
    assert!(
        matches!(outcome, ScopedCollectionOutcome::Incomplete(_)),
        "an exhausted walk cannot complete, got {outcome:?}"
    );
    assert!(
        scene.gap_pairs().contains(&(
            "cgroup scope transaction incomplete".into(),
            outcome.reason().into()
        )),
        "failed publications disclose loudly, got {:?}",
        scene.gap_pairs()
    );
    assert_eq!(scene.mapping(), MappingState::Uncertain);
    assert_eq!(scene.lane.recorded_gaps().len(), 1);

    // Markers stay bounded across passes: repeated complete passes
    // suppress every time without multiplying gaps or cuts.
    let gaps_before = scene.gap_pairs().len();
    for now_ns in [9_000, 10_000] {
        let outcome = scene.pass(CgroupWalkLimits::default(), now_ns);
        assert_eq!(outcome, ScopedCollectionOutcome::Complete);
        assert_eq!(scene.mapping(), MappingState::Mapped);
    }
    assert_eq!(scene.lane.recorded_gaps().len(), 1);
    assert_eq!(
        scene.gap_pairs().len(),
        gaps_before,
        "complete passes add no gaps once suppressed"
    );
}

// ---- H3 Task 3 fix loop: bounded retention and adjudication arms ----

#[test]
fn native_semantic_proven_images_bounded_by_live_bindings() {
    let mut conv = ConversionScene::new();
    let detailed = conv.detailed();
    let module = conv.scene.module.clone();

    // Bind/retire churn: a second caller binds and proves, then its
    // process exits and the incarnation retires (the binding persists).
    let child = OwnedStoppedChild::new();
    let churned = conv.scene.admit(child.id(), 200);
    conv.scene.map(churned, child.id(), 210);
    conv.scene.answer(child.id(), detailed, 21);
    conv.scene
        .bind_image(detailed, vec![(21, 1, child.id(), 300)], 3_000);
    let churned_image = ImageIdentity {
        task_cookie: 21,
        exec_id: 1,
    };
    assert_eq!(
        conv.scene.bind(churned, &module, detailed, churned_image),
        Ok(())
    );
    conv.scene
        .coordinator
        .reference_prove_image(detailed, churned_image);
    drop(child);
    conv.scene.coordinator.adapter_mut().reconcile(
        &std::collections::BTreeSet::new(),
        &mut |_| ImageAuthority::ScanPinned,
        4_000,
    );
    conv.scene.coordinator.commit_batch(false).unwrap();
    assert!(
        conv.scene
            .coordinator
            .adapter()
            .record(churned)
            .unwrap()
            .retired,
        "the reaped child retires"
    );
    assert_eq!(conv.scene.coordinator.semantic_bindings().len(), 2);

    // Fill far beyond the binding cap with unbound tickets: none persist.
    for ticket in 1_000..1_000 + MAX_INSTANCES as u64 + 64 {
        conv.scene.coordinator.reference_prove_image(
            detailed,
            ImageIdentity {
                task_cookie: ticket,
                exec_id: 1,
            },
        );
    }
    assert!(
        conv.scene.coordinator.proven_image_count()
            <= conv.scene.coordinator.semantic_bindings().len(),
        "proven images stay bounded by live bindings, got {} over {}",
        conv.scene.coordinator.proven_image_count(),
        conv.scene.coordinator.semantic_bindings().len()
    );

    // Gap minting still works for the bound survivor.
    conv.prove_and_mark_tail();
    conv.lane.script_cut_barrier(2);
    conv.commit_with_lane();
    assert_eq!(
        conv.lane.take_recorded_gaps().len(),
        1,
        "one proven bound caller mints exactly one gap"
    );
    assert!(
        conv.scene.coordinator.proven_image_count()
            <= conv.scene.coordinator.semantic_bindings().len(),
        "minting keeps the bound"
    );
}

#[test]
fn native_semantic_adjudicator_stages_genuine_unscanned() {
    let mut conv = ConversionScene::new();
    let pid = std::process::id();
    let detailed = conv.detailed();
    let image = conv.image;
    let mid = conv
        .scene
        .coordinator
        .registry()
        .module_id_for(&conv.scene.module.clone())
        .unwrap();
    let mapping = |conv: &ConversionScene| {
        conv.scene
            .coordinator
            .registry()
            .edge(conv.caller, mid)
            .unwrap()
            .mapping
    };

    // Control: with no marker the adjudicator stages nothing.
    conv.scene
        .coordinator
        .adjudicate_provisional_unscanned(false);
    conv.commit();
    assert_eq!(mapping(&conv), MappingState::Mapped);

    // A live marker in an incomplete publication stages the genuine
    // uncertainty itself: the edge demotes with its reason.
    conv.scene
        .coordinator
        .reference_stage_adjudication(conv.caller, pid);
    conv.scene
        .coordinator
        .adjudicate_provisional_unscanned(false);
    conv.commit();
    assert_eq!(
        mapping(&conv),
        MappingState::Uncertain,
        "the genuine arm demotes the unscanned member"
    );
    assert_eq!(
        conv.scene
            .coordinator
            .registry()
            .edge(conv.caller, mid)
            .unwrap()
            .mapping_reason
            .as_deref(),
        Some("member was not scanned this pass; the mapping is neither confirmed nor refuted")
    );

    // The same arm stages the tail too: adjudicating twice still mints
    // exactly one gap (markers drain; the tail never duplicates).
    conv.scene
        .coordinator
        .reference_stage_adjudication(conv.caller, pid);
    conv.scene
        .coordinator
        .adjudicate_provisional_unscanned(false);
    conv.scene
        .coordinator
        .adjudicate_provisional_unscanned(false);
    conv.scene
        .coordinator
        .reference_prove_image(detailed, image);
    conv.lane.script_cut_barrier(2);
    conv.commit_with_lane();
    assert_eq!(
        conv.lane.take_recorded_gaps().len(),
        1,
        "the adjudicated tail mints exactly one gap"
    );
}

#[test]
fn native_semantic_finalize_invalidation_covers_domain_reasons() {
    // Each positioned domain scope stages one domain loss with its own
    // reason and retires nothing: no fake retirement, no silent revival.
    let scopes: Vec<(InvalidationScope, Vec<InstanceReason>, Vec<InstanceReason>)> = vec![
        (
            InvalidationScope::CoverageFailed,
            vec![InstanceReason::SemanticLoss],
            vec![
                InstanceReason::CaptureStopped,
                InstanceReason::TaskRetired,
                InstanceReason::AuthorityExhausted,
            ],
        ),
        (
            InvalidationScope::AuthorityExhausted,
            vec![InstanceReason::AuthorityExhausted],
            vec![InstanceReason::SemanticLoss],
        ),
        (
            InvalidationScope::Stopped,
            vec![InstanceReason::SemanticLoss, InstanceReason::CaptureStopped],
            vec![
                InstanceReason::TaskRetired,
                InstanceReason::AuthorityExhausted,
            ],
        ),
        (
            InvalidationScope::FaultEra,
            vec![InstanceReason::SemanticLoss],
            vec![
                InstanceReason::CaptureStopped,
                InstanceReason::TaskRetired,
                InstanceReason::AuthorityExhausted,
            ],
        ),
    ];
    for (scope, present, absent) in scopes {
        let name = match scope {
            InvalidationScope::CoverageFailed => "coverage_failed",
            InvalidationScope::AuthorityExhausted => "authority_exhausted",
            InvalidationScope::Stopped => "stopped",
            InvalidationScope::FaultEra => "fault_era",
            _ => unreachable!("domain-scope legs only"),
        };
        let mut conv = ConversionScene::new();
        let r0 = conv.ids[0];
        let coverage = conv.coverage(vec![r0]);
        conv.register(&coverage, r0, 100, None);
        conv.commit();
        let (losses, retirements) =
            finalize_invalidation(&scope, Some(5), conv.detailed(), None, &[]).unwrap();
        assert!(retirements.is_empty(), "{name} never retires");
        assert_eq!(losses.len(), 1, "{name} stages one domain loss");
        for loss in losses {
            conv.scene
                .coordinator
                .registry_mut()
                .note_instance_semantic_loss(loss);
        }
        conv.commit();
        let reasons = conv.edge_reasons(0);
        for reason in &present {
            assert!(
                reasons.contains(reason),
                "{name} discloses {reason:?}, got {reasons:?}"
            );
        }
        for reason in &absent {
            assert!(
                !reasons.contains(reason),
                "{name} discloses no {reason:?}, got {reasons:?}"
            );
        }
        assert_eq!(
            conv.instance_states(),
            vec![InstanceLifecycle::Uncertain],
            "{name} ends the operation unknown"
        );
    }
}

/// Map one more provider module for the same caller, so partition-scope
/// legs can tell module-narrow losses from image-wide ones.
fn map_sibling_module(conv: &mut ConversionScene, key: &ModuleKey, path: &str, at_ns: u64) {
    let info = ModuleInfo {
        path: path.into(),
        key: key.clone(),
        double_loaded: false,
        build_id: None,
        identity_source: Some("task3".into()),
        admission: AdmissionState::Admitted,
        admission_class: Some("exact".into()),
        admission_endpoints: Some(1),
        admission_reasons: Vec::new(),
    };
    conv.scene.coordinator.registry_mut().note_mapping(
        conv.caller,
        std::process::id(),
        info,
        at_ns,
    );
    conv.scene.coordinator.commit_batch(false).unwrap();
}

#[test]
fn native_semantic_finalize_invalidation_narrows_partition_scopes() {
    let other = ModuleKey::physical(7, 7, 778, None, "/task3/other.so");

    // File invalidation with a position narrows to the bound module:
    // only that module's edge fences, the sibling module stays clean.
    let mut conv = ConversionScene::new();
    let (r0, r1) = (conv.ids[0], conv.ids[1]);
    map_sibling_module(&mut conv, &other, "/task3/other.so", 70);
    let coverage = conv.coverage(vec![r0]);
    conv.register(&coverage, r0, 100, None);
    // This leg tests the H2 scoped consumer, not provider association:
    // the sibling is a reference registration and supplies no H3 proof.
    let input = instance::registration(
        instance::key(conv.detailed(), conv.image, r1, other.clone()),
        conv.caller,
        100,
        None,
    );
    conv.scene.coordinator.registry_mut().note_instance(input);
    conv.commit();
    let (losses, retirements) = {
        let binding = conv.binding();
        finalize_invalidation(
            &InvalidationScope::File {
                image: conv.image,
                file_slot: 0,
            },
            Some(5),
            conv.detailed(),
            Some(binding),
            &[],
        )
        .unwrap()
    };
    assert!(retirements.is_empty());
    assert_eq!(losses.len(), 1);
    for loss in losses {
        conv.scene
            .coordinator
            .registry_mut()
            .note_instance_semantic_loss(loss);
    }
    conv.commit();
    assert_eq!(
        conv.edge_rows().iter().map(|row| row.2).collect::<Vec<_>>(),
        vec![true, false],
        "module narrowing fences only the bound module"
    );
    assert_eq!(
        conv.instance_states(),
        vec![InstanceLifecycle::Uncertain, InstanceLifecycle::Observed]
    );

    // Without a binding the same file scope widens to the image: both
    // modules fence.
    let mut conv = ConversionScene::new();
    let (r0, r1) = (conv.ids[0], conv.ids[1]);
    map_sibling_module(&mut conv, &other, "/task3/other.so", 70);
    let coverage = conv.coverage(vec![r0]);
    conv.register(&coverage, r0, 100, None);
    let input = instance::registration(
        instance::key(conv.detailed(), conv.image, r1, other.clone()),
        conv.caller,
        100,
        None,
    );
    conv.scene.coordinator.registry_mut().note_instance(input);
    conv.commit();
    let (losses, retirements) = finalize_invalidation(
        &InvalidationScope::File {
            image: conv.image,
            file_slot: 0,
        },
        Some(5),
        conv.detailed(),
        None,
        &[],
    )
    .unwrap();
    assert!(retirements.is_empty());
    assert_eq!(losses.len(), 1);
    for loss in losses {
        conv.scene
            .coordinator
            .registry_mut()
            .note_instance_semantic_loss(loss);
    }
    conv.commit();
    assert_eq!(
        conv.edge_rows().iter().map(|row| row.2).collect::<Vec<_>>(),
        vec![true, true],
        "imageless file scope fences the whole image"
    );
    assert_eq!(
        conv.instance_states(),
        vec![InstanceLifecycle::Uncertain, InstanceLifecycle::Uncertain]
    );

    // A superseded partition without fresh proof is exact loss per id,
    // never retirement: listed ids fence, the sibling stays clean.
    let mut conv = ConversionScene::new();
    let (p0, p1, s0) = (conv.ids[0], conv.ids[1], conv.ids[2]);
    let coverage = conv.coverage(vec![p0, p1, s0]);
    conv.register(&coverage, p0, 100, None);
    conv.register(&coverage, p1, 100, None);
    conv.register(&coverage, s0, 100, None);
    conv.commit();
    let (losses, retirements) = {
        let binding = conv.binding();
        finalize_invalidation(
            &InvalidationScope::InstancesRetired {
                image: conv.image,
                file_slot: 0,
                ids: vec![p0, p1],
            },
            Some(7),
            conv.detailed(),
            Some(binding),
            &[],
        )
        .unwrap()
    };
    assert!(retirements.is_empty(), "no fresh proof retires nothing");
    assert_eq!(losses.len(), 2, "one exact loss per superseded id");
    for loss in losses {
        conv.scene
            .coordinator
            .registry_mut()
            .note_instance_semantic_loss(loss);
    }
    conv.commit();
    assert_eq!(
        conv.edge_rows().iter().map(|row| row.2).collect::<Vec<_>>(),
        vec![true, true, false],
        "exact loss spares the sibling"
    );
    assert_eq!(
        conv.instance_states(),
        vec![
            InstanceLifecycle::Uncertain,
            InstanceLifecycle::Uncertain,
            InstanceLifecycle::Observed
        ]
    );

    // Without a binding even a fresh partition cannot retire: the
    // fallback is one wide image loss, never exact retirement.
    let mut conv = ConversionScene::new();
    let (r0, r1) = (conv.ids[0], conv.ids[1]);
    let coverage = conv.coverage(vec![r0, r1]);
    conv.register(&coverage, r0, 100, None);
    conv.register(&coverage, r1, 100, None);
    conv.commit();
    let fresh = conv.coverage(vec![conv.ids[9]]);
    let (losses, retirements) = finalize_invalidation(
        &InvalidationScope::InstancesRetired {
            image: conv.image,
            file_slot: 0,
            ids: vec![r0],
        },
        Some(7),
        conv.detailed(),
        None,
        std::slice::from_ref(&fresh),
    )
    .unwrap();
    assert!(
        retirements.is_empty(),
        "no binding mints no exact retirement"
    );
    assert_eq!(losses.len(), 1, "the fallback is one image loss");
    for loss in losses {
        conv.scene
            .coordinator
            .registry_mut()
            .note_instance_semantic_loss(loss);
    }
    conv.commit();
    assert_eq!(
        conv.edge_rows().iter().map(|row| row.2).collect::<Vec<_>>(),
        vec![true, true],
        "the image fallback is deliberately wide"
    );
}

#[test]
fn native_semantic_convert_refuses_unbound_module_and_foreign_coverage() {
    let conv = ConversionScene::new();
    let r0 = conv.ids[0];
    let coverage = conv.coverage(vec![r0]);
    let subset = conv.lane.subset();
    let binding = conv.binding();
    let good = conv.evidence(1, r0, conv.init_slot, conv.init_event(110));

    // A binding without an identified module refuses before any
    // descriptor work: production proof never accepts such bindings,
    // so conversion must not either.
    let unidentified = SemanticCallerBinding::scripted(
        conv.caller,
        ModuleKey::Unidentified {
            path: "/task3/unknown.so".into(),
        },
        conv.detailed(),
        conv.image,
        conv.binding().pin(),
    );
    assert_eq!(
        refusal(admit_call_from_evidence(
            good,
            &unidentified,
            subset,
            CallStanding::Current(&coverage),
            None
        )),
        Err(ConversionRefusal::Module)
    );

    // A coverage from another domain proves nothing here.
    let foreign = NativeDomainId::mint();
    let foreign_coverage =
        LaneCoverage::scripted(foreign, conv.image, conv.endpoint(conv.init_slot), vec![r0]);
    assert_eq!(
        refusal(admit_call_from_evidence(
            conv.evidence(1, r0, conv.init_slot, conv.init_event(110)),
            binding,
            subset,
            CallStanding::Current(&foreign_coverage),
            None
        )),
        Err(ConversionRefusal::Coverage)
    );
}

/// The attested plan with one scripted init-slot shape: descriptor
/// degradations `prepare` never admits, for the defense-in-depth arms.
fn subset_with_init_shape(
    conv: &ConversionScene,
    shape: impl FnOnce(&mut crate::plan::Slot),
) -> AttestedSubset {
    let lane_subset = conv.lane.subset();
    let mut plan = lane_subset.plan().clone();
    let slot = plan
        .slots
        .iter_mut()
        .find(|slot| slot.index == conv.init_slot)
        .expect("attested init slot");
    shape(slot);
    AttestedSubset::scripted(
        plan,
        lane_subset.pins().clone(),
        lane_subset.required().clone(),
    )
}

#[test]
fn native_semantic_convert_refuses_unauthorized_descriptor_shapes() {
    let conv = ConversionScene::new();
    let r0 = conv.ids[0];
    let coverage = conv.coverage(vec![r0]);
    let binding = conv.binding();

    // Control: the unmodified attested plan converts.
    let proven = subset_with_init_shape(&conv, |_| {});
    assert!(
        admit_call_from_evidence(
            conv.evidence(1, r0, conv.init_slot, conv.init_event(110)),
            binding,
            &proven,
            CallStanding::Current(&coverage),
            None
        )
        .is_ok()
    );

    // Each degraded shape refuses through the slot arm.
    let unauthorized = subset_with_init_shape(&conv, |slot| slot.semantic_authorized = false);
    assert_eq!(
        refusal(admit_call_from_evidence(
            conv.evidence(1, r0, conv.init_slot, conv.init_event(110)),
            binding,
            &unauthorized,
            CallStanding::Current(&coverage),
            None
        )),
        Err(ConversionRefusal::Slot),
        "an unauthorized descriptor refuses"
    );
    let aliased = subset_with_init_shape(&conv, |slot| slot.aliased = true);
    assert_eq!(
        refusal(admit_call_from_evidence(
            conv.evidence(1, r0, conv.init_slot, conv.init_event(110)),
            binding,
            &aliased,
            CallStanding::Current(&coverage),
            None
        )),
        Err(ConversionRefusal::Slot),
        "an aliased descriptor refuses"
    );
    let ambiguous = subset_with_init_shape(&conv, |slot| slot.semantic_ambiguous = true);
    assert_eq!(
        refusal(admit_call_from_evidence(
            conv.evidence(1, r0, conv.init_slot, conv.init_event(110)),
            binding,
            &ambiguous,
            CallStanding::Current(&coverage),
            None
        )),
        Err(ConversionRefusal::Slot),
        "an ambiguous descriptor refuses"
    );
    let nameless = subset_with_init_shape(&conv, |slot| slot.names.clear());
    assert_eq!(
        refusal(admit_call_from_evidence(
            conv.evidence(1, r0, conv.init_slot, conv.init_event(110)),
            binding,
            &nameless,
            CallStanding::Current(&coverage),
            None
        )),
        Err(ConversionRefusal::Slot),
        "a nameless descriptor refuses"
    );
    let count_only =
        subset_with_init_shape(&conv, |slot| slot.semantics = SlotSemantics::COUNT_ONLY);
    assert_eq!(
        refusal(admit_call_from_evidence(
            conv.evidence(1, r0, conv.init_slot, conv.init_event(110)),
            binding,
            &count_only,
            CallStanding::Current(&coverage),
            None
        )),
        Err(ConversionRefusal::Slot),
        "a count-only descriptor refuses"
    );
}

/// A canonical count-only setup call (its own descriptor COUNT_ONLY,
/// one attested unambiguous name the journal proves irrelevant to
/// object proof) refuses with the dedicated disposed class: the same
/// public `slot` code, but H3 disposes its position. Every degraded
/// shape of the same slot, and a count-only shape of a modeled name,
/// keeps the ordinary `Slot` loss refusal.
#[test]
fn native_semantic_convert_count_only_setup_call_is_disposed_not_lost() {
    let conv = ConversionScene::new();
    let r0 = conv.ids[0];
    let coverage = conv.coverage(vec![r0]);
    let binding = conv.binding();
    let setup = |slot: &mut crate::plan::Slot| {
        slot.names = vec!["C_GetFunctionList".to_string()];
        slot.semantics = SlotSemantics::COUNT_ONLY;
    };
    let convert = |subset: &AttestedSubset| {
        refusal(admit_call_from_evidence(
            conv.evidence(1, r0, conv.init_slot, conv.init_event(110)),
            binding,
            subset,
            CallStanding::Current(&coverage),
            None,
        ))
    };
    let disposed = subset_with_init_shape(&conv, setup);
    assert_eq!(
        convert(&disposed),
        Err(ConversionRefusal::CountOnlyIrrelevant),
        "a canonical count-only setup call is disposed"
    );
    assert!(ConversionRefusal::CountOnlyIrrelevant.disposes_h3_position());
    assert_eq!(ConversionRefusal::CountOnlyIrrelevant.code(), "slot");
    for (label, shape) in [
        (
            "unauthorized",
            (|slot: &mut crate::plan::Slot| slot.semantic_authorized = false)
                as fn(&mut crate::plan::Slot),
        ),
        ("aliased", |slot| slot.aliased = true),
        ("ambiguous", |slot| slot.semantic_ambiguous = true),
        ("two names", |slot| {
            slot.names.push("C_GetInfo".to_string());
        }),
    ] {
        let degraded = subset_with_init_shape(&conv, |slot| {
            setup(slot);
            shape(slot);
        });
        assert_eq!(
            convert(&degraded),
            Err(ConversionRefusal::Slot),
            "a {label} count-only slot stays a loss refusal"
        );
    }
    let modeled = subset_with_init_shape(&conv, |slot| slot.semantics = SlotSemantics::COUNT_ONLY);
    assert_eq!(
        convert(&modeled),
        Err(ConversionRefusal::Slot),
        "a count-only shape of a modeled name stays a loss refusal"
    );
    for loss in [
        ConversionRefusal::Domain,
        ConversionRefusal::Custody,
        ConversionRefusal::Slot,
        ConversionRefusal::Coverage,
        ConversionRefusal::Position,
        ConversionRefusal::Module,
    ] {
        assert!(!loss.disposes_h3_position(), "{loss:?} stays loss");
    }
}

#[test]
fn native_semantic_register_refuses_domain_and_custody_mismatch() {
    let conv = ConversionScene::new();
    let r0 = conv.ids[0];
    let binding = conv.binding();

    // A foreign domain's coverage never registers here.
    let foreign = NativeDomainId::mint();
    let foreign_coverage =
        LaneCoverage::scripted(foreign, conv.image, conv.endpoint(conv.init_slot), vec![r0]);
    assert_eq!(
        refusal(admit_registration_from_coverage(
            &foreign_coverage,
            binding,
            conv.lane.subset(),
            r0,
            100,
            None
        )),
        Err(ConversionRefusal::Domain)
    );

    // A superseded exec proves nothing for this binding either.
    let stale = LaneCoverage::scripted(
        conv.detailed(),
        ImageIdentity {
            task_cookie: 7,
            exec_id: 99,
        },
        conv.endpoint(conv.init_slot),
        vec![r0],
    );
    assert_eq!(
        refusal(admit_registration_from_coverage(
            &stale,
            binding,
            conv.lane.subset(),
            r0,
            100,
            None
        )),
        Err(ConversionRefusal::Custody)
    );
}

#[test]
fn native_semantic_binding_refuses_domain_conflict() {
    set_sight(1_005);
    let mut scene = BindingScene::new();
    let pid = std::process::id();
    let module = scene.module.clone();
    let (detailed, inventory) = (scene.detailed, scene.inventory);
    let caller = scene.admit(pid, 50);
    scene.map(caller, pid, 60);
    let image = ImageIdentity {
        task_cookie: 7,
        exec_id: 1,
    };
    scene.answer(pid, detailed, 7);
    scene.bind_image(detailed, vec![(7, 1, pid, 100)], 1_000);
    assert_eq!(scene.bind(caller, &module, detailed, image), Ok(()));

    // The same caller under a second domain refuses: one binding per
    // caller mirrors H0's per-cookie association.
    assert_eq!(
        scene.bind(caller, &module, inventory, image),
        Err(SemanticBindingRefusal::DomainConflict)
    );
    assert_eq!(
        scene
            .coordinator
            .semantic_bindings()
            .get(caller)
            .unwrap()
            .domain(),
        detailed,
        "the refused rebind keeps the original domain"
    );
    assert_eq!(scene.bind(caller, &module, detailed, image), Ok(()));
}

/// A scripted [`SemanticStopIo`]: the same orchestration the live lane
/// runs, driven without a Session. Drain batches carry ascending
/// `observed_ns` markers; the Finish batch carries `u64::MAX`, so batch
/// order is observable without forging H0 outcomes.
struct ScriptedStopIo {
    domain: crate::attach::capture::NativeDomainId,
    gated: std::cell::Cell<bool>,
    quiesce_after: usize,
    services: usize,
    quiesce_failures: usize,
    positions: [(usize, usize); 2],
    advance_per_service: [(usize, usize); 2],
    fail_positions: bool,
    position_reads: usize,
    drain_markers: Vec<u64>,
    events_drain: LaneDrainOutcome,
    discovery_drain: LaneDrainOutcome,
    events_stops: Vec<usize>,
    discovery_stops: Vec<usize>,
    finish_calls: usize,
    cuts: u64,
    next_marker: u64,
}

impl ScriptedStopIo {
    fn new(domain: crate::attach::capture::NativeDomainId) -> Self {
        Self {
            domain,
            gated: std::cell::Cell::new(false),
            quiesce_after: 0,
            services: 0,
            quiesce_failures: 0,
            positions: [(0, 0), (0, 0)],
            advance_per_service: [(0, 0), (0, 0)],
            fail_positions: false,
            position_reads: 0,
            drain_markers: Vec::new(),
            events_drain: LaneDrainOutcome::default(),
            discovery_drain: LaneDrainOutcome::default(),
            events_stops: Vec::new(),
            discovery_stops: Vec::new(),
            finish_calls: 0,
            cuts: 0,
            next_marker: 1,
        }
    }

    fn batch(&mut self, marker: u64) -> crate::inventory_semantics::SemanticBatch {
        crate::inventory_semantics::SemanticBatch::scripted(self.domain, Vec::new(), marker)
    }
}

impl SemanticStopIo for ScriptedStopIo {
    fn request_stop(&self) {
        self.gated.set(true);
    }

    fn quiescent(&self) -> bool {
        self.services >= self.quiesce_after
    }

    fn service_quantum(
        &mut self,
    ) -> Result<Option<crate::inventory_semantics::SemanticBatch>, SemanticRefusal> {
        self.services += 1;
        self.positions[0].0 = self.positions[0]
            .0
            .saturating_add(self.advance_per_service[0].0)
            .min(self.positions[0].1 + self.advance_per_service[0].1);
        self.positions[1].0 = self.positions[1]
            .0
            .saturating_add(self.advance_per_service[1].0)
            .min(self.positions[1].1 + self.advance_per_service[1].1);
        if self.services <= self.quiesce_failures {
            return Err(SemanticRefusal::Unavailable);
        }
        if self.drain_markers.is_empty() {
            return Ok(None);
        }
        let marker = self.drain_markers.remove(0);
        self.next_marker = self.next_marker.max(marker + 1);
        Ok(Some(self.batch(marker)))
    }

    fn positions(&mut self) -> Option<[(usize, usize); 2]> {
        self.position_reads += 1;
        if self.fail_positions {
            return None;
        }
        Some(self.positions)
    }

    fn drain_events_to(&mut self, stop: usize, _quantum: usize) -> LaneDrainOutcome {
        self.events_stops.push(stop);
        self.events_drain
    }

    fn drain_discovery_to(&mut self, stop: usize, _quantum: usize) -> LaneDrainOutcome {
        self.discovery_stops.push(stop);
        self.discovery_drain
    }

    fn finish_h0(&mut self) -> crate::inventory_semantics::SemanticBatch {
        self.finish_calls += 1;
        self.batch(u64::MAX)
    }

    fn continuity_cuts(&self) -> u64 {
        self.cuts
    }
}

#[test]
fn native_semantic_stop_orders_gate_drain_finish_output() {
    use crate::inventory_semantics::run_semantic_stop;
    use std::time::{Duration, Instant};
    let domain = crate::attach::capture::NativeDomainId::mint();
    let clock = |ticks: Vec<Duration>| {
        let start = Instant::now();
        let mut at = 0;
        move || {
            let step = ticks
                .get(at)
                .copied()
                .unwrap_or(Duration::from_secs(3600 * 24 * 365));
            at += 1;
            start + step
        }
    };

    // Clean quiesced drain: the gate is requested immediately, bounded
    // audited quanta run while waiting, both producer positions are
    // captured at Q, the same owned cursors drain exactly to Q, and H0
    // stops once after every drained batch.
    let mut io = ScriptedStopIo::new(domain);
    io.quiesce_after = 2;
    io.positions = [(0, 16), (0, 8)];
    io.advance_per_service = [(8, 0), (4, 0)];
    io.drain_markers = vec![1, 2];
    io.cuts = 3;
    let mut markers = Vec::new();
    let summary = run_semantic_stop(
        &mut io,
        Duration::from_secs(5),
        16,
        1024,
        clock(vec![
            Duration::ZERO,
            Duration::from_millis(1),
            Duration::from_millis(2),
        ]),
        |batch| markers.push(batch.observed_ns()),
    );
    assert!(io.gated.get(), "the stop request gates immediately");
    assert!(summary.quiesced);
    assert_eq!(
        summary.q,
        Some(crate::run::TerminalQuiescence {
            events_q: 16,
            discovery_q: 8,
        }),
        "Q captures both producer positions"
    );
    assert_eq!(
        markers,
        vec![1, 2, u64::MAX],
        "drained batches finalize before Finish"
    );
    assert_eq!(io.finish_calls, 1, "H0 stops exactly once");
    assert_eq!(summary.drain_batches, 2);
    assert_eq!(summary.continuity_cuts, 3);
    assert!(!summary.semantic_loss);
    assert!(summary.final_drain);
    assert_eq!(io.events_stops, vec![16]);
    assert_eq!(io.discovery_stops, vec![8]);

    // A delayed last return drained after Q still finalizes before the
    // Finish batch: the stop request is not Finish.
    let mut io = ScriptedStopIo::new(domain);
    io.quiesce_after = 0;
    io.positions = [(0, 16), (0, 0)];
    io.advance_per_service = [(16, 0), (0, 0)];
    io.drain_markers = vec![7];
    let mut markers = Vec::new();
    let summary = run_semantic_stop(
        &mut io,
        Duration::from_secs(5),
        16,
        1024,
        clock(vec![Duration::ZERO]),
        |batch| markers.push(batch.observed_ns()),
    );
    assert_eq!(markers, vec![7, u64::MAX]);
    assert!(summary.final_drain);

    // Quiesce refusals (pending H0 work that will not route) never stall
    // the wait: they count, and the Finish batch still expires joins.
    let mut io = ScriptedStopIo::new(domain);
    io.quiesce_after = 3;
    io.quiesce_failures = 2;
    io.positions = [(0, 0), (0, 0)];
    let mut markers = Vec::new();
    let summary = run_semantic_stop(
        &mut io,
        Duration::from_secs(5),
        16,
        1024,
        clock(vec![Duration::ZERO; 8]),
        |batch| markers.push(batch.observed_ns()),
    );
    assert_eq!(summary.quiesce_refusals, 2);
    assert_eq!(markers, vec![u64::MAX]);
    assert_eq!(io.finish_calls, 1);
    assert!(summary.final_drain);

    // Pending-expiry below the scripted refusals: the refusals above
    // count H0 quanta that will not route, but join expiry is a router
    // transition, not a count. Drive the production router directly:
    // unobserved calls pend real joins, and `expire_image` — the exact
    // call `SemanticCapture::stop` makes per awaiting image — resolves
    // that image's joins as unknown while other images stay pending.
    use crate::discovery::instances::UnknownReason;
    let mut router = InstanceRouter::new(domain, RouterLimits::default());
    let stamp = InstanceStamp {
        epoch: 1,
        global: 0,
        fault: 0,
        file_slot_plus1: 1,
        flags: STAMP_VALID,
    };
    let facts = |token: u64, cookie: u64| CallFacts {
        token,
        domain,
        image: ImageIdentity {
            task_cookie: cookie,
            exec_id: 0,
        },
        entry: stamp,
        ret: stamp,
        ip: EntryIp::new(0x7000_1000),
        attached_offset: Some(0x1000),
    };
    assert_eq!(router.route(facts(11, 71)), Route::Pending);
    assert_eq!(router.route(facts(12, 72)), Route::Pending);
    assert_eq!(router.pending_len(), 2, "unobserved calls pend joins");
    let resolved = router.expire_image(ImageIdentity {
        task_cookie: 71,
        exec_id: 0,
    });
    assert_eq!(
        resolved,
        vec![(11, Route::Unknown(UnknownReason::Unobserved))]
    );
    assert_eq!(router.pending_len(), 1, "expiry is image-scoped");
    // TASK6-LIVE: live H0 `SemanticCapture::stop()` expiring a real
    // awaiting join, with the expiry resolution observed in the Finish
    // batch of an installed loss-recovery cell.

    // Quiescence timeout: the 5 s budget ends the wait unproven, only
    // one bounded poll drains each cursor under the terminal bound, and
    // semantic loss is declared with positive history preserved.
    let mut io = ScriptedStopIo::new(domain);
    io.quiesce_after = usize::MAX;
    io.positions = [(4, 40), (2, 20)];
    io.events_drain = LaneDrainOutcome {
        records: 3,
        post_q: false,
        backlog: true,
        failed: false,
    };
    let mut markers = Vec::new();
    let summary = run_semantic_stop(
        &mut io,
        Duration::from_secs(5),
        16,
        1024,
        clock(vec![
            Duration::ZERO,
            Duration::from_secs(1),
            Duration::from_secs(2),
            Duration::from_secs(3),
            Duration::from_secs(4),
            Duration::from_secs(5),
            Duration::from_secs(6),
        ]),
        |batch| markers.push(batch.observed_ns()),
    );
    assert!(!summary.quiesced);
    assert_eq!(summary.q, None);
    assert!(summary.semantic_loss);
    assert!(!summary.final_drain);
    assert_eq!(io.services, 4, "bounded audited work while waiting");
    assert_eq!(io.events_stops, vec![40], "one terminal-bound poll");
    assert_eq!(io.discovery_stops, vec![20]);
    assert_eq!(summary.unrouted_returns, 3);
    assert_eq!(markers, vec![u64::MAX], "the Finish batch still finalizes");

    // An unreadable ring at Q capture declares loss without hanging or
    // certifying a drain; the Finish batch still runs once.
    let mut io = ScriptedStopIo::new(domain);
    io.quiesce_after = 0;
    io.fail_positions = true;
    let mut markers = Vec::new();
    let summary = run_semantic_stop(
        &mut io,
        Duration::from_secs(5),
        16,
        1024,
        clock(vec![Duration::ZERO]),
        |batch| markers.push(batch.observed_ns()),
    );
    assert!(summary.quiesced);
    assert!(summary.semantic_loss);
    assert!(!summary.final_drain);
    assert!(io.events_stops.is_empty());
    assert_eq!(markers, vec![u64::MAX]);
    assert_eq!(io.finish_calls, 1);

    // A post-Q writer is detected and reported, and the drain is not
    // certified; the violation is disclosure, not silent loss.
    let mut io = ScriptedStopIo::new(domain);
    io.quiesce_after = 0;
    io.positions = [(16, 16), (8, 8)];
    io.events_drain = LaneDrainOutcome {
        records: 0,
        post_q: true,
        backlog: false,
        failed: false,
    };
    let summary = run_semantic_stop(
        &mut io,
        Duration::from_secs(5),
        16,
        1024,
        clock(vec![Duration::ZERO]),
        |_| {},
    );
    assert!(summary.post_q_events);
    assert!(!summary.post_q_discovery);
    assert!(!summary.final_drain);
    assert!(!summary.semantic_loss);

    // A failed drain read declares loss and refuses certification.
    let mut io = ScriptedStopIo::new(domain);
    io.quiesce_after = 0;
    io.positions = [(16, 16), (8, 8)];
    io.discovery_drain = LaneDrainOutcome {
        records: 0,
        post_q: false,
        backlog: true,
        failed: true,
    };
    let summary = run_semantic_stop(
        &mut io,
        Duration::from_secs(5),
        16,
        1024,
        clock(vec![Duration::ZERO]),
        |_| {},
    );
    assert!(summary.semantic_loss);
    assert!(!summary.final_drain);

    // Failed startup finishes nothing: no gate, no drain, no Finish
    // batch, and no disturbance to positive history elsewhere.
    let mut conv = ConversionScene::new();
    conv.lane.mark_startup_failed();
    assert!(!conv.lane.is_live());
    let mut batches = 0;
    let summary = conv
        .lane
        .run_semantic_stop(&[], clock(vec![Duration::ZERO]), |_| {
            batches += 1;
        });
    assert_eq!(batches, 0);
    assert!(!summary.quiesced);
    assert!(!summary.final_drain);
    assert_eq!(
        conv.lane.semantic_summary().status,
        SemanticCaptureStatus::Unavailable
    );
    // A shell lane without any startup attempt reports disabled with a
    // null final drain: no manifests, no Detailed anything.
    let quiet = ConversionScene::new();
    let summary = quiet.lane.semantic_summary();
    assert_eq!(summary.status, SemanticCaptureStatus::Disabled);
    assert_eq!(
        summary.stop_quiescence,
        SemanticStopQuiescence::NotRequested
    );
    assert_eq!(summary.final_drain, None);
    assert_eq!(
        summary.json(),
        serde_json::json!({
            "status": "disabled",
            "admitted_endpoints": 0,
            "refused_endpoints": 0,
            "continuity_cuts": 0,
            "unrouted_returns": 0,
            "events_lost": 0,
            "length_insert_failures": 0,
            "length_stash_mismatches": 0,
            "stop_quiescence": "not_requested",
            "final_drain": null,
        })
    );
    let stopped = SemanticCaptureSummary {
        status: SemanticCaptureStatus::Stopped,
        admitted_endpoints: 4,
        refused_endpoints: 1,
        continuity_cuts: 2,
        unrouted_returns: 3,
        events_lost: 5,
        length_insert_failures: 6,
        length_stash_mismatches: 7,
        stop_quiescence: SemanticStopQuiescence::Quiesced,
        final_drain: Some(true),
    };
    assert_eq!(stopped.json()["status"], "stopped");
    assert_eq!(stopped.json()["stop_quiescence"], "quiesced");
    assert_eq!(stopped.json()["final_drain"], true);
    assert_eq!(stopped.json()["events_lost"], 5);
    assert_eq!(stopped.json()["length_insert_failures"], 6);
    assert_eq!(stopped.json()["length_stash_mismatches"], 7);

    // Finish certifies nothing about Inventory: the terminal batches
    // commit beside the registry without mutating it, and a repeat
    // commit stays quiet. One producer's stop never settles the other.
    let mut conv = ConversionScene::new();
    let r0 = conv.ids[0];
    let coverage = conv.coverage(vec![r0]);
    conv.register(&coverage, r0, 100, None);
    conv.feed(
        conv.evidence(1, r0, conv.init_slot, conv.init_event(110)),
        CallStanding::Current(&coverage),
        None,
    );
    conv.feed(
        conv.evidence(2, r0, conv.sign_slot, conv.sign_event(120)),
        CallStanding::Current(&coverage),
        None,
    );
    conv.commit_with_lane();
    let before = (conv.edge_rows(), conv.instance_states(), conv.gap_pairs());
    let lane_domain = conv.lane.domain();
    let mut io = ScriptedStopIo::new(lane_domain);
    io.quiesce_after = 0;
    io.positions = [(0, 0), (0, 0)];
    let mut terminal = Vec::new();
    let summary = run_semantic_stop(
        &mut io,
        Duration::from_secs(5),
        16,
        1024,
        clock(vec![Duration::ZERO]),
        |batch| terminal.push(batch),
    );
    assert!(summary.final_drain);
    for batch in terminal {
        conv.scene.coordinator.stage_semantic_batch(batch);
        conv.commit_with_lane();
    }
    conv.commit_with_lane();
    assert_eq!(
        (conv.edge_rows(), conv.instance_states(), conv.gap_pairs()),
        before,
        "the semantic Finish mutates no reducer and settles nothing else"
    );

    // The reverse direction: Inventory-side terminal work never
    // certifies the semantic lane. Pure-Inventory commits and a
    // retirement disclosure leave the lane's stop accounting
    // untouched, and the Inventory-side gap discloses verbatim beside
    // semantic rows through the shared audited path.
    let lane_before = conv.lane.semantic_summary();
    assert_eq!(lane_before.status, SemanticCaptureStatus::Disabled);
    conv.commit();
    conv.scene.coordinator.note_scope_gap(
        "native capture retirement unsettled".into(),
        "budget passed".into(),
    );
    conv.commit();
    let lane_after = conv.lane.semantic_summary();
    assert_eq!(lane_after.status, SemanticCaptureStatus::Disabled);
    assert_eq!(
        lane_after.stop_quiescence,
        SemanticStopQuiescence::NotRequested,
        "Inventory commits never certify semantic quiescence"
    );
    assert_eq!(lane_after.final_drain, None);
    assert!(
        conv.gap_pairs().contains(&(
            "native capture retirement unsettled".to_string(),
            "budget passed".to_string()
        )),
        "the Inventory-side disclosure survives, got {:?}",
        conv.gap_pairs()
    );
    let gaps_after_inventory = conv.gap_pairs();
    conv.commit();
    assert_eq!(
        conv.gap_pairs(),
        gaps_after_inventory,
        "a repeat Inventory commit stays quiet"
    );
    // TASK6-LIVE: one live loop with a quiesced H0 lane and an
    // unsettled native retirement, asserting the observation shows
    // semantic_capture.stop_quiescence=quiesced beside
    // settlement=unsettled.

    // Output legs: a slow, broken or signal-cancelled stdout records
    // its failure while the event stream still completes with the
    // semantic summary; a broken event sink likewise never suppresses
    // the document. Both owners stay preserved through every attempt.
    use crate::inventory::{EventLogState, StreamState, finish_output};
    use crate::inventory_events::EventWriter;
    use crate::inventory_output::{FinalStdout, StdoutFailure, StdoutFailureReason, StdoutResult};
    struct FailingStdout {
        reason: Option<StdoutFailureReason>,
        pub written: Vec<u8>,
    }
    impl FinalStdout for FailingStdout {
        fn begin_finalization(&mut self) {}
        fn write_document(&mut self, bytes: &[u8]) -> StdoutResult {
            self.written.extend_from_slice(bytes);
            match self.reason.take() {
                None => Ok(bytes.len()),
                Some(StdoutFailureReason::Io(error)) => Err(StdoutFailure {
                    accepted: 0,
                    total: bytes.len(),
                    reason: StdoutFailureReason::Io(error),
                }),
                Some(reason) => Err(StdoutFailure {
                    accepted: 0,
                    total: bytes.len(),
                    reason,
                }),
            }
        }
    }
    let output_dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(
        output_dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    for (name, reason, expect) in [
        (
            "broken",
            StdoutFailureReason::Io(std::io::Error::other("EPIPE")),
            "I/O error: EPIPE",
        ),
        (
            "slow",
            StdoutFailureReason::NoProgress,
            "no progress for 5 seconds",
        ),
        (
            "second-signal",
            StdoutFailureReason::Cancelled,
            "cancelled by a later signal",
        ),
    ] {
        let path = output_dir.path().join(format!("{name}.jsonl"));
        let writer = EventWriter::create(&path, 1 << 20, 5).unwrap();
        let mut stdout = FailingStdout {
            reason: Some(reason),
            written: Vec::new(),
        };
        let mut presentation = crate::inventory_present::Presentation::capture(
            &conv.scene.coordinator,
            "test",
            0,
            500,
            6,
        );
        presentation.semantic_capture = conv.lane.semantic_summary();
        let outcome = finish_output(
            None,
            &mut EventLogState::new(Some(writer)),
            &mut StreamState::new(),
            &presentation,
            true,
            false,
            &mut stdout,
            None,
            None,
        );
        assert_eq!(outcome.exit_code(), 1, "{name} stdout fails the run");
        assert_eq!(outcome.event_log_confirmed(), Some(true));
        assert!(
            outcome.failures().iter().any(|line| line.contains(expect)),
            "{name} stdout discloses its reason, got {:?}",
            outcome.failures()
        );
        if name == "second-signal" {
            assert!(outcome.stdout_cancelled());
        }
        let document: serde_json::Value = serde_json::from_slice(&stdout.written).unwrap();
        assert_eq!(
            document["observation"]["semantic_capture"]["status"], "disabled",
            "{name} stdout still attempted the full document"
        );
    }
    // A broken event sink (a planted rotation link) fails the stream
    // while the document still completes with its semantic summary.
    let events = output_dir.path().join("broken.jsonl");
    let writer = EventWriter::create(&events, 64, 2).unwrap();
    let victim = output_dir.path().join("victim.txt");
    std::fs::write(&victim, b"do not touch").unwrap();
    std::os::unix::fs::symlink(&victim, output_dir.path().join("broken.jsonl.1")).unwrap();
    let mut document_bytes = Vec::new();
    let presentation =
        crate::inventory_present::Presentation::capture(&conv.scene.coordinator, "test", 0, 500, 6);
    let outcome = finish_output(
        None,
        &mut EventLogState::new(Some(writer)),
        &mut StreamState::new(),
        &presentation,
        true,
        false,
        &mut crate::inventory_output::WriterStdout(&mut document_bytes),
        None,
        None,
    );
    assert_eq!(outcome.exit_code(), 1);
    assert_eq!(outcome.event_log_confirmed(), Some(false));
    assert!(!document_bytes.is_empty());
    let document: serde_json::Value = serde_json::from_slice(&document_bytes).unwrap();
    assert_eq!(
        document["observation"]["semantic_capture"]["status"],
        "disabled"
    );
    assert_eq!(std::fs::read(&victim).unwrap(), b"do not touch");
}

#[test]
fn semantic_summary_reports_ring_loss_as_events_lost() {
    // Ring loss rides its own additive summary field, disjoint from
    // the terminal drain's unrouted returns: the two never double
    // count.
    let mut conv = ConversionScene::new();
    conv.lane.note_events_ring_loss(11);
    let summary = conv.lane.semantic_summary();
    assert_eq!(summary.events_lost, 11);
    assert_eq!(summary.unrouted_returns, 0);
    assert_eq!(summary.json()["events_lost"], 11);
}

#[test]
fn live_capture_status_counts_ring_loss_toward_partial() {
    use crate::inventory_semantics::live_capture_status;
    // Any ring loss reads partial while the lane is live; a
    // finished lane stays stopped whatever it lost.
    assert_eq!(
        live_capture_status(false, 0, false, 0),
        SemanticCaptureStatus::Active
    );
    assert_eq!(
        live_capture_status(false, 0, false, 7),
        SemanticCaptureStatus::Partial
    );
    assert_eq!(
        live_capture_status(false, 1, false, 0),
        SemanticCaptureStatus::Partial
    );
    assert_eq!(
        live_capture_status(false, 0, true, 0),
        SemanticCaptureStatus::Partial
    );
    assert_eq!(
        live_capture_status(true, 1, true, 7),
        SemanticCaptureStatus::Stopped
    );
}

#[test]
fn native_semantic_stop_bounds_noisy_terminal_staging() {
    use crate::inventory_semantics::{
        TERMINAL_STAGED_BATCH_CAP, TerminalBatchStage, run_semantic_stop,
    };
    use std::time::{Duration, Instant};
    let domain = crate::attach::capture::NativeDomainId::mint();
    // A noisy producer: several caps of quiesce-wait batches before Q.
    // Phase 1 proves the bound matters; phase 2 proves it holds.
    const NOISE: usize = 4 * TERMINAL_STAGED_BATCH_CAP;
    let scripted = || {
        let mut io = ScriptedStopIo::new(domain);
        io.quiesce_after = NOISE;
        io.positions = [(0, 0), (0, 0)];
        io.drain_markers = (1..=(NOISE as u64)).collect();
        io
    };
    let clock = || {
        let start = Instant::now();
        let mut at = 0;
        move || {
            at += 1;
            start + Duration::from_millis(at)
        }
    };

    // Phase 1 (noise control): unbounded staging would hold every
    // quiesce-wait batch plus Finish — far beyond the cap. If the fake
    // ever goes quiet this fails instead of a vacuous GREEN.
    let mut io = scripted();
    let mut unbounded = Vec::new();
    let summary = run_semantic_stop(
        &mut io,
        Duration::from_secs(5),
        16,
        1024,
        clock(),
        |batch| unbounded.push(batch.observed_ns()),
    );
    assert!(summary.quiesced);
    assert_eq!(summary.drain_batches, NOISE);
    assert_eq!(unbounded.len(), NOISE + 1);
    assert!(
        unbounded.len() > TERMINAL_STAGED_BATCH_CAP,
        "the producer must be noisy enough to overflow the cap"
    );

    // Phase 2 (bound): the stage sheds oldest-first, discloses the
    // shed count, and preserves delivery order with Finish last.
    let mut io = scripted();
    let mut stage = TerminalBatchStage::new();
    let summary = run_semantic_stop(
        &mut io,
        Duration::from_secs(5),
        16,
        1024,
        clock(),
        |batch| stage.push(batch),
    );
    assert!(summary.quiesced);
    assert!(summary.final_drain);
    assert_eq!(summary.drain_batches, NOISE);
    assert_eq!(stage.len(), TERMINAL_STAGED_BATCH_CAP);
    assert!(!stage.is_empty());
    let shed = NOISE + 1 - TERMINAL_STAGED_BATCH_CAP;
    assert_eq!(stage.shed(), shed, "every over-cap batch discloses");
    let markers: Vec<u64> = stage
        .into_batches()
        .map(|batch| batch.observed_ns())
        .collect();
    let mut expected: Vec<u64> = ((shed as u64 + 1)..=(NOISE as u64)).collect();
    expected.push(u64::MAX);
    assert_eq!(markers, expected, "oldest shed, order kept, Finish last");
}

#[test]
fn native_semantic_one_cursor_and_independent_producers() {
    // No manifests means no Detailed anything: subset preparation
    // refuses, no lane starts, and broad Inventory is untouched.
    set_sight(1_005);
    let mut scene = BindingScene::new();
    let pid = std::process::id();
    let caller = scene.admit(pid, 50);
    scene.map(caller, pid, 60);
    let mut engine = engine_for_test(
        Vec::new(),
        Vec::new(),
        crate::discovery::identity::PinnedObjects::empty(),
    );
    let preparation = prepare_attested_subset(&mut engine, &[]);
    assert!(preparation.subset.is_none());
    assert!(
        preparation.refusals.contains(&SemanticRefusal::Unattested),
        "no manifests refuses without attesting, got {:?}",
        preparation.refusals
    );

    // A shell lane drives no H0 work: ticks and refreshes refuse
    // instead of inventing calls, and nothing stages behind them.
    let mut conv = ConversionScene::new();
    assert!(!conv.lane.is_live());
    let bindings: Vec<SemanticCallerBinding> = Vec::new();
    assert!(
        matches!(conv.lane.tick(&bindings), Err(SemanticRefusal::Unavailable)),
        "a shell lane refuses ticks instead of inventing calls"
    );
    let pin = conv.binding().pin();
    assert_eq!(
        conv.lane.refresh_candidate(pin, conv.init_slot),
        Err(SemanticRefusal::Unavailable)
    );

    // Interleaved counts and calls commit together: a staged semantic
    // quantum publishes beside physical staging with exact totals.
    let (r0, r1) = (conv.ids[0], conv.ids[1]);
    let coverage = conv.coverage(vec![r0]);
    conv.register(&coverage, r0, 100, None);
    conv.feed(
        conv.evidence(1, r0, conv.init_slot, conv.init_event(110)),
        CallStanding::Current(&coverage),
        None,
    );
    conv.feed(
        conv.evidence(2, r0, conv.sign_slot, conv.sign_event(120)),
        CallStanding::Current(&coverage),
        None,
    );
    conv.scene
        .coordinator
        .stage_semantic_batch(SemanticBatch::scripted(conv.detailed(), Vec::new(), 130));
    conv.commit_with_lane();
    assert_eq!(conv.edge_rows(), vec![(Some(2), 0, false, 1, 1)]);
    let mid = conv
        .scene
        .coordinator
        .registry()
        .module_id_for(&conv.scene.module.clone())
        .unwrap();
    let edge = conv
        .scene
        .coordinator
        .registry()
        .edge(conv.caller, mid)
        .unwrap();
    assert_eq!(edge.mapping, MappingState::Mapped);
    assert!(
        edge.semantics.is_none(),
        "instance calls never feed the legacy physical reducer"
    );

    // A foreign batch refuses loudly through the audited path: the
    // retained Session's namespace rejects it at staging, so no
    // positives, no disturbance, broad counts intact.
    let foreign = crate::attach::capture::NativeDomainId::mint();
    conv.scene
        .coordinator
        .stage_semantic_batch(SemanticBatch::scripted(foreign, Vec::new(), 140));
    conv.commit_with_lane();
    assert!(
        conv.gap_pairs().contains(&(
            "semantic batch refused for another Session".into(),
            "the retained Session has not completed; another domain cannot stage or change \
             its finalizer namespace"
                .into()
        )),
        "foreign batches refuse loudly, got {:?}",
        conv.gap_pairs()
    );
    assert_eq!(
        conv.scene.coordinator.registry().instances().count(),
        1,
        "a foreign batch stages no records"
    );
    assert_eq!(conv.edge_rows(), vec![(Some(2), 0, false, 1, 1)]);

    // Subset failure preserves broad counts: a manifest whose
    // provider the retained pins never saw cannot attest a lane.
    let fixture = ProviderFixture::new();
    let mut bad = fixture.manifest.clone();
    bad.module_path = "/nonexistent/provider.so".to_string();
    let bad_path = fixture.dir.path().join("bad-input.json");
    std::fs::write(&bad_path, serde_json::to_vec(&bad).unwrap()).unwrap();
    let mut engine = engine_for_test(Vec::new(), Vec::new(), fixture.pins.clone());
    let preparation = prepare_attested_subset(&mut engine, &[bad_path]);
    assert!(preparation.subset.is_none());
    assert!(
        preparation
            .refusals
            .contains(&SemanticRefusal::ManifestInput),
        "unresolvable manifests refuse at the input, got {:?}",
        preparation.refusals
    );

    // A no-call registration rows unknown: null returns, no operation
    // claims, never observed zeros.
    let coverage1 = conv.coverage(vec![r1]);
    conv.register(&coverage1, r1, 200, None);
    conv.commit_with_lane();
    assert_eq!(
        conv.edge_rows()[1],
        (None, 0, false, 0, 0),
        "no-call rows stay unknown"
    );

    // Per-edge refusal and unknown stay independent of the global
    // usage feed: semantic gaps never flip physical coverage.
    let presentation =
        crate::inventory_present::Presentation::capture(&conv.scene.coordinator, "test", 0, 300, 3);
    assert!(
        !presentation.usage_feed,
        "semantic-only activity never feeds the physical usage signal"
    );
    assert_eq!(presentation.semantic_edges.len(), 2);
    assert!(presentation.edges.iter().all(|edge| edge.entry_count == 0));
}

#[test]
fn native_semantic_finalizer_orchestrates_cut_and_queued_batch_through_commit() {
    use crate::discovery::caller_registry::instance_input::{
        self as instance, Retirement as RefRetirement,
    };
    // TASK3 CARRYOVER (a): end-to-end finalizer orchestration through
    // commit_with_lane with H0-timeline batch inputs. A published pair
    // reduces cleanly before any physical cut.
    let mut conv = ConversionScene::new();
    let (r0, r1) = (conv.ids[0], conv.ids[1]);
    let coverage = conv.coverage(vec![r0]);
    conv.register(&coverage, r0, 100, None);
    conv.feed(
        conv.evidence(1, r0, conv.init_slot, conv.init_event(110)),
        CallStanding::Current(&coverage),
        None,
    );
    conv.feed(
        conv.evidence(2, r0, conv.sign_slot, conv.sign_event(120)),
        CallStanding::Current(&coverage),
        None,
    );
    conv.commit_with_lane();
    assert_eq!(conv.edge_rows(), vec![(Some(2), 0, false, 1, 1)]);
    assert_eq!(conv.lane.take_last_conversion_barrier(), None);

    // A retired sibling stays exactly retired: the finalizer invents
    // no retirements and revives none.
    let coverage1 = conv.coverage(vec![r1]);
    conv.register(&coverage1, r1, 150, None);
    conv.commit_with_lane();
    let module = conv.scene.module.clone();
    let detailed = conv.detailed();
    let key = instance::key(detailed, conv.image, r1, module);
    let position = instance::position(detailed, 3);
    conv.scene
        .coordinator
        .registry_mut()
        .retire_instance(instance::retirement(
            RefRetirement::Exact(key),
            position,
            InstanceReason::InstanceRetired,
        ));
    conv.commit_with_lane();
    assert_eq!(
        conv.instance_states(),
        vec![InstanceLifecycle::Observed, InstanceLifecycle::Retired]
    );

    // A staged ordinary quantum plus a tail cut co-finalize in one
    // publication: the cut joins first and its floor fences the queued
    // quantum's conversion barrier.
    conv.scene
        .coordinator
        .stage_semantic_batch(SemanticBatch::scripted(conv.detailed(), Vec::new(), 200));
    conv.prove_and_mark_tail();
    conv.lane.script_cut_barrier(5);
    conv.commit_with_lane();
    assert_eq!(conv.lane.take_recorded_gaps().len(), 1);
    assert_eq!(
        conv.lane.take_last_conversion_barrier(),
        Some(5),
        "the cut floor fences the queued quantum"
    );
    assert_eq!(
        conv.instance_states(),
        vec![InstanceLifecycle::Uncertain, InstanceLifecycle::Retired],
        "the cut invalidates live flesh; the retired sibling is untouched"
    );
    assert_eq!(conv.edge_rows()[0], (Some(2), 0, true, 1, 1));

    // A pending batch's own barrier fences its own calls without any
    // tail cut: the conversion barrier is the batch's own negative.
    conv.scene
        .coordinator
        .stage_semantic_batch(SemanticBatch::scripted(
            conv.detailed(),
            vec![crate::inventory_semantics::LaneNegative::CutBarrier { ordinal: 7 }],
            300,
        ));
    conv.commit_with_lane();
    assert_eq!(conv.lane.take_last_conversion_barrier(), Some(7));
    assert!(conv.lane.take_recorded_gaps().is_empty());

    // Both batches were consumed exactly once: a second commit stages
    // nothing, records nothing, and disturbs nothing.
    let gaps_before = conv.gap_pairs().len();
    conv.commit_with_lane();
    assert_eq!(conv.lane.take_last_conversion_barrier(), None);
    assert_eq!(conv.gap_pairs().len(), gaps_before);
    assert_eq!(
        conv.instance_states(),
        vec![InstanceLifecycle::Uncertain, InstanceLifecycle::Retired]
    );
}

#[test]
fn native_semantic_preminted_call_fenced_by_carried_floor() {
    // TASK3 CARRYOVER (b): a call minted before the cut meets the cut's
    // floor through the finalizer. Conversion admits the call pre-cut
    // (admission evidence only); the converted input drops unstaged.
    let mut conv = ConversionScene::new();
    let r0 = conv.ids[0];
    let coverage = conv.coverage(vec![r0]);
    conv.register(&coverage, r0, 100, None);
    let preminted = conv.evidence(3, r0, conv.init_slot, conv.init_event(130));
    let admitted = conv.convert(preminted, CallStanding::Current(&coverage), None);
    drop(admitted);
    conv.commit_with_lane();
    assert_eq!(conv.edge_rows(), vec![(None, 0, false, 0, 0)]);

    // The tail cut commits through the lane: the finalizer carries the
    // H0-timeline barrier into the publication.
    conv.prove_and_mark_tail();
    conv.lane.script_cut_barrier(5);
    conv.commit_with_lane();
    assert_eq!(conv.lane.take_recorded_gaps().len(), 1);
    let floor = conv.lane.take_last_conversion_barrier();
    assert_eq!(floor, Some(5));

    // The preminted call fenced by the carried floor counts as history
    // only: no machine starts behind the cut.
    conv.feed(
        conv.evidence(3, r0, conv.init_slot, conv.init_event(130)),
        CallStanding::Current(&coverage),
        floor,
    );
    conv.commit_with_lane();
    assert_eq!(
        conv.edge_rows(),
        vec![(Some(1), 1, true, 0, 0)],
        "a preminted call below the carried floor is history-only"
    );

    // A fresh pair above the floor still reduces: fencing is precise,
    // not a blanket refusal.
    conv.feed(
        conv.evidence(6, r0, conv.init_slot, conv.init_event(610)),
        CallStanding::Current(&coverage),
        None,
    );
    conv.feed(
        conv.evidence(7, r0, conv.sign_slot, conv.sign_event(620)),
        CallStanding::Current(&coverage),
        None,
    );
    conv.commit_with_lane();
    assert_eq!(
        conv.edge_rows(),
        vec![(Some(3), 1, true, 1, 1)],
        "fresh calls above the floor reduce with loss disclosed"
    );
}

#[test]
fn native_semantic_live_stream_retention_matches_snapshot() {
    use crate::discovery::caller_registry::instance_input::{self as instance};
    use crate::inventory::{EventLogState, StreamState, finish_output};
    use crate::inventory_events::{EventWriter, InstanceEmitter};
    use crate::inventory_output::WriterStdout;
    fn event_records(path: &std::path::Path) -> Vec<serde_json::Value> {
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
    fn last_by_kind<'a>(
        records: &'a [serde_json::Value],
        kind: &str,
    ) -> Vec<&'a serde_json::Value> {
        records
            .iter()
            .filter(|record| record["kind"] == kind)
            .map(|record| &record["event"])
            .collect()
    }
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(
        dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();

    // Three instances: a completed pair, a no-call row, and a retired
    // sibling, beside one physical edge and a repeated refusal gap.
    let mut conv = ConversionScene::new();
    let (r0, r1, r2) = (conv.ids[0], conv.ids[1], conv.ids[2]);
    let coverage = conv.coverage(vec![r0]);
    conv.register(&coverage, r0, 100, None);
    conv.feed(
        conv.evidence(1, r0, conv.init_slot, conv.init_event(110)),
        CallStanding::Current(&coverage),
        None,
    );
    conv.feed(
        conv.evidence(2, r0, conv.sign_slot, conv.sign_event(120)),
        CallStanding::Current(&coverage),
        None,
    );
    let coverage1 = conv.coverage(vec![r1]);
    conv.register(&coverage1, r1, 140, None);
    conv.commit_with_lane();
    let coverage2 = conv.coverage(vec![r2]);
    conv.register(&coverage2, r2, 150, None);
    conv.commit_with_lane();
    let module = conv.scene.module.clone();
    let detailed = conv.detailed();
    conv.scene
        .coordinator
        .registry_mut()
        .retire_instance(instance::retirement(
            instance::Retirement::Exact(instance::key(detailed, conv.image, r2, module)),
            instance::position(detailed, 3),
            InstanceReason::InstanceRetired,
        ));
    // One refusal recorded twice: the stream must carry the exact
    // repeat count, and the sweep must not disturb it.
    let foreign = crate::attach::capture::NativeDomainId::mint();
    conv.scene
        .coordinator
        .stage_semantic_batch(SemanticBatch::scripted(foreign, Vec::new(), 160));
    conv.commit_with_lane();
    conv.scene
        .coordinator
        .stage_semantic_batch(SemanticBatch::scripted(foreign, Vec::new(), 170));
    conv.commit_with_lane();
    let presentation =
        crate::inventory_present::Presentation::capture(&conv.scene.coordinator, "test", 0, 200, 4);
    assert_eq!(presentation.instances.len(), 3);
    assert_eq!(presentation.semantic_edges.len(), 3);
    assert_eq!(presentation.edges.len(), 1);

    // Tiny per-pass quota: four rows wait behind two served, FIFO, with
    // exact per-kind deferred counts.
    let path = dir.path().join("live.jsonl");
    let mut writer = EventWriter::create(&path, 1 << 20, 5).unwrap();
    let mut emitter = InstanceEmitter::with_cap(2);
    let first = emitter
        .emit(
            &mut writer,
            &presentation.instances,
            &presentation.semantic_edges,
            presentation.budgets.instances_limit,
            200,
        )
        .unwrap();
    assert_eq!(first.instance_emitted, 2);
    assert_eq!(first.instance_deferred, 1);
    assert_eq!(first.edge_emitted, 0);
    assert_eq!(first.edge_deferred, 3);
    assert_eq!(emitter.tracked(), 3, "one tracked record per instance");
    let records = event_records(&path);
    assert_eq!(last_by_kind(&records, "instance_observed").len(), 2);
    assert_eq!(
        last_by_kind(&records, "instance_observed")[0],
        &crate::inventory::instance_json(&presentation.instances[0]),
        "instance rows serialize verbatim"
    );

    // A deferred row that changes again keeps its single queue place
    // and emits its current payload: no lost updates, no duplicates.
    conv.feed(
        conv.evidence(4, r0, conv.init_slot, conv.init_event(210)),
        CallStanding::Current(&coverage),
        None,
    );
    conv.feed(
        conv.evidence(5, r0, conv.sign_slot, conv.sign_event(220)),
        CallStanding::Current(&coverage),
        None,
    );
    conv.commit_with_lane();
    let presentation =
        crate::inventory_present::Presentation::capture(&conv.scene.coordinator, "test", 0, 300, 5);
    let second = emitter
        .emit(
            &mut writer,
            &presentation.instances,
            &presentation.semantic_edges,
            presentation.budgets.instances_limit,
            300,
        )
        .unwrap();
    assert_eq!(second.instance_emitted + second.edge_emitted, 2);
    assert_eq!(second.instance_emitted, 1);
    assert_eq!(second.edge_emitted, 1);
    assert_eq!(
        second.instance_deferred + second.edge_deferred,
        3,
        "a row that changes while queued rejoins nothing twice; the \
         call-advanced instance row re-dirties exactly once"
    );
    drop(writer);
    let live_records = event_records(&path);
    let edges = last_by_kind(&live_records, "semantic_edge_observed");
    assert_eq!(
        edges.len(),
        1,
        "the shared quota serves FIFO across both kinds"
    );
    assert_eq!(edges[0]["instance"], "i0");
    assert_eq!(
        edges[0]["api_returns"]["count"], 4,
        "a deferred row emits its current payload, exactly once"
    );

    // The exact sweep before ended settles all three kinds together:
    // every last retained record equals its snapshot row verbatim.
    let path = dir.path().join("swept.jsonl");
    let writer = EventWriter::create(&path, 1 << 20, 5).unwrap();
    let mut stream = EventLogState::new(Some(writer));
    let mut state = StreamState::new();
    assert_eq!(
        finish_output(
            None,
            &mut stream,
            &mut state,
            &presentation,
            false,
            true,
            &mut WriterStdout(&mut Vec::new()),
            None,
            None,
        )
        .exit_code(),
        0
    );
    let records = event_records(&path);
    let instances = last_by_kind(&records, "instance_observed");
    let edges = last_by_kind(&records, "semantic_edge_observed");
    assert_eq!(instances.len(), 3);
    assert_eq!(edges.len(), 3);
    for (row, carried) in presentation.instances.iter().zip(instances.iter().copied()) {
        assert_eq!(
            carried,
            &crate::inventory::instance_json(row),
            "the live instance row equals its snapshot row"
        );
    }
    for (row, carried) in presentation
        .semantic_edges
        .iter()
        .zip(edges.iter().copied())
    {
        assert_eq!(
            carried,
            &crate::inventory::instance_semantic_json(row),
            "the live semantic row equals its snapshot row"
        );
    }
    // The no-call row carries nulls, never zeros; the retired row
    // carries its retirement; the completed row carries both pairs.
    assert_eq!(instances[1]["state"], "observed");
    assert_eq!(edges[1]["api_returns"]["count"], serde_json::Value::Null);
    assert_eq!(instances[2]["state"], "retired");
    assert_eq!(edges[0]["api_returns"]["count"], 4);
    let physical = last_by_kind(&records, "edge_observed");
    assert_eq!(physical.len(), 1);
    let ended = records.last().unwrap();
    assert_eq!(ended["kind"], "ended");
    assert_eq!(ended["event"]["edges_unretained"], 0);
    assert_eq!(ended["event"]["instances_unretained"], 0);
    assert_eq!(ended["event"]["semantic_edges_unretained"], 0);
    assert_eq!(ended["event"]["instance_events"], 3);
    assert_eq!(ended["event"]["semantic_edge_events"], 3);
    let repeats: Vec<u64> = records
        .iter()
        .filter(|record| record["kind"] == "gap_repeated")
        .map(|record| record["event"]["repeats"].as_u64().unwrap())
        .collect();
    assert_eq!(repeats.last(), Some(&2), "exact repeat counts survive");

    // Tiny rotation budgets disclose unavoidable loss exactly per kind:
    // nothing retained reads as zero, and no physical final row is
    // silently evicted by appended semantic rows.
    let path = dir.path().join("tiny.jsonl");
    let writer = EventWriter::create(&path, 1, 1).unwrap();
    let mut stream = EventLogState::new(Some(writer));
    let mut state = StreamState::new();
    assert_eq!(
        finish_output(
            None,
            &mut stream,
            &mut state,
            &presentation,
            false,
            true,
            &mut WriterStdout(&mut Vec::new()),
            None,
            None,
        )
        .exit_code(),
        0
    );
    let records = event_records(&path);
    let ended = records.last().unwrap();
    assert_eq!(ended["kind"], "ended");
    assert_eq!(ended["event"]["edges_unretained"], 1);
    assert_eq!(ended["event"]["instances_unretained"], 3);
    assert_eq!(ended["event"]["semantic_edges_unretained"], 3);
}

// ---- H3 Task 5 I2: per-candidate refresh binding across providers ----

impl BindingScene {
    /// Map one caller to an explicit registry module: the refresh-target
    /// tests retain the physical key and digest instead of treating an
    /// attachment pathname as provider authority.
    fn map_module(&mut self, caller: CallerId, pid: u32, key: &ModuleKey, path: &str, at_ns: u64) {
        let info = ModuleInfo {
            path: path.into(),
            key: key.clone(),
            double_loaded: false,
            build_id: None,
            identity_source: Some("task3".into()),
            admission: AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(1),
            admission_reasons: Vec::new(),
        };
        self.coordinator
            .registry_mut()
            .note_mapping(caller, pid, info, at_ns);
        self.coordinator.commit_batch(false).unwrap();
    }
}

/// Two independent attested providers in one subset: two manifests over
/// two provider files, pinned and prepared together. The subset carries
/// one required slot set per provider.
fn dual_provider_subset() -> (ProviderFixture, ProviderFixture, AttestedSubset) {
    let first = ProviderFixture::new();
    let second = ProviderFixture::new();
    let mut pins = first.pins.clone();
    assert!(
        pins.absorb(second.pins.clone()).is_empty(),
        "distinct provider files pin without collisions"
    );
    let mut engine = engine_for_test(Vec::new(), Vec::new(), pins);
    let prepared = prepare_attested_subset(
        &mut engine,
        &[first.write_manifest(), second.write_manifest()],
    );
    let subset = prepared
        .subset
        .expect("two complete providers attest together");
    assert_eq!(
        subset.required().len(),
        2,
        "one required slot set per provider"
    );
    assert_eq!(
        subset.plan().slots.len(),
        4,
        "two attested endpoints per provider"
    );
    (first, second, subset)
}

/// Preparation at the existing coordinator binding-proof seam. These tests use
/// held physical providers and the real mapping/sight/re-sight decisions, but
/// do not qualify prepared H0 owner receipts, native attachment or cgroup scope.
struct SameCallerProviders {
    _files: (ProviderFixture, ProviderFixture),
    scene: BindingScene,
    lane: AttestedSemanticLane,
    caller: CallerId,
    image: ImageIdentity,
    image_published: bool,
    providers: Vec<(String, ModuleKey)>,
}

impl SameCallerProviders {
    fn new() -> Self {
        set_sight(1_005);
        let (first, second, subset) = dual_provider_subset();
        let mut scene = BindingScene::new();
        let pid = std::process::id();
        let lane = AttestedSemanticLane::start(subset, &Scope::Pid(pid), BackendSelection::Auto)
            .expect("two physically held providers form a shell lane");
        let domain = lane.domain();
        scene.coordinator.note_extend_receipt(
            &ExtendReceipt {
                activated_roots: true,
                exec_coverage: Some(ExecCoverage::scripted(domain, 0)),
                ..ExtendReceipt::default()
            },
            crate::discovery::engine::inventory_coordinator::ReceiptKind::Pass,
        );
        let providers: Vec<_> = lane
            .subset()
            .required()
            .keys()
            .map(|object| {
                let pin = lane
                    .subset()
                    .pins()
                    .pinned()
                    .find(|pin| pin.id == *object)
                    .expect("each provider has an original held target");
                (
                    pin.path.to_owned(),
                    ModuleKey::physical(
                        pin.key.device.major,
                        pin.key.device.minor,
                        pin.key.inode,
                        Some(pin.sha256.to_owned()),
                        pin.path,
                    ),
                )
            })
            .collect();
        assert_eq!(providers.len(), 2);
        assert_ne!(
            providers[0].1, providers[1].1,
            "separately held physical files cannot share provider authority"
        );
        let caller = scene.admit(pid, 7_000);
        scene.answer(pid, domain, 100);
        set_sight(7_100);
        Self {
            _files: (first, second),
            scene,
            lane,
            caller,
            image: ImageIdentity {
                task_cookie: 100,
                exec_id: 1,
            },
            image_published: false,
            providers,
        }
    }

    fn map(&mut self, provider: usize) {
        let (path, module) = &self.providers[provider];
        self.scene.map_module(
            self.caller,
            std::process::id(),
            module,
            path,
            7_100 + provider as u64,
        );
    }

    fn bind(&mut self, provider: usize) -> Result<(), SemanticBindingRefusal> {
        if !self.image_published {
            self.scene.bind_image(
                self.lane.domain(),
                vec![(100, 1, std::process::id(), 7_200)],
                7_300,
            );
            self.image_published = true;
        }
        self.scene.bind(
            self.caller,
            &self.providers[provider].1,
            self.lane.domain(),
            self.image,
        )
    }

    fn original_pin(&self) -> Arc<PidPin> {
        self.scene
            .coordinator
            .semantic_bindings()
            .get(self.caller)
            .expect("accepted caller retains custody")
            .pin()
    }
}

#[test]
fn native_semantic_same_caller_two_provider_refreshes_reuse_one_process_custody() {
    for first in [0, 1] {
        let mut fixture = SameCallerProviders::new();
        fixture.map(first);
        fixture.map(1 - first);
        assert_eq!(fixture.bind(first), Ok(()));
        let original = fixture.original_pin();
        let attempts =
            fixture
                .scene
                .coordinator
                .semantic_refresh_attempts(&fixture.lane, None, |_| true);
        assert_eq!(attempts.len(), 2);
        for (_, provider) in &fixture.providers {
            assert!(attempts.iter().any(|attempt| {
                attempt.caller == fixture.caller && attempt.module.as_ref() == Some(provider)
            }));
        }
        let targets = fixture
            .scene
            .coordinator
            .semantic_bindings_mut()
            .bindings_for_tick();
        assert_eq!(targets.len(), 1, "providers must not duplicate H0 targets");
        assert!(Arc::ptr_eq(&original, &targets[0].pin()));
        // The legacy reference fixture deliberately remains single-provider;
        // only the genuine prepared-owner child qualifies B's admission.
        assert_eq!(
            fixture.bind(1 - first),
            Err(SemanticBindingRefusal::ModuleConflict)
        );
    }
}

#[test]
fn native_semantic_same_caller_late_provider_refresh_follows_mapping() {
    let mut fixture = SameCallerProviders::new();
    fixture.map(0);
    assert_eq!(fixture.bind(0), Ok(()));
    let original = fixture.original_pin();
    let attempts = fixture
        .scene
        .coordinator
        .semantic_refresh_attempts(&fixture.lane, None, |_| true);
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0].module.as_ref(), Some(&fixture.providers[0].1));
    fixture.map(1);
    let attempts = fixture
        .scene
        .coordinator
        .semantic_refresh_attempts(&fixture.lane, None, |_| true);
    assert_eq!(attempts.len(), 2);
    assert!(
        attempts
            .iter()
            .any(|attempt| attempt.module.as_ref() == Some(&fixture.providers[1].1))
    );
    assert_eq!(fixture.bind(0), Ok(()));
    assert!(Arc::ptr_eq(&original, &fixture.original_pin()));
}

#[test]
fn native_semantic_same_caller_bound_a_keeps_b_refresh_eligible() {
    let mut fixture = SameCallerProviders::new();
    fixture.map(0);
    fixture.map(1);
    assert_eq!(fixture.bind(0), Ok(()));
    let original = fixture.original_pin();
    let attempts = fixture
        .scene
        .coordinator
        .semantic_refresh_attempts(&fixture.lane, None, |_| true);
    assert_eq!(
        attempts.len(),
        2,
        "the selector cannot invent current file-slot proof"
    );
    assert!(
        attempts
            .iter()
            .all(|attempt| attempt.caller == fixture.caller)
    );
    assert!(
        attempts
            .iter()
            .any(|attempt| attempt.module.as_ref() == Some(&fixture.providers[1].1))
    );
    let targets = fixture
        .scene
        .coordinator
        .semantic_bindings_mut()
        .bindings_for_tick();
    assert_eq!(targets.len(), 1);
    assert!(Arc::ptr_eq(&original, &targets[0].pin()));
}

#[test]
fn native_semantic_multiprovider_candidates_bind_per_provider() {
    set_sight(1_005);
    let (_first, _second, subset) = dual_provider_subset();
    let mut scene = BindingScene::new();
    let pid_a = std::process::id();
    let child_b = OwnedStoppedChild::new();
    let child_c = OwnedStoppedChild::new();
    let lane = AttestedSemanticLane::start(subset, &Scope::Pid(pid_a), BackendSelection::Auto)
        .expect("shell lane starts over two providers");
    let detailed = lane.domain();
    scene.coordinator.note_extend_receipt(
        &ExtendReceipt {
            activated_roots: true,
            exec_coverage: Some(ExecCoverage::scripted(detailed, 0)),
            ..ExtendReceipt::default()
        },
        crate::discovery::engine::inventory_coordinator::ReceiptKind::Pass,
    );
    // One actual physical registry module per retained provider, plus
    // a foreign inode no provider claims.
    let providers: Vec<(PinnedObjectId, String, ModuleKey)> = lane
        .subset()
        .required()
        .keys()
        .map(|object| {
            let pin = lane
                .subset()
                .pins()
                .pinned()
                .find(|pin| pin.id == *object)
                .unwrap();
            (
                *object,
                pin.path.to_owned(),
                ModuleKey::physical(
                    pin.key.device.major,
                    pin.key.device.minor,
                    pin.key.inode,
                    Some(pin.sha256.to_owned()),
                    pin.path,
                ),
            )
        })
        .collect();
    assert_eq!(providers.len(), 2);
    let module_a = providers[0].2.clone();
    let module_b = providers[1].2.clone();
    let foreign = ModuleKey::physical(7, 7, 773, None, "/task3/foreign.so");
    let caller_a = scene.admit(pid_a, 7_000);
    let caller_b = scene.admit(child_b.id(), 7_001);
    let caller_c = scene.admit(child_c.id(), 7_002);
    scene.map_module(caller_a, pid_a, &module_a, &providers[0].1, 7_100);
    scene.map_module(caller_b, child_b.id(), &module_b, &providers[1].1, 7_101);
    scene.map_module(caller_c, child_c.id(), &foreign, "/task3/foreign.so", 7_102);
    scene.answer(pid_a, detailed, 100);
    scene.answer(child_b.id(), detailed, 101);
    scene.answer(child_c.id(), detailed, 102);
    scene.bind_image(
        detailed,
        vec![
            (100, 1, pid_a, 7_200),
            (101, 1, child_b.id(), 7_201),
            (102, 1, child_c.id(), 7_202),
        ],
        7_300,
    );
    set_sight(7_100);
    let image_a = ImageIdentity {
        task_cookie: 100,
        exec_id: 1,
    };
    let image_b = ImageIdentity {
        task_cookie: 101,
        exec_id: 1,
    };
    // Each candidate resolves ITS provider's slot and registry module.
    let target_a =
        crate::inventory::refresh_target_for_candidate(&scene.coordinator, &lane, caller_a);
    let target_b =
        crate::inventory::refresh_target_for_candidate(&scene.coordinator, &lane, caller_b);
    let target_c =
        crate::inventory::refresh_target_for_candidate(&scene.coordinator, &lane, caller_c);
    let (slot_a, resolved_a) = target_a.expect("caller A resolves provider 1");
    let (slot_b, resolved_b) = target_b.expect("caller B resolves provider 2");
    assert_eq!(resolved_a, module_a, "caller A binds provider 1");
    assert_eq!(resolved_b, module_b, "caller B binds provider 2");
    assert_ne!(
        slot_a, slot_b,
        "each provider refreshes through its own slot"
    );
    assert!(
        lane.subset().required()[&providers[0].0].contains(&slot_a),
        "caller A's slot is provider 1's required slot"
    );
    assert!(
        lane.subset().required()[&providers[1].0].contains(&slot_b),
        "caller B's slot is provider 2's required slot"
    );
    assert_eq!(
        target_c, None,
        "a caller no provider claims stays unresolvable"
    );
    // The bug mode refuses: caller B against provider 1's module has no
    // mapping proof, so the old single-module refresh left it silently
    // unbound.
    assert_eq!(
        scene.bind(caller_b, &module_a, detailed, image_b),
        Err(SemanticBindingRefusal::MappingIncomplete),
        "the wrong-provider module proves nothing for caller B"
    );
    // Both candidates bind through the real proof against their own
    // provider; the unresolvable caller stays unbound with no positive.
    assert_eq!(scene.bind(caller_a, &resolved_a, detailed, image_a), Ok(()));
    assert_eq!(scene.bind(caller_b, &resolved_b, detailed, image_b), Ok(()));
    assert_eq!(scene.coordinator.semantic_bindings().len(), 2);
    assert_eq!(
        scene
            .coordinator
            .semantic_bindings()
            .get(caller_a)
            .unwrap()
            .reference_single_provider_module(),
        &module_a
    );
    assert_eq!(
        scene
            .coordinator
            .semantic_bindings()
            .get(caller_b)
            .unwrap()
            .reference_single_provider_module(),
        &module_b
    );
    assert!(
        scene
            .coordinator
            .semantic_bindings()
            .get(caller_c)
            .is_none(),
        "no positive without proof"
    );
}

#[test]
fn native_semantic_refresh_unattested_mappings_do_not_consume_attempts() {
    let fixture = ProviderFixture::new();
    let mut scene = BindingScene::new();
    let children: Vec<_> = (0..5).map(|_| OwnedStoppedChild::new()).collect();
    for (index, child) in children.iter().enumerate() {
        let caller = scene.admit(child.id(), 100 + index as u64);
        scene.map(caller, child.id(), 200 + index as u64);
    }
    let lane =
        AttestedSemanticLane::start(fixture.subset(), &Scope::System, BackendSelection::Auto)
            .unwrap();
    assert!(
        scene
            .coordinator
            .semantic_refresh_attempts(&lane, None, |_| true)
            .is_empty(),
        "mapped providers outside the attested subset are not refresh candidates"
    );
}

#[test]
fn native_semantic_refresh_late_attested_caller_is_not_starved_by_unrelated_mappings() {
    let fixture = ProviderFixture::new();
    let mut scene = BindingScene::new();
    let children: Vec<_> = (0..6).map(|_| OwnedStoppedChild::new()).collect();
    for (index, child) in children[..5].iter().enumerate() {
        let caller = scene.admit(child.id(), 100 + index as u64);
        scene.map(caller, child.id(), 200 + index as u64);
    }
    let lane =
        AttestedSemanticLane::start(fixture.subset(), &Scope::System, BackendSelection::Auto)
            .unwrap();
    let pin = lane.subset().pins().pinned().next().unwrap();
    let module = ModuleKey::physical(
        pin.key.device.major,
        pin.key.device.minor,
        pin.key.inode,
        Some(pin.sha256.to_owned()),
        pin.path,
    );
    let caller = scene.admit(children[5].id(), 105);
    scene.map_module(caller, children[5].id(), &module, pin.path, 205);
    let attempts = scene
        .coordinator
        .semantic_refresh_attempts(&lane, None, |_| true);
    assert_eq!(
        attempts
            .iter()
            .map(|attempt| attempt.caller)
            .collect::<Vec<_>>(),
        vec![caller],
        "the actual attested pair must reach the unchanged four-attempt service"
    );
    assert_eq!(attempts[0].module.as_ref(), Some(&module));
}

#[test]
fn native_semantic_failed_refresh_attempts_remain_bounded_and_fair() {
    let fixture = ProviderFixture::new();
    let mut scene = BindingScene::new();
    let mut lane =
        AttestedSemanticLane::start(fixture.subset(), &Scope::System, BackendSelection::Auto)
            .unwrap();
    let pin = lane.subset().pins().pinned().next().unwrap();
    let module = ModuleKey::physical(
        pin.key.device.major,
        pin.key.device.minor,
        pin.key.inode,
        Some(pin.sha256.to_owned()),
        pin.path,
    );
    let children: Vec<_> = (0..5).map(|_| OwnedStoppedChild::new()).collect();
    let callers: Vec<_> = children
        .iter()
        .enumerate()
        .map(|(index, child)| {
            let caller = scene.admit(child.id(), 100 + index as u64);
            // Genuine exact mapped candidates still consume one slot when
            // their owner/H0 refresh refuses to establish current authority.
            scene.map_module(caller, child.id(), &module, pin.path, 200 + index as u64);
            caller
        })
        .collect();
    let first = scene
        .coordinator
        .semantic_refresh_attempts(&lane, None, |_| true);
    assert_eq!(first.len(), 4);
    assert!(
        first
            .iter()
            .all(|attempt| attempt.module.as_ref() == Some(&module))
    );
    assert_eq!(
        first
            .iter()
            .map(|attempt| attempt.caller)
            .collect::<Vec<_>>(),
        callers[..4]
    );
    for attempt in &first {
        let pid = scene
            .coordinator
            .adapter()
            .record(attempt.caller)
            .unwrap()
            .pid;
        let pin = scene
            .coordinator
            .adapter()
            .live_pin(pid)
            .unwrap()
            .1
            .try_clone()
            .unwrap();
        assert!(
            lane.prepare_caller_admission(Arc::new(pin), attempt.slot, &module, |bytes| {
                scene.coordinator.registry().reserve_semantic_storage(bytes)
            })
            .is_err(),
            "a shell lane without H0 I/O cannot mint current owner proof"
        );
    }
    assert_eq!(scene.coordinator.semantic_bindings().len(), 0);
    let second = scene
        .coordinator
        .semantic_refresh_attempts(&lane, None, |_| true);
    assert_eq!(second.len(), 4);
    assert_eq!(second[0].caller, callers[4]);
    assert!(
        scene
            .coordinator
            .semantic_refresh_attempts(&lane, None, |_| false)
            .is_empty()
    );
    let mut charged = 0;
    assert!(
        scene
            .coordinator
            .semantic_refresh_attempts(&lane, None, |units| {
                charged += units;
                charged <= 6
            })
            .is_empty(),
        "partial traversal charge exhaustion cannot dispatch a refresh"
    );
}

/// Terminal never-admitted disclosure: a retired caller with a
/// subset edge and no registered instance counts exactly once; a
/// repeated terminal call stays silent.
#[test]
fn retired_subset_edged_callers_without_instances_count_as_never_admitted() {
    let fixture = ProviderFixture::new();
    let mut scene = BindingScene::new();
    let lane =
        AttestedSemanticLane::start(fixture.subset(), &Scope::System, BackendSelection::Auto)
            .unwrap();
    let pin = lane.subset().pins().pinned().next().unwrap();
    let module = ModuleKey::physical(
        pin.key.device.major,
        pin.key.device.minor,
        pin.key.inode,
        Some(pin.sha256.to_owned()),
        pin.path,
    );
    let child = OwnedStoppedChild::new();
    let caller = scene.admit(child.id(), 100);
    scene.map_module(caller, child.id(), &module, pin.path, 200);
    drop(child);
    scene.coordinator.adapter_mut().reconcile(
        &std::collections::BTreeSet::new(),
        &mut |_| ImageAuthority::ScanPinned,
        300,
    );
    scene.coordinator.commit_batch(false).unwrap();
    assert!(
        scene.coordinator.adapter().record(caller).unwrap().retired,
        "the reaped child retires"
    );
    assert!(scene.coordinator.note_callers_never_admitted(&lane));
    scene.coordinator.commit_batch(false).unwrap();
    let gaps = scene.coordinator.registry().gaps();
    let found = gaps
        .iter()
        .find(|gap| {
            gap.subject
                == crate::discovery::engine::inventory_coordinator::CALLERS_NEVER_ADMITTED_SUBJECT
        })
        .expect("the terminal call discloses the counted gap");
    assert!(
        found.reason.contains("1 caller(s)"),
        "the gap counts the missed caller: {}",
        found.reason
    );
    assert!(
        !scene.coordinator.note_callers_never_admitted(&lane),
        "a repeated terminal call stays silent"
    );
}

/// Terminal never-admitted disclosure across the departed fold: a
/// retired subset-edged caller folded before the terminal call still
/// counts exactly once through its carried contribution.
#[test]
fn folded_callers_still_count_as_never_admitted_at_terminal() {
    let fixture = ProviderFixture::new();
    let mut scene = BindingScene::new();
    let lane =
        AttestedSemanticLane::start(fixture.subset(), &Scope::System, BackendSelection::Auto)
            .unwrap();
    let pin = lane.subset().pins().pinned().next().unwrap();
    let module = ModuleKey::physical(
        pin.key.device.major,
        pin.key.device.minor,
        pin.key.inode,
        Some(pin.sha256.to_owned()),
        pin.path,
    );
    let child = OwnedStoppedChild::new();
    let caller = scene.admit(child.id(), 100);
    scene.map_module(caller, child.id(), &module, pin.path, 200);
    drop(child);
    scene.coordinator.adapter_mut().reconcile(
        &std::collections::BTreeSet::new(),
        &mut |_| ImageAuthority::ScanPinned,
        300,
    );
    scene.coordinator.commit_batch(false).unwrap();
    assert!(
        scene.coordinator.adapter().record(caller).unwrap().retired,
        "the reaped child retires"
    );
    scene.coordinator.note_rendered_callers(&[caller]);
    assert_eq!(
        scene
            .coordinator
            .retire_rendered_callers(301, Some(lane.subset()))
            .retired,
        1,
        "the retired caller folds before the terminal call"
    );
    assert!(
        scene.coordinator.adapter().record(caller).is_none(),
        "no adapter row survives the fold"
    );
    assert!(scene.coordinator.note_callers_never_admitted(&lane));
    scene.coordinator.commit_batch(false).unwrap();
    let gaps = scene.coordinator.registry().gaps();
    let found = gaps
        .iter()
        .find(|gap| {
            gap.subject
                == crate::discovery::engine::inventory_coordinator::CALLERS_NEVER_ADMITTED_SUBJECT
        })
        .expect("the terminal call discloses the counted gap");
    assert!(
        found.reason.contains("1 caller(s)"),
        "the gap counts the folded caller: {}",
        found.reason
    );
}

/// A retired subset-edged caller with a registered instance was
/// admitted: the never-admitted disclosure stays silent.
#[test]
fn instanced_retired_callers_stay_silent_for_never_admitted() {
    let fixture = ProviderFixture::new();
    let mut scene = BindingScene::new();
    let lane =
        AttestedSemanticLane::start(fixture.subset(), &Scope::System, BackendSelection::Auto)
            .unwrap();
    let pin = lane.subset().pins().pinned().next().unwrap();
    let module = ModuleKey::physical(
        pin.key.device.major,
        pin.key.device.minor,
        pin.key.inode,
        Some(pin.sha256.to_owned()),
        pin.path,
    );
    let child = OwnedStoppedChild::new();
    let caller = scene.admit(child.id(), 100);
    scene.map_module(caller, child.id(), &module, pin.path, 200);
    let domain = crate::attach::capture::NativeDomainId::try_mint().expect("a fresh test domain");
    let image = p11scope_ebpf_common::ImageIdentity {
        task_cookie: 6071428351,
        exec_id: 824619,
    };
    let key = crate::discovery::caller_registry::instance_input::InstanceKey::scripted(
        domain,
        image,
        crate::discovery::instances::InstanceId::from_raw(745021),
        module,
    );
    scene.coordinator.registry_mut().note_instance(
        crate::discovery::caller_registry::instance_input::AdmittedInstance::scripted(key, caller),
    );
    drop(child);
    scene.coordinator.adapter_mut().reconcile(
        &std::collections::BTreeSet::new(),
        &mut |_| ImageAuthority::ScanPinned,
        300,
    );
    scene.coordinator.commit_batch(false).unwrap();
    assert!(
        scene.coordinator.adapter().record(caller).unwrap().retired,
        "the reaped child retires"
    );
    assert!(
        !scene.coordinator.note_callers_never_admitted(&lane),
        "an instanced caller was admitted"
    );
}

/// A live subset-edged caller without an instance is not missed yet:
/// the run ended before admission, not the caller.
#[test]
fn live_uninstanced_callers_stay_silent_for_never_admitted() {
    let fixture = ProviderFixture::new();
    let mut scene = BindingScene::new();
    let lane =
        AttestedSemanticLane::start(fixture.subset(), &Scope::System, BackendSelection::Auto)
            .unwrap();
    let pin = lane.subset().pins().pinned().next().unwrap();
    let module = ModuleKey::physical(
        pin.key.device.major,
        pin.key.device.minor,
        pin.key.inode,
        Some(pin.sha256.to_owned()),
        pin.path,
    );
    let child = OwnedStoppedChild::new();
    let caller = scene.admit(child.id(), 100);
    scene.map_module(caller, child.id(), &module, pin.path, 200);
    scene.coordinator.commit_batch(false).unwrap();
    assert!(
        !scene.coordinator.adapter().record(caller).unwrap().retired,
        "the child stays live"
    );
    assert!(
        !scene.coordinator.note_callers_never_admitted(&lane),
        "a live caller is not a miss"
    );
}

/// A retired caller edged only to a non-subset module never fell in
/// the lane's scope: the never-admitted disclosure stays silent.
#[test]
fn retired_non_subset_edged_callers_stay_silent_for_never_admitted() {
    let fixture = ProviderFixture::new();
    let mut scene = BindingScene::new();
    let lane =
        AttestedSemanticLane::start(fixture.subset(), &Scope::System, BackendSelection::Auto)
            .unwrap();
    let other = ModuleKey::physical(9, 9, 999, Some("ab".repeat(32)), "/other-provider.so");
    let child = OwnedStoppedChild::new();
    let caller = scene.admit(child.id(), 100);
    scene.map_module(caller, child.id(), &other, "/other-provider.so", 200);
    drop(child);
    scene.coordinator.adapter_mut().reconcile(
        &std::collections::BTreeSet::new(),
        &mut |_| ImageAuthority::ScanPinned,
        300,
    );
    scene.coordinator.commit_batch(false).unwrap();
    assert!(
        scene.coordinator.adapter().record(caller).unwrap().retired,
        "the reaped child retires"
    );
    assert!(
        !scene.coordinator.note_callers_never_admitted(&lane),
        "a non-subset edge is out of scope"
    );
}

/// A retired caller with no provider edge is a discovery-level miss,
/// not a semantic one: the never-admitted disclosure stays silent.
#[test]
fn retired_edgeless_callers_stay_silent_for_never_admitted() {
    let fixture = ProviderFixture::new();
    let mut scene = BindingScene::new();
    let lane =
        AttestedSemanticLane::start(fixture.subset(), &Scope::System, BackendSelection::Auto)
            .unwrap();
    let child = OwnedStoppedChild::new();
    let caller = scene.admit(child.id(), 100);
    drop(child);
    scene.coordinator.adapter_mut().reconcile(
        &std::collections::BTreeSet::new(),
        &mut |_| ImageAuthority::ScanPinned,
        300,
    );
    scene.coordinator.commit_batch(false).unwrap();
    assert!(
        scene.coordinator.adapter().record(caller).unwrap().retired,
        "the reaped child retires"
    );
    assert!(
        !scene.coordinator.note_callers_never_admitted(&lane),
        "an edgeless caller is not a semantic miss"
    );
}

/// Terminal admitted-without-joins disclosure: a retired caller with
/// a subset instance and zero joined calls counts exactly once; a
/// repeated terminal call stays silent. The instance excludes it
/// from the never-admitted disclosure.
#[test]
fn retired_subset_instanced_callers_without_joins_count_as_admitted_without_joins() {
    let fixture = ProviderFixture::new();
    let mut scene = BindingScene::new();
    let lane =
        AttestedSemanticLane::start(fixture.subset(), &Scope::System, BackendSelection::Auto)
            .unwrap();
    let pin = lane.subset().pins().pinned().next().unwrap();
    let module = ModuleKey::physical(
        pin.key.device.major,
        pin.key.device.minor,
        pin.key.inode,
        Some(pin.sha256.to_owned()),
        pin.path,
    );
    let child = OwnedStoppedChild::new();
    let caller = scene.admit(child.id(), 100);
    scene.map_module(caller, child.id(), &module, pin.path, 200);
    let domain = crate::attach::capture::NativeDomainId::try_mint().expect("a fresh test domain");
    let image = p11scope_ebpf_common::ImageIdentity {
        task_cookie: 6071428351,
        exec_id: 824619,
    };
    let key = crate::discovery::caller_registry::instance_input::InstanceKey::scripted(
        domain,
        image,
        crate::discovery::instances::InstanceId::from_raw(745021),
        module,
    );
    scene.coordinator.registry_mut().note_instance(
        crate::discovery::caller_registry::instance_input::AdmittedInstance::scripted(key, caller),
    );
    drop(child);
    scene.coordinator.adapter_mut().reconcile(
        &std::collections::BTreeSet::new(),
        &mut |_| ImageAuthority::ScanPinned,
        300,
    );
    scene.coordinator.commit_batch(false).unwrap();
    assert!(
        scene.coordinator.adapter().record(caller).unwrap().retired,
        "the reaped child retires"
    );
    assert!(
        !scene.coordinator.note_callers_never_admitted(&lane),
        "an instanced caller is not never-admitted"
    );
    assert!(scene.coordinator.note_admitted_callers_without_joins(&lane));
    scene.coordinator.commit_batch(false).unwrap();
    let gaps = scene.coordinator.registry().gaps();
    let found = gaps
        .iter()
        .find(|gap| {
            gap.subject
                == crate::discovery::engine::inventory_coordinator::ADMITTED_CALLERS_WITHOUT_JOINS_SUBJECT
        })
        .expect("the terminal call discloses the counted gap");
    assert!(
        found.reason.contains("1 admitted caller(s)"),
        "the gap counts the missed caller: {}",
        found.reason
    );
    assert!(
        !scene.coordinator.note_admitted_callers_without_joins(&lane),
        "a repeated terminal call stays silent"
    );
}

/// A retired subset-instanced caller with a joined call contributed
/// a row: both terminal disclosures stay silent.
#[test]
fn instanced_callers_with_joins_stay_silent_for_admitted_without_joins() {
    let fixture = ProviderFixture::new();
    let mut scene = BindingScene::new();
    let lane =
        AttestedSemanticLane::start(fixture.subset(), &Scope::System, BackendSelection::Auto)
            .unwrap();
    let pin = lane.subset().pins().pinned().next().unwrap();
    let module = ModuleKey::physical(
        pin.key.device.major,
        pin.key.device.minor,
        pin.key.inode,
        Some(pin.sha256.to_owned()),
        pin.path,
    );
    let child = OwnedStoppedChild::new();
    let caller = scene.admit(child.id(), 100);
    scene.map_module(caller, child.id(), &module, pin.path, 200);
    let domain = crate::attach::capture::NativeDomainId::try_mint().expect("a fresh test domain");
    let image = p11scope_ebpf_common::ImageIdentity {
        task_cookie: 6071428352,
        exec_id: 824620,
    };
    let key = crate::discovery::caller_registry::instance_input::InstanceKey::scripted(
        domain,
        image,
        crate::discovery::instances::InstanceId::from_raw(745022),
        module,
    );
    scene.coordinator.registry_mut().note_instance(
        crate::discovery::caller_registry::instance_input::AdmittedInstance::scripted(
            key.clone(),
            caller,
        ),
    );
    scene.coordinator.registry_mut().observe_instance_semantic(
        crate::discovery::caller_registry::instance_input::AdmittedInstanceCall::scripted(
            key,
            caller,
            1,
            crate::semantics_edge::SemanticCall {
                function: "C_Sign".into(),
                rv: 0,
                session: 7,
                mechanism: 1,
                capture: p11scope_ebpf_common::capture::MECHANISM_VALUE
                    | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
                ..crate::semantics_edge::SemanticCall::default()
            },
        ),
    );
    scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .find(|row| row.caller == caller)
            .expect("the observed call retains an edge")
            .api_returns,
        Some(1),
        "the scripted call joins"
    );
    drop(child);
    scene.coordinator.adapter_mut().reconcile(
        &std::collections::BTreeSet::new(),
        &mut |_| ImageAuthority::ScanPinned,
        300,
    );
    scene.coordinator.commit_batch(false).unwrap();
    assert!(
        scene.coordinator.adapter().record(caller).unwrap().retired,
        "the reaped child retires"
    );
    assert!(
        !scene.coordinator.note_callers_never_admitted(&lane),
        "an instanced caller is not never-admitted"
    );
    assert!(
        !scene.coordinator.note_admitted_callers_without_joins(&lane),
        "a caller with a joined call contributed"
    );
}

/// A live subset-instanced caller without joins is not missed yet:
/// the run ended before its calls, not the caller.
#[test]
fn live_instanced_callers_without_joins_stay_silent_for_admitted_without_joins() {
    let fixture = ProviderFixture::new();
    let mut scene = BindingScene::new();
    let lane =
        AttestedSemanticLane::start(fixture.subset(), &Scope::System, BackendSelection::Auto)
            .unwrap();
    let pin = lane.subset().pins().pinned().next().unwrap();
    let module = ModuleKey::physical(
        pin.key.device.major,
        pin.key.device.minor,
        pin.key.inode,
        Some(pin.sha256.to_owned()),
        pin.path,
    );
    let child = OwnedStoppedChild::new();
    let caller = scene.admit(child.id(), 100);
    scene.map_module(caller, child.id(), &module, pin.path, 200);
    let domain = crate::attach::capture::NativeDomainId::try_mint().expect("a fresh test domain");
    let image = p11scope_ebpf_common::ImageIdentity {
        task_cookie: 6071428353,
        exec_id: 824621,
    };
    let key = crate::discovery::caller_registry::instance_input::InstanceKey::scripted(
        domain,
        image,
        crate::discovery::instances::InstanceId::from_raw(745023),
        module,
    );
    scene.coordinator.registry_mut().note_instance(
        crate::discovery::caller_registry::instance_input::AdmittedInstance::scripted(key, caller),
    );
    scene.coordinator.commit_batch(false).unwrap();
    assert!(
        !scene.coordinator.adapter().record(caller).unwrap().retired,
        "the child stays live"
    );
    assert!(
        !scene.coordinator.note_admitted_callers_without_joins(&lane),
        "a live caller is not a miss"
    );
}

/// A retired caller instanced only on a non-subset module never fell
/// in the lane's scope: both terminal disclosures stay silent.
#[test]
fn retired_foreign_instanced_callers_stay_silent_for_admitted_without_joins() {
    let fixture = ProviderFixture::new();
    let mut scene = BindingScene::new();
    let lane =
        AttestedSemanticLane::start(fixture.subset(), &Scope::System, BackendSelection::Auto)
            .unwrap();
    let other = ModuleKey::physical(9, 9, 999, Some("ab".repeat(32)), "/other-provider.so");
    let child = OwnedStoppedChild::new();
    let caller = scene.admit(child.id(), 100);
    scene.map_module(caller, child.id(), &other, "/other-provider.so", 200);
    let domain = crate::attach::capture::NativeDomainId::try_mint().expect("a fresh test domain");
    let image = p11scope_ebpf_common::ImageIdentity {
        task_cookie: 6071428354,
        exec_id: 824622,
    };
    let key = crate::discovery::caller_registry::instance_input::InstanceKey::scripted(
        domain,
        image,
        crate::discovery::instances::InstanceId::from_raw(745024),
        other,
    );
    scene.coordinator.registry_mut().note_instance(
        crate::discovery::caller_registry::instance_input::AdmittedInstance::scripted(key, caller),
    );
    drop(child);
    scene.coordinator.adapter_mut().reconcile(
        &std::collections::BTreeSet::new(),
        &mut |_| ImageAuthority::ScanPinned,
        300,
    );
    scene.coordinator.commit_batch(false).unwrap();
    assert!(
        scene.coordinator.adapter().record(caller).unwrap().retired,
        "the reaped child retires"
    );
    assert!(
        !scene.coordinator.note_callers_never_admitted(&lane),
        "a non-subset edge is out of scope"
    );
    assert!(
        !scene.coordinator.note_admitted_callers_without_joins(&lane),
        "a foreign instance is out of scope"
    );
}

/// A retired subset-edged caller instanced only elsewhere was never
/// admitted to the observed provider set: the never-admitted
/// disclosure counts it, the without-joins disclosure stays silent.
#[test]
fn retired_subset_edged_callers_with_only_foreign_instances_count_as_never_admitted() {
    let fixture = ProviderFixture::new();
    let mut scene = BindingScene::new();
    let lane =
        AttestedSemanticLane::start(fixture.subset(), &Scope::System, BackendSelection::Auto)
            .unwrap();
    let pin = lane.subset().pins().pinned().next().unwrap();
    let module = ModuleKey::physical(
        pin.key.device.major,
        pin.key.device.minor,
        pin.key.inode,
        Some(pin.sha256.to_owned()),
        pin.path,
    );
    let other = ModuleKey::physical(9, 9, 999, Some("ab".repeat(32)), "/other-provider.so");
    let child = OwnedStoppedChild::new();
    let caller = scene.admit(child.id(), 100);
    scene.map_module(caller, child.id(), &module, pin.path, 200);
    scene.map_module(caller, child.id(), &other, "/other-provider.so", 210);
    let domain = crate::attach::capture::NativeDomainId::try_mint().expect("a fresh test domain");
    let image = p11scope_ebpf_common::ImageIdentity {
        task_cookie: 6071428355,
        exec_id: 824623,
    };
    let key = crate::discovery::caller_registry::instance_input::InstanceKey::scripted(
        domain,
        image,
        crate::discovery::instances::InstanceId::from_raw(745025),
        other,
    );
    scene.coordinator.registry_mut().note_instance(
        crate::discovery::caller_registry::instance_input::AdmittedInstance::scripted(key, caller),
    );
    drop(child);
    scene.coordinator.adapter_mut().reconcile(
        &std::collections::BTreeSet::new(),
        &mut |_| ImageAuthority::ScanPinned,
        300,
    );
    scene.coordinator.commit_batch(false).unwrap();
    assert!(
        scene.coordinator.adapter().record(caller).unwrap().retired,
        "the reaped child retires"
    );
    assert!(
        !scene.coordinator.note_admitted_callers_without_joins(&lane),
        "a foreign instance is out of scope"
    );
    assert!(scene.coordinator.note_callers_never_admitted(&lane));
    scene.coordinator.commit_batch(false).unwrap();
    let gaps = scene.coordinator.registry().gaps();
    let found = gaps
        .iter()
        .find(|gap| {
            gap.subject
                == crate::discovery::engine::inventory_coordinator::CALLERS_NEVER_ADMITTED_SUBJECT
        })
        .expect("the terminal call discloses the counted gap");
    assert!(
        found.reason.contains("1 caller(s)"),
        "the gap counts the missed caller: {}",
        found.reason
    );
}

/// Terminal refused-admission disclosure: a retired caller with a
/// subset edge, no registered instance and a refused registration
/// counts exactly once in the refused gap, never as a timing miss;
/// a repeated terminal call stays silent.
#[test]
fn retired_subset_edged_callers_with_refused_registrations_count_as_refused_admission() {
    let fixture = ProviderFixture::new();
    let mut scene = BindingScene::new();
    let lane =
        AttestedSemanticLane::start(fixture.subset(), &Scope::System, BackendSelection::Auto)
            .unwrap();
    let pin = lane.subset().pins().pinned().next().unwrap();
    let module = ModuleKey::physical(
        pin.key.device.major,
        pin.key.device.minor,
        pin.key.inode,
        Some(pin.sha256.to_owned()),
        pin.path,
    );
    // Two callers race one instance key: the first registers, the
    // second refuses caller-unbound.
    let first = OwnedStoppedChild::new();
    let second = OwnedStoppedChild::new();
    let caller_a = scene.admit(first.id(), 100);
    let caller_b = scene.admit(second.id(), 110);
    scene.map_module(caller_a, first.id(), &module, pin.path, 200);
    scene.map_module(caller_b, second.id(), &module, pin.path, 210);
    let domain = crate::attach::capture::NativeDomainId::try_mint().expect("a fresh test domain");
    let image = p11scope_ebpf_common::ImageIdentity {
        task_cookie: 6071428351,
        exec_id: 824619,
    };
    let key = crate::discovery::caller_registry::instance_input::InstanceKey::scripted(
        domain,
        image,
        crate::discovery::instances::InstanceId::from_raw(745021),
        module,
    );
    scene.coordinator.registry_mut().note_instance(
        crate::discovery::caller_registry::instance_input::AdmittedInstance::scripted(
            key.clone(),
            caller_a,
        ),
    );
    scene.coordinator.registry_mut().note_instance(
        crate::discovery::caller_registry::instance_input::AdmittedInstance::scripted(
            key, caller_b,
        ),
    );
    drop(first);
    drop(second);
    scene.coordinator.adapter_mut().reconcile(
        &std::collections::BTreeSet::new(),
        &mut |_| ImageAuthority::ScanPinned,
        300,
    );
    scene.coordinator.commit_batch(false).unwrap();
    assert!(
        scene
            .coordinator
            .adapter()
            .record(caller_b)
            .unwrap()
            .retired,
        "the reaped child retires"
    );
    assert!(
        scene.coordinator.registry().gaps().iter().any(|gap| {
            gap.caller == Some(caller_b)
                && gap.subject == "instance semantics refused"
                && gap.reason == "caller_unbound"
        }),
        "the lost race discloses its named refusal"
    );
    assert!(
        !scene.coordinator.note_callers_never_admitted(&lane),
        "a refused caller is not a timing miss"
    );
    assert!(scene.coordinator.note_callers_refused_admission(&lane));
    scene.coordinator.commit_batch(false).unwrap();
    let gaps = scene.coordinator.registry().gaps();
    let found = gaps
        .iter()
        .find(|gap| {
            gap.subject
                == crate::discovery::engine::inventory_coordinator::CALLERS_REFUSED_ADMISSION_SUBJECT
        })
        .expect("the terminal call discloses the counted gap");
    assert!(
        found.reason.contains("1 caller(s)"),
        "the gap counts the refused caller: {}",
        found.reason
    );
    assert!(
        found.reason.contains("were refused semantic admission"),
        "the gap names the refusal cause, never an exit: {}",
        found.reason
    );
    assert!(
        !scene.coordinator.note_callers_refused_admission(&lane),
        "a repeated terminal call stays silent"
    );
}

/// A retired subset-edged caller with no instance and no refusal is
/// a pure timing miss: the never-admitted disclosure counts it with
/// its exit wording, and the refused-admission disclosure stays
/// silent.
#[test]
fn retired_subset_edged_callers_without_refusals_stay_silent_for_refused_admission() {
    let fixture = ProviderFixture::new();
    let mut scene = BindingScene::new();
    let lane =
        AttestedSemanticLane::start(fixture.subset(), &Scope::System, BackendSelection::Auto)
            .unwrap();
    let pin = lane.subset().pins().pinned().next().unwrap();
    let module = ModuleKey::physical(
        pin.key.device.major,
        pin.key.device.minor,
        pin.key.inode,
        Some(pin.sha256.to_owned()),
        pin.path,
    );
    let child = OwnedStoppedChild::new();
    let caller = scene.admit(child.id(), 100);
    scene.map_module(caller, child.id(), &module, pin.path, 200);
    drop(child);
    scene.coordinator.adapter_mut().reconcile(
        &std::collections::BTreeSet::new(),
        &mut |_| ImageAuthority::ScanPinned,
        300,
    );
    scene.coordinator.commit_batch(false).unwrap();
    assert!(
        scene.coordinator.adapter().record(caller).unwrap().retired,
        "the reaped child retires"
    );
    assert!(scene.coordinator.note_callers_never_admitted(&lane));
    assert!(
        !scene.coordinator.note_callers_refused_admission(&lane),
        "an unrefused caller is not a refusal"
    );
    scene.coordinator.commit_batch(false).unwrap();
    let gaps = scene.coordinator.registry().gaps();
    let found = gaps
        .iter()
        .find(|gap| {
            gap.subject
                == crate::discovery::engine::inventory_coordinator::CALLERS_NEVER_ADMITTED_SUBJECT
        })
        .expect("the terminal call discloses the counted gap");
    assert!(
        found.reason.contains("exited before semantic admission"),
        "the timing miss keeps its exit wording: {}",
        found.reason
    );
}

#[test]
fn native_semantic_refresh_picks_share_one_registry_scan() {
    // Two attested providers, six callers alternating between them. Every
    // (record, object) pair reaches the registry module find: matching
    // pairs yield a candidate, the rest scan every module and match
    // nothing. The four picks must share one scan instead of re-scanning
    // the registry per pick (quadratic at scale: four full scans per
    // call over thousands of records).
    let (_first, _second, subset) = dual_provider_subset();
    let mut scene = BindingScene::new();
    let lane = AttestedSemanticLane::start(subset, &Scope::System, BackendSelection::Auto).unwrap();
    let providers: Vec<(PinnedObjectId, String, ModuleKey, u32)> = lane
        .subset()
        .required()
        .keys()
        .map(|object| {
            let pin = lane
                .subset()
                .pins()
                .pinned()
                .find(|pin| pin.id == *object)
                .expect("each provider has an original held target");
            let slot = lane.subset().required()[object]
                .first()
                .copied()
                .expect("each provider requires a slot");
            (
                *object,
                pin.path.to_owned(),
                ModuleKey::physical(
                    pin.key.device.major,
                    pin.key.device.minor,
                    pin.key.inode,
                    Some(pin.sha256.to_owned()),
                    pin.path,
                ),
                slot,
            )
        })
        .collect();
    assert_eq!(providers.len(), 2);
    let children: Vec<_> = (0..6).map(|_| OwnedStoppedChild::new()).collect();
    let mut admitted = Vec::new();
    for (index, child) in children.iter().enumerate() {
        let caller = scene.admit(child.id(), 100 + index as u64);
        let (object, path, module, _) = &providers[index % 2];
        scene.map_module(caller, child.id(), module, path, 200 + index as u64);
        admitted.push((caller, *object));
    }
    let records = scene.coordinator.adapter().records().count();
    let objects = lane.subset().required().len();
    let modules = scene.coordinator.registry().modules().count();
    let attempts = scene
        .coordinator
        .semantic_refresh_attempts(&lane, None, |_| true);
    // Correctness first: the four smallest (caller, object) candidates in
    // ascending key order, each with its own provider's module and slot. A
    // fast path that returns the wrong picks (or none) must fail here.
    let mut candidates = admitted;
    candidates.sort();
    assert_eq!(attempts.len(), 4, "the service cap still dispatches four");
    for (attempt, (caller, object)) in attempts.iter().zip(&candidates[..4]) {
        assert_eq!(attempt.caller, *caller);
        let (_, _, module, slot) = providers
            .iter()
            .find(|(candidate, _, _, _)| candidate == object)
            .unwrap();
        assert_eq!(attempt.module.as_ref(), Some(module));
        assert_eq!(attempt.slot, *slot);
    }
    // Complexity: one registry scan per (record, object) pair, not one per
    // pick. Four picks over four scans visit roughly four times this
    // ceiling.
    let visits = scene.coordinator.semantic_refresh_find_visits();
    let ceiling = records * objects * modules;
    assert!(
        visits as usize <= ceiling,
        "one shared scan visits each pair once: {visits} <= {ceiling} \
         ({records} records x {objects} objects x {modules} modules)"
    );
}

/// Shared-scan scene for the replay-charging and exhausted-scan twins:
/// two attested providers, six callers alternating between them (the same
/// shape as `native_semantic_refresh_picks_share_one_registry_scan`).
/// Owns the fixtures and stopped children so pins stay live for the call.
struct SharedScanScene {
    _fixtures: (ProviderFixture, ProviderFixture),
    _children: Vec<OwnedStoppedChild>,
    scene: BindingScene,
    lane: AttestedSemanticLane,
    providers: Vec<(PinnedObjectId, String, ModuleKey, u32)>,
    admitted: Vec<(CallerId, PinnedObjectId)>,
}

impl SharedScanScene {
    /// Charge schedule, pinned by the tests below (caller ids ascend in
    /// admit order; even-index callers map the first-minted module):
    /// - pick 1 scans live: entry 5 + 6 record + 12 object + 21 module
    ///   charges (even records visit 1 + 2, odd records 2 + 2) = 44.
    /// - picks resolve the four smallest candidates with visit counts
    ///   1, 2, 1, 2, so replays cost 20, 18, 17: full call = 153.
    /// - the last (record, object) pair is never selected and always
    ///   visits both modules, live or replayed.
    fn build() -> Self {
        let (first, second, subset) = dual_provider_subset();
        let mut scene = BindingScene::new();
        let lane =
            AttestedSemanticLane::start(subset, &Scope::System, BackendSelection::Auto).unwrap();
        let providers: Vec<(PinnedObjectId, String, ModuleKey, u32)> = lane
            .subset()
            .required()
            .keys()
            .map(|object| {
                let pin = lane
                    .subset()
                    .pins()
                    .pinned()
                    .find(|pin| pin.id == *object)
                    .expect("each provider has an original held target");
                let slot = lane.subset().required()[object]
                    .first()
                    .copied()
                    .expect("each provider requires a slot");
                (
                    *object,
                    pin.path.to_owned(),
                    ModuleKey::physical(
                        pin.key.device.major,
                        pin.key.device.minor,
                        pin.key.inode,
                        Some(pin.sha256.to_owned()),
                        pin.path,
                    ),
                    slot,
                )
            })
            .collect();
        assert_eq!(providers.len(), 2);
        let children: Vec<_> = (0..6).map(|_| OwnedStoppedChild::new()).collect();
        let mut admitted = Vec::new();
        for (index, child) in children.iter().enumerate() {
            let caller = scene.admit(child.id(), 100 + index as u64);
            let (object, path, module, _) = &providers[index % 2];
            scene.map_module(caller, child.id(), module, path, 200 + index as u64);
            admitted.push((caller, *object));
        }
        let built = Self {
            _fixtures: (first, second),
            _children: children,
            scene,
            lane,
            providers,
            admitted,
        };
        let records = built.scene.coordinator.adapter().records().count();
        let objects = built.lane.subset().required().len();
        let modules = built.scene.coordinator.registry().modules().count();
        assert_eq!(
            (records, objects, modules),
            (6, 2, 2),
            "the charge schedule below needs this exact scene shape"
        );
        built
    }

    /// Matching (caller, object) pairs in service order.
    fn candidates(&self) -> Vec<(CallerId, PinnedObjectId)> {
        let mut candidates = self.admitted.clone();
        candidates.sort();
        candidates
    }

    /// The expected module and slot for one matching pair.
    fn expect(&self, object: PinnedObjectId) -> (ModuleKey, u32) {
        let (_, _, module, slot) = self
            .providers
            .iter()
            .find(|(candidate, _, _, _)| *candidate == object)
            .unwrap();
        (module.clone(), *slot)
    }

    /// One pick must match the candidate (caller, module, slot) exactly.
    fn check_pick(&self, attempt: &SemanticRefreshAttempt, candidate: (CallerId, PinnedObjectId)) {
        assert_eq!(attempt.caller, candidate.0);
        let (module, slot) = self.expect(candidate.1);
        assert_eq!(attempt.module.as_ref(), Some(&module));
        assert_eq!(attempt.slot, slot);
    }
}

#[test]
fn native_semantic_refresh_replay_charges_match_unshared_scan() {
    // Full budget: the memoised call must pay exactly the unshared-scan
    // schedule — entry 5 + 4 picks x (6 record + 12 object) + module
    // visits 21 + 20 + 18 + 17 = 153 — with 21 live registry visits
    // (pick 1 only; later picks replay). A replay that skipped its
    // charges, or charged the wrong count, pays a different total.
    let mut scene = SharedScanScene::build();
    let mut charged = 0;
    let attempts = scene
        .scene
        .coordinator
        .semantic_refresh_attempts(&scene.lane, None, |units| {
            charged += units;
            true
        });
    let candidates = scene.candidates();
    assert_eq!(attempts.len(), 4, "the service cap still dispatches four");
    for (attempt, candidate) in attempts.iter().zip(candidates.iter().take(4)) {
        scene.check_pick(attempt, *candidate);
    }
    assert_eq!(charged, 153, "replay charges every stored visit");
    assert_eq!(
        scene.scene.coordinator.semantic_refresh_find_visits(),
        21,
        "one live scan; picks 2-4 replay without registry visits"
    );
}

#[test]
fn native_semantic_refresh_replay_exhaustion_returns_prefix() {
    // Budget fails on the last charge of pick 2's scan — a replayed
    // module visit of the last pair (pick-2 end: 44 + 18 + 20 = 82) —
    // so exactly pick 1 survives, with the same pick and charges as the
    // unshared scan. A replay that skipped or under-counted its
    // charges would complete pick 2 and return more than one pick.
    // Budgeted scene first: a mutant that under-charges replay must
    // fail on the picks below (it completes pick 2), not on calibration.
    let mut scene = SharedScanScene::build();
    let mut charged = 0;
    let attempts = scene
        .scene
        .coordinator
        .semantic_refresh_attempts(&scene.lane, None, |units| {
            charged += units;
            charged <= 81
        });
    assert_eq!(
        attempts.len(),
        1,
        "only pick 1 survives a pick-2 replay exhaustion"
    );
    scene.check_pick(&attempts[0], scene.candidates()[0]);
    assert_eq!(
        charged, 82,
        "every charge through the failing replay visit is paid"
    );
    let mut full = SharedScanScene::build();
    let mut full_charged = 0;
    let full_attempts =
        full.scene
            .coordinator
            .semantic_refresh_attempts(&full.lane, None, |units| {
                full_charged += units;
                true
            });
    assert_eq!(full_attempts.len(), 4);
    assert_eq!(
        full_charged, 153,
        "calibration scene pays the full schedule"
    );
}

#[test]
fn native_semantic_refresh_exhausted_scan_is_not_memoised() {
    // Budget fails on the first module visit of the last pair in pick 1
    // (charges before it: 44 - 2 = 42): the exhausted scan returns
    // before memoising, so nothing is picked and the wrong `Some`
    // sentinel from the find closure is never stored. A fresh budget
    // then re-scans live and resolves all four picks correctly.
    let mut scene = SharedScanScene::build();
    let mut charged = 0;
    let attempts = scene
        .scene
        .coordinator
        .semantic_refresh_attempts(&scene.lane, None, |units| {
            charged += units;
            charged <= 42
        });
    assert!(
        attempts.is_empty(),
        "an exhausted pick-1 scan picks nothing"
    );
    assert_eq!(charged, 43, "the failing module visit is still charged");
    assert_eq!(
        scene.scene.coordinator.semantic_refresh_find_visits(),
        20,
        "19 earlier visits plus the exhausted one"
    );
    // No pick means the cursor never advanced, so a fresh budget serves
    // the whole selection from the start: 21 more live visits (nothing
    // was memoised) and the same four picks as a fresh scene.
    let mut fresh = 0;
    let attempts = scene
        .scene
        .coordinator
        .semantic_refresh_attempts(&scene.lane, None, |units| {
            fresh += units;
            true
        });
    let candidates = scene.candidates();
    assert_eq!(attempts.len(), 4);
    for (attempt, candidate) in attempts.iter().zip(candidates.iter().take(4)) {
        scene.check_pick(attempt, *candidate);
    }
    assert_eq!(fresh, 153, "the re-run pays the full schedule again");
    assert_eq!(
        scene.scene.coordinator.semantic_refresh_find_visits(),
        41,
        "the re-run re-scans every pair live"
    );
}

#[test]
fn native_semantic_single_provider_refresh_target_preserved() {
    set_sight(1_005);
    let fixture = ProviderFixture::new();
    let mut scene = BindingScene::new();
    let pid = std::process::id();
    let child = OwnedStoppedChild::new();
    let lane =
        AttestedSemanticLane::start(fixture.subset(), &Scope::Pid(pid), BackendSelection::Auto)
            .expect("shell lane starts over one provider");
    let detailed = lane.domain();
    scene.coordinator.note_extend_receipt(
        &ExtendReceipt {
            activated_roots: true,
            exec_coverage: Some(ExecCoverage::scripted(detailed, 0)),
            ..ExtendReceipt::default()
        },
        crate::discovery::engine::inventory_coordinator::ReceiptKind::Pass,
    );
    // Retained physical identity and digest select the provider. The
    // registry path may differ from the attachment FD path.
    let subset = lane.subset();
    let slot = subset
        .required()
        .values()
        .flat_map(|slots| slots.iter().copied())
        .next()
        .expect("one provider has required slots");
    let object = subset
        .plan()
        .slots
        .iter()
        .find(|slot_info| slot_info.index == slot)
        .expect("required slot is planned")
        .object;
    let attach = subset
        .pins()
        .attach_path_for(object)
        .expect("required provider stays pinned")
        .to_string_lossy()
        .into_owned();
    let pin = subset.pins().pinned().find(|pin| pin.id == object).unwrap();
    let module = ModuleKey::physical(
        pin.key.device.major,
        pin.key.device.minor,
        pin.key.inode,
        Some(pin.sha256.to_owned()),
        pin.path,
    );
    let foreign = ModuleKey::physical(7, 7, 778, None, "/task3/foreign.so");
    let caller = scene.admit(pid, 7_000);
    let stranger = scene.admit(child.id(), 7_001);
    scene.map_module(caller, pid, &module, &attach, 7_100);
    scene.map_module(stranger, child.id(), &foreign, &attach, 7_101);
    scene.answer(pid, detailed, 100);
    scene.answer(child.id(), detailed, 101);
    scene.bind_image(
        detailed,
        vec![(100, 1, pid, 7_200), (101, 1, child.id(), 7_201)],
        7_300,
    );
    set_sight(7_100);
    // An equal pathname carrying a foreign inode remains unresolvable.
    let expected = module.clone();
    assert_eq!(
        crate::inventory::refresh_target_for_candidate(&scene.coordinator, &lane, caller),
        Some((slot, expected.clone())),
        "single-provider resolution requires the retained physical target"
    );
    assert_eq!(
        crate::inventory::refresh_target_for_candidate(&scene.coordinator, &lane, stranger),
        None,
        "a caller without the provider mapping stays unresolvable"
    );
    // The binds are unchanged: the mapped caller binds, and the
    // stranger's attempt refuses exactly as the old refresh attempt did.
    let image = ImageIdentity {
        task_cookie: 100,
        exec_id: 1,
    };
    assert_eq!(scene.bind(caller, &expected, detailed, image), Ok(()));
    assert_eq!(
        scene.bind(
            stranger,
            &expected,
            detailed,
            ImageIdentity {
                task_cookie: 101,
                exec_id: 1
            }
        ),
        Err(SemanticBindingRefusal::MappingIncomplete),
        "the stranger's bind attempt refuses exactly as before"
    );
    assert_eq!(scene.coordinator.semantic_bindings().len(), 1);
}

// ---- H6 slice 3: runtime recovery and names ----

use crate::discovery::caller_registry::{BudgetRefusal, CallerEvent};

/// H6 slice 3: one witness wave (read, drain, read) with published events.
/// Mirrors `bind_image` but returns every native event (proven EXEC
/// transitions retire here) instead of discarding the receipts.
fn h6_witness_batch(domain: NativeDomainId, rows: Vec<WitnessRow>, at_ns: u64) -> WitnessBatch {
    WitnessBatch {
        domain,
        phase: CapturePhase::Active,
        rows,
        integrity: Vec::new(),
        integrity_total: 0,
        visited: 0,
        sweep_completed: true,
        sweeps_completed: 1,
        row_bound_reached: false,
        deadline_reached: false,
        read_failures: Vec::new(),
        unrecorded_rows: 0,
        sweep_gaps: false,
        counts: Vec::new(),
        refresh_sweep_completed: true,
        refresh_sweep_gaps: false,
        refresh_deadline_reached: false,
        refresh_sweeps_completed: 1,
        seen_rows: 0,
        pair_limit: 65_536,
        health: CaptureHealth {
            discovery_counters: Some([0; 5]),
            ..CaptureHealth::default()
        },
        health_regression: None,
        health_unproven: None,
        health_baseline_ns: 0,
        health_read_ns: at_ns,
        rows_anchor_ns: at_ns + 1,
        rows_read_ns: at_ns + 1,
        counts_read_ns: at_ns + 1,
        changed_objects: Vec::new(),
        custody: ScopeCustody::System,
        custody_proven_ns: None,
        lifecycle_proven_ns: u64::MAX,
        lifecycle_loss: None,
        unsettled: false,
    }
}

/// H6 slice 3: one witness wave over an explicit coordinator and
/// identity, returning every native event.
fn h6_native_wave(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    identity: &mut ScriptedPidIdentity,
    domain: NativeDomainId,
    rows: Vec<(u64, u64, u32, u64)>,
    at_ns: u64,
) -> Vec<CallerEvent> {
    let rows = rows
        .into_iter()
        .map(|(ticket, exec, tgid, t0)| {
            WitnessRow::scripted(
                domain,
                ticket,
                exec,
                AttachObjectId::scripted(0),
                EndpointId(0),
                tgid,
                t0,
            )
        })
        .collect();
    let mut events = Vec::new();
    let receipt = coordinator.stage_native(
        NativeBatch::Witness(Box::new(h6_witness_batch(domain, rows, at_ns))),
        identity,
        at_ns + 2,
    );
    events.extend(receipt.events);
    let batch = DiscoveryBatch::scripted(domain, Vec::new(), at_ns + 10);
    let receipt = coordinator.stage_native(NativeBatch::Lifecycle(batch), identity, at_ns + 11);
    events.extend(receipt.events);
    let receipt = coordinator.stage_native(
        NativeBatch::Witness(Box::new(h6_witness_batch(domain, Vec::new(), at_ns + 20))),
        identity,
        at_ns + 22,
    );
    events.extend(receipt.events);
    coordinator.commit_batch(false).unwrap();
    events
}

fn h6_wave(
    conv: &mut ConversionScene,
    domain: NativeDomainId,
    rows: Vec<(u64, u64, u32, u64)>,
    at_ns: u64,
) -> Vec<CallerEvent> {
    let scene = &mut conv.scene;
    h6_native_wave(
        &mut scene.coordinator,
        &mut scene.identity,
        domain,
        rows,
        at_ns,
    )
}

/// H6 slice 3: map one more caller onto the scene's provider module, the
/// way `BindingScene::map` maps the first caller.
fn h6_map(conv: &mut ConversionScene, caller: CallerId, pid: u32, at_ns: u64) {
    let module = conv.scene.module.clone();
    let info = ModuleInfo {
        path: "/task3/provider.so".into(),
        key: module,
        double_loaded: false,
        build_id: None,
        identity_source: Some("task3".into()),
        admission: AdmissionState::Admitted,
        admission_class: Some("exact".into()),
        admission_endpoints: Some(1),
        admission_reasons: Vec::new(),
    };
    conv.scene
        .coordinator
        .registry_mut()
        .note_mapping(caller, pid, info, at_ns);
    conv.scene.coordinator.commit_batch(false).unwrap();
}

/// H6 slice 3: register one exact instance under an explicit caller
/// binding (the scene helper always uses the original caller).
fn h6_register(
    conv: &mut ConversionScene,
    caller: CallerId,
    coverage: &LaneCoverage,
    router: InstanceId,
    observed_ns: u64,
    boundary: Option<u64>,
) {
    let input = {
        let binding = conv
            .scene
            .coordinator
            .semantic_bindings()
            .get(caller)
            .unwrap();
        admit_registration_from_coverage(
            coverage,
            binding,
            conv.lane.subset(),
            router,
            observed_ns,
            boundary,
        )
        .expect("scripted coverage registers")
    };
    conv.scene.coordinator.registry_mut().note_instance(input);
}

/// H6 slice 3: feed one converted call under an explicit caller binding.
fn h6_feed(
    conv: &mut ConversionScene,
    caller: CallerId,
    evidence: CallEvidence,
    standing: CallStanding<'_>,
    barrier: Option<u64>,
) {
    let input = {
        let binding = conv
            .scene
            .coordinator
            .semantic_bindings()
            .get(caller)
            .unwrap();
        admit_call_from_evidence(evidence, binding, conv.lane.subset(), standing, barrier)
            .expect("scripted evidence converts")
    };
    conv.scene
        .coordinator
        .registry_mut()
        .observe_instance_semantic(input);
}

fn h6_successor_image(exec_id: u64) -> ImageIdentity {
    ImageIdentity {
        task_cookie: 7,
        exec_id,
    }
}

/// H6 slice 3 H3 control (slice-2 review minor 8): a failed exec mints no
/// S1 physical-gap cut. Failed execs emit no coordinator signal (the
/// producer hooks `sched_process_exec`, success-only), so the lane records
/// no gap, carries no barrier, and the in-flight operation still matches
/// its return. The successful twin proves this test can see a cut.
#[test]
fn automatic_exec_failed_exec_mints_no_h3_cut() {
    let mut conv = ConversionScene::new();
    let r0 = conv.ids[0];

    // An in-flight Init stages before the failed exec attempt.
    let coverage = conv.coverage(vec![r0]);
    conv.register(&coverage, r0, 100, None);
    conv.feed(
        conv.evidence(1, r0, conv.init_slot, conv.init_event(110)),
        CallStanding::Current(&coverage),
        None,
    );

    // The failed exec: no transition, no lifecycle signal, only ordinary
    // service around it. A failed leader/nonleader exec produces no
    // successor, no cut and no rearm.
    conv.scene.drain(conv.detailed(), 1_100);
    conv.commit_with_lane();
    assert!(
        conv.lane.take_recorded_gaps().is_empty(),
        "a failed exec mints no physical-gap cut"
    );
    assert_eq!(
        conv.lane.take_last_conversion_barrier(),
        None,
        "a failed exec carries no timeline boundary"
    );

    // The original in-flight return still matches and the pair completes
    // cleanly, with no loss disclosed.
    conv.feed(
        conv.evidence(2, r0, conv.sign_slot, conv.sign_event(120)),
        CallStanding::Current(&coverage),
        None,
    );
    conv.commit_with_lane();
    assert_eq!(conv.edge_rows(), vec![(Some(2), 0, false, 1, 1)]);
    assert!(conv.lane.take_recorded_gaps().is_empty());

    // Successful twin: genuine uncertainty mints exactly one cut, and the
    // boundary fences a late call. This leg proves the control above is
    // not vacuous: the same scene mints and fences when proof requires it.
    conv.prove_and_mark_tail();
    conv.lane.script_cut_barrier(9);
    conv.commit_with_lane();
    assert_eq!(
        conv.lane.take_recorded_gaps().len(),
        1,
        "genuine uncertainty mints exactly one cut"
    );
    assert_eq!(
        conv.lane.take_last_conversion_barrier(),
        Some(9),
        "the cut carries its timeline boundary"
    );
    conv.feed(
        conv.evidence(1, r0, conv.init_slot, conv.init_event(610)),
        CallStanding::Current(&coverage),
        None,
    );
    conv.commit_with_lane();
    assert_eq!(
        conv.edge_rows()[0],
        (Some(3), 1, true, 1, 1),
        "the cut fence keeps the late call historical-only"
    );
    // No standing cut repeats: an empty commit mints nothing.
    conv.commit_with_lane();
    assert!(conv.lane.take_recorded_gaps().is_empty());
}

/// H6 slice 3 oracle 1: "Queue old loader/selection work and old
/// pending/Joined CALLs around EXEC and physical cut. Original contexts
/// survive until required dispatch; old facts are historical or unknown,
/// never successor registration/live S1 or wrong trace name. Fresh
/// successor Init/Sign completes; a healthy no-gap long operation survives
/// ordinary refresh."
///
/// Engine loader dispatch around EXEC is pinned where it lives (the
/// preserved `frame_deferred_loader_records_*` selectors and the slice-1
/// oracles); this integrated oracle pins the coordinator-observable half:
/// staged old facts publish with old attribution, fence under the cut,
/// and never register or complete as the successor.
#[test]
fn automatic_exec_late_old_records_keep_only_old_authority() {
    use crate::discovery::engine::tests::detailed_proof_driver as trace_driver;

    let mut conv = Box::new(ConversionScene::new());
    let pid = std::process::id();
    let detailed = conv.detailed();
    let old = conv.caller;
    let old_image = conv.image;
    let (r0, r1) = (conv.ids[0], conv.ids[1]);

    // Old pending CALLs queue before EXEC: registered and staged, but
    // unpublished (publication ordering: invisible until commit).
    let coverage0 = conv.coverage(vec![r0]);
    conv.register(&coverage0, r0, 1_100, None);
    conv.feed(
        conv.evidence(1, r0, conv.init_slot, conv.init_event(1_110)),
        CallStanding::Current(&coverage0),
        None,
    );
    assert_eq!(
        conv.scene.coordinator.registry().instances().count(),
        0,
        "staged old facts stay invisible until publication"
    );

    // The proven EXEC wave: the old incarnation retires, the successor
    // admits on original custody, and the staged old Init publishes with
    // old attribution in the same window.
    let events = h6_wave(&mut conv, detailed, vec![(7, 2, pid, 1_500)], 2_000);
    let [CallerEvent::ExecRetired { old: retired, new }] = events.as_slice() else {
        panic!("the proven EXEC must retire exactly once: {events:?}");
    };
    assert_eq!(*retired, old);
    let successor = *new;
    assert_ne!(successor, old, "no caller ID is reused");
    let adapter = conv.scene.coordinator.adapter();
    assert!(adapter.record(old).unwrap().retired);
    assert_eq!(adapter.live_id(pid), Some(successor));
    assert_eq!(
        adapter.record(successor).unwrap().start_time,
        adapter.record(old).unwrap().start_time,
        "original process custody survives the handoff"
    );
    assert_eq!(
        conv.scene.coordinator.registry().instances().count(),
        1,
        "the original context survives until its required dispatch"
    );
    assert_eq!(
        conv.edge_rows(),
        vec![(Some(1), 0, true, 1, 0)],
        "the lone old Init publishes with old attribution, retired with its image"
    );
    assert_eq!(
        conv.edge_reasons(0),
        vec![InstanceReason::InstanceRetired],
        "the ended image retires its live operation honestly"
    );

    // The genuine cut for the ended authority: exactly one gap, one
    // boundary, and the old record fenced with its flesh intact.
    conv.prove_and_mark_tail();
    conv.lane.script_cut_barrier(5);
    conv.commit_with_lane();
    assert_eq!(
        conv.lane.take_recorded_gaps().len(),
        1,
        "one proven bound caller mints exactly one gap"
    );
    assert_eq!(
        conv.lane.take_last_conversion_barrier(),
        Some(5),
        "the cut carries its timeline boundary"
    );
    assert_eq!(conv.edge_rows(), vec![(Some(1), 0, true, 1, 0)]);
    assert_eq!(
        conv.edge_reasons(0),
        vec![
            InstanceReason::SemanticLoss,
            InstanceReason::InstanceRetired
        ],
        "negatives stage before the retirement they fence"
    );
    // An empty commit mints no standing cut: never cut every frame.
    conv.commit_with_lane();
    assert!(conv.lane.take_recorded_gaps().is_empty());

    // The old Sign under the cut boundary: historical-only, never a live
    // completion of a new operation.
    conv.feed(
        conv.evidence(2, r0, conv.sign_slot, conv.sign_event(1_120)),
        CallStanding::Current(&coverage0),
        Some(5),
    );
    conv.commit_with_lane();
    assert_eq!(
        conv.edge_rows()[0],
        (Some(2), 1, true, 1, 0),
        "old facts under the cut stay historical-only"
    );

    // The successor binds fresh through ordinary pass work.
    h6_map(&mut conv, successor, pid, 2_100);
    set_sight(3_005);
    conv.scene
        .bind_image(detailed, vec![(7, 2, pid, 2_500)], 3_000);
    let module = conv.scene.module.clone();
    let new_image = h6_successor_image(2);
    assert_eq!(
        conv.scene.bind(successor, &module, detailed, new_image),
        Ok(())
    );

    // Old coverage can never register the successor; only the successor's
    // own fresh coverage registers under its binding.
    let succ_binding_image = conv
        .scene
        .coordinator
        .semantic_bindings()
        .get(successor)
        .unwrap()
        .image();
    assert_eq!(succ_binding_image, new_image);
    let new_coverage =
        LaneCoverage::scripted(detailed, new_image, conv.endpoint(conv.init_slot), vec![r1]);
    {
        let binding = conv
            .scene
            .coordinator
            .semantic_bindings()
            .get(successor)
            .unwrap();
        assert_eq!(
            refusal(admit_registration_from_coverage(
                &coverage0,
                binding,
                conv.lane.subset(),
                r0,
                3_100,
                None
            )),
            Err(ConversionRefusal::Custody),
            "old coverage never registers the successor"
        );
    }
    h6_register(&mut conv, successor, &new_coverage, r1, 3_100, None);

    // Old evidence can never convert as the successor's live call.
    let old_sign = CallEvidence::scripted(
        detailed,
        old_image,
        3,
        r0,
        Some(conv.endpoint(conv.sign_slot)),
        conv.sign_event(3_110),
    );
    {
        let binding = conv
            .scene
            .coordinator
            .semantic_bindings()
            .get(successor)
            .unwrap();
        assert_eq!(
            refusal(admit_call_from_evidence(
                old_sign,
                binding,
                conv.lane.subset(),
                CallStanding::Current(&new_coverage),
                None,
            )),
            Err(ConversionRefusal::Custody),
            "old evidence never converts as the successor's live call"
        );
    }

    // Fresh successor Init/Sign completes above the boundary: it reduces
    // through the fence while the inherited cut stays disclosed.
    let succ_init = CallEvidence::scripted(
        detailed,
        new_image,
        6,
        r1,
        Some(conv.endpoint(conv.init_slot)),
        conv.init_event(3_120),
    );
    h6_feed(
        &mut conv,
        successor,
        succ_init,
        CallStanding::Current(&new_coverage),
        None,
    );
    let succ_sign = CallEvidence::scripted(
        detailed,
        new_image,
        7,
        r1,
        Some(conv.endpoint(conv.sign_slot)),
        conv.sign_event(3_130),
    );
    h6_feed(
        &mut conv,
        successor,
        succ_sign,
        CallStanding::Current(&new_coverage),
        None,
    );
    conv.commit_with_lane();
    assert!(conv.lane.take_recorded_gaps().is_empty());
    assert_eq!(
        conv.edge_rows()[1],
        (Some(2), 0, true, 1, 1),
        "fresh successor calls reduce; the inherited cut stays disclosed"
    );
    assert_eq!(
        conv.instance_states()[1],
        InstanceLifecycle::Observed,
        "reducing flesh revives the successor record"
    );

    // A late old Init after the successor completed counts but never
    // restarts: the old operation stays fenced.
    conv.feed(
        conv.evidence(1, r0, conv.init_slot, conv.init_event(3_210)),
        CallStanding::Current(&coverage0),
        None,
    );
    conv.commit_with_lane();
    assert_eq!(
        conv.edge_rows()[0],
        (Some(3), 2, true, 1, 0),
        "late old calls count but never restart"
    );

    // Publication ordering holds end to end: one more empty commit
    // publishes nothing twice.
    let rows_before = conv.edge_rows();
    conv.commit_with_lane();
    assert_eq!(conv.edge_rows(), rows_before);
    assert!(conv.lane.take_recorded_gaps().is_empty());

    // Trace names: H0/S1 evidence never mints a name. The successor
    // completed S1 above, yet its trace key is still unknown: only a
    // fresh verified seed names it, and the old key keeps the old name.
    let (mut engine, mut io) = trace_driver::fixture();
    trace_driver::seed(&mut engine, &mut io);
    assert_eq!(trace_driver::calls(&io, 20, 11, 0), 1);
    io.cookie.set(Some(11));
    assert!(trace_driver::service(&mut engine, &mut io).is_empty());
    trace_driver::empty(&io);
    let mut first = trace_driver::service(&mut engine, &mut io);
    assert_eq!(first.len(), 1);
    let receipt0 = first.pop().unwrap();
    let key0 = receipt0.key();
    assert_eq!(receipt0.path(), "/owned/fixture");
    let mut store = crate::trace_identity::TraceIdentityStore::new(io.proof.clone());
    store.admit(receipt0).unwrap();
    let key1 = crate::semantics::ProcessKey { exec_id: 1, ..key0 };
    assert_eq!(
        store.lookup(key1, 30).path(),
        None,
        "the successor key stays unknown until its own seed verifies"
    );
    // The successor seed verifies on later evidence; both names then hold.
    assert_eq!(trace_driver::calls(&io, 60, 11, 1), 1);
    assert!(trace_driver::service(&mut engine, &mut io).is_empty());
    trace_driver::empty(&io);
    let mut second = trace_driver::service(&mut engine, &mut io);
    assert_eq!(
        second.len(),
        1,
        "the successor seed verifies on fresh proof"
    );
    let boundary1 = second[0].eligible_after_ns();
    let receipt1 = second.pop().unwrap();
    assert_eq!(receipt1.key(), key1);
    store.admit(receipt1).unwrap();
    assert_eq!(
        store.lookup(key1, boundary1 + 1).path(),
        Some("/owned/fixture")
    );
    assert_eq!(
        store.lookup(key0, 20).path(),
        Some("/owned/fixture"),
        "the old key keeps the old name after the successor verifies"
    );

    // A healthy no-gap long operation survives ordinary refresh: Init,
    // ordinary witness/lifecycle service with no gap, then Sign completes
    // cleanly with no cut and no boundary.
    let mut healthy = Box::new(ConversionScene::new());
    let hr = healthy.ids[4];
    let hcoverage = healthy.coverage(vec![hr]);
    healthy.register(&hcoverage, hr, 1_100, None);
    healthy.feed(
        healthy.evidence(11, hr, healthy.init_slot, healthy.init_event(1_110)),
        CallStanding::Current(&hcoverage),
        None,
    );
    let hpid = std::process::id();
    let hdetailed = healthy.detailed();
    let hevents = h6_wave(&mut healthy, hdetailed, vec![(7, 1, hpid, 1_500)], 2_000);
    assert!(
        hevents.is_empty(),
        "ordinary refresh proves no transition: {hevents:?}"
    );
    healthy.commit_with_lane();
    assert!(healthy.lane.take_recorded_gaps().is_empty());
    assert_eq!(healthy.lane.take_last_conversion_barrier(), None);
    healthy.feed(
        healthy.evidence(12, hr, healthy.sign_slot, healthy.sign_event(2_110)),
        CallStanding::Current(&hcoverage),
        None,
    );
    healthy.commit_with_lane();
    assert_eq!(
        healthy.edge_rows(),
        vec![(Some(2), 0, false, 1, 1)],
        "the healthy long operation completes with no loss"
    );
    assert!(healthy.lane.take_recorded_gaps().is_empty());
}

/// H6 slice 3 oracle 2: "Three actual/proven image transitions reuse
/// physical addresses/session values. A renewal during apply survives
/// older serial completion, stale candidates refuse, skipped intervals
/// are visible and final stable image recovers. No duplicate API returns,
/// caller IDs or recycled instance IDs."
///
/// Every transition here is binder-proven (a later sequence of the same
/// held ticket, never a bare hint); the ticket, session values and
/// endpoint slots repeat on every image, so any cross-image confusion
/// would mistarget a live operation.
#[test]
fn automatic_exec_rapid_chain_preserves_newer_request() {
    let mut conv = Box::new(ConversionScene::new());
    let pid = std::process::id();
    let detailed = conv.detailed();
    let c1 = conv.caller;
    let (r0, r1, r3) = (conv.ids[0], conv.ids[1], conv.ids[3]);

    // Image 1 completes a proven pair before the chain: proven returns
    // keep their old attribution through everything below.
    let coverage1 = conv.coverage(vec![r0]);
    conv.register(&coverage1, r0, 1_100, None);
    conv.feed(
        conv.evidence(1, r0, conv.init_slot, conv.init_event(1_110)),
        CallStanding::Current(&coverage1),
        None,
    );
    conv.feed(
        conv.evidence(2, r0, conv.sign_slot, conv.sign_event(1_120)),
        CallStanding::Current(&coverage1),
        None,
    );
    conv.commit();
    assert_eq!(conv.edge_rows(), vec![(Some(2), 0, false, 1, 1)]);

    // T1 (exec 1 -> 2): the successor binds fresh and stages an Init that
    // is still in flight when the renewal arrives.
    let events = h6_wave(&mut conv, detailed, vec![(7, 2, pid, 1_500)], 2_000);
    let [CallerEvent::ExecRetired { old, new }] = events.as_slice() else {
        panic!("T1 must retire exactly once: {events:?}");
    };
    assert_eq!(
        (*old, *new),
        (c1, conv.scene.coordinator.adapter().live_id(pid).unwrap())
    );
    let c2 = *new;
    h6_map(&mut conv, c2, pid, 2_100);
    set_sight(3_005);
    conv.scene
        .bind_image(detailed, vec![(7, 2, pid, 2_500)], 3_000);
    let module = conv.scene.module.clone();
    let image2 = h6_successor_image(2);
    assert_eq!(conv.scene.bind(c2, &module, detailed, image2), Ok(()));
    let coverage2 =
        LaneCoverage::scripted(detailed, image2, conv.endpoint(conv.init_slot), vec![r1]);
    h6_register(&mut conv, c2, &coverage2, r1, 3_100, None);
    let c2_init = CallEvidence::scripted(
        detailed,
        image2,
        6,
        r1,
        Some(conv.endpoint(conv.init_slot)),
        conv.init_event(3_120),
    );
    h6_feed(
        &mut conv,
        c2,
        c2_init,
        CallStanding::Current(&coverage2),
        None,
    );

    // T2 renewal during apply (exec 2 -> 3): the newer request is
    // serviced while the older image's in-flight work settles. The older
    // serial's completion disturbs nothing newer.
    let events = h6_wave(&mut conv, detailed, vec![(7, 3, pid, 3_500)], 4_000);
    let [CallerEvent::ExecRetired { old, new }] = events.as_slice() else {
        panic!("T2 must retire exactly once: {events:?}");
    };
    assert_eq!(*old, c2, "the renewal retires the current incarnation");
    let c3 = *new;
    {
        let adapter = conv.scene.coordinator.adapter();
        assert!(adapter.record(c1).unwrap().retired);
        assert!(adapter.record(c2).unwrap().retired);
        assert_eq!(adapter.live_id(pid), Some(c3));
    }
    assert_eq!(
        conv.edge_rows()[1],
        (Some(1), 0, true, 1, 0),
        "the renewed image retires its in-flight work honestly"
    );
    assert_eq!(conv.edge_reasons(1), vec![InstanceReason::InstanceRetired]);

    // C3 binds its own image before the next renewal: the chain holds
    // (7,3), so the following jump transitions from a proven image.
    let bind3 = h6_wave(&mut conv, detailed, vec![(7, 3, pid, 4_050)], 4_100);
    assert!(
        bind3.is_empty(),
        "first sight binds, never transitions: {bind3:?}"
    );

    // Stale candidates refuse: the retired caller binds no newer image,
    // and replayed exec-2 rows prove no second successor.
    let image3 = h6_successor_image(3);
    assert_eq!(
        conv.scene.bind(c2, &module, detailed, image3),
        Err(SemanticBindingRefusal::NoLiveCaller),
        "a retired caller binds no newer image"
    );
    let gaps_before = conv.gap_pairs().len();
    let stale = h6_wave(&mut conv, detailed, vec![(7, 2, pid, 4_500)], 5_000);
    assert!(
        stale.is_empty(),
        "delayed proof creates no second successor: {stale:?}"
    );
    assert_eq!(
        conv.scene.coordinator.adapter().live_id(pid),
        Some(c3),
        "the live incarnation is undisturbed by stale rows"
    );
    assert_eq!(
        conv.scene.coordinator.adapter().len(),
        3,
        "no phantom incarnation was minted"
    );
    assert_eq!(
        conv.gap_pairs().len(),
        gaps_before,
        "stale rows refuse silently without new disclosure"
    );

    // T3 with a skip (exec 3 -> 5): exec 4 is never observed.
    let events = h6_wave(&mut conv, detailed, vec![(7, 5, pid, 5_500)], 6_000);
    let [CallerEvent::ExecRetired { old, new }] = events.as_slice() else {
        panic!("T3 must retire exactly once: {events:?}");
    };
    assert_eq!(*old, c3);
    let c4 = *new;
    // The skipped interval stays visible as an interval, never as a
    // phantom: exactly the four proven incarnations exist, with no
    // caller, instance record or edge claiming the unobserved exec, and
    // the retirement linkage still chains through the jump.
    {
        let adapter = conv.scene.coordinator.adapter();
        assert_eq!(adapter.len(), 4, "no phantom incarnation for exec 4");
        let incarnations: Vec<u32> = [c1, c2, c3, c4]
            .iter()
            .map(|caller| adapter.record(*caller).unwrap().incarnation)
            .collect();
        assert_eq!(incarnations, vec![0, 1, 2, 3]);
        assert_eq!(adapter.live_id(pid), Some(c4));
    }
    assert_eq!(
        conv.scene.coordinator.registry().instances().count(),
        2,
        "no instance record claims the skipped image"
    );

    // The final stable image recovers: it binds, and its Init/Sign pair
    // (reused session values and slots, fresh tokens) completes.
    h6_map(&mut conv, c4, pid, 6_100);
    set_sight(7_005);
    conv.scene
        .bind_image(detailed, vec![(7, 5, pid, 6_500)], 7_000);
    let image5 = h6_successor_image(5);
    assert_eq!(conv.scene.bind(c4, &module, detailed, image5), Ok(()));
    let coverage5 =
        LaneCoverage::scripted(detailed, image5, conv.endpoint(conv.init_slot), vec![r3]);
    h6_register(&mut conv, c4, &coverage5, r3, 7_100, None);
    let c4_init = CallEvidence::scripted(
        detailed,
        image5,
        16,
        r3,
        Some(conv.endpoint(conv.init_slot)),
        conv.init_event(7_120),
    );
    h6_feed(
        &mut conv,
        c4,
        c4_init,
        CallStanding::Current(&coverage5),
        None,
    );
    let c4_sign = CallEvidence::scripted(
        detailed,
        image5,
        17,
        r3,
        Some(conv.endpoint(conv.sign_slot)),
        conv.sign_event(7_130),
    );
    h6_feed(
        &mut conv,
        c4,
        c4_sign,
        CallStanding::Current(&coverage5),
        None,
    );
    conv.commit();
    assert_eq!(
        conv.edge_rows()[2],
        (Some(2), 0, false, 1, 1),
        "the stable image recovers cleanly with no cut in this chain"
    );

    // No duplicate API returns, caller IDs or recycled instance IDs.
    let records: Vec<_> = conv.scene.coordinator.registry().instances().collect();
    assert_eq!(records.len(), 3, "one record per proven image, no phantoms");
    let mut ids: Vec<_> = records.iter().map(|record| record.id).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 3, "no instance ID is recycled");
    let mut owners: Vec<_> = records.iter().map(|record| record.caller).collect();
    owners.sort();
    let mut expected = [c1, c2, c4];
    expected.sort();
    assert_eq!(
        owners, expected,
        "each record keeps its own image's caller, never reattributed"
    );
    let callers = [c1, c2, c3, c4];
    assert_eq!(
        conv.scene.coordinator.adapter().len(),
        4,
        "exactly the four proven incarnations exist"
    );
    for (index, caller) in callers.iter().enumerate() {
        assert_eq!(
            conv.scene
                .coordinator
                .adapter()
                .record(*caller)
                .unwrap()
                .incarnation,
            index as u32,
            "incarnations advance exactly once per proven transition"
        );
    }
    let api_total: u64 = conv
        .edge_rows()
        .iter()
        .map(|(returns, _, _, _, _)| returns.unwrap_or(0))
        .sum();
    assert_eq!(
        api_total, 5,
        "every fed call returns exactly once: no duplicates, no drops"
    );
}

/// H6 slice 3: a reaped `/bin/sleep` child for caller-budget legs.
struct H6Child(std::process::Child);

impl H6Child {
    fn spawn() -> Self {
        use crate::discovery::caller_registry::{ExeIdentity, read_exe_identity};
        use std::os::unix::fs::MetadataExt;

        let target = std::fs::canonicalize("/bin/sleep").unwrap();
        let metadata = std::fs::metadata(&target).unwrap();
        let expected = ExeIdentity {
            dev: metadata.dev(),
            ino: metadata.ino(),
            mtime_secs: metadata.mtime(),
            mtime_nanos: metadata.mtime_nsec(),
            path: Some(target.to_string_lossy().into_owned()),
        };
        // Keep the reaping guard even if readiness fails. A just-spawned
        // child can still expose this test binary before its exec completes;
        // admitting that image makes the capacity retry spend another slot.
        let mut child = Self(
            std::process::Command::new("/bin/sleep")
                .arg("30")
                .die_with_parent()
                .spawn()
                .unwrap(),
        );
        let started = std::time::Instant::now();
        loop {
            let observed = read_exe_identity(child.pid());
            if observed.as_ref() == Some(&expected) {
                return child;
            }
            if let Some(status) = child.0.try_wait().unwrap() {
                panic!(
                    "sleep child {} exited before its expected image: status={status}, expected={expected:?}, observed={observed:?}",
                    child.pid()
                );
            }
            if started.elapsed() >= std::time::Duration::from_secs(10) {
                panic!(
                    "sleep child {} never reached its expected image: expected={expected:?}, observed={observed:?}",
                    child.pid()
                );
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    fn pid(&self) -> u32 {
        self.0.id()
    }
}

impl Drop for H6Child {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// H6 slice 3 oracle 3: "N requests/credits/owner reservations work; N+1
/// refuses with one finite gap and no eviction of protected owners.
/// Exercise failed pin duplication, scan, detach/attach, postcheck,
/// receipt, clock/serial exhaustion and stop at every stage. Retry and
/// stop release owned resources exactly once; healthy recovery still
/// progresses under backlog."
///
/// Every N/N+1 leg below asserts at the actual shared reservation (the
/// admission API and its exact occupancy accounting), never at a
/// container length alone.
#[test]
fn automatic_exec_recovery_budget_failure_and_stop_are_finite() {
    use crate::discovery::caller_registry::ProcessSource;
    use crate::discovery::engine::tests::detailed_proof_driver as trace_driver;

    // Caller budget N/N+1 at the shared reservation: 2 works, the
    // 3rd (the exec successor) refuses with the exact occupancy.
    {
        let mut conv = Box::new(ConversionScene::new());
        let pid = std::process::id();
        let detailed = conv.detailed();
        let c1 = conv.caller;
        let child_started = std::time::Instant::now();
        let mut child = H6Child::spawn();
        let sibling = conv
            .scene
            .coordinator
            .adapter_mut()
            .admit(child.pid(), ImageAuthority::ScanPinned, 60)
            .unwrap();
        let retained_sibling_exe = conv
            .scene
            .coordinator
            .adapter()
            .record(sibling)
            .unwrap()
            .exe
            .clone();
        conv.scene.coordinator.adapter_mut().set_max_callers(2);
        let events = h6_wave(&mut conv, detailed, vec![(7, 2, pid, 1_500)], 2_000);
        let [
            CallerEvent::AdmitFailed {
                pid: failed,
                reason,
                budget,
            },
        ] = events.as_slice()
        else {
            panic!("a full budget must refuse the successor: {events:?}");
        };
        assert_eq!(*failed, pid);
        assert!(
            reason.contains("post-exec re-admission failed"),
            "the refusal names the recovery stage: {reason}"
        );
        assert_eq!(
            budget.unwrap(),
            BudgetRefusal {
                resource: "callers",
                limit: 2,
                requested: 3,
            },
            "N+1 refuses with the exact requested occupancy"
        );
        assert_eq!(
            conv.scene.coordinator.adapter().admit_refused(),
            1,
            "the refusal counts exactly once"
        );
        // The image end is fact (the old retires) but no successor is
        // minted, and the protected live sibling is untouched: no
        // eviction, no disturbance.
        {
            let adapter = conv.scene.coordinator.adapter();
            assert!(adapter.record(c1).unwrap().retired);
            assert_eq!(adapter.live_id(pid), None);
            assert!(!adapter.record(sibling).unwrap().retired);
            assert_eq!(adapter.live_id(child.pid()), Some(sibling));
            assert_eq!(adapter.len(), 2);
        }
        // Retry after room frees: the pid re-admits fresh through the
        // ordinary scan path, binds its image, and completes S1. The
        // refused handoff held nothing: a stop now records no held
        // release.
        conv.scene.coordinator.adapter_mut().set_max_callers(3);
        let observed: std::collections::BTreeSet<u32> = [pid, child.pid()].into_iter().collect();
        let current_sibling_exe = OsProcessSource.exe_identity(child.pid());
        let sibling_pin_same = conv
            .scene
            .coordinator
            .adapter()
            .live_pin(child.pid())
            .map(|(_, pin)| pin.still_the_same());
        let child_elapsed = child_started.elapsed();
        let readmitted = {
            let scene = &mut conv.scene;
            scene.coordinator.adapter_mut().reconcile(
                &observed,
                &mut |_| ImageAuthority::ScanPinned,
                2_500,
            )
        };
        let child_status = child.0.try_wait();
        assert!(
            matches!(readmitted.as_slice(), [CallerEvent::Admitted { .. }]),
            "the live pid re-admits fresh: {readmitted:?}; sibling={sibling:?}, \
             retained_exe={retained_sibling_exe:?}, current_exe={current_sibling_exe:?}, \
             pin_same={sibling_pin_same:?}, child_status={child_status:?}, \
             child_elapsed={child_elapsed:?}"
        );
        let fresh = conv.scene.coordinator.adapter().live_id(pid).unwrap();
        assert_ne!(fresh, c1, "the fresh admission mints a new caller");
        h6_map(&mut conv, fresh, pid, 2_600);
        set_sight(3_005);
        conv.scene
            .bind_image(detailed, vec![(7, 3, pid, 2_700)], 3_000);
        let module = conv.scene.module.clone();
        let image3 = h6_successor_image(3);
        assert_eq!(conv.scene.bind(fresh, &module, detailed, image3), Ok(()));
        let coverage = LaneCoverage::scripted(
            detailed,
            image3,
            conv.endpoint(conv.init_slot),
            vec![conv.ids[2]],
        );
        let router = conv.ids[2];
        h6_register(&mut conv, fresh, &coverage, router, 3_100, None);
        let init = CallEvidence::scripted(
            detailed,
            image3,
            21,
            router,
            Some(conv.endpoint(conv.init_slot)),
            conv.init_event(3_120),
        );
        h6_feed(
            &mut conv,
            fresh,
            init,
            CallStanding::Current(&coverage),
            None,
        );
        let sign = CallEvidence::scripted(
            detailed,
            image3,
            22,
            router,
            Some(conv.endpoint(conv.sign_slot)),
            conv.sign_event(3_130),
        );
        h6_feed(
            &mut conv,
            fresh,
            sign,
            CallStanding::Current(&coverage),
            None,
        );
        conv.commit();
        assert_eq!(
            conv.edge_rows()[0],
            (Some(2), 0, false, 1, 1),
            "the retried image recovers cleanly"
        );
        let gaps_before = conv.gap_pairs().len();
        conv.scene.coordinator.stop();
        assert_eq!(
            conv.gap_pairs().len(),
            gaps_before,
            "the refused handoff held nothing to release"
        );
    }

    // Semantic binding cap N/N+1: the first binding holds, the second
    // refuses Capacity, the protected binding is never evicted, and room
    // lets the retry through.
    {
        let mut conv = Box::new(ConversionScene::new());
        let detailed = conv.detailed();
        let child = H6Child::spawn();
        let candidate = conv
            .scene
            .coordinator
            .adapter_mut()
            .admit(child.pid(), ImageAuthority::ScanPinned, 60)
            .unwrap();
        h6_map(&mut conv, candidate, child.pid(), 70);
        conv.scene.answer(child.pid(), detailed, 9);
        set_sight(1_005);
        conv.scene
            .bind_image(detailed, vec![(9, 1, child.pid(), 100)], 1_000);
        conv.scene
            .coordinator
            .semantic_bindings_mut()
            .reference_limit(1);
        let module = conv.scene.module.clone();
        let image = ImageIdentity {
            task_cookie: 9,
            exec_id: 1,
        };
        assert_eq!(
            conv.scene.bind(candidate, &module, detailed, image),
            Err(SemanticBindingRefusal::Capacity),
            "N+1 refuses at the shared binding reservation"
        );
        assert_eq!(
            conv.scene.coordinator.semantic_bindings().len(),
            1,
            "the refusal mints no binding"
        );
        assert!(
            conv.scene
                .coordinator
                .semantic_bindings()
                .get(conv.caller)
                .is_some(),
            "the protected binding is never evicted"
        );
        conv.scene
            .coordinator
            .semantic_bindings_mut()
            .reference_limit(2);
        assert_eq!(conv.scene.bind(candidate, &module, detailed, image), Ok(()));
        assert_eq!(conv.scene.coordinator.semantic_bindings().len(), 2);
    }

    // Semantic queue N/N+1: one ordinary quantum stages; the second
    // refuses with exactly one finite backpressure gap, and the first
    // still finalizes on commit.
    {
        let mut conv = Box::new(ConversionScene::new());
        let detailed = conv.detailed();
        conv.scene
            .coordinator
            .stage_semantic_batch(SemanticBatch::scripted(detailed, Vec::new(), 100));
        conv.scene
            .coordinator
            .stage_semantic_batch(SemanticBatch::scripted(detailed, Vec::new(), 110));
        conv.commit_with_lane();
        let backpressure = conv
            .gap_pairs()
            .iter()
            .filter(|(subject, _)| subject == "semantic collection backpressure")
            .count();
        assert_eq!(
            backpressure,
            1,
            "N+1 refuses with one finite gap: {:?}",
            conv.gap_pairs()
        );
        assert!(conv.lane.take_recorded_gaps().is_empty());
        conv.scene
            .coordinator
            .stage_semantic_batch(SemanticBatch::scripted(detailed, Vec::new(), 120));
        conv.commit_with_lane();
        let backpressure = conv
            .gap_pairs()
            .iter()
            .filter(|(subject, _)| subject == "semantic collection backpressure")
            .count();
        assert_eq!(backpressure, 1, "the published quantum clears the queue");
    }

    // Lane negatives N/N+1 at the actual reservation: 64 stage, the
    // 65th refuses the whole batch.
    {
        let conv = ConversionScene::new();
        let domain = conv.detailed();
        let sixty_four = vec![LaneNegative::CutBarrier { ordinal: 1 }; 64];
        assert!(
            SemanticBatch::from_tick_report(
                domain,
                crate::semantic_capture::TickReport::default(),
                sixty_four,
                100,
            )
            .is_ok(),
            "N lane negatives stage"
        );
        let sixty_five = vec![LaneNegative::CutBarrier { ordinal: 1 }; 65];
        assert_eq!(
            SemanticBatch::from_tick_report(
                domain,
                crate::semantic_capture::TickReport::default(),
                sixty_five,
                100,
            )
            .map(|_| ()),
            Err(SemanticRefusal::Unavailable),
            "N+1 refuses the whole batch"
        );
    }

    // Trace pool N/N+1 at the shared reservation: the pool fills to
    // its exact cap; in-flight work still completes (it holds its own
    // reservation), new seeding defers while full (never drops), and
    // releasing the filler lets recovery proceed with exact accounting.
    {
        let (mut engine, mut io) = trace_driver::fixture();
        trace_driver::seed(&mut engine, &mut io);
        assert_eq!(trace_driver::calls(&io, 20, 11, 0), 1);
        io.cookie.set(Some(11));
        assert!(trace_driver::service(&mut engine, &mut io).is_empty());
        trace_driver::empty(&io);
        let mut first = trace_driver::service(&mut engine, &mut io);
        assert_eq!(first.len(), 1);
        let mut store = crate::trace_identity::TraceIdentityStore::new(io.proof.clone());
        store.admit(first.pop().unwrap()).unwrap();
        assert_eq!(
            io.proof.usage(),
            (2, 28),
            "the store receipt plus the engine's pending re-seed"
        );
        let filler: Vec<_> = (0..16_382).map(|_| io.proof.reserve(0).unwrap()).collect();
        assert_eq!(io.proof.usage(), (16_384, 28));
        assert!(matches!(
            io.proof.reserve(0),
            Err(crate::attach::detailed_identity::TraceProofUnknown::Budget)
        ));
        // The in-flight re-seed completes under the full pool on fresh
        // successor evidence: the cap gates new reservations, never
        // reserved work.
        let mut second = Vec::new();
        for _ in 0..6 {
            assert_eq!(trace_driver::calls(&io, io.proof.test_time() + 1, 11, 1), 1);
            trace_driver::empty(&io);
            second.extend(trace_driver::service(&mut engine, &mut io));
            if !second.is_empty() {
                break;
            }
        }
        assert_eq!(second.len(), 1, "reserved work completes at capacity");
        // No new seed starts while the pool is full: service defers.
        assert_eq!(io.proof.usage(), (16_384, 28));
        for _ in 0..3 {
            assert!(
                trace_driver::service(&mut engine, &mut io).is_empty(),
                "new seeding defers at capacity, never drops"
            );
        }
        assert_eq!(io.proof.usage(), (16_384, 28));
        drop(filler);
        assert_eq!(
            io.proof.usage(),
            (2, 28),
            "the filler releases exactly once"
        );
        trace_driver::service(&mut engine, &mut io);
        assert_eq!(io.proof.usage(), (3, 42), "recovery re-seeds after release");
        store.admit(second.pop().unwrap()).unwrap();
        drop(store);
        drop(engine);
        assert_eq!(io.proof.usage(), (0, 0));
    }

    // Failed attach, pin duplication and scan, each finite with history
    // intact; the retry reuses the one stored pin and succeeds.
    {
        use crate::discovery::native_binding::UnboundReason;

        let mut conv = Box::new(ConversionScene::new());
        let detailed = conv.detailed();
        let child = H6Child::spawn();
        let candidate = conv
            .scene
            .coordinator
            .adapter_mut()
            .admit(child.pid(), ImageAuthority::ScanPinned, 60)
            .unwrap();
        conv.scene.answer(child.pid(), detailed, 9);
        set_sight(1_005);
        conv.scene
            .bind_image(detailed, vec![(9, 1, child.pid(), 100)], 1_000);
        let module = conv.scene.module.clone();
        let image = ImageIdentity {
            task_cookie: 9,
            exec_id: 1,
        };
        // Attach: the mapping is not established yet.
        assert_eq!(
            conv.scene.bind(candidate, &module, detailed, image),
            Err(SemanticBindingRefusal::MappingIncomplete),
            "unmapped candidates refuse before any pin work"
        );
        assert_eq!(conv.scene.coordinator.semantic_bindings().len(), 1);
        h6_map(&mut conv, candidate, child.pid(), 1_100);
        // Pin duplication: the identity reports the process exited.
        conv.scene
            .identity
            .answers
            .insert((child.pid(), detailed), CookieQuery::Exited);
        assert_eq!(
            conv.scene.bind(candidate, &module, detailed, image),
            Err(SemanticBindingRefusal::ImageUnproven(
                UnboundReason::CallerExited
            )),
            "a dead process fails pin duplication honestly"
        );
        assert_eq!(conv.scene.coordinator.semantic_bindings().len(), 1);
        // Scan: the identity is temporarily unavailable.
        conv.scene.identity.answers.insert(
            (child.pid(), detailed),
            CookieQuery::Unavailable("scripted scan outage".into()),
        );
        assert_eq!(
            conv.scene.bind(candidate, &module, detailed, image),
            Err(SemanticBindingRefusal::ImageUnproven(
                UnboundReason::CookieUnavailable
            )),
            "an unavailable scan fails without minting"
        );
        assert_eq!(conv.scene.coordinator.semantic_bindings().len(), 1);
        // Retry with proof present succeeds on the one stored pin, and
        // re-proof reuses that same Arc: retries never re-duplicate.
        conv.scene.identity.answers.insert(
            (child.pid(), detailed),
            CookieQuery::Cookie(DomainCookie::scripted(detailed, 9)),
        );
        assert_eq!(conv.scene.bind(candidate, &module, detailed, image), Ok(()));
        assert_eq!(conv.scene.coordinator.semantic_bindings().len(), 2);
        let first_pin = conv
            .scene
            .coordinator
            .semantic_bindings()
            .get(candidate)
            .unwrap()
            .pin();
        assert_eq!(conv.scene.bind(candidate, &module, detailed, image), Ok(()));
        let second_pin = conv
            .scene
            .coordinator
            .semantic_bindings()
            .get(candidate)
            .unwrap()
            .pin();
        assert!(
            std::sync::Arc::ptr_eq(&first_pin, &second_pin),
            "re-proof shares the stored pin, never duplicates it"
        );
    }

    // Failed postcheck in the exec context: the cut fails, semantic
    // authority ends permanently for the domain, and broad Inventory
    // continues.
    {
        let mut conv = Box::new(ConversionScene::new());
        let pid = std::process::id();
        let detailed = conv.detailed();
        let events = h6_wave(&mut conv, detailed, vec![(7, 2, pid, 1_500)], 2_000);
        let [CallerEvent::ExecRetired { new, .. }] = events.as_slice() else {
            panic!("the proven EXEC must retire: {events:?}");
        };
        let successor = *new;
        h6_map(&mut conv, successor, pid, 2_100);
        set_sight(3_005);
        conv.scene
            .bind_image(detailed, vec![(7, 2, pid, 2_500)], 3_000);
        let module = conv.scene.module.clone();
        assert_eq!(
            conv.scene
                .bind(successor, &module, detailed, h6_successor_image(2)),
            Ok(())
        );
        conv.prove_and_mark_tail();
        conv.lane.fail_cut_once();
        conv.lane.script_cut_barrier(9);
        conv.commit_with_lane();
        let ended = conv
            .gap_pairs()
            .iter()
            .filter(|(subject, _)| subject == "semantic authority ended for domain")
            .count();
        assert_eq!(
            ended,
            1,
            "the failed cut ends authority once: {:?}",
            conv.gap_pairs()
        );
        // New semantic authority refuses permanently afterwards.
        conv.scene
            .coordinator
            .stage_semantic_batch(SemanticBatch::scripted(detailed, Vec::new(), 3_200));
        conv.commit_with_lane();
        let refused = conv
            .gap_pairs()
            .iter()
            .filter(|(subject, _)| subject == "semantic batch refused for an ended domain")
            .count();
        assert_eq!(
            refused,
            1,
            "ended domains refuse new batches: {:?}",
            conv.gap_pairs()
        );
        // Broad Inventory continues: the retired old edge keeps its
        // retained history while the successor edge stays mapped.
        let mid = conv
            .scene
            .coordinator
            .registry()
            .module_id_for(&conv.scene.module.clone())
            .unwrap();
        assert_eq!(
            conv.scene
                .coordinator
                .registry()
                .edge(conv.caller, mid)
                .unwrap()
                .mapping,
            MappingState::Ended,
            "the retired old edge keeps its ended history"
        );
        assert_eq!(
            conv.scene
                .coordinator
                .registry()
                .edge(successor, mid)
                .unwrap()
                .mapping,
            MappingState::Mapped,
            "the successor edge stays mapped through the semantic failure"
        );
    }

    // Clock/serial exhaustion: a sentinel loss observation exhausts the
    // proof ledger permanently. New reservations and seeds refuse with
    // LifecycleLoss while every proven fact stands.
    {
        let (mut engine, mut io) = trace_driver::fixture();
        trace_driver::seed(&mut engine, &mut io);
        assert_eq!(trace_driver::calls(&io, 20, 11, 0), 1);
        io.cookie.set(Some(11));
        assert!(trace_driver::service(&mut engine, &mut io).is_empty());
        trace_driver::empty(&io);
        let mut first = trace_driver::service(&mut engine, &mut io);
        assert_eq!(first.len(), 1);
        let mut store = crate::trace_identity::TraceIdentityStore::new(io.proof.clone());
        let receipt0 = first.pop().unwrap();
        let key0 = receipt0.key();
        store.admit(receipt0).unwrap();
        assert_eq!(store.lookup(key0, 20).path(), Some("/owned/fixture"));
        let usage_before = io.proof.usage();
        let exhausted = engine
            .with_trace_frame(&mut io, |_, io, work| {
                Ok(io.proof.test_refresh_read(work, Ok(u64::MAX)).is_err())
            })
            .unwrap();
        assert!(exhausted, "the sentinel loss observation fails the read");
        assert!(matches!(
            io.proof.reserve(0),
            Err(crate::attach::detailed_identity::TraceProofUnknown::LifecycleLoss)
        ));
        let view =
            crate::process::ProcessView::open(crate::process::ProcessViewId(0), std::process::id())
                .unwrap();
        assert!(matches!(
            io.proof.can_seed(&view),
            Err(crate::attach::detailed_identity::TraceProofUnknown::LifecycleLoss)
        ));
        assert_eq!(
            io.proof.usage(),
            usage_before,
            "accounting freezes at exhaustion"
        );
        assert_eq!(
            store.lookup(key0, 20).path(),
            Some("/owned/fixture"),
            "proven facts stand through exhaustion"
        );
    }

    // Stop is finite and exact: new scans, exec admissions and retries
    // refuse; staged lifecycle/semantic facts still drain; stop releases
    // exactly once.
    {
        let mut conv = Box::new(ConversionScene::new());
        let pid = std::process::id();
        let detailed = conv.detailed();
        let c1 = conv.caller;
        let child = H6Child::spawn();
        let sibling = conv
            .scene
            .coordinator
            .adapter_mut()
            .admit(child.pid(), ImageAuthority::ScanPinned, 60)
            .unwrap();
        h6_map(&mut conv, sibling, child.pid(), 70);
        conv.scene.answer(child.pid(), detailed, 9);
        set_sight(1_005);
        conv.scene
            .bind_image(detailed, vec![(9, 1, child.pid(), 100)], 1_000);
        let module = conv.scene.module.clone();
        let image9 = ImageIdentity {
            task_cookie: 9,
            exec_id: 1,
        };
        assert_eq!(conv.scene.bind(sibling, &module, detailed, image9), Ok(()));
        let sibling_custody = conv
            .scene
            .coordinator
            .adapter()
            .shared_semantic_custody(sibling)
            .unwrap();

        let gaps_before = conv.gap_pairs().len();
        let passes_before = conv.scene.coordinator.passes();
        conv.scene.coordinator.stop();
        assert_eq!(
            conv.gap_pairs().len(),
            gaps_before,
            "an unheld stop records no release"
        );
        // New scans refuse after stop.
        let mut guard = crate::discovery::engine::inventory::UnavailableImageGuard;
        let report = {
            let scene = &mut conv.scene;
            scene
                .coordinator
                .scan_pass(
                    &crate::discovery::engine::inventory_coordinator::InventoryScope::Pid(pid),
                    None,
                    &mut guard,
                    &mut scene.identity,
                    6_000,
                    5_000,
                )
                .unwrap()
        };
        assert_eq!(report.scanned, 0, "refused scans scan nothing");
        assert!(!report.engine_changed);
        assert!(report.events.is_empty());
        assert_eq!(
            conv.scene.coordinator.passes(),
            passes_before,
            "refused scans consume no pass number"
        );
        conv.commit_with_lane();
        let refused_scans = conv
            .gap_pairs()
            .iter()
            .filter(|(subject, _)| subject == "scan refused after stop")
            .count();
        assert_eq!(
            refused_scans,
            1,
            "one finite scan refusal: {:?}",
            conv.gap_pairs()
        );
        // Staged lifecycle facts still drain. This independent /bin/sleep
        // is not a zombie leader with a live worker: its held pidfd alone
        // cannot turn an injected exit into a survivor-loss claim.
        // SAFETY: DiscoveryRecord contains only integer fields.
        let mut exit_record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
        exit_record.hook_ts_ns = 5_500;
        exit_record.pid_tgid = (u64::from(child.pid()) << 32) | u64::from(child.pid());
        exit_record.kind = p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT;
        {
            let scene = &mut conv.scene;
            let batch = DiscoveryBatch::scripted(detailed, vec![exit_record], 5_600);
            let receipt = scene.coordinator.stage_native(
                NativeBatch::Lifecycle(batch),
                &mut scene.identity,
                5_601,
            );
            assert!(receipt.events.is_empty());
            scene.coordinator.commit_batch(false).unwrap();
        }
        let link_loss = conv
            .gap_pairs()
            .iter()
            .filter(|(subject, _)| subject == "leader task link loss")
            .count();
        assert_eq!(
            link_loss, 0,
            "an ordinary live child is not a proven survivor group"
        );
        assert_eq!(
            conv.gap_pairs()
                .iter()
                .filter(|(subject, _)| subject == "leader exit status unresolved at stop")
                .count(),
            1,
            "the drained unproved hook has one explicit final uncertainty"
        );
        let adapter = conv.scene.coordinator.adapter();
        assert!(
            adapter.leader_exit_pending(sibling),
            "unproved semantic authority stays fenced"
        );
        assert_eq!(adapter.live_id(child.pid()), Some(sibling));
        assert!(
            !adapter.record(sibling).unwrap().retired,
            "no invented tombstone"
        );
        assert!(
            Arc::ptr_eq(
                &sibling_custody,
                &adapter.shared_semantic_custody(sibling).unwrap()
            ),
            "the exact original custody is retained"
        );
        // Exec admissions refuse after stop: the old retires, no
        // successor is minted, no retry is scheduled.
        let events = h6_wave(&mut conv, detailed, vec![(7, 2, pid, 5_700)], 5_800);
        let [CallerEvent::Retired { id, .. }] = events.as_slice() else {
            panic!("a stopped EXEC retires without a successor: {events:?}");
        };
        assert_eq!(*id, c1);
        {
            let adapter = conv.scene.coordinator.adapter();
            assert_eq!(adapter.live_id(pid), None);
            assert_eq!(adapter.len(), 2, "no successor incarnation was minted");
        }
        let refused_admission = conv
            .gap_pairs()
            .iter()
            .filter(|(subject, _)| subject == "successor admission refused while stopped")
            .count();
        assert_eq!(refused_admission, 1);
        // Semantic absorption still drains: a staged quantum finalizes
        // and clears after stop.
        conv.scene
            .coordinator
            .stage_semantic_batch(SemanticBatch::scripted(detailed, Vec::new(), 5_900));
        conv.commit_with_lane();
        conv.scene
            .coordinator
            .stage_semantic_batch(SemanticBatch::scripted(detailed, Vec::new(), 5_910));
        conv.commit_with_lane();
        let backpressure = conv
            .gap_pairs()
            .iter()
            .filter(|(subject, _)| subject == "semantic collection backpressure")
            .count();
        assert_eq!(backpressure, 0, "staged quanta keep finalizing after stop");
        // Stop releases exactly once: a second stop adds nothing.
        let gaps_mid = conv.gap_pairs().len();
        conv.scene.coordinator.stop();
        assert_eq!(conv.gap_pairs().len(), gaps_mid);
    }

    // Held handoffs release exactly once at stop: the cgroup control
    // holds-then-commits, while the stopped handoff releases without
    // ever minting its successor.
    {
        let mut scene = Box::new(CgroupScene::new());
        let pid = scene.child.id();
        let detailed = scene.lane.domain();
        let mut identity = ScriptedPidIdentity::default();
        identity.answers.insert(
            (pid, detailed),
            CookieQuery::Cookie(DomainCookie::scripted(detailed, 7)),
        );
        let c1 = scene.caller;
        // T1 holds silently: the old retires with no successor yet.
        let events = h6_native_wave(
            &mut scene.coordinator,
            &mut identity,
            detailed,
            vec![(7, 2, pid, 2_500)],
            3_000,
        );
        let [CallerEvent::Retired { id, .. }] = events.as_slice() else {
            panic!("a held handoff retires silently: {events:?}");
        };
        assert_eq!(*id, c1);
        assert_eq!(scene.coordinator.adapter().live_id(pid), None);
        assert_eq!(scene.coordinator.adapter().len(), 1);
        // Control: the next transaction commits the held successor.
        let outcome = scene.pass(CgroupWalkLimits::default(), 4_000);
        assert_eq!(outcome, ScopedCollectionOutcome::Complete);
        let c2 = scene.coordinator.adapter().live_id(pid).unwrap();
        assert_ne!(c2, c1, "the held handoff commits its successor");
        // T2 binds, then holds again.
        let bound = h6_native_wave(
            &mut scene.coordinator,
            &mut identity,
            detailed,
            vec![(7, 2, pid, 4_500)],
            5_000,
        );
        assert!(bound.is_empty(), "first sight binds: {bound:?}");
        let events = h6_native_wave(
            &mut scene.coordinator,
            &mut identity,
            detailed,
            vec![(7, 3, pid, 5_500)],
            6_000,
        );
        assert!(
            matches!(events.as_slice(), [CallerEvent::Retired { .. }]),
            "the second handoff holds: {events:?}"
        );
        assert_eq!(scene.coordinator.adapter().live_id(pid), None);
        // Stop releases the held handoff exactly once.
        let gaps_before = scene.gap_pairs().len();
        scene.coordinator.stop();
        scene.coordinator.commit_batch(false).unwrap();
        let released = scene.gap_pairs()[gaps_before..]
            .iter()
            .filter(|(subject, _)| subject == "held exec handoffs released at stop")
            .count();
        assert_eq!(
            released,
            1,
            "one finite held release: {:?}",
            scene.gap_pairs()
        );
        // No collection applies afterwards: the gate holds, and no
        // successor was ever minted for the released handoff.
        let collection = scene
            .coordinator
            .cgroup_collector(
                CgroupWalkState::default(),
                CgroupWalkLimits::default(),
                CollectionControl::new(None),
                None,
                crate::scope::inventory_cgroup::CollectionProgress::new(),
            )
            .unwrap()();
        let refused = scene.coordinator.apply_cgroup_collection(collection, 7_000);
        assert!(
            refused.is_err_and(|error| format!("{error:#}").contains("coordinator stopped")),
            "post-stop collections refuse at the gate"
        );
        assert_eq!(scene.coordinator.adapter().live_id(pid), None);
        assert_eq!(
            scene.coordinator.adapter().len(),
            2,
            "no successor was ever minted for the released handoff"
        );
        let gaps_mid = scene.gap_pairs().len();
        scene.coordinator.stop();
        scene.coordinator.commit_batch(false).unwrap();
        assert_eq!(
            scene.gap_pairs().len(),
            gaps_mid,
            "the second stop releases nothing twice"
        );
    }

    // Healthy recovery progresses under backlog: the semantic queue is
    // saturated when the EXEC lands, yet the successor still commits,
    // binds and completes S1.
    {
        let mut conv = Box::new(ConversionScene::new());
        let pid = std::process::id();
        let detailed = conv.detailed();
        let c1 = conv.caller;
        let events = h6_wave(&mut conv, detailed, vec![(7, 2, pid, 1_500)], 2_000);
        let [CallerEvent::ExecRetired { old, new }] = events.as_slice() else {
            panic!("the proven EXEC must retire: {events:?}");
        };
        assert_eq!(
            (*old, *new),
            (c1, conv.scene.coordinator.adapter().live_id(pid).unwrap())
        );
        let successor = *new;
        // Saturate the semantic queue before recovery runs.
        conv.scene
            .coordinator
            .stage_semantic_batch(SemanticBatch::scripted(detailed, Vec::new(), 2_100));
        conv.scene
            .coordinator
            .stage_semantic_batch(SemanticBatch::scripted(detailed, Vec::new(), 2_110));
        // Recovery proceeds through ordinary work anyway.
        h6_map(&mut conv, successor, pid, 2_200);
        set_sight(3_005);
        conv.scene
            .bind_image(detailed, vec![(7, 2, pid, 2_500)], 3_000);
        let module = conv.scene.module.clone();
        let image2 = h6_successor_image(2);
        assert_eq!(
            conv.scene.bind(successor, &module, detailed, image2),
            Ok(())
        );
        let coverage = LaneCoverage::scripted(
            detailed,
            image2,
            conv.endpoint(conv.init_slot),
            vec![conv.ids[0]],
        );
        let router = conv.ids[0];
        h6_register(&mut conv, successor, &coverage, router, 3_100, None);
        let init = CallEvidence::scripted(
            detailed,
            image2,
            31,
            router,
            Some(conv.endpoint(conv.init_slot)),
            conv.init_event(3_120),
        );
        h6_feed(
            &mut conv,
            successor,
            init,
            CallStanding::Current(&coverage),
            None,
        );
        let sign = CallEvidence::scripted(
            detailed,
            image2,
            32,
            router,
            Some(conv.endpoint(conv.sign_slot)),
            conv.sign_event(3_130),
        );
        h6_feed(
            &mut conv,
            successor,
            sign,
            CallStanding::Current(&coverage),
            None,
        );
        conv.commit_with_lane();
        assert_eq!(
            conv.edge_rows(),
            vec![(Some(2), 0, false, 1, 1)],
            "recovery completes S1 under backlog"
        );
        let backpressure = conv
            .gap_pairs()
            .iter()
            .filter(|(subject, _)| subject == "semantic collection backpressure")
            .count();
        assert_eq!(
            backpressure, 1,
            "the backlog refusal stands disclosed exactly once"
        );
        assert!(conv.lane.take_recorded_gaps().is_empty());
    }

    // Runtime wiring: with the stop already requested, the classic loop
    // latches the host gate and runs zero passes — no new scan, attach,
    // or successor work — stopping its host exactly once.
    {
        use crate::inventory_capture::{
            CollectJob, LaneHost, LoopClock, NativeLane, PassDriver, Publish,
            run_classic_finalizing,
        };

        struct H6Pin;
        struct H6Targets;
        impl crate::attach::inventory::capture::CaptureTargets for H6Targets {
            fn target(
                &self,
                _object: AttachObjectId,
            ) -> Option<&crate::discovery::identity::RetainedInventoryTarget> {
                None
            }
        }
        struct H6Host {
            stops: usize,
            targets: H6Targets,
        }
        impl LaneHost<H6Pin> for H6Host {
            fn begin_capture_coverage(
                &mut self,
                _scope: crate::attach::inventory::capture::CaptureScopeCoverage,
            ) {
            }
            fn abandon_capture_coverage(&mut self) {}
            fn note_extend_receipt(
                &mut self,
                _receipt: &crate::attach::inventory::capture::ExtendReceipt,
                _kind: crate::discovery::engine::inventory_coordinator::ReceiptKind,
            ) {
            }
            fn note_capture_custody(
                &mut self,
                _custody: &crate::attach::inventory::capture::ScopeCustody,
            ) {
            }
            fn take_target_delta(&mut self) -> crate::discovery::inventory_attach_set::TargetDelta {
                crate::discovery::inventory_attach_set::TargetDelta::default()
            }
            fn capture_targets(&self) -> &dyn crate::attach::inventory::capture::CaptureTargets {
                &self.targets
            }
            fn stage_native(
                &mut self,
                _batch: NativeBatch,
                _identity: &mut dyn NativeIdentity<H6Pin>,
                _now_ns: u64,
            ) -> crate::discovery::engine::inventory_coordinator::NativeReceipt {
                crate::discovery::engine::inventory_coordinator::NativeReceipt::default()
            }
            fn end_capture_coverage(&mut self, _at_ns: u64) {}
            fn note_native_lane(&mut self) {}
            fn note_scope_gap(&mut self, _subject: String, _reason: String) {}
            fn note_refresh_loss(&mut self, _reason: String) {}
            fn stop_coordinator(&mut self) {
                self.stops += 1;
            }
        }
        struct H6NoLane;
        impl NativeIdentity<H6Pin> for H6NoLane {
            fn owner_image(&mut self, _pid: u32) -> Option<BoundImage> {
                unreachable!("the wiring probe runs without a lane")
            }
            fn query_cookie(&mut self, _domain: NativeDomainId, _pin: &H6Pin) -> CookieQuery {
                unreachable!("the wiring probe runs without a lane")
            }
        }
        impl crate::inventory_capture::CaptureLane<H6Pin> for H6NoLane {
            fn domain(&self) -> NativeDomainId {
                unreachable!("the wiring probe runs without a lane")
            }
            fn scope_coverage(&self) -> crate::attach::inventory::capture::CaptureScopeCoverage {
                unreachable!("the wiring probe runs without a lane")
            }
            fn extend(
                &mut self,
                _delta: crate::discovery::inventory_attach_set::TargetDelta,
                _targets: &dyn crate::attach::inventory::capture::CaptureTargets,
                _window: crate::attach::inventory::capture::ExtendWindow,
            ) -> crate::attach::inventory::capture::ExtendReceipt {
                unreachable!("the wiring probe runs without a lane")
            }
            fn service_discovery(
                &mut self,
                _window: crate::attach::inventory::capture::ReadWindow,
            ) -> DiscoveryBatch {
                unreachable!("the wiring probe runs without a lane")
            }
            fn read_witnesses(
                &mut self,
                _window: crate::attach::inventory::capture::ReadWindow,
            ) -> WitnessBatch {
                unreachable!("the wiring probe runs without a lane")
            }
            fn begin_stop(&mut self) {
                unreachable!("the wiring probe runs without a lane")
            }
            fn poll_retirement(&mut self, _deadline: std::time::Instant) -> anyhow::Result<bool> {
                unreachable!("the wiring probe runs without a lane")
            }
            fn cleanup(&self) -> Option<crate::attach::inventory::capture::CleanupSummary> {
                unreachable!("the wiring probe runs without a lane")
            }
        }
        struct H6Driver {
            host: H6Host,
            collects: usize,
            applies: usize,
            commits: usize,
        }
        impl PassDriver<H6Pin> for H6Driver {
            type Host = H6Host;
            fn host(&mut self) -> &mut H6Host {
                &mut self.host
            }
            fn collector(&mut self) -> CollectJob {
                self.collects += 1;
                CollectJob::Legacy {
                    job: Box::new(|| {
                        Err(anyhow::anyhow!("no collection in the wiring probe"))
                    }),
                    progress: crate::scope::inventory_cgroup::CollectionProgress::new(),
                }
            }
            fn apply(
                &mut self,
                _collected: crate::inventory_capture::CollectedPass,
                _identity: &mut dyn NativeIdentity<H6Pin>,
                _now_ns: u64,
            ) -> anyhow::Result<crate::discovery::engine::inventory_coordinator::PassReport>
            {
                self.applies += 1;
                Ok(
                    crate::discovery::engine::inventory_coordinator::PassReport {
                        pass: self.applies as u64,
                        scanned: 0,
                        maps_matched: 0,
                        native_callers: 0,
                        scan_callers: 0,
                        engine_changed: false,
                        pending_refresh: Vec::new(),
                        events: Vec::new(),
                        timings: crate::timing::StageTimings::new(),
                    },
                )
            }
            fn commit(&mut self, _engine_changed: bool) -> anyhow::Result<()> {
                self.commits += 1;
                Ok(())
            }
        }

        let mut driver = H6Driver {
            host: H6Host {
                stops: 0,
                targets: H6Targets,
            },
            collects: 0,
            applies: 0,
            commits: 0,
        };
        let stop = || true;
        let clock = LoopClock {
            deadline: None,
            stop: &stop,
            now: &std::time::Instant::now,
            interval: std::time::Duration::from_secs(60),
            tick: std::time::Duration::from_millis(10),
            collection_tick: std::time::Duration::from_millis(10),
        };
        let mut stop_publications = 0;
        let outcome = run_classic_finalizing(
            &mut driver,
            None::<NativeLane<H6NoLane>>,
            &clock,
            None,
            &mut |_, point| {
                if matches!(point, Publish::Stop { .. }) {
                    stop_publications += 1;
                }
                Ok(())
            },
        );
        assert!(outcome.error.is_none());
        assert!(outcome.stopped.is_none());
        assert_eq!(driver.collects, 0, "no new scan after a pre-requested stop");
        assert_eq!(
            driver.applies, 0,
            "no apply, so no attach or successor work"
        );
        assert_eq!(
            driver.commits, 1,
            "only the zero-pass diagnostic gap publishes"
        );
        assert_eq!(
            stop_publications, 1,
            "the diagnostic gap streams under one terminal marker"
        );
        assert_eq!(
            driver.host.stops, 1,
            "the latch stops the host exactly once"
        );
    }
}

#[test]
fn wound_down_shell_lane_yields_no_native_session() {
    // DR37 A→B: a shell lane never owned a native Session, so its
    // wind-down yields nothing to prove — without a gap and without
    // touching BPF.
    let fixture = ProviderFixture::new();
    let lane = AttestedSemanticLane::start(
        fixture.subset(),
        &crate::attach::Scope::Pid(std::process::id()),
        crate::attach::BackendSelection::Auto,
    )
    .expect("shell lane starts");
    let session = lane
        .into_wound_down_session(&|| false, &mut std::io::sink())
        .expect("shell lane winds down");
    assert!(
        session.is_none(),
        "a shell lane owns no native session to prove"
    );
}

#[test]
fn unavailable_admission_errors_carry_finite_site_labels() {
    use crate::inventory_semantics::{AdmissionPreparationError, AdmissionUnavailableSite as Site};
    let labeled = [
        (Site::RefreshTestSeam, "refresh_test_seam"),
        (Site::RefreshNoLive, "refresh_no_live"),
        (Site::RefreshFinishedOrGated, "refresh_finished_or_gated"),
        (Site::RefreshCollectionIo, "refresh_collection_io"),
        (Site::RefreshFailed, "refresh_failed"),
        (Site::NoReceipt, "no_receipt"),
        (
            Site::ProviderSubjectUnavailable,
            "provider_subject_unavailable",
        ),
        (Site::CollectedRefreshInvalid, "collected_refresh_invalid"),
        (Site::CollectedQInvalid, "collected_q_invalid"),
    ];
    let mut seen = std::collections::BTreeSet::new();
    for (site, expected) in labeled {
        assert_eq!(site.label(), expected);
        assert!(seen.insert(expected), "duplicate label {expected}");
        let error = AdmissionPreparationError::unavailable(site);
        assert_eq!(
            error.to_string(),
            format!("semantic_unavailable:{expected}")
        );
        assert_eq!(error.refusal(), SemanticRefusal::Unavailable);
        assert_eq!(error.site(), Some(site));
        assert_eq!(
            error.is_deferral(),
            site == Site::NoReceipt,
            "only a missing receipt defers; {expected} stays a refusal"
        );
    }
    // The remaining bare refusal passes through with no site attached.
    let refusal = SemanticRefusal::ProviderStorage;
    let error = AdmissionPreparationError::refused(refusal);
    assert_eq!(error.to_string(), refusal.code());
    assert_eq!(error.refusal(), refusal);
    assert_eq!(error.site(), None);
    assert!(!error.is_deferral(), "a bare refusal never defers");
    // Wrapped sited refusals keep their sites through the wrapper.
    for (sited, expected) in [
        (
            SemanticRefusal::Attachment(AttachmentSite::SealSlot),
            "semantic_attachment_refused:seal_slot",
        ),
        (
            SemanticRefusal::ProviderInstanceUnproven(UnprovenSite::SealWatchedMissing),
            "provider_instance_unproven:seal_watched_missing",
        ),
    ] {
        let error = AdmissionPreparationError::refused(sited);
        assert_eq!(error.to_string(), expected);
        assert_eq!(error.refusal(), sited);
        assert_eq!(error.site(), None);
        assert!(!error.is_deferral(), "a bare refusal never defers");
    }
    // A bare Unavailable (no site) is not a deferral either.
    assert!(!AdmissionPreparationError::refused(SemanticRefusal::Unavailable).is_deferral());
}

// B17 W2 RED: the batch must carry the disclosure quadrant of the tick
// report — the drained `instance_reload_not_excluded` identities plus the
// capture-monotonic count snapshots — instead of swallowing them at
// `into_parts`. A disclosure-only batch is evidence, never quiet.
#[test]
fn batch_carries_reload_disclosure_and_count_snapshots() {
    use crate::discovery::instances::{InstanceId, RELOAD_NOT_EXCLUDED_LABEL};
    use crate::semantic_capture::{ReloadNotExcludedReport, TickReport};
    use p11scope_ebpf_common::ImageIdentity;

    let conv = ConversionScene::new();
    let domain = conv.detailed();
    let image = ImageIdentity {
        task_cookie: 0x51,
        exec_id: 7,
    };
    let mut report = TickReport::default();
    report.reload_not_excluded.push(ReloadNotExcludedReport {
        label: RELOAD_NOT_EXCLUDED_LABEL,
        image,
        file_slot: 3,
        ids: vec![InstanceId::from_raw(1)],
    });
    report.continued_across_global = 4;
    report.joined_across_global = 2;
    let batch = SemanticBatch::from_tick_report(domain, report, Vec::new(), 100)
        .expect("a disclosed batch respects lane bounds");
    assert_eq!(batch.reload_not_excluded().len(), 1);
    let carried = &batch.reload_not_excluded()[0];
    assert_eq!(carried.label, "instance_reload_not_excluded");
    assert_eq!(carried.image, image);
    assert_eq!(carried.file_slot, 3);
    assert_eq!(carried.ids, vec![InstanceId::from_raw(1)]);
    assert_eq!(batch.continued_across_global(), 4);
    assert_eq!(batch.joined_across_global(), 2);
    assert!(!batch.is_empty(), "a disclosure is evidence, never quiet");
}

// B17 W2 control twin: no disclosure in means no disclosure out, and a
// quiet report still stages a quiet batch.
#[test]
fn batch_without_disclosure_stays_quiet() {
    use crate::semantic_capture::TickReport;

    let conv = ConversionScene::new();
    let domain = conv.detailed();
    let batch = SemanticBatch::from_tick_report(domain, TickReport::default(), Vec::new(), 100)
        .expect("a quiet batch respects lane bounds");
    assert!(batch.reload_not_excluded().is_empty());
    assert_eq!(batch.continued_across_global(), 0);
    assert_eq!(batch.joined_across_global(), 0);
    assert!(batch.is_empty());
}

// The collected Stop union appends the stop report's disclosure
// quadrant onto the accumulator's and maxes the count snapshots.
#[test]
fn stop_merge_appends_reload_disclosures_and_maxes_snapshots() {
    use crate::discovery::instances::{InstanceId, MAX_INSTANCES, RELOAD_NOT_EXCLUDED_LABEL};
    use crate::semantic_capture::{
        Invalidation, InvalidationScope, ReloadNotExcludedReport, TickOutcome, TickReport,
    };
    use p11scope_ebpf_common::ImageIdentity;

    let conv = ConversionScene::new();
    let domain = conv.detailed();
    let disclosure = |cookie: u64, id: u64| ReloadNotExcludedReport {
        label: RELOAD_NOT_EXCLUDED_LABEL,
        image: ImageIdentity {
            task_cookie: cookie,
            exec_id: 7,
        },
        file_slot: 3,
        ids: vec![InstanceId::from_raw(id)],
    };
    // The production accumulator holds its outcome capacity before
    // the union; the scripted one reserves it explicitly.
    let mut accumulated = TickReport::scripted(Vec::with_capacity(MAX_INSTANCES), Vec::new());
    accumulated.reload_not_excluded.push(disclosure(0x51, 1));
    accumulated.continued_across_global = 4;
    accumulated.joined_across_global = 2;
    let mut batch = SemanticBatch::from_tick_report(domain, accumulated, Vec::new(), 100)
        .expect("the accumulator respects lane bounds");
    let mut stop = TickReport::scripted(
        vec![TickOutcome::Invalidation(Invalidation::scripted(
            domain,
            InvalidationScope::CoverageFailed,
            None,
        ))],
        Vec::new(),
    );
    stop.reload_not_excluded.push(disclosure(0x52, 2));
    stop.continued_across_global = 6;
    stop.joined_across_global = 1;
    batch
        .merge_collected_stop(&mut stop)
        .expect("a bounded stop union merges");
    assert_eq!(batch.reload_not_excluded().len(), 2);
    assert_eq!(batch.continued_across_global(), 6);
    assert_eq!(batch.joined_across_global(), 2);
    assert!(
        stop.reload_not_excluded.is_empty(),
        "the union takes the stop quadrant"
    );
}

// The Stop union sheds an over-bound disclosure total instead of
// refusing the semantic merge (controller bound-semantics ruling,
// 2026-11-01: on overflow shed identities, never refuse the merge).
// The stop outcome still merges, disclosures cap at MAX_INSTANCES
// keeping the accumulator's side, the overflow counts on the
// batch's carried shed, and the count snapshots max-merge. This
// replaces the prior refusal pin the ruling overturns.
#[test]
fn stop_merge_sheds_overbound_reload_disclosures() {
    use crate::discovery::instances::{InstanceId, MAX_INSTANCES, RELOAD_NOT_EXCLUDED_LABEL};
    use crate::semantic_capture::{
        Invalidation, InvalidationScope, ReloadNotExcludedReport, TickOutcome, TickReport,
    };
    use p11scope_ebpf_common::ImageIdentity;

    let conv = ConversionScene::new();
    let domain = conv.detailed();
    let disclosure = |cookie: u64| ReloadNotExcludedReport {
        label: RELOAD_NOT_EXCLUDED_LABEL,
        image: ImageIdentity {
            task_cookie: cookie,
            exec_id: 7,
        },
        file_slot: 3,
        ids: vec![InstanceId::from_raw(cookie + 1)],
    };
    // The production accumulator holds its outcome capacity before
    // the union; the scripted one reserves it explicitly.
    let mut accumulated = TickReport::scripted(Vec::with_capacity(MAX_INSTANCES), Vec::new());
    accumulated.reload_not_excluded = (0..MAX_INSTANCES as u64).map(disclosure).collect();
    accumulated.continued_across_global = 4;
    accumulated.joined_across_global = 2;
    let mut batch = SemanticBatch::from_tick_report(domain, accumulated, Vec::new(), 100)
        .expect("a full accumulator respects lane bounds");
    let mut stop = TickReport::scripted(
        vec![TickOutcome::Invalidation(Invalidation::scripted(
            domain,
            InvalidationScope::CoverageFailed,
            None,
        ))],
        Vec::new(),
    );
    stop.reload_not_excluded.push(disclosure(10_000));
    stop.continued_across_global = 9;
    stop.joined_across_global = 1;
    batch
        .merge_collected_stop(&mut stop)
        .expect("an over-bound disclosure total sheds, never refuses");
    assert_eq!(
        batch.reload_not_excluded().len(),
        MAX_INSTANCES,
        "the union caps at the batch bound"
    );
    assert_eq!(
        batch.reload_not_excluded()[0].image.task_cookie,
        0,
        "the union keeps the accumulator's side"
    );
    assert_eq!(
        batch.reload_not_excluded()[MAX_INSTANCES - 1]
            .image
            .task_cookie,
        MAX_INSTANCES as u64 - 1,
        "the overflow sheds the incoming tail"
    );
    assert_eq!(batch.continued_across_global(), 9);
    assert_eq!(batch.joined_across_global(), 2);
    assert_eq!(
        batch.reload_shed(),
        1,
        "the shed tail counts on the carried shed"
    );
    assert!(
        stop.reload_not_excluded.is_empty(),
        "the union takes the stop quadrant"
    );
}

// The Stop union carries the stop report's take-drain shed onto the
// batch: a stop appended after staging still discloses its shed at
// the stop drain instead of dropping the count.
#[test]
fn stop_merge_carries_take_refresh_shed() {
    use crate::semantic_capture::{Invalidation, InvalidationScope, TickOutcome, TickReport};

    let conv = ConversionScene::new();
    let domain = conv.detailed();
    let mut batch = SemanticBatch::from_tick_report(
        domain,
        TickReport::scripted(Vec::with_capacity(2), Vec::new()),
        Vec::new(),
        100,
    )
    .expect("the accumulator respects lane bounds");
    let mut stop = TickReport::scripted(
        vec![TickOutcome::Invalidation(Invalidation::scripted(
            domain,
            InvalidationScope::CoverageFailed,
            None,
        ))],
        Vec::new(),
    );
    stop.take_refresh_shed = 4;
    stop.take_refresh_stale = 6;
    batch
        .merge_collected_stop(&mut stop)
        .expect("a bounded stop union merges");
    assert_eq!(
        batch.take_refresh_shed(),
        4,
        "the union carries the stop shed"
    );
    assert_eq!(
        batch.take_refresh_stale(),
        6,
        "the union carries the stop stale count"
    );
    assert_eq!(stop.take_refresh_shed, 0, "the union takes the stop shed");
}

// ==== Typed attachment-refusal sites (v074) ====
// Every `SemanticRefusal::Attachment` producer names its exact site in a
// finite vocabulary, rendered as `semantic_attachment_refused:<site>` in gap
// reasons and verbose text. One killing test per site below.

use crate::inventory_semantics::AttachmentSite;
use crate::inventory_semantics::UnprovenSite;

/// The full site vocabulary renders exactly, and the base code is unchanged.
#[test]
fn attachment_site_labels_are_finite_and_stable() {
    use crate::inventory_semantics::AttachmentSite::*;
    let table = [
        (SealMint, "seal_mint"),
        (SealDomainPolicy, "seal_domain_policy"),
        (SealPlanSlot, "seal_plan_slot"),
        (SealRetained, "seal_retained"),
        (SealCountOnly, "seal_count_only"),
        (SealSlot, "seal_slot"),
        (SealEntrySide, "seal_entry_side"),
        (SealReturnSide, "seal_return_side"),
        (SealAbi, "seal_abi"),
        (SealPath, "seal_path"),
        (FreezeDomain, "freeze_domain"),
        (FrozenSlot, "frozen_slot"),
        (SessionJournalPrepare, "session_journal_prepare"),
        (SessionFactory, "session_factory"),
        (SessionObjectDecode, "session_object_decode"),
        (SessionNativeDomain, "session_native_domain"),
        (LiveRevalidate, "live_revalidate"),
        (AdmissionRevalidate, "admission_revalidate"),
        (JointDomain, "joint_domain"),
        (JointAbsenceSlot, "joint_absence_slot"),
        (SelectedConversion, "selected_conversion"),
        (SelectedBeforeLinks, "selected_before_links"),
        (SelectedRetaining, "selected_retaining"),
        (SelectedScripted, "selected_scripted"),
    ];
    assert_eq!(table.len(), 24, "the vocabulary holds still");
    for (site, label) in table {
        assert_eq!(site.label(), label);
        assert_eq!(
            SemanticRefusal::Attachment(site).to_string(),
            format!("semantic_attachment_refused:{label}"),
            "the gap reason carries the site"
        );
        assert_eq!(
            SemanticRefusal::Attachment(site).code(),
            "semantic_attachment_refused",
            "the base code is unchanged"
        );
    }
}

/// A failed attach-generation mint refuses as the mint site, never silently.
#[test]
fn attachment_site_seal_mint_failure_names_the_mint() {
    let fixture = ProviderFixture::new();
    let subset = fixture.subset();
    let (retained, sides) = fixture.inputs(&subset);
    let domain = crate::attach::capture::NativeDomainId::mint();
    let programs = BTreeSet::from(["p11_entry", "p11_return", "task_newtask"]);
    // Non-vacuity: the same inputs seal with a working mint.
    let sealed = super::seal_attached_subset_from_programs(
        fixture.subset(),
        domain,
        CapturePolicy::Allowlisted,
        Ok(crate::kinds::DESCRIPTORS.to_vec()),
        &retained,
        &sides,
        |id| fixture.watched(id),
        &programs,
        || Ok(41),
    );
    assert!(sealed.is_ok(), "the twin seals: {sealed:?}");
    let refused = super::seal_attached_subset_from_programs(
        subset,
        domain,
        CapturePolicy::Allowlisted,
        Ok(crate::kinds::DESCRIPTORS.to_vec()),
        &retained,
        &sides,
        |id| fixture.watched(id),
        &programs,
        || Err(anyhow::anyhow!("attach cell unreadable")),
    );
    assert!(
        matches!(
            refused,
            Err(SemanticRefusal::Attachment(AttachmentSite::SealMint))
        ),
        "a failed mint names its site: {refused:?}"
    );
}

/// A foreign domain and a non-allowlisted policy both refuse at the seal gate.
#[test]
fn attachment_site_seal_domain_policy_names_the_gate() {
    let fixture = ProviderFixture::new();
    let sealed = seal_fixture(&fixture);
    let foreign = crate::attach::capture::NativeDomainId::mint();
    assert_eq!(
        sealed.receipt.validate_with(
            foreign,
            CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &sealed.retained,
            &sealed.sides,
            |id| fixture.watched(id),
            &BTreeSet::new(),
        ),
        Err(SemanticRefusal::Attachment(
            AttachmentSite::SealDomainPolicy
        )),
        "a foreign domain names the seal gate"
    );
    assert_eq!(
        sealed.receipt.validate_with(
            sealed.domain,
            CapturePolicy::AggregateOnly,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &sealed.retained,
            &sealed.sides,
            |id| fixture.watched(id),
            &BTreeSet::new(),
        ),
        Err(SemanticRefusal::Attachment(
            AttachmentSite::SealDomainPolicy
        )),
        "a non-allowlisted policy names the seal gate"
    );
}

/// A required index with no plan slot names its site.
#[test]
fn attachment_site_seal_plan_slot_missing_names_the_site() {
    let fixture = ProviderFixture::new();
    let subset = fixture.subset();
    let object = *subset.required().keys().next().unwrap();
    let bad = AttestedSubset::scripted(
        subset.plan().clone(),
        subset.pins().clone(),
        BTreeMap::from([(object, BTreeSet::from([u32::MAX]))]),
    );
    let (retained, sides) = fixture.inputs(&subset);
    let domain = crate::attach::capture::NativeDomainId::mint();
    let refused = seal_attached_subset_with(
        bad,
        domain,
        CapturePolicy::Allowlisted,
        Ok(crate::kinds::DESCRIPTORS.to_vec()),
        &retained,
        &sides,
        |id| fixture.watched(id),
    );
    assert!(
        matches!(
            refused,
            Err(SemanticRefusal::Attachment(AttachmentSite::SealPlanSlot))
        ),
        "a required index outside the plan names its site: {refused:?}"
    );
}

/// A required index with no retained static target names its site.
#[test]
fn attachment_site_seal_retained_missing_names_the_site() {
    let fixture = ProviderFixture::new();
    let sealed = seal_fixture(&fixture);
    let index = *sealed.retained.keys().next().unwrap();
    let mut retained = sealed.retained.clone();
    retained.remove(&index);
    assert_eq!(
        sealed.receipt.validate_with(
            sealed.domain,
            CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &retained,
            &sealed.sides,
            |id| fixture.watched(id),
            &BTreeSet::new(),
        ),
        Err(SemanticRefusal::Attachment(AttachmentSite::SealRetained)),
        "a required index without retained facts names its site"
    );
}

/// A switched slot that kept its semantic descriptor names its site.
#[test]
fn attachment_site_seal_count_only_names_the_site() {
    let fixture = ProviderFixture::new();
    let sealed = seal_fixture(&fixture);
    let index = *sealed.retained.keys().next().unwrap();
    assert_ne!(
        sealed.retained.get(&index).unwrap().slot.descriptor_index,
        0,
        "the retained slot stays semantic"
    );
    assert_eq!(
        sealed.receipt.validate_with(
            sealed.domain,
            CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &sealed.retained,
            &sealed.sides,
            |id| fixture.watched(id),
            &BTreeSet::from([index]),
        ),
        Err(SemanticRefusal::Attachment(AttachmentSite::SealCountOnly)),
        "a switched semantic slot names its site"
    );
}

/// A retained slot that disagrees with the plan names its site.
#[test]
fn attachment_site_seal_slot_mismatch_names_the_site() {
    let fixture = ProviderFixture::new();
    let sealed = seal_fixture(&fixture);
    let index = *sealed.retained.keys().next().unwrap();
    let mut retained = sealed.retained.clone();
    retained.get_mut(&index).unwrap().slot.file_offset += 1;
    assert_eq!(
        sealed.receipt.validate_with(
            sealed.domain,
            CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &retained,
            &sealed.sides,
            |id| fixture.watched(id),
            &BTreeSet::new(),
        ),
        Err(SemanticRefusal::Attachment(AttachmentSite::SealSlot)),
        "a forged retained slot names its site"
    );
}

/// A required slot without its owned entry side names its site.
#[test]
fn attachment_site_seal_entry_side_missing_names_the_site() {
    let fixture = ProviderFixture::new();
    let sealed = seal_fixture(&fixture);
    let index = *sealed.retained.keys().next().unwrap();
    let mut sides = sealed.sides.clone();
    assert!(
        sides.remove(&(index, ProbeSide::Entry)),
        "the fixture owns the entry side"
    );
    assert_eq!(
        sealed.receipt.validate_with(
            sealed.domain,
            CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &sealed.retained,
            &sides,
            |id| fixture.watched(id),
            &BTreeSet::new(),
        ),
        Err(SemanticRefusal::Attachment(AttachmentSite::SealEntrySide)),
        "a missing entry side names its site"
    );
}

/// A required slot without its owned return side names its site.
#[test]
fn attachment_site_seal_return_side_missing_names_the_site() {
    let fixture = ProviderFixture::new();
    let sealed = seal_fixture(&fixture);
    let index = *sealed.retained.keys().next().unwrap();
    let mut sides = sealed.sides.clone();
    assert!(
        sides.remove(&(index, ProbeSide::Return)),
        "the fixture owns the return side"
    );
    assert_eq!(
        sealed.receipt.validate_with(
            sealed.domain,
            CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &sealed.retained,
            &sides,
            |id| fixture.watched(id),
            &BTreeSet::new(),
        ),
        Err(SemanticRefusal::Attachment(AttachmentSite::SealReturnSide)),
        "a missing return side names its site"
    );
}

/// A retained ABI that disagrees with the pins names its site.
#[test]
fn attachment_site_seal_abi_mismatch_names_the_site() {
    let fixture = ProviderFixture::new();
    let sealed = seal_fixture(&fixture);
    let index = *sealed.retained.keys().next().unwrap();
    let mut retained = sealed.retained.clone();
    let abi = &mut retained.get_mut(&index).unwrap().abi;
    *abi = match *abi {
        p11scope_manifest::elf::ElfAbi::Lp64 => p11scope_manifest::elf::ElfAbi::Ilp32,
        p11scope_manifest::elf::ElfAbi::Ilp32 => p11scope_manifest::elf::ElfAbi::Lp64,
    };
    assert_eq!(
        sealed.receipt.validate_with(
            sealed.domain,
            CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &retained,
            &sealed.sides,
            |id| fixture.watched(id),
            &BTreeSet::new(),
        ),
        Err(SemanticRefusal::Attachment(AttachmentSite::SealAbi)),
        "a forged retained ABI names its site"
    );
}

/// A retained attach path that disagrees with the pins names its site.
#[test]
fn attachment_site_seal_path_mismatch_names_the_site() {
    let fixture = ProviderFixture::new();
    let sealed = seal_fixture(&fixture);
    let index = *sealed.retained.keys().next().unwrap();
    let mut retained = sealed.retained.clone();
    retained.get_mut(&index).unwrap().path.push("forged");
    assert_eq!(
        sealed.receipt.validate_with(
            sealed.domain,
            CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &retained,
            &sealed.sides,
            |id| fixture.watched(id),
            &BTreeSet::new(),
        ),
        Err(SemanticRefusal::Attachment(AttachmentSite::SealPath)),
        "a forged retained path names its site"
    );
}

/// Freezing an object table against a foreign domain names its site.
#[test]
fn attachment_site_freeze_domain_mismatch_names_the_site() {
    let fixture = ProviderFixture::new();
    let sealed = seal_fixture(&fixture);
    let foreign = crate::attach::capture::NativeDomainId::mint();
    let frozen = publish_frozen_for(foreign);
    let readback = attachment_readback_for(sealed.domain, &sealed.retained, &sealed.sides);
    assert_eq!(
        sealed
            .receipt
            .freeze_object_table_with(frozen, readback, |id| fixture.watched(id))
            .err(),
        Some(SemanticRefusal::Attachment(AttachmentSite::FreezeDomain)),
        "a foreign freeze domain names its site"
    );
}

/// An eligibility query outside the frozen binding names its site.
#[test]
fn attachment_site_frozen_slot_unknown_names_the_site() {
    let fixture = ProviderFixture::new();
    let sealed = seal_fixture(&fixture);
    let frozen = publish_frozen_for(sealed.domain);
    let readback = attachment_readback_for(sealed.domain, &sealed.retained, &sealed.sides);
    let table = sealed
        .receipt
        .freeze_object_table_with(frozen, readback, |id| fixture.watched(id))
        .expect("the fixture freezes");
    let readback = attachment_readback_for(sealed.domain, &sealed.retained, &sealed.sides);
    assert_eq!(
        table.eligible_slot_with(u32::MAX, readback, |id| fixture.watched(id)),
        Err(SemanticRefusal::Attachment(AttachmentSite::FrozenSlot)),
        "a slot outside the frozen binding names its site"
    );
}

/// Every attested-start failure stage maps to its site, and a seal refusal
/// keeps its inner site through the start.
#[test]
fn attachment_site_start_attested_error_refusal_mapping() {
    use crate::attach::StartAttestedError;
    for (error, site) in [
        (
            StartAttestedError::JournalPrepare(anyhow::anyhow!("no journal object")),
            AttachmentSite::SessionJournalPrepare,
        ),
        (
            StartAttestedError::SessionFactory(anyhow::anyhow!("load refused")),
            AttachmentSite::SessionFactory,
        ),
        (
            StartAttestedError::ObjectDecode(anyhow::anyhow!("row differs")),
            AttachmentSite::SessionObjectDecode,
        ),
        (
            StartAttestedError::NativeDomain(anyhow::anyhow!("no domain")),
            AttachmentSite::SessionNativeDomain,
        ),
    ] {
        assert_eq!(
            error.refusal(),
            SemanticRefusal::Attachment(site),
            "the stage maps to its site"
        );
    }
    assert_eq!(
        StartAttestedError::Seal(SemanticRefusal::Attachment(AttachmentSite::SealSlot)).refusal(),
        SemanticRefusal::Attachment(AttachmentSite::SealSlot),
        "a seal refusal keeps its inner site through the start"
    );
}

/// The attested start wires every stage to the typed error: a dropped or
/// swapped stage mapping fails this pin.
#[test]
fn attachment_site_start_attested_wiring_pins_every_stage() {
    let production = crate::test_support::split_sources::production("src/attach.rs");
    let start = production
        .split_once("pub(crate) fn start_attested(")
        .unwrap()
        .1
        .split_once("fn semantic_descriptors(")
        .unwrap()
        .0;
    for marker in [
        "StartAttestedError::JournalPrepare",
        "StartAttestedError::SessionFactory",
        "StartAttestedError::ObjectDecode",
        "StartAttestedError::NativeDomain",
        "StartAttestedError::Seal",
    ] {
        assert!(
            start.contains(marker),
            "the attested start wires {marker}: {start}"
        );
    }
}

/// The selected pre-link failure names its site.
#[test]
fn attachment_site_selected_scripted_names_the_site() {
    let failure = crate::attach::selected_detailed::SelectedPreparationFailure::scripted_unproved();
    assert_eq!(
        failure.semantic_refusal(),
        SemanticRefusal::Attachment(AttachmentSite::SelectedScripted),
        "the scripted unproved failure names its site"
    );
    assert_eq!(
        failure.cleanup_status(),
        crate::attach::selected_detailed::SelectedCleanupStatus::Unproved
    );
}

/// A binding refusal that wraps an attachment refusal renders the site.
#[test]
fn attachment_site_binding_refusal_renders_the_site() {
    use crate::discovery::engine::inventory_coordinator::semantics::SemanticBindingRefusal;
    assert_eq!(
        SemanticBindingRefusal::OwnerRefused(SemanticRefusal::Attachment(AttachmentSite::SealSlot))
            .to_string(),
        "semantic_attachment_refused:seal_slot",
        "the admission gap carries the site"
    );
    assert_eq!(
        SemanticBindingRefusal::Capacity.to_string(),
        "capacity",
        "unwrapped variants keep their code"
    );
}

/// Session-gated sites (no Session exists without BPF): pin the exact site
/// marker in each check's body, so a swapped site fails the pin.
#[test]
fn attachment_site_session_gated_checks_pin_their_sites() {
    let semantics = crate::test_support::split_sources::read("src/inventory/semantics.rs");
    let from_live_owner = semantics
        .split_once("fn from_live_owner(")
        .unwrap()
        .1
        .split_once("fn mark_startup_failed(")
        .unwrap()
        .0;
    assert!(
        from_live_owner.contains("AttachmentSite::LiveRevalidate"),
        "the live-owner revalidation names its site: {from_live_owner}"
    );
    let subject = semantics
        .split_once("fn current_provider_subject")
        .unwrap()
        .1
        .split_once("fn validate_current_provider_subject")
        .unwrap()
        .0;
    assert_eq!(
        subject
            .matches("AttachmentSite::AdmissionRevalidate")
            .count(),
        2,
        "both revalidation legs name the admission site: {subject}"
    );
    let joint = crate::test_support::split_sources::read("src/inventory/semantics/joint.rs");
    let with_native = joint.split_once("fn with_native").unwrap().1;
    let with_native = with_native
        .split_once("impl AttestedSemanticLane")
        .unwrap()
        .0;
    assert!(
        with_native.contains("AttachmentSite::JointDomain"),
        "the joint domain check names its site"
    );
    let machine =
        crate::test_support::split_sources::read("src/inventory/semantics/joint/machine.rs");
    assert!(
        machine.contains("AttachmentSite::JointAbsenceSlot"),
        "the joint absence check names its site"
    );
    let selected = crate::test_support::split_sources::read("src/inventory/semantics/selected.rs");
    let conversion = selected
        .split_once("fn from_closed_native(")
        .unwrap()
        .1
        .split_once("fn identity(")
        .unwrap()
        .0;
    assert!(
        conversion.contains("AttachmentSite::SelectedConversion"),
        "the selected conversion check names its site: {conversion}"
    );
    let failure =
        crate::test_support::split_sources::read("src/attach/selected_detailed/failure.rs");
    let retaining = failure.split_once("fn retaining(").unwrap().1;
    let retaining = retaining
        .split_once("fn from_factory_rejection(")
        .unwrap()
        .0;
    assert!(
        retaining.contains("AttachmentSite::SelectedRetaining"),
        "the retaining failure names its site: {retaining}"
    );
}

// ==== Typed instance-proof sites (v074) ====
// Every `SemanticRefusal::ProviderInstanceUnproven` producer names its exact
// site, rendered as `provider_instance_unproven:<site>`. One killing test
// per site below.

/// The full unproven vocabulary renders exactly, base code unchanged.
#[test]
fn unproven_site_labels_are_finite_and_stable() {
    use crate::inventory_semantics::UnprovenSite::*;
    let table = [
        (SealPinsChanged, "seal_pins_changed"),
        (SealWatchedMissing, "seal_watched_missing"),
        (SealTargetMismatch, "seal_target_mismatch"),
        (AdmissionValidation, "admission_validation"),
        (AdmissionSubject, "admission_subject"),
        (AdmissionNoModule, "admission_no_module"),
    ];
    assert_eq!(table.len(), 6, "the vocabulary holds still");
    for (site, label) in table {
        assert_eq!(site.label(), label);
        assert_eq!(
            SemanticRefusal::ProviderInstanceUnproven(site).to_string(),
            format!("provider_instance_unproven:{label}"),
            "the gap reason carries the site"
        );
        assert_eq!(
            SemanticRefusal::ProviderInstanceUnproven(site).code(),
            "provider_instance_unproven",
            "the base code is unchanged"
        );
    }
}

/// Stale subset pins refuse the seal at their site.
#[test]
fn unproven_site_seal_pins_changed_names_the_site() {
    let fixture = ProviderFixture::new();
    let subset = fixture.subset();
    let (retained, sides) = fixture.inputs(&subset);
    let domain = crate::attach::capture::NativeDomainId::mint();
    // Non-vacuity: the same subset seals with fresh pins.
    let sealed = seal_attached_subset_with(
        fixture.subset(),
        domain,
        CapturePolicy::Allowlisted,
        Ok(crate::kinds::DESCRIPTORS.to_vec()),
        &retained,
        &sides,
        |id| fixture.watched(id),
    );
    assert!(sealed.is_ok(), "the twin seals: {sealed:?}");
    // A real on-disk change after pinning: the gate re-judges current
    // pins on every call, so only changed bytes (never a latch) refuse.
    {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&fixture.manifest.module_path)
            .unwrap();
        file.write_all(b"x").unwrap();
        file.sync_all().unwrap();
    }
    let refused = seal_attached_subset_with(
        subset,
        domain,
        CapturePolicy::Allowlisted,
        Ok(crate::kinds::DESCRIPTORS.to_vec()),
        &retained,
        &sides,
        |id| fixture.watched(id),
    );
    assert!(
        matches!(
            refused,
            Err(SemanticRefusal::ProviderInstanceUnproven(
                UnprovenSite::SealPinsChanged
            ))
        ),
        "stale subset pins name their site: {refused:?}"
    );
}

/// A required object without a watched file refuses at its site.
#[test]
fn unproven_site_seal_watched_missing_names_the_site() {
    let fixture = ProviderFixture::new();
    let sealed = seal_fixture(&fixture);
    assert_eq!(
        sealed.receipt.validate_with(
            sealed.domain,
            CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &sealed.retained,
            &sealed.sides,
            |_| None,
            &BTreeSet::new(),
        ),
        Err(SemanticRefusal::ProviderInstanceUnproven(
            UnprovenSite::SealWatchedMissing
        )),
        "a missing watched file names its site"
    );
}

/// A watched target from another file refuses at its site.
#[test]
fn unproven_site_seal_target_mismatch_names_the_site() {
    let fixture = ProviderFixture::new();
    let sealed = seal_fixture(&fixture);
    // A second fixture pins a different file (different pin); its
    // watched target cannot prove this subset's provider.
    let other = ProviderFixture::new();
    let other_object = other.pins.pinned().next().unwrap().id;
    assert_eq!(
        sealed.receipt.validate_with(
            sealed.domain,
            CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &sealed.retained,
            &sealed.sides,
            |_| other.watched(other_object),
            &BTreeSet::new(),
        ),
        Err(SemanticRefusal::ProviderInstanceUnproven(
            UnprovenSite::SealTargetMismatch
        )),
        "a foreign watched target names its site"
    );
}

/// The admission-path unproven checks pin their sites in their bodies.
#[test]
fn unproven_site_admission_checks_pin_their_sites() {
    let semantics = crate::test_support::split_sources::read("src/inventory/semantics.rs");
    let admission = semantics
        .split_once("fn prepare_refreshed_caller_admission(")
        .unwrap()
        .1
        .split_once("fn current_provider_subject")
        .unwrap()
        .0;
    assert!(
        admission.contains("UnprovenSite::AdmissionValidation"),
        "the admission validation names its site"
    );
    let subject = semantics
        .split_once("fn current_provider_subject")
        .unwrap()
        .1
        .split_once("fn validate_current_provider_subject")
        .unwrap()
        .0;
    assert!(
        subject.contains("UnprovenSite::AdmissionSubject"),
        "the admission subject checks name their site"
    );
    let provider = semantics
        .split_once("fn validate_current_for_provider")
        .unwrap()
        .1
        .split_once("fn deliver_admission_receipt")
        .unwrap()
        .0;
    assert!(
        provider.contains("UnprovenSite::AdmissionNoModule"),
        "the missing-module leg names its site"
    );
}
