//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
use p11scope::discovery::identity::{PinnedObjects, pin_manifest_objects};
use p11scope::manifest_input::validate_structure;
use p11scope::plan::{
    AdmissionPolicy, AdmissionScope, AttachPlan, build_from_sources_for_policy_scoped,
};
use p11scope_manifest::manifest::*;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The metadata fixture, built once: its file gives the manifest's object
/// identity and real function starts. The surfaces below are built by hand
/// in the shapes a runtime walk used to produce, so the plan and the
/// validator are tested without loading the provider.
fn provider() -> PathBuf {
    let directory =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("metadata-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("provider.so");
    assert!(
        Command::new("gcc")
            .arg(format!("-m{}", usize::BITS))
            .args(["-shared", "-fPIC", "-o"])
            .arg(&path)
            .arg(
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/fixtures/discover/metadata_provider.c")
            )
            .status()
            .unwrap()
            .success()
    );
    path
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

fn build_from_sources(manifest: Manifest, pins: &PinnedObjects) -> AttachPlan {
    build_from_sources_for_policy_scoped(
        &[],
        &[manifest],
        pins,
        AdmissionPolicy::detailed(),
        AdmissionScope::Named,
    )
}

/// A manifest for `provider` whose first surface is the metadata shape:
/// canonical names, ordinals 0 and 43 resolved to real function starts,
/// every other word NULL. `words` shortens the surface, like a table
/// whose tail could not be read.
fn metadata_manifest(
    provider: &Path,
    version: Option<Version>,
    walk: WalkOutcome,
    words: usize,
) -> Manifest {
    let file = scopekit_heldfile::open_object(provider).unwrap();
    let inspected = p11scope_manifest::identity::inspect_file(&file).unwrap();
    let starts = &inspected.function_starts;
    assert!(
        starts.len() >= 2,
        "the fixture must offer two function starts"
    );
    let provenance = {
        let key = p11scope_manifest::identity::mapping_file_key(&file).unwrap();
        ProvenanceObject {
            path: provider.display().to_string(),
            device_major: key.device_major,
            device_minor: key.device_minor,
            inode: key.inode,
            identity: inspected.identity.clone(),
        }
    };
    let functions = (0..words)
        .map(|ordinal| {
            let name = pkcs11_module::function_name(ordinal)
                .expect("canonical metadata ordinal")
                .to_owned();
            let resolution = match ordinal {
                0 => Resolution::Resolved {
                    object: 0,
                    file_offset: starts[0],
                },
                43 => Resolution::Resolved {
                    object: 0,
                    file_offset: starts[1],
                },
                _ => Resolution::NullPointer,
            };
            FunctionRecord { name, resolution }
        })
        .collect();
    Manifest {
        schema: SCHEMA.to_string(),
        module_path: provider.display().to_string(),
        objects: vec![ObjectRecord {
            id: 0,
            path: provider.display().to_string(),
            identity: inspected.identity,
        }],
        provenance_objects: vec![provenance],
        interface_list: Acquisition::Absent,
        surfaces: vec![SurfaceRecord {
            source: SurfaceSource::LegacyFunctionList,
            acquisition: Acquisition::Ok,
            version,
            walk,
            functions,
        }],
        vendor_interfaces: vec![],
        alias_groups: vec![],
        selection_evidence: SelectionEvidence::default(),
        getters: vec![],
    }
}

#[test]
fn historical_canonical_full_prefixes_remain_useful_without_claiming_a_complete_walk() {
    let provider = provider();
    for (major, minor) in [(2, 0), (2, 40), (3, 2), (4, 19)] {
        let version = Some(Version { major, minor });
        for (words, expected_slots) in [(0, 0), (1, 1), (3, 1), (67, 2)] {
            let manifest = metadata_manifest(&provider, version, WalkOutcome::Full, words);
            let problems = validate_structure(&manifest);
            assert!(problems.is_empty(), "{major}.{minor}/{words}: {problems:?}");
            let pins = pin_manifest_objects(&manifest).unwrap();
            let plan = build_from_sources(manifest, &pins);
            assert_eq!(plan.entries_seen, words);
            assert_eq!(plan.slots.len(), expected_slots);
            assert_eq!(plan.surfaces[0].walk, "known_prefix");
            assert!(plan.slots.iter().all(|slot| slot.semantic_authorized));
            assert!(
                !plan
                    .skipped
                    .iter()
                    .any(|entry| entry.subject == "C_WaitForSlotEvent")
            );
        }
    }
}

fn assert_header_recovery(interface: usize) {
    let provider = provider();
    let unreadable = WalkOutcome::Unreadable {
        detail: "version header unreadable: metadata unavailable".into(),
    };
    let mut manifest = metadata_manifest(&provider, None, unreadable, 68);
    if interface == 1 {
        manifest.interface_list = Acquisition::Ok;
        manifest.surfaces[0] = SurfaceRecord {
            source: SurfaceSource::LegacyFunctionList,
            acquisition: Acquisition::Absent,
            version: None,
            walk: WalkOutcome::NotWalked,
            functions: vec![],
        };
        manifest.surfaces.push(SurfaceRecord {
            source: SurfaceSource::Interface {
                index: 0,
                raw_name_hex: Some("504b4353203131".into()),
                name_lossy: Some("PKCS 11".into()),
                name_error: None,
                flags: 0,
                classification: InterfaceClassification::ExactStandard,
            },
            acquisition: Acquisition::Ok,
            version: None,
            walk: WalkOutcome::Unreadable {
                detail: "version header unreadable: metadata unavailable".into(),
            },
            functions: metadata_manifest(&provider, None, WalkOutcome::Full, 68)
                .surfaces
                .pop()
                .unwrap()
                .functions,
        });
    }
    let surface = &manifest.surfaces[interface];
    assert_eq!(surface.version, None);
    assert!(matches!(&surface.walk, WalkOutcome::Unreadable { detail } if !detail.is_empty()));
    assert_eq!(surface.functions.len(), 68);
    assert_eq!(surface.functions[43].name, "C_Sign");
    assert_eq!(surface.functions[67].name, "C_WaitForSlotEvent");
    assert!(matches!(
        surface.functions[67].resolution,
        Resolution::NullPointer
    ));
    let problems = validate_structure(&manifest);
    assert!(problems.is_empty(), "{problems:?}");
    let pins = pin_manifest_objects(&manifest).unwrap();
    let plan = build_from_sources(manifest, &pins);
    assert_eq!(plan.entries_seen, 68);
    assert_eq!(plan.slots.len(), 2);
    assert_eq!(
        plan.modules[0].tables[0].version,
        (0, 0),
        "existing public placeholder; the manifest version remains None"
    );
    assert!(
        plan.surfaces[interface]
            .walk
            .contains("version header unreadable")
    );
    assert_eq!(plan.surfaces[interface].functions, 68);
    let sign = plan
        .slots
        .iter()
        .find(|slot| slot.names == ["C_Sign"])
        .unwrap();
    assert!(sign.semantic_authorized);
    assert_ne!(sign.descriptor_index, 0);
}

#[test]
fn unreadable_legacy_header_preserves_all_readable_function_words_and_s1() {
    assert_header_recovery(0);
}

#[test]
fn unreadable_interface_header_preserves_all_readable_function_words_and_s1() {
    assert_header_recovery(1);
}

#[test]
fn reported_zero_version_stays_distinct_from_the_public_unknown_placeholder() {
    let provider = provider();
    let manifest = metadata_manifest(
        &provider,
        Some(Version { major: 0, minor: 0 }),
        legacy_walk(0, 0),
        68,
    );
    assert_eq!(
        manifest.surfaces[0].version,
        Some(Version { major: 0, minor: 0 })
    );
    let pins = pin_manifest_objects(&manifest).unwrap();
    let plan = build_from_sources(manifest, &pins);
    assert_eq!(plan.modules[0].tables[0].version, (0, 0));
    assert_eq!(plan.surfaces[0].walk, "known_prefix");
    assert_eq!(plan.entries_seen, 68);
    assert_eq!(plan.slots.len(), 2);
}

#[test]
fn imported_missing_version_is_explicit_without_changing_function_authority() {
    let provider = provider();
    for walk in [WalkOutcome::Full, WalkOutcome::KnownPrefix] {
        for words in [67, 68] {
            for version in [None, Some(Version { major: 0, minor: 0 })] {
                let manifest = metadata_manifest(&provider, version, walk.clone(), words);
                assert!(validate_structure(&manifest).is_empty());
                let pins = pin_manifest_objects(&manifest).unwrap();
                let plan = build_from_sources(manifest, &pins);
                assert_eq!(plan.modules[0].tables[0].version, (0, 0));
                assert_eq!(plan.entries_seen, words);
                assert_eq!(plan.slots.len(), 2);
                assert!(plan.slots.iter().all(|slot| slot.semantic_authorized));
                assert_eq!(
                    plan.surfaces[0]
                        .walk
                        .contains("version metadata unavailable"),
                    version.is_none(),
                    "walk={walk:?}, words={words}, version={version:?}"
                );
                assert_eq!(
                    plan.surfaces[0].walk.starts_with("known_prefix"),
                    words < 68 || matches!(walk, WalkOutcome::KnownPrefix)
                );
            }
        }
    }
}

#[test]
fn unreadable_header_and_missing_word_controls_keep_only_observed_rows() {
    let provider = provider();
    for (name, words) in [
        ("healthy", 68),
        ("missing-last", 67),
        ("no-readable-words", 0),
    ] {
        let walk = if words == 68 {
            WalkOutcome::Full
        } else {
            WalkOutcome::Unreadable {
                detail: format!("only {words} words readable"),
            }
        };
        let manifest =
            metadata_manifest(&provider, Some(Version { major: 2, minor: 0 }), walk, words);
        assert_eq!(manifest.surfaces[0].functions.len(), words, "{name}");
        assert!(validate_structure(&manifest).is_empty(), "{name}");
    }
}
