//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/initial_plan.rs

use super::*;
use p11scope_manifest::identity::{IdentityKind, ObjectIdentity};
use p11scope_manifest::manifest::WalkOutcome;
use p11scope_manifest::manifest::{
    Acquisition, FunctionRecord, Manifest, ObjectRecord, ProvenanceObject, Resolution, SCHEMA,
    SelectionAcquisition, SelectionAuthority, SelectionEvidence, SelectionNameClass,
    SelectionQuery, SelectionRequest, SelectionTable, SelectionVersionClass, SurfaceRecord,
    SurfaceSource, Version,
};
use p11scope_manifest::validate::validate_structure;
use std::collections::BTreeSet;

fn identity(tag: &str) -> ObjectIdentity {
    ObjectIdentity {
        kind: IdentityKind::GnuBuildId,
        value: Some(tag.into()),
        sha256: Some(tag.repeat(32)),
        reusable: true,
        note: None,
    }
}

/// Three objects (the module plus two more) with a queried 3.0
/// selection table whose `C_Initialize` resolves into `target`
/// (mirrors `engine_tests::manifest_selection_evidence`).
fn manifest_with_selection_ref(target: u32) -> Manifest {
    let objects = ["aa", "bb", "cc"]
        .iter()
        .enumerate()
        .map(|(index, tag)| ObjectRecord {
            id: index as u32,
            path: format!("/lib-{}.so", ["a", "b", "c"][index]),
            identity: identity(tag),
        })
        .collect::<Vec<_>>();
    let provenance_objects = objects
        .iter()
        .enumerate()
        .map(|(index, object)| ProvenanceObject {
            path: object.path.clone(),
            device_major: 8,
            device_minor: 1 + index as u64,
            inode: 101 + index as u64,
            identity: object.identity.clone(),
        })
        .collect();
    let functions = pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .chain(pkcs11_module::FUNCTION_LIST_3_0_EXTRA_FIELDS)
        .map(|field| FunctionRecord {
            name: field.name.into(),
            resolution: if field.name == "C_Initialize" {
                Resolution::Resolved {
                    object: target,
                    file_offset: 0x1000,
                }
            } else {
                Resolution::NullPointer
            },
        })
        .collect();
    let mut queries = Vec::new();
    for selector in 0..5u8 {
        for flags in 0..=1u64 {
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
            queries.push(if selector == 2 && flags == 0 {
                SelectionQuery {
                    selector,
                    request,
                    rv: 0,
                    result: Some(request),
                    inventory_matches: Vec::new(),
                    selection_table: Some(0),
                    authority: SelectionAuthority::SelectionCountOnly,
                    helper_failure: None,
                }
            } else {
                SelectionQuery {
                    selector,
                    request,
                    rv: 1,
                    result: None,
                    inventory_matches: Vec::new(),
                    selection_table: None,
                    authority: SelectionAuthority::None,
                    helper_failure: None,
                }
            });
        }
    }
    Manifest {
        schema: SCHEMA.into(),
        module_path: "/lib-a.so".into(),
        objects,
        provenance_objects,
        interface_list: Acquisition::Absent,
        surfaces: vec![SurfaceRecord {
            source: SurfaceSource::LegacyFunctionList,
            acquisition: Acquisition::Absent,
            version: None,
            walk: WalkOutcome::NotWalked,
            functions: Vec::new(),
        }],
        vendor_interfaces: Vec::new(),
        alias_groups: Vec::new(),
        selection_evidence: SelectionEvidence {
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
        },
        getters: Vec::new(),
    }
}

#[test]
fn stale_object_fallback_keeps_selection_functions_on_their_file() {
    let mut manifest = manifest_with_selection_ref(1);
    assert!(
        validate_structure(&manifest).is_empty(),
        "precondition: the manifest is valid before the fallback: {:?}",
        validate_structure(&manifest)
    );
    filter_manifest_fallbacks(&mut manifest, &BTreeSet::from([1]))
        .expect("fallback succeeds; the mis-remap below is silent, not a bail");
    // Object 1 ("/lib-b.so") is gone; surviving id 1 now names
    // old object 2 ("/lib-c.so"). The selection function must not
    // still resolve there: either it follows its file (impossible
    // for a stale target) or it is marked unusable like surfaces.
    let table = manifest
        .selection_evidence
        .tables
        .iter()
        .find(|table| table.id == 0)
        .expect("selection table survives the fallback");
    let init = table
        .functions
        .iter()
        .find(|function| function.name == "C_Initialize")
        .expect("C_Initialize survives the fallback");
    match &init.resolution {
        Resolution::Resolved { object, .. } => {
            let target = manifest
                .objects
                .iter()
                .find(|record| record.id == *object)
                .expect("resolved selection names an existing object");
            assert_eq!(
                target.path, "/lib-b.so",
                "selection still resolves into the stale file's id, now a different object"
            );
        }
        Resolution::UnusableFile { .. } => {}
        other => panic!("unexpected selection resolution after fallback: {other:?}"),
    }
}

#[test]
fn surviving_selection_function_follows_its_file_after_fallback() {
    let mut manifest = manifest_with_selection_ref(2);
    filter_manifest_fallbacks(&mut manifest, &BTreeSet::from([1]))
        .expect("fallback succeeds with a surviving selection target");
    assert!(
        !manifest.selection_evidence.selection_truncated,
        "a fallback that degrades no selection table marks nothing truncated"
    );
    // Old object 2 ("/lib-c.so") is renumbered to 1; the
    // selection function follows its file there.
    let table = manifest
        .selection_evidence
        .tables
        .iter()
        .find(|table| table.id == 0)
        .expect("selection table survives the fallback");
    let init = table
        .functions
        .iter()
        .find(|function| function.name == "C_Initialize")
        .expect("C_Initialize survives the fallback");
    match &init.resolution {
        Resolution::Resolved { object, .. } => {
            let target = manifest
                .objects
                .iter()
                .find(|record| record.id == *object)
                .expect("resolved selection names an existing object");
            assert_eq!(target.path, "/lib-c.so");
            assert_eq!(*object, 1);
        }
        other => panic!("a surviving selection target stays resolved: {other:?}"),
    }
}

#[test]
fn stale_selection_function_marks_evidence_truncated() {
    let mut manifest = manifest_with_selection_ref(1);
    filter_manifest_fallbacks(&mut manifest, &BTreeSet::from([1]))
        .expect("a degraded selection table stays valid once marked truncated");
    assert!(
        manifest.selection_evidence.selection_truncated,
        "losing a selection target degrades the table, so the evidence says truncated"
    );
}
