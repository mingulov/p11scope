//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/plan/tests.rs

use super::{
    Acquisition, FunctionRecord, IdentityKind, Manifest, ObjectIdentity, ObjectRecord,
    ProvenanceObject, Resolution, SCHEMA, SelectionEvidence, SurfaceRecord, SurfaceSource,
    WalkOutcome,
};

pub(super) fn manifest_with(functions: Vec<FunctionRecord>) -> Manifest {
    Manifest {
        schema: SCHEMA.to_string(),
        module_path: "/opt/p11.so".into(),
        objects: vec![ObjectRecord {
            id: 0,
            path: "/opt/p11.so".into(),
            identity: ObjectIdentity {
                kind: IdentityKind::GnuBuildId,
                value: Some("aa".into()),
                sha256: Some("11".repeat(32)),
                reusable: true,
                note: None,
            },
        }],
        provenance_objects: vec![ProvenanceObject {
            path: "/opt/p11.so".into(),
            device_major: 8,
            device_minor: 1,
            inode: 42,
            identity: ObjectIdentity {
                kind: IdentityKind::GnuBuildId,
                value: Some("aa".into()),
                sha256: Some("11".repeat(32)),
                reusable: true,
                note: None,
            },
        }],
        interface_list: Acquisition::Absent,
        surfaces: vec![SurfaceRecord {
            source: SurfaceSource::LegacyFunctionList,
            acquisition: Acquisition::Ok,
            version: None,
            walk: WalkOutcome::Full,
            functions,
        }],
        vendor_interfaces: vec![],
        alias_groups: vec![],
        selection_evidence: SelectionEvidence::default(),
        getters: Vec::new(),
    }
}

pub(super) fn rec(name: &str, r: Resolution) -> FunctionRecord {
    FunctionRecord {
        name: name.into(),
        resolution: r,
    }
}

pub(super) fn resolved(name: &str, file_offset: u64) -> FunctionRecord {
    rec(
        name,
        Resolution::Resolved {
            object: 0,
            file_offset,
        },
    )
}
