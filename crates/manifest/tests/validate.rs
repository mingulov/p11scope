//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Boundary regression tests for structural validation: the object,
//! path and detail limits accept at the bound and refuse past it.

use p11scope_manifest::identity::{IdentityKind, ObjectIdentity};
use p11scope_manifest::manifest::*;
use p11scope_manifest::validate::validate_structure;

fn sha_identity(seed: u8) -> ObjectIdentity {
    let hex = format!("{seed:02x}").repeat(32);
    ObjectIdentity {
        kind: IdentityKind::Sha256,
        value: Some(hex.clone()),
        sha256: Some(hex),
        reusable: true,
        note: None,
    }
}

fn minimal_valid_manifest() -> Manifest {
    let identity = sha_identity(1);
    Manifest {
        schema: SCHEMA.to_string(),
        module_path: "/obj/mod.so".into(),
        objects: vec![ObjectRecord {
            id: 0,
            path: "/obj/mod.so".into(),
            identity: identity.clone(),
        }],
        provenance_objects: vec![ProvenanceObject {
            path: "/obj/mod.so".into(),
            device_major: 8,
            device_minor: 1,
            inode: 7,
            identity,
        }],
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
        getters: vec![],
    }
}

fn object_at(index: usize) -> (ObjectRecord, ProvenanceObject) {
    let path = format!("/obj/{index}.so");
    let identity = sha_identity(index as u8);
    (
        ObjectRecord {
            id: index as u32,
            path: path.clone(),
            identity: identity.clone(),
        },
        ProvenanceObject {
            path,
            device_major: 8,
            device_minor: 1,
            inode: index as u64 + 1,
            identity,
        },
    )
}

#[test]
fn minimal_manifest_passes() {
    let manifest = minimal_valid_manifest();
    assert_eq!(validate_structure(&manifest), Vec::<String>::new());
}

#[test]
fn object_limit_accepts_512_and_refuses_513() {
    for count in [512, 513] {
        let mut manifest = minimal_valid_manifest();
        manifest.module_path = "/obj/0.so".into();
        manifest.objects.clear();
        manifest.provenance_objects.clear();
        for index in 0..count {
            let (object, provenance) = object_at(index);
            manifest.objects.push(object);
            manifest.provenance_objects.push(provenance);
        }
        let problems = validate_structure(&manifest);
        if count == 512 {
            assert!(problems.is_empty(), "{problems:?}");
        } else {
            assert!(
                problems
                    .iter()
                    .any(|problem| problem.contains("513 objects")),
                "{problems:?}"
            );
        }
    }
}

#[test]
fn path_limit_accepts_4096_and_refuses_4097() {
    for len in [4096, 4097] {
        let mut manifest = minimal_valid_manifest();
        let long = format!("/{}", "a".repeat(len - 1));
        manifest.module_path = long.clone();
        manifest.objects[0].path = long.clone();
        manifest.provenance_objects[0].path = long;
        let problems = validate_structure(&manifest);
        if len == 4096 {
            assert!(problems.is_empty(), "{problems:?}");
        } else {
            assert!(
                problems
                    .iter()
                    .any(|problem| problem.contains("4097 bytes")),
                "{problems:?}"
            );
        }
    }
}

#[test]
fn detail_limit_accepts_4096_and_refuses_4097() {
    for len in [4096, 4097] {
        let mut manifest = minimal_valid_manifest();
        manifest.interface_list = Acquisition::Ok;
        manifest.vendor_interfaces.push(VendorInterface {
            index: 0,
            raw_name_hex: None,
            name_lossy: None,
            name_error: Some("e".repeat(len)),
            version: None,
            version_error: None,
            flags: 0,
            func_list_null: true,
        });
        let problems = validate_structure(&manifest);
        if len == 4096 {
            assert!(problems.is_empty(), "{problems:?}");
        } else {
            assert!(
                problems
                    .iter()
                    .any(|problem| problem.contains("4097 bytes")),
                "{problems:?}"
            );
        }
    }
}

/// The names a scan hooks are the names a manifest may use: a library that
/// hands out its tables only under NSS's names can be described.
#[test]
fn every_getter_known_by_name_is_accepted() {
    let mut manifest = minimal_valid_manifest();
    manifest.surfaces.clear();
    manifest.getters = p11scope_file_functions::GETTERS
        .iter()
        .enumerate()
        .map(|(index, (name, _))| GetterRecord {
            name: (*name).to_string(),
            resolution: Resolution::Resolved {
                object: 0,
                file_offset: 0x10 * (index as u64 + 1),
            },
        })
        .collect();
    assert_eq!(validate_structure(&manifest), Vec::<String>::new());

    let mut guessed = manifest.clone();
    guessed.getters.truncate(1);
    guessed.getters[0].name = "XX_GetFunctionList".into();
    let problems = validate_structure(&guessed);
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("is not one of")),
        "{problems:?}"
    );

    // A version suffix is how a symbol table spells a name, not a getter.
    let mut versioned = manifest.clone();
    versioned.getters.truncate(1);
    versioned.getters[0].name = "C_GetFunctionList@@NSS_3.4".into();
    let problems = validate_structure(&versioned);
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("is not one of")),
        "{problems:?}"
    );
}

fn place(name: &str, resolution: Resolution) -> FunctionRecord {
    FunctionRecord {
        name: name.into(),
        resolution,
    }
}

fn at(file_offset: u64) -> Resolution {
    Resolution::Resolved {
        object: 0,
        file_offset,
    }
}

fn symbols(functions: Vec<FunctionRecord>) -> SurfaceRecord {
    SurfaceRecord {
        source: SurfaceSource::Symbols,
        acquisition: Acquisition::Ok,
        version: None,
        walk: WalkOutcome::Full,
        functions,
    }
}

/// Each rule of a surface from symbols refuses what breaks it.
#[test]
fn a_surface_from_symbols_refuses_each_broken_rule() {
    let with = |surfaces: Vec<SurfaceRecord>| {
        let mut manifest = minimal_valid_manifest();
        manifest.surfaces = surfaces;
        validate_structure(&manifest).join("; ")
    };
    let good = symbols(vec![
        place("C_Sign", at(16)),
        place("C_Sign", at(32)),
        place("C_Verify", Resolution::NoSymbol),
    ]);
    assert_eq!(with(vec![good.clone()]), "");

    let broken = |functions, wanted: &str| {
        let problems = with(vec![symbols(functions)]);
        assert!(problems.contains(wanted), "{wanted}: {problems}");
    };
    broken(vec![place("C_Signs", at(16))], "is not a standard function");
    broken(
        vec![place("C_Sign", at(16)), place("C_Sign", at(16))],
        "names one place twice",
    );
    broken(
        vec![
            place("C_Sign", at(16)),
            place("C_Sign", Resolution::NoSymbol),
        ],
        "both found and not found",
    );
    let problems = with(vec![good.clone(), good.clone()]);
    assert!(
        problems.contains("more than one surface from symbols"),
        "{problems}"
    );
    let mut versioned = good.clone();
    versioned.version = Some(Version {
        major: 2,
        minor: 40,
    });
    let problems = with(vec![versioned]);
    assert!(
        problems.contains("ok, full and without version"),
        "{problems}"
    );
    let mut walked = good;
    walked.source = SurfaceSource::LegacyFunctionList;
    let problems = with(vec![walked]);
    assert!(
        problems.contains("which only a surface from symbols says"),
        "{problems}"
    );
}

/// A getter whose place was refused stays with its reason; one that is just not
/// resolved is refused.
#[test]
fn a_getter_may_be_unusable_but_not_merely_unresolved() {
    let with = |resolution| {
        let mut manifest = minimal_valid_manifest();
        manifest.surfaces = vec![];
        manifest.getters = vec![GetterRecord {
            name: "C_GetFunctionList".into(),
            resolution,
        }];
        validate_structure(&manifest).join("; ")
    };
    let unusable = Resolution::UnusableFile {
        reason: "no hook".into(),
        path_hex: String::new(),
    };
    assert_eq!(with(unusable), "");
    assert!(with(Resolution::Unmapped).contains("must be resolved"));
}
