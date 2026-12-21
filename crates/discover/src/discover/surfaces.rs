//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/discover/src/discover.rs

use super::*;

pub(super) fn inventory_tables(source: Surface) -> TableSet {
    // The typed getter supplies all 68 bounded legacy positions independently
    // of its label. An unrecognized interface label retains this common ABI.
    let TableSet::Walk(spans) = tables_for(Surface::LegacyFunctionList {
        version: cryptoki_sys::CK_VERSION {
            major: 2,
            minor: 40,
        },
    }) else {
        unreachable!("the legacy ABI has a bounded field catalogue");
    };
    match (source, tables_for(source)) {
        (Surface::LegacyFunctionList { .. }, TableSet::Walk(_)) => TableSet::Walk(spans),
        (Surface::LegacyFunctionList { .. }, _) | (_, TableSet::Refuse) => {
            TableSet::WalkKnownPrefix(spans)
        }
        (_, selected) => selected,
    }
}

pub(super) fn inventory_snapshot(
    memory: &ProcessMemory,
    base: usize,
    source: Result<Surface, &str>,
) -> TableSnapshot {
    match source {
        Ok(source) => snapshot_table(memory, base, inventory_tables(source)),
        Err(_header_error) => {
            // An unavailable header gives no extension evidence, but does not
            // prevent bounded reads of the independently acquired common ABI.
            // The header error carries the helper's raw address; the
            // diagnostic keeps only the fixed prefix, like the selection
            // tables.
            let mut snapshot = snapshot_table(
                memory,
                base,
                inventory_tables(Surface::LegacyFunctionList {
                    version: cryptoki_sys::CK_VERSION {
                        major: 2,
                        minor: 40,
                    },
                }),
            );
            let detail = match &snapshot.walk {
                WalkOutcome::Unreadable { detail } => {
                    format!("version header unreadable: metadata unavailable; functions: {detail}")
                }
                _ => "version header unreadable: metadata unavailable".into(),
            };
            snapshot.walk = WalkOutcome::Unreadable { detail };
            snapshot
        }
    }
}

pub(super) fn selection_inventory_usable(source: Surface, walk: &WalkOutcome) -> bool {
    // Common-prefix recovery does not widen the fixed selection contract.
    !matches!(tables_for(source), TableSet::Refuse)
        && matches!(walk, WalkOutcome::Full | WalkOutcome::KnownPrefix)
}

pub(super) fn legacy_surface(
    acquisition: Option<Result<*mut cryptoki_sys::CK_FUNCTION_LIST, String>>,
    raw_export: Option<usize>,
    module_export: Option<usize>,
    memory: &ProcessMemory,
    maps: &maps::MapIndex<'_>,
    objects: &mut ObjectTable,
) -> (SurfaceRecord, Option<Vec<usize>>, Option<usize>) {
    let source = SurfaceSource::LegacyFunctionList;
    let Some(acquisition) = acquisition else {
        return (
            SurfaceRecord {
                source,
                acquisition: Acquisition::Absent,
                version: None,
                walk: WalkOutcome::NotWalked,
                functions: vec![],
            },
            None,
            None,
        );
    };
    if raw_export.is_some() && module_export.is_none() {
        return (
            SurfaceRecord {
                source,
                acquisition: Acquisition::Error {
                    detail: "C_GetFunctionList resolved outside the requested module".into(),
                },
                version: None,
                walk: WalkOutcome::NotWalked,
                functions: vec![],
            },
            None,
            None,
        );
    }
    let base = match acquisition {
        Ok(base) => base as usize,
        Err(detail) => {
            return (
                SurfaceRecord {
                    source,
                    acquisition: Acquisition::Error { detail },
                    version: None,
                    walk: WalkOutcome::NotWalked,
                    functions: vec![],
                },
                None,
                None,
            );
        }
    };
    let version = read_version(memory, base);
    let snapshot = inventory_snapshot(
        memory,
        base,
        version
            .as_ref()
            .map(|version| Surface::LegacyFunctionList { version: *version })
            .map_err(String::as_str),
    );
    let legacy_240 = (version
        .as_ref()
        .is_ok_and(|version| version.major == 2 && version.minor == 40)
        && matches!(&snapshot.walk, WalkOutcome::Full)
        && snapshot.values.len() == 68)
        .then(|| snapshot.values.iter().map(|(_, value)| *value).collect());
    let inventory_pointer = version
        .as_ref()
        .is_ok_and(|version| {
            selection_inventory_usable(
                Surface::LegacyFunctionList { version: *version },
                &snapshot.walk,
            )
        })
        .then_some(base);
    let functions = resolve_values(snapshot.values, maps, objects);
    (
        SurfaceRecord {
            source,
            acquisition: Acquisition::Ok,
            version: version.ok().map(manifest_version),
            walk: snapshot.walk,
            functions,
        },
        legacy_240,
        inventory_pointer,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn interface_records(
    acquisition: Result<Option<Vec<RawInterface>>, String>,
    raw_export: Option<usize>,
    exports: ExportAddresses,
    legacy_240: Option<&[usize]>,
    memory: &ProcessMemory,
    maps: &maps::MapIndex<'_>,
    module_key: ObjectKey,
    objects: &mut ObjectTable,
) -> (
    Acquisition,
    Vec<SurfaceRecord>,
    Vec<VendorInterface>,
    Vec<Option<usize>>,
) {
    if raw_export.is_some() && exports.get_interface_list.is_none() {
        return (
            Acquisition::Error {
                detail: "C_GetInterfaceList resolved outside the requested module".into(),
            },
            vec![],
            vec![],
            vec![],
        );
    }
    let raw = match acquisition {
        Err(detail) => return (Acquisition::Error { detail }, vec![], vec![], vec![]),
        Ok(None) => return (Acquisition::Absent, vec![], vec![], vec![]),
        Ok(Some(entries)) if entries.is_empty() => {
            return (Acquisition::Empty, vec![], vec![], vec![]);
        }
        Ok(Some(entries)) => entries,
    };

    let mut surfaces = Vec::new();
    let mut vendor = Vec::new();
    let mut table_ptrs = Vec::new();
    for (index, entry) in raw.into_iter().enumerate() {
        let name = read_name(memory, maps, module_key, entry.name_ptr as usize);
        let exact = name.raw.as_deref() == Some(b"PKCS 11".as_slice()) && name.error.is_none();
        let version = read_version(memory, entry.func_list as usize);

        if exact {
            let surface = interface_surface(
                index,
                &entry,
                name,
                version,
                InterfaceClassification::ExactStandard,
                false,
                memory,
                maps,
                objects,
            );
            table_ptrs.push(
                surface
                    .version
                    .is_some_and(|version| {
                        selection_inventory_usable(
                            Surface::StandardInterface {
                                version: cryptoki_sys::CK_VERSION {
                                    major: version.major,
                                    minor: version.minor,
                                },
                            },
                            &surface.walk,
                        )
                    })
                    .then_some(entry.func_list as usize),
            );
            surfaces.push(surface);
            continue;
        }

        if let Ok(version_value) = version {
            let snapshot = snapshot_table(
                memory,
                entry.func_list as usize,
                inventory_tables(Surface::StandardInterface {
                    version: version_value,
                }),
            );
            if corroborates_standard(version_value, &snapshot, exports, legacy_240) {
                let surface = interface_surface_from_snapshot(
                    index,
                    &entry,
                    name,
                    Some(version_value),
                    InterfaceClassification::CorroboratedStandardPrefix,
                    snapshot,
                    true,
                    maps,
                    objects,
                );
                table_ptrs.push(
                    selection_inventory_usable(
                        Surface::StandardInterface {
                            version: version_value,
                        },
                        &surface.walk,
                    )
                    .then_some(entry.func_list as usize),
                );
                surfaces.push(surface);
                continue;
            }
            vendor.push(vendor_interface(
                index,
                &entry,
                name,
                Some(version_value),
                None,
            ));
        } else {
            // The read failure carries the helper's raw address; the
            // manifest keeps fixed text, branched on the null pointer
            // (already recorded in `func_list_null`), never on the
            // error string.
            let version_error = if entry.func_list.is_null() {
                "null function-list pointer"
            } else {
                "function-list version header unreadable"
            };
            vendor.push(vendor_interface(
                index,
                &entry,
                name,
                None,
                Some(version_error.to_string()),
            ));
        }
    }
    (Acquisition::Ok, surfaces, vendor, table_ptrs)
}
