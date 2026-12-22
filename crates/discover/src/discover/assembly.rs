//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/discover/src/discover.rs

use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn interface_surface(
    index: usize,
    entry: &RawInterface,
    name: NameRead,
    version: Result<cryptoki_sys::CK_VERSION, String>,
    classification: InterfaceClassification,
    force_prefix: bool,
    memory: &ProcessMemory,
    maps: &maps::MapIndex<'_>,
    objects: &mut ObjectTable,
) -> SurfaceRecord {
    if entry.func_list.is_null() {
        return SurfaceRecord {
            source: interface_source(index, native_ulong_u64(entry.flags), name, classification),
            acquisition: Acquisition::Ok,
            version: None,
            walk: WalkOutcome::NotWalked,
            functions: vec![],
        };
    }
    let snapshot = inventory_snapshot(
        memory,
        entry.func_list as usize,
        version
            .as_ref()
            .map(|version| Surface::StandardInterface { version: *version })
            .map_err(String::as_str),
    );
    interface_surface_from_snapshot(
        index,
        entry,
        name,
        version.ok(),
        classification,
        snapshot,
        force_prefix,
        maps,
        objects,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn interface_surface_from_snapshot(
    index: usize,
    entry: &RawInterface,
    name: NameRead,
    version: Option<cryptoki_sys::CK_VERSION>,
    classification: InterfaceClassification,
    snapshot: TableSnapshot,
    force_prefix: bool,
    maps: &maps::MapIndex<'_>,
    objects: &mut ObjectTable,
) -> SurfaceRecord {
    let walk = if force_prefix && matches!(&snapshot.walk, WalkOutcome::Full) {
        WalkOutcome::KnownPrefix
    } else {
        snapshot.walk
    };
    SurfaceRecord {
        source: interface_source(index, native_ulong_u64(entry.flags), name, classification),
        acquisition: Acquisition::Ok,
        version: version.map(manifest_version),
        walk,
        functions: resolve_values(snapshot.values, maps, objects),
    }
}

pub(super) fn interface_source(
    index: usize,
    flags: u64,
    name: NameRead,
    classification: InterfaceClassification,
) -> SurfaceSource {
    SurfaceSource::Interface {
        index,
        raw_name_hex: name.raw.as_deref().map(scopekit_heldfile::hex),
        name_lossy: name.lossy,
        name_error: name.error,
        flags,
        classification,
    }
}

pub(super) fn vendor_interface(
    index: usize,
    entry: &RawInterface,
    name: NameRead,
    version: Option<cryptoki_sys::CK_VERSION>,
    version_error: Option<String>,
) -> VendorInterface {
    VendorInterface {
        index,
        raw_name_hex: name.raw.as_deref().map(scopekit_heldfile::hex),
        name_lossy: name.lossy,
        name_error: name.error,
        version: version.map(manifest_version),
        version_error,
        flags: native_ulong_u64(entry.flags),
        func_list_null: entry.func_list.is_null(),
    }
}

pub(super) fn corroborates_standard(
    version: cryptoki_sys::CK_VERSION,
    snapshot: &TableSnapshot,
    exports: ExportAddresses,
    legacy_240: Option<&[usize]>,
) -> bool {
    if matches!(
        &snapshot.walk,
        WalkOutcome::Refused | WalkOutcome::Unreadable { .. } | WalkOutcome::NotWalked
    ) {
        return false;
    }
    match (version.major, version.minor) {
        (2, 40) => {
            let values: Vec<usize> = snapshot.values.iter().map(|(_, value)| *value).collect();
            legacy_240.is_some_and(|legacy| legacy == values)
        }
        (3, _) => {
            table_value(&snapshot.values, "C_GetFunctionList") == exports.get_function_list
                && table_value(&snapshot.values, "C_GetInterfaceList") == exports.get_interface_list
                && table_value(&snapshot.values, "C_GetInterface") == exports.get_interface
                && exports.get_function_list.is_some()
                && exports.get_interface_list.is_some()
                && exports.get_interface.is_some()
        }
        _ => false,
    }
}

pub(super) fn table_value(values: &[(&'static str, usize)], name: &str) -> Option<usize> {
    values
        .iter()
        .find(|(field, _)| *field == name)
        .map(|(_, value)| *value)
}

pub(super) fn resolve_values(
    values: Vec<(&'static str, usize)>,
    maps: &maps::MapIndex<'_>,
    objects: &mut ObjectTable,
) -> Vec<FunctionRecord> {
    values
        .into_iter()
        .map(|(name, value)| FunctionRecord {
            name: name.to_string(),
            resolution: if value == 0 {
                Resolution::NullPointer
            } else {
                match maps.resolve(value as u64) {
                    maps::Resolved::File {
                        path,
                        raw_path,
                        file_offset,
                        device,
                        inode,
                        permissions,
                    } => {
                        if permissions[2] != b'x' {
                            unusable_file("mapping is not executable".into(), &raw_path)
                        } else {
                            objects.resolve(
                                path,
                                raw_path,
                                file_offset,
                                ObjectKey { device, inode },
                            )
                        }
                    }
                    maps::Resolved::Anonymous => Resolution::NonFileBacked,
                    maps::Resolved::Unmapped => Resolution::Unmapped,
                }
            },
        })
        .collect()
}

#[derive(Clone)]
pub(super) struct ObjectTable {
    pub(super) module_key: ObjectKey,
    pub(super) approved: BTreeSet<ObjectKey>,
    pub(super) ids: BTreeMap<ObjectKey, u32>,
    pub(super) records: Vec<ObjectRecord>,
    pub(super) identify_spent: Rc<IdentifyBudget>,
}

impl ObjectTable {
    pub(super) fn new(
        module_path: PathBuf,
        module_key: ObjectKey,
        identity: ObjectIdentity,
        approved: BTreeSet<ObjectKey>,
        identify_spent: Rc<IdentifyBudget>,
    ) -> Self {
        let mut ids = BTreeMap::new();
        ids.insert(module_key, 0);
        Self {
            module_key,
            approved,
            ids,
            records: vec![ObjectRecord {
                id: 0,
                path: module_path.display().to_string(),
                identity,
            }],
            identify_spent,
        }
    }

    pub(super) fn resolve(
        &mut self,
        path: MappedPath,
        raw_path: Vec<u8>,
        file_offset: u64,
        key: ObjectKey,
    ) -> Resolution {
        if !self.approved.contains(&key) {
            return unusable_file(
                "target object was not loaded for this provider".into(),
                &raw_path,
            );
        }
        if key == self.module_key {
            return Resolution::Resolved {
                object: 0,
                file_offset,
            };
        }
        let path = match path {
            MappedPath::Usable(path) => path,
            MappedPath::Unusable { reason } => {
                return unusable_file(reason, &raw_path);
            }
        };
        if let Some(id) = self.ids.get(&key) {
            return Resolution::Resolved {
                object: *id,
                file_offset,
            };
        }
        if self.records.len() >= MAX_OBJECTS {
            return unusable_file(
                format!("provider object cap {MAX_OBJECTS} reached"),
                &raw_path,
            );
        }
        let object_identity = match validated_identity(&path, key, &self.identify_spent) {
            Ok(identity) => identity,
            Err(reason) => return unusable_file(reason, &raw_path),
        };
        let id = self.records.len() as u32;
        self.ids.insert(key, id);
        self.records.push(ObjectRecord {
            id,
            path: path.display().to_string(),
            identity: object_identity,
        });
        Resolution::Resolved {
            object: id,
            file_offset,
        }
    }

    pub(super) fn into_records(self) -> Vec<ObjectRecord> {
        self.records
    }
}

pub(super) fn unusable_file(reason: String, raw_path: &[u8]) -> Resolution {
    Resolution::UnusableFile {
        reason,
        path_hex: scopekit_heldfile::hex(raw_path),
    }
}

pub(super) fn manifest_version(version: cryptoki_sys::CK_VERSION) -> Version {
    Version {
        major: version.major,
        minor: version.minor,
    }
}

/// Alias = one {object, file_offset} claimed by at least two distinct names.
pub(super) fn alias_groups(surfaces: &[SurfaceRecord]) -> Vec<AliasGroup> {
    let mut by_target: BTreeMap<(u32, u64), Vec<AliasEntry>> = BTreeMap::new();
    for (surface, record) in surfaces.iter().enumerate() {
        for function in &record.functions {
            if let Resolution::Resolved {
                object,
                file_offset,
            } = function.resolution
            {
                by_target
                    .entry((object, file_offset))
                    .or_default()
                    .push(AliasEntry {
                        surface,
                        name: function.name.clone(),
                    });
            }
        }
    }
    by_target
        .into_iter()
        .filter(|(_, entries)| {
            let mut names: Vec<&str> = entries.iter().map(|entry| entry.name.as_str()).collect();
            names.sort_unstable();
            names.dedup();
            names.len() >= 2
        })
        .map(|((object, file_offset), entries)| AliasGroup {
            object,
            file_offset,
            entries,
        })
        .collect()
}
