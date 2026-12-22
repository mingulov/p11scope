//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/discover/src/discover.rs

use super::*;

pub(super) type GetInterfaceFn = unsafe extern "C" fn(
    *mut cryptoki_sys::CK_UTF8CHAR,
    *mut cryptoki_sys::CK_VERSION,
    *mut *mut c_void,
    cryptoki_sys::CK_FLAGS,
) -> cryptoki_sys::CK_RV;

#[allow(clippy::unnecessary_cast)]
pub(super) fn native_ulong_u64(value: cryptoki_sys::CK_ULONG) -> u64 {
    value as u64
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum TableOrigin {
    File { object: ObjectKey, file_offset: u64 },
    // Used only within this helper invocation; never serialized.
    ProcessLocal(usize),
}

pub(super) struct RawSelectionResult {
    pub(super) name: SelectionNameClass,
    pub(super) version: SelectionVersionClass,
    pub(super) flags: u64,
    pub(super) table: Option<(SelectionTable, TableOrigin)>,
    pub(super) inventory_matches: Vec<usize>,
}

pub(super) struct RawSelectionQuery {
    pub(super) selector: u8,
    pub(super) request: SelectionRequest,
    pub(super) rv: u64,
    pub(super) result: Option<RawSelectionResult>,
    pub(super) helper_failure: Option<SelectionFailure>,
}

pub(super) fn selection_request(selector: u8, flags: u64) -> SelectionRequest {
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
        4 => (
            SelectionNameClass::ExactStandard,
            SelectionVersionClass::V3_2,
        ),
        _ => unreachable!("fixed selection selector"),
    };
    SelectionRequest {
        name,
        version,
        flags,
    }
}

pub(super) fn selection_maps_unchanged(
    first: &[maps::MapEntry],
    second: &[maps::MapEntry],
) -> bool {
    let file_backed = |entry: &&maps::MapEntry| {
        entry
            .raw_path
            .as_deref()
            .is_some_and(|path| path.starts_with(b"/"))
    };
    first
        .iter()
        .filter(file_backed)
        .eq(second.iter().filter(file_backed))
}

pub(super) fn selection_bracket<T, SnapshotA, Resolve, SnapshotB>(
    snapshot_a: SnapshotA,
    resolve: Resolve,
    snapshot_b: SnapshotB,
) -> Result<T, SelectionFailure>
where
    SnapshotA: FnOnce() -> Result<Vec<maps::MapEntry>, ()>,
    Resolve: FnOnce(&maps::MapIndex<'_>) -> Result<T, SelectionFailure>,
    SnapshotB: FnOnce() -> Result<Vec<maps::MapEntry>, ()>,
{
    let maps_a = snapshot_a().map_err(|_| SelectionFailure::ProviderChanged)?;
    let index_a = maps::MapIndex::new(&maps_a).map_err(|_| SelectionFailure::ProviderChanged)?;
    let resolved = resolve(&index_a);
    let maps_b = snapshot_b().map_err(|_| SelectionFailure::ProviderChanged)?;
    let index_b = maps::MapIndex::new(&maps_b).map_err(|_| SelectionFailure::ProviderChanged)?;
    if !selection_maps_unchanged(index_a.entries(), index_b.entries()) {
        return Err(SelectionFailure::ProviderChanged);
    }
    resolved
}

pub(super) fn selection_inventory_indices(
    inventory_tables: &[Option<usize>],
    pointer: usize,
) -> Vec<usize> {
    inventory_tables
        .iter()
        .enumerate()
        .filter_map(|(surface, candidate)| (*candidate == Some(pointer)).then_some(surface))
        .collect()
}

pub(super) fn selection_table_incomplete(table: &SelectionTable, metadata_uncertain: bool) -> bool {
    let expected = match inventory_tables(Surface::StandardInterface {
        version: cryptoki_sys::CK_VERSION {
            major: table.version.major,
            minor: table.version.minor,
        },
    }) {
        TableSet::Walk(spans) | TableSet::WalkKnownPrefix(spans) => {
            spans.iter().map(|span| span.fields().len()).sum()
        }
        TableSet::Refuse => unreachable!("inventory always retains the common ABI"),
    };
    table.functions.len() != expected
        || (matches!(table.walk, WalkOutcome::Unreadable { .. }) && !metadata_uncertain)
        || table.functions.iter().any(|function| {
            !matches!(
                function.resolution,
                Resolution::Resolved { .. } | Resolution::NullPointer
            )
        })
}

pub(super) fn confirm_selection_snapshot(
    memory: &ProcessMemory,
    pointer: usize,
    snapshot: &TableSnapshot,
    version: Option<(u8, u8)>,
) -> Result<Option<String>, SelectionFailure> {
    let width = std::mem::size_of::<usize>();
    let start = pointer
        .checked_add(pkcs11_module::FUNCTION_LIST_FIELDS[0].offset)
        .ok_or(SelectionFailure::ProviderChanged)?;
    let bytes = snapshot
        .values
        .len()
        .checked_mul(width)
        .and_then(|length| memory.read_exact(start, length).ok())
        .ok_or(SelectionFailure::ProviderChanged)?;
    if !bytes
        .chunks_exact(width)
        .zip(&snapshot.values)
        .all(|(word, (_, expected))| usize::from_ne_bytes(word.try_into().unwrap()) == *expected)
    {
        return Err(SelectionFailure::ProviderChanged);
    }
    let confirmed_version = read_version(memory, pointer)
        .ok()
        .map(|version| (version.major, version.minor));
    Ok((confirmed_version != version).then(|| {
        format!(
            "version metadata changed: {} complete function words retained",
            snapshot.values.len()
        )
    }))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn selection_acquisition(
    lib: &Library,
    raw_export: Option<usize>,
    module_export: Option<usize>,
    memory: &ProcessMemory,
    inventory_tables: &[Option<usize>],
    module_path: &Path,
    module_file_key: ObjectKey,
    module_key: ObjectKey,
    module_identity: &ObjectIdentity,
    objects: &mut ObjectTable,
    identify_spent: &IdentifyBudget,
    read_maps: &impl Fn() -> std::io::Result<Vec<u8>>,
) -> (SelectionAcquisition, Vec<RawSelectionQuery>) {
    if raw_export.is_none() {
        return (SelectionAcquisition::ExportAbsent, Vec::new());
    }
    if module_export.is_none() {
        return (SelectionAcquisition::ExportOutsideModule, Vec::new());
    }
    let get_interface: libloading::Symbol<'_, GetInterfaceFn> = unsafe {
        match lib.get(b"C_GetInterface\0") {
            Ok(symbol) => symbol,
            Err(_) => return (SelectionAcquisition::ExportOutsideModule, Vec::new()),
        }
    };
    let mut queries = Vec::with_capacity(10);
    for selector in 0..5u8 {
        for flag in [0u8, 1] {
            let flags: cryptoki_sys::CK_FLAGS = flag.into();
            let request = selection_request(selector, native_ulong_u64(flags));
            let mut version = match request.version {
                SelectionVersionClass::V3_0 => cryptoki_sys::CK_VERSION { major: 3, minor: 0 },
                SelectionVersionClass::V3_1 => cryptoki_sys::CK_VERSION { major: 3, minor: 1 },
                SelectionVersionClass::V3_2 => cryptoki_sys::CK_VERSION { major: 3, minor: 2 },
                _ => cryptoki_sys::CK_VERSION { major: 0, minor: 0 },
            };
            let mut output = std::ptr::null_mut();
            let name = b"PKCS 11\0";
            let name_ptr = if request.name == SelectionNameClass::ExactStandard {
                name.as_ptr() as *mut cryptoki_sys::CK_UTF8CHAR
            } else {
                std::ptr::null_mut()
            };
            let version_ptr = matches!(
                request.version,
                SelectionVersionClass::V3_0
                    | SelectionVersionClass::V3_1
                    | SelectionVersionClass::V3_2
            )
            .then_some(&mut version as *mut cryptoki_sys::CK_VERSION)
            .unwrap_or(std::ptr::null_mut());
            let rv = unsafe { get_interface(name_ptr, version_ptr, &mut output, flags) };
            let (result, helper_failure) = if rv != cryptoki_sys::CKR_OK {
                (None, None)
            } else if output.is_null() {
                (None, Some(SelectionFailure::NullOutput))
            } else {
                let mut captured = None;
                let mut candidate_objects = objects.clone();
                let bracket = selection_bracket(
                    || {
                        stable_selection_maps(
                            module_path,
                            module_file_key,
                            module_identity,
                            identify_spent,
                            read_maps,
                        )
                    },
                    |maps_a| {
                        let (name_pointer, table_pointer, returned_flags) =
                            read_interface(memory, output as usize)
                                .map_err(|_| SelectionFailure::UnreadableInterface)?;
                        let inventory_matches =
                            selection_inventory_indices(inventory_tables, table_pointer);
                        let name = read_name(memory, maps_a, module_key, name_pointer);
                        let version_read = read_version(memory, table_pointer);
                        let name_class = selection_name_class(&name, name_pointer);
                        let mut version_class =
                            selection_version_class(&version_read, table_pointer);
                        let source = version_read
                            .as_ref()
                            .map(|version| Surface::StandardInterface { version: *version })
                            .map_err(String::as_str);
                        let table_snapshot = (table_pointer != 0)
                            .then(|| inventory_snapshot(memory, table_pointer, source));
                        let mut helper_failure = if table_pointer == 0 {
                            Some(SelectionFailure::UnreadableTable)
                        } else if version_read.is_err() {
                            Some(SelectionFailure::UnreadableVersion)
                        } else if name_pointer == 0 || name.error.is_some() {
                            Some(SelectionFailure::UnreadableName)
                        } else if table_snapshot.as_ref().is_some_and(|snapshot| {
                            matches!(snapshot.walk, WalkOutcome::Unreadable { .. })
                        }) {
                            Some(SelectionFailure::UnreadableTable)
                        } else {
                            None
                        };
                        let mut selection_table = None;
                        if inventory_matches.is_empty()
                            && let Some(snapshot) = &table_snapshot
                        {
                            let (table, origin) = selection_table_for(
                                table_pointer,
                                version_read
                                    .as_ref()
                                    .ok()
                                    .map_or(Version { major: 0, minor: 0 }, |version| {
                                        manifest_version(*version)
                                    }),
                                snapshot,
                                maps_a,
                                &mut candidate_objects,
                            );
                            if helper_failure.is_none()
                                && selection_table_incomplete(&table, version_read.is_err())
                            {
                                helper_failure = Some(SelectionFailure::UnresolvedFunction);
                            }
                            selection_table = Some((table, origin));
                        }
                        // Compare every captured word, including invalid targets,
                        // and metadata again before accepting a heap or file view.
                        let confirmed_interface = read_interface(memory, output as usize)
                            .map_err(|_| SelectionFailure::ProviderChanged)?;
                        let confirmed_name = read_name(memory, maps_a, module_key, name_pointer);
                        if confirmed_interface != (name_pointer, table_pointer, returned_flags)
                            || confirmed_name.raw != name.raw
                            || confirmed_name.error != name.error
                        {
                            return Err(SelectionFailure::ProviderChanged);
                        }
                        if let Some(snapshot) = &table_snapshot
                            && let Some(diagnostic) = confirm_selection_snapshot(
                                memory,
                                table_pointer,
                                snapshot,
                                version_read
                                    .as_ref()
                                    .ok()
                                    .map(|version| (version.major, version.minor)),
                            )?
                        {
                            helper_failure = Some(SelectionFailure::UnreadableVersion);
                            if let Some((table, _)) = &mut selection_table {
                                table.walk = WalkOutcome::Unreadable {
                                    detail: match &snapshot.walk {
                                        WalkOutcome::Unreadable { .. } if version_read.is_err() => {
                                            format!(
                                                "version header unreadable: metadata unavailable; {diagnostic}"
                                            )
                                        }
                                        WalkOutcome::Unreadable { .. } => {
                                            format!("{diagnostic}; function tail unavailable")
                                        }
                                        _ => diagnostic,
                                    },
                                };
                            } else {
                                // Ordinary inventory retains its observed version;
                                // the unstable query gets no agreement authority.
                                version_class = SelectionVersionClass::Unreadable;
                                eprintln!("warning: {diagnostic}");
                            }
                        }
                        captured = Some((
                            RawSelectionResult {
                                name: name_class,
                                version: version_class,
                                flags: returned_flags,
                                table: selection_table,
                                inventory_matches,
                            },
                            helper_failure,
                        ));
                        Ok(())
                    },
                    || {
                        stable_selection_maps(
                            module_path,
                            module_file_key,
                            module_identity,
                            identify_spent,
                            read_maps,
                        )
                    },
                );
                match bracket {
                    Ok(()) => {
                        *objects = candidate_objects;
                        captured
                            .map(|(result, helper_failure)| (Some(result), helper_failure))
                            .unwrap_or((None, Some(SelectionFailure::UnreadableInterface)))
                    }
                    Err(SelectionFailure::ProviderChanged) => captured
                        .map(|(mut result, _)| {
                            result.table = None;
                            (Some(result), Some(SelectionFailure::ProviderChanged))
                        })
                        .unwrap_or((None, Some(SelectionFailure::ProviderChanged))),
                    Err(failure) => (None, Some(failure)),
                }
            };
            queries.push(RawSelectionQuery {
                selector,
                request,
                rv: native_ulong_u64(rv),
                result,
                helper_failure,
            });
        }
    }
    (SelectionAcquisition::Queried, queries)
}

pub(super) fn ptr_bytes(bytes: &[u8], offset: usize) -> Result<usize, String> {
    let width = std::mem::size_of::<usize>();
    let end = offset
        .checked_add(width)
        .ok_or_else(|| "interface pointer offset overflow".to_string())?;
    let bytes = bytes
        .get(offset..end)
        .ok_or_else(|| "short CK_INTERFACE read".to_string())?;
    match width {
        8 => Ok(u64::from_ne_bytes(bytes.try_into().unwrap()) as usize),
        4 => Ok(u32::from_ne_bytes(bytes.try_into().unwrap()) as usize),
        _ => Err("unsupported provider pointer width".into()),
    }
}

pub(super) fn read_interface(
    memory: &ProcessMemory,
    address: usize,
) -> Result<(usize, usize, u64), String> {
    let width = std::mem::size_of::<usize>();
    let bytes = memory.read_exact(address, width * 3)?;
    Ok((
        ptr_bytes(&bytes, 0)?,
        ptr_bytes(&bytes, width)?,
        ptr_bytes(&bytes, width * 2)? as u64,
    ))
}

pub(super) fn selection_name_class(name: &NameRead, pointer: usize) -> SelectionNameClass {
    if pointer == 0 {
        SelectionNameClass::Null
    } else if name.error.is_some() {
        SelectionNameClass::Unreadable
    } else if name.raw.as_deref() == Some(b"PKCS 11".as_slice()) {
        SelectionNameClass::ExactStandard
    } else {
        SelectionNameClass::Other
    }
}

pub(super) fn selection_version_class(
    version: &Result<cryptoki_sys::CK_VERSION, String>,
    pointer: usize,
) -> SelectionVersionClass {
    if pointer == 0 {
        SelectionVersionClass::Null
    } else {
        match version {
            Ok(version) => match (version.major, version.minor) {
                (2, 40) => SelectionVersionClass::V2_40,
                (3, 0) => SelectionVersionClass::V3_0,
                (3, 1) => SelectionVersionClass::V3_1,
                (3, 2) => SelectionVersionClass::V3_2,
                _ => SelectionVersionClass::Other,
            },
            Err(_) => SelectionVersionClass::Unreadable,
        }
    }
}

pub(super) fn selection_result_readable(result: &SelectionRequest) -> bool {
    !matches!(
        (result.name, result.version),
        (SelectionNameClass::Null | SelectionNameClass::Unreadable, _)
            | (
                _,
                SelectionVersionClass::Null | SelectionVersionClass::Unreadable
            )
    )
}

pub(super) fn inventory_name_class(source: &SurfaceSource) -> SelectionNameClass {
    let SurfaceSource::Interface {
        raw_name_hex,
        name_error,
        ..
    } = source
    else {
        return SelectionNameClass::Null;
    };
    if name_error.is_some() {
        SelectionNameClass::Unreadable
    } else if raw_name_hex.as_deref() == Some("504b4353203131") {
        SelectionNameClass::ExactStandard
    } else if raw_name_hex.is_some() {
        SelectionNameClass::Other
    } else {
        SelectionNameClass::Null
    }
}

pub(super) fn inventory_version_class(surface: &SurfaceRecord) -> SelectionVersionClass {
    match surface.version {
        Some(version) => match (version.major, version.minor) {
            (2, 40) => SelectionVersionClass::V2_40,
            (3, 0) => SelectionVersionClass::V3_0,
            (3, 1) => SelectionVersionClass::V3_1,
            (3, 2) => SelectionVersionClass::V3_2,
            _ => SelectionVersionClass::Other,
        },
        None if matches!(surface.walk, WalkOutcome::Unreadable { .. }) => {
            SelectionVersionClass::Unreadable
        }
        None => SelectionVersionClass::Null,
    }
}

pub(super) fn selection_table_for(
    pointer: usize,
    version: Version,
    snapshot: &TableSnapshot,
    maps: &maps::MapIndex<'_>,
    objects: &mut ObjectTable,
) -> (SelectionTable, TableOrigin) {
    let origin = match maps.resolve(pointer as u64) {
        maps::Resolved::File {
            device,
            inode,
            file_offset,
            ..
        } => TableOrigin::File {
            object: ObjectKey { device, inode },
            file_offset,
        },
        maps::Resolved::Anonymous | maps::Resolved::Unmapped => TableOrigin::ProcessLocal(pointer),
    };
    let functions = resolve_values(snapshot.values.clone(), maps, objects);
    (
        SelectionTable {
            id: 0,
            version,
            walk: match &snapshot.walk {
                WalkOutcome::Unreadable { detail } => WalkOutcome::Unreadable {
                    detail: if detail.starts_with("version header unreadable:") {
                        format!(
                            "version header unreadable: metadata unavailable; {} complete function words",
                            snapshot.values.len()
                        )
                    } else {
                        format!(
                            "function word {} unreadable after {} complete function words",
                            snapshot.values.len(),
                            snapshot.values.len()
                        )
                    },
                },
                walk => walk.clone(),
            },
            functions,
            semantic_authorized: false,
        },
        origin,
    )
}

pub(super) fn stable_selection_maps(
    module_path: &Path,
    expected_key: ObjectKey,
    expected_identity: &ObjectIdentity,
    identify_spent: &IdentifyBudget,
    read_maps: &impl Fn() -> std::io::Result<Vec<u8>>,
) -> Result<Vec<maps::MapEntry>, ()> {
    let mut budget = UnboundedProbeBudget;
    // A torn snapshot is read again like every other maps read here,
    // instead of failing the revalidation spuriously.
    let current_maps = read_self_maps_with(read_maps).map_err(|_| ())?;
    stable_selection_maps_with_probe(
        module_path,
        expected_key,
        expected_identity,
        &KernelSelfMappingProbe,
        &mut budget,
        identify_spent,
        current_maps,
    )
}

pub(super) fn stable_selection_maps_with_probe(
    module_path: &Path,
    expected_key: ObjectKey,
    expected_identity: &ObjectIdentity,
    probe: &impl SelfMappingProbe,
    budget: &mut dyn ProbeBudget,
    identify_spent: &IdentifyBudget,
    current_maps: Vec<maps::MapEntry>,
) -> Result<Vec<maps::MapEntry>, ()> {
    let file = scopekit_heldfile::open_object(module_path).map_err(|_| ())?;
    let current_key = file_key(&file).map_err(|_| ())?;
    let current_identity = validated_file_identity_with_probe(
        module_path,
        &file,
        current_key,
        probe,
        budget,
        identify_spent,
    )
    .map_err(|_| ())?;
    if current_key != expected_key || current_identity != *expected_identity {
        return Err(());
    }
    if current_maps
        .iter()
        .any(|mapping| ObjectKey::of(mapping) == expected_key)
    {
        return Ok(current_maps);
    }
    // On pre-6.8 kernels the overlay fd key never appears in maps; accept
    // only when the kernel renders this exact fd at a key the snapshot
    // contains.
    if let Some(probed) = self_mapped_fallback_key(&file, maps_file_key(current_key), budget, probe)
        && current_maps
            .iter()
            .any(|mapping| maps_file_key(ObjectKey::of(mapping)) == probed)
    {
        return Ok(current_maps);
    }
    Err(())
}

pub(super) fn selection_records(
    acquisition: (SelectionAcquisition, Vec<RawSelectionQuery>),
    surfaces: &[SurfaceRecord],
) -> SelectionEvidence {
    let (acquisition, raw_queries) = acquisition;
    if !matches!(acquisition, SelectionAcquisition::Queried) {
        return SelectionEvidence {
            acquisition,
            ..SelectionEvidence::default()
        };
    }
    let mut tables = Vec::<SelectionTable>::new();
    let mut pair_tables = BTreeMap::<(SelectionVersionClass, u64), u8>::new();
    let mut table_observations = Vec::<(TableOrigin, SelectionTable)>::new();
    let mut selection_truncated = false;
    let mut queries = Vec::with_capacity(raw_queries.len());
    for raw in raw_queries {
        if raw.rv != 0 {
            queries.push(SelectionQuery {
                selector: raw.selector,
                request: raw.request,
                rv: raw.rv,
                result: None,
                inventory_matches: Vec::new(),
                selection_table: None,
                authority: SelectionAuthority::None,
                helper_failure: None,
            });
            continue;
        }
        let Some(raw_result) = raw.result else {
            queries.push(SelectionQuery {
                selector: raw.selector,
                request: raw.request,
                rv: raw.rv,
                result: None,
                inventory_matches: Vec::new(),
                selection_table: None,
                authority: SelectionAuthority::None,
                helper_failure: raw.helper_failure,
            });
            continue;
        };
        let result = SelectionRequest {
            name: raw_result.name,
            version: raw_result.version,
            flags: raw_result.flags,
        };
        let mut matches = raw_result
            .inventory_matches
            .into_iter()
            .filter(|surface| *surface < surfaces.len())
            .map(|surface| {
                let surface_name = inventory_name_class(&surfaces[surface].source);
                let surface_version = inventory_version_class(&surfaces[surface]);
                SelectionInventoryMatch {
                    surface,
                    name_agrees: !matches!(
                        (result.name, surface_name),
                        (SelectionNameClass::Null | SelectionNameClass::Unreadable, _)
                            | (_, SelectionNameClass::Null | SelectionNameClass::Unreadable)
                    ) && matches!(
                        surfaces[surface].source,
                        SurfaceSource::Interface { .. }
                    ) && result.name == surface_name,
                    version_agrees: !matches!(
                        (result.version, surface_version),
                        (
                            SelectionVersionClass::Null | SelectionVersionClass::Unreadable,
                            _
                        ) | (
                            _,
                            SelectionVersionClass::Null | SelectionVersionClass::Unreadable
                        )
                    ) && result.version == surface_version,
                }
            })
            .collect::<Vec<_>>();
        if matches.len() > 16 {
            matches.truncate(16);
            selection_truncated = true;
        }
        let mut selection_table = None;
        let mut authority = SelectionAuthority::None;
        if let Some((mut table, origin)) = raw_result.table
            && matches.is_empty()
        {
            selection_truncated |= selection_table_incomplete(
                &table,
                raw.helper_failure == Some(SelectionFailure::UnreadableVersion),
            );
            let pair = (result.version, result.flags);
            let table_id = if let Some((_, known)) =
                table_observations.iter().find(|(known_origin, known)| {
                    *known_origin == origin
                        && known.version == table.version
                        && known.walk == table.walk
                        && known.functions == table.functions
                }) {
                known.id
            } else {
                let table_id = tables.len() as u8;
                table.id = table_id;
                table_observations.push((origin, table.clone()));
                tables.push(table);
                table_id
            };
            if let Some(known_id) = pair_tables.insert(pair, table_id)
                && known_id != table_id
            {
                selection_truncated = true;
            }
            selection_table = Some(table_id);
            authority = SelectionAuthority::SelectionCountOnly;
        }
        if !matches.is_empty() && raw.helper_failure.is_none() && selection_result_readable(&result)
        {
            authority = SelectionAuthority::Inventory;
        }
        queries.push(SelectionQuery {
            selector: raw.selector,
            request: raw.request,
            rv: raw.rv,
            result: Some(result),
            inventory_matches: matches,
            selection_table,
            authority,
            helper_failure: raw.helper_failure,
        });
    }
    SelectionEvidence {
        acquisition,
        queries,
        tables,
        selection_truncated,
    }
}
