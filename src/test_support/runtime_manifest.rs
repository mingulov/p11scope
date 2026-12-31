//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Test-only manifest writer for providers whose tables exist only at run
//! time: `dlopen` the fixture in this process, call its `C_GetFunctionList`,
//! read the returned table and resolve every word to a file offset. The
//! manifest script cannot do this: it only reads files. Only ever used with
//! an owned test fixture, and the fixture is closed again right after.
//!
//! The legacy walk is deliberately narrow: the legacy table only, no
//! interface enumeration, no selection. Engine, plan and pinning tests need
//! hooks for the fixture's functions, not the writer's enumeration edge
//! behavior. Plan selection tests do need that behavior, so
//! [`selection_manifest`] adds the interface-list acquisition and the fixed
//! ten-call `C_GetInterface` matrix with per-call evidence, following the
//! removed offline helper's recording rules. Included by path from
//! integration targets as well as unit tests, so it uses only plain
//! dependencies, never `crate::`.

use p11scope_manifest::identity::{ObjectIdentity, identify};
use p11scope_manifest::manifest::*;
use p11scope_manifest::validate::inventory_tables;
use std::collections::BTreeMap;
use std::os::unix::fs::FileExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

/// A legacy manifest for `provider`, walked from its running tables.
///
/// The provider is opened, read and closed inside this call; nothing of it
/// stays mapped here. Fails when the fixture cannot be loaded, has no
/// `C_GetFunctionList`, or hands out no readable table.
pub fn legacy_manifest(provider: &Path) -> Result<Manifest, String> {
    if !provider.is_absolute() {
        return Err("the provider path must be absolute".into());
    }
    let path = provider
        .to_str()
        .ok_or_else(|| "the provider path is not UTF-8".to_string())?;
    let identity = identify(provider);
    if !identity.reusable {
        return Err(format!(
            "the provider file gives no reusable identity: {path}"
        ));
    }
    // SAFETY: `dlopen`/`dlsym`/`dlclose` on an owned test fixture. The
    // table call follows the PKCS#11 getter shape; `dlclose` runs before
    // this function returns, so no read address outlives the mapping.
    let name = std::ffi::CString::new(path).map_err(|error| error.to_string())?;
    let handle = unsafe { libc::dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
    if handle.is_null() {
        return Err(format!("dlopen failed for {path}"));
    }
    let table = unsafe {
        let symbol = std::ffi::CString::new("C_GetFunctionList").unwrap();
        let entry = libc::dlsym(handle, symbol.as_ptr());
        if entry.is_null() {
            libc::dlclose(handle);
            return Err(format!("{path} exports no C_GetFunctionList"));
        }
        let entry: extern "C" fn(*mut *mut std::ffi::c_void) -> u64 = std::mem::transmute(entry);
        let mut table: *mut std::ffi::c_void = std::ptr::null_mut();
        let rv = entry(&mut table);
        if rv != 0 || table.is_null() {
            libc::dlclose(handle);
            return Err(format!("C_GetFunctionList of {path} returned {rv:#x}"));
        }
        table as u64
    };
    let memory = std::fs::File::open("/proc/self/mem").map_err(|error| error.to_string())?;
    let mut version = [0u8; 8];
    if memory.read_exact_at(&mut version, table).is_err() {
        unsafe {
            libc::dlclose(handle);
        }
        return Err(format!("the table of {path} cannot be read"));
    }
    let (major, minor) = (version[0], version[1]);
    let set = inventory_tables(pkcs11_module::Surface::LegacyFunctionList {
        version: cryptoki_sys::CK_VERSION { major, minor },
    });
    let (names, complete) = match set {
        pkcs11_module::TableSet::Walk(spans) => (span_names(spans), true),
        pkcs11_module::TableSet::WalkKnownPrefix(spans) => (span_names(spans), false),
        pkcs11_module::TableSet::Refuse => {
            unsafe {
                libc::dlclose(handle);
            }
            return Err(format!("no table layout for {major}.{minor}"));
        }
    };
    let words = read_words(&memory, table, names.len());
    let maps = std::fs::read("/proc/self/maps").map_err(|error| error.to_string())?;
    let maps = scopekit_procfs::maps::parse_maps(&maps).map_err(|error| error.to_string())?;
    let meta = std::fs::metadata(provider).map_err(|error| error.to_string())?;
    let mut objects = Objects::new(path, (meta.dev(), meta.ino()), identity);
    let mut functions = Vec::with_capacity(names.len());
    for (ordinal, name) in names.iter().enumerate() {
        let Some(word) = words.get(ordinal) else {
            break;
        };
        let resolution = if *word == 0 {
            Resolution::NullPointer
        } else {
            objects.resolve(&maps, *word)
        };
        functions.push(FunctionRecord {
            name: (*name).to_owned(),
            resolution,
        });
    }
    unsafe {
        libc::dlclose(handle);
    }
    let walk = if functions.len() == names.len() {
        if complete {
            WalkOutcome::Full
        } else {
            WalkOutcome::KnownPrefix
        }
    } else {
        WalkOutcome::Unreadable {
            detail: format!("only {} of {} words readable", functions.len(), names.len()),
        }
    };
    let (objects, provenance_objects) = objects.finish()?;
    Ok(Manifest {
        schema: SCHEMA.to_string(),
        module_path: path.to_owned(),
        objects,
        provenance_objects,
        interface_list: Acquisition::Absent,
        surfaces: vec![SurfaceRecord {
            source: SurfaceSource::LegacyFunctionList,
            acquisition: Acquisition::Ok,
            version: Some(Version { major, minor }),
            walk,
            functions,
        }],
        vendor_interfaces: Vec::new(),
        alias_groups: Vec::new(),
        selection_evidence: SelectionEvidence::default(),
        getters: Vec::new(),
    })
}

/// The canonical names of a walked table layout, in ordinal order.
fn span_names(spans: &[pkcs11_module::TableSpan]) -> Vec<&'static str> {
    spans
        .iter()
        .flat_map(|span| span.fields().iter().map(|field| field.name))
        .collect()
}

/// The table words at `table`, stopping at the first unreadable one. A
/// short table (a mapped prefix with a guard page behind it) ends the
/// read; it never faults, because `/proc/self/mem` refuses instead.
fn read_words(memory: &std::fs::File, table: u64, count: usize) -> Vec<u64> {
    let width = std::mem::size_of::<usize>() as u64;
    let mut words = Vec::new();
    let mut at = match table.checked_add(width) {
        Some(at) => at,
        None => return words,
    };
    for _ in 0..count {
        if at.checked_add(width).is_none() {
            break;
        }
        let mut word = [0u8; 8];
        let bytes = &mut word[..width as usize];
        if memory.read_exact_at(bytes, at).is_err() {
            break;
        }
        words.push(u64::from_le_bytes(word));
        at += width;
    }
    words
}

/// Object records for every file a walked word resolved into. Files are
/// told apart by the `(st_dev, st_ino)` of the mapping's own path, never
/// by the maps device, which names the superblock instead.
struct Objects {
    path: String,
    module: (u64, u64),
    module_identity: ObjectIdentity,
    others: BTreeMap<(u64, u64), (u32, String, ObjectIdentity)>,
}

impl Objects {
    fn new(path: &str, module: (u64, u64), identity: ObjectIdentity) -> Self {
        Self {
            path: path.to_owned(),
            module,
            module_identity: identity,
            others: BTreeMap::new(),
        }
    }

    /// The resolution of one table word through this process's mappings.
    fn resolve(&mut self, maps: &[scopekit_procfs::maps::MapEntry], word: u64) -> Resolution {
        let Some(mapping) = maps.iter().find(|map| map.start <= word && word < map.end) else {
            return Resolution::Unmapped;
        };
        if mapping.inode == 0 {
            return Resolution::NonFileBacked;
        }
        let offset = mapping.file_offset + (word - mapping.start);
        let path = mapping
            .raw_path
            .as_ref()
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
            .unwrap_or_default();
        if mapping.permissions[2] != b'x' {
            return Resolution::UnusableFile {
                reason: "the mapping is not executable".into(),
                path_hex: scopekit_heldfile::hex(path.as_bytes()),
            };
        }
        let key = std::fs::metadata(&path)
            .map(|meta| (meta.dev(), meta.ino()))
            .unwrap_or((0, 0));
        if key == self.module {
            return Resolution::Resolved {
                object: 0,
                file_offset: offset,
            };
        }
        if key == (0, 0) {
            return Resolution::UnusableFile {
                reason: "the file cannot be opened".into(),
                path_hex: scopekit_heldfile::hex(path.as_bytes()),
            };
        }
        if let Some((id, _, _)) = self.others.get(&key) {
            return Resolution::Resolved {
                object: *id,
                file_offset: offset,
            };
        }
        let id = u32::try_from(self.others.len() + 1).unwrap_or(u32::MAX);
        let identity = identify(Path::new(&path));
        self.others.insert(key, (id, path, identity));
        Resolution::Resolved {
            object: id,
            file_offset: offset,
        }
    }

    fn finish(self) -> Result<(Vec<ObjectRecord>, Vec<ProvenanceObject>), String> {
        let (major, minor, inode) = file_key(&self.path)?;
        let mut objects = vec![ObjectRecord {
            id: 0,
            path: self.path.clone(),
            identity: self.module_identity.clone(),
        }];
        let mut provenance = vec![ProvenanceObject {
            path: self.path.clone(),
            device_major: major,
            device_minor: minor,
            inode,
            identity: self.module_identity,
        }];
        let mut others: Vec<_> = self.others.into_values().collect();
        others.sort_by_key(|(id, _, _)| *id);
        for (id, path, identity) in others {
            let (major, minor, inode) = file_key(&path)?;
            objects.push(ObjectRecord {
                id,
                path: path.clone(),
                identity: identity.clone(),
            });
            provenance.push(ProvenanceObject {
                path,
                device_major: major,
                device_minor: minor,
                inode,
                identity,
            });
        }
        Ok((objects, provenance))
    }
}

/// Major, minor and inode numbers of the file at `path`, for provenance:
/// the same mount-table key the pinning files pins under, so the plan
/// finds the manifest's objects among the pins.
fn file_key(path: &str) -> Result<(u64, u64, u64), String> {
    use std::os::unix::fs::MetadataExt as _;
    let file = std::fs::File::open(path).map_err(|error| error.to_string())?;
    let key = p11scope_manifest::identity::mapping_file_key(&file)?;
    let inode = file.metadata().map_err(|error| error.to_string())?.ino();
    Ok((key.device_major, key.device_minor, inode))
}

/// A selection-capable manifest for `provider`: the legacy surface when
/// `C_GetFunctionList` is exported, the interface-list acquisition, and the
/// fixed ten-call `C_GetInterface` matrix with one query per call and one
/// table per distinct returned table.
///
/// Every getter is optional; a missing export records its absence. The
/// interface list must be empty (fixtures list none); a provider that
/// reports interfaces fails the walk rather than forging vendor entries.
/// Reads go through `/proc/self/mem` and never fault on hostile pointers.
///
/// The `dead_code` allows below are for the integration targets that
/// include this file by path but only call [`legacy_manifest`].
#[allow(dead_code)]
pub fn selection_manifest(provider: &Path) -> Result<Manifest, String> {
    if !provider.is_absolute() {
        return Err("the provider path must be absolute".into());
    }
    let path = provider
        .to_str()
        .ok_or_else(|| "the provider path is not UTF-8".to_string())?;
    let identity = identify(provider);
    if !identity.reusable {
        return Err(format!(
            "the provider file gives no reusable identity: {path}"
        ));
    }
    // SAFETY: `dlopen`/`dlsym`/`dlclose` on an owned test fixture. Getter
    // calls follow the PKCS#11 shapes; `dlclose` runs before this function
    // returns, so no read address outlives the mapping.
    let name = std::ffi::CString::new(path).map_err(|error| error.to_string())?;
    let handle = unsafe { libc::dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
    if handle.is_null() {
        return Err(format!("dlopen failed for {path}"));
    }
    let memory = std::fs::File::open("/proc/self/mem").map_err(|error| error.to_string())?;
    let maps = std::fs::read("/proc/self/maps").map_err(|error| error.to_string())?;
    let maps = scopekit_procfs::maps::parse_maps(&maps).map_err(|error| error.to_string())?;
    let meta = std::fs::metadata(provider).map_err(|error| error.to_string())?;
    let mut objects = Objects::new(path, (meta.dev(), meta.ino()), identity);
    let legacy = legacy_surface(handle, &memory, &maps, &mut objects);
    let interface_list = interface_list_acquisition(handle);
    let selection_evidence = match selection_queries(handle) {
        None => SelectionEvidence::default(),
        Some(raw) => selection_evidence(&memory, &maps, &mut objects, raw)?,
    };
    unsafe {
        libc::dlclose(handle);
    }
    let (objects, provenance_objects) = objects.finish()?;
    Ok(Manifest {
        schema: SCHEMA.to_string(),
        module_path: path.to_owned(),
        objects,
        provenance_objects,
        interface_list: interface_list?,
        surfaces: vec![legacy],
        vendor_interfaces: Vec::new(),
        alias_groups: Vec::new(),
        selection_evidence,
        getters: Vec::new(),
    })
}

/// The legacy surface: walked when exported, absent otherwise.
#[allow(dead_code)]
fn legacy_surface(
    handle: *mut std::ffi::c_void,
    memory: &std::fs::File,
    maps: &[scopekit_procfs::maps::MapEntry],
    objects: &mut Objects,
) -> SurfaceRecord {
    let absent = SurfaceRecord {
        source: SurfaceSource::LegacyFunctionList,
        acquisition: Acquisition::Absent,
        version: None,
        walk: WalkOutcome::NotWalked,
        functions: Vec::new(),
    };
    let table = unsafe {
        let symbol = std::ffi::CString::new("C_GetFunctionList").unwrap();
        let entry = libc::dlsym(handle, symbol.as_ptr());
        if entry.is_null() {
            return absent;
        }
        let entry: extern "C" fn(*mut *mut std::ffi::c_void) -> u64 = std::mem::transmute(entry);
        let mut table: *mut std::ffi::c_void = std::ptr::null_mut();
        if entry(&mut table) != 0 || table.is_null() {
            return SurfaceRecord {
                acquisition: Acquisition::Error {
                    detail: "C_GetFunctionList returned no table".into(),
                },
                ..absent
            };
        }
        table as u64
    };
    let mut version = [0u8; 8];
    if memory.read_exact_at(&mut version, table).is_err() {
        return SurfaceRecord {
            acquisition: Acquisition::Error {
                detail: "the legacy table cannot be read".into(),
            },
            ..absent
        };
    }
    let (major, minor) = (version[0], version[1]);
    let set = inventory_tables(pkcs11_module::Surface::LegacyFunctionList {
        version: cryptoki_sys::CK_VERSION { major, minor },
    });
    let (names, complete) = match set {
        pkcs11_module::TableSet::Walk(spans) => (span_names(spans), true),
        pkcs11_module::TableSet::WalkKnownPrefix(spans) => (span_names(spans), false),
        pkcs11_module::TableSet::Refuse => {
            return SurfaceRecord {
                acquisition: Acquisition::Error {
                    detail: format!("no table layout for {major}.{minor}"),
                },
                ..absent
            };
        }
    };
    let words = read_words(memory, table, names.len());
    let mut functions = Vec::with_capacity(names.len());
    for (ordinal, name) in names.iter().enumerate() {
        let Some(word) = words.get(ordinal) else {
            break;
        };
        let resolution = if *word == 0 {
            Resolution::NullPointer
        } else {
            objects.resolve(maps, *word)
        };
        functions.push(FunctionRecord {
            name: (*name).to_owned(),
            resolution,
        });
    }
    let walk = if functions.len() == names.len() {
        if complete {
            WalkOutcome::Full
        } else {
            WalkOutcome::KnownPrefix
        }
    } else {
        WalkOutcome::Unreadable {
            detail: format!("only {} of {} words readable", functions.len(), names.len()),
        }
    };
    SurfaceRecord {
        source: SurfaceSource::LegacyFunctionList,
        acquisition: Acquisition::Ok,
        version: Some(Version { major, minor }),
        walk,
        functions,
    }
}

/// The interface-list acquisition: absent without the export, empty for a
/// zero count, an error for a failed call. A nonzero count fails the walk:
/// test fixtures list no interfaces, and vendor entries are not forged.
#[allow(dead_code)]
fn interface_list_acquisition(handle: *mut std::ffi::c_void) -> Result<Acquisition, String> {
    let entry = unsafe {
        let symbol = std::ffi::CString::new("C_GetInterfaceList").unwrap();
        libc::dlsym(handle, symbol.as_ptr())
    };
    if entry.is_null() {
        return Ok(Acquisition::Absent);
    }
    let entry: extern "C" fn(*mut std::ffi::c_void, *mut u64) -> u64 =
        unsafe { std::mem::transmute(entry) };
    let mut count: u64 = 0;
    let rv = entry(std::ptr::null_mut(), &mut count);
    if rv != 0 {
        return Ok(Acquisition::Error {
            detail: format!("C_GetInterfaceList returned {rv:#x}"),
        });
    }
    if count == 0 {
        return Ok(Acquisition::Empty);
    }
    Err(format!(
        "the test walker records no listed interfaces (count {count})"
    ))
}

/// One raw matrix call: what was asked and what came back.
#[allow(dead_code)]
struct RawCall {
    selector: u8,
    request: SelectionRequest,
    rv: u64,
    output: u64,
}

/// The fixed five-selector by two-flag matrix, or `None` without the
/// export. Request shapes match the removed helper exactly.
#[allow(dead_code)]
fn selection_queries(handle: *mut std::ffi::c_void) -> Option<Vec<RawCall>> {
    let entry = unsafe {
        let symbol = std::ffi::CString::new("C_GetInterface").unwrap();
        libc::dlsym(handle, symbol.as_ptr())
    };
    if entry.is_null() {
        return None;
    }
    let entry: extern "C" fn(
        *mut u8,
        *mut cryptoki_sys::CK_VERSION,
        *mut *mut std::ffi::c_void,
        u64,
    ) -> u64 = unsafe { std::mem::transmute(entry) };
    let mut calls = Vec::with_capacity(10);
    for selector in 0..5u8 {
        for flag in [0u64, 1] {
            let request = SelectionRequest::fixed(selector, flag).expect("fixed selector");
            let mut version = match request.version {
                SelectionVersionClass::V3_0 => cryptoki_sys::CK_VERSION { major: 3, minor: 0 },
                SelectionVersionClass::V3_1 => cryptoki_sys::CK_VERSION { major: 3, minor: 1 },
                SelectionVersionClass::V3_2 => cryptoki_sys::CK_VERSION { major: 3, minor: 2 },
                _ => cryptoki_sys::CK_VERSION { major: 0, minor: 0 },
            };
            let name = b"PKCS 11\0";
            let name_ptr = if request.name == SelectionNameClass::ExactStandard {
                name.as_ptr() as *mut u8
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
            let mut output: *mut std::ffi::c_void = std::ptr::null_mut();
            let rv = entry(name_ptr, version_ptr, &mut output, flag);
            calls.push(RawCall {
                selector,
                request,
                rv,
                output: output as u64,
            });
        }
    }
    Some(calls)
}

/// Selection evidence for the matrix calls: one query per call in matrix
/// order and one table per distinct returned table.
#[allow(dead_code)]
fn selection_evidence(
    memory: &std::fs::File,
    maps: &[scopekit_procfs::maps::MapEntry],
    objects: &mut Objects,
    calls: Vec<RawCall>,
) -> Result<SelectionEvidence, String> {
    let mut tables: Vec<SelectionTable> = Vec::new();
    let mut pair_tables = BTreeMap::<(SelectionVersionClass, u64), u8>::new();
    let mut truncated = false;
    let mut queries = Vec::with_capacity(calls.len());
    for call in calls {
        if call.rv != 0 {
            queries.push(SelectionQuery {
                selector: call.selector,
                request: call.request,
                rv: call.rv,
                result: None,
                inventory_matches: Vec::new(),
                selection_table: None,
                authority: SelectionAuthority::None,
                helper_failure: None,
            });
            continue;
        }
        let Some((interface, name_class, version_class, table, failure)) =
            read_selection_result(memory, maps, objects, call.output)
        else {
            let failure = if call.output == 0 {
                SelectionFailure::NullOutput
            } else {
                SelectionFailure::UnreadableInterface
            };
            queries.push(SelectionQuery {
                selector: call.selector,
                request: call.request,
                rv: call.rv,
                result: None,
                inventory_matches: Vec::new(),
                selection_table: None,
                authority: SelectionAuthority::None,
                helper_failure: Some(failure),
            });
            continue;
        };
        let result = SelectionRequest {
            name: name_class,
            version: version_class,
            flags: interface.2,
        };
        let mut selection_table = None;
        let mut authority = SelectionAuthority::None;
        if let Some(table) = table {
            truncated |= selection_table_incomplete(
                &table,
                failure == Some(SelectionFailure::UnreadableVersion),
            );
            let id = match tables.iter().find(|known| {
                known.version == table.version
                    && known.walk == table.walk
                    && known.functions == table.functions
            }) {
                Some(known) => known.id,
                None => {
                    let id = tables.len() as u8;
                    tables.push(SelectionTable { id, ..table });
                    id
                }
            };
            if let Some(known) = pair_tables.insert((version_class, interface.2), id)
                && known != id
            {
                truncated = true;
            }
            selection_table = Some(id);
            authority = SelectionAuthority::SelectionCountOnly;
        }
        queries.push(SelectionQuery {
            selector: call.selector,
            request: call.request,
            rv: call.rv,
            result: Some(result),
            inventory_matches: Vec::new(),
            selection_table,
            authority,
            helper_failure: failure,
        });
    }
    Ok(SelectionEvidence {
        acquisition: SelectionAcquisition::Queried,
        queries,
        tables,
        selection_truncated: truncated,
    })
}

/// A returned interface read through `/proc/self/mem`: the interface words,
/// the name and version classes, an optional table and the failure, if any.
/// `None` means no result at all (null or unreadable interface pointer).
#[allow(clippy::type_complexity, dead_code)]
fn read_selection_result(
    memory: &std::fs::File,
    maps: &[scopekit_procfs::maps::MapEntry],
    objects: &mut Objects,
    output: u64,
) -> Option<(
    (u64, u64, u64),
    SelectionNameClass,
    SelectionVersionClass,
    Option<SelectionTable>,
    Option<SelectionFailure>,
)> {
    if output == 0 {
        return None;
    }
    let words = read_words_at(memory, output, 3)?;
    let (name_pointer, table_pointer, flags) = (words[0], words[1], words[2]);
    let name = read_interface_name(memory, name_pointer);
    let name_class = if name_pointer == 0 {
        SelectionNameClass::Null
    } else if name.is_none() {
        SelectionNameClass::Unreadable
    } else if name.as_deref() == Some(b"PKCS 11".as_slice()) {
        SelectionNameClass::ExactStandard
    } else {
        SelectionNameClass::Other
    };
    if table_pointer == 0 {
        return Some((
            (name_pointer, table_pointer, flags),
            name_class,
            SelectionVersionClass::Null,
            None,
            Some(SelectionFailure::UnreadableTable),
        ));
    }
    let mut header = [0u8; 2];
    let version = memory
        .read_exact_at(&mut header, table_pointer)
        .ok()
        .map(|()| Version {
            major: header[0],
            minor: header[1],
        });
    let version_class = match version {
        None => SelectionVersionClass::Unreadable,
        Some(version) => SelectionVersionClass::of(version.major, version.minor),
    };
    let (names, complete) = match version {
        Some(version) => match inventory_tables(pkcs11_module::Surface::StandardInterface {
            version: cryptoki_sys::CK_VERSION {
                major: version.major,
                minor: version.minor,
            },
        }) {
            pkcs11_module::TableSet::Walk(spans) => (span_names(spans), true),
            pkcs11_module::TableSet::WalkKnownPrefix(spans) => (span_names(spans), false),
            pkcs11_module::TableSet::Refuse => (Vec::new(), false),
        },
        None => (
            span_names(
                match inventory_tables(pkcs11_module::Surface::LegacyFunctionList {
                    version: cryptoki_sys::CK_VERSION {
                        major: 2,
                        minor: 40,
                    },
                }) {
                    pkcs11_module::TableSet::Walk(spans) => spans,
                    _ => return None,
                },
            ),
            false,
        ),
    };
    let words = read_words(memory, table_pointer, names.len());
    let mut functions = Vec::with_capacity(names.len());
    for (ordinal, name) in names.iter().enumerate() {
        let Some(word) = words.get(ordinal) else {
            break;
        };
        let resolution = if *word == 0 {
            Resolution::NullPointer
        } else {
            objects.resolve(maps, *word)
        };
        functions.push(FunctionRecord {
            name: (*name).to_owned(),
            resolution,
        });
    }
    let walk = if version.is_none() {
        WalkOutcome::Unreadable {
            detail: if functions.len() == names.len() {
                "version header unreadable: metadata unavailable".into()
            } else {
                format!(
                    "version header unreadable: metadata unavailable; functions: only {} of {} words readable",
                    functions.len(),
                    names.len()
                )
            },
        }
    } else if functions.len() == names.len() {
        if complete {
            WalkOutcome::Full
        } else {
            WalkOutcome::KnownPrefix
        }
    } else {
        WalkOutcome::Unreadable {
            detail: format!("only {} of {} words readable", functions.len(), names.len()),
        }
    };
    let table = SelectionTable {
        id: 0,
        version: version.unwrap_or(Version { major: 0, minor: 0 }),
        walk,
        functions,
        semantic_authorized: false,
    };
    let failure = if version.is_none() {
        Some(SelectionFailure::UnreadableVersion)
    } else if name_pointer == 0 || name.is_none() {
        Some(SelectionFailure::UnreadableName)
    } else if matches!(table.walk, WalkOutcome::Unreadable { .. }) {
        Some(SelectionFailure::UnreadableTable)
    } else if selection_table_incomplete(&table, false) {
        Some(SelectionFailure::UnresolvedFunction)
    } else {
        None
    };
    Some((
        (name_pointer, table_pointer, flags),
        name_class,
        version_class,
        Some(table),
        failure,
    ))
}

/// Whether a walked table is short of its version's names, ends unreadable,
/// or holds a function that is neither resolved nor null.
#[allow(dead_code)]
fn selection_table_incomplete(table: &SelectionTable, metadata_uncertain: bool) -> bool {
    table.functions.len() != p11scope_manifest::validate::selection_table_names(table.version).len()
        || (matches!(table.walk, WalkOutcome::Unreadable { .. }) && !metadata_uncertain)
        || table.functions.iter().any(|function| {
            !matches!(
                function.resolution,
                Resolution::Resolved { .. } | Resolution::NullPointer
            )
        })
}

/// Three pointer words at `address`, or `None` when unreadable.
#[allow(dead_code)]
fn read_words_at(memory: &std::fs::File, address: u64, count: usize) -> Option<Vec<u64>> {
    let width = std::mem::size_of::<usize>() as u64;
    let mut words = Vec::with_capacity(count);
    let mut at = address;
    for _ in 0..count {
        at = at.checked_add(if words.is_empty() { 0 } else { width })?;
        at.checked_add(width)?;
        let mut word = [0u8; 8];
        let bytes = &mut word[..width as usize];
        memory.read_exact_at(bytes, at).ok()?;
        words.push(u64::from_le_bytes(word));
    }
    Some(words)
}

/// A NUL-terminated interface name of at most 64 bytes, or `None` when the
/// pointer is null or the bytes cannot be read as a terminated name.
#[allow(dead_code)]
fn read_interface_name(memory: &std::fs::File, address: u64) -> Option<Vec<u8>> {
    if address == 0 {
        return None;
    }
    let mut raw = Vec::new();
    while raw.len() < 64 {
        let mut byte = [0u8; 1];
        memory
            .read_exact_at(&mut byte, address + raw.len() as u64)
            .ok()?;
        if byte[0] == 0 {
            return Some(raw);
        }
        raw.push(byte[0]);
    }
    None
}
