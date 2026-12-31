//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Test-only manifest writer for providers whose tables exist only at run
//! time: `dlopen` the fixture in this process, call its `C_GetFunctionList`,
//! read the returned table and resolve every word to a file offset. The
//! manifest script cannot do this: it only reads files. Only ever used with
//! an owned test fixture, and the fixture is closed again right after.
//!
//! The walk is deliberately narrow: the legacy table only, no interface
//! enumeration, no selection. Engine, plan and pinning tests need hooks for
//! the fixture's functions, not the writer's enumeration edge behavior.
//! Included by path from integration targets as well as unit tests, so it
//! uses only plain dependencies, never `crate::`.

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
