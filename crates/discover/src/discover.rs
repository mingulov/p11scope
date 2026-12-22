//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! dlopen + table-walk glue: raw provider facts become bounded manifest evidence.
//! The helper never calls C_Initialize and performs only the fixed v5
//! C_GetInterface compatibility matrix.

use libloading::Library;
use p11scope_manifest::identity::{self, ObjectIdentity, maps_file_key};
use p11scope_manifest::manifest::*;
use pkcs11_module::{RawInterface, Surface, TableSet, function_list, interface_list, tables_for};
use scopekit_heldfile::{ProbeBudget, UnboundedProbeBudget};
use scopekit_identity::file::probe::{
    KernelSelfMappingProbe, SelfMappingProbe, opened_file_matches_maps, self_mapped_fallback_key,
};
use scopekit_procfs::maps::{self, Device, MappedPath, ObjectKey};
use scopekit_procfs::maps_read::read_maps_bytes;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::os::raw::c_void;
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use self::assembly::*;
use self::loaded::*;
use self::memory::*;
use self::selection::*;
use self::surfaces::*;

mod assembly;
mod loaded;
mod memory;
mod selection;
mod surfaces;

const INTERFACE_NAME_CAP: usize = 64;
const MAX_OBJECTS: usize = 512;
const MAX_TOTAL_OBJECT_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, Copy, Default)]
struct ExportAddresses {
    get_function_list: Option<usize>,
    get_interface_list: Option<usize>,
    get_interface: Option<usize>,
}

pub fn discover(module_path: &Path) -> Result<Manifest, String> {
    if !module_path.is_absolute() {
        return Err("--module must be an absolute path".into());
    }
    discover_with_self_memory(module_path, ProcessMemory::open()?.0)
}

/// Upper bound on provider-directory siblings preloaded for one discovery.
/// The Firefox snap needs five; the bound keeps a hostile DT_NEEDED closure
/// finite. Past it the fallback gives up and the original loader diagnosis
/// stands.
const MAX_SIBLING_PRELOADS: usize = 64;

/// A DT_NEEDED name the sibling fallback may resolve: a bare file name with
/// no path separator, so the candidate can only name the provider's own
/// directory. Names with a separator (absolute or relative paths the loader
/// resolves itself), `.`/`..` and empty names are never preloaded.
fn is_bare_library_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains('/') && !name.contains('\0')
}

/// Whether the sibling fallback may `dlopen` `candidate`: a regular file
/// beside the provider, or a symlink whose fully-resolved target is a
/// regular file staying inside the provider's canonical directory
/// (SONAME links like `libfoo.so.1 -> libfoo.so.1.2.3`). Anything else —
/// directories, outside links, unresolvable names — stays for the normal
/// loader search. A swap between this check and the load is outside the
/// model: a writer in the provider's own directory already owns it.
fn sibling_is_usable(dir_canonical: Option<&Path>, candidate: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(candidate) else {
        return false;
    };
    if meta.is_file() {
        return true;
    }
    if !meta.file_type().is_symlink() {
        return false;
    }
    let Some(dir) = dir_canonical else {
        return false;
    };
    std::fs::canonicalize(candidate).is_ok_and(|target| target.starts_with(dir) && target.is_file())
}

/// Preload this provider's own-directory dependencies: for every DT_NEEDED
/// bare name — transitively, the provider's needs plus every discovered
/// sibling's needs, whether or not that sibling loaded yet — `dlopen` the
/// same-directory file by absolute path, keeping each handle alive in the
/// returned vector. Loads retry to a fixpoint after every success, so
/// dependency order never matters (P → A → B loads B, then A on retry,
/// then the provider retry). Only regular files and in-directory symlinks
/// resolving inside the directory are loaded (see `sibling_is_usable`);
/// directories, outside links and anything else are skipped, and names
/// absent from the directory stay for the normal loader search. No
/// environment is read or set: the loader environment stays sanitized. One
/// unloadable file never aborts the whole fallback: an open, parse, or
/// `dlopen` failure skips that sibling (its own needs are still parsed, so
/// a dependency it names can load first), while a genuinely missing library
/// still fails the retry with an accurate diagnosis. Only the preload cap
/// below aborts the fallback; the caller then keeps the original loader
/// diagnosis.
mod siblings;

fn preload_sibling_dependencies(module_path: &Path) -> Result<Vec<Library>, String> {
    let dir = module_path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .ok_or_else(|| "--module names no directory".to_string())?;
    let dir_canonical = std::fs::canonicalize(dir).ok();
    let mut preloads = Vec::new();
    // Needs are parsed once per file; loads retry until a full round
    // loads nothing new.
    let mut parsed: BTreeSet<PathBuf> = BTreeSet::new();
    let mut loaded: BTreeSet<PathBuf> = BTreeSet::new();
    let mut failed: BTreeSet<PathBuf> = BTreeSet::new();
    let mut to_parse = vec![module_path.to_path_buf()];
    // One meter for the whole sibling parse (see `siblings`): once it
    // is spent no further sibling is parsed (the loads already queued
    // still retry, and the original loader diagnosis stands).
    let siblings = |meter: &mut scopekit_elf::ProofMeter| loop {
        siblings::parse_queued(&mut to_parse, &mut parsed, meter, |name| {
            let candidate = dir.join(name);
            let admitted = is_bare_library_name(name)
                && candidate != *module_path
                && !loaded.contains(&candidate)
                && sibling_is_usable(dir_canonical.as_deref(), &candidate);
            admitted.then(|| {
                failed.insert(candidate.clone());
                candidate
            })
        });
        // Retry every failure: a sibling unloadable for a missing
        // same-directory dependency may load now that its dependency did.
        // Each round that continues loads at least one new sibling, and
        // loads are capped below, so this terminates.
        let mut progress = false;
        let retry: Vec<PathBuf> = failed.iter().cloned().collect();
        failed.clear();
        for candidate in retry {
            if preloads.len() >= MAX_SIBLING_PRELOADS {
                return Err(format!(
                    "provider directory holds more than {MAX_SIBLING_PRELOADS} needed siblings"
                ));
            }
            match unsafe { Library::new(&candidate) } {
                Ok(sibling) => {
                    preloads.push(sibling);
                    loaded.insert(candidate);
                    progress = true;
                }
                Err(_) => {
                    failed.insert(candidate);
                }
            }
        }
        if !progress {
            break Ok(());
        }
    };
    scopekit_elf::ProofMeter::tallied(siblings).0?;
    Ok(preloads)
}

/// `dlopen` the provider, resolving its own-directory siblings on failure.
/// The first attempt is exactly today's load: when every dependency
/// resolves through the normal search, nothing else runs and no behavior
/// changes. Only when that fails, the sibling fallback preloads validated
/// same-directory dependencies (see `preload_sibling_dependencies`) and
/// retries once. With no usable sibling the original loader diagnosis is
/// returned unchanged; after a retry the retry's diagnosis names what is
/// still missing. Returned sibling handles must stay alive while `lib` is
/// used.
fn dlopen_with_sibling_fallback(module_path: &Path) -> Result<(Library, Vec<Library>), String> {
    match unsafe { Library::new(module_path) } {
        Ok(lib) => Ok((lib, Vec::new())),
        Err(first) => {
            let first = format!("cannot dlopen {}: {first}", module_path.display());
            let preloads = match preload_sibling_dependencies(module_path) {
                Ok(preloads) if !preloads.is_empty() => preloads,
                _ => return Err(first),
            };
            match unsafe { Library::new(module_path) } {
                Ok(lib) => Ok((lib, preloads)),
                Err(retry) => Err(format!("cannot dlopen {}: {retry}", module_path.display())),
            }
        }
    }
}

/// Discover with a retained descriptor for the helper's post-exec address
/// space. The helper hardens itself before releasing the provider-load barrier.
pub fn discover_with_self_memory(
    module_path: &Path,
    self_memory: File,
) -> Result<Manifest, String> {
    discover_with_budget(module_path, self_memory, Rc::new(IdentifyBudget::default()))
}

/// Discovery-wide identify budget: each distinct object's bytes are
/// charged once, on first identification; rechecks of an already
/// charged key stream without a debit, but only within the span the
/// first identification charged. A recheck past it refuses: the key
/// names (device, inode), so a file grown after its first
/// identification would otherwise stream its unbounded tail free.
/// Rechecks are further bounded by the fixed pipeline below (initial,
/// loaded-key, revalidation, twenty selection snapshots, final,
/// required provenance), so the total stays bounded while no file is
/// ever refused for its own size. Shared (not threaded) so cloned
/// candidate tables still charge the bytes they read.
#[derive(Debug, Default)]
struct IdentifyBudget {
    spent: Cell<u64>,
    charged: RefCell<BTreeMap<ObjectKey, u64>>,
}

impl IdentifyBudget {
    /// The span `key`'s first identification charged, or `None` while
    /// `key` was never completely identified. A failed attempt —
    /// partial debit, short read, unparseable bytes — leaves the key
    /// uncharged, so the next attempt debits again instead of
    /// streaming a bypass. Single-threaded use only: each call borrows
    /// briefly and never nests.
    fn charged_bytes(&self, key: &ObjectKey) -> Option<u64> {
        self.charged.borrow().get(key).copied()
    }

    /// A budget with no allowance left, for tests that must fail closed.
    #[cfg(test)]
    fn exhausted_for_test() -> Self {
        Self {
            spent: Cell::new(MAX_TOTAL_OBJECT_BYTES),
            charged: RefCell::new(BTreeMap::new()),
        }
    }
}

/// [`discover_with_self_memory`] with an injected identify budget: every
/// identify read in the pipeline debits `identify_spent`, shared by the
/// module, every dependency, the selection revalidations and the
/// provenance loop. The budget is observable after the call, which is
/// what proves the production pipeline uses one counter.
fn discover_with_budget(
    module_path: &Path,
    self_memory: File,
    identify_spent: Rc<IdentifyBudget>,
) -> Result<Manifest, String> {
    if !module_path.is_absolute() {
        return Err("--module must be an absolute path".into());
    }
    let module_path_text = module_path
        .to_str()
        .ok_or_else(|| "--module path must be valid UTF-8 for the manifest".to_string())?;
    let memory = ProcessMemory(self_memory);
    let (module_file_key, module_identity) = identity_and_key(module_path, &identify_spent)?;
    let before_maps = read_self_maps()?;
    let before_index = validated_map_index(&before_maps)?;
    let before_keys: BTreeSet<ObjectKey> =
        before_index.entries().iter().map(ObjectKey::of).collect();

    // Sibling handles stay alive for the whole discovery: dropping one
    // would unload a library the provider is bound to.
    let (lib, _sibling_preloads) = dlopen_with_sibling_fallback(module_path)?;
    let raw_exports = ExportAddresses {
        get_function_list: symbol_address(&lib, b"C_GetFunctionList\0"),
        get_interface_list: symbol_address(&lib, b"C_GetInterfaceList\0"),
        get_interface: symbol_address(&lib, b"C_GetInterface\0"),
    };

    // Acquisition can lazily load dependencies, so both calls precede maps.
    // The interface enumeration mints before the legacy table: stub-pool
    // providers (p11-kit proxy/client) hand every getter call a heap table
    // with fresh stub addresses from one shared pool, and a workload's
    // first C_GetInterface call uses pool mint 0. Minting legacy first
    // would spend mint 0 on the 68-slot table, leaving the first-mint v3
    // slots (C_GetInterfaceList/C_GetInterface) unrecorded and their
    // calls unattached. Static providers return the same tables whatever
    // the order, so their manifests are unchanged.
    let interfaces_acquisition = interface_list(&lib);
    let legacy_acquisition = raw_exports.get_function_list.map(|_| function_list(&lib));

    let maps = read_self_maps()?;
    let map_index = validated_map_index(&maps)?;
    let module_file = scopekit_heldfile::open_object(module_path)
        .map_err(|e| format!("cannot open {} for reuse: {e}", module_path.display()))?;
    let module_map_key = loaded_module_key(
        raw_exports,
        &map_index,
        module_file_key,
        &module_identity,
        &module_file,
        &identify_spent,
    )?;
    let initial_module_mappings: Vec<maps::MapEntry> = map_index
        .entries()
        .iter()
        .filter(|mapping| ObjectKey::of(mapping) == module_map_key)
        .cloned()
        .collect();
    let mut approved_keys: BTreeSet<ObjectKey> = map_index
        .entries()
        .iter()
        .map(ObjectKey::of)
        .filter(|key| !before_keys.contains(key))
        .collect();
    approved_keys.insert(module_map_key);
    let current_identity = validated_identity(module_path, module_file_key, &identify_spent)?;
    if current_identity != module_identity {
        return Err(format!(
            "module {} changed while discovery was running",
            module_path.display()
        ));
    }

    let exports = ExportAddresses {
        get_function_list: module_export(raw_exports.get_function_list, &map_index, module_map_key),
        get_interface_list: module_export(
            raw_exports.get_interface_list,
            &map_index,
            module_map_key,
        ),
        get_interface: module_export(raw_exports.get_interface, &map_index, module_map_key),
    };
    let mut objects = ObjectTable::new(
        module_path.to_path_buf(),
        module_map_key,
        module_identity.clone(),
        approved_keys,
        Rc::clone(&identify_spent),
    );

    let (legacy, legacy_240, legacy_ptr) = legacy_surface(
        legacy_acquisition,
        raw_exports.get_function_list,
        exports.get_function_list,
        &memory,
        &map_index,
        &mut objects,
    );
    let (interface_list, interface_surfaces, vendor_interfaces, interface_ptrs) = interface_records(
        interfaces_acquisition,
        raw_exports.get_interface_list,
        exports,
        legacy_240.as_deref(),
        &memory,
        &map_index,
        module_map_key,
        &mut objects,
    );

    let mut surfaces = vec![legacy];
    surfaces.extend(interface_surfaces);
    let mut inventory_tables = Vec::with_capacity(1 + interface_ptrs.len());
    inventory_tables.push(legacy_ptr);
    inventory_tables.extend(interface_ptrs);
    let selection_raw = selection_acquisition(
        &lib,
        raw_exports.get_interface,
        exports.get_interface,
        &memory,
        &inventory_tables,
        module_path,
        module_file_key,
        module_map_key,
        &module_identity,
        &mut objects,
        &identify_spent,
        &|| Ok(read_maps_bytes("/proc/self/maps")?),
    );
    let selection_evidence = selection_records(selection_raw, &surfaces);
    let alias_groups = alias_groups(&surfaces);
    let final_maps = read_self_maps()?;
    let final_map_index = validated_map_index(&final_maps)?;
    let (final_file_key, final_identity) = identity_and_key(module_path, &identify_spent)?;
    if final_file_key != module_file_key
        || final_identity != module_identity
        || !initial_module_mappings
            .iter()
            .all(|mapping| final_map_index.entries().contains(mapping))
    {
        return Err(format!(
            "module {} changed while discovery was running",
            module_path.display()
        ));
    }
    let provenance_objects = provenance_objects(&final_map_index, &objects, &identify_spent)?;

    Ok(Manifest {
        schema: SCHEMA.to_string(),
        module_path: module_path_text.to_string(),
        objects: objects.into_records(),
        provenance_objects,
        interface_list,
        surfaces,
        vendor_interfaces,
        alias_groups,
        selection_evidence,
        getters: Vec::new(),
    })
}

/// Reads before giving up on a torn snapshot of this process's own maps.
const SELF_MAPS_ATTEMPTS: usize = 4;

/// One consistent snapshot of this process's own maps. The kernel serves
/// `/proc/self/maps` over several `read` calls and drops the mmap lock
/// between them, so another thread's `mmap` (a provider's worker, or a
/// parallel test) can tear the snapshot. A torn snapshot fails the
/// `MapIndex` order check and is read again, up to [`SELF_MAPS_ATTEMPTS`]
/// times; a parse error is never retried.
fn read_self_maps() -> Result<Vec<maps::MapEntry>, String> {
    read_self_maps_with(|| Ok(read_maps_bytes("/proc/self/maps")?))
}

fn read_self_maps_with(
    mut read: impl FnMut() -> std::io::Result<Vec<u8>>,
) -> Result<Vec<maps::MapEntry>, String> {
    let mut torn = String::new();
    for _ in 0..SELF_MAPS_ATTEMPTS {
        let bytes = read().map_err(|e| format!("/proc/self/maps: {e}"))?;
        let entries = maps::parse_maps(&bytes).map_err(|error| error.to_string())?;
        match maps::MapIndex::new(&entries) {
            Ok(_) => return Ok(entries),
            Err(error) => torn = format!("invalid /proc maps snapshot: {error}"),
        }
    }
    Err(torn)
}

fn validated_map_index(entries: &[maps::MapEntry]) -> Result<maps::MapIndex<'_>, String> {
    maps::MapIndex::new(entries).map_err(|error| format!("invalid /proc maps snapshot: {error}"))
}

/// Provider and resolved-target provenance is required. Other executable
/// mappings are useful context, retained best effort within the same bounds.
fn provenance_objects(
    index: &maps::MapIndex<'_>,
    objects: &ObjectTable,
    identify_spent: &IdentifyBudget,
) -> Result<Vec<ProvenanceObject>, String> {
    const MAX_OPTIONAL_DIAGNOSTICS: u64 = 8;
    const MAX_DIAGNOSTIC_CHARS: usize = 256;
    let mut required = BTreeMap::new();
    for (key, id) in &objects.ids {
        let record = objects
            .records
            .get(*id as usize)
            .filter(|record| record.id == *id)
            .ok_or_else(|| "resolved object has no identity record".to_string())?;
        required.insert(*key, &record.identity);
    }
    let mut by_key: BTreeMap<ObjectKey, ProvenanceObject> = BTreeMap::new();
    let mut opened_paths = BTreeMap::new();
    let mut omitted = 0u64;

    // Optional runtime mappings cannot consume the object/byte budget before
    // the provider and every individually resolved target have been checked.
    for required_pass in [true, false] {
        for mapping in index.entries().iter().filter(|mapping| {
            mapping.permissions[2] == b'x'
                && mapping.inode != 0
                && required.contains_key(&ObjectKey::of(mapping)) == required_pass
        }) {
            let result = (|| -> Result<(), String> {
                let raw_path = mapping
                    .raw_path
                    .as_deref()
                    .ok_or_else(|| "file-backed executable mapping has no pathname".to_string())?;
                let path = match index.resolve(mapping.start) {
                    maps::Resolved::File {
                        path: MappedPath::Usable(path),
                        ..
                    } => path,
                    maps::Resolved::File {
                        path: MappedPath::Unusable { reason },
                        ..
                    } => {
                        return Err(format!(
                            "executable mapping {} is unusable: {reason}",
                            scopekit_heldfile::hex(raw_path)
                        ));
                    }
                    _ => {
                        return Err(format!(
                            "file-backed executable mapping {} has no usable absolute path",
                            scopekit_heldfile::hex(raw_path)
                        ));
                    }
                };
                let key = ObjectKey::of(mapping);
                if let Some(previous) = opened_paths.insert(path.clone(), key) {
                    if previous != key {
                        return Err(format!(
                            "executable mapping path {} changed device/inode within one pass",
                            path.display()
                        ));
                    }
                    return Ok(());
                }
                if !by_key.contains_key(&key) && by_key.len() >= MAX_OBJECTS {
                    return Err(format!(
                        "executable provenance object cap {MAX_OBJECTS} reached"
                    ));
                }
                let file = scopekit_heldfile::open_object(&path).map_err(|error| {
                    format!("cannot open executable mapping {}: {error}", path.display())
                })?;
                // The discovery-wide byte allowance debits what identify
                // reads actually move (cumulative in `identify_spent`,
                // shared with the module, dependency and revalidation
                // reads; a failed inspection keeps its partial debit),
                // so best effort stays bounded without refusing any
                // object for its own size.
                let object_identity =
                    validated_provenance_identity(&path, &file, key, identify_spent)?;
                if required
                    .get(&key)
                    .is_some_and(|expected| **expected != object_identity)
                {
                    return Err(format!(
                        "required executable provenance identity changed for {}",
                        path.display()
                    ));
                }
                if let Some(previous) = by_key.get(&key) {
                    if previous.identity != object_identity {
                        return Err(format!(
                            "executable mapping aliases for {key:?} disagree on whole-file identity"
                        ));
                    }
                    return Ok(());
                }
                by_key.insert(
                    key,
                    ProvenanceObject {
                        path: path.display().to_string(),
                        device_major: key.device.major,
                        device_minor: key.device.minor,
                        inode: key.inode,
                        identity: object_identity,
                    },
                );
                Ok(())
            })();
            if let Err(error) = result {
                if required_pass {
                    return Err(error);
                }
                omitted = omitted.saturating_add(1);
                if omitted <= MAX_OPTIONAL_DIAGNOSTICS {
                    let detail: String = error.chars().take(MAX_DIAGNOSTIC_CHARS).collect();
                    eprintln!(
                        "p11scope-discover: optional executable provenance omitted: {detail}"
                    );
                }
            }
        }
        if required_pass && required.keys().any(|key| !by_key.contains_key(key)) {
            return Err("required executable provenance has no validated mapping".into());
        }
    }
    if omitted > MAX_OPTIONAL_DIAGNOSTICS {
        eprintln!(
            "p11scope-discover: optional executable provenance: {} further omissions",
            omitted - MAX_OPTIONAL_DIAGNOSTICS
        );
    }
    if by_key.is_empty() {
        return Err("discovery found no file-backed executable mappings".into());
    }
    Ok(by_key.into_values().collect())
}

#[cfg(test)]
mod tests;
