//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/discover/src/discover.rs

use super::*;

pub(super) fn symbol_address(lib: &Library, name: &[u8]) -> Option<usize> {
    unsafe {
        lib.get::<unsafe extern "C" fn()>(name)
            .ok()
            .map(|symbol| *symbol as usize)
    }
}

pub(super) fn module_export(
    address: Option<usize>,
    maps: &maps::MapIndex<'_>,
    module_key: ObjectKey,
) -> Option<usize> {
    address.filter(|address| match maps.resolve(*address as u64) {
        maps::Resolved::File { device, inode, .. } => ObjectKey { device, inode } == module_key,
        _ => false,
    })
}

pub(super) fn loaded_module_key(
    exports: ExportAddresses,
    maps: &maps::MapIndex<'_>,
    module_file_key: ObjectKey,
    module_identity: &ObjectIdentity,
    module_file: &File,
    identify_spent: &IdentifyBudget,
) -> Result<ObjectKey, String> {
    let mut budget = UnboundedProbeBudget;
    loaded_module_key_with_probe(
        exports,
        maps,
        module_file_key,
        module_identity,
        module_file,
        &KernelSelfMappingProbe,
        &mut budget,
        identify_spent,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn loaded_module_key_with_probe(
    exports: ExportAddresses,
    maps: &maps::MapIndex<'_>,
    module_file_key: ObjectKey,
    module_identity: &ObjectIdentity,
    module_file: &File,
    probe: &impl SelfMappingProbe,
    budget: &mut dyn ProbeBudget,
    identify_spent: &IdentifyBudget,
) -> Result<ObjectKey, String> {
    for address in [
        exports.get_function_list,
        exports.get_interface_list,
        exports.get_interface,
    ]
    .into_iter()
    .flatten()
    {
        if let maps::Resolved::File {
            path,
            device,
            inode,
            ..
        } = maps.resolve(address as u64)
        {
            let maps_key = ObjectKey { device, inode };
            // On pre-6.8 kernels an overlayfs fd and its mappings
            // legitimately carry different keys (overlay vs backing
            // device); the self-mapping probe asks the kernel how it
            // renders this exact fd before refusing.
            if opened_file_matches_maps(
                module_file,
                maps_file_key(module_file_key),
                maps_file_key(maps_key),
                budget,
                probe,
            ) {
                if let MappedPath::Usable(path) = path {
                    // When the kernel-reported path is reachable, require the
                    // same exact fd identity and whole-file identity too.
                    if std::fs::metadata(&path).is_ok()
                        && validated_identity_with_probe(
                            &path,
                            module_file_key,
                            probe,
                            budget,
                            identify_spent,
                        )
                        .as_ref()
                            != Ok(module_identity)
                    {
                        continue;
                    }
                }
                return Ok(maps_key);
            }
        }
    }
    Err("no module acquisition export maps to the requested file identity".into())
}

pub(super) fn file_key(file: &File) -> Result<ObjectKey, String> {
    let key = identity::mapping_file_key(file)?;
    Ok(ObjectKey {
        device: Device {
            major: key.device_major,
            minor: key.device_minor,
        },
        inode: key.inode,
    })
}

pub(super) fn validated_identity(
    path: &Path,
    expected: ObjectKey,
    identify_spent: &IdentifyBudget,
) -> Result<ObjectIdentity, String> {
    let mut budget = UnboundedProbeBudget;
    validated_identity_with_probe(
        path,
        expected,
        &KernelSelfMappingProbe,
        &mut budget,
        identify_spent,
    )
}

pub(super) fn validated_identity_with_probe(
    path: &Path,
    expected: ObjectKey,
    probe: &impl SelfMappingProbe,
    budget: &mut dyn ProbeBudget,
    identify_spent: &IdentifyBudget,
) -> Result<ObjectIdentity, String> {
    let file = scopekit_heldfile::open_object(path)
        .map_err(|e| format!("cannot open {} for reuse: {e}", path.display()))?;
    validated_file_identity_with_probe(path, &file, expected, probe, budget, identify_spent)
}

pub(super) fn identity_and_key(
    path: &Path,
    identify_spent: &IdentifyBudget,
) -> Result<(ObjectKey, ObjectIdentity), String> {
    let file = scopekit_heldfile::open_object(path)
        .map_err(|e| format!("cannot open {} for reuse: {e}", path.display()))?;
    let key = file_key(&file)?;
    let identity = validated_file_identity(path, &file, key, identify_spent)?;
    Ok((key, identity))
}

pub(super) fn validated_file_identity(
    path: &Path,
    file: &File,
    expected: ObjectKey,
    identify_spent: &IdentifyBudget,
) -> Result<ObjectIdentity, String> {
    let mut budget = UnboundedProbeBudget;
    validated_file_identity_with_probe(
        path,
        file,
        expected,
        &KernelSelfMappingProbe,
        &mut budget,
        identify_spent,
    )
}

/// The identify-read wrapper every object read in one discovery goes
/// through for the opened fd's own key, plus the completion handle
/// that marks the key charged. Reads debit while the key is uncharged
/// and stream free within the charged span once charged; the handle
/// must run only after a complete, successful identification, so every
/// attempt debits until one succeeds (a dropped handle warns as
/// `unused variable: complete`). Reads fail incrementally once the
/// cumulative allowance is gone. A file is never refused for its own
/// size: what fits is read and hashed, and a failed inspection keeps
/// its partial debit.
/// The reader/completer pair is returned as a tuple so the two stay
/// together; boxing them only to simplify this signature would add two
/// heap allocations per identification for no gain.
#[allow(clippy::type_complexity)]
pub(super) fn budgeted_reader_for(
    budget: &IdentifyBudget,
    key: ObjectKey,
) -> (
    impl FnMut(&File, &mut [u8], u64) -> std::io::Result<usize> + '_,
    impl Fn() + '_,
) {
    // The first completion records this attempt's debited bytes
    // as the key's charged span; only the inspection below debits
    // between here and there (the identity probe spends its own
    // budget).
    let spent_before = budget.spent.get();
    let reader = move |file: &File, bytes: &mut [u8], offset: u64| {
        if bytes.is_empty() {
            return Ok(0);
        }
        // Probe EOF before spending allowance (the reader contract):
        // the terminating call needs zero bytes, so an exactly-spent
        // span or total ends the read instead of refusing it.
        if scopekit_heldfile::eof_at(file, offset)? {
            return Ok(0);
        }
        if let Some(charged) = budget.charged_bytes(&key) {
            // A recheck streams free only inside the charged span:
            // past it the file grew after its first identification,
            // so the tail refuses instead of streaming unbounded.
            let within = charged.saturating_sub(offset);
            if within == 0 && !bytes.is_empty() {
                return Err(std::io::Error::other(format!(
                    "recheck past the {charged}-byte charged span refused: \
                     the file grew after identification, so its identity is unproven"
                )));
            }
            let allowed = within.min(bytes.len() as u64) as usize;
            return file.read_at(&mut bytes[..allowed], offset);
        }
        let left = MAX_TOTAL_OBJECT_BYTES.saturating_sub(budget.spent.get());
        let allowed = left.min(bytes.len() as u64) as usize;
        if allowed == 0 && !bytes.is_empty() {
            return Err(std::io::Error::other(format!(
                "identified objects total more than the {MAX_TOTAL_OBJECT_BYTES}-byte limit"
            )));
        }
        let read = file.read_at(&mut bytes[..allowed], offset)?;
        budget
            .spent
            .set(budget.spent.get().saturating_add(read as u64));
        Ok(read)
    };
    let complete = move || {
        // First success wins: a recheck completion must keep the
        // span the first identification charged, not the zero bytes
        // the free recheck debited.
        let span = budget.spent.get().saturating_sub(spent_before);
        budget.charged.borrow_mut().entry(key).or_insert(span);
    };
    (reader, complete)
}

pub(super) fn validated_file_identity_with_probe(
    path: &Path,
    file: &File,
    expected: ObjectKey,
    probe: &impl SelfMappingProbe,
    budget: &mut dyn ProbeBudget,
    identify_spent: &IdentifyBudget,
) -> Result<ObjectIdentity, String> {
    // Charged under the opened fd's own key, not the claim: on split
    // hosts the expected maps key differs, and recharging the same
    // bytes under a second key would refuse large providers.
    let actual = file_key(file)?;
    let (reader, complete) = budgeted_reader_for(identify_spent, actual);
    let identity = validated_file_identity_with_probe_and_reader(
        path, file, expected, actual, probe, budget, reader,
    )?;
    complete();
    Ok(identity)
}

pub(super) fn validated_file_identity_with_probe_and_reader(
    path: &Path,
    file: &File,
    expected: ObjectKey,
    actual: ObjectKey,
    probe: &impl SelfMappingProbe,
    budget: &mut dyn ProbeBudget,
    reader: impl FnMut(&File, &mut [u8], u64) -> std::io::Result<usize>,
) -> Result<ObjectIdentity, String> {
    // On pre-6.8 kernels an overlayfs fd and its mappings legitimately
    // carry different keys (overlay vs backing device); the self-mapping
    // probe asks the kernel how it renders this exact fd before refusing.
    // A same-file revalidation (`actual == expected`) never probes.
    if !opened_file_matches_maps(
        file,
        maps_file_key(actual),
        maps_file_key(expected),
        budget,
        probe,
    ) {
        return Err(format!(
            "device/inode mismatch for {}: mapped {:?}, path {:?}",
            path.display(),
            expected,
            actual
        ));
    }
    let value = identity::inspect_file_with_reader_exporting(file, reader, &[])
        .map_err(|e| format!("cannot identify {} for reuse: {e}", path.display()))?
        .identity;
    if !value.reusable {
        return Err(format!(
            "cannot identify {} for reuse: {}",
            path.display(),
            value.note.as_deref().unwrap_or("identity unavailable")
        ));
    }
    Ok(value)
}

/// Provenance-loop identity: the same budgeted validation as every
/// other identify read, so there is exactly one completion site. The
/// discovery-wide byte allowance is enforced incrementally as identify
/// reads stream (never an upfront size refusal).
pub(super) fn validated_provenance_identity(
    path: &Path,
    file: &File,
    expected: ObjectKey,
    identify_spent: &IdentifyBudget,
) -> Result<ObjectIdentity, String> {
    validated_file_identity(path, file, expected, identify_spent)
}
