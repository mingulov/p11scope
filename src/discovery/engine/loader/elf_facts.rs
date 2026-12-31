//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/loader.rs

use super::*;

/// One dynamic loader file's arming facts: reused from an earlier completed
/// arm when the opened file still has the same stamp, otherwise
/// read from the file under the capture budget. Returns the key alongside
/// freshly read facts, so the caller can retain them once its arm commits; a
/// reuse returns `None`.
pub(in crate::discovery::engine) fn loader_elf_facts(
    file: &std::fs::File,
    budget: &mut CaptureWorkBudget,
) -> std::result::Result<(LoaderElfFacts, Option<LoaderFactsKey>), String> {
    let reading = scopekit_identity::file::reading::read_open_file(file)
        .map_err(|error| format!("metadata failed: {error}"))?;
    let key = LoaderFactsKey::joined(
        reading.identity().dev.word(),
        pin_of(file)?,
        reading.birth(),
    );
    // Nothing is read for this hit, but the file may have changed since the
    // key was taken; only the still-unchanged file may reuse the facts.
    if let Some(facts) = budget
        .loader_elf_facts_for(&key)
        .filter(|_| pin_of(file).is_ok_and(|after| after == key.pin()))
    {
        return Ok((facts, None));
    }
    let (snapshot, pin) = read_steady(file, |_| read_elf_snapshot(file, budget))?;
    let facts = LoaderElfFacts {
        abi: snapshot.abi(),
        hook: snapshot
            .defined_symbol("_dl_debug_state")
            .map(|hook| hook.filter(|hook| snapshot.is_executable_offset(hook.file_offset))),
        state_address: loader_state_address(&snapshot),
    };
    Ok((
        facts,
        Some(LoaderFactsKey::joined(
            reading.identity().dev.word(),
            pin,
            reading.birth(),
        )),
    ))
}

pub(in crate::discovery::engine) const NO_EXECUTABLE_MAPPING_REASON: &str =
    "retained executable has no usable executable mapping";

pub(in crate::discovery::engine) const NO_LOADER_MAPPING_REASON: &str =
    "PT_INTERP has no usable executable loader mapping";

pub(in crate::discovery::engine) fn executable_map_snapshot(
    maps: &MapIndex<'_>,
    identity: ObjectKey,
    budget: &mut CaptureWorkBudget,
) -> std::result::Result<Vec<(MapEntry, PathBuf)>, String> {
    let mut mappings = Vec::new();
    for mapping in maps.entries() {
        budget.spend(1)?;
        if mapping.permissions[2] != b'x' || ObjectKey::of(mapping) != identity {
            continue;
        }
        budget.spend(1)?;
        if let Some(path) = usable_path(maps, mapping) {
            mappings.push((mapping.clone(), path));
        }
    }
    if mappings.is_empty() {
        return Err(NO_EXECUTABLE_MAPPING_REASON.into());
    }
    Ok(mappings)
}

pub(in crate::discovery::engine) fn loader_map_snapshot(
    maps: &MapIndex<'_>,
    identity: ObjectKey,
    budget: &mut CaptureWorkBudget,
) -> std::result::Result<(PathBuf, Vec<MapEntry>), String> {
    let mut by_path: BTreeMap<PathBuf, Vec<MapEntry>> = BTreeMap::new();
    for mapping in maps.entries() {
        budget.spend(1)?;
        if mapping.permissions[2] != b'x' || ObjectKey::of(mapping) != identity {
            continue;
        }
        budget.spend(1)?;
        if let Some(path) = usable_path(maps, mapping) {
            by_path.entry(path).or_default().push(mapping.clone());
        }
    }
    let mut by_path = by_path.into_iter();
    let Some(loader) = by_path.next() else {
        return Err(NO_LOADER_MAPPING_REASON.into());
    };
    if by_path.next().is_some() {
        return Err("PT_INTERP mapping identity has more than one usable path".into());
    }
    Ok(loader)
}

/// The executable snapshot for one retained fd: on pre-6.8 kernels an
/// overlayfs fd's own key finds no mapping (maps prints the backing device),
/// so retry once on the key the kernel renders for this exact fd. Any other
/// error — budget, ambiguity — keeps today's outcome unchanged.
pub(in crate::discovery::engine) fn executable_snapshot_for_fd(
    maps: &MapIndex<'_>,
    file: &std::fs::File,
    fd_key: ObjectKey,
    budget: &mut CaptureWorkBudget,
    probe: &impl SelfMappingProbe,
) -> std::result::Result<Vec<(MapEntry, PathBuf)>, String> {
    match executable_map_snapshot(maps, fd_key, budget) {
        Err(error) if error == NO_EXECUTABLE_MAPPING_REASON => {
            match self_mapped_fallback_key(file, fd_key, budget, probe) {
                Some(probed) => executable_map_snapshot(maps, probed, budget),
                None => Err(error),
            }
        }
        outcome => outcome,
    }
}

/// The loader snapshot for one retained fd: the same overlay fallback as
/// [`executable_snapshot_for_fd`].
pub(in crate::discovery::engine) fn loader_snapshot_for_fd(
    maps: &MapIndex<'_>,
    file: &std::fs::File,
    fd_key: ObjectKey,
    budget: &mut CaptureWorkBudget,
    probe: &impl SelfMappingProbe,
) -> std::result::Result<(PathBuf, Vec<MapEntry>), String> {
    match loader_map_snapshot(maps, fd_key, budget) {
        Err(error) if error == NO_LOADER_MAPPING_REASON => {
            match self_mapped_fallback_key(file, fd_key, budget, probe) {
                Some(probed) => loader_map_snapshot(maps, probed, budget),
                None => Err(error),
            }
        }
        outcome => outcome,
    }
}
