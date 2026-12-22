//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/loader/loader_arm.rs

use super::*;
use p11scope_manifest::identity::maps_object_key;

/// A scan gap is contradicted only when the capture ends up attaching a full
/// table for the same path. This covers a module that was not mapped and one
/// that was mapped but empty in file-backed data; both can race a later load.
/// Judged by capture end, like §4.12 corroboration. Every other scan loss, and
/// a module that really did stay empty, is untouched.
pub(in crate::discovery::engine) fn scan_gap_this_capture_attached(
    modules: &[plan::ModuleSummary],
    skip: &Skipped,
) -> bool {
    (skip.reason == "not mapped in the target"
        || skip
            .reason
            .contains("no function table was found in its file-backed data"))
        && modules.iter().any(|module| {
            module.path == skip.subject && module.tables.iter().any(|table| table.entries > 0)
        })
}
/// Whether every retained object `module` names — its own file and
/// every table-entry target — still matches its pin. An object with
/// no retained identity has nothing to disprove and passes: only an
/// observed change refuses, never missing evidence.
pub(in crate::discovery::engine) fn scanned_module_objects_unchanged(
    pinned: &PinnedObjects,
    module: &ScannedModule,
) -> bool {
    let own = (module.key, module.path.as_str());
    let entries = module
        .tables
        .iter()
        .flat_map(|table| &table.entries)
        .map(|entry| (entry.object, entry.object_path.as_str()));
    std::iter::once(own).chain(entries).all(|(key, path)| {
        pinned
            .id_for_scanned(module, key, path)
            .is_none_or(|id| pinned.object_unchanged(id) == Ok(true))
    })
}

pub(in crate::discovery::engine) fn loader_state_address(
    snapshot: &ElfSnapshot,
) -> std::result::Result<Option<u64>, String> {
    let offset = match snapshot.abi() {
        ElfAbi::Lp64 => 24,
        ElfAbi::Ilp32 => 12,
    };
    snapshot
        .defined_symbol_virtual_address("_r_debug", offset + 4)?
        .map(|address| {
            address
                .checked_add(offset as u64)
                .ok_or_else(|| "loader r_state address overflows u64".to_string())
        })
        .transpose()
}

/// Whether a pinned loader key agrees with a freshly opened locator key
/// across the pre-6.8 overlayfs maps-identity split. The pre-exec pin
/// carries the kernel maps identity on overlayfs while the locator key
/// comes from the opened fd, so a plain comparison refuses the same
/// loader on split kernels. Equal keys accept without consulting the
/// probe; a split accepts only when the kernel renders this exact fd at
/// the pinned maps key, and anything else — including a probe that
/// cannot decide — refuses.
pub(in crate::discovery::engine) fn loader_pin_matches_locator(
    pin_key: ObjectKey,
    locator_key: ObjectKey,
    file: &std::fs::File,
    budget: &mut CaptureWorkBudget,
    probe: &impl SelfMappingProbe,
) -> bool {
    opened_file_matches_maps(file, locator_key, pin_key, budget, probe)
}

/// The authority re-proof's reading of one self-mapping probe answer: the
/// probed rendering matches the retained pin, it provably does not, or the
/// probe could not decide. Pure mapping (unit-tested), so the
/// `pin_key`/`loader_key` roles cannot drift from the shared bool API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::discovery::engine) enum ProbeSplit {
    Match,
    Mismatch,
    Unknown,
}

/// Map one detailed probe answer against the retained pin key. A split
/// rendering matches only the pin key itself (the bool API's
/// `probed == maps_key`); an agreeing rendering mismatches here because
/// the caller only consults the probe when the keys already differ (the
/// bool API's `false`); an inconclusive probe is unknown, never a
/// mismatch.
pub(in crate::discovery::engine) fn resolve_probe_split(
    pin_key: ObjectKey,
    fallback: SelfMappedFallback,
) -> ProbeSplit {
    match fallback {
        SelfMappedFallback::Split(probed) if maps_object_key(probed) == pin_key => {
            ProbeSplit::Match
        }
        SelfMappedFallback::Split(_) | SelfMappedFallback::Agrees => ProbeSplit::Mismatch,
        SelfMappedFallback::Inconclusive => ProbeSplit::Unknown,
    }
}

pub(in crate::discovery::engine) fn unique_mapping_for_offset(
    mappings: &[MapEntry],
    offset: u64,
) -> std::result::Result<MapEntry, String> {
    let mut matches = mappings.iter().filter(|mapping| {
        let len = mapping.end.saturating_sub(mapping.start);
        (mapping.file_offset..mapping.file_offset.saturating_add(len)).contains(&offset)
    });
    let Some(mapping) = matches.next() else {
        return Err("offset does not resolve inside an exact executable mapping".into());
    };
    if matches.next().is_some() {
        return Err("offset resolves inside more than one exact executable mapping".into());
    }
    Ok(mapping.clone())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::discovery::engine) struct LoaderAuthority {
    pub(in crate::discovery::engine) executable_file: FileSnapshot,
    pub(in crate::discovery::engine) executable_key: ObjectKey,
    pub(in crate::discovery::engine) executable_maps: Vec<(MapEntry, PathBuf)>,
    pub(in crate::discovery::engine) executable_abi: ElfAbi,
    pub(in crate::discovery::engine) interpreter: PathBuf,
    pub(in crate::discovery::engine) interpreter_file: FileSnapshot,
    pub(in crate::discovery::engine) loader_key: ObjectKey,
    pub(in crate::discovery::engine) loader_path: PathBuf,
    pub(in crate::discovery::engine) loader_maps: Vec<MapEntry>,
}

pub(in crate::discovery::engine) struct LoaderLocator {
    pub(in crate::discovery::engine) authority: LoaderAuthority,
    pub(in crate::discovery::engine) maps: Vec<MapEntry>,
}
