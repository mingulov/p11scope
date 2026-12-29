//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Which places of a file may get a hook. A hook in the middle of an
//! instruction kills the program that runs it, so a place that comes from
//! outside (a table found in memory, a manifest) is checked against the file.

use crate::discovery::scan::Skipped;
use p11scope_manifest::identity::InspectedObject;
use p11scope_manifest::manifest::{Manifest, Resolution};
use std::collections::BTreeMap;

/// Whether `offset` is where a function starts in a file: an export of this
/// name there, or a known function start (a symbol or an unwind record).
/// `starts_count` is asked only when the name is not exported there; it says
/// no where only an export counts.
pub(super) fn is_function_entry(
    exports: &[(String, u64)],
    starts: &[u64],
    name: &str,
    offset: u64,
    starts_count: impl FnOnce() -> bool,
) -> bool {
    exports.iter().any(|(it, at)| it == name && *at == offset)
        || (starts.binary_search(&offset).is_ok() && starts_count())
}

const NOT_EXECUTABLE: &str =
    "the manifest's place is outside every executable ELF segment; no hook was set there";
const NOT_A_FUNCTION: &str =
    "the manifest's place is not where a function starts; no hook was set there";

/// Whether a place of this manifest was refused: such a manifest does not fit
/// its file, so nothing may call it confirmed.
pub(crate) fn names_refused_place(manifest: &Manifest) -> bool {
    (manifest.surfaces.iter())
        .flat_map(|surface| &surface.functions)
        .chain((manifest.selection_evidence.tables.iter()).flat_map(|table| &table.functions))
        .map(|function| &function.resolution)
        .chain(manifest.getters.iter().map(|getter| &getter.resolution))
        .any(|resolution| {
            matches!(resolution, Resolution::UnusableFile { reason, .. }
                if reason == NOT_EXECUTABLE || reason == NOT_A_FUNCTION)
        })
}

/// One opened file of a manifest, as far as its places are concerned.
pub(super) struct CheckedFile<'a> {
    pub(super) inspected: &'a InspectedObject,
    /// The file of the manifest's provider, or a shared library: elsewhere a
    /// function start of a program does not count, only an export.
    pub(super) starts_count: bool,
}

impl CheckedFile<'_> {
    fn refusal(&self, name: &str, offset: u64) -> Option<&'static str> {
        if !self.inspected.contains_executable_offset(offset) {
            return Some(NOT_EXECUTABLE);
        }
        let entry = is_function_entry(
            &self.inspected.exports,
            &self.inspected.function_starts,
            name,
            offset,
            || self.starts_count,
        );
        (!entry).then_some(NOT_A_FUNCTION)
    }
}

/// The manifest without the places that may not get a hook (each stays as a
/// record that says why), and one line per file for the report.
pub(super) fn refuse_places(
    m: &Manifest,
    files: &BTreeMap<u32, CheckedFile<'_>>,
) -> (Manifest, Vec<Skipped>) {
    let mut manifest = m.clone();
    // Per object: how many places, and the first with its reason.
    let mut refused: BTreeMap<u32, (usize, String)> = BTreeMap::new();
    let mut check = |name: &str, resolution: &mut Resolution| {
        let Resolution::Resolved {
            object,
            file_offset,
        } = *resolution
        else {
            return false;
        };
        let Some(reason) = files
            .get(&object)
            .and_then(|file| file.refusal(name, file_offset))
        else {
            return false;
        };
        let entry = refused
            .entry(object)
            .or_insert_with(|| (0, format!("{name}+{file_offset:#x}: {reason}")));
        entry.0 += 1;
        *resolution = Resolution::UnusableFile {
            reason: reason.into(),
            path_hex: String::new(),
        };
        true
    };
    for surface in &mut manifest.surfaces {
        for function in &mut surface.functions {
            check(&function.name, &mut function.resolution);
        }
    }
    for getter in &mut manifest.getters {
        check(&getter.name, &mut getter.resolution);
    }
    let mut degraded = false;
    for table in &mut manifest.selection_evidence.tables {
        for function in &mut table.functions {
            degraded |= check(&function.name, &mut function.resolution);
        }
    }
    manifest.selection_evidence.selection_truncated |= degraded;
    let lines = (refused.into_iter())
        .map(|(object, (count, first))| Skipped {
            subject: (m.objects.iter().find(|it| it.id == object))
                .map_or_else(|| m.module_path.clone(), |it| it.path.clone()),
            reason: format!("{count} place(s) of the manifest refused, first {first}"),
        })
        .collect();
    (manifest, lines)
}
