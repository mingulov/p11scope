//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The one answer about a manifest beside what the scan read, for every command.

use super::{
    Corroboration, ScanAnswer, ScannedModule, corroborate_manifest, manifest_targets,
    scanned_targets_without, targets_agree,
};
use crate::discovery::identity::{PinnedObjectId, PinnedObjects};
use p11scope_manifest::manifest::Manifest;
use std::collections::BTreeSet;

/// What a manifest is called once the scan's tables are held against it:
/// every command asks here. `modules` are the scanned modules of the manifest's
/// file, `identity` is as in [`corroborate`], `ignored` are files whose scan
/// entries are not compared.
pub(crate) fn manifest_against_scan(
    modules: &[&ScannedModule],
    identity: Option<bool>,
    scan_pins: &PinnedObjects,
    manifest: &Manifest,
    manifest_pins: &PinnedObjects,
    scan_unavailable: bool,
    ignored: &BTreeSet<PinnedObjectId>,
) -> Corroboration {
    let scan_targets = scanned_targets_without(modules, scan_pins, ignored);
    let own_targets = manifest_targets(manifest, manifest_pins);
    let scan_empty = !modules.is_empty()
        && (modules.iter())
            .flat_map(|module| &module.tables)
            .all(|table| table.entries.is_empty());
    corroborate_manifest(
        crate::manifest_input::is_getter_only(manifest),
        scan_unavailable,
        identity,
        |_| {
            (scan_targets.as_ref().zip(own_targets.as_ref()))
                .map_or(ScanAnswer::Contradicts, |(scan, own)| {
                    targets_agree(scan_pins, scan, manifest, manifest_pins, own)
                })
        },
        scan_empty,
    )
}
