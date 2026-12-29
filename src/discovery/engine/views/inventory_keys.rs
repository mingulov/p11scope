//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/views.rs

use super::*;

pub(in crate::discovery::engine) fn manifest_inventory_surface_key(
    provider: PinnedTimingKey,
    manifest: u32,
    index: usize,
    surface: &p11scope_manifest::manifest::SurfaceRecord,
) -> Option<InventorySurfaceKey> {
    let index = u32::try_from(index).ok()?;
    let (kind, name, flags) = match &surface.source {
        SurfaceSource::LegacyFunctionList => (
            InventorySurfaceKind::Legacy,
            PrivateSelectionName::Legacy,
            0,
        ),
        // No table, so no key of one.
        SurfaceSource::Symbols => return None,
        SurfaceSource::Interface {
            classification,
            flags,
            ..
        } => (
            InventorySurfaceKind::Interface,
            match classification {
                p11scope_manifest::manifest::InterfaceClassification::ExactStandard => {
                    PrivateSelectionName::ExactStandard
                }
                p11scope_manifest::manifest::InterfaceClassification::CorroboratedStandardPrefix => {
                    PrivateSelectionName::Other(Vec::new())
                }
            },
            *flags,
        ),
    };
    Some(InventorySurfaceKey {
        base: InventorySurfaceBase {
            provider,
            table_file_offset: index as u64,
            kind,
            name,
            version: surface
                .version
                .map_or(SelectionVersionClass::Other, |version| {
                    SelectionVersionClass::of(version.major, version.minor)
                }),
            flags,
            manifest_identity: Some((manifest, index)),
        },
        duplicate: 0,
    })
}

pub(in crate::discovery::engine) fn canonical_inventory_keys(
    mut bases: Vec<InventorySurfaceBase>,
) -> Vec<InventorySurfaceKey> {
    bases.sort();
    let mut prior = None;
    let mut duplicate = 0u16;
    bases
        .into_iter()
        .map(|base| {
            if prior.as_ref() == Some(&base) {
                duplicate = duplicate.saturating_add(1);
            } else {
                duplicate = 0;
            }
            prior = Some(base.clone());
            InventorySurfaceKey { base, duplicate }
        })
        .collect()
}

pub(in crate::discovery::engine) fn admit_inventory_keys(
    history: &mut CaptureHistory,
    keys: Vec<InventorySurfaceKey>,
) -> Vec<InventorySurfaceKey> {
    let new_surfaces = keys
        .iter()
        .filter(|key| !history.selection_surfaces.contains(*key))
        .count();
    let admit_all = history
        .selection_surfaces
        .len()
        .checked_add(new_surfaces)
        .is_some_and(|total| total <= MAX_LIVE_SELECTION_SURFACES);
    if admit_all {
        history.selection_surfaces.extend(keys.iter().cloned());
    } else {
        history.selection_truncated = true;
        history.selection_inventory_truncated = true;
        insert_selection_loss(
            history,
            "the bounded selection surface inventory was truncated",
        );
    }
    keys.into_iter()
        .filter(|key| history.selection_surfaces.contains(key))
        .collect()
}
