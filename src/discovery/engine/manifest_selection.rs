//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine.rs

use super::*;

pub(crate) fn capture_manifest_object_key(
    manifest: &Manifest,
    object: u32,
) -> Option<(ObjectKey, &str)> {
    let object = manifest.objects.iter().find(|record| record.id == object)?;
    let provenance = &manifest.provenance_objects[plan::provenance_of(manifest, object)?];
    Some((
        ObjectKey {
            device: Device {
                major: provenance.device_major,
                minor: provenance.device_minor,
            },
            inode: provenance.inode,
        },
        &object.path,
    ))
}

/// The resolutions a manifest's corroboration compares with the scan. A
/// getter-only manifest's targets are its getters. Beside a walked surface
/// a getter's code is not a table entry, so it stays out of the exact
/// walked set (it would manufacture a Conflict).
pub(crate) fn manifest_target_resolutions(m: &Manifest) -> Vec<&Resolution> {
    let getters = if crate::manifest_input::is_getter_only(m) {
        &m.getters[..]
    } else {
        &[]
    };
    m.surfaces
        .iter()
        .flat_map(|surface| &surface.functions)
        .map(|function| &function.resolution)
        .chain(getters.iter().map(|getter| &getter.resolution))
        .collect()
}

/// Whether any accepted manifest names getters (see
/// [`Engine::getter_manifest_active`]).
pub(crate) fn manifests_name_getters(manifests: &[Manifest]) -> bool {
    manifests
        .iter()
        .any(|manifest| !manifest.getters.is_empty())
}

pub(super) fn manifest_module_object(
    manifest: &Manifest,
    pinned: &PinnedObjects,
) -> Option<PinnedObjectId> {
    let module = manifest
        .objects
        .iter()
        .find(|object| object.path == manifest.module_path)?;
    let (key, path) = capture_manifest_object_key(manifest, module.id)?;
    pinned.id_for_manifest(key, path)
}

/// The reachable count-only claims, before slot admission. Shared with the
/// semantic completeness check; these never authorize argument decoding.
pub(crate) fn manifest_selection_targets<'a>(
    manifest: &'a Manifest,
    pinned: &'a PinnedObjects,
) -> impl Iterator<Item = (u8, Vec<plan::SelectionTableTarget>)> + 'a {
    let provider = manifest_module_object(manifest, pinned);
    let reachable: BTreeSet<_> = manifest
        .selection_evidence
        .queries
        .iter()
        .filter(|query| matches!(query.authority, SelectionAuthority::SelectionCountOnly))
        .filter_map(|query| query.selection_table)
        .collect();
    manifest
        .selection_evidence
        .tables
        .iter()
        .filter(move |table| reachable.contains(&table.id))
        .map(move |table| {
            let Some(provider) = provider else {
                return (table.id, Vec::new());
            };
            let name_authorized =
                crate::manifest_input::selection_table_name_authorized(manifest, table.id);
            let mut targets = Vec::new();
            for (ordinal, function) in table.functions.iter().enumerate() {
                let Resolution::Resolved {
                    object,
                    file_offset,
                } = function.resolution
                else {
                    continue;
                };
                let Some((key, path)) = capture_manifest_object_key(manifest, object) else {
                    continue;
                };
                let Some(object) = pinned.id_for_manifest(key, path) else {
                    continue;
                };
                let Some(canonical_name) = pkcs11_module::FUNCTION_LIST_FIELDS
                    .iter()
                    .chain(pkcs11_module::FUNCTION_LIST_3_0_EXTRA_FIELDS)
                    .chain(pkcs11_module::FUNCTION_LIST_3_2_EXTRA_FIELDS)
                    .find(|field| field.name == function.name)
                    .map(|field| field.name)
                else {
                    continue;
                };
                let Ok(ordinal) = u16::try_from(ordinal) else {
                    continue;
                };
                let name = if name_authorized {
                    canonical_name
                } else {
                    plan::UNKNOWN_FUNCTION_NAME
                };
                if let Some(target) = plan::SelectionTableTarget::from_pinned(
                    provider,
                    object,
                    path.into(),
                    file_offset,
                    name,
                    ordinal,
                    pinned,
                ) {
                    targets.push(target);
                }
            }
            (table.id, targets)
        })
}

pub(super) fn lower_manifest_selection_tables(
    plan: &mut plan::AttachPlan,
    allocated: &plan::AttachPlan,
    manifests: &[Manifest],
    manifest_ordinals: &[u32],
    pinned: &PinnedObjects,
) -> (Vec<ManifestSelectionAdmission>, Vec<String>) {
    let mut admissions = Vec::new();
    let mut refused = Vec::new();
    for (manifest, ordinal) in manifests.iter().zip(manifest_ordinals) {
        let Some(provider) = manifest_module_object(manifest, pinned) else {
            continue;
        };
        let Some(module) = plan
            .modules
            .iter()
            .find(|module| module.object == provider)
            .map(|module| module.id)
        else {
            continue;
        };
        for (table, targets) in manifest_selection_targets(manifest, pinned) {
            match plan.add_selection_table(allocated, module, targets.clone()) {
                Ok(()) => admissions.push(ManifestSelectionAdmission {
                    source: (*ordinal, table),
                    targets,
                }),
                Err(reason) => refused.push(reason),
            }
        }
    }
    (admissions, refused)
}

pub(super) fn slot_binding_loss_skip(loss: &SlotBindingLoss) -> Skipped {
    let slot = loss.slot;
    Skipped {
        subject: "discovery plan binding".into(),
        reason: match loss.why {
            SlotLoss::NoOwner => format!(
                "slot {slot} dropped: its provider exited before binding; calls through it are not counted"
            ),
            SlotLoss::FewerOwners => format!(
                "slot {slot} lost a vanished provider owner; calls remain counted under survivors"
            ),
            SlotLoss::SecondOnItsPlace => format!(
                "slot {slot} dropped: another slot counts the same function of the same file, and the calls stand there"
            ),
        },
    }
}
