//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/plan/merge.rs
//! Targets claimed by several discovered objects whose slot shape would depend
//! on which of them is admitted.
use super::*;

/// Exact targets claimed by more than one discovered object. Building
/// marks such a slot shared — count-only with descriptor 0 — whatever the
/// admitting tables' evidence, so a reclaim ticket for one is only honest
/// when no admission subset can change the shape: every claiming group
/// presents the same single name, no aliases, the same path, and its solo
/// build is count-only too. Otherwise the target is charged fresh, and a
/// full budget refuses its group as a counted gap.
pub(super) fn shared_unstable_targets(
    groups: &[Vec<Discovered<'_>>],
    admission_policy: AdmissionPolicy,
) -> BTreeSet<AttachKey> {
    struct SharedShape<'a> {
        groups: usize,
        name: Option<&'a str>,
        path: Option<&'a str>,
        stable: bool,
        solo_count_only: bool,
    }
    let mut shared_shapes: BTreeMap<AttachKey, SharedShape<'_>> = BTreeMap::new();
    for group in groups {
        let mut group_keys: BTreeSet<AttachKey> = BTreeSet::new();
        for module in group {
            for target in &module.targets {
                let key = AttachKey {
                    object: target.object,
                    file_offset: target.file_offset,
                };
                group_keys.insert(key);
                let shape = shared_shapes.entry(key).or_insert_with(|| SharedShape {
                    groups: 0,
                    name: None,
                    path: None,
                    stable: true,
                    solo_count_only: true,
                });
                if !target.aliases.is_empty() {
                    shape.stable = false;
                }
                let presented = presented_name(target.name_authorized, target.name);
                match shape.name {
                    Some(known) if known != presented => shape.stable = false,
                    None => shape.name = Some(presented),
                    Some(_) => {}
                }
                match shape.path {
                    Some(known) if known != target.object_path => shape.stable = false,
                    None => shape.path = Some(target.object_path),
                    Some(_) => {}
                }
                let names = [presented.to_string()];
                let (descriptor, _) = crate::kinds::descriptor_index(&names);
                let solo = if admission_policy.forces_count_only() || !target.semantic_authorized {
                    0
                } else {
                    descriptor
                };
                if solo != 0 {
                    shape.solo_count_only = false;
                }
            }
        }
        for key in group_keys {
            if let Some(shape) = shared_shapes.get_mut(&key) {
                shape.groups += 1;
            }
        }
    }
    let shared_unstable: BTreeSet<AttachKey> = shared_shapes
        .into_iter()
        .filter(|(_, shape)| shape.groups > 1 && !(shape.stable && shape.solo_count_only))
        .map(|(key, _)| key)
        .collect();
    shared_unstable
}
