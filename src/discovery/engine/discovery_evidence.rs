//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine.rs

use super::*;

/// Pin-omission filing sites. Every site files
/// [`PLANNED_OBJECT_WITHOUT_PIN_SUBJECT`] into history losses and records
/// a [`PinOmissionWindow`]; every window settles at capture end
/// ([`Engine::settle_healed_pin_omissions`]) or stands as a skip.
/// Each site's baseline (the pre-omission identity the rejoin must
/// equal like-for-like; no baseline means the skip stands permanently):
/// - initial plan build (S2): `discovery_evidence` pin gaps (row planned
///   before its first pin lands); module rows resolve the just-bound
///   module registry, orphan slots are unprovable;
/// - `merge_current` projection merges (S1): same, per merge; module
///   rows resolve the stable module registry, orphan slots are
///   unprovable;
/// - start-publication rollback restore (S3): same; module rows resolve
///   the pre-attempt module registry, orphan slots are unprovable;
/// - `live_candidate` module omission (S4): committed row dropped from
///   the candidate while pinless with a live owner; baseline is the
///   committed pin the candidate replaces;
/// - `live_candidate` slot omission (S5): orphan pinless slot of a kept
///   module; baseline is the committed slot pin. Currently unreachable
///   (extend retains every committed slot, so the absence check never
///   passes); kept defensive and tested directly via
///   `file_live_slot_omissions`;
/// - dropped-slot context (in `discovery_evidence`, hg F2): a
///   pin-bearing slot dropped with its module; baseline is the slot's
///   live pin at filing plus the publisher module's registry key.
///
/// A pin still missing at capture end never heals, so its gap stands.
/// The manifest-fallback subject is a sibling class (manifest replacement
/// pins need manifest-expectation proof) and never settles here.
pub(super) fn discovery_evidence(
    plan: &plan::AttachPlan,
    pinned: &PinnedObjects,
    counters: &DiscoveryCounters,
    prearm: &crate::prearm_module::PrearmState,
    learned: &BTreeMap<ObjectKey, render::FirstLoadedBy>,
) -> (render::DiscoveryEvidence, Vec<PinEvidenceGap>) {
    fn missing_pin_gap(provenance: PinGapProvenance, path: &str) -> PinEvidenceGap {
        PinEvidenceGap {
            skip: Skipped {
                subject: PLANNED_OBJECT_WITHOUT_PIN_SUBJECT.into(),
                reason: format!(
                    "planned object '{}' lost its comparable pin before evidence rendered; its calls are unattributed",
                    crate::render::escape_controls(path),
                ),
            },
            provenance: Some(provenance),
            slot_baseline: None,
            dropped_slot: false,
        }
    }
    fn dropped_slot_gap(
        provenance: PinGapProvenance,
        slot_baseline: Option<PinnedTimingKey>,
        path: &str,
    ) -> PinEvidenceGap {
        PinEvidenceGap {
            skip: Skipped {
                subject: PLANNED_OBJECT_WITHOUT_PIN_SUBJECT.into(),
                reason: format!(
                    "planned slot object '{}' dropped with its unrenderable module; its calls are unattributed",
                    crate::render::escape_controls(path),
                ),
            },
            provenance: Some(provenance),
            slot_baseline,
            dropped_slot: true,
        }
    }
    fn missing_replacement_gap(fallback: &ManifestFallback) -> PinEvidenceGap {
        PinEvidenceGap {
            skip: Skipped {
                subject: MANIFEST_FALLBACK_WITHOUT_PIN_SUBJECT.into(),
                reason: format!(
                    "manifest {} object {} lost its replacement pin before evidence rendered; the fallback row is unattributed",
                    fallback.manifest, fallback.object,
                ),
            },
            provenance: None,
            slot_baseline: None,
            dropped_slot: false,
        }
    }
    #[expect(clippy::disallowed_fields, reason = "the numbers are for the output")]
    let summary_of = |id, path: &str| {
        let pin = pinned.summary(id)?;
        Some(render::ObjectSummary {
            identity: Some(pin.identity()),
            dev: (pin.key.device.major, pin.key.device.minor),
            ino: pin.key.inode,
            // Absent, not empty: nothing hashed it, so there is no digest to
            // report — an empty string would read as one.
            sha256: Some(pin.sha256.to_string()),
            path: if pin.path.is_empty() {
                path.to_string()
            } else {
                pin.path.to_string()
            },
            build_id: pin.build_id.map(str::to_string),
            identity_source: pin.identity_source,
            note: pin.note.map(str::to_string),
            sources: pinned.sources(id),
        })
    };
    let mut gaps: Vec<PinEvidenceGap> = Vec::new();
    // Fold split learned notes onto their same-file planned rows: a note
    // the exact pin-key join below misses may still name a planned
    // object across the proved pre-6.8 overlay split (fd-domain note
    // key vs maps-domain plan key). Resolved once per projection;
    // exact matches keep the fast path and never consult it. First
    // resolution wins per object (BTreeMap order): two notes resolving
    // to one object both name it, and the row carries one loader note.
    let planned_ids: Vec<PinnedObjectId> = plan.modules.iter().map(|m| m.object).collect();
    #[expect(
        clippy::disallowed_fields,
        reason = "a loader note has the key that the file had then"
    )]
    let exact_keys: BTreeSet<ObjectKey> = plan
        .modules
        .iter()
        .filter_map(|m| pinned.summary(m.object).map(|pin| pin.key))
        .collect();
    // Adopted keys join only through the identity owner: a rejected
    // key, a dual adoption, or a live divergent claimant refuses the
    // attach here exactly as at terminal time, and the refused note
    // keeps its gapped terminal record instead of vanishing.
    let mut exact_notes: BTreeMap<PinnedObjectId, render::FirstLoadedBy> = BTreeMap::new();
    let mut split_notes: BTreeMap<PinnedObjectId, render::FirstLoadedBy> = BTreeMap::new();
    for (key, note) in learned {
        if exact_keys.contains(key) {
            if let Some(target) = pinned.resolve_exact_note_target(*key, &planned_ids) {
                exact_notes.entry(target).or_insert_with(|| note.clone());
            }
            continue;
        }
        if let Some(target) = pinned.resolve_split_note_target(*key, &planned_ids) {
            split_notes.entry(target).or_insert_with(|| note.clone());
        }
    }
    #[expect(clippy::disallowed_fields, reason = "the numbers are for the output")]
    let modules = plan
        .modules
        .iter()
        .filter_map(|m| {
            let mut seen = BTreeSet::new();
            let objects: Vec<render::ObjectSummary> = plan
                .slots
                .iter()
                .filter(|s| {
                    plan.is_active(s.index) && s.module_ids.contains(&m.id) && seen.insert(s.object)
                })
                .filter_map(|s| {
                    summary_of(s.object, &s.object_path).or_else(|| {
                        gaps.push(missing_pin_gap(
                            PinGapProvenance {
                                module_id: m.id,
                                object: s.object,
                                key: None,
                                slot_index: Some(s.index),
                                path: s.object_path.clone(),
                            },
                            &s.object_path,
                        ));
                        None
                    })
                })
                .collect();
            let identity = summary_of(m.object, &m.path).or_else(|| {
                // The module row drops: its pin-bearing slot objects
                // (rendered above into a row that now vanishes) file
                // one context gap each, first occurrence wins on
                // shared objects; pinless ones already filed in the
                // objects loop. Each dropped slot carries its own slot
                // index, object, path and live-pin baseline: module
                // healing alone never settles a slot-object skip.
                #[expect(clippy::disallowed_fields, reason = "the numbers are kept with the row, and all others of the file are asked for")]
                let module_provenance = PinGapProvenance {
                    module_id: m.id,
                    object: m.object,
                    key: Some(m.key),
                    slot_index: None,
                    path: m.path.clone(),
                };
                let mut gapped: Vec<PinnedObjectId> = Vec::new();
                for s in &plan.slots {
                    if !(plan.is_active(s.index) && s.module_ids.contains(&m.id)) {
                        continue;
                    }
                    if pinned.summary(s.object).is_none() || gapped.contains(&s.object) {
                        continue;
                    }
                    gapped.push(s.object);
                    gaps.push(dropped_slot_gap(
                        PinGapProvenance {
                            module_id: m.id,
                            object: s.object,
                            key: None,
                            slot_index: Some(s.index),
                            path: s.object_path.clone(),
                        },
                        pinned.owned_timing_key(s.object),
                        &s.object_path,
                    ));
                }
                gaps.push(missing_pin_gap(module_provenance, &m.path));
                None
            })?;
            let pre_copy_up = pinned.summary(m.object).is_some_and(|pin| pin.pre_copy_up);
            let layer = if pre_copy_up {
                Some(render::ModuleLayer::PreCopyUp)
            } else {
                let is_copy = pinned.is_changed_copy(m.object);
                is_copy.then_some(render::ModuleLayer::ChangedCopy)
            };
            Some(render::DiscoveredModule {
                identity: pinned.identity(m.object),
                early_use: Default::default(),
                replaced: false,
                id: m.id,
                admission_class: m.admission_class,
                dev: identity.dev,
                ino: identity.ino,
                sha256: identity.sha256,
                path: m.path.clone(),
                build_id: identity.build_id,
                layer,
                objects,
                sources: m.source.split('+').collect(),
                corroborated: m.corroborated,
                // Every outcome recorded against this object, not the first:
                // `--manifest` is repeatable, and two manifests naming one
                // object would otherwise render one outcome beside a
                // `corroborated` the other produced.
                corroboration: corroboration_of(counters, m),
                tables: m.tables.clone(),
                interfaces: m.interfaces,
                skipped: m.skipped.iter().map(render::capture_skipped_out).collect(),
                // Discovery emits only the watch (R2-D1-5 stage rule);
                // attach keys merge at evidence assembly.
                watch: prearm.get(m.object).map(|watch| watch.render()),
                attached_at_ns: None,
                unobserved_windows: None,
                coverage_retired_folded: None,
                first_attached_at_ns: None,
                first_attach_points: None,
                first_loaded_by: pinned.summary(m.object).and_then(|_| {
                    exact_notes
                        .get(&m.object)
                        .cloned()
                        .or_else(|| split_notes.get(&m.object).cloned())
                }),
            })
        })
        .collect();
    #[expect(clippy::disallowed_fields, reason = "the numbers are for the output")]
    let manifest_object_fallbacks = counters
        .manifest_fallbacks
        .iter()
        .filter_map(|fallback| {
            let replacement = pinned.summary(fallback.replacement).or_else(|| {
                gaps.push(missing_replacement_gap(fallback));
                None
            })?;
            Some(render::ManifestObjectFallback {
                manifest: fallback.manifest,
                object: fallback.object,
                reason: fallback.reason.label(),
                replacement: render::ManifestReplacement {
                    dev: (replacement.key.device.major, replacement.key.device.minor),
                    ino: replacement.key.inode,
                    sha256: replacement.sha256.to_string(),
                },
            })
        })
        .collect();
    (
        render::DiscoveryEvidence {
            modules,
            conflicts: counters.conflicts,
            uncorroborated: counters.uncorroborated,
            module_ambiguous: plan.module_ambiguous as u64,
            uncorroborated_candidates: plan.uncorroborated_candidates,
            modules_skipped: plan.modules_skipped.iter().map(skipped_out).collect(),
            manifest_object_fallbacks,
            scan_unavailable: counters.scan_unavailable.map(str::to_string),
            scan_ms: counters.scan_ms,
            ..render::DiscoveryEvidence::default()
        },
        gaps,
    )
}
