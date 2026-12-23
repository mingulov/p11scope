//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/plan.rs

use super::*;

/// Which `provenance_objects[]` record carries the identity of an `objects[]` record.
/// Matching by equal path and identity first, then by one unique whole-file hash, is
/// what `validate_structure` guarantees. The two paths are *not* the same string in
/// general — `p11scope-discover` writes `objects[].path` as the `--module` argument
/// was spelled and `provenance_objects[].path` as `/proc/self/maps` renders it, which
/// differ for any provider named by symlink. A digest shared by multiple non-path
/// records is incomparable rather than first-wins authority.
///
/// Public because `main.rs::retarget_to_pins` rewrites the record this returns before
/// the plan is built: one relation used by both, rather than two written against
/// different fields, which is exactly how they drifted apart once already.
pub fn provenance_of(m: &Manifest, object: &ObjectRecord) -> Option<usize> {
    if let Some((index, provenance)) = m
        .provenance_objects
        .iter()
        .enumerate()
        .find(|(_, provenance)| provenance.path == object.path)
    {
        return (provenance.identity.sha256 == object.identity.sha256).then_some(index);
    }
    let sha256 = object.identity.sha256.as_deref()?;
    let mut matches = m
        .provenance_objects
        .iter()
        .enumerate()
        .filter(|(_, provenance)| provenance.identity.sha256.as_deref() == Some(sha256));
    let (index, _) = matches.next()?;
    matches.next().is_none().then_some(index)
}

/// The (device, inode) discovery recorded for a manifest object. Identity lives
/// in `provenance_objects`; `objects[]` carries only paths and hashes.
pub(super) fn object_key(m: &Manifest, object: &ObjectRecord) -> Option<ObjectKey> {
    let provenance = &m.provenance_objects[provenance_of(m, object)?];
    Some(ObjectKey {
        device: Device {
            major: provenance.device_major,
            minor: provenance.device_minor,
        },
        inode: provenance.inode,
    })
}

/// Upper-bound plan bytes one manifest code location (a surface function
/// or a located getter) can leave: a count triple and a skip, both sized,
/// since it leaves exactly one of the two.
pub(super) fn measure_manifest_function(
    measured: &mut usize,
    name: &str,
    resolution: &Resolution,
    module_path: &str,
) -> Result<(), GraphRefusal> {
    // Upper bound: every function leaves both a count triple
    // and a skip (it leaves exactly one of the two).
    plan_add(
        measured,
        plan_bytes_for::<(String, PinnedObjectId, u64)>(1)?,
    )?;
    for _ in 0..3 {
        plan_add(measured, plan_text_bytes(name)?)?;
    }
    plan_add(measured, plan_bytes_for::<Target<'_>>(1)?)?;
    plan_add(measured, plan_tree_bytes::<AttachKey, ()>(1)?)?;
    plan_add(
        measured,
        plan_tree_bytes::<(String, PinnedObjectId, u64, usize), ()>(1)?,
    )?;
    plan_add(
        measured,
        plan_tree_bytes::<(String, PinnedObjectId, u64), usize>(1)?,
    )?;
    let mut reason = name
        .len()
        .checked_add(module_path.len())
        .and_then(|bytes| bytes.checked_add(128))
        .ok_or(GraphRefusal::Overflow)?;
    if let Resolution::UnusableFile { reason: cause, .. } = resolution {
        reason = reason
            .checked_add(cause.len())
            .ok_or(GraphRefusal::Overflow)?;
    }
    let reason = plan_byte_len(reason)?;
    plan_add(measured, plan_bytes_for::<Skipped>(5)?)?;
    for _ in 0..5 {
        plan_add(measured, plan_text_bytes(name)?)?;
        plan_add(measured, reason)?;
    }
    plan_add(measured, plan_tree_bytes::<(String, String), usize>(1)?)?;
    plan_add(
        measured,
        plan_tree_bytes::<(&'static str, String, String, usize), ()>(1)?,
    )?;
    plan_add(
        measured,
        plan_tree_bytes::<(&'static str, String, String, usize), ()>(1)?,
    )?;
    Ok(())
}

pub(super) fn lower_manifest<'m>(
    m: &'m Manifest,
    mut pinned_id: impl FnMut(ObjectKey, &str) -> Option<PinnedObjectId>,
    mut compatible: impl FnMut(PinnedObjectId, PinnedObjectId) -> bool,
) -> (Option<Discovered<'m>>, Vec<Skipped>) {
    let mut tables = Vec::new();
    let mut surfaces = Vec::new();
    let mut targets = Vec::new();
    let mut skipped = Vec::new();
    let mut entries_seen = 0usize;

    // One lowering for every resolved code location the manifest names:
    // walked-surface functions and located getters alike.
    let mut lower_one = |name: &'m String,
                         resolution: &'m Resolution,
                         fork_safe: bool,
                         semantic_authorized: bool| {
        entries_seen += 1;
        let mut skip = |reason: String| {
            skipped.push(Skipped {
                subject: name.clone(),
                reason,
            })
        };
        match resolution {
            Resolution::Resolved {
                object,
                file_offset,
            } => {
                let Some(record) = m.objects.iter().find(|o| o.id == *object) else {
                    skip(format!("object id {object} missing from manifest"));
                    return;
                };
                let Some(key) = object_key(m, record) else {
                    skip(format!(
                        "object id {object} has no provenance record naming {}",
                        record.path
                    ));
                    return;
                };
                let Some(object) = pinned_id(key, &record.path) else {
                    skip(format!(
                        "object id {object} has no comparable pinned identity"
                    ));
                    return;
                };
                if let Some(provider) = m
                    .objects
                    .iter()
                    .find(|candidate| candidate.path == m.module_path)
                    .and_then(|candidate| {
                        object_key(m, candidate).and_then(|key| pinned_id(key, &candidate.path))
                    })
                    && !compatible(provider, object)
                {
                    skip(format!(
                        "object id {} has a different target ABI from the provider",
                        record.id
                    ));
                    return;
                }
                targets.push(Target {
                    name,
                    table: None,
                    ordinal: standard_ordinal(name).map(|ordinal| SlotOrdinal {
                        table_file_offset: None,
                        ordinal,
                    }),
                    aliases: Vec::new(),
                    object,
                    object_path: &record.path,
                    file_offset: *file_offset,
                    fork_safe,
                    semantic_authorized,
                    standard_layout_evidence: None,
                    reproven_unfinished: false,
                    name_authorized: true,
                    unproven: None,
                });
            }
            Resolution::NullPointer => skip("null pointer".into()),
            Resolution::NonFileBacked => skip("non-file-backed".into()),
            Resolution::Unmapped => skip("unmapped".into()),
            Resolution::UnusableFile { reason, .. } => skip(reason.clone()),
        }
    };
    for surface in &m.surfaces {
        surfaces.push(SurfaceSummary {
            source: source_label(&surface.source),
            walk: crate::manifest_input::effective_surface_walk(surface),
            acquisition: acquisition_label(&surface.acquisition),
            functions: surface.functions.len(),
        });
        tables.push(TableSummary {
            version: surface
                .version
                .map_or((0, 0), |version| (version.major, version.minor)),
            entries: surface.functions.len(),
            source: "manifest",
            file_offset: None,
            linkage: "manifest",
            exports_agreeing: None,
        });
        let fork_safe = matches!(
            &surface.source,
            SurfaceSource::Interface { flags, .. } if flags & 1 != 0
        );
        for f in &surface.functions {
            lower_one(&f.name, &f.resolution, fork_safe, true);
        }
    }

    // Located getters lower like function records (each counts its own
    // calls under its standard name); the observer reads the tables they
    // return at run time. They lower count-only: no walked table proves
    // their layout here, and the live table that later holds the same
    // getter is count-only too. A scanned table of the program object may
    // give the shared slot a count-only descriptor; when that table
    // retires, the merge keeps the descriptor rather than replacing the
    // probe (see `count_only_same`). A getter a walked surface already
    // records at the same place lowers once.
    for getter in &m.getters {
        let recorded = m
            .surfaces
            .iter()
            .flat_map(|surface| &surface.functions)
            .any(|function| function.name == getter.name);
        if !recorded {
            lower_one(&getter.name, &getter.resolution, false, false);
        }
    }
    let key = m
        .objects
        .iter()
        .find(|o| o.path == m.module_path)
        .and_then(|o| object_key(m, o));
    let Some(key) = key else {
        return (None, skipped);
    };
    let Some(module_record) = m.objects.iter().find(|o| o.path == m.module_path) else {
        return (None, skipped);
    };
    let Some(module_object) = pinned_id(key, &module_record.path) else {
        return (None, skipped);
    };

    // Selection activation remains a separate count-only path. Keep its
    // observation and target-admission gaps visible in the ordinary summary.
    let mut selection_gaps = Vec::new();
    for table in &m.selection_evidence.tables {
        if crate::manifest_input::selection_table_inventory_incomplete(&m.selection_evidence, table)
        {
            selection_gaps.push(Skipped {
                subject: format!("selection table {}", table.id),
                reason: format!(
                    "partial function inventory; {} words observed",
                    table.functions.len()
                ),
            });
        }
        for (ordinal, function) in table.functions.iter().enumerate() {
            let reason = match &function.resolution {
                Resolution::Resolved { object, .. } => {
                    match m.objects.iter().find(|record| record.id == *object) {
                        None => Some(format!("object id {object} missing from manifest")),
                        Some(record) => match object_key(m, record)
                            .and_then(|key| pinned_id(key, &record.path))
                        {
                            None => Some(format!(
                                "object id {object} has no comparable pinned identity"
                            )),
                            Some(target) if !compatible(module_object, target) => Some(format!(
                                "object id {object} has a different target ABI from the provider"
                            )),
                            Some(_) => None,
                        },
                    }
                }
                Resolution::NullPointer => None,
                Resolution::NonFileBacked => Some("non-file-backed".into()),
                Resolution::Unmapped => Some("unmapped".into()),
                Resolution::UnusableFile { reason, .. } => Some(reason.clone()),
            };
            if let Some(reason) = reason {
                selection_gaps.push(Skipped {
                    subject: format!("selection table {} ordinal {ordinal}", table.id),
                    reason,
                });
            }
        }
    }

    (
        Some(Discovered {
            object: module_object,
            // Informational only: every target carries the key of the object it
            // resolved into, which for a forwarded entry is a dependency, not this.
            key,
            path: &m.module_path,
            module_named: false,
            learned: false,
            source: "manifest",
            tables,
            interfaces: m
                .surfaces
                .iter()
                .filter(|s| matches!(s.source, SurfaceSource::Interface { .. }))
                .count(),
            surfaces,
            entries_seen,
            targets,
            skipped,
            scan_evidence: None,
        }),
        selection_gaps,
    )
}

/// Lowers one resolved `--prearm-module` piece (packet 6.13, R2-D1-1/2).
/// Its targets are admitted like a manifest piece's (`scan_evidence: None`:
/// whole under the unchanged caps; a learned file is still classed by its
/// scan evidence, see [`admission_class`]), but with no tables, no interfaces and
/// no surfaces — a pre-arm input proves offsets, never tables. Targets
/// carry file-derived names, so they read operator-side like manifest
/// names; file selection is not attestation, so they stay count-only
/// unless an independently accepted manifest authorizes the same slot.
/// `fork_safe` stays false because no standard interface exposes them.
pub(super) fn lower_prearm(piece: &PrearmPlanPiece) -> Discovered<'_> {
    let mut targets = Vec::new();
    let mut skipped = Vec::new();
    for (name, file_offset) in &piece.proved {
        targets.push(Target {
            name,
            object: piece.object,
            object_path: &piece.path,
            file_offset: *file_offset,
            fork_safe: false,
            semantic_authorized: false,
            standard_layout_evidence: None,
            reproven_unfinished: false,
            name_authorized: true,
            unproven: None,
            table: None,
            ordinal: standard_ordinal(name).map(|ordinal| SlotOrdinal {
                table_file_offset: None,
                ordinal,
            }),
            aliases: Vec::new(),
        });
    }
    for (name, file_offset) in &piece.non_executable {
        skipped.push(Skipped {
            subject: name.clone(),
            reason: format!(
                "{name}+{file_offset:#x} is outside every executable ELF segment; \
                 pre-arm attaches it only after ordinary scan corroboration"
            ),
        });
    }
    Discovered {
        object: piece.object,
        key: piece.key,
        path: &piece.path,
        module_named: false,
        learned: piece.learned,
        source: "prearm",
        tables: Vec::new(),
        interfaces: 0,
        surfaces: Vec::new(),
        entries_seen: targets.len() + skipped.len(),
        targets,
        skipped,
        scan_evidence: None,
    }
}

/// Operator-declared attach keys per module object (packet 6.13, R2-D1-2/4):
/// manifest-claimed targets plus pre-arm export-proved targets, grouped by
/// the publishing module's object. Scan-decoded targets are never declared:
/// unproved functions attach only after ordinary scan corroboration. The
/// engine freezes this map's pre-arm entries as each watch's declared
/// endpoint set; an empty set means `unavailable`, never armed.
pub(crate) fn operator_target_keys(
    manifests: &[Manifest],
    prearm: &[PrearmPlanPiece],
    pinned: &PinnedObjects,
) -> BTreeMap<PinnedObjectId, BTreeSet<AttachKey>> {
    let (mut pinned_id, mut compatible) = pinned_manifest_lookups(pinned);
    let mut declared: BTreeMap<PinnedObjectId, BTreeSet<AttachKey>> = BTreeMap::new();
    for manifest in manifests {
        let (piece, _) = lower_manifest(manifest, &mut pinned_id, &mut compatible);
        if let Some(piece) = &piece {
            declared
                .entry(piece.object)
                .or_default()
                .extend(piece.targets.iter().map(|target| AttachKey {
                    object: target.object,
                    file_offset: target.file_offset,
                }));
        }
    }
    for piece in prearm {
        declared
            .entry(piece.object)
            .or_default()
            .extend(piece.proved.iter().map(|(_, file_offset)| AttachKey {
                object: piece.object,
                file_offset: *file_offset,
            }));
    }
    declared
}
