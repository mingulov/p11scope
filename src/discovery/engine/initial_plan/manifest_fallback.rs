//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/initial_plan.rs

use super::*;

pub(in crate::discovery::engine) struct ManifestInput {
    pub(in crate::discovery::engine) path: PathBuf,
    pub(in crate::discovery::engine) manifest: Manifest,
    pub(in crate::discovery::engine) pins: PinnedObjects,
    pub(in crate::discovery::engine) stale: Vec<StaleManifestObject>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::discovery::engine) struct ManifestFallback {
    pub(in crate::discovery::engine) manifest: u32,
    pub(in crate::discovery::engine) object: u32,
    pub(in crate::discovery::engine) reason: ManifestStaleReason,
    pub(in crate::discovery::engine) replacement: PinnedObjectId,
    pub(in crate::discovery::engine) proof: BoundFallbackProof,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::discovery::engine) struct PendingManifestFallback {
    pub(in crate::discovery::engine) manifest: u32,
    pub(in crate::discovery::engine) object: u32,
    pub(in crate::discovery::engine) reason: ManifestStaleReason,
    pub(in crate::discovery::engine) candidate: CandidateFallbackProof,
}

/// Private raw scan instance that can be resolved only against the final
/// reconciled module set. It deliberately includes a process view and pathname:
/// a raw map key alone cannot select a peer.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::discovery::engine) struct ScanOutcomeLocator {
    pub(in crate::discovery::engine) view: ProcessViewId,
    pub(in crate::discovery::engine) key: ObjectKey,
    pub(in crate::discovery::engine) path: String,
}

impl ScanOutcomeLocator {
    #[expect(
        clippy::disallowed_fields,
        reason = "one scan: the rows of a program are found by its own numbers"
    )]
    pub(in crate::discovery::engine) fn module(module: &ScannedModule) -> Self {
        Self {
            view: module.view,
            key: module.key,
            path: module.path.clone(),
        }
    }
}

/// Private raw manifest instance captured from the opened manifest pin before
/// recorded provenance is retargeted. It is never a public key/path relation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::discovery::engine) struct ManifestOutcomeLocator {
    pub(in crate::discovery::engine) key: ObjectKey,
    pub(in crate::discovery::engine) path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::discovery::engine) enum OutcomeOwner {
    Scan(ScanOutcomeLocator),
    Manifest(ManifestOutcomeLocator),
}

/// One rendered corroboration item. `Vec` preserves the repeatable
/// `--manifest` input order; its owners become final pinned IDs only after every
/// accepted manifest has been absorbed and scans have been reconciled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::discovery::engine) struct PendingCorroboration {
    pub(in crate::discovery::engine) owners: Vec<OutcomeOwner>,
    pub(in crate::discovery::engine) label: &'static str,
}

/// [`corroborate`] for one manifest. A getter-only manifest claims no
/// table, only where its getters are (`targets_agree` then asks whether a
/// decoded table holds one of them there), so a scan that decoded other
/// targets is not a contradiction: it stays uncorroborated until a table
/// holds a getter. The identity comparison is unchanged.
pub(in crate::discovery::engine) fn corroborate_manifest(
    getter_only: bool,
    scan_unavailable: bool,
    identity: Option<bool>,
    targets_agree: impl FnOnce(bool) -> ScanAnswer,
    scan_empty: bool,
) -> Corroboration {
    let answer = targets_agree(getter_only);
    let agree = answer == ScanAnswer::Confirms;
    match corroborate(scan_unavailable, identity, agree, scan_empty) {
        Corroboration::Conflict | Corroboration::ScanEmpty if getter_only => {
            Corroboration::Uncorroborated
        }
        // Nothing confirmed and nothing contradicted: not confirmed.
        Corroboration::Conflict if answer == ScanAnswer::SawNothing => {
            Corroboration::Uncorroborated
        }
        outcome => outcome,
    }
}

/// The same set resolved through the manifest's exact opened pins in this capture.
pub(in crate::discovery::engine) fn manifest_targets(
    m: &Manifest,
    pinned: &PinnedObjects,
) -> Option<NamedTargets> {
    manifest_target_resolutions(m)
        .into_iter()
        .filter_map(|(name, resolution)| match *resolution {
            Resolution::Resolved {
                object,
                file_offset,
            } => {
                let record = m.objects.iter().find(|o| o.id == object)?;
                Some((record, (name.to_string(), file_offset)))
            }
            _ => None,
        })
        .map(|(record, place)| Some((pinned.id_for_path(&record.path)?, place)))
        .collect()
}

/// The file identities (`st_dev`, `st_ino`) of every manifest's program
/// object (`module_path`) whose manifest hooks table getters. The scan
/// reads these objects for file-backed function tables, the same search
/// `--module <program>` runs, without narrowing the scan: a process that
/// fetched its table before the capture began is counted through the
/// scanned table, and the getter hooks still cover runtime tables.
/// Unreadable manifests and paths contribute nothing here; the pin path
/// reports them through its own errors.
pub(crate) fn getter_manifest_objects(manifests: &[PathBuf]) -> Vec<(u64, u64)> {
    use std::os::unix::fs::MetadataExt as _;
    let mut objects = Vec::new();
    for path in manifests {
        let Ok(manifest) = read_manifest_file(path) else {
            continue;
        };
        if manifest.getters.is_empty() {
            continue;
        }
        if let Ok(meta) = std::fs::metadata(&manifest.module_path) {
            objects.push((meta.dev(), meta.ino()));
        }
    }
    objects.sort_unstable();
    objects.dedup();
    objects
}

/// Modules whose offsets nothing corroborated, plus every `--manifest` ignored
/// as stale (§4.12 case 4). An ignored manifest never becomes a plan module, so
/// the filter cannot see it — and a stale manifest supplied for exactly the
/// provider the scan cannot read leaves that provider unobserved with nothing
/// else in the document to notice. Counted here, it forces `PARTIAL`.
pub(in crate::discovery::engine) fn uncorroborated_count(
    plan: &plan::AttachPlan,
    identity_mismatches: usize,
    manifest_fallbacks: usize,
) -> u64 {
    let uncorroborated = plan
        .modules
        .iter()
        .filter(|m| {
            (m.source.contains("manifest") || m.source.contains("prearm")) && !m.corroborated
        })
        .count();
    (uncorroborated + identity_mismatches + manifest_fallbacks) as u64
}

/// Placement of one count-only seed against the candidate plan: the
/// loader hook's per-seed verdict, shared by the seed loop so the
/// terminal-or-partial mapping stays pinned in one place.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::discovery::engine) enum SeedPlacement {
    /// The seed needs no plan work: an unpublished closure's seed is
    /// terminal for the cycle.
    Terminal,
    /// The seed placed a provisional slot (or needed none).
    Placed,
    /// The seed is a counted incompleteness with this cause.
    Partial(&'static str),
}

pub(in crate::discovery::engine) const MANIFEST_FALLBACK_WITHOUT_PIN_SUBJECT: &str =
    "manifest object fallback";

pub(in crate::discovery::engine) fn corroboration_label(outcome: Corroboration) -> &'static str {
    match outcome {
        Corroboration::Uncorroborated => "uncorroborated",
        Corroboration::Agreed => "agreed",
        Corroboration::Conflict => "conflict",
        Corroboration::ScanEmpty => "scan_empty",
        Corroboration::IdentityMismatch => "identity_mismatch",
    }
}

#[expect(
    clippy::disallowed_fields,
    reason = "a manifest names a file by the numbers that it had when it was written"
)]
pub(in crate::discovery::engine) fn manifest_outcome_locator(
    manifest: &Manifest,
    pins: &PinnedObjects,
) -> Option<ManifestOutcomeLocator> {
    let mut modules = manifest
        .objects
        .iter()
        .filter(|object| object.path == manifest.module_path);
    let object = modules.next()?;
    if modules.next().is_some() {
        return None;
    }
    let id = pins.id_for_path(&object.path)?;
    let summary = pins.summary(id)?;
    Some(ManifestOutcomeLocator {
        key: summary.key,
        path: object.path.clone(),
    })
}

pub(in crate::discovery::engine) fn pending_corroboration(
    view: Option<&ScanView<'_>>,
    manifest: &Manifest,
    manifest_pins: &PinnedObjects,
    label: &'static str,
) -> Result<PendingCorroboration> {
    let owners: Vec<_> = view
        .map(|view| {
            view.modules
                .iter()
                .map(|module| OutcomeOwner::Scan(ScanOutcomeLocator::module(module)))
                .collect()
        })
        .unwrap_or_else(|| {
            manifest_outcome_locator(manifest, manifest_pins)
                .map(OutcomeOwner::Manifest)
                .into_iter()
                .collect()
        });
    if owners.is_empty() {
        bail!(
            "an accepted manifest outcome had no exact opened object instance to bind after reconciliation"
        );
    }
    Ok(PendingCorroboration { owners, label })
}

pub(in crate::discovery::engine) fn bind_pending_corroboration(
    pending: Vec<PendingCorroboration>,
    modules: &[ReconciledModule],
    pinned: &PinnedObjects,
    counters: &mut DiscoveryCounters,
) -> Result<BTreeSet<PinnedObjectId>> {
    let mut corroborated = BTreeSet::new();
    for outcome in pending {
        let objects: Option<BTreeSet<_>> = outcome
            .owners
            .iter()
            .map(|owner| resolve_outcome_owner(owner, modules, pinned))
            .collect();
        let Some(objects) = objects.filter(|objects| !objects.is_empty()) else {
            bail!(
                "an accepted manifest outcome lost its exact final object during identity reconciliation"
            );
        };
        if matches!(outcome.label, "agreed" | "conflict") {
            corroborated.extend(&objects);
        }
        counters.corroboration.push((objects, outcome.label));
    }
    Ok(corroborated)
}

/// Locates one exact scan module and an injective table proof for every manifest
/// surface this stale object would remove. Raw paths and mapping keys only locate
/// this pending candidate; reconciliation binds it to canonical opened identities.
pub(in crate::discovery::engine) fn scanned_replacement(
    manifest: &Manifest,
    stale: &StaleManifestObject,
    modules: &[ScannedModule],
    pinned: &PinnedObjects,
    manifest_pins: &PinnedObjects,
) -> Option<CandidateFallbackProof> {
    let object = manifest
        .objects
        .iter()
        .find(|object| object.id == stale.object)?;
    let (recorded_key, provenance_path) = manifest_object_key(manifest, stale.object)?;
    let is_module = object.path == manifest.module_path;
    let requirements = fallback_requirements(manifest, stale.object, is_module)?;
    #[expect(
        clippy::disallowed_fields,
        reason = "one scan: the rows of a program are found by its own numbers"
    )]
    let module_owners: BTreeSet<_> = if is_module {
        BTreeSet::new()
    } else {
        let view = scan_view(manifest, modules, pinned, manifest_pins)?;
        if !view.agrees {
            return None;
        }
        view.modules
            .iter()
            .map(|module| (module.view, module.key))
            .collect()
    };
    let mut selected: Option<CandidateFallbackProof> = None;
    for module in modules {
        #[expect(
            clippy::disallowed_fields,
            reason = "one scan: the rows of a program are found by its own numbers"
        )]
        if !is_module && !module_owners.contains(&(module.view, module.key)) {
            continue;
        }
        let module_id = pinned.id_of_scanned(module);
        #[expect(
            clippy::disallowed_fields,
            reason = "one scan: the rows of a program are found by its own numbers"
        )]
        let locator = CandidateFallbackProof {
            module_view: module.view,
            module_key: module.key,
            module_path: module.path.clone(),
            recorded_key,
            object_path: object.path.clone(),
            provenance_path: provenance_path.to_string(),
            is_module,
            replacement: PinnedObjectId(u32::MAX),
            tables: Vec::new(),
        };
        #[expect(
            clippy::disallowed_fields,
            reason = "a manifest names a file by the numbers that it had when it was written"
        )]
        let is_recorded = module_id.is_some_and(|id| {
            relation_matches(&locator, module.key, &module.path)
                && pinned
                    .summary(id)
                    .is_some_and(|summary| summary.key == recorded_key)
        });
        if is_module && !is_recorded {
            continue;
        }
        let claims: Vec<_> = module
            .tables
            .iter()
            .map(|table| raw_table_claims(module, table, pinned, &locator))
            .collect();
        let Some(assignment) = injective_table_assignment(&requirements, &module.tables, &claims)
        else {
            continue;
        };
        let replacement = if is_module {
            module_id?
        } else {
            let target_ids: BTreeSet<_> = assignment
                .iter()
                .flat_map(|table| &module.tables[*table].entries)
                .filter(|entry| relation_matches(&locator, entry.object, &entry.object_path))
                .filter_map(|entry| pinned.id_for_scanned(module, entry.object, &entry.object_path))
                .collect();
            if target_ids.len() != 1 {
                continue;
            }
            *target_ids.first()?
        };
        let candidate = CandidateFallbackProof {
            replacement,
            tables: assignment
                .into_iter()
                .zip(requirements.iter().cloned())
                .map(|(table, requirement)| CandidateTableProof {
                    address: module.tables[table].address,
                    requirement,
                })
                .collect(),
            ..locator
        };
        match &selected {
            Some(existing) if existing.replacement != candidate.replacement => return None,
            Some(_) => {}
            None => selected = Some(candidate),
        }
    }
    selected
}

pub(in crate::discovery::engine) fn bind_fallback_proof(
    candidate: &CandidateFallbackProof,
    modules: &[ReconciledModule],
) -> Option<(PinnedObjectId, BoundFallbackProof)> {
    #[expect(
        clippy::disallowed_fields,
        reason = "one scan: the rows of a program are found by its own numbers"
    )]
    let mut matching = modules.iter().filter(|module| {
        module.scanned.view == candidate.module_view
            && module.scanned.key == candidate.module_key
            && module.scanned.path == candidate.module_path
    });
    let module = matching.next()?;
    if matching.next().is_some() {
        return None;
    }
    let mut bound_tables = Vec::with_capacity(candidate.tables.len());
    let mut required_targets = BTreeMap::new();
    let mut replacement_ids = BTreeSet::new();
    for table_proof in &candidate.tables {
        let mut matching = module
            .scanned
            .tables
            .iter()
            .enumerate()
            .filter(|(_, table)| table.address == table_proof.address);
        let (table_index, table) = matching.next()?;
        if matching.next().is_some() {
            return None;
        }
        let claims = bound_table_claims(module, table_index, candidate);
        if !requirement_covered(&table_proof.requirement, table, &claims) {
            return None;
        }
        for (name, count) in &table_proof.requirement.resolved_names {
            let mut remaining = *count;
            for (entry, object) in table.entries.iter().zip(&module.entry_objects[table_index]) {
                if entry.name != name
                    || !candidate.is_module
                        && !relation_matches(candidate, entry.object, &entry.object_path)
                {
                    continue;
                }
                replacement_ids.insert(*object);
                *required_targets
                    .entry(RequiredTarget {
                        object: *object,
                        file_offset: entry.file_offset,
                        name: name.clone(),
                    })
                    .or_insert(0) += 1;
                remaining -= 1;
                if remaining == 0 {
                    break;
                }
            }
            if remaining != 0 {
                return None;
            }
        }
        bound_tables.push(BoundTableProof {
            address: table.address,
            version: table.version,
            entries: table.entries.len(),
        });
    }
    let replacement = if candidate.is_module {
        module.object
    } else {
        if replacement_ids.len() != 1 {
            return None;
        }
        *replacement_ids.first()?
    };
    Some((
        replacement,
        BoundFallbackProof {
            module: module.object,
            tables: bound_tables,
            required_targets,
        },
    ))
}

pub(in crate::discovery::engine) fn filter_manifest_fallbacks(
    manifest: &mut Manifest,
    stale: &BTreeSet<u32>,
) -> Result<()> {
    // A getter locates code in one exact file: a stale object's getter
    // has no replacement location, so it leaves with its object (the
    // stale object's own gap names the loss).
    manifest.getters.retain(|getter| {
        !matches!(
            getter.resolution,
            Resolution::Resolved { object, .. } if stale.contains(&object)
        )
    });
    for surface in &mut manifest.surfaces {
        for function in &mut surface.functions {
            if matches!(
                function.resolution,
                Resolution::Resolved { object, .. } if stale.contains(&object)
            ) {
                function.resolution = Resolution::UnusableFile {
                    reason: FALLBACK_UNUSABLE_REASON.into(),
                    path_hex: String::new(),
                };
            }
        }
    }
    // Selection tables resolve into the same numbered objects, so a
    // selection function aimed at a stale object is unusable for the
    // same reason: without this its numeric id survives the
    // renumbering below and silently names another file. A degraded
    // table is inventory-incomplete, so the evidence says truncated.
    let mut selection_degraded = false;
    for table in &mut manifest.selection_evidence.tables {
        for function in &mut table.functions {
            if matches!(
                function.resolution,
                Resolution::Resolved { object, .. } if stale.contains(&object)
            ) {
                function.resolution = Resolution::UnusableFile {
                    reason: FALLBACK_UNUSABLE_REASON.into(),
                    path_hex: String::new(),
                };
                selection_degraded = true;
            }
        }
    }
    manifest.selection_evidence.selection_truncated |= selection_degraded;

    let provenance: Vec<Option<usize>> = manifest
        .objects
        .iter()
        .map(|object| plan::provenance_of(manifest, object))
        .collect();
    let mut ids = BTreeMap::new();
    let mut objects = Vec::new();
    let mut kept_provenance = BTreeSet::new();
    for (index, object) in manifest.objects.iter().enumerate() {
        if stale.contains(&object.id) {
            continue;
        }
        let new_id = u32::try_from(objects.len()).expect("manifest object cap fits u32");
        ids.insert(object.id, new_id);
        let mut object = object.clone();
        object.id = new_id;
        objects.push(object);
        if let Some(provenance) = provenance[index] {
            kept_provenance.insert(provenance);
        }
    }
    manifest.objects = objects;
    manifest.provenance_objects = std::mem::take(&mut manifest.provenance_objects)
        .into_iter()
        .enumerate()
        .filter_map(|(index, object)| kept_provenance.contains(&index).then_some(object))
        .collect();
    for surface in &mut manifest.surfaces {
        for function in &mut surface.functions {
            if let Resolution::Resolved { object, .. } = &mut function.resolution {
                *object = ids[object];
            }
        }
    }
    for getter in &mut manifest.getters {
        if let Resolution::Resolved { object, .. } = &mut getter.resolution {
            *object = ids[object];
        }
    }
    for table in &mut manifest.selection_evidence.tables {
        for function in &mut table.functions {
            if let Resolution::Resolved { object, .. } = &mut function.resolution {
                *object = ids[object];
            }
        }
    }
    manifest.alias_groups.retain_mut(|group| {
        let Some(object) = ids.get(&group.object).copied() else {
            return false;
        };
        group.object = object;
        true
    });
    let problems = validate_structure(manifest);
    if !problems.is_empty() {
        bail!(
            "manifest became structurally invalid after stale-object fallback: {}",
            problems.join("; ")
        );
    }
    Ok(())
}
