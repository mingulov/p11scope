//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inspect_system/assemble.rs

use super::*;

/// The same answers as `profile`, `trace` and `run` give in their report.
const COUNT_MANIFEST_DISAGREES: &str = "manifest and scan disagree about where the functions of \
     this library are; the places of both are counted";
const COUNT_MANIFEST_UNCONFIRMED: &str = "the manifest is not confirmed from a second source: the \
     scan found none of its places in a table of this library";

/// The files of the manifest are good, only nobody has them mapped.
const COUNT_MANIFEST_UNUSED: &str =
    "no process that uses the library of this manifest was found at a scan";

/// The program may run the file that the manifest was made from, or another copy
/// in another container: the numbers in the manifest can be older than a reboot.
const COUNT_MANIFEST_DELETED: &str = "no process that uses the library of this manifest was found \
     at a scan; one runs a deleted file that was at its path";

/// Actual document reads share the collection's byte and work allowance.
pub(in crate::inspect_system) struct CountManifestReader<'a> {
    pub(in crate::inspect_system) file: std::fs::File,
    pub(in crate::inspect_system) budget: &'a mut CaptureWorkBudget,
    pub(in crate::inspect_system) operation_bytes: u64,
}

impl std::io::Read for CountManifestReader<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        self.budget.spend(1).map_err(std::io::Error::other)?;
        let allowed = self.budget.allowed_io(self.operation_bytes, bytes.len());
        if allowed == 0 {
            return Err(std::io::Error::other(IO_CEILING_REASON));
        }
        let read = std::io::Read::read(&mut self.file, &mut bytes[..allowed])?;
        self.budget.record_io(read);
        self.operation_bytes = self.operation_bytes.saturating_add(read as u64);
        Ok(read)
    }
}

pub(in crate::inspect_system) fn read_count_manifest_file(
    path: &Path,
    budget: &mut CaptureWorkBudget,
) -> Result<Manifest> {
    let file = scopekit_heldfile::open_regular(path).map_err(anyhow::Error::msg)?;
    let length = file.metadata()?.len();
    let bytes = crate::manifest_input::read_bounded(
        CountManifestReader {
            file,
            budget,
            operation_bytes: 0,
        },
        length,
    )
    .map_err(anyhow::Error::msg)?;
    let text = String::from_utf8(bytes).context("manifest is not UTF-8")?;
    let manifest = parse_manifest_text(&text, path)?;
    ensure!(manifest.getters.is_empty(), INVENTORY_GETTER_REFUSAL);
    Ok(manifest)
}

/// `inventory` reads tables from file data and never hooks a getter, so
/// a manifest that names getters has nothing it could use there.
pub(crate) const INVENTORY_GETTER_REFUSAL: &str = "inventory does not hook table getters; a manifest that names getters is for profile, trace or run";

/// Count one manifest's pinnable objects without spending budget:
/// a plain bounded read plus the shared parser. Advisory only (the
/// reservation below): unreadable, over-allowance and invalid files
/// count zero and gap in the pin phase exactly as today. Read-only
/// on the pass budget — first-come ordering keeps scans ahead of
/// manifest reads, and the pin phase re-reads authoritatively.
pub(in crate::inspect_system) fn count_manifest_objects_for_reservation(
    path: &Path,
    budget: &CaptureWorkBudget,
) -> usize {
    // Pinned like the pin phase: the O_PATH open never blocks on a
    // FIFO, the regular-file check refuses one, and the fstat length
    // below names the same inode the bounded read consumes — no
    // pathname TOCTOU, no unbounded slurp on post-fstat growth.
    let Ok(file) = scopekit_heldfile::open_regular(path) else {
        return 0;
    };
    let len = file
        .metadata()
        .ok()
        .map(|metadata| metadata.len())
        .unwrap_or(u64::MAX);
    if len > crate::manifest_input::MAX_MANIFEST_BYTES {
        return 0;
    }
    // Mirror the pin-phase read gates read-only: a file that cannot
    // fit the remaining allowance (or the per-object cap) gaps there,
    // so it reserves nothing here.
    if len > budget.remaining_window_io().unwrap_or(0) || len > budget.limits().per_object_bytes {
        return 0;
    }
    let Ok(bytes) = crate::manifest_input::read_bounded(file, len) else {
        return 0;
    };
    let Ok(text) = String::from_utf8(bytes) else {
        return 0;
    };
    parse_manifest_text(&text, path)
        .map(|manifest| manifest.objects.len())
        .unwrap_or(0)
}

/// Hold one collector row per count-manifest object before member
/// pins take the table: member pins file through the same table, and
/// a full table would otherwise starve the Trusted manifest pins
/// below. The counts are advisory (the pin phase re-reads and gaps
/// authoritatively); the table is per-pass, so the reservation dies
/// with it — no release.
pub(in crate::inspect_system) fn reserve_count_manifest_rows(
    table: &mut HandleTable,
    paths: &[PathBuf],
    budget: &CaptureWorkBudget,
) {
    let mut rows = 0usize;
    for path in paths {
        rows = rows.saturating_add(count_manifest_objects_for_reservation(path, budget));
    }
    table.reserve_rows(rows);
}

/// Validate explicit count inputs while the collection still owns its read
/// allowance. Only an exact provider observed in this scope can contribute;
/// callbacks may live in other validated files. No table-completeness test
/// discards useful entries, and semantic/selection permissions stay elsewhere.
/// `prior_objects`/`prior_bytes` are already-retained capture-level pins
/// (packet 6.13 round-3, finding 3), charged against the shared
/// manifest+pre-arm object/byte budget.
pub(in crate::inspect_system) fn prepare_count_manifests(
    collection: &mut Collection,
    bound: &mut Bound,
    paths: &[PathBuf],
    prior_objects: usize,
    prior_bytes: u64,
    table: &mut HandleTable,
    one_shot: bool,
) {
    for path in paths {
        let accepted = (|| -> Result<Result<Manifest, &str>> {
            collection.budget.spend(1).map_err(anyhow::Error::msg)?;
            let mut manifest = read_count_manifest_file(path, &mut collection.budget)?;
            let units = manifest
                .objects
                .len()
                .saturating_add(manifest.provenance_objects.len())
                .saturating_add(
                    manifest
                        .surfaces
                        .iter()
                        .map(|surface| surface.functions.len())
                        .chain(
                            manifest
                                .selection_evidence
                                .tables
                                .iter()
                                .map(|table| table.functions.len()),
                        )
                        .sum::<usize>(),
                )
                .saturating_add(1);
            collection
                .budget
                .spend(units as u64)
                .map_err(anyhow::Error::msg)?;

            // Proc-root locators must bind to the same collected generation,
            // rather than a PID that happens to exist when its path is opened.
            let pids: BTreeSet<u32> = manifest
                .objects
                .iter()
                .filter_map(|object| {
                    object
                        .path
                        .strip_prefix("/proc/")?
                        .split_once("/root/")?
                        .0
                        .parse()
                        .ok()
                })
                .collect();
            let mut views = Vec::new();
            for pid in pids {
                collection
                    .budget
                    .spend(collection.members.len() as u64 + 1)
                    .map_err(anyhow::Error::msg)?;
                let member = collection
                    .members
                    .iter()
                    .find(|member| member.pid == pid)
                    .context("manifest locator is outside the collected scope")?;
                let generation = member
                    .generation
                    .as_ref()
                    .context("manifest locator generation unavailable")?;
                let view = ProcessView::open_with_budget(member.view, pid, &mut collection.budget)
                    .map_err(anyhow::Error::msg)?;
                ensure!(
                    generation.start_time.is_some()
                        && generation.exe.is_some()
                        && view.start_time() == generation.start_time
                        && read_exe_identity(pid) == generation.exe,
                    "manifest locator generation changed"
                );
                views.push(view);
            }
            // Manifest objects file into the run's table; the strict
            // refusal below turns any deferral into a scope gap (the
            // `count manifest refused` row), never the run's hard
            // error, unchanged. One-shot runs file the one-shot
            // reason: they never retry, so the stop names the
            // terminal wait instead of a next pass.
            let pinning = pin_count_manifest_objects_in_views_with_prior_and_table(
                &manifest,
                &views,
                &mut collection.budget,
                prior_objects,
                prior_bytes,
                &mut *table,
                count_manifest_reason(one_shot),
            )
            .map_err(|error| anyhow::anyhow!("manifest pinning refused: {:?}", error.problems()))?;
            ensure!(
                pinning.stale.is_empty(),
                "manifest object identity is stale"
            );
            // Never-stop partial pinning returns per-object skips; inspect
            // keeps its strict refusal here (no silent loss) until its own
            // partial lane (F-07) relaxes it.
            ensure!(
                pinning.skipped.is_empty(),
                "manifest object unavailable: {}",
                pinning
                    .skipped
                    .first()
                    .map_or("unknown", |skip| skip.reason.as_str())
            );
            manifest = pinning.manifest;
            (collection.scope_gaps).extend(pinning.refused.into_iter().map(PidGap::scope));
            ensure!(
                pinning.pins.check_unchanged() == Ok(true),
                "manifest object identity changed"
            );
            for view in &views {
                collection
                    .budget
                    .spend(collection.members.len() as u64 + 1)
                    .map_err(anyhow::Error::msg)?;
                let generation = collection
                    .members
                    .iter()
                    .find(|member| member.pid == view.pid())
                    .and_then(|member| member.generation.as_ref())
                    .unwrap();
                ensure!(
                    view.still_the_same() && read_exe_identity(view.pid()) == generation.exe,
                    "manifest locator generation changed during validation"
                );
            }
            let own = pinning
                .pins
                .id_for_path(&manifest.module_path)
                .context("manifest provider pin unavailable")?;
            collection
                .budget
                .spend(bound.reconciled.len() as u64 + 1)
                .map_err(anyhow::Error::msg)?;
            let matching: Vec<_> = bound
                .reconciled
                .iter()
                .filter(|(_, _, module)| {
                    bound
                        .aggregate
                        .is_same_file(module.object, &pinning.pins, own)
                })
                .map(|(_, _, module)| &module.scanned)
                .collect();
            if matching.is_empty() {
                // Another file at this path, as another container has it, says
                // nothing about this one. The file the manifest was made from
                // may have been replaced by one with the same bytes while a
                // program still runs the old one.
                let made_from = manifest
                    .objects
                    .iter()
                    .find(|object| object.path == manifest.module_path)
                    .and_then(|object| capture_manifest_object_key(&manifest, object.id));
                #[expect(
                    clippy::disallowed_methods,
                    reason = "a manifest names a file by the numbers that it had when it was written"
                )]
                let still_there = made_from.is_some_and(|(key, _)| {
                    let device = key.device;
                    let pins = &pinning.pins;
                    pins.object_matches_key(own, device.major, device.minor, key.inode)
                });
                let deleted = format!("{} (deleted)", manifest.module_path);
                let mut modules = bound.reconciled.iter();
                let mut gaps = collection.members.iter().flat_map(|member| &member.gaps);
                let replaced = !still_there
                    && (modules.any(|(_, _, module)| module.scanned.path == deleted)
                        || gaps.any(|gap| gap.subject == deleted));
                return Ok(Err(if replaced {
                    COUNT_MANIFEST_DELETED
                } else {
                    COUNT_MANIFEST_UNUSED
                }));
            }
            let gap = match manifest_against_scan(
                &matching,
                Some(true),
                &bound.aggregate,
                &manifest,
                &pinning.pins,
                false,
                &BTreeSet::new(),
            ) {
                Corroboration::Agreed => None,
                Corroboration::Conflict | Corroboration::IdentityMismatch => {
                    Some(COUNT_MANIFEST_DISAGREES)
                }
                Corroboration::Uncorroborated | Corroboration::ScanEmpty => {
                    Some(COUNT_MANIFEST_UNCONFIRMED)
                }
            };
            if let Some(reason) = gap {
                collection.scope_gaps.push(PidGap::scope(Skipped {
                    subject: path.display().to_string(),
                    reason: reason.into(),
                }));
            }
            retarget_to_pins(&mut manifest, &matching, &bound.aggregate, &pinning.pins);
            let clone_units = bound
                .aggregate
                .pinned()
                .map(|pin| pin.path.len().div_ceil(16).saturating_add(8) as u64)
                .sum::<u64>();
            collection
                .budget
                .spend(clone_units)
                .map_err(anyhow::Error::msg)?;
            let mut candidate = bound.aggregate.clone();
            ensure!(
                candidate.absorb(pinning.pins).is_empty(),
                "manifest pin union disagrees with the collection"
            );
            for object in &manifest.objects {
                if let Some((key, path)) = capture_manifest_object_key(&manifest, object.id) {
                    candidate.refile_split_manifest_alias(
                        key,
                        path,
                        &mut collection.budget,
                        &scopekit_identity::file::probe::KernelSelfMappingProbe,
                    );
                }
            }
            collection.budget.spend(1).map_err(anyhow::Error::msg)?;
            bound.aggregate = candidate;
            Ok(Ok(manifest))
        })();
        match accepted {
            Ok(Ok(manifest)) => bound.count_manifests.push(manifest),
            Ok(Err(reason)) => collection.scope_gaps.push(PidGap::scope(Skipped {
                subject: path.display().to_string(),
                reason: reason.into(),
            })),
            Err(error) => collection.scope_gaps.push(PidGap::scope(Skipped {
                subject: path.display().to_string(),
                reason: format!("count manifest refused: {error:#}"),
            })),
        }
    }
}
