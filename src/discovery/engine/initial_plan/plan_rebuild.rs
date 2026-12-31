//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/initial_plan.rs

use super::*;

#[allow(clippy::too_many_arguments)]
pub(in crate::discovery::engine) fn build_current_plan(
    modules: &[ReconciledModule],
    manifests: &[Manifest],
    prearm: &[plan::PrearmPlanPiece],
    pinned: &PinnedObjects,
    counters: &mut DiscoveryCounters,
    known: &KnownModules,
    corroborated: &BTreeSet<PinnedObjectId>,
    identity_mismatches: usize,
    manifest_fallbacks: usize,
    broad_admit: bool,
    admission_scope: plan::AdmissionScope,
    counter_hint: bool,
    detailed_slots: u32,
) -> Result<plan::AttachPlan> {
    // Every plan reference is a capture-local pinned ID. Raw mapping keys remain
    // evidence only and cannot select an attach fd.
    let mut plan = plan::build_from_sources_with_policy(
        modules,
        manifests,
        prearm,
        pinned,
        broad_admit,
        plan::AdmissionPolicy::detailed_sized(detailed_slots),
        admission_scope,
        counter_hint,
    );
    record_object_skips(&mut plan, &counters.object_skips, known);
    for object in corroborated {
        if let Some(summary) = plan
            .modules
            .iter_mut()
            .find(|module| module.object == *object)
        {
            summary.corroborated = true;
            if summary.source == "scan" {
                summary.source = "scan+manifest";
            }
        }
    }
    counters.uncorroborated = uncorroborated_count(&plan, identity_mismatches, manifest_fallbacks);
    // Never-stop: an empty plan with stale inputs is a PARTIAL report with
    // gaps (uncorroborated above, plus object_skips), not an abort. The
    // capture still runs and reports what the scan proved (possibly nothing).
    // A named capture that a capacity refusal left with nothing to attach
    // has nothing to observe (an unpublished closure alone is not one, see
    // `refusal_error`). A shared-scope capture still starts: its refusals are published and
    // printed, and a provider that loads, or is corroborated, later in the
    // capture can still be admitted into the reserve.
    if plan.admission_scope() == plan::AdmissionScope::Named
        && let Some(error) = refusal_error(&plan)
    {
        bail!(error);
    }
    plan::ensure_capacity(&plan).map_err(|error| anyhow!(error))?;
    Ok(plan)
}

#[expect(
    clippy::disallowed_fields,
    reason = "one scan: the rows of a program are found by its own numbers"
)]
pub(in crate::discovery::engine) fn rebuild_discovered(discovered: &mut Engine) -> Result<()> {
    discovered.publish.forget_loader_plan();
    let aggregate_start = crate::attach::monotonic_ns();
    let mut counters = discovered.cgroup.base_counters().clone();
    let mut scan_modules = Vec::new();
    for input in discovered.view_table.scan_inputs().values() {
        counters.scan_unavailable = counters
            .scan_unavailable
            .or(input.counters.scan_unavailable);
        counters.scan_ms = counters.scan_ms.saturating_add(input.counters.scan_ms);
        counters
            .object_skips
            .extend(input.counters.object_skips.clone());
        counters.noise.merge(&input.counters.noise);
        scan_modules.extend(input.modules.clone());
    }
    let (mut pinned, aggregation_skips) = PinnedObjects::aggregate_views(
        discovered
            .view_table
            .scan_inputs()
            .values()
            .map(|input| &input.pins),
    );
    attribution::note_all(&aggregation_skips);
    counters.object_skips.extend(aggregation_skips);
    let (_, overlay_skips) = fold_same_kernel_files(&mut pinned);
    attribution::note_all(&overlay_skips);
    counters.object_skips.extend(overlay_skips);
    let mut accepted = Vec::new();
    let mut accepted_ordinals = Vec::new();
    let mut pending_fallbacks = Vec::new();
    let mut pending_outcomes = Vec::new();
    let mut identity_mismatches = 0usize;
    for (manifest_index, input) in discovered.inputs.manifest_inputs().iter().enumerate() {
        let mut manifest = input.manifest.clone();
        let manifest_pins = &input.pins;
        let mut stale_ids = BTreeSet::new();
        let mut stale_replacements = BTreeSet::new();
        let mut stale_candidates = Vec::new();
        let manifest_number = u32::try_from(manifest_index)
            .map_err(|_| anyhow!("too many --manifest inputs to identify fallback evidence"))?;
        let mut manifest_skipped_without_replacement = false;
        for stale in &input.stale {
            let Some(candidate) =
                scanned_replacement(&manifest, stale, &scan_modules, &pinned, manifest_pins)
            else {
                // Never-stop: a stale object with no scanned replacement
                // becomes a gap, not an abort. Siblings continue.
                let skip = Skipped {
                    subject: stale.path.clone(),
                    reason: format!(
                        "manifest object unavailable: stale manifest object {} ({}) has no scanned replacement",
                        stale.object,
                        stale.reason.label(),
                    ),
                };
                eprintln!(
                    "p11scope: discovery skipped {} - {}",
                    crate::render::escape_controls(&skip.subject),
                    crate::render::escape_controls(&skip.reason)
                );
                attribution::note(&skip);
                counters.object_skips.push(skip);
                stale_ids.insert(stale.object);
                manifest_skipped_without_replacement = true;
                continue;
            };
            if pending_fallbacks.len() >= crate::manifest_input::MAX_OBJECTS {
                bail!(
                    "more than {} stale manifest objects require fallback",
                    crate::manifest_input::MAX_OBJECTS
                );
            }
            stale_ids.insert(stale.object);
            if !stale_replacements.insert(candidate.replacement) {
                bail!(
                    "manifest {} maps more than one stale object to the same scanned replacement",
                    input.path.display()
                );
            }
            stale_candidates.push(candidate.clone());
            pending_fallbacks.push(PendingManifestFallback {
                manifest: manifest_number,
                object: stale.object,
                reason: stale.reason,
                candidate,
            });
            counters.notes.push(format!(
                "ignoring stale object {} from manifest {} ({}) because the memory scan pinned an exact replacement and covered every dropped function claim",
                stale.object,
                input.path.display(),
                stale.reason.label(),
            ));
        }
        let stale_module = manifest
            .objects
            .iter()
            .find(|object| object.path == manifest.module_path)
            .is_some_and(|object| stale_ids.contains(&object.id));
        if stale_module {
            #[expect(
                clippy::disallowed_fields,
                reason = "one scan: the rows of a program are found by its own numbers"
            )]
            let matched: Vec<_> = scan_modules
                .iter()
                .filter(|module| {
                    stale_candidates.iter().any(|candidate| {
                        module.view == candidate.module_view
                            && module.key == candidate.module_key
                            && module.path == candidate.module_path
                    })
                })
                .collect();
            let owners: Vec<_> = matched
                .iter()
                .map(|module| OutcomeOwner::Scan(ScanOutcomeLocator::module(module)))
                .collect();
            if owners.is_empty() {
                // Never-stop: a stale module with no bindable replacement
                // becomes a gap (already recorded when the replacement was
                // missing, or recorded here when reconciliation lost it).
                if !manifest_skipped_without_replacement {
                    let skip = Skipped {
                        subject: input.path.display().to_string(),
                        reason: "manifest object unavailable: stale manifest module has no bindable scanned replacement"
                            .into(),
                    };
                    eprintln!(
                        "p11scope: discovery skipped {} - {}",
                        crate::render::escape_controls(&skip.subject),
                        crate::render::escape_controls(&skip.reason)
                    );
                    attribution::note(&skip);
                    counters.object_skips.push(skip);
                }
                continue;
            }
            pending_outcomes.push(PendingCorroboration {
                owners,
                label: "object_fallback",
            });
            continue;
        }
        if !stale_ids.is_empty()
            && let Err(error) = filter_manifest_fallbacks(&mut manifest, &stale_ids)
        {
            // Never-stop: filtering that would invalidate the manifest
            // (e.g. every object stale without a replacement) skips this
            // manifest with a gap instead of aborting siblings.
            let skip = Skipped {
                subject: input.path.display().to_string(),
                reason: format!("manifest object unavailable: {error}"),
            };
            eprintln!(
                "p11scope: discovery skipped {} - {}",
                crate::render::escape_controls(&skip.subject),
                crate::render::escape_controls(&skip.reason)
            );
            attribution::note(&skip);
            counters.object_skips.push(skip);
            continue;
        }
        let view = scan_view(&manifest, &scan_modules, &pinned, manifest_pins);
        let outcome = manifest_against_scan(
            view.as_ref().map_or(&[], |view| view.modules.as_slice()),
            view.as_ref().map(|view| view.agrees),
            &pinned,
            &manifest,
            manifest_pins,
            counters.scan_unavailable.is_some(),
            &stale_replacements,
        );
        if outcome != Corroboration::IdentityMismatch {
            pending_outcomes.push(pending_corroboration(
                view.as_ref(),
                &manifest,
                manifest_pins,
                corroboration_label(outcome),
            )?);
        }
        match outcome {
            Corroboration::Agreed => {
                retarget_to_pins(
                    &mut manifest,
                    view.as_ref().map_or(&[], |view| view.modules.as_slice()),
                    &pinned,
                    manifest_pins,
                );
                accepted.push(manifest);
                accepted_ordinals.push(manifest_number);
                let absorbed = pinned.absorb(manifest_pins.clone());
                attribution::note_all(&absorbed);
                counters.object_skips.extend(absorbed);
            }
            Corroboration::ScanEmpty => {
                counters.notes.push(format!(
                    "the memory scan decoded no function table in {}; attaching the \
                     offsets manifest {} records, uncorroborated",
                    manifest.module_path,
                    input.path.display(),
                ));
                retarget_to_pins(
                    &mut manifest,
                    view.as_ref().map_or(&[], |view| view.modules.as_slice()),
                    &pinned,
                    manifest_pins,
                );
                accepted.push(manifest);
                accepted_ordinals.push(manifest_number);
                let absorbed = pinned.absorb(manifest_pins.clone());
                attribution::note_all(&absorbed);
                counters.object_skips.extend(absorbed);
            }
            Corroboration::Conflict => {
                counters.conflicts += 1;
                counters.notes.push(format!(
                    "manifest {} and the memory scan decoded different targets in {}; \
                     attaching the union of both",
                    input.path.display(),
                    manifest.module_path
                ));
                retarget_to_pins(
                    &mut manifest,
                    view.as_ref().map_or(&[], |view| view.modules.as_slice()),
                    &pinned,
                    manifest_pins,
                );
                accepted.push(manifest);
                accepted_ordinals.push(manifest_number);
                let absorbed = pinned.absorb(manifest_pins.clone());
                attribution::note_all(&absorbed);
                counters.object_skips.extend(absorbed);
            }
            Corroboration::Uncorroborated => {
                retarget_to_pins(&mut manifest, &[], &pinned, manifest_pins);
                accepted.push(manifest);
                accepted_ordinals.push(manifest_number);
                let absorbed = pinned.absorb(manifest_pins.clone());
                attribution::note_all(&absorbed);
                counters.object_skips.extend(absorbed);
            }
            Corroboration::IdentityMismatch => {
                identity_mismatches += 1;
                counters.notes.push(format!(
                    "ignoring manifest {}: the {} mapped in the target does not hash to \
                     the sha256 it records",
                    input.path.display(),
                    manifest.module_path
                ));
            }
        }
    }

    // Pre-arm pins join the capture set like manifest pins: one pinned
    // object however many of pre-arm/manifest/scan name it, sources
    // gaining the `"prearm"` label on merge.
    if let Some(prearm) = discovered.inputs.prearm_input() {
        let absorbed = pinned.absorb(prearm.pins.clone());
        attribution::note_all(&absorbed);
        counters.object_skips.extend(absorbed);
    }

    // Pre-6.8 overlayfs splits the pre-arm join the same way it splits
    // the manifest join: the scan files the maps/backing key while the
    // pre-arm pin files the opened fd's overlay key, so the absorb keeps two
    // objects for one file and the candidate bails on the same exact
    // provider twice. Re-file every split alias onto its scan pin — proved
    // by the pin-time self-mapping proof the pre-arm pin carries — so plan
    // lowering and every later exact join resolve one provider. Pre-arm
    // first: a manifest alias may share the fd-keyed entry, and moving the
    // pre-arm alias first leaves the manifest alias owning alone for its own
    // re-filing below. Exact captures never move an alias.
    if let Some(prearm) = discovered.inputs.prearm_input() {
        for input in &prearm.inputs {
            pinned.refile_split_prearm_alias(&input.path);
        }
    }
    // Tables read from those files themselves. They come after the manifests
    // were compared with the scan: a file does not confirm what a manifest
    // says of it.
    let from_files = discovered.learn.run_modules().iter();
    scan_modules.extend(
        from_files
            .filter(|module| module.is_read_from_file())
            .filter(|module| pinned.id_for_prearm(module.key, &module.path).is_some())
            .cloned(),
    );
    // Pre-6.8 overlayfs splits the manifest join: the helper recorded the
    // maps/backing key while each manifest pin files the opened fd's overlay
    // key. Re-file every split alias onto its scan pin — proved by the shared
    // self-mapping probe — so plan lowering and every later exact join
    // resolve one provider. Exact captures never consult the probe.
    for manifest in &accepted {
        for object in &manifest.objects {
            let Some((key, path)) = capture_manifest_object_key(manifest, object.id) else {
                continue;
            };
            pinned.refile_split_manifest_alias(
                key,
                path,
                &mut discovered.budget,
                &KernelSelfMappingProbe,
            );
        }
    }
    // Files that were only named, or named and mapped, may be one as well.
    let (_, overlay_skips) = fold_same_kernel_files(&mut pinned);
    attribution::note_all(&overlay_skips);
    counters.object_skips.extend(overlay_skips);
    prefer_tables_of_processes(&mut scan_modules, &pinned);

    discovered.stage_timings.span(
        crate::timing::StageKind::Merge,
        "rebuild_aggregate",
        aggregate_start,
        crate::attach::monotonic_ns(),
    );
    let bind_start = crate::attach::monotonic_ns();
    // Every scope binds strictly: an uncorroborated decode of a
    // table-mimicking provider must prove every entry is a function
    // entry (see `bind_scanned_modules_strict`) instead of planting
    // uprobes at garbage offsets. Target safety is absolute — owned
    // run, pid, system, inventory and frame scopes alike.
    let (mut modules, differed) = bind_scanned_modules_strict(&scan_modules, &mut pinned);
    discovered.stage_timings.span(
        crate::timing::StageKind::Bind,
        "bind_rebuild",
        bind_start,
        crate::attach::monotonic_ns(),
    );
    attribution::note_all(&differed);
    counters.object_skips.extend(differed);
    let proofs_start = crate::attach::monotonic_ns();
    let mut corroborated =
        bind_pending_corroboration(pending_outcomes, &modules, &pinned, &mut counters)?;
    // Pre-arm/scan agreement (R2-D1-1): a pre-armed object the scan also
    // bound is corroborated — two independent sources describing one
    // object — with no manifest needed. Recorded only when no manifest
    // named the object, so outcome labels stay one-per-manifest plus at
    // most one pre-arm agreement (two operator inputs never manufacture
    // independent scan corroboration on their own).
    if let Some(prearm) = discovered.inputs.prearm_input() {
        let manifest_objects: BTreeSet<PinnedObjectId> = accepted
            .iter()
            .filter_map(|manifest| manifest_module_object(manifest, &pinned))
            .collect();
        let scan_objects: BTreeSet<PinnedObjectId> = (modules.iter())
            .filter(|module| !module.scanned.is_read_from_file())
            .map(|module| module.object)
            .collect();
        for input in &prearm.inputs {
            let Some(id) = pinned.id_for_prearm(input.key, &input.path) else {
                continue;
            };
            if scan_objects.contains(&id) && !manifest_objects.contains(&id) {
                corroborated.insert(id);
                counters
                    .corroboration
                    .push((BTreeSet::from([id]), "agreed"));
            }
        }
    }

    let mut replacements = BTreeSet::new();
    #[expect(
        clippy::disallowed_fields,
        reason = "one scan: the rows of a program are found by its own numbers"
    )]
    for pending in pending_fallbacks {
        let Some((replacement, proof)) = bind_fallback_proof(&pending.candidate, &modules) else {
            bail!(
                "manifest {} object {} lost its exact scanned fallback proof during identity reconciliation",
                pending.manifest,
                pending.object
            );
        };
        // The manifest structurally agreed with these scan tables — the proof
        // verified version, name claims, and exact targets — so they inherit
        // the manifest's name authority ("or-manifest" authorization). Without
        // this, the mislabel guard would present the replacement's ordinal
        // labels as `unknown` and the proof could never complete in the plan.
        for module in modules.iter_mut().filter(|module| {
            module.scanned.view == pending.candidate.module_view
                && module.scanned.key == pending.candidate.module_key
                && module.scanned.path == pending.candidate.module_path
        }) {
            for table in module.scanned.tables.iter_mut() {
                if proof
                    .tables
                    .iter()
                    .any(|bound| bound.address == table.address)
                {
                    table.manifest_supported = true;
                }
            }
        }
        if !replacements.insert(replacement) {
            bail!(
                "more than one stale manifest object maps to the same canonical scanned replacement"
            );
        }
        counters.manifest_fallbacks.push(ManifestFallback {
            manifest: pending.manifest,
            object: pending.object,
            reason: pending.reason,
            replacement,
            proof,
        });
    }
    discovered.stage_timings.span(
        crate::timing::StageKind::Merge,
        "rebuild_bind_proofs",
        proofs_start,
        crate::attach::monotonic_ns(),
    );
    let plan_start = crate::attach::monotonic_ns();
    let manifest_fallbacks = counters.manifest_fallbacks.len();
    let broad_admit = discovered.selection.broad_admit();
    let counter_hint = discovered.selection.counter_hint();
    let admission_scope = discovered.admission_scope();
    // Host-sized Detailed ceiling, once per capture: the first rebuild
    // computes it and later rebuilds reuse it, so the plan, the loaded
    // STATS map and the disclosure cannot disagree mid-capture.
    let detailed_slots = discovered.publish.size_slots()?;
    let prearm_pieces = resolve_prearm_pieces(discovered.inputs.prearm_input(), &pinned);
    let mut plan = discovered
        .publish
        .build_current_plan(
            &modules,
            &accepted,
            &prearm_pieces,
            &pinned,
            &mut counters,
            &corroborated,
            identity_mismatches,
            manifest_fallbacks,
            broad_admit,
            admission_scope,
            counter_hint,
            detailed_slots,
        )
        .inspect_err(|_| counters.report_notes())?;
    if !discovered.inputs.module_only().is_empty() {
        // The module-only carve, at the rebuild site that owns the
        // mode: pure-prearm modules do not count as uncorroborated
        // because no scan ran to corroborate them; terminal proof
        // filing restores the share of every module that ends
        // unproven. Every other counted term still counts.
        counters.uncorroborated = super::module_only::uncorroborated_count_module_only(
            &plan,
            identity_mismatches,
            manifest_fallbacks,
        );
    } else {
        // Staged for a `--module` name that a scan matched elsewhere.
        let answered = plan.modules.iter().filter(|module| {
            module.source == "prearm"
                && !module.corroborated
                && discovered.is_matched_module_name(std::path::Path::new(&module.path))
        });
        counters.uncorroborated -= answered.count() as u64;
    }
    let binding_losses = discovered
        .publish
        .number_modules(&mut plan, &modules, &accepted, &pinned)?;
    for loss in &binding_losses {
        let skip = slot_binding_loss_skip(loss);
        attribution::note(&skip);
        if !counters.object_skips.contains(&skip) {
            counters.object_skips.push(skip);
        }
    }
    let allocated = plan.clone();
    let (_, selection_refusals) = lower_manifest_selection_tables(
        &mut plan,
        &allocated,
        &accepted,
        &accepted_ordinals,
        &pinned,
    );
    for reason in selection_refusals {
        counters.object_skips.push(Skipped {
            subject: "offline interface selection".into(),
            reason,
        });
    }
    discovered
        .publish
        .record_skips_into(&mut plan, &counters.object_skips);
    if let Some(fallback) = counters
        .manifest_fallbacks
        .iter()
        .find(|fallback| !fallback_proof_in_plan(&fallback.proof, &plan))
    {
        bail!(
            "manifest {} object {} has no complete scanned fallback proof in the final attach plan",
            fallback.manifest,
            fallback.object
        );
    }
    // Freeze each pre-arm watch's declared endpoint set from the
    // operator-declared keys, and record the build's module set: assembly
    // reads late discovery off it.
    let mut declared = plan::operator_target_keys(&accepted, &prearm_pieces, &pinned);
    // Functions known from the file's own tables are hooked with the others,
    // before the capture starts.
    for module in modules
        .iter()
        .filter(|module| module.scanned.is_read_from_file())
    {
        let Some(keys) = declared.get_mut(&module.object) else {
            continue;
        };
        // Also those of a table that a process showed: the plan has them from
        // there.
        let file = pinned.kernel_file(module.object);
        #[expect(
            clippy::disallowed_fields,
            reason = "one scan: the rows of a program are found by its own numbers"
        )]
        let tables =
            (discovered.learn).tables_read_from_file(&discovered.inputs, module.scanned.key, file);
        for entry in tables.flat_map(|table| &table.entries) {
            let key = plan::AttachKey {
                object: module.object,
                file_offset: entry.file_offset,
            };
            if plan
                .slots
                .iter()
                .any(|slot| plan::AttachKey::of(slot) == key)
            {
                keys.insert(key);
            }
        }
    }
    discovered.prearm_watch.restart();
    discovered
        .prearm_watch
        .create_watches(&plan.modules, &declared, &pinned);
    discovered
        .prearm_watch
        .record_initial_modules(plan.modules.iter().map(|module| (module.id, module.object)));
    discovered.prearm_watch.record_mapped_at_start(
        modules
            .iter()
            .filter(|module| !module.scanned.is_read_from_file())
            .map(|module| module.object),
    );
    discovered.stage_timings.span(
        crate::timing::StageKind::Plan,
        "build_initial_plan",
        plan_start,
        crate::attach::monotonic_ns(),
    );
    let evidence_start = crate::attach::monotonic_ns();
    // The initial build predates any learning: no module carries a note.
    let (discovery, pin_gaps) = discovery_evidence(
        &plan,
        &pinned,
        &counters,
        discovered.prearm_watch.watches(),
        &BTreeMap::new(),
    );
    discovered.publish.file_pin_gaps(&plan, pin_gaps);
    discovered.stage_timings.span(
        crate::timing::StageKind::Projection,
        "build_initial_evidence",
        evidence_start,
        crate::attach::monotonic_ns(),
    );
    discovered
        .inputs
        .accept_manifests(accepted, accepted_ordinals);
    discovered.publish.install_initial(
        plan,
        pinned,
        modules,
        discovery,
        counters,
        identity_mismatches,
    );
    Ok(())
}

pub(in crate::discovery::engine) fn manifest_acquisition_label(
    acquisition: &Acquisition,
) -> String {
    match acquisition {
        Acquisition::Ok => "ok".into(),
        Acquisition::Absent => "absent".into(),
        Acquisition::Empty => "empty".into(),
        Acquisition::Error { detail } => format!("error: {detail}"),
    }
}
