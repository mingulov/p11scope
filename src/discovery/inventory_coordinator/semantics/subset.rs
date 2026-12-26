//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator/semantics.rs

use super::*;
use crate::discovery::identity::{DisplacedPins, PinnedContentKey};

/// The modules of one scan and the pins of their files.
pub(crate) type ScanSources = (Vec<ReconciledModule>, PinnedObjects);

/// Move-only. A plan or arbitrary Slot cannot construct this envelope.
pub(crate) struct AttestedSubset {
    pub(super) plan: plan::AttachPlan,
    pub(super) pins: PinnedObjects,
    pub(super) required: BTreeMap<PinnedObjectId, BTreeSet<u32>>,
}

impl std::fmt::Debug for AttestedSubset {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AttestedSubset(<retained>)")
    }
}

impl AttestedSubset {
    pub(crate) fn plan(&self) -> &plan::AttachPlan {
        &self.plan
    }
    pub(crate) fn pins(&self) -> &PinnedObjects {
        &self.pins
    }
    pub(crate) fn required(&self) -> &BTreeMap<PinnedObjectId, BTreeSet<u32>> {
        &self.required
    }

    /// Split off every pin the subset's plan and required providers do
    /// not use. The admitted scan mint carries only its admitted
    /// providers' objects, so a provider it did not admit (a short-lived
    /// copy that is deleted moments later) can never fail the start's
    /// pinned-object check. One indexed pass, linear in the pins (the
    /// mint itself already copies every one of them); the split-off
    /// entries own opened files and go back to the caller, which hands
    /// them to the pass reclaim so no close runs on the main loop.
    fn retain_plan_pins(&mut self) -> DisplacedPins {
        let keep: BTreeSet<PinnedObjectId> = self
            .plan
            .slots
            .iter()
            .map(|slot| slot.object)
            .chain(self.required.keys().copied())
            .collect();
        self.pins.retain_only(&keep)
    }

    /// Two mints must retain the same authorized closure and original opened
    /// files. Equal paths, object IDs or digests cannot replace that custody.
    pub(crate) fn same_retained_envelope(&self, other: &Self) -> bool {
        if self.plan != other.plan
            || self.required != other.required
            || self.required.is_empty()
            || self.plan.slots.is_empty()
            || self.pins.check_unchanged() != Ok(true)
            || other.pins.check_unchanged() != Ok(true)
        {
            return false;
        }
        self.plan.slots.iter().all(|slot| {
            let Some((ours, theirs)) = self
                .pins
                .file_for(slot.object)
                .zip(other.pins.file_for(slot.object))
            else {
                return false;
            };
            if !Arc::ptr_eq(&ours, &theirs) {
                return false;
            }
            self.pins
                .summary(slot.object)
                .zip(other.pins.summary(slot.object))
                .is_some_and(|(ours, theirs)| {
                    !ours.sha256.is_empty()
                        && ours.key == theirs.key
                        && ours.sha256 == theirs.sha256
                        && ours.build_id == theirs.build_id
                })
        })
    }

    /// The watched endpoint must be this attested provider's physical
    /// file, with its retained whole-file digest. Paths and matching
    /// content in another inode cannot supply this association.
    ///
    /// The key-and-digest match below is a selector: the maps key is not
    /// unique, so a colliding file can pass it. Binding authority is the
    /// H0 receipt, which keeps only ranges whose `map_files` identity
    /// matches the observer's own self-mapping of the held fd.
    pub(crate) fn proves_provider_module(
        &self,
        object: PinnedObjectId,
        module: &ModuleKey,
    ) -> bool {
        let ModuleKey::Physical {
            dev_major,
            dev_minor,
            ino,
            sha256: Some(sha256),
        } = module
        else {
            return false;
        };
        if !self.required.contains_key(&object) || sha256.is_empty() {
            return false;
        }
        let Some(pin) = self.pins.summary(object) else {
            return false;
        };
        if pin.sha256 != sha256 {
            return false;
        }
        // A pre-6.8 overlay split also proves through the entry-carried
        // maps rendering; see `PinnedObjects::object_matches_key`.
        self.pins
            .object_matches_key(object, *dev_major, *dev_minor, *ino)
    }

    /// Tests-only envelope: conversion tests script descriptor shapes
    /// (unauthorized, ambiguous, count-only) that `prepare` never admits,
    /// to pin the defense-in-depth refusals above the proven Slot paths.
    /// Production construction stays move-only.
    #[cfg(test)]
    pub(crate) fn scripted(
        plan: plan::AttachPlan,
        pins: PinnedObjects,
        required: BTreeMap<PinnedObjectId, BTreeSet<u32>>,
    ) -> Self {
        Self {
            plan,
            pins,
            required,
        }
    }
}

/// Find the retained provider object a live module key names, over the
/// merged post-acceptance pins (the same id space the subset carries:
/// matching pre-merge input pins would name the wrong objects).
/// Mirrors [`AttestedSubset::proves_provider_module`]: physical device
/// identity plus the retained whole-file digest. Paths and matching
/// content in another inode cannot supply this association.
pub(super) fn provider_object_for_key(
    pins: &PinnedObjects,
    module: &ModuleKey,
) -> Option<PinnedObjectId> {
    let ModuleKey::Physical {
        dev_major,
        dev_minor,
        ino,
        sha256: Some(sha256),
    } = module
    else {
        return None;
    };
    if sha256.is_empty() {
        return None;
    }
    pins.pinned()
        .find(|pin| {
            pin.sha256 == sha256 && pins.object_matches_key(pin.id, *dev_major, *dev_minor, *ino)
        })
        .map(|pin| pin.id)
}

/// Joint-label pre-filter: whether a module key names this retained
/// provider object. The third mirror of
/// [`AttestedSubset::proves_provider_module`]: the SAME physical-key join
/// through the single [`PinnedObjects::object_matches_key`] predicate —
/// including the entry-carried maps rendering on a pre-6.8 overlay split —
/// so a split-proved binding labels identically at admission, labeling,
/// and selection. Key-only: a positive here still requires the full proof.
pub(crate) fn module_key_names_object(
    pins: &PinnedObjects,
    object: PinnedObjectId,
    key: &ModuleKey,
) -> bool {
    let ModuleKey::Physical {
        dev_major,
        dev_minor,
        ino,
        ..
    } = key
    else {
        return false;
    };
    pins.object_matches_key(object, *dev_major, *dev_minor, *ino)
}

pub(crate) struct SubsetPreparation {
    pub(crate) subset: Option<AttestedSubset>,
    pub(crate) refusals: Vec<SemanticRefusal>,
}

impl SubsetPreparation {
    /// Splits off the pins the plan does not use. They own opened files: hand
    /// them to the pass reclaim.
    pub(super) fn with_plan_pins_only(mut self) -> (Self, Option<DisplacedPins>) {
        let displaced = self.subset.as_mut().map(AttestedSubset::retain_plan_pins);
        (self, displaced)
    }
}

/// Operator paths are input requests, not attestation receipts. Only this
/// owner may read them and prepare authority against retained Inventory facts.
pub(crate) struct SemanticInputs {
    pub(super) paths: Vec<PathBuf>,
    pub(super) retained: Option<RetainedInputs>,
    /// Already-retained `--prearm-module` pin usage (packet 6.13 round-3,
    /// finding 3), charged against the shared manifest+pre-arm budget when
    /// these manifests pin. Set by the coordinator before first use.
    pub(super) prearm_prior: (usize, u64),
    /// The trusted reservation rows counted when the manifests were set,
    /// released after the memoized load files.
    reserved_rows: usize,
}

pub(super) struct RetainedInputs {
    pub(super) inputs: Vec<ManifestInput>,
    pub(super) refusals: Vec<SemanticRefusal>,
    pub(super) requested: bool,
    /// See [`SemanticInputs::leave_changed_out`].
    left_out: BTreeMap<PinnedContentKey, String>,
}

impl RetainedInputs {
    /// Whether any file of this manifest was left out.
    fn leaves_out(&self, input: &ManifestInput) -> bool {
        input
            .pins
            .pinned()
            .filter_map(|pin| input.pins.content_key(pin.id))
            .any(|key| self.left_out.contains_key(&key))
    }
}

impl SemanticInputs {
    pub(crate) fn new(paths: Vec<PathBuf>) -> Self {
        Self {
            paths,
            retained: None,
            prearm_prior: (0, 0),
            reserved_rows: 0,
        }
    }

    /// The files the manifests pin, once they are loaded. The semantic
    /// capture watches them, so whoever scans must know them by the
    /// identity already proven instead of mapping them again.
    pub(in crate::discovery::engine::inventory_coordinator) fn watched_targets(
        &self,
    ) -> Vec<crate::discovery::identity::RetainedInventoryTarget> {
        self.retained
            .iter()
            .flat_map(|retained| &retained.inputs)
            .flat_map(|input| {
                input
                    .pins
                    .pinned()
                    .filter_map(|pinned| input.pins.retain_inventory_target(pinned.id).ok())
            })
            .collect()
    }

    /// Records the trusted reservation the coordinator counted when the
    /// manifests were set, for release after the memoized load.
    pub(crate) fn set_reserved_rows(&mut self, rows: usize) {
        self.reserved_rows = rows;
    }

    /// Takes the recorded reservation (for a setter replacing unloaded
    /// inputs: their share returns to the pool unfiled).
    pub(crate) fn take_reserved_rows(&mut self) -> usize {
        std::mem::take(&mut self.reserved_rows)
    }

    /// Records the run-retained pre-arm pin usage the manifest side must
    /// charge (packet 6.13 round-3, finding 3). The coordinator calls this
    /// from `set_prearm_pinning`, before any preparation memoizes.
    pub(crate) fn set_prearm_prior(&mut self, objects: usize, bytes: u64) {
        self.prearm_prior = (objects, bytes);
    }

    #[cfg(test)]
    pub(crate) fn prearm_prior(&self) -> (usize, u64) {
        self.prearm_prior
    }

    pub(crate) fn prepare(&mut self, engine: &mut Engine) -> SubsetPreparation {
        let retained = self.retained_or_load(engine);
        prepare_retained_subset(engine, retained)
    }

    /// [`Self::prepare`] for a lane start: it keeps only the pins its plan
    /// uses, like [`Self::prepare_scan_start`].
    pub(crate) fn prepare_start(
        &mut self,
        engine: &mut Engine,
    ) -> (SubsetPreparation, Option<DisplacedPins>) {
        self.prepare(engine).with_plan_pins_only()
    }

    /// Decides, for a lane start that was refused, which providers it goes on
    /// without: those whose file is not the proven one (any more). They stay
    /// out of every further mint until [`Self::take_left_out`]. Nobody else
    /// makes this decision, so the two mints of one start agree on it.
    ///
    /// `scanned` are the sources of a scan mint and the providers it is
    /// restricted to; without it the manifests are judged. Returns those that
    /// were in before. One start mints from sources that do not change, so
    /// there is something to return only as often as there are providers in
    /// them, however fast files come and go meanwhile.
    pub(crate) fn leave_changed_out(
        &mut self,
        scanned: Option<(&ScanSources, Option<&BTreeSet<PinnedContentKey>>)>,
    ) -> BTreeSet<PinnedContentKey> {
        // Not loaded: nothing was minted yet.
        let Some(retained) = self.retained.as_mut() else {
            return BTreeSet::new();
        };
        let mut changed = Vec::new();
        if let Some(((modules, pins), admitted)) = scanned {
            let judged = modules.iter().map(|module| module.object).filter(|id| {
                pins.content_key(*id).is_some_and(|key| {
                    !retained.left_out.contains_key(&key)
                        && admitted.is_none_or(|admitted| admitted.contains(&key))
                })
            });
            for id in pins.unproven_in_time(judged) {
                if let Some((key, file)) = pins.content_key(id).zip(pins.summary(id)) {
                    changed.push((key, file.path.to_string()));
                }
            }
        } else {
            for input in &retained.inputs {
                if retained.leaves_out(input) {
                    continue;
                }
                let ids = input.pins.pinned().map(|pin| pin.id);
                for id in input.pins.unproven_in_time(ids) {
                    if let Some(key) = input.pins.content_key(id) {
                        changed.push((key, input.manifest.module_path.clone()));
                    }
                }
            }
        }
        let keys = changed.iter().map(|(key, _)| key.clone()).collect();
        retained.left_out.extend(changed);
        keys
    }

    /// Ends the start [`Self::leave_changed_out`] decided for: the next one
    /// judges every provider anew. Returns the providers left out, by path.
    pub(crate) fn take_left_out(&mut self) -> BTreeSet<String> {
        self.retained
            .as_mut()
            .map(|retained| std::mem::take(&mut retained.left_out))
            .unwrap_or_default()
            .into_values()
            .collect()
    }

    /// The no-manifest scan mint (DEMO-4): seed the accepted set
    /// from the engine's scan-discovered providers and build the
    /// subset with scan authorization. Only meaningful when no
    /// manifest was requested; the driver owns that gate.
    /// `scan_sources` carries the latest catalog lowering's
    /// reconciled modules and aggregate pins (the current scanned
    /// tables in a live capture); without them the mint falls back
    /// to the engine's own scan snapshot.
    pub(crate) fn prepare_scan(
        &mut self,
        engine: &mut Engine,
        scan_sources: Option<ScanSources>,
    ) -> SubsetPreparation {
        let retained = self.retained_or_load(engine);
        build_subset_from_accepted(
            engine,
            accept_retained_inputs(engine, retained, true, scan_sources),
            None,
            true,
        )
    }

    /// The unrestricted no-manifest scan mint a lane start attaches:
    /// [`Self::prepare_scan`] over every complete provider, keeping only
    /// the pins its plan and required providers use (as
    /// [`Self::prepare_scan_admitting`] does). A scan-pinned object the
    /// start never attaches (an incomplete provider copy deleted moments
    /// later) can then never fail the start's pinned-object check. The
    /// settle peek keeps the full [`Self::prepare_scan`] mint. The
    /// split-off pins come back beside the preparation: hand them to
    /// the pass reclaim.
    pub(crate) fn prepare_scan_start(
        &mut self,
        engine: &mut Engine,
        scan_sources: Option<ScanSources>,
    ) -> (SubsetPreparation, Option<DisplacedPins>) {
        self.prepare_scan_over(engine, scan_sources, None)
    }

    /// The no-manifest scan mint restricted to `admitted` providers
    /// (pin plus whole-file digest), owner 2026-12-05 interim before
    /// per-provider admission: the providers that stayed through the
    /// scan seal's settle window. Claims and completeness are judged
    /// over the full current scan set exactly as in [`Self::prepare_scan`]
    /// (the restriction partitions the full closure, never re-plans
    /// it); the subset then keeps only its own providers' pins, so a
    /// provider outside the admission is neither planned nor pinned.
    /// An empty intersection mints nothing (a quiet retry). The
    /// split-off pins come back beside the preparation: hand them to
    /// the pass reclaim.
    pub(crate) fn prepare_scan_admitting(
        &mut self,
        engine: &mut Engine,
        scan_sources: Option<ScanSources>,
        admitted: &BTreeSet<PinnedContentKey>,
    ) -> (SubsetPreparation, Option<DisplacedPins>) {
        self.prepare_scan_over(engine, scan_sources, Some(admitted))
    }

    fn prepare_scan_over(
        &mut self,
        engine: &mut Engine,
        scan_sources: Option<ScanSources>,
        admitted: Option<&BTreeSet<PinnedContentKey>>,
    ) -> (SubsetPreparation, Option<DisplacedPins>) {
        let retained = self.retained_or_load(engine);
        let accepted = accept_retained_inputs(engine, retained, true, scan_sources);
        let only: Option<BTreeSet<PinnedObjectId>> = (admitted.is_some()
            || !retained.left_out.is_empty())
        .then(|| {
            let may_mint = |object: &PinnedObjectId| {
                let key = accepted.pins.content_key(*object);
                admitted.is_none_or(|admitted| key.as_ref().is_some_and(|it| admitted.contains(it)))
                    && key.is_none_or(|it| !retained.left_out.contains_key(&it))
            };
            accepted.accepted.iter().copied().filter(may_mint).collect()
        });
        build_subset_from_accepted(engine, accepted, only.as_ref(), true).with_plan_pins_only()
    }

    /// The memoized retained inputs, loaded once from the operator
    /// paths. Shared by the full mint and the selected restriction so
    /// both read the same retained files.
    pub(super) fn retained_or_load(&mut self, engine: &mut Engine) -> &RetainedInputs {
        if self.retained.is_none() {
            let (prior_objects, prior_bytes) = self.prearm_prior;
            let mut inputs = Vec::new();
            let mut refusals = Vec::new();
            let mut budget = CaptureWorkBudget::default();
            for path in &self.paths {
                let accepted = (|| -> Result<(ManifestInput, bool)> {
                    let manifest = read_manifest_file(path)?;
                    let pinning = engine
                        .pin_retained_manifest(&manifest, &mut budget, prior_objects, prior_bytes)
                        .map_err(|_| anyhow!("manifest pinning refused"))?;
                    let skipped = !pinning.skipped.is_empty();
                    Ok((
                        ManifestInput {
                            path: path.clone(),
                            manifest,
                            pins: pinning.pins,
                            stale: pinning.stale,
                        },
                        skipped,
                    ))
                })();
                match accepted {
                    // Never-stop: per-object skips keep the good pins and
                    // record one manifest-input refusal for the bad objects.
                    // Trusted deferrals land here as skips too (their
                    // per-object rows drop with the pinning; only the
                    // generic refusal records the loss); no `Deferred` is
                    // ever stored, never retried.
                    Ok((input, true)) => {
                        inputs.push(input);
                        refusals.push(SemanticRefusal::ManifestInput);
                    }
                    Ok((input, false)) => inputs.push(input),
                    Err(_) => refusals.push(SemanticRefusal::ManifestInput),
                }
            }
            let requested = !self.paths.is_empty();
            self.retained = Some(RetainedInputs {
                inputs,
                refusals,
                requested,
                left_out: BTreeMap::new(),
            });
            // The memoized load filed: return its reservation share to
            // scan admission.
            let reserved = std::mem::take(&mut self.reserved_rows);
            engine.release_trusted_rows(reserved);
        }
        self.retained.as_ref().expect("memoized just above")
    }
}

/// Read explicit inputs against the Inventory owner's retained sources. The
/// physical plan and its source ownership are never rebuilt or modified.
#[cfg(test)]
pub(crate) fn prepare_attested_subset(engine: &mut Engine, paths: &[PathBuf]) -> SubsetPreparation {
    SemanticInputs::new(paths.to_vec()).prepare(engine)
}

fn prepare_retained_subset(engine: &Engine, inputs: &RetainedInputs) -> SubsetPreparation {
    build_subset_from_accepted(
        engine,
        accept_retained_inputs(engine, inputs, false, None),
        None,
        false,
    )
}

/// Test seam for the no-manifest scan mint, mirroring
/// [`prepare_attested_subset`] with no operator inputs.
#[cfg(test)]
pub(crate) fn prepare_scan_attested_subset(engine: &mut Engine) -> SubsetPreparation {
    SemanticInputs::new(Vec::new()).prepare_scan(engine, None)
}

/// Manifests accepted against the retained scan, before claims: the
/// merged pin union (the id space the subset carries), the attested
/// manifests, the accepted provider objects and the refusals so far.
pub(super) struct AcceptedRetainedInputs {
    pub(super) pins: PinnedObjects,
    pub(super) manifests: Vec<Manifest>,
    accepted: BTreeSet<PinnedObjectId>,
    pub(super) refusals: Vec<SemanticRefusal>,
    pub(super) requested: bool,
    /// DEMO-4 scan mint only: modules reconciled from the current
    /// per-view scan inputs, replacing the creation-time
    /// `engine.modules` snapshot (empty in live `--system`
    /// captures) as the subset's source set.
    scan_modules: Option<Vec<ReconciledModule>>,
}

/// Whether two views' table lists disagree for the sole-table gate: same
/// count but different tables (file offset, version, entries or NULL holes).
/// Runtime addresses differ across views by ASLR, walks differ by decode
/// completeness (a partial walk must not poison a full one), and live,
/// manifest, extension and unpinned marks are monotonic observations — none
/// of those refute "exactly one table", so none participate here.
fn scanned_tables_disagree(a: &[ScannedTable], b: &[ScannedTable]) -> bool {
    if a.len() != b.len() {
        return true;
    }
    a.iter().zip(b.iter()).any(|(x, y)| {
        x.file_offset != y.file_offset
            || x.version != y.version
            || x.entries != y.entries
            || x.null_entries != y.null_entries
    })
}

pub(super) fn accept_retained_inputs(
    engine: &Engine,
    inputs: &RetainedInputs,
    seed_scan: bool,
    scan_sources: Option<ScanSources>,
) -> AcceptedRetainedInputs {
    // This Inventory owner does not admit live Detailed selection claims.
    // Enabling that Engine path also requires incorporating its retained
    // claims/table latches here before preparing fresh semantic authority.
    let mut pins = engine.publish.pinned().clone();
    let mut manifests = engine.inputs.manifests().to_vec();
    let mut providers = Vec::new();
    let mut refusals = inputs.refusals.clone();
    let scanned: Vec<_> = engine
        .publish
        .modules()
        .iter()
        .map(|module| module.scanned.clone())
        .collect();
    for input in &inputs.inputs {
        let outcome = (|| -> Result<_> {
            let mut manifest = input.manifest.clone();
            if !manifest.getters.is_empty() {
                bail!(crate::inspect_system::INVENTORY_GETTER_REFUSAL);
            }
            let manifest_pins = &input.pins;
            // Scan fallback preserves counts but cannot attest a stale object.
            if !input.stale.is_empty()
                || inputs.leaves_out(input)
                || manifest_pins.check_unchanged_in_time() != Ok(true)
            {
                bail!("manifest retained object unavailable");
            }
            let view = scan_view(&manifest, &scanned, &pins, manifest_pins);
            let scan_targets = view
                .as_ref()
                .and_then(|view| scanned_targets_without(&view.modules, &pins, &BTreeSet::new()));
            let own_targets = manifest_targets(&manifest, manifest_pins)
                .context("manifest targets unavailable")?;
            let outcome = corroborate(
                engine.publish.scan_counters().scan_unavailable.is_some(),
                view.as_ref().map(|view| view.agrees),
                scan_targets.as_ref().is_some_and(|targets| {
                    pins.exactly_same_targets(targets, manifest_pins, &own_targets)
                }),
                view.as_ref().is_some_and(|view| {
                    view.modules
                        .iter()
                        .all(|module| module.tables.iter().all(|table| table.entries.is_empty()))
                }),
            );
            if outcome == Corroboration::IdentityMismatch {
                bail!("manifest identity disagrees with retained scan");
            }
            retarget_to_pins(
                &mut manifest,
                view.as_ref().map_or(&[], |view| view.modules.as_slice()),
                &pins,
                manifest_pins,
            );
            let mut candidate = pins.clone();
            if !candidate.absorb(manifest_pins.clone()).is_empty() {
                bail!("manifest pin union unavailable");
            }
            // The union can know a file of this manifest by an older opening.
            // A changed file of anybody else says nothing about this one.
            let own = manifest_pins
                .pinned()
                .filter_map(|pin| candidate.id_for_path(pin.path));
            if !candidate.unproven_in_time(own).is_empty() {
                bail!("manifest retained object unavailable");
            }
            candidate
                .id_for_path(&manifest.module_path)
                .context("manifest provider unavailable")?;
            Ok((manifest, candidate))
        })();
        match outcome {
            Ok((manifest, candidate)) => {
                pins = candidate;
                providers.push(manifest.module_path.clone());
                manifests.push(manifest);
            }
            Err(_) => refusals.push(SemanticRefusal::ManifestInput),
        }
    }
    // Two manifests may name one file.
    // The pass says so when the kernel does not answer.
    crate::discovery::identity::fold_named(&mut pins, engine.inputs.may_ask_kernel());
    let mut accepted: BTreeSet<_> = providers
        .iter()
        .filter_map(|path| pins.id_for_path(path))
        .collect();
    // DEMO-4 scan seed: with no manifest requested, every provider
    // in the *current* scan inputs is a candidate; completeness in
    // `build_subset_from_accepted` still decides which ones mint.
    // The creation-time `engine.modules` snapshot is empty in live
    // `--system` captures, so the modules and their pins come from
    // the engine's current scan snapshot (falling back to the
    // snapshot modules already retained when no scan input exists,
    // as in unit fixtures).
    let mut scan_modules = None;
    if seed_scan && !inputs.requested {
        // Current scanned tables come from the latest catalog
        // lowering when the coordinator stashed them (live
        // captures); otherwise fall back to the engine's own scan
        // snapshot and creation-time modules.
        // A stashed scan is the current scan even when it found no
        // provider: only a missing stash falls back to the snapshot.
        let (modules, scan_pins, stashed) = match scan_sources {
            Some((modules, pins)) => (modules, pins, true),
            None => {
                let (modules, pins) = engine.scan_reconciled_snapshot();
                (modules, pins, false)
            }
        };
        if modules.is_empty() {
            // An empty stashed scan seeds nothing: it mints no provider.
            if !stashed {
                for module in engine.publish.modules() {
                    if pins.file_for(module.object).is_some() {
                        accepted.insert(module.object);
                    }
                }
            }
        } else {
            // One entry per provider object: a multi-process
            // browser maps one provider in several views, and the
            // completeness claim is per object — a partial walk in
            // one view must not poison a full walk of the same
            // tables in another. Keep a complete entry when one
            // exists (all tables full, no affecting unpinned
            // entries, matching the claims' completeness rule).
            let entry_complete = |module: &ReconciledModule| {
                module.scanned.tables.iter().all(|table| {
                    table.walk == "full"
                        && !table.unpinned.iter().any(|entry| {
                            crate::kinds::descriptor(&entry.subject).is_none_or(|descriptor| {
                                descriptor != p11scope_ebpf_common::SlotSemantics::COUNT_ONLY
                            })
                        })
                })
            };
            let mut by_object: std::collections::BTreeMap<_, ReconciledModule> =
                std::collections::BTreeMap::new();
            // Sticky per-object disagreement: once two views of an
            // object disagree (count or content), no later agreeing
            // view may OR the finished flag back.
            let mut disagreed: BTreeSet<PinnedObjectId> = BTreeSet::new();
            for module in modules {
                match by_object.entry(module.object) {
                    std::collections::btree_map::Entry::Vacant(slot) => {
                        slot.insert(module);
                    }
                    std::collections::btree_map::Entry::Occupied(mut slot) => {
                        let kept_tables = slot.get().scanned.tables.len();
                        let incoming_tables = module.scanned.tables.len();
                        if incoming_tables != kept_tables {
                            // Views disagree on table count: keep the maximum
                            // (fail closed for the sole-table gate, which
                            // needs exactly one), and clear the finished
                            // flag so the sole leg refuses even for 0-vs-1.
                            disagreed.insert(module.object);
                            if incoming_tables > kept_tables {
                                let mut kept = module;
                                kept.scanned.tables_scan_finished = false;
                                slot.insert(kept);
                            } else {
                                slot.get_mut().scanned.tables_scan_finished = false;
                            }
                        } else if scanned_tables_disagree(
                            &slot.get().scanned.tables,
                            &module.scanned.tables,
                        ) {
                            // Same count, different tables: keep the
                            // complete entry as before, but clear finished
                            // so the sole leg refuses the disagreement.
                            disagreed.insert(module.object);
                            if !entry_complete(slot.get()) && entry_complete(&module) {
                                let mut kept = module;
                                kept.scanned.tables_scan_finished = false;
                                slot.insert(kept);
                            } else {
                                slot.get_mut().scanned.tables_scan_finished = false;
                            }
                        } else {
                            // Agreeing views: keep the complete entry as
                            // before; finished when either view finished (a
                            // finished view proves exactly-one, and agreeing
                            // unfinished views do not refute it). The
                            // post-loop clear below keeps disagreement
                            // sticky against this OR.
                            let finished = slot.get().scanned.tables_scan_finished
                                || module.scanned.tables_scan_finished;
                            if !entry_complete(slot.get()) && entry_complete(&module) {
                                let mut kept = module;
                                kept.scanned.tables_scan_finished = finished;
                                slot.insert(kept);
                            } else {
                                slot.get_mut().scanned.tables_scan_finished = finished;
                            }
                        }
                    }
                }
            }
            for (object, module) in by_object.iter_mut() {
                if disagreed.contains(object) {
                    module.scanned.tables_scan_finished = false;
                }
            }
            let modules: Vec<_> = by_object.into_values().collect();
            for module in &modules {
                accepted.insert(module.object);
            }
            pins = scan_pins;
            scan_modules = Some(modules);
        }
    }
    AcceptedRetainedInputs {
        pins,
        manifests,
        accepted,
        refusals,
        requested: inputs.requested,
        scan_modules,
    }
}

/// Build the attested subset over accepted manifests: claims, the
/// rival-aware plan and the complete-provider selection, optionally
/// intersected with one clicked provider. `None` restriction is the
/// full mint, unchanged; `Some` restriction covers exactly the named
/// providers with identical claims, degraded handling and descriptor
/// decisions — a partition of the full closure, never a narrower
/// re-plan that could ignore rival claims.
pub(super) fn build_subset_from_accepted(
    engine: &Engine,
    accepted: AcceptedRetainedInputs,
    restrict: Option<&BTreeSet<PinnedObjectId>>,
    scan_authorized: bool,
) -> SubsetPreparation {
    let AcceptedRetainedInputs {
        pins,
        manifests,
        accepted,
        mut refusals,
        requested,
        scan_modules,
    } = accepted;
    // The scan mint builds over the current scan-input modules
    // when it seeded them; every other mint keeps the retained
    // creation-time snapshot.
    let source_modules: &[ReconciledModule] = match &scan_modules {
        Some(modules) => modules,
        None => engine.publish.modules(),
    };
    if accepted.is_empty() {
        // The scan mint retries per discovery pass: no provider
        // discovered yet is quiet, never a per-pass refusal.
        if !requested && !scan_authorized {
            refusals.push(SemanticRefusal::Unattested);
        }
        return SubsetPreparation {
            subset: None,
            refusals,
        };
    }
    let (claims, plan) = if scan_authorized {
        // Claims stay over the full source set: rival and
        // degraded keys from providers that can never mint still
        // degrade shared keys below. The subset *plan*, though,
        // is built only over providers the claims do not mark
        // incomplete. The Detailed slot space is small (512) and
        // admission is first-come whole-module, so a huge
        // never-mintable provider (the system p11-kit proxy:
        // ~410 capped endpoints, `known_prefix` walk) would
        // otherwise consume the budget ahead of a complete
        // provider and refuse it whole (fedora ff-late-2). An
        // incomplete provider keeps its counted refusal: it has
        // no plan module, exactly as when the budget refused it.
        let claims =
            plan::semantic_source_claims_scan_authorized(source_modules, &manifests, &pins);
        // A cross-object provider (required keys in another
        // object, the p11-kit trust shape) can never mint either
        // (refused below): keep it out of the plan too, so a huge
        // one cannot starve a complete provider of slots.
        let mintable: Vec<ReconciledModule> = source_modules
            .iter()
            .filter(|module| {
                !claims.incomplete.contains(&module.object)
                    && claims.providers.get(&module.object).is_none_or(|required| {
                        required.iter().all(|key| key.object == module.object)
                    })
            })
            .cloned()
            .collect();
        let plan = plan::build_from_sources_scan_authorized(&mintable, &manifests, &pins);
        (claims, plan)
    } else {
        (
            plan::semantic_source_claims(engine.publish.modules(), &manifests, &pins),
            plan::build_from_sources_for_policy_scoped(
                engine.publish.modules(),
                &manifests,
                &pins,
                plan::AdmissionPolicy::detailed(),
                plan::AdmissionScope::Named,
            ),
        )
    };
    let mut selected = BTreeSet::new();
    for provider in accepted {
        let complete = claims
            .providers
            .get(&provider)
            .zip(plan.modules.iter().find(|module| module.object == provider))
            .is_some_and(|(required, module)| {
                !claims.incomplete.contains(&provider)
                    // Scan mint only: a provider whose required
                    // keys live in another object (the p11-kit
                    // trust shim, whose table entries are
                    // implemented inside libp11-kit) can never
                    // pass the attested seal's per-provider
                    // instance check, and seeded here it would
                    // refuse the whole subset. Count it
                    // incomplete; manifest mints keep their
                    // operator-chosen semantics.
                    && (!scan_authorized
                        || required.iter().all(|key| key.object == provider))
                    && !required.is_empty()
                    && required.iter().all(|key| {
                        plan.slots.iter().any(|slot| {
                            slot.object == key.object
                                && slot.file_offset == key.file_offset
                                && slot.module_ids.contains(&module.id)
                        })
                    })
                    && plan.slots.iter().any(|slot| {
                        slot.module_ids.contains(&module.id)
                            && slot.descriptor_index != 0
                            && !claims.degraded.contains(&plan::AttachKey {
                                object: slot.object,
                                file_offset: slot.file_offset,
                            })
                    })
            });
        if complete {
            selected.insert(provider);
        } else {
            refusals.push(SemanticRefusal::IncompleteProvider);
        }
    }
    // A restriction intersects after completeness: an incomplete or
    // uncovered clicked provider yields no subset, never a partial
    // one. Complete-but-unselected providers stay silent (they are
    // neither incomplete nor selected).
    if let Some(only) = restrict {
        selected.retain(|provider| only.contains(provider));
    }
    let selected_plan = if selected.is_empty() {
        None
    } else {
        match plan.attested_subset(&selected, &claims.degraded) {
            Ok(plan) if !plan.slots.is_empty() => Some(plan),
            _ => {
                refusals.push(SemanticRefusal::IncompleteProvider);
                None
            }
        }
    };
    let subset = selected_plan.map(|plan| {
        // Dense subset indices are allocated only after full source requirements
        // matched the admitted targets. No source index survives this step.
        let required = selected
            .into_iter()
            .map(|provider| {
                let keys = &claims.providers[&provider];
                let slots = plan
                    .slots
                    .iter()
                    .filter(|slot| {
                        keys.contains(&plan::AttachKey {
                            object: slot.object,
                            file_offset: slot.file_offset,
                        })
                    })
                    .map(|slot| slot.index)
                    .collect();
                (provider, slots)
            })
            .collect();
        AttestedSubset {
            plan,
            pins,
            required,
        }
    });
    SubsetPreparation { subset, refusals }
}
