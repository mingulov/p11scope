//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/loader.rs
//! The candidate a loader record builds, and when its plan can be reused.

use super::*;

impl Engine {
    /// Prove only the admitted loader's pin ownership may change. Existing
    /// proof/table history is permitted; inputs requiring fresh admission or
    /// retirement stay on the original planner path.
    pub(in crate::discovery::engine) fn loader_inputs_are_stationary(
        &self,
        view: ProcessViewId,
        loader_module: &ScannedModule,
        pinned: &PinnedObjects,
        loader: PinnedObjectId,
    ) -> bool {
        // The merge renders pre-arm watches, but watch transitions
        // re-render discovery directly without dirtying the facts
        // revision — so a proved commit could defer and leave the stored
        // history watch stale. Deny the proof while any watch exists:
        // pre-arm captures merge per commit, exactly as before deferral.
        self.publish.capture_facts().staged.is_none()
            && self.publish.is_current()
            && self.prearm_watch.watches().is_empty()
            && self.inventory.is_none()
            && self.inputs.manifests().is_empty()
            && self.inputs.manifest_ordinals().is_empty()
            && self.inputs.manifest_inputs().is_empty()
            && self.publish.scan_counters().manifest_fallbacks.is_empty()
            && self.selection.claims().is_empty()
            && self.retire.queued().is_empty()
            && self.retire.intents().is_empty()
            && self.retire.rejected_keys().is_empty()
            && self.leader_exit.pending().is_empty()
            && self.retire.no_proven_removals()
            && !self.expected_exit.waiting()
            && self.publish.plan().active_slot_count() == self.publish.plan().slots.len()
            && loader_module.view == view
            && loader_module.tables.is_empty()
            && loader_module.interfaces.is_empty()
            && self.publish.modules().iter().all(|module| {
                module.object != loader
                    && !module
                        .entry_objects
                        .iter()
                        .flatten()
                        .any(|id| *id == loader)
            })
            && pinned
                .view_claims(view)
                .is_some_and(|claims| claims.pins.contains(&loader))
            && self
                .publish
                .pinned()
                .preserves_provider_inputs_for_loader(pinned, loader)
    }

    pub(in crate::discovery::engine) fn loader_candidate(
        &mut self,
        view: ProcessViewId,
        loader_module: &ScannedModule,
        loader_pins: &PinnedObjects,
        local_loader: PinnedObjectId,
        mut skipped: Vec<Skipped>,
    ) -> Result<(LiveCandidate, Option<PinnedObjectId>)> {
        let mut candidate_pins = self.publish.pinned().clone();
        skipped.extend(candidate_pins.absorb(loader_pins.clone()));
        let had_exact_loader = candidate_pins
            .id_for_scanned(loader_module, loader_module.key, &loader_module.path)
            .is_some_and(|candidate_loader| {
                loader_pins.exactly_matches(local_loader, &candidate_pins, candidate_loader)
            });
        // Canonicalize the candidate pins directly instead of a probe
        // clone. With no folds the canonicalizer is the identity (empty
        // remaps mutate nothing), so the stationary path below commits
        // exactly what the probe would have approved; with folds the miss
        // path re-canonicalizes idempotently, and the lost skips join the
        // derivation inputs so the same skips record in the same order.
        let stationary = if skipped.is_empty() && had_exact_loader {
            let (folds, lost) = canonicalize_scanned_overlays(&mut candidate_pins);
            let clean = folds == 0 && lost.is_empty();
            skipped.extend(lost);
            candidate_pins
                .id_for_scanned(loader_module, loader_module.key, &loader_module.path)
                .is_some_and(|loader| {
                    clean
                        && self.loader_inputs_are_stationary(
                            view,
                            loader_module,
                            &candidate_pins,
                            loader,
                        )
                })
        } else {
            false
        };
        let proof = stationary.then(|| LoaderPlanProof {
            revision: self.publish.revision(),
            published_plan: self.publish.plan().clone(),
            discovery: self.publish.discovery().clone(),
        });
        let cached_plan = stationary
            .then(|| {
                self.publish
                    .loader_plan(self.selection.broad_admit(), self.selection.counter_hint())
            })
            .flatten();
        let mut candidate = if let Some(plan) = cached_plan {
            LiveCandidate {
                pinned: candidate_pins,
                modules: self.publish.modules().to_vec(),
                plan,
                delta: plan::AttachDelta {
                    new: Vec::new(),
                    replace: Vec::new(),
                    retire: Vec::new(),
                },
                views: self
                    .publish
                    .modules()
                    .iter()
                    .map(|module| module.scanned.view)
                    .collect(),
                corroboration: self.publish.scan_counters().corroboration.clone(),
                manifest_fallbacks: Vec::new(),
                selection_claims: BTreeMap::new(),
                selection_tables: self.selection.tables().clone(),
                selection_admission: None,
                manifest_selection_admissions: Vec::new(),
                // No manifest/selection admission can use rollback inventory.
                manifest_inventory_slots: BTreeMap::new(),
                // The cache hit implies stationary, and this literal
                // constructs every proof conjunct: the delta is built
                // empty, modules/corroboration/tables are clones of `Eq`
                // types (reflexive), and stationary's empty
                // manifest-fallback and selection-claim requirements match
                // the empty constructed maps. Attach the proof (always
                // `Some` here) without re-walking the structures.
                loader_plan_proof: proof,
                exec_preservations: Vec::new(),
                exec_completions: Vec::new(),
                asked_getters: BTreeSet::new(),
                built_by_full_rebuild: false,
                left_out: false,
                modules_unchanged: true,
            }
        } else {
            self.publish.forget_loader_plan();
            let raw_modules: Vec<_> = self
                .publish
                .modules()
                .iter()
                .map(|module| module.scanned.clone())
                .collect();
            // The scanned view is this rebuild's fresh view; committed
            // carried views ride through it. The choke authorizes the
            // former and denies the latter (spec §3). No normalize
            // runs here: the rebuild snapshots its riding carriers
            // itself for the post-bind prune.
            let fresh = BTreeSet::from([view]);
            let others_ended = self.others_ended(view);
            let mut candidate = self.live_candidate_with_events(
                candidate_pins,
                raw_modules,
                skipped,
                &others_ended,
                &fresh,
                &BTreeSet::new(),
                None,
            )?;
            if candidate.delta.new.is_empty()
                && candidate.delta.replace.is_empty()
                && candidate.delta.retire.is_empty()
                && candidate.modules == self.publish.modules()
                && candidate.corroboration == self.publish.scan_counters().corroboration
                && candidate.manifest_fallbacks == self.publish.scan_counters().manifest_fallbacks
                && candidate.selection_claims == *self.selection.claims()
                && candidate.selection_tables == *self.selection.tables()
            {
                candidate.loader_plan_proof = proof;
            }
            candidate
        };
        candidate.views.insert(view);
        let loader = candidate
            .pinned
            .id_for_scanned(loader_module, loader_module.key, &loader_module.path)
            .filter(|candidate_loader| {
                loader_pins.exactly_matches(local_loader, &candidate.pinned, *candidate_loader)
            });
        let loader = if loader.is_none() && had_exact_loader {
            let restored_skips = candidate.pinned.absorb(loader_pins.clone());
            if !restored_skips.is_empty() {
                bail!("loader identity restoration produced an unexpected skip");
            }
            if candidate.pinned.rejects(loader_module.key) {
                bail!("loader identity restoration rejected its object key");
            }
            let restored = candidate
                .pinned
                .id_for_scanned(loader_module, loader_module.key, &loader_module.path)
                .filter(|candidate_loader| {
                    loader_pins.exactly_matches(local_loader, &candidate.pinned, *candidate_loader)
                });
            let Some(restored) = restored else {
                bail!("loader identity restoration could not resolve an exact pin");
            };
            if !candidate_identity_is_complete(
                &candidate.plan,
                &candidate.modules,
                &candidate.pinned,
            ) {
                bail!("loader identity restoration left an incomplete candidate");
            }
            Some(restored)
        } else {
            loader
        };
        Ok((candidate, loader))
    }

    /// Loader-assembly resolve set: the loader id plus committed provider
    /// objects in cgroup scope. A validated loader scan assembles a global
    /// candidate, so its pin purge must not drop the identity the
    /// assembled modules need to bind; pins without modules are inert, so
    /// this carries resolvability only, never coverage. Other scopes keep
    /// loader-only behavior.
    pub(in crate::discovery::engine) fn loader_resolve_set(
        &self,
        loader: PinnedObjectId,
    ) -> Vec<PinnedObjectId> {
        let mut preserve = vec![loader];
        if matches!(self.inputs.scope(), Scope::Cgroup { .. }) {
            for module in self.publish.modules() {
                if module.object != loader && !preserve.contains(&module.object) {
                    preserve.push(module.object);
                }
            }
        }
        preserve
    }

    pub(in crate::discovery::engine) fn lower_registered_retries(
        &self,
        session: &dyn EngineSession,
        candidate: &mut LiveCandidate,
    ) {
        let held: Vec<_> = candidate
            .delta
            .new
            .extract_if(.., |slot| session.has_slot_link(slot.index))
            .collect();
        candidate.delta.replace.extend(held);
        // A detach preflight can leave the native handles untouched while the
        // failed candidate deactivates their cookies. The planner never reuses
        // those cookies: retire their actual handles before attaching retries.
        for slot in &self.publish.plan().slots {
            if !self.publish.plan().is_active(slot.index)
                && session.has_slot_link(slot.index)
                && !candidate
                    .delta
                    .retire
                    .iter()
                    .chain(&candidate.delta.replace)
                    .any(|selected| selected.index == slot.index)
            {
                candidate.delta.retire.push(slot.clone());
            }
        }
    }

    /// The view's accepted static targets that survived the rescan unchanged:
    /// active, attributable to the view's reconciled modules, and absent
    /// from every delta list. Anything the ordinary delta already churns is
    /// excluded, so forcing never double-covers a target.
    pub(in crate::discovery::engine) fn unchanged_exec_targets(
        view: ProcessViewId,
        candidate: &LiveCandidate,
    ) -> Vec<plan::Slot> {
        let owned: BTreeSet<PinnedObjectId> = candidate
            .modules
            .iter()
            .filter(|module| module.scanned.view == view)
            .map(|module| module.object)
            .collect();
        let covered: BTreeSet<u32> = candidate
            .delta
            .new
            .iter()
            .chain(&candidate.delta.replace)
            .chain(&candidate.delta.retire)
            .map(|slot| slot.index)
            .collect();
        candidate
            .plan
            .slots
            .iter()
            .filter(|slot| {
                candidate.plan.is_active(slot.index)
                    && !covered.contains(&slot.index)
                    && slot.module_ids.iter().any(|id| {
                        candidate
                            .plan
                            .modules
                            .iter()
                            .any(|module| module.id == *id && owned.contains(&module.object))
                    })
            })
            .cloned()
            .collect()
    }

    /// Whether candidate pins reproduce committed pins for the stability
    /// comparison: same inventory, identities, sources, overlay flag and
    /// rejection sets. The rebuild filters and walks by exactly these.
    pub(in crate::discovery::engine) fn pins_match_for_stability(
        candidate: &PinnedObjects,
        committed: &PinnedObjects,
    ) -> bool {
        candidate.pinned().count() == committed.pinned().count()
            && candidate.has_overlay_uncertainty() == committed.has_overlay_uncertainty()
            && candidate.newly_rejected_keys(committed).is_empty()
            && committed.newly_rejected_keys(candidate).is_empty()
            && candidate.pinned().all(|pin| {
                candidate.exactly_matches(pin.id, committed, pin.id)
                    && candidate.sources(pin.id) == committed.sources(pin.id)
            })
    }

    /// Deferral pin identity: every committed pin must be present and
    /// identical (identity plus sources) in the candidate. Candidate
    /// extras are ignored: the loader derivation retains pins the
    /// committed store never holds (its loader pin), and extras are
    /// merge-invisible — the merge folds only plan-referenced pins,
    /// every one of which the last merge read from the committed
    /// store, and the plan itself is compared identical separately.
    /// Store-level flags stay whole-store: an extra that flips
    /// overlay uncertainty or rejects a key still publishes.
    pub(in crate::discovery::engine) fn pins_match_for_deferral(
        candidate: &PinnedObjects,
        committed: &PinnedObjects,
    ) -> bool {
        candidate.has_overlay_uncertainty() == committed.has_overlay_uncertainty()
            && candidate.newly_rejected_keys(committed).is_empty()
            && committed.newly_rejected_keys(candidate).is_empty()
            && committed.pinned().all(|pin| {
                candidate.exactly_matches(pin.id, committed, pin.id)
                    && candidate.sources(pin.id) == committed.sources(pin.id)
            })
    }

    /// Deferral module-table flag identity: `ScannedTable::eq` deliberately
    /// ignores `live_return`/`manifest_supported` (admission-union
    /// semantics), but the merge reads them, so leg 2 compares them
    /// separately. Stability needs no such conjunct: flags only grow by
    /// union over the same raw modules, which is already a rebuild
    /// fixpoint, and stability gates the rebuild, never the merge.
    pub(in crate::discovery::engine) fn table_flags_match_for_deferral(
        candidate: &[ReconciledModule],
        committed: &[ReconciledModule],
    ) -> bool {
        candidate.len() == committed.len()
            && candidate.iter().zip(committed.iter()).all(|(left, right)| {
                left.scanned.tables.len() == right.scanned.tables.len()
                    && left
                        .scanned
                        .tables
                        .iter()
                        .zip(right.scanned.tables.iter())
                        .all(|(left, right)| {
                            left.live_return == right.live_return
                                && left.manifest_supported == right.manifest_supported
                        })
            })
    }
}
