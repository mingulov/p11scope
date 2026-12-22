//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/views.rs

use super::*;

impl Engine {
    #[allow(clippy::too_many_arguments)]
    pub(in crate::discovery::engine) fn live_candidate_with_pending(
        &mut self,
        mut pinned: PinnedObjects,
        mut raw_modules: Vec<ScannedModule>,
        mut skipped: Vec<Skipped>,
        pending_selection: Option<&SelectionTableKey>,
        declined: &BTreeSet<ProcessViewId>,
        fresh: &BTreeSet<ProcessViewId>,
        retired: &BTreeSet<ProcessViewId>,
        pre_carriers: Option<&BTreeSet<PinnedObjectId>>,
    ) -> Result<LiveCandidate> {
        // The one-shot candidate-failure hook lives at this shared choke
        // (before any work, so a forced failure files nothing), covering
        // the events, selection, and test-shorthand entries alike.
        #[cfg(test)]
        if std::mem::take(&mut self.publish.fail_next_live_candidate_for_test) {
            let reason = self
                .publish
                .fail_next_live_candidate_reason_for_test
                .take()
                .unwrap_or("test-forced live candidate failure");
            bail!("{reason}");
        }
        self.publish.forget_loader_plan();
        // Carrier objects with rows at rebuild entry, before the
        // row-loss arms below (rejection, binding) run. Assemblies
        // union this with their pre-normalize set (which predates
        // newly-carried rows); builders without normalize pass
        // `None` and retire purely from this snapshot. Either way
        // the post-bind prune below sees every object that had a
        // carrier row when the rebuild began.
        let mut pre_carriers: BTreeSet<PinnedObjectId> = pre_carriers.cloned().unwrap_or_default();
        pre_carriers.extend(
            raw_modules
                .iter()
                .filter(|module| module.view == Self::CARRIED_VIEW_ID)
                .filter_map(|module| pinned.id_for_scanned(module, module.key, &module.path)),
        );
        let merge_head_start = crate::attach::monotonic_ns();
        self.retire
            .note_rejected(pinned.newly_rejected_keys(&self.publish.pinned));
        self.retire
            .note_superseded(pinned.newly_superseded_keys(&self.publish.pinned));
        let (_, overlay_skips) = canonicalize_scanned_overlays(&mut pinned);
        skipped.extend(overlay_skips);
        if self.publish.pinned.has_overlay_uncertainty() || pinned.has_overlay_uncertainty() {
            self.invalidate_causal_timing();
        }
        self.note_object_skips(skipped);
        // Run-persistent learned tables (E1) join every live
        // candidate ahead of the rejection filter, so they bind
        // exactly like frame-scan tables. The reserved owner view
        // is never retired, so their slots persist for the run and
        // later mappers' calls attach without frame admission.
        // Committed run-learned copies drop out here: the store
        // below is the canonical source, so without this every
        // commit would stack another copy onto the previous ones
        // and the plan inputs would grow without bound.
        raw_modules.retain(|module| module.view != Self::RUN_LEARNED_VIEW_ID);
        let raw_before_learned = raw_modules.len();
        raw_modules.extend(self.learn.run_modules().iter().cloned());
        let raw_with_learned = raw_modules.len();
        // Ridden views for the post-bind scrub, taken before the reject
        // filter: a rejected module never binds, but its view's stale
        // entries must still converge when the view is unauthorized.
        // Taken after the learned join above so the reserved owner rides
        // too (it is authorized below, so the scrub spares it).
        let ridden: BTreeSet<ProcessViewId> =
            raw_modules.iter().map(|module| module.view).collect();
        // an entry-dependency rejection never drops a live module:
        // a rejected key's raws still resolve to the kept file, so the
        // strict binder below refuses those entries while keeping the
        // module's valid ones. Only a rejected module key — the
        // module's own identity — discards the module before the bind.
        // Retired carrier rows keep the stricter filter: no live
        // prover refreshes them, so a rejected entry dependency drops
        // the stale row wholesale and its carrier-only pin reclaims.
        raw_modules.retain(|module| {
            if pinned.rejects(module.key) {
                return false;
            }
            if module.view != Self::CARRIED_VIEW_ID {
                return true;
            }
            !module
                .tables
                .iter()
                .flat_map(|table| &table.entries)
                .any(|entry| pinned.rejects(entry.object))
        });
        if crate::run::capture_diagnostics_on() && raw_with_learned > raw_before_learned {
            eprintln!(
                "p11scope: candidate scan inputs: {} frame + {} run-learned, {} survive rejects",
                raw_before_learned,
                raw_with_learned - raw_before_learned,
                raw_modules.len(),
            );
        }
        pinned.reset_derived_claims();
        // Restore the scan-owned pin layer before the rebind below appends
        // its module/entry pins; otherwise every tick stacks another pin
        // layer onto the previous tick's and RSS grows without bound.
        pinned.reset_scan_pin_claims();
        self.stage_timings.span(
            crate::timing::StageKind::Merge,
            "live_merge_head",
            merge_head_start,
            crate::attach::monotonic_ns(),
        );
        // Carried custody, enforced once at this choke (spec §3): the
        // authority derives from the engine's live views plus this
        // rebuild's tick events. Only authorized (live) views own claims;
        // carried modules still bind — their exact attached targets ride
        // into the plan — but file nothing, however their pins are
        // claimed elsewhere. The post-bind scrub converges pre-existing
        // entries a caller left behind (and anything the pre-fix bug
        // filed) instead of persisting them.
        let mut live: BTreeSet<ProcessViewId> =
            self.view_table.views.iter().map(ProcessView::id).collect();
        // The reserved run-learned owner is not a process generation, so
        // it is never among the engine's live views — but it is a
        // legitimate persistent owner (never retired), not a carried,
        // dropped or unknown view: authorize it, or the bind files no
        // claims for learned tables and the scrub below drops the
        // alias-filed ones (E1 persistence).
        live.insert(Self::RUN_LEARNED_VIEW_ID);
        debug_assert!(
            !retired.contains(&Self::RUN_LEARNED_VIEW_ID),
            "the reserved run-learned owner is never retired"
        );
        let authority = ClaimAuthority::candidate(&live, fresh, declined, retired);
        let bind_start = crate::attach::monotonic_ns();
        // Every scope binds strictly: an uncorroborated decode of a
        // table-mimicking provider must prove every entry is a function
        // entry (see `bind_scanned_modules_strict`) instead of planting
        // uprobes at garbage offsets. Target safety is absolute — owned
        // run, pid, system, inventory and frame scopes alike. Claims file
        // only for views the rebuild authority authorizes (spec §3).
        let (modules, binding_skips) =
            bind_scanned_modules_strict_gated(&raw_modules, &mut pinned, &authority);
        if crate::run::capture_diagnostics_on() && raw_with_learned > raw_before_learned {
            eprintln!(
                "p11scope: candidate bind: {} raw -> {} bound ({} skips)",
                raw_modules.len(),
                modules.len(),
                binding_skips.len(),
            );
            for skip in &binding_skips {
                eprintln!(
                    "p11scope: candidate bind skip: {}: {}",
                    skip.subject, skip.reason
                );
            }
        }
        self.stage_timings.span(
            crate::timing::StageKind::Bind,
            "bind_live_modules",
            bind_start,
            crate::attach::monotonic_ns(),
        );
        for view in authority.denied(&ridden, retired) {
            pinned.drop_view_claims(view);
        }
        // Every row-loss arm ran (normalize before this rebuild, the
        // rejection filter and strict binding above): reclaim
        // carrier-only pins against the final surviving rows now,
        // while the assembly still knows which rows survived. Later
        // stages only read pins and rows, never drop rows.
        self.prune_retired_carrier_pins(&mut pinned, &pre_carriers, &modules);
        let merge_mid_start = crate::attach::monotonic_ns();
        self.note_object_skips(binding_skips);
        self.stage_timings.span(
            crate::timing::StageKind::Merge,
            "live_merge_mid",
            merge_mid_start,
            crate::attach::monotonic_ns(),
        );
        let plan_start = crate::attach::monotonic_ns();
        let broad_admit = self.selection.broad_admit();
        let counter_hint = self.selection.counter_hint();
        // The live twin of the initial-build pre-arm join: a target mapping
        // its provider after startup files a maps-keyed scan pin beside the
        // fd-keyed pre-arm pin on pre-6.8 overlayfs. Re-file the split alias
        // onto its scan pin before resolving pieces, or the rebuilt
        // candidate bails on the same exact provider twice.
        if let Some(prearm) = self.inputs.prearm_input.as_ref() {
            for input in &prearm.inputs {
                pinned.refile_split_prearm_alias(&input.path);
            }
        }
        let prearm_pieces = resolve_prearm_pieces(self.inputs.prearm_input.as_ref(), &pinned);
        let mut rebuilt = self.publish.plan.rebuild_from_sources_broad_with_prearm(
            &modules,
            &self.inputs.manifests,
            &prearm_pieces,
            &pinned,
            broad_admit,
            counter_hint,
        );
        // Live rebuilds keep pre-armed modules (and only create watches for
        // newly appeared ones — live interval state is never reset).
        let declared = plan::operator_target_keys(&self.inputs.manifests, &prearm_pieces, &pinned);
        self.prearm_watch
            .watches_mut()
            .create_watches(&rebuilt.modules, &declared, &pinned);
        let binding_losses = self.publish.capture_facts.bind_plan_module_ids(
            &mut rebuilt,
            &modules,
            &self.inputs.manifests,
            &pinned,
        )?;
        for loss in &binding_losses {
            let skip = slot_binding_loss_skip(loss);
            self.mark_partial(&skip.subject, &skip.reason);
        }
        let manifest_inventory_slots = rebuilt
            .slots
            .iter()
            .map(|slot| {
                (
                    plan::AttachKey {
                        object: slot.object,
                        file_offset: slot.file_offset,
                    },
                    slot.clone(),
                )
            })
            .collect();
        let (manifest_selection_admissions, selection_refusals) = lower_manifest_selection_tables(
            &mut rebuilt,
            &self.publish.plan,
            &self.inputs.manifests,
            &self.inputs.manifest_ordinals,
            &pinned,
        );
        for reason in selection_refusals {
            self.mark_partial("offline interface selection", &reason);
        }
        self.stage_timings.span(
            crate::timing::StageKind::Plan,
            "rebuild_live_plan",
            plan_start,
            crate::attach::monotonic_ns(),
        );
        let mut merge_tail_start = crate::attach::monotonic_ns();
        record_object_skips(
            &mut rebuilt,
            &self.publish.counters.object_skips,
            &mut self
                .publish
                .capture_facts
                .visible_history_mut()
                .scan_gap_tombstones,
        );
        let module_objects: BTreeSet<_> =
            rebuilt.modules.iter().map(|module| module.object).collect();
        let mut corroboration = self.publish.counters.corroboration.clone();
        let mut invalidated_modules = BTreeSet::new();
        corroboration.retain(|(objects, _)| {
            let keep = !objects.is_empty()
                && objects.iter().all(|object| {
                    module_objects.contains(object) && pinned.summary(*object).is_some()
                });
            if !keep {
                invalidated_modules.extend(
                    self.publish
                        .plan
                        .modules
                        .iter()
                        .filter(|module| objects.contains(&module.object))
                        .map(|module| module.id),
                );
            }
            keep
        });
        let mut manifest_fallbacks = self.publish.counters.manifest_fallbacks.clone();
        let mut invalidated_fallbacks = BTreeSet::new();
        manifest_fallbacks.retain(|fallback| {
            let keep = pinned.summary(fallback.replacement).is_some()
                && fallback_proof_in_plan(&fallback.proof, &rebuilt);
            if !keep {
                invalidated_fallbacks.insert((fallback.manifest, fallback.object));
            }
            keep
        });
        if !invalidated_modules.is_empty() || !invalidated_fallbacks.is_empty() {
            self.publish
                .capture_facts
                .invalidate_discovery_proofs(invalidated_modules, invalidated_fallbacks);
            // Proof invalidation rewrites merge-input history mid-build.
            self.note_facts_mutated();
            // The projection below records its own span: close the merge
            // tail before it and reopen after, so stages never overlap.
            self.stage_timings.span(
                crate::timing::StageKind::Merge,
                "live_merge_tail",
                merge_tail_start,
                crate::attach::monotonic_ns(),
            );
            if self.publish.capture_facts.staged.is_none() {
                self.project_capture_facts();
            }
            merge_tail_start = crate::attach::monotonic_ns();
            self.mark_partial(
                "live discovery evidence",
                "a late identity collision invalidated prior exact fallback or corroboration evidence",
            );
        }
        let mut selection_claims = self.selection.claims().clone();
        let active_keys: BTreeSet<_> = self
            .publish
            .plan
            .slots
            .iter()
            .filter(|slot| self.publish.plan.is_active(slot.index))
            .map(|slot| plan::AttachKey {
                object: slot.object,
                file_offset: slot.file_offset,
            })
            .collect();
        selection_claims.retain(|key, claim| {
            let Some(binding) = self.selection.bindings().get(&key.binding_id) else {
                return false;
            };
            // A declined view is retained but known-stale: its claims
            // survive like a live view's, or the rebuild below retires
            // their sole-owned endpoints with no accepted removal.
            let live_view = self.view_table.views.iter().any(|view| {
                view.id() == key.view && (declined.contains(&key.view) || view.still_the_same())
            });
            let binding_live = binding.attached
                && !binding.retired
                && binding.context.get() == key.context
                && binding.view == key.view
                && binding.object == key.hook_owner
                && self.export_context_owns_view(binding.context, key.view)
                && pinned
                    .owned_timing_key(binding.object)
                    .is_some_and(|provider| provider == key.provider)
                && pinned.summary(claim.target.object).is_some()
                && claim.target.object == key.selected_object
                && claim.target.file_offset == key.file_offset;
            let pending =
                pending_selection.is_some_and(|pending| selection_table_key(key) == *pending);
            live_view && binding_live && (pending || active_keys.contains(&claim.target))
        });
        for key in prune_selection_table_conflicts(&mut selection_claims) {
            self.refuse_selection_authority_for(
                &key,
                "conflicting selection claims shared one semantic table key",
            );
        }
        let mut selection_tables = self.selection.tables().clone();
        selection_tables.retain(|key, _| {
            self.view_table.views.iter().any(|view| {
                view.id() == key.view && (declined.contains(&key.view) || view.still_the_same())
            }) && modules.iter().any(|module| {
                module.scanned.view == key.view
                    && pinned
                        .owned_timing_key(module.object)
                        .is_some_and(|provider| provider == key.provider)
            })
        });
        let active_selection_tables = selection_tables_from_claims(&selection_claims);
        for (key, table) in active_selection_tables {
            if selection_tables.get(&key).is_some_and(|known| {
                known.object != table.object
                    || known.file_offset != table.file_offset
                    || !same_selection_target_set(&known.targets, &table.targets)
            }) {
                self.refuse_selection_authority_for(
                    &key,
                    "a live selection claim conflicted with its provider-generation table latch",
                );
                selection_claims.retain(|claim, _| selection_table_key(claim) != key);
                continue;
            }
            selection_tables
                .entry(key.clone())
                .or_insert_with(|| table.clone());
            let Some(module_id) = modules
                .iter()
                .find(|module| {
                    module.scanned.view == key.view
                        && pinned
                            .owned_timing_key(module.object)
                            .is_some_and(|provider| provider == key.provider)
                })
                .and_then(|selected| {
                    rebuilt
                        .modules
                        .iter()
                        .find(|module| module.object == selected.object)
                })
                .map(|module| module.id)
            else {
                self.record_selection_loss("a live selection claim lost its provider module");
                selection_claims.retain(|claim, _| selection_table_key(claim) != key);
                continue;
            };
            if let Err(reason) =
                rebuilt.add_selection_table(&self.publish.plan, module_id, table.targets.clone())
            {
                self.mark_partial("live interface selection", &reason);
                self.refuse_selection_authority_for(
                    &key,
                    "a live selection table could not be admitted",
                );
                selection_claims.retain(|claim, _| selection_table_key(claim) != key);
            }
        }
        let mut candidate_plan = self.publish.plan.clone();
        let delta = candidate_plan
            .extend_exact_with_stable_module_ids(rebuilt)
            .map_err(anyhow::Error::msg)?;
        // Strict whole-candidate identity here, not the narrowed
        // mutation-input check: every rebuild source is pin-gated
        // (strict bind; manifest lowering skips without a pin;
        // prearm pieces resolve through pins), extend takes its
        // modules verbatim from the rebuild, and pins are only read
        // between the rebuild above and this guard — so a pinless
        // committed row can only ever arrive already dropped, and the
        // two predicates coincide on every reachable state. The
        // narrowing lives at preflight, where post-build staleness
        // genuinely diverges. The omission filing below is this
        // site's degradation.
        if !candidate_identity_is_complete(&candidate_plan, &modules, &pinned) {
            bail!("live candidate mutation inputs lack exact pinned identity");
        }
        // Committed-plan rows the rebuild omitted while pinless degrade
        // here (the merge never sees them): one exact omission gap per
        // module into history losses, plus one per orphan pinless slot
        // of a kept module. Keyed insertion deduplicates across
        // batches; healthy dropped rows stay silent (normal
        // retention, nothing lost), as do rows owned only by
        // proven-exited views (an exited view makes no calls, so its
        // dropped rows are retirement, not unattributed use).
        let exited_views: BTreeSet<ProcessViewId> = self
            .view_table
            .views
            .iter()
            .filter(|view| self.original_exited(view.id()))
            .map(|view| view.id())
            .collect();
        let mut omission_gaps = Vec::new();
        for module in &self.publish.plan.modules {
            if candidate_plan
                .modules
                .iter()
                .any(|kept| kept.object == module.object)
            {
                continue;
            }
            if pinned.summary(module.object).is_some() {
                continue;
            }
            if !omitted_key_has_live_owner(
                &self.view_table.views,
                &pinned,
                &exited_views,
                &module.key,
            ) {
                continue;
            }
            let skip = Skipped {
                subject: PLANNED_OBJECT_WITHOUT_PIN_SUBJECT.into(),
                reason: format!(
                    "planned object '{}' lost its comparable pin before evidence rendered; its calls are unattributed",
                    crate::render::escape_controls(&module.path),
                ),
            };
            let provenance = PinGapProvenance {
                module_id: module.id,
                object: module.object,
                key: Some(module.key),
                slot_index: None,
                path: module.path.clone(),
            };
            // The candidate is pinless for this row (checked above); the
            // committed pin it replaces is the baseline, when the
            // committed generation still holds one.
            let baseline = self.publish.pinned.owned_timing_key(module.object);
            self.publish.capture_facts.file_pin_omission_gap(
                &self.publish.plan,
                provenance,
                skip,
                &mut omission_gaps,
                baseline,
            );
        }
        self.file_live_slot_omissions(&candidate_plan, &pinned, &exited_views, &mut omission_gaps);
        for gap in omission_gaps {
            self.publish
                .capture_facts
                .history
                .losses
                .entry((gap.subject.clone(), gap.reason.clone()))
                .or_insert(gap);
        }
        // No rejoin sweep here: `pinned` is the candidate store, not
        // committed state, and this candidate may yet be refused
        // (stop/defer gate, stale generation, preflight) or dropped
        // (trial/isolation). Positive proof is recorded only at the
        // commit point (`finalize_candidate`), once canonical
        // pins/plan/links hold the rejoin; a refused candidate leaves
        // every loss in place. Filing above stays fail-closed by design.
        record_object_skips(
            &mut candidate_plan,
            &self.publish.counters.object_skips,
            &mut self
                .publish
                .capture_facts
                .visible_history_mut()
                .scan_gap_tombstones,
        );
        // Reserved owners are not process generations: they must never
        // enter generation-currency checks (admission staleness, attach
        // pre/post-checks), or every candidate carrying their rows
        // aborts as stale. The cached builder filters through the same
        // predicate.
        let views = modules
            .iter()
            .map(|module| module.scanned.view)
            .filter(|view| Self::is_process_generation_view(*view))
            .collect();
        self.stage_timings.span(
            crate::timing::StageKind::Merge,
            "live_merge_tail",
            merge_tail_start,
            crate::attach::monotonic_ns(),
        );
        Ok(LiveCandidate {
            pinned,
            modules,
            plan: candidate_plan,
            delta,
            views,
            corroboration,
            manifest_fallbacks,
            selection_claims,
            selection_tables,
            selection_admission: None,
            manifest_selection_admissions,
            manifest_inventory_slots,
            loader_plan_proof: None,
            exec_preservations: Vec::new(),
            exec_completions: Vec::new(),
            built_by_full_rebuild: true,
            modules_unchanged: false,
        })
    }

    pub(in crate::discovery::engine) fn conservative_candidate(
        &mut self,
        retirements: &BTreeSet<ProcessViewId>,
        keys: &BTreeSet<ObjectKey>,
    ) -> Result<LiveCandidate> {
        let assemble_start = crate::attach::monotonic_ns();
        // Generational carry, same shape as the inventory assembly but
        // owned-run only: conservative retirements are authoritative
        // departures, so retired views' modules and pins for still-attached
        // objects survive the replay only when the capture owns its run
        // tree. An owned run's member turnover is expected by design
        // (short-lived descendants dlopen between frame passes), and
        // newcomer marks race the spawn they would gate on; every other
        // scope retires natively as before (async handoff, midfinal
        // release, U-07 publication intact). Between waves the old
        // generation exits before the successor is admitted, so dropping
        // on retirement alone rebuilds a provider-less plan with no
        // removal decision and no gap.
        let carry_objects: BTreeSet<PinnedObjectId> = if self.owned_run.owned_run_pid.is_some() {
            self.publish
                .plan
                .slots
                .iter()
                .filter(|slot| self.publish.plan.is_active(slot.index))
                .map(|slot| slot.object)
                .collect()
        } else {
            BTreeSet::new()
        };
        let mut pinned = self.publish.pinned.clone();
        for view in retirements {
            self.retire_view_or_keep_with_gap(&mut pinned, *view, &carry_objects);
        }
        let skipped = pinned.reapply_rejected_keys(keys);
        let mut raw_modules: Vec<ScannedModule> = self
            .publish
            .modules
            .iter()
            .filter(|module| {
                !retirements.contains(&module.scanned.view)
                    || carry_objects.contains(&module.object)
            })
            .map(|module| module.scanned.clone())
            .collect();
        // Reserved-owner carry, same shape as the inventory assembly:
        // retired views' surviving rows are re-owned by the carrier and
        // merged by file, so the numeric IDs recycle at once; riding
        // carriers drop when redundant or proven unmapped.
        let live_past_replay: BTreeSet<ProcessViewId> = self
            .view_table
            .views
            .iter()
            .map(ProcessView::id)
            .filter(|id| !retirements.contains(id))
            .collect();
        let absence_proven = self.carried_absence_proven();
        let pre_carriers: BTreeSet<PinnedObjectId> = raw_modules
            .iter()
            .filter(|module| module.view == Self::CARRIED_VIEW_ID)
            .filter_map(|module| pinned.id_for_scanned(module, module.key, &module.path))
            .collect();
        let overflow = normalize_carried_modules(
            &mut raw_modules,
            &pinned,
            retirements,
            &live_past_replay,
            absence_proven,
        );
        self.absorb_merge_overflow(overflow);
        self.stage_timings.span(
            crate::timing::StageKind::Merge,
            "conservative_assemble",
            assemble_start,
            crate::attach::monotonic_ns(),
        );
        // Carried views are exited: their modules ride for the still-attached
        // objects, but the views themselves must not enter currency, stale or
        // admission checks (like the inventory carry's declined-views
        // precedent). Claim authority comes from the choke (spec §3): this
        // replay retires `retirements`, and every other non-live ridden
        // view — newly retired or previously carried — is denied whether
        // or not a live co-owner claims its pins. Currency keeps the
        // original newly-retired filter below.
        let carried: BTreeSet<ProcessViewId> = self
            .publish
            .modules
            .iter()
            .filter(|module| {
                retirements.contains(&module.scanned.view) && carry_objects.contains(&module.object)
            })
            .map(|module| module.scanned.view)
            .collect();
        // The pre-normalize carrier set rides into the rebuild so
        // the post-bind prune retires normalize losses together
        // with rejection and binding losses, through one path.
        let mut candidate = self.live_candidate_with_events(
            pinned,
            raw_modules,
            skipped,
            &BTreeSet::new(),
            &BTreeSet::new(),
            retirements,
            Some(&pre_carriers),
        )?;
        candidate.views.retain(|view| !carried.contains(view));
        Ok(candidate)
    }
}
