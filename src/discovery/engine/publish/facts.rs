//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/publish.rs
//! What the published history learns: proofs, omissions, selections and the
//! projection onto the committed plan and the discovery evidence.

use super::*;

/// The operator's narrowing inputs the discovery evidence names.
pub(in crate::discovery::engine) struct ProjectionInputs<'a> {
    pub(in crate::discovery::engine) excluded: &'a [crate::discovery::scan::ExcludedRecord],
    pub(in crate::discovery::engine) unused_excludes: &'a [PathBuf],
    pub(in crate::discovery::engine) module_hints: &'a [PathBuf],
    pub(in crate::discovery::engine) module_only: bool,
    pub(in crate::discovery::engine) sightings: &'a crate::discovery::named_files::Sightings,
}

impl PublishState {
    /// A start attempt begins: what it learns stays private until it is kept.
    pub(in crate::discovery::engine) fn begin_start(&mut self) -> Result<()> {
        self.capture_facts.begin_stage()
    }

    /// The start attempt succeeded: what it learned is kept.
    pub(in crate::discovery::engine) fn keep_start(&mut self) -> Result<()> {
        self.capture_facts.commit_stage()
    }

    /// The start attempt failed: what it learned is void.
    pub(in crate::discovery::engine) fn void_start(&mut self) {
        self.capture_facts.rollback_stage();
    }

    /// A start attempt is running, so nothing is projected publicly.
    pub(in crate::discovery::engine) fn is_staged(&self) -> bool {
        self.capture_facts.staged.is_some()
    }

    /// Merges the committed state into the history.
    pub(in crate::discovery::engine) fn merge_into_history(
        &mut self,
        manifests: &[Manifest],
        manifest_ordinals: &[u32],
        watches: &crate::prearm_module::PrearmState,
        learned: &BTreeMap<ObjectKey, render::FirstLoadedBy>,
    ) -> Result<()> {
        self.capture_facts.merge_current(
            &self.plan,
            &self.pinned,
            &self.modules,
            manifests,
            manifest_ordinals,
            &self.counters,
            watches,
            learned,
        )
    }

    /// Projects the history onto the committed plan and the discovery
    /// evidence.
    pub(in crate::discovery::engine) fn project(&mut self, inputs: ProjectionInputs<'_>) {
        self.capture_facts.apply_to_plan(&mut self.plan);
        self.discovery =
            self.capture_facts
                .discovery(&self.plan, inputs.excluded, inputs.unused_excludes);
        // The capture facts own no `--module` inputs, so the unmatched
        // narrowing disclosure is made here, against the projected modules,
        // rather than inside `discovery()`.
        #[expect(
            clippy::disallowed_fields,
            reason = "an operator names a file by its path, and a hard link by its inode"
        )]
        let unmatched = crate::discovery::named_files::unmatched(
            inputs.sightings,
            inputs.module_hints,
            (self.discovery.modules.iter()).map(|module| {
                (
                    module.path.as_str(),
                    crate::discovery::named_files::ListedFile::Ino(module.ino),
                )
            }),
        );
        self.discovery.unmatched_modules = unmatched;
        // Nothing is scanned under `--module-only`, so nothing is known there.
        self.discovery.unused_module_notes = if inputs.module_only {
            Vec::new()
        } else {
            crate::discovery::named_files::summary_notes(
                inputs.sightings,
                inputs.module_hints,
                &self.discovery.unmatched_modules,
            )
        };
        self.discovery.discovery_mode = inputs.module_only.then(|| "module-only".to_string());
    }

    /// Puts back the evidence a failed start attempt was built on.
    pub(in crate::discovery::engine) fn restore_evidence(
        &mut self,
        discovery: render::DiscoveryEvidence,
    ) {
        self.discovery = discovery;
    }

    /// The history holds nothing yet.
    pub(in crate::discovery::engine) fn has_no_history(&self) -> bool {
        self.capture_facts.history.modules.is_empty()
            && self.capture_facts.history.decoded.is_empty()
    }

    /// Opens an omission window for each planned object these gaps dropped,
    /// and keeps each gap in the history. `plan` is the plan the gaps were
    /// found in.
    pub(in crate::discovery::engine) fn file_pin_gaps(
        &mut self,
        plan: &plan::AttachPlan,
        gaps: Vec<PinEvidenceGap>,
    ) {
        for gap in gaps {
            if let Some(provenance) = gap.provenance {
                self.capture_facts.record_pin_omission(
                    plan,
                    provenance,
                    &gap.skip,
                    gap.slot_baseline,
                    gap.dropped_slot,
                );
            }
            self.capture_facts
                .visible_history_mut()
                .losses
                .entry((gap.skip.subject.clone(), gap.skip.reason.clone()))
                .or_insert(gap.skip);
        }
    }

    /// [`Self::file_pin_gaps`] for gaps of the committed plan.
    pub(in crate::discovery::engine) fn file_committed_pin_gaps(
        &mut self,
        gaps: Vec<PinEvidenceGap>,
    ) {
        let plan = std::mem::replace(&mut self.plan, plan::build_from_reconciled_modules(&[]));
        self.file_pin_gaps(&plan, gaps);
        self.plan = plan;
    }

    /// Gaps found while a candidate was built: they stand even when the
    /// candidate is refused.
    pub(in crate::discovery::engine) fn file_candidate_gaps(&mut self, gaps: Vec<Skipped>) {
        for gap in gaps {
            self.capture_facts
                .history
                .losses
                .entry((gap.subject.clone(), gap.reason.clone()))
                .or_insert(gap);
        }
    }

    /// Looks for a proof that an omitted planned object is pinned again.
    pub(in crate::discovery::engine) fn observe_pin_rejoins(&mut self) {
        self.capture_facts
            .observe_pin_rejoins(&self.plan, &self.pinned);
    }

    /// Capture end: the open omission windows, to be judged once.
    pub(in crate::discovery::engine) fn take_omission_windows(&mut self) -> Vec<PinOmissionWindow> {
        std::mem::take(&mut self.capture_facts.pin_omission_windows)
    }

    /// These windows have no proof: their skip stands.
    pub(in crate::discovery::engine) fn keep_omission_windows(
        &mut self,
        windows: Vec<PinOmissionWindow>,
    ) {
        self.capture_facts.pin_omission_windows.extend(windows);
    }

    /// Every window of this gap is proved healed: the gap leaves the history
    /// and the plan, and one proof note per window is published instead.
    pub(in crate::discovery::engine) fn heal_omission(
        &mut self,
        key: &(String, String),
        notes: Vec<render::PinOmissionNote>,
    ) {
        // Staging is a capture-start transaction, always resolved before the
        // capture runs; at settle only `history` holds gaps.
        debug_assert!(self.capture_facts.staged.is_none());
        self.capture_facts.history.losses.remove(key);
        self.plan.skipped.retain(|skip| scan_gap_key(skip) != *key);
        self.capture_facts.settled_pin_omission_notes.extend(notes);
    }

    /// Corroboration or fallback proofs did not survive: the history stops
    /// claiming them.
    pub(in crate::discovery::engine) fn invalidate_proofs(
        &mut self,
        modules: BTreeSet<plan::ModuleId>,
        fallbacks: BTreeSet<(u32, u32)>,
    ) {
        self.capture_facts
            .invalidate_discovery_proofs(modules, fallbacks);
        self.note_mutation();
    }

    /// Gives `plan`'s modules their capture-lifetime numbers.
    pub(in crate::discovery::engine) fn number_modules(
        &mut self,
        plan: &mut plan::AttachPlan,
        modules: &[ReconciledModule],
        manifests: &[Manifest],
        pinned: &PinnedObjects,
    ) -> Result<Vec<SlotBindingLoss>> {
        let mut losses = self.drop_second_slots(plan, pinned);
        losses.extend(
            self.capture_facts
                .bind_plan_module_ids(plan, modules, manifests, pinned)?,
        );
        Ok(losses)
    }

    /// One function of one file is counted by one slot. Its hooks fire for
    /// every process that uses the file, so a second slot for it, under another
    /// id of the same file, would count each call twice. The one that counts
    /// already stays.
    fn drop_second_slots(
        &self,
        plan: &mut plan::AttachPlan,
        pinned: &PinnedObjects,
    ) -> Vec<SlotBindingLoss> {
        let objects: BTreeSet<PinnedObjectId> = plan.slots.iter().map(|slot| slot.object).collect();
        let first_id = pinned.first_id_of_each_file(&objects);
        if first_id.iter().all(|(id, first)| id == first) {
            return Vec::new();
        }
        let counted: BTreeSet<_> = self
            .plan
            .slots
            .iter()
            .filter(|slot| self.plan.is_active(slot.index))
            .map(plan::AttachKey::of)
            .collect();
        let mut slots: Vec<_> = plan
            .slots
            .iter()
            .filter(|slot| plan.is_active(slot.index) && first_id.contains_key(&slot.object))
            .collect();
        slots.sort_by_key(|slot| !counted.contains(&plan::AttachKey::of(slot)));
        let mut places = BTreeSet::new();
        let losses: Vec<_> = slots
            .iter()
            .filter(|slot| !places.insert((first_id[&slot.object], slot.file_offset)))
            .map(|slot| SlotBindingLoss {
                slot: slot.index,
                why: SlotLoss::SecondOnItsPlace,
            })
            .collect();
        for loss in &losses {
            plan.deactivate(loss.slot);
        }
        losses
    }

    /// [`Self::number_modules`] for the committed rows.
    pub(in crate::discovery::engine) fn number_committed_modules(
        &mut self,
        plan: &mut plan::AttachPlan,
        manifests: &[Manifest],
        pinned: &PinnedObjects,
    ) -> Result<Vec<SlotBindingLoss>> {
        self.capture_facts
            .bind_plan_module_ids(plan, &self.modules, manifests, pinned)
    }

    /// A committed row's object is missing from the candidate's pins.
    pub(in crate::discovery::engine) fn open_omission(
        &mut self,
        provenance: PinGapProvenance,
        skip: Skipped,
        gaps: &mut Vec<Skipped>,
        baseline: Option<PinnedTimingKey>,
    ) {
        self.capture_facts
            .file_pin_omission_gap(&self.plan, provenance, skip, gaps, baseline);
    }

    /// One observed interface selection; `true` when the bounded table is
    /// full. Recording always changes the history (a repeated tuple still
    /// raises its count), so it dirties the inputs.
    pub(in crate::discovery::engine) fn record_selection(
        &mut self,
        tuple: LiveSelectionTuple,
        matches_truncated: bool,
    ) -> bool {
        let truncated = self
            .capture_facts
            .record_selection(tuple, matches_truncated);
        self.note_mutation();
        truncated
    }

    /// What a selection returned was refused for this reason, so the
    /// published selection is truncated.
    pub(in crate::discovery::engine) fn record_refused_selection(&mut self, reason: &str) {
        self.capture_facts.record_refused_selection(reason);
        self.note_mutation();
    }

    /// Selection evidence was lost for this reason.
    pub(in crate::discovery::engine) fn record_selection_loss(&mut self, reason: &str) {
        self.capture_facts.record_selection_loss(reason);
        self.note_mutation();
    }

    /// Every function a returned selection table names. `true` when a name
    /// was unknown, so the provider's coverage no longer holds.
    pub(in crate::discovery::engine) fn record_selection_occurrences(
        &mut self,
        module: plan::ModuleId,
        provider: PinnedTimingKey,
        table: &ScannedTable,
    ) -> bool {
        let Some(table_file_offset) = table.file_offset else {
            return false;
        };
        let mut invalidates = false;
        {
            let history = self.capture_facts.visible_history_mut();
            let mut record = |name: &'static str, object: Option<(PinnedTimingKey, u64)>| {
                let Some(ordinal) =
                    crate::kinds::function_id(name).and_then(|ordinal| u16::try_from(ordinal).ok())
                else {
                    history.selection_truncated = true;
                    insert_selection_loss(
                        history,
                        "a selection table contained an unknown canonical function name",
                    );
                    invalidates = true;
                    return;
                };
                history.decoded.insert(DecodedOccurrence::Selection {
                    module,
                    provider: provider.clone(),
                    table_file_offset,
                    version: table.version,
                    ordinal,
                    name,
                    object,
                });
            };
            for name in &table.null_entries {
                record(name, None);
            }
            for entry in &table.entries {
                record(entry.name, Some((provider.clone(), entry.file_offset)));
            }
        }
        // Recording mutates merge-input history unconditionally (a
        // re-recorded occurrence still re-inserts), so it dirties.
        self.note_mutation();
        invalidates
    }
}
