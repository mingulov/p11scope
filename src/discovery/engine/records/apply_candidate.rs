//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/records.rs

use super::*;

impl Engine {
    pub(in crate::discovery::engine) fn apply_candidate(
        &mut self,
        session: &mut dyn EngineSession,
        candidate: LiveCandidate,
        additions_allowed: &mut bool,
        preflighted: bool,
        extra_views: &[&ProcessView],
    ) -> Result<ApplyOutcome> {
        self.apply_candidate_with_ended(
            session,
            candidate,
            additions_allowed,
            preflighted,
            extra_views,
            None,
            None,
        )
    }

    /// Applies a candidate built for one process: the arm of its loader, or
    /// something that one of its hooks reported. Another process that ended
    /// meanwhile must not refuse it, or on a busy machine hardly any passes.
    /// It keeps its rows until a tick retires it, and nothing new is attached
    /// for it. A capture that names one process keeps the strict rule.
    pub(in crate::discovery::engine) fn apply_candidate_for(
        &mut self,
        session: &mut dyn EngineSession,
        candidate: LiveCandidate,
        additions_allowed: &mut bool,
        subject: ProcessViewId,
    ) -> Result<ApplyOutcome> {
        self.apply_candidate_fully(
            session,
            candidate,
            additions_allowed,
            false,
            &[],
            None,
            None,
            Some(subject),
        )
    }

    /// `exit_proven`: modules whose every committed mapper the
    /// conservative replay proved exited by its original-process pin
    /// (`None` for every other apply). Only those can park a zero-mapper
    /// retire instead of opening a lossy window.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::discovery::engine) fn apply_candidate_with_ended(
        &mut self,
        session: &mut dyn EngineSession,
        candidate: LiveCandidate,
        additions_allowed: &mut bool,
        preflighted: bool,
        extra_views: &[&ProcessView],
        ended: Option<&PendingEndedPidRetirement>,
        exit_proven: Option<&BTreeSet<plan::ModuleId>>,
    ) -> Result<ApplyOutcome> {
        self.apply_candidate_fully(
            session,
            candidate,
            additions_allowed,
            preflighted,
            extra_views,
            ended,
            exit_proven,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_candidate_fully(
        &mut self,
        session: &mut dyn EngineSession,
        candidate: LiveCandidate,
        additions_allowed: &mut bool,
        preflighted: bool,
        extra_views: &[&ProcessView],
        ended: Option<&PendingEndedPidRetirement>,
        exit_proven: Option<&BTreeSet<plan::ModuleId>>,
        subject: Option<ProcessViewId>,
    ) -> Result<ApplyOutcome> {
        let mut outcome = self.apply_candidate_inner(
            session,
            candidate,
            additions_allowed,
            preflighted,
            extra_views,
            ended,
            exit_proven,
            subject,
        );
        if let Ok(outcome) = &mut outcome {
            let left = &outcome.left_newcomers;
            outcome
                .published_newcomers
                .retain(|view| !left.contains(view));
            outcome.unpublished_views.extend(left);
        }
        // Every application funnels through here, so the revival
        // clearance the next merge reads is always fresh — including
        // after a failed application, whose links may still have moved.
        self.refresh_revivable(session);
        // A parked zero-mapper retire whose provider is mapped again
        // discloses from its detach instant; the same apply's re-attach
        // (if any) closes it at once. Every application funnels here,
        // including the early returns that skip the in-apply close.
        if self.promote_remapped_coverage_retires() {
            self.close_revived_coverage_windows();
        }
        outcome
    }

    /// The one complete finalization for a candidate whose links were already
    /// mutated. It never short-circuits and never returns: a lost generation
    /// downgrades the disposition and cleans up, it does not unwind.
    ///
    /// An inventory newcomer (`extra_views`) is published whole or not at all
    /// (U-07). Its links attach only in this apply (`planned` names them all),
    /// so it is published when every one of them is in place, also when
    /// another process of the same candidate ended meanwhile. The caller then
    /// has to retain its view (`published_newcomers`), or the committed
    /// modules would name a view that nothing holds. A newcomer with a link
    /// missing, or one whose attach never ran, commits none of its sources;
    /// any link it got is detached, and it is reported in
    /// `unpublished_views` so that the caller requests it again.
    ///
    /// Any other new target the mutation never attached is left inactive,
    /// never published as a live link: an active slot is keyed, so no later
    /// candidate would re-add it. That runs after the lost and unpublished
    /// sources are dropped, so a cell this candidate allocated for them keeps
    /// no owner, and before the selection checks, so no table counts it as
    /// attached.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::discovery::engine) fn finalize_candidate(
        &mut self,
        session: &mut dyn EngineSession,
        mut candidate: LiveCandidate,
        extra_views: &[&ProcessView],
        planned: &[plan::Slot],
        new_targets_attached: bool,
        attach_ran: bool,
        additions_allowed: &mut bool,
        outcome: &mut ApplyOutcome,
    ) {
        let loader_plan = candidate
            .loader_plan_proof
            .take()
            .map(|proof| (proof, candidate.plan.clone()));
        // Publication-deferral leg 1: nothing dirtied the merge inputs
        // between the last merge and this commit. Every merge-input
        // mutation (scans, loss markers, evictions, selection recording,
        // counter pushes, snapshot restores) bumps the revision, so
        // equality with the last published revision proves the inputs
        // below are still what that merge folded. Snapshotted at entry:
        // this commit's own dirty must not satisfy its own gate.
        let revision_before_commit = self.publish.revision();
        let selection_pending = candidate.selection_admission.take();
        outcome.stale_views =
            stale_process_views(self.view_table.views(), extra_views, &candidate.views);
        let retired = !outcome.stale_views.is_empty();
        if retired || !new_targets_attached {
            let linked = if new_targets_attached {
                candidate.fully_linked_views(planned)
            } else {
                BTreeSet::new()
            };
            (outcome.published_newcomers, outcome.unpublished_views) = extra_views
                .iter()
                .map(|view| view.id())
                .filter(|view| !outcome.stale_views.contains(view))
                .partition(|view| linked.contains(view));
        } else {
            outcome.published_newcomers = extra_views
                .iter()
                .map(|view| view.id())
                .filter(|view| candidate.views.contains(view))
                .collect();
        }
        if retired {
            *additions_allowed = false;
            candidate.note_links_not_kept(planned, outcome);
            let dropped: BTreeSet<_> = outcome
                .stale_views
                .union(&outcome.unpublished_views)
                .copied()
                .collect();
            self.retire_stale_candidate_sources(session, &mut candidate, &dropped, &mut *outcome);
            self.mark_partial(
                "live discovery generation",
                "a process generation changed after link mutation; its targets were retired before context cleanup",
            );
        } else if !outcome.unpublished_views.is_empty() {
            let unpublished = outcome.unpublished_views.clone();
            // A checked-clean newcomer (fully scanned, no reconciled
            // modules) carries no pins, modules or links, so leaving it
            // unpublished undoes no attach or publish work; only views with
            // reconciled modules still have work outstanding. Their own scan
            // skips, if any, already cover unverified content. Read before
            // retire drops the unpublished views' modules below.
            let undone = unpublished.iter().any(|view| {
                candidate
                    .modules
                    .iter()
                    .any(|module| module.scanned.view == *view)
            });
            self.retire_stale_candidate_sources(
                session,
                &mut candidate,
                &unpublished,
                &mut *outcome,
            );
            if undone {
                self.mark_partial(
                    "live inventory transaction",
                    "additions were blocked; newly observed process generations were left unpublished for a later tick",
                );
            }
        }
        if !new_targets_attached {
            let owners = candidate_timing_owners(&candidate);
            let unattached: Vec<_> = candidate
                .delta
                .new
                .iter()
                .filter(|slot| candidate.plan.is_active(slot.index))
                .cloned()
                .collect();
            for slot in &unattached {
                outcome.note_blocked_slot(
                    slot,
                    &owners,
                    &candidate.plan.modules,
                    &candidate.pinned,
                );
                candidate.plan.deactivate(slot.index);
            }
            if !unattached.is_empty() {
                self.mark_partial(
                    "live discovery attach",
                    "a process generation changed before new exact targets were attached; they were deactivated for a later attempt",
                );
            }
        }
        if let Some(pending) = selection_pending {
            let target_keys: BTreeSet<_> = pending
                .table
                .targets
                .iter()
                .map(|target| plan::AttachKey {
                    object: target.object,
                    file_offset: target.file_offset,
                })
                .collect();
            let table_survives =
                candidate
                    .selection_tables
                    .get(&pending.key)
                    .is_some_and(|table| {
                        table.object == pending.table.object
                            && table.file_offset == pending.table.file_offset
                            && same_selection_target_set(&table.targets, &pending.table.targets)
                    });
            let targets_survive = pending.table.targets.iter().all(|target| {
                let key = plan::AttachKey {
                    object: target.object,
                    file_offset: target.file_offset,
                };
                candidate
                    .plan
                    .slots
                    .iter()
                    .find(|slot| slot.object == key.object && slot.file_offset == key.file_offset)
                    .is_some_and(|slot| candidate.plan.is_active(slot.index))
            });
            if table_survives && targets_survive {
                outcome.selection_authorized = true;
            } else {
                let inventory_keys: BTreeSet<_> = self
                    .publish
                    .plan()
                    .slots
                    .iter()
                    .filter(|slot| self.publish.plan().is_active(slot.index))
                    .map(|slot| plan::AttachKey {
                        object: slot.object,
                        file_offset: slot.file_offset,
                    })
                    .collect();
                for slot in &mut candidate.plan.slots {
                    let key = plan::AttachKey {
                        object: slot.object,
                        file_offset: slot.file_offset,
                    };
                    if target_keys.contains(&key)
                        && inventory_keys.contains(&key)
                        && let Some(previous) = self.publish.plan().slots.iter().find(|previous| {
                            previous.object == key.object && previous.file_offset == key.file_offset
                        })
                    {
                        *slot = previous.clone();
                    }
                }
                let detach: Vec<_> = candidate
                    .delta
                    .new
                    .iter()
                    .filter(|slot| {
                        let key = plan::AttachKey {
                            object: slot.object,
                            file_offset: slot.file_offset,
                        };
                        target_keys.contains(&key)
                            && !inventory_keys.contains(&key)
                            && candidate.plan.is_active(slot.index)
                    })
                    .cloned()
                    .collect();
                let detach_selection_start = crate::attach::monotonic_ns();
                let detach_selection_outcome = session.detach_failed_slots(&detach);
                self.sync_physical_gap(session);
                self.stage_timings.span(
                    crate::timing::StageKind::Attach,
                    "detach_selection",
                    detach_selection_start,
                    crate::attach::monotonic_ns(),
                );
                match detach_selection_outcome {
                    Ok(report) => {
                        let owners = candidate_timing_owners(&candidate);
                        self.apply_group_rebuild(
                            &mut candidate.plan,
                            &owners,
                            &candidate.pinned,
                            report,
                            &mut *outcome,
                        );
                    }
                    Err(_) => {
                        self.mark_partial(
                            "live interface selection",
                            "a refused selection table could not detach one-shot additions",
                        );
                    }
                }
                for slot in detach {
                    candidate.plan.deactivate(slot.index);
                }
                candidate.selection_claims.retain(|claim, value| {
                    selection_table_key(claim) != pending.key
                        || pending.previous_claims.get(claim) == Some(value)
                });
                if candidate.selection_tables.contains_key(&pending.key) {
                    if let Some(previous) = pending.previous_tables.get(&pending.key) {
                        candidate
                            .selection_tables
                            .insert(pending.key.clone(), previous.clone());
                    } else {
                        candidate.selection_tables.remove(&pending.key);
                    }
                }
                self.refuse_selection_authority_for(
                    &pending.key,
                    "a selection table did not survive exact admission and attachment",
                );
            }
        }
        let failed_manifest_tables: Vec<_> = candidate
            .manifest_selection_admissions
            .iter()
            .filter(|table| {
                table.targets.iter().any(|target| {
                    candidate
                        .plan
                        .slots
                        .iter()
                        .find(|slot| {
                            slot.object == target.object && slot.file_offset == target.file_offset
                        })
                        .is_none_or(|slot| !candidate.plan.is_active(slot.index))
                })
            })
            .cloned()
            .collect();
        if !failed_manifest_tables.is_empty() {
            let failed_sources: BTreeSet<_> = failed_manifest_tables
                .iter()
                .map(|table| table.source)
                .collect();
            let live_tables = selection_tables_from_claims(&candidate.selection_claims);
            let mut surviving_names = BTreeMap::<plan::AttachKey, BTreeSet<&'static str>>::new();
            for target in candidate
                .manifest_selection_admissions
                .iter()
                .filter(|table| !failed_sources.contains(&table.source))
                .flat_map(|table| &table.targets)
                .chain(live_tables.values().flat_map(|table| &table.targets))
            {
                surviving_names
                    .entry(plan::AttachKey {
                        object: target.object,
                        file_offset: target.file_offset,
                    })
                    .or_default()
                    .insert(target.name);
            }
            let affected_keys: BTreeSet<_> = failed_manifest_tables
                .iter()
                .flat_map(|table| &table.targets)
                .map(|target| plan::AttachKey {
                    object: target.object,
                    file_offset: target.file_offset,
                })
                .collect();
            let mut rollback_keys = BTreeSet::new();
            for key in affected_keys {
                let names = surviving_names.get(&key);
                let inventory = candidate.manifest_inventory_slots.get(&key);
                if inventory.is_none() && names.is_none_or(BTreeSet::is_empty) {
                    rollback_keys.insert(key);
                    continue;
                }
                let Some(slot) =
                    candidate.plan.slots.iter_mut().find(|slot| {
                        slot.object == key.object && slot.file_offset == key.file_offset
                    })
                else {
                    continue;
                };
                if let Some(inventory) = inventory {
                    slot.names.clone_from(&inventory.names);
                    slot.aliased = inventory.aliased;
                } else {
                    slot.names.clear();
                    slot.aliased = false;
                }
                if let Some(names) = names {
                    slot.names.extend(names.iter().copied().map(str::to_string));
                    slot.names.sort();
                    slot.names.dedup();
                    slot.aliased = slot.names.len() >= 2;
                }
            }
            let rollback: Vec<_> = candidate
                .plan
                .slots
                .iter()
                .filter(|slot| {
                    rollback_keys.contains(&plan::AttachKey {
                        object: slot.object,
                        file_offset: slot.file_offset,
                    }) && candidate.plan.is_active(slot.index)
                })
                .cloned()
                .collect();
            let detach_rollback_start = crate::attach::monotonic_ns();
            let detach_rollback_outcome = session.detach_failed_slots(&rollback);
            self.sync_physical_gap(session);
            self.stage_timings.span(
                crate::timing::StageKind::Attach,
                "detach_rollback",
                detach_rollback_start,
                crate::attach::monotonic_ns(),
            );
            match detach_rollback_outcome {
                Ok(report) => {
                    let owners = candidate_timing_owners(&candidate);
                    self.apply_group_rebuild(
                        &mut candidate.plan,
                        &owners,
                        &candidate.pinned,
                        report,
                        &mut *outcome,
                    );
                }
                Err(_) => {
                    self.mark_partial(
                        "offline interface selection",
                        "a failed manifest selection table could not detach its successful prefix",
                    );
                }
            }
            for slot in rollback {
                candidate.plan.deactivate(slot.index);
            }
            self.mark_partial(
                "offline interface selection",
                "a manifest selection table failed indivisible attachment and was rolled back",
            );
        }
        // PC-1: a candidate whose additions never ran — a closed tick, a
        // conservative replay, a generation lost before the attach — gives
        // back the cells it allocated for them. No link ever pointed at them,
        // so no count can be in them. Kept, they burned the capture-lifetime
        // budget: every conservative replay after an ordinary process exit
        // allocated one more cell per listed-but-inactive endpoint.
        let slots_before_withdraw = candidate.plan.slots.len();
        if !new_targets_attached {
            candidate
                .plan
                .withdraw_unlinked_additions(self.publish.plan().slots.len());
        }
        let withdrew = candidate.plan.slots.len() != slots_before_withdraw;
        self.publish.fold_skips_into(&mut candidate.plan);
        let plan_reproduced = candidate.plan == *self.publish.plan();
        outcome.changed |= !plan_reproduced;
        // Publication-deferral leg 2: this commit reproduces every merge
        // input it installs, compared after all finalize mutations
        // (retirement, selection, manifest rollback, withdrawal and the
        // counter fold above) so none of them can escape the gate. The
        // plan comparison is full equality, synced fields included.
        // The deep comparisons are shared with the stability check
        // below; each side's provenance short-circuits first so plain
        // inventory candidates skip them entirely.
        let stabilizes_provenance = candidate.built_by_full_rebuild
            && !withdrew
            && candidate.plan.matches_for_stability(self.publish.plan());
        let commit_provenance = loader_plan.is_some();
        let (
            modules_reproduced,
            corroboration_reproduced,
            fallbacks_reproduced,
            claims_reproduced,
            tables_reproduced,
        ) = if stabilizes_provenance || commit_provenance {
            (
                candidate.modules == self.publish.modules(),
                candidate.corroboration == self.publish.scan_counters().corroboration,
                candidate.manifest_fallbacks == self.publish.scan_counters().manifest_fallbacks,
                candidate.selection_claims == *self.selection.claims(),
                candidate.selection_tables == *self.selection.tables(),
            )
        } else {
            (false, false, false, false, false)
        };
        // The pin walks differ: stability needs the whole store to
        // match, deferral only the committed pins (the derivation
        // retains merge-invisible extras). Each runs under its own
        // provenance so neither side pays for the other.
        let pins_reproduced = commit_provenance
            && Self::pins_match_for_deferral(&candidate.pinned, self.publish.pinned());
        let table_flags_reproduced = commit_provenance
            && Self::table_flags_match_for_deferral(&candidate.modules, self.publish.modules());
        let commit_reproduced = commit_provenance
            && plan_reproduced
            && modules_reproduced
            && corroboration_reproduced
            && fallbacks_reproduced
            && claims_reproduced
            && tables_reproduced
            && pins_reproduced
            && table_flags_reproduced;
        // Committing a full rebuild with no post-build withdrawal installs
        // rebuild output only when the candidate actually converged: the
        // rebuild reads committed-plan reuse state, so a commit can move it
        // (surfaces, ordinals) and the next rebuild may differ. Verify by
        // comparison instead of assuming a fixpoint.
        let stabilizes = stabilizes_provenance
            && modules_reproduced
            && corroboration_reproduced
            && fallbacks_reproduced
            && claims_reproduced
            && tables_reproduced
            && Self::pins_match_for_stability(&candidate.pinned, self.publish.pinned());
        if crate::run::capture_diagnostics_on()
            && candidate
                .modules
                .iter()
                .any(|module| module.scanned.view == Self::RUN_LEARNED_VIEW_ID)
        {
            eprintln!(
                "p11scope: committing candidate with run-learned tables: {} plan slots",
                candidate.plan.slots.len(),
            );
        }
        // Cached commits clone the rows unchanged: row naming is
        // identical and releases/allocations maintain the held set
        // incrementally, so the O(M+R) rebuild is skipped (INV-2) and
        // the carrier-drop cache stays qualified. Any full rebuild
        // refreshes both sets as before.
        let modules_unchanged = candidate.modules_unchanged;
        self.publish.commit(CommittedState {
            plan: candidate.plan,
            pinned: candidate.pinned,
            modules: candidate.modules,
            corroboration: candidate.corroboration,
            manifest_fallbacks: candidate.manifest_fallbacks,
        });
        if modules_unchanged {
            #[cfg(test)]
            {
                self.publish.held_refresh_skipped_for_test =
                    self.publish.held_refresh_skipped_for_test.saturating_add(1);
            }
        } else {
            self.refresh_held_view_ids();
        }
        self.selection.commit(
            &self.publish.plan().modules,
            candidate.selection_claims,
            candidate.selection_tables,
        );
        self.publish.note_commit(stabilizes);
        if candidate.built_by_full_rebuild && (new_targets_attached || planned.is_empty()) {
            self.publish.note_no_hook_held_back();
        }
        // Publication deferral: a proved loader transaction whose commit
        // reproduces every merge input it installs (leg 2 above), with
        // nothing else dirtied since the last merge (leg 1: the revision
        // is still what that merge published), leaves the post-commit
        // merge inputs identical to the last merge's. The merge folds are
        // idempotent on identical inputs, so the merge and projection are
        // redundant with the batch tail's. With nothing retired or
        // unpublished, its links attached, merge inputs resolvable and no
        // newly recorded loss, invalidate the planning proof and mark the
        // revision published exactly as a no-op merge would. Anything else
        // publishes per commit, and skip recording runs on both paths.
        let skips_changed = self.record_publication_skips();
        #[cfg(not(test))]
        let deferral_disabled = false;
        #[cfg(test)]
        let deferral_disabled = self.publish_deferral_disabled();
        let defer_publication = commit_reproduced
            && revision_before_commit == self.publish.published_revision()
            && !self.publish.is_staged()
            && outcome.stale_views.is_empty()
            && outcome.unpublished_views.is_empty()
            && new_targets_attached
            && !skips_changed
            && self
                .publish
                .capture_facts()
                .resolve_merge_inputs(
                    self.publish.plan(),
                    self.publish.pinned(),
                    self.publish.modules(),
                    self.inputs.manifests(),
                    self.inputs.manifest_ordinals(),
                )
                .is_ok()
            && !deferral_disabled;
        // A failed or staged publication cannot keep an earlier planning
        // proof alive. Successful stationary loader finalization may reseed.
        self.publish.forget_loader_plan();
        let publication = if defer_publication {
            // Tripwire: the only revision bump between the leg-1 snapshot
            // and this gate is the commit's own install, so a future bump
            // inserted in between fails loudly instead of deferring over
            // dirtied inputs.
            debug_assert_eq!(self.publish.revision(), revision_before_commit + 1);
            self.publish.mark_published();
            Ok(())
        } else {
            self.merge_and_project_capture_facts()
        };
        outcome.disposition = candidate_publication_disposition(retired, &publication);
        // Only an accepted candidate whose attach call ran consumed the
        // learned staging: it was built from the current pins (staging
        // never runs inside a tick or an apply), so the latch clears here
        // and nowhere else. Refused, deferred and early-returning
        // refreshes, and an accept with additions blocked, leave it set.
        // A counter growth refusal ran the call: the latch clears, and the
        // unattached provider stays covered per file by the hold's
        // `provider_object_attached` and the watchdog-loss row. A staged file
        // that changed was left out and is still to be attached.
        if outcome.disposition == ApplyDisposition::Accepted && attach_ran && !outcome.left_out {
            self.learn.note_staging_attached();
        }
        if publication.is_err() {
            // The preflight proved this for the whole candidate, so only the
            // cleaned subset can still refuse. Keep the committed state and
            // drop to conservative authority rather than unwinding.
            self.mark_partial(
                "live discovery evidence",
                "the retired candidate's provider history could not be published",
            );
        }
        if let Some((proof, plan)) = loader_plan
            && outcome.disposition == ApplyDisposition::Accepted
            && new_targets_attached
            && extra_views.is_empty()
            && !self.publish.is_staged()
            && self.publish.is_current()
            && self.publish.revision() == proof.revision.saturating_add(1)
            && *self.publish.plan() == proof.published_plan
            && *self.publish.discovery() == proof.discovery
        {
            // Publication invalidates first. Only this proved unchanged
            // accepted transaction can carry the exact raw plan forward.
            self.publish.keep_loader_plan(
                plan,
                self.selection.broad_admit(),
                self.selection.counter_hint(),
            );
        }
        outcome.selection_authorized &= outcome.disposition == ApplyDisposition::Accepted;
        // The commit pays what it attached before its caller owes what it
        // blocked itself.
        self.settle_attach_debt(session, None);
    }
    #[allow(clippy::too_many_arguments)]
    pub(in crate::discovery::engine) fn apply_unowned_publication(
        &mut self,
        table: ScannedTable,
        header_available: bool,
        position: usize,
        record: &DiscoveryRecord,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
        subject: &str,
    ) -> Result<DiscoveryRecordOutcome, LoaderStepError> {
        self.note_publication_availability(subject, record, table.version, header_available);
        self.note_unowned_publication(subject, &table);
        if self.graph.finishing() {
            self.mark_partial(
                "live export discovery",
                "a publication lowered after the terminal stop was not admitted; its objects were not pinned",
            );
            return Ok(DiscoveryRecordOutcome::applied(false, false));
        }
        let mut targets = BTreeMap::<ObjectKey, String>::new();
        for entry in &table.entries {
            targets
                .entry(entry.object)
                .or_insert_with(|| entry.object_path.clone());
        }
        let mut lowered = Vec::new();
        for (key, path) in targets {
            let mut observed = table.clone();
            observed.entries.retain(|entry| entry.object == key);
            observed.unpinned.extend(
                table
                    .entries
                    .iter()
                    .filter(|entry| entry.object != key)
                    .map(|entry| Skipped {
                        subject: entry.name.to_string(),
                        reason: crate::discovery::scan::SPLIT_TABLE_REASON.to_string(),
                    }),
            );
            observed.file_offset = None;
            // A getter returned each part, so a scan that cannot see it does not
            // end it, and it is no rival of the file's own table. It names
            // nothing all the same: see `ScannedTable::is_split`.
            observed.live_return = true;
            observed.manifest_supported = false;
            observed.walk = "known_prefix";
            let view = &self.view_table.views()[position];
            lowered.push(ScannedModule {
                table_decode_attempted: false,
                key_is_identity: false,
                module_hint: None,
                mapped_identity: None,
                double_loaded: false,
                same_file_loads: 1,
                pre_copy_up: None,
                view: view.id(),
                mount_namespace: view.mount_namespace(),
                key,
                path,
                tables_scan_finished: false,
                tables_decode_stopped: false,
                decoder_abi: None,
                exports: Vec::new(),
                tables: vec![observed],
                interfaces: Vec::new(),
            });
        }
        // Acquire-all-then-apply: every target's handle before any
        // application. On a budget wait the collected pins drop, nothing
        // applies, and the record restores for the next pass — never a
        // partial apply, never a double apply.
        let mut pinned = Vec::new();
        for module in &lowered {
            let (pins, pin_skips) = self
                .pin_lowered_module(module, position, record.hook_ts_ns)
                .map_err(|error| {
                    classify_loader_step_error(
                        LoaderStep::Pin,
                        LoaderHelper::PinRevalidate,
                        format!("{error:#}"),
                    )
                })?;
            if pins_waited_for_handles_budget(&pin_skips) {
                return Ok(DiscoveryRecordOutcome::HandlesDeferred);
            }
            pinned.push((pins, pin_skips));
        }
        let mut changed = false;
        let mut complete = true;
        for (module, (pins, pin_skips)) in lowered.into_iter().zip(pinned) {
            let outcome = self.apply_pinned_lowered_module(
                module,
                pins,
                pin_skips,
                position,
                record.hook_ts_ns,
                session,
                additions_allowed,
                pending_views,
            )?;
            changed |= outcome.changed();
            complete &= outcome.required_complete();
        }
        Ok(DiscoveryRecordOutcome::applied(changed, complete))
    }
}
