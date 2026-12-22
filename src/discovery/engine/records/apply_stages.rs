//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/records.rs
//! Two stages of applying a candidate that stand on their own.

use super::*;

impl Engine {
    /// Attaches the replacement of every downgraded slot when `run`; otherwise,
    /// or when one fails, the slot has no link and is recorded as blocked.
    /// `true` when a process generation changed meanwhile.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::discovery::engine) fn replace_downgraded_targets(
        &mut self,
        session: &mut dyn EngineSession,
        candidate: &mut LiveCandidate,
        candidate_views: &BTreeSet<ProcessViewId>,
        extra_views: &[&ProcessView],
        timing_owners: &BTreeMap<plan::ModuleId, PinnedTimingKey>,
        run: bool,
        additions_allowed: &mut bool,
        outcome: &mut ApplyOutcome,
    ) -> bool {
        let mut generation_lost = false;
        if run {
            let detach_failures = session.detach_failures().len();
            #[cfg(feature = "h6-reexec-diagnostic")]
            let replace_span = session.reexec_diagnostic().filter(|d| d.active()).map(|d| {
                d.begin(
                    DiagnosticPhase::ReplaceAttach,
                    [Some(candidate.delta.replace.len() as u64), None, None, None],
                )
            });
            let replace_targets_start = crate::attach::monotonic_ns();
            let replacement = generation_checked_mutation(
                || process_views_are_current(self.view_table.views(), extra_views, candidate_views),
                || {
                    session.replace_targets(
                        &mut candidate.plan,
                        &candidate.delta.replace,
                        &candidate.pinned,
                    )
                },
            );
            self.stage_timings.span(
                crate::timing::StageKind::Attach,
                "replace_targets",
                replace_targets_start,
                crate::attach::monotonic_ns(),
            );
            #[cfg(feature = "h6-reexec-diagnostic")]
            if let Some(span) = replace_span {
                span.finish(match &replacement {
                    GenerationMutation::PrecheckFailed => DiagnosticOutcome::SerialChanged,
                    GenerationMutation::PostcheckFailed(_) => DiagnosticOutcome::SerialChanged,
                    GenerationMutation::Committed(result) => {
                        if result.is_ok() {
                            DiagnosticOutcome::Ok
                        } else {
                            DiagnosticOutcome::Error
                        }
                    }
                });
            }
            let (replacement, replacement_stale) = match replacement {
                GenerationMutation::PrecheckFailed => (None, true),
                GenerationMutation::Committed(result) => (Some(result), false),
                GenerationMutation::PostcheckFailed(result) => (Some(result), true),
            };
            generation_lost = replacement_stale;
            match replacement {
                Some(Ok(replacement)) => {
                    let ReplacementOutcome {
                        completed,
                        failed_detach,
                        rebuild,
                    } = replacement;
                    outcome.record_completions(&candidate.delta.replace, timing_owners, completed);
                    self.apply_group_rebuild(
                        &mut candidate.plan,
                        timing_owners,
                        &candidate.pinned,
                        rebuild,
                        outcome,
                    );
                    if failed_detach {
                        *additions_allowed = false;
                        outcome.detach_failed = true;
                        self.mark_partial(
                            "live discovery replacement",
                            "a partial replacement detach failed once and additions were blocked",
                        );
                    }
                    for slot in &candidate.delta.replace {
                        if !candidate.plan.is_active(slot.index) {
                            outcome.note_blocked_slot(
                                slot,
                                timing_owners,
                                &candidate.plan.modules,
                                &candidate.pinned,
                            );
                        }
                    }
                }
                Some(Err(_)) => {
                    for slot in &candidate.delta.replace {
                        outcome.note_blocked_slot(
                            slot,
                            timing_owners,
                            &candidate.plan.modules,
                            &candidate.pinned,
                        );
                    }
                    if session.detach_failures().len() > detach_failures {
                        *additions_allowed = false;
                        outcome.detach_failed = true;
                    }
                    self.mark_partial(
                        "live discovery replacement",
                        "one or more downgraded exact targets could not be replaced",
                    );
                }
                None => {
                    // The replacement precheck found a candidate generation
                    // gone. The old links went with `selected` above and
                    // nothing replaced them, so the targets must not stay
                    // active without a link (U-07). They are cells already
                    // accepted, so no ownership needs relabelling.
                    for slot in &candidate.delta.replace {
                        outcome.note_blocked_slot(
                            slot,
                            timing_owners,
                            &candidate.plan.modules,
                            &candidate.pinned,
                        );
                        candidate.plan.deactivate(slot.index);
                    }
                    if !candidate.delta.replace.is_empty() {
                        self.mark_partial(
                                "live discovery replacement",
                                "a process generation changed before downgraded exact targets were replaced; they were deactivated",
                            );
                    }
                    // The deactivated slots' surviving owners are refreshed
                    // later (A1), through the helper shared with the
                    // `else` branch below.
                    self.request_replaced_owner_refresh(candidate);
                }
            }
        } else {
            for slot in &candidate.delta.replace {
                outcome.note_blocked_slot(
                    slot,
                    timing_owners,
                    &candidate.plan.modules,
                    &candidate.pinned,
                );
                candidate.plan.deactivate(slot.index);
            }
            if !candidate.delta.replace.is_empty() {
                self.mark_partial(
                        "live discovery replacement",
                        "additions had already closed or a generation was lost before downgraded exact targets were replaced; they were deactivated",
                    );
            }
            // Same stranded-owner shape as the precheck `None` arm
            // above (#1): additions already closed, or the attach phase
            // lost a generation before the replacement precheck ran. A
            // retained owner that is neither stale nor newcomer would
            // otherwise never be rescanned.
            self.request_replaced_owner_refresh(candidate);
        }
        generation_lost
    }

    /// A detach left a global native retirement pending: the apply is deferred,
    /// the retired slots go inactive, and their owners and the unpublished
    /// newcomers are requested again.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::discovery::engine) fn defer_to_global_retirement(
        &mut self,
        ticket: &RetirementTicket,
        candidate: &mut LiveCandidate,
        extra_views: &[&ProcessView],
        outcome: &mut ApplyOutcome,
    ) {
        // Authority comes from the Session's actual extracted original
        // registrations, never from updated replacement descriptors or
        // unaccepted candidate additions. Retain pins/modules/history.
        for index in ticket.retired_slots() {
            if !self
                .publish
                .plan()
                .slots
                .iter()
                .any(|slot| slot.index == *index)
            {
                self.mark_partial("global native retirement", "a retired original registration has no historical plan slot; its ownership cannot grant replacement authority");
            }
            if self.publish.deactivate_slot(*index) {
                outcome.changed = true;
            }
        }
        // Only historical providers that owned actual retired slots, and
        // unpublished newcomers, need fresh ordinary discovery. Existing
        // requests keep their exact owner, serial and first arrival time.
        let owners: BTreeSet<_> = self
            .publish
            .plan()
            .slots
            .iter()
            .filter(|slot| ticket.retired_slots().contains(&slot.index))
            .flat_map(|slot| slot.module_ids.iter().copied())
            .collect();
        let objects: BTreeSet<_> = self
            .publish
            .plan()
            .modules
            .iter()
            .filter(|module| owners.contains(&module.id))
            .map(|module| module.object)
            .collect();
        let views: BTreeSet<_> = self
            .publish
            .modules()
            .iter()
            .filter(|module| objects.contains(&module.object))
            .map(|module| module.scanned.view)
            .collect();
        let pids: BTreeSet<_> = self
            .view_table
            .views()
            .iter()
            .filter(|view| views.contains(&view.id()))
            .map(ProcessView::pid)
            .chain(extra_views.iter().map(|view| view.pid()))
            .collect();
        let arrival = crate::attach::monotonic_ns();
        for pid in pids {
            self.request_refresh(pid, arrival);
        }
        let unlinked: Vec<_> = candidate
            .plan
            .slots
            .iter()
            .skip(self.publish.plan().slots.len())
            .map(|slot| slot.index)
            .collect();
        for index in unlinked {
            candidate.plan.deactivate(index);
        }
        candidate
            .plan
            .withdraw_unlinked_additions(self.publish.plan().slots.len());
        if outcome.changed {
            self.note_facts_mutated();
        }
        self.retire.begin_barrier(ticket.clone());
        outcome.disposition = ApplyDisposition::Deferred;
        outcome
            .unpublished_views
            .extend(extra_views.iter().map(|view| view.id()));
    }
}

impl LiveCandidate {
    /// The views that own no module with a planned link missing.
    pub(in crate::discovery::engine) fn fully_linked_views(
        &self,
        planned: &[plan::Slot],
    ) -> BTreeSet<ProcessViewId> {
        let linked: BTreeSet<_> = self
            .plan
            .slots
            .iter()
            .filter(|slot| self.plan.is_active(slot.index))
            .map(plan::AttachKey::of)
            .collect();
        let missing: BTreeSet<_> = planned
            .iter()
            .filter(|slot| !linked.contains(&plan::AttachKey::of(slot)))
            .flat_map(|slot| &slot.module_ids)
            .collect();
        let incomplete: BTreeSet<_> = self
            .plan
            .modules
            .iter()
            .filter(|module| missing.contains(&module.id))
            .map(|module| module.object)
            .collect();
        let mut views = self.views.clone();
        for module in &self.modules {
            if incomplete.contains(&module.object) {
                views.remove(&module.scanned.view);
            }
        }
        views
    }

    /// Every planned link is recorded as blocked, except those of the
    /// newcomers that this apply publishes.
    pub(in crate::discovery::engine) fn note_links_not_kept(
        &self,
        planned: &[plan::Slot],
        outcome: &mut ApplyOutcome,
    ) {
        let kept: BTreeSet<_> = self
            .modules
            .iter()
            .filter(|module| outcome.published_newcomers.contains(&module.scanned.view))
            .map(|module| module.object)
            .collect();
        let owners = candidate_timing_owners(self);
        for slot in planned {
            let mut publishers = self
                .plan
                .modules
                .iter()
                .filter(|module| slot.module_ids.contains(&module.id));
            if !publishers.any(|module| kept.contains(&module.object)) {
                outcome.note_blocked_slot(slot, &owners, &self.plan.modules, &self.pinned);
            }
        }
    }

    /// No new slot of this candidate has a link: each is recorded as blocked.
    pub(in crate::discovery::engine) fn block_new_slots(
        &mut self,
        owners: &BTreeMap<plan::ModuleId, PinnedTimingKey>,
        outcome: &mut ApplyOutcome,
    ) {
        for slot in &self.delta.new {
            outcome.note_blocked_slot(slot, owners, &self.plan.modules, &self.pinned);
            self.plan.deactivate(slot.index);
        }
    }
}
