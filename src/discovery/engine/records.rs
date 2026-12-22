//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

pub(super) use self::candidate_facts::*;
pub(super) use self::corroboration::*;
pub(super) use self::counter_outcome::*;
pub(super) use self::occurrences::*;
pub(super) use self::stale_views::*;
pub(crate) use self::table_claims::*;
impl Engine {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_candidate_inner(
        &mut self,
        session: &mut dyn EngineSession,
        mut candidate: LiveCandidate,
        additions_allowed: &mut bool,
        preflighted: bool,
        extra_views: &[&ProcessView],
        ended: Option<&PendingEndedPidRetirement>,
        exit_proven: Option<&BTreeSet<plan::ModuleId>>,
    ) -> Result<ApplyOutcome> {
        #[cfg(test)]
        if std::mem::take(&mut self.apply_knobs.fail_next_apply_for_test) {
            let reason = self
                .apply_knobs
                .fail_next_apply_reason_for_test
                .take()
                .unwrap_or("test-forced apply failure");
            bail!("{reason}");
        }
        #[cfg(test)]
        if self.apply_knobs.capture_candidates_for_test {
            // Pre-mutation apply seam: the exact candidate the entry
            // built, before the currency check or any mutation.
            self.apply_knobs
                .captured_candidates_for_test
                .push(CapturedCandidateForTest {
                    pinned: candidate.pinned.clone(),
                    modules: candidate.modules.clone(),
                });
        }
        #[cfg(feature = "h6-reexec-diagnostic")]
        let diagnostic_span = session.reexec_diagnostic().filter(|d| d.active()).map(|d| {
            d.begin(
                DiagnosticPhase::Apply,
                [
                    Some(candidate.delta.new.len() as u64),
                    Some(candidate.delta.replace.len() as u64),
                    Some(candidate.delta.retire.len() as u64),
                    Some(
                        (candidate.exec_preservations.len() + candidate.exec_completions.len())
                            as u64,
                    ),
                ],
            )
        });
        let mut outcome = ApplyOutcome::default();
        let carries_run_learned = candidate
            .modules
            .iter()
            .any(|module| module.scanned.view == Self::RUN_LEARNED_VIEW_ID);
        if crate::run::capture_diagnostics_on() && carries_run_learned {
            eprintln!(
                "p11scope: apply candidate carries run-learned tables: {} modules, delta +{}/~{}/-{}",
                candidate.modules.len(),
                candidate.delta.new.len(),
                candidate.delta.replace.len(),
                candidate.delta.retire.len(),
            );
        }
        if self.continuity_deferred || self.cancellation_requested() || session.mutation_stopped() {
            *additions_allowed = false;
            // Stop-time newcomers (item 6): the terminal drain runs after
            // the stop gate closed, so every candidate refuses here — but
            // the tick already admitted and scanned its newcomers above.
            // A scanned newcomer that mapped a provider and is dropped
            // unpublished must not vanish silently: its calls were never
            // observed. A fully scanned provider-free newcomer needs no
            // attach and leaves no mark (the live-tick `undone` predicate
            // below, reused over the refused views). Live deferrals retry
            // on a later tick, so only the stopping capture marks.
            if session.mutation_stopped()
                && extra_views.iter().any(|view| {
                    candidate
                        .modules
                        .iter()
                        .any(|module| module.scanned.view == view.id())
                })
            {
                self.mark_partial(
                    "live inventory transaction",
                    "a new process mapped a provider after the capture began stopping; its calls were not observed",
                );
            }
            if crate::run::capture_diagnostics_on() && carries_run_learned {
                eprintln!("p11scope: run-learned apply refused at stop gate");
            }
            return Ok(outcome);
        }
        // A pending batch owns the whole global candidate boundary, including
        // replacement-only candidates. Never replay this candidate after close.
        if self.retire.barrier_pending() {
            outcome.disposition = ApplyDisposition::Deferred;
            outcome
                .unpublished_views
                .extend(extra_views.iter().map(|view| view.id()));
            if crate::run::capture_diagnostics_on() && carries_run_learned {
                eprintln!(
                    "p11scope: run-learned apply deferred behind a pending global retirement"
                );
            }
            return Ok(outcome);
        }
        if !preflighted {
            self.lower_registered_retries(session, &mut candidate);
        }
        let targets: Vec<_> = candidate
            .delta
            .new
            .iter()
            .chain(&candidate.delta.replace)
            .cloned()
            .collect();
        let timing_owners = candidate_timing_owners(&candidate);
        let blocked_static = delta_blocked_static(
            &candidate.delta,
            &timing_owners,
            &candidate.plan.modules,
            &candidate.pinned,
        );
        #[cfg(feature = "h6-reexec-diagnostic")]
        let preflight_span = session.reexec_diagnostic().filter(|d| d.active()).map(|d| {
            d.begin(
                DiagnosticPhase::Preflight,
                [
                    Some(targets.len() as u64),
                    Some(u64::from(preflighted)),
                    None,
                    None,
                ],
            )
        });
        let preflight_start = crate::attach::monotonic_ns();
        let targets_ok = preflighted
            || session
                .preflight_targets(&targets, &candidate.pinned)
                .is_ok();
        #[cfg(feature = "h6-reexec-diagnostic")]
        if let Some(span) = preflight_span {
            span.finish(if targets_ok {
                DiagnosticOutcome::Ok
            } else {
                DiagnosticOutcome::Refused
            });
        }
        // A preflighted candidate paid nothing here: the span still records
        // (usually zero) so invocations count applications, not syscalls.
        self.stage_timings.span(
            crate::timing::StageKind::Attach,
            "apply_preflight",
            preflight_start,
            crate::attach::monotonic_ns(),
        );
        let admission = candidate_admission(
            &self.views,
            extra_views,
            &candidate.views,
            &self.loader_registry,
            &candidate.pinned,
            &self.pinned,
            targets_ok,
        );
        if !candidate.has_exec_receipts() {
            outcome.changed |= self.latch_candidate_ambiguity(&candidate.plan);
        }
        let generation_stale = !admission.stale_views.is_empty();
        outcome.stale_views = admission.stale_views;
        outcome.missing_contexts = admission.missing_contexts;
        outcome.newly_rejected_keys = admission.newly_rejected_keys;
        if !outcome.missing_contexts.is_empty() {
            outcome.note_blocked(blocked_static);
            *additions_allowed = false;
            self.mark_partial(
                "live discovery identity",
                "candidate identity conflicted with an active loader context; the context was selected for conservative retirement before rebuild",
            );
            if crate::run::capture_diagnostics_on() && carries_run_learned {
                eprintln!("p11scope: run-learned apply refused on loader-context conflict");
            }
            return Ok(outcome);
        }
        // Owned run-tree file learning (E1) runs before the generation
        // check below: the candidate's pins and modules are proven scan
        // facts, and a mapper that exits before mutation must still
        // teach the run its provider file (attach by file identity
        // covers every later mapper). The owned-run gate stands here,
        // before any proof work: outside owned runs this builds
        // nothing and names nothing (INV-2). Proofs build unnamed;
        // the consumer names each under its proving pidfd once a
        // stride credit is available, looking the view up in
        // committed then extra views — never a bare pid, so a
        // recycled pid is never named.
        if self.owned_run_pid.is_some() && matches!(self.scope, Scope::Cgroup { .. }) {
            let proofs: Vec<OwnedLearnProof> = candidate
                .modules
                .iter()
                .filter(|module| {
                    !module.scanned.tables.is_empty() || !module.scanned.interfaces.is_empty()
                })
                .filter_map(|module| {
                    if module.scanned.view == Self::CARRIED_VIEW_ID {
                        // Retired prover (its numeric ID already recycled): the
                        // row's tables still teach the run (E1 custody), but no
                        // pidfd survives to name the loader, so it resolves to
                        // the finite unknown exactly like an exited loader.
                        return Some(OwnedLearnProof {
                            view: Self::CARRIED_VIEW_ID,
                            path: module.scanned.path.clone(),
                            object: module.object,
                            loader_exe: None,
                            loader_unknown_reason: Some(
                                crate::fanotify::LOADER_EXE_UNREADABLE_REASON,
                            ),
                            module: module.scanned.clone(),
                        });
                    }
                    // The view must exist to prove (committed or
                    // newcomer): a module whose prover is already gone
                    // carries no pidfd to name under later, so it
                    // proves nothing this apply.
                    let proven = self
                        .views
                        .iter()
                        .any(|view| view.id() == module.scanned.view)
                        || extra_views
                            .iter()
                            .any(|view| view.id() == module.scanned.view);
                    if !proven {
                        return None;
                    }
                    Some(OwnedLearnProof {
                        view: module.scanned.view,
                        path: module.scanned.path.clone(),
                        object: module.object,
                        loader_exe: None,
                        loader_unknown_reason: None,
                        module: module.scanned.clone(),
                    })
                })
                .collect();
            #[cfg(test)]
            {
                self.owned_watch.note_proofs_built_for_test(proofs.len());
            }
            if !proofs.is_empty() {
                if crate::run::capture_diagnostics_on() {
                    eprintln!(
                        "p11scope: live apply proved {} run-learned files",
                        proofs.len(),
                    );
                }
                self.learn_owned_proofs_with_views(
                    &mut candidate.pinned,
                    &proofs,
                    extra_views,
                    None,
                );
            }
        }
        if generation_stale {
            outcome.note_blocked(blocked_static);
            *additions_allowed = false;
            // An apply aborted only by proven exits is the ordinary end
            // of those processes, not a discovery loss: every call was
            // already counted exactly, and the terminal drain settles the
            // links. Loud in -v, silent in the report. Anything with a
            // live generation — including a pid reused by a new process —
            // keeps the loud mark, as does any pending attach target: the
            // abort defers every target in the delta (a live view's as much
            // as a dead one's) and loses its module from `attach_gap_ms`,
            // so a newcomer that mapped a provider must never vanish
            // silently. Only an empty delta drops nothing.
            if stale_views_all_dead(&outcome.stale_views, &self.views, extra_views)
                && candidate.delta.new.is_empty()
                && candidate.delta.replace.is_empty()
                && stale_views_own_no_delta_target(&outcome.stale_views, &candidate)
            {
                // The mark stays silent but the publication inputs still
                // changed (the abort drops this candidate's mutations), so
                // the loader-plan cache goes, exactly as on the loud path.
                // The refusal disclosed nothing and mutated nothing.
                outcome.silent_proven_exit_abort = true;
                self.publish.forget_loader_plan();
                self.counters.noise.note_skip(
                    "live discovery generation",
                    "candidate generation exited before mutation; canonical identity, plan, and links were unchanged",
                );
            } else {
                self.mark_partial(
                    "live discovery generation",
                    "candidate generation changed before mutation; canonical identity, plan, and links were unchanged",
                );
            }
            if crate::run::capture_diagnostics_on() && carries_run_learned {
                eprintln!("p11scope: run-learned apply refused on stale generation");
            }
            return Ok(outcome);
        }
        if !admission.targets_ok {
            outcome.note_blocked(blocked_static);
            self.mark_partial(
                "live discovery transaction",
                "candidate preflight failed; canonical identity, plan, and links were unchanged",
            );
            if crate::run::capture_diagnostics_on() && carries_run_learned {
                eprintln!("p11scope: run-learned apply refused on target preflight");
            }
            return Ok(outcome);
        }
        // The last fallible preparation this candidate needs. Past the first
        // link mutation below there is no rollback and no early return, so
        // identity, planner, and history work all has to be proven here.
        self.preflight_candidate_publication(&candidate)?;
        let preservation_ok = !self.cancellation_requested()
            && !session.mutation_stopped()
            && candidate.exec_preservations.iter().all(|prepared| {
                self.views
                    .iter()
                    .find(|view| view.id() == prepared.view)
                    .is_some_and(|view| {
                        self.refresh_queue.get(&view.pid()).is_some_and(|request| {
                            request.owner == Some(prepared.view)
                                && request.serial == prepared.serial
                                && request.exec_binding.as_ref().is_some_and(|binding| {
                                    session.validate_preservation(
                                        &prepared.receipt,
                                        binding,
                                        view,
                                        prepared.serial,
                                        &candidate.pinned,
                                    )
                                })
                        })
                    })
            })
            && candidate.exec_completions.iter().all(|prepared| {
                self.views
                    .iter()
                    .find(|view| view.id() == prepared.view)
                    .is_some_and(|view| {
                        self.refresh_queue.get(&view.pid()).is_some_and(|request| {
                            request.owner == Some(prepared.view)
                                && request.serial == prepared.serial
                                && request.exec_binding.as_ref().is_some_and(|binding| {
                                    session.validate_completed_rearm(
                                        &prepared.receipt,
                                        binding,
                                        view,
                                        prepared.serial,
                                        &candidate.pinned,
                                    )
                                })
                        })
                    })
            })
            && !self.cancellation_requested()
            && !session.mutation_stopped();
        if !preservation_ok {
            self.continuity_deferred = true;
            *additions_allowed = false;
            self.mark_partial("live exec continuity", "current Session/request/target/health/frontier refused preservation before mutation; refresh remains pending");
            if crate::run::capture_diagnostics_on() && carries_run_learned {
                eprintln!("p11scope: run-learned apply refused on exec preservation");
            }
            return Ok(outcome);
        }
        if candidate.has_exec_receipts() {
            outcome.changed |= self.latch_candidate_ambiguity(&candidate.plan);
        }
        let selected: Vec<_> = candidate
            .delta
            .retire
            .iter()
            .chain(&candidate.delta.replace)
            .cloned()
            .collect();
        // An owned-run ExecRefresh retires only the owned child's own
        // stale entry slots: detaching them synchronously (exactly as an
        // exact-PID capture always did) lets the refresh tick complete
        // inside the pause deadline, so the loader re-arm corroborates
        // the new generation before release. The async worker round-trip
        // would park the tick incomplete and release the pause first,
        // losing the new generation's startup records.
        let owned_only = !selected.is_empty()
            && selected
                .iter()
                .all(|slot| self.slot_owned_by_run(slot, &candidate));
        // A pure owned retire (no same-apply reattach planned) has no
        // replacement cover by construction: the running owned child
        // loses live calls exactly like an unowned retire, so it fires.
        // An owned retire composed with same-apply reattach stays
        // silent — the paused ExecRefresh/static-to-exact generation
        // turnover, whose reattach carries the new generation.
        let live_global = ended.is_none()
            && (!owned_only
                || (candidate.delta.new.is_empty() && candidate.delta.replace.is_empty()));
        let detach_slots_start = crate::attach::monotonic_ns();
        // Coverage-retire witness: snapshot the live attached cover this
        // apply may detach, before any arm mutates the plan. Opened below
        // only when a pure-live global detach commits.
        let retire_snapshot = self.coverage_retire_snapshot(
            &*session,
            &candidate,
            &selected,
            live_global,
            detach_slots_start,
            exit_proven,
        );
        #[cfg(feature = "h6-reexec-diagnostic")]
        let detach_span = session.reexec_diagnostic().filter(|d| d.active()).map(|d| {
            d.begin(
                DiagnosticPhase::DetachSlots,
                [Some(selected.len() as u64), None, None, None],
            )
        });
        // Plan slots the ended original's whole-proof retirement detaches
        // although the candidate keeps them; deactivated once it succeeds.
        let mut ended_kept: Vec<u32> = Vec::new();
        let detach_slots_outcome = match ended.filter(|_| {
            candidate.delta.new.is_empty()
                && candidate.delta.replace.is_empty()
                && candidate.views.is_empty()
        }) {
            // The proof was minted for every linked slot when the view ended.
            // A plan that keeps some of those slots (a getter hook pinned by a
            // manifest outlives the view whose published table it attached)
            // retires a subset; mint the same proof for exactly that subset
            // from the retained owner, so its exit does not open a phantom
            // physical gap. Session revalidates the original group's end.
            // A kept slot that shares an attach group with retired ones (a
            // getter slot a scanned table of the same object also holds)
            // cannot detach alone without a group rebuild, and the ended
            // original can run none of them: the retired slots' whole
            // groups retire, and only those kept group mates are
            // deactivated with them. A kept slot in no retiring group stays.
            Some(ended) if !ended.proof.covers_exactly(&selected) => {
                match session.prepare_ended_pid_retirement(&ended.owner, &selected) {
                    Some(narrowed) => {
                        session.detach_ended_pid_slots(&selected, &ended.owner, &narrowed)
                    }
                    None => match ended.proof.group_closure(&selected) {
                        Some(linked) => {
                            ended_kept = linked
                                .iter()
                                .map(|slot| slot.index)
                                .filter(|index| !selected.iter().any(|slot| slot.index == *index))
                                .collect();
                            match session.prepare_ended_pid_retirement(&ended.owner, &linked) {
                                Some(closed) => {
                                    session.detach_ended_pid_slots(&linked, &ended.owner, &closed)
                                }
                                None => session.detach_ended_pid_slots(
                                    &linked,
                                    &ended.owner,
                                    &ended.proof,
                                ),
                            }
                        }
                        // Nothing retires (a pre-arm watch keeps every
                        // slot), or a selected slot is outside the proof:
                        // the kept slots stay linked and active.
                        None => {
                            session.detach_ended_pid_slots(&selected, &ended.owner, &ended.proof)
                        }
                    },
                }
            }
            Some(ended) => session.detach_ended_pid_slots(&selected, &ended.owner, &ended.proof),
            // Live/stop and publication checks already passed above. A
            // removal-only conservative candidate closes additions without
            // changing eligibility to retire its actually owned global links.
            // Session still rejects PID, stopped or ineligible ownership.
            None if ended.is_none() && owned_only && !session.global_retirement_blocking() => {
                session.detach_slots(&selected)
            }
            None if ended.is_none() => match session.begin_global_static_retirement(&selected) {
                Ok(Some(ticket)) => Ok(crate::attach::DetachOutcome {
                    pending: Some(ticket),
                    ..Default::default()
                }),
                Ok(None) => session.detach_slots(&selected),
                Err(error) => Err(error),
            },
            None => session.detach_slots(&selected),
        };
        #[cfg(feature = "h6-reexec-diagnostic")]
        if let Some(span) = detach_span {
            span.finish_result(&detach_slots_outcome);
        }
        // Coverage-retire witness: a committed pure-live global detach
        // opens its window here, before any later early return can skip
        // it. The pending path voids its planned reattach by construction
        // (the apply returns Deferred without attaching it), so it files
        // for every attached selected slot; the synchronous path excludes
        // the planned reattach here and files the stranded remainder
        // after the replace phase judges the outcome. Revivals close at
        // the end of their own apply; anything still open reads
        // open-ended at capture end.
        if detach_slots_outcome.is_ok()
            && let Some(snapshot) = &retire_snapshot
        {
            if matches!(&detach_slots_outcome, Ok(report) if report.pending.is_some()) {
                self.file_coverage_retire(snapshot, snapshot.cover(|_, _| true));
            } else {
                let planned = Self::planned_new_keys(&candidate);
                self.file_coverage_retire(
                    snapshot,
                    snapshot.cover(|index, key| {
                        !planned.contains(key) && !snapshot.replace_attempts.contains(&index)
                    }),
                );
            }
        }
        self.sync_physical_gap(session);
        self.stage_timings.span(
            crate::timing::StageKind::Attach,
            "detach_slots",
            detach_slots_start,
            crate::attach::monotonic_ns(),
        );
        if let Ok(report) = &detach_slots_outcome
            && let Some(ticket) = &report.pending
        {
            // Authority comes from the Session's actual extracted original
            // registrations, never from updated replacement descriptors or
            // unaccepted candidate additions. Retain pins/modules/history.
            for index in ticket.retired_slots() {
                if !self.plan.slots.iter().any(|slot| slot.index == *index) {
                    self.mark_partial("global native retirement", "a retired original registration has no historical plan slot; its ownership cannot grant replacement authority");
                }
                if self.plan.is_active(*index) {
                    self.plan.deactivate(*index);
                    self.publish.note_plan_moved();
                    outcome.changed = true;
                }
            }
            // Only historical providers that owned actual retired slots, and
            // unpublished newcomers, need fresh ordinary discovery. Existing
            // requests keep their exact owner, serial and first arrival time.
            let owners: BTreeSet<_> = self
                .plan
                .slots
                .iter()
                .filter(|slot| ticket.retired_slots().contains(&slot.index))
                .flat_map(|slot| slot.module_ids.iter().copied())
                .collect();
            let objects: BTreeSet<_> = self
                .plan
                .modules
                .iter()
                .filter(|module| owners.contains(&module.id))
                .map(|module| module.object)
                .collect();
            let views: BTreeSet<_> = self
                .modules
                .iter()
                .filter(|module| objects.contains(&module.object))
                .map(|module| module.scanned.view)
                .collect();
            let pids: BTreeSet<_> = self
                .views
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
                .skip(self.plan.slots.len())
                .map(|slot| slot.index)
                .collect();
            for index in unlinked {
                candidate.plan.deactivate(index);
            }
            candidate
                .plan
                .withdraw_unlinked_additions(self.plan.slots.len());
            if outcome.changed {
                self.note_facts_mutated();
            }
            self.retire.begin_barrier(ticket.clone());
            outcome.disposition = ApplyDisposition::Deferred;
            outcome
                .unpublished_views
                .extend(extra_views.iter().map(|view| view.id()));
            if crate::run::capture_diagnostics_on() && carries_run_learned {
                eprintln!(
                    "p11scope: run-learned apply deferred by a detach-pending global retirement"
                );
            }
            return Ok(outcome);
        }
        // The witness follow-up below needs the detach verdict after this
        // match moves the outcome: only a committed detach retires cover.
        let detach_committed = detach_slots_outcome.is_ok();
        let detach_failed = match detach_slots_outcome {
            Ok(report) => {
                for index in ended_kept {
                    // A pre-arm declared key keeps its real attach stamp:
                    // deactivation unresolves the key in the plan, and the
                    // ended original can run nothing after this instant,
                    // so its attach time and windows stand as they were.
                    if let Some(slot) = candidate.plan.slots.iter().find(|slot| slot.index == index)
                        && let Some(stamp) = session.slot_attached_at(index)
                    {
                        self.prearm_watch
                            .watches_mut()
                            .note_ended_pid_deactivation(plan::AttachKey::of(slot), stamp);
                    }
                    candidate.plan.deactivate(index);
                }
                self.apply_group_rebuild(
                    &mut candidate.plan,
                    &timing_owners,
                    &candidate.pinned,
                    report,
                    &mut outcome,
                );
                false
            }
            Err(_) => true,
        };
        if detach_failed {
            *additions_allowed = false;
            outcome.detach_failed = true;
            outcome.note_blocked(blocked_static.clone());
        }
        let may_add = *additions_allowed;
        // Whether the attach mutation for `delta.new` ran. A precheck that
        // finds a candidate generation already gone skips it (U-07).
        let mut new_targets_attached = may_add;
        // Whether the attach call itself ran (a counter growth refusal
        // still ran it): that consumes the learned staging, even when its
        // targets did not attach.
        let mut attach_ran = false;
        if !may_add {
            block_unperformed_static(
                &mut candidate.plan,
                &candidate.delta,
                &timing_owners,
                &candidate.pinned,
                &mut outcome,
            );
            if detach_failed {
                self.mark_partial(
                    "live discovery detach",
                    "a one-shot detach failed; additions and replacements were blocked for this cycle",
                );
            }
        } else {
            let candidate_views = candidate.views.clone();
            let mut generation_lost = false;
            #[cfg(feature = "h6-reexec-diagnostic")]
            let new_span = session.reexec_diagnostic().filter(|d| d.active()).map(|d| {
                d.begin(
                    DiagnosticPhase::NewAttach,
                    [Some(candidate.delta.new.len() as u64), None, None, None],
                )
            });
            let counter_growth = session.capture_policy().counter_mode().is_some();
            let attach_targets_start = crate::attach::monotonic_ns();
            let counter_reserve = counter_growth.then(|| self.counter_reserver());
            let attach = generation_checked_mutation(
                || process_views_are_current(&self.views, extra_views, &candidate_views),
                || {
                    if let Some(reserve) = counter_reserve.as_ref() {
                        counter_growth_attach_outcome(
                            session,
                            &mut candidate.plan,
                            &candidate.pinned,
                            reserve,
                        )
                    } else {
                        session.attach_targets(
                            &candidate.delta.new,
                            &candidate.pinned,
                            &self.prearm_watch.watches().ended_declared_keys(),
                        )
                    }
                },
            );
            self.stage_timings.span(
                crate::timing::StageKind::Attach,
                "attach_targets",
                attach_targets_start,
                crate::attach::monotonic_ns(),
            );
            #[cfg(feature = "h6-reexec-diagnostic")]
            if let Some(span) = new_span {
                span.finish(match &attach {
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
            let (attach, attach_stale) = match attach {
                GenerationMutation::PrecheckFailed => (None, true),
                GenerationMutation::Committed(result) => (Some(result), false),
                GenerationMutation::PostcheckFailed(result) => (Some(result), true),
            };
            generation_lost |= attach_stale;
            new_targets_attached = attach.is_some();
            attach_ran = attach.is_some();
            if counter_growth {
                // Counter growth stages the candidate plan append-only.
                // Refusals deactivate the fresh tail for withdrawal and
                // report PARTIAL with the refusal token; the published
                // prefix and its plan extent stay intact.
                match attach {
                    None => {
                        new_targets_attached = false;
                    }
                    Some(Ok((_, completed))) => {
                        outcome.record_completions(&candidate.delta.new, &timing_owners, completed);
                    }
                    Some(Err(error)) => {
                        for slot in &candidate.delta.new {
                            outcome.note_blocked_slot(
                                slot,
                                &timing_owners,
                                &candidate.plan.modules,
                                &candidate.pinned,
                            );
                            candidate.plan.deactivate(slot.index);
                        }
                        self.mark_partial(
                            "live counter growth",
                            &format!("counter bank growth refused: {error:#}"),
                        );
                        new_targets_attached = false;
                    }
                }
            } else if let Some(attach) = attach {
                match attach {
                    Ok((failed, completed)) => {
                        outcome.record_completions(&candidate.delta.new, &timing_owners, completed);
                        let failed_slots: Vec<_> = candidate
                            .delta
                            .new
                            .iter()
                            .filter(|slot| failed.contains(&slot.index))
                            .cloned()
                            .collect();
                        let detach_failed_slots_start = crate::attach::monotonic_ns();
                        let detach_failed_slots_outcome =
                            session.detach_failed_slots(&failed_slots);
                        self.sync_physical_gap(session);
                        self.stage_timings.span(
                            crate::timing::StageKind::Attach,
                            "detach_failed_slots",
                            detach_failed_slots_start,
                            crate::attach::monotonic_ns(),
                        );
                        let detach_clean = detach_failed_slots_outcome.is_ok();
                        match detach_failed_slots_outcome {
                            Ok(report) => self.apply_group_rebuild(
                                &mut candidate.plan,
                                &timing_owners,
                                &candidate.pinned,
                                report,
                                &mut outcome,
                            ),
                            Err(_) => {
                                *additions_allowed = false;
                                outcome.detach_failed = true;
                                self.mark_partial(
                                    "live discovery detach",
                                    "a partial new-slot detach failed once and was not retried",
                                );
                            }
                        }
                        // Fix6 A3: fd exhaustion waits, real
                        // failures die. Exhaustion-unfinished slots are
                        // withheld for a next-tick retry — deactivated,
                        // then excised so their keys leave the index and
                        // the next proven tick re-derives them through the
                        // ordinary path (the withhold vehicle) — instead
                        // of recording static failures. Withholding needs
                        // clean partial-link detach (a leftover link must
                        // never strand). Fix8 F1: excision must never
                        // shift a linked registration — cookies, Session
                        // links and stamps already froze the submitted
                        // indices — so only withheld cells strictly above
                        // the highest surviving active cell are
                        // reclaimed; the rest stay deactivated in place
                        // and retry there, never terminally failed.
                        let exhausted = session.attach_exhausted_slots();
                        let mut withheld = BTreeSet::new();
                        for slot in &failed_slots {
                            if detach_clean && exhausted.contains(&slot.index) {
                                withheld.insert(slot.index);
                                continue;
                            }
                            outcome.note_blocked_slot(
                                slot,
                                &timing_owners,
                                &candidate.plan.modules,
                                &candidate.pinned,
                            );
                            candidate.plan.deactivate(slot.index);
                        }
                        if !withheld.is_empty() {
                            // Withheld slots leave the delta, so committing
                            // this candidate no longer installs their cells:
                            // the next proven tick re-derives them as fresh
                            // delta entries through the ordinary path.
                            candidate
                                .delta
                                .new
                                .retain(|slot| !withheld.contains(&slot.index));
                            for index in &withheld {
                                candidate.plan.deactivate(*index);
                            }
                            // Only cells whose removal cannot shift a
                            // linked registration may go: strictly above
                            // the highest surviving active cell. Active
                            // here means possibly linked (completed this
                            // attach or earlier); every inactive survivor
                            // below was detached clean or never linked.
                            let highest_active = (0..candidate.plan.slots.len())
                                .rfind(|position| candidate.plan.is_active(*position as u32));
                            let safe: BTreeSet<u32> = withheld
                                .iter()
                                .copied()
                                .filter(|index| {
                                    highest_active.is_none_or(|top| (*index as usize) > top)
                                })
                                .collect();
                            let old_to_new = candidate
                                .plan
                                .excise_unlinked_tail_cells(self.plan.slots.len(), &safe);
                            for slot in candidate
                                .delta
                                .new
                                .iter_mut()
                                .chain(&mut candidate.delta.replace)
                                .chain(&mut candidate.delta.retire)
                            {
                                let new = old_to_new
                                    .get(slot.index as usize)
                                    .copied()
                                    .unwrap_or(u32::MAX);
                                debug_assert!(
                                    new != u32::MAX,
                                    "a surviving delta slot is never an excised cell"
                                );
                                if new != u32::MAX {
                                    slot.index = new;
                                }
                            }
                            // Cells the excise did not take stay
                            // deactivated in place and retry THERE: each
                            // is cleared for same-target revival on its
                            // own index, so the next rebuild re-derives
                            // the key into its own hole instead of
                            // burning a fresh cell per attempt. The key
                            // reoccupies its own retired index after
                            // clean detach — and withholding needed
                            // clean detach — so the clearance is sound
                            // without the two-tick proof. No static
                            // failure: every withheld slot pends.
                            let stuck: Vec<u32> = withheld
                                .iter()
                                .copied()
                                .filter(|index| {
                                    old_to_new.get(*index as usize).copied().unwrap_or(u32::MAX)
                                        != u32::MAX
                                })
                                .collect();
                            for index in &stuck {
                                let position =
                                    old_to_new.get(*index as usize).copied().unwrap_or(u32::MAX);
                                if position == u32::MAX {
                                    continue;
                                }
                                if let Some(slot) = candidate.plan.slots.get(position as usize) {
                                    // Remembered by key, not stamped on the
                                    // candidate: the post-apply revival
                                    // refresh re-derives the clearance from
                                    // the committed retired state plus this
                                    // map, so it survives every refresh and
                                    // needs no candidate-carried duplicate.
                                    let key = plan::AttachKey::of(slot);
                                    self.retire.note_withheld(key, position as usize);
                                }
                            }
                            self.publish.note_plan_moved();
                            self.mark_partial(
                                "live discovery attach",
                                "fd table exhausted attaching new slots; they wait for the next tick",
                            );
                        }
                    }
                    Err(_) => {
                        for slot in &candidate.delta.new {
                            outcome.note_blocked_slot(
                                slot,
                                &timing_owners,
                                &candidate.plan.modules,
                                &candidate.pinned,
                            );
                            candidate.plan.deactivate(slot.index);
                        }
                        self.mark_partial(
                            "live discovery attach",
                            "one or more new exact targets could not be attached",
                        );
                    }
                }
            }
            // Counter growth is append-only: replacements never run here
            // (the bank guard would refuse the empty attach). Non-empty
            // counter replacements keep flowing below and refuse honestly.
            if *additions_allowed
                && !generation_lost
                && (!counter_growth || !candidate.delta.replace.is_empty())
            {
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
                    || process_views_are_current(&self.views, extra_views, &candidate_views),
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
                generation_lost |= replacement_stale;
                match replacement {
                    Some(Ok(replacement)) => {
                        let ReplacementOutcome {
                            completed,
                            failed_detach,
                            rebuild,
                        } = replacement;
                        outcome.record_completions(
                            &candidate.delta.replace,
                            &timing_owners,
                            completed,
                        );
                        self.apply_group_rebuild(
                            &mut candidate.plan,
                            &timing_owners,
                            &candidate.pinned,
                            rebuild,
                            &mut outcome,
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
                                    &timing_owners,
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
                                &timing_owners,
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
                                &timing_owners,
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
                        self.request_replaced_owner_refresh(&candidate);
                    }
                }
            } else {
                for slot in &candidate.delta.replace {
                    outcome.note_blocked_slot(
                        slot,
                        &timing_owners,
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
                self.request_replaced_owner_refresh(&candidate);
            }
            if generation_lost {
                *additions_allowed = false;
            }
        }
        // Coverage-retire witness (follow-up): a replace attempt that ended
        // deactivated has no cover — its old links detached with `selected`
        // above and nothing replaced them — so the outcome files for the
        // original endpoint although intent excluded it early. The stranded
        // attempt matches its original endpoint by index; the window
        // attributes to the committed owner. Only when the detach
        // committed (a failed detach retires nothing). Replace slots only:
        // new-attach failures keep their existing accounting.
        if detach_committed && let Some(snapshot) = &retire_snapshot {
            let stranded: BTreeSet<u32> = candidate
                .delta
                .replace
                .iter()
                .filter(|slot| !candidate.plan.is_active(slot.index))
                .map(|slot| slot.index)
                .collect();
            if !stranded.is_empty() {
                self.file_coverage_retire(
                    snapshot,
                    snapshot.cover(|index, _| stranded.contains(&index)),
                );
            }
        }
        if new_targets_attached && !self.pause_owned_batch && !candidate.delta.new.is_empty() {
            // Provider slots attached while the child ran: whatever it
            // called before this attach went unobserved.
            let objects: BTreeSet<_> = candidate
                .delta
                .new
                .iter()
                .flat_map(|slot| slot.module_ids.iter())
                .filter_map(|id| {
                    candidate
                        .plan
                        .modules
                        .iter()
                        .find(|module| module.id == *id)
                        .map(|module| module.object)
                })
                .collect();
            let views: Vec<_> = candidate
                .modules
                .iter()
                .filter(|module| objects.contains(&module.object))
                .map(|module| module.scanned.view)
                .collect();
            self.loader.note_unpaused(views);
        }
        self.sync_physical_gap(session);
        self.finalize_candidate(
            session,
            candidate,
            extra_views,
            blocked_static,
            new_targets_attached,
            attach_ran,
            additions_allowed,
            &mut outcome,
        );
        self.sync_physical_gap(session);
        crate::attach::reexec_diagnostic::observe!(session, |diag| {
            diag.note(
                DiagnosticPhase::Apply,
                if outcome.accepted() {
                    DiagnosticOutcome::Accepted
                } else {
                    DiagnosticOutcome::Rejected
                },
                [
                    Some(
                        self.plan
                            .slots
                            .iter()
                            .filter(|s| self.plan.is_active(s.index))
                            .count() as u64,
                    ),
                    Some(self.plan.slots.len() as u64),
                    Some(outcome.static_failures.len() as u64),
                    Some(u64::from(outcome.detach_failed)),
                ],
            );
        });
        #[cfg(feature = "h6-reexec-diagnostic")]
        if let Some(span) = diagnostic_span {
            span.finish(if outcome.accepted() {
                DiagnosticOutcome::Accepted
            } else {
                DiagnosticOutcome::Rejected
            });
        }
        if crate::run::capture_diagnostics_on() && carries_run_learned {
            eprintln!(
                "p11scope: apply outcome for run-learned tables: accepted={} disposition={:?} \
                 static_failures={} detach_failed={} changed={}",
                outcome.accepted(),
                outcome.disposition,
                outcome.static_failures.len(),
                outcome.detach_failed,
                outcome.changed,
            );
        }
        self.close_revived_coverage_windows();
        Ok(outcome)
    }
}
#[cfg(test)]
impl Engine {}

mod apply_candidate;
mod batch_inner;
mod batch_test_helpers;
mod candidate_facts;
mod capture_facts;
mod corroboration;
mod counter_outcome;
mod drain;
mod occurrences;
mod publish_guards;
mod stale_views;
mod table_claims;
