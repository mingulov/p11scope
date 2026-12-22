//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/retire.rs

use super::*;

/// Named gap for processes held back from admission: fixed text, so the
/// published output keeps one entry however many processes are held.
pub(in crate::discovery::engine) const HELD_BACK_SUBJECT: &str = "live process admission";

pub(in crate::discovery::engine) const HELD_BACK_REASON: &str =
    "a process whose data broke the inventory pass is held back from admission and retried later";

/// Retry delay for a held-back process, in inventory passes; doubles per
/// repeated isolation up to `HELD_BACK_RETRY_BASE_PASSES << 6`.
pub(in crate::discovery::engine) const HELD_BACK_RETRY_BASE_PASSES: u64 = 8;

/// One held-back process: how often it was isolated and the inventory
/// pass from which admission retries it.
pub(in crate::discovery::engine) struct HeldBack {
    pub(in crate::discovery::engine) strikes: u32,
    pub(in crate::discovery::engine) retry_pass: u64,
    /// The held generation's `/proc` start time: a reused pid with a
    /// different start time does not inherit the hold.
    pub(in crate::discovery::engine) start_time: Option<u64>,
}

/// View/batch retirement cursor for Consume (§1.7). `row` stays reserved
/// (the retire loop repeats across credits until its row completes).
pub(in crate::discovery::engine) struct ConsumeCursor {
    pub(in crate::discovery::engine) step: u8,
    pub(in crate::discovery::engine) after_view: Option<ProcessViewId>,
    pub(in crate::discovery::engine) after_binding: Option<u64>,
    pub(in crate::discovery::engine) after_key: Option<ObjectKey>,
    #[allow(dead_code)] // Reserved: the retire loop repeats across credits.
    pub(in crate::discovery::engine) row: u8,
    pub(in crate::discovery::engine) pending_views: PendingViewRetirements,
}

impl ConsumeCursor {
    pub(in crate::discovery::engine) fn new() -> Self {
        Self {
            step: 0,
            after_view: None,
            after_binding: None,
            after_key: None,
            row: 0,
            pending_views: PendingViewRetirements::new(),
        }
    }
}

/// Whether the plan attaches `key`'s provider file: a module of that file
/// with a table, or a slot in its object. An exited process whose every
/// listed provider file passes left nothing unscanned.
pub(in crate::discovery::engine) fn plan_covers_file(
    plan: &plan::AttachPlan,
    key: &ObjectKey,
) -> bool {
    plan.modules.iter().any(|module| {
        module.key == *key
            && (!module.tables.is_empty()
                || plan.slots.iter().any(|slot| slot.object == module.object))
    })
}

/// The overflow reason for an explicit allowance: the production
/// caller passes `MAX_LIVE_TABLES_PER_MODULE`; tests pass other
/// values to prove the number is rendered, not a literal.
pub(in crate::discovery::engine) fn merge_live_overflow_reason_for(limit: usize) -> String {
    format!(
        "a live-returned table past the {limit}-live-tables per-module allowance was dropped; its calls are not counted"
    )
}

#[cfg(test)]
pub(in crate::discovery::engine) fn begin_attached_retirement_with<T>(
    registry: &mut LoaderRegistry,
    context: LoaderContextId,
    drain: impl FnOnce() -> Result<T>,
) -> Result<Result<T>> {
    registry.tombstone(context).map_err(anyhow::Error::msg)?;
    Ok(drain())
}

pub(in crate::discovery::engine) fn process_view_is_current(
    views: &[ProcessView],
    extra_views: &[&ProcessView],
    id: ProcessViewId,
) -> bool {
    views
        .iter()
        .chain(extra_views.iter().copied())
        .find(|view| view.id() == id)
        .is_some_and(ProcessView::still_the_same)
}

pub(in crate::discovery::engine) fn finalize_batch_retirement_cause(
    cause: RetirementCause,
    original_current: bool,
) -> RetirementCause {
    if cause == RetirementCause::ExecRefresh && !original_current {
        RetirementCause::GenerationLost
    } else {
        cause
    }
}

pub(in crate::discovery::engine) fn retirement_ready_with(
    cause: RetirementCause,
    original_exited: impl FnOnce() -> Result<bool, String>,
) -> Result<bool, String> {
    if cause == RetirementCause::ExpectedRemoval {
        original_exited()
    } else {
        Ok(true)
    }
}

/// True when the plan module names a stale view among its reconciled
/// scan owners — or when no scan claims it (fail-closed: an unknown
/// owner keeps the mark).
pub(in crate::discovery::engine) fn delta_module_owned_by_stale_view(
    module: plan::ModuleId,
    stale: &BTreeSet<ProcessViewId>,
    candidate: &LiveCandidate,
) -> bool {
    let Some(summary) = candidate
        .plan
        .modules
        .iter()
        .find(|summary| summary.id == module)
    else {
        return true;
    };
    let mut known = false;
    for owner in candidate
        .modules
        .iter()
        .filter(|reconciled| reconciled.object == summary.object)
        .map(|reconciled| reconciled.scanned.view)
    {
        known = true;
        if stale.contains(&owner) {
            return true;
        }
    }
    !known
}

impl Engine {
    pub(in crate::discovery::engine) fn queue_conservative_outcome(
        &mut self,
        outcome: &ApplyOutcome,
        retirements: &BTreeSet<ProcessViewId>,
        rejected_keys: &BTreeSet<ObjectKey>,
        pending_views: &mut PendingViewRetirements,
    ) -> bool {
        self.queue_apply_outcome(outcome, pending_views);
        if !outcome.retains_intent() {
            self.retire
                .pending_retirements
                .retain(|view| !retirements.contains(view));
            self.retire
                .pending_rejected_keys
                .retain(|key| !rejected_keys.contains(key));
        }
        outcome.changed
    }

    pub(in crate::discovery::engine) fn replay_pending_conservative(
        &mut self,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
    ) -> ApplyOutcome {
        self.freshen_newcomer_marks();
        let retirements = self.retire.pending_retirements.clone();
        let keys = self.retire.pending_rejected_keys.clone();
        let exit_proven = self.exit_proven_retire_modules(&retirements, &keys);
        let candidate = match self.conservative_candidate(&retirements, &keys) {
            Ok(candidate) => candidate,
            Err(_) => {
                *additions_allowed = false;
                self.mark_partial(
                    "live discovery transaction",
                    "a pending conservative candidate could not be rebuilt and remains queued",
                );
                return ApplyOutcome::default();
            }
        };
        let mut no_additions = false;
        let ended = self.retire.ended_pid_retirement.take();
        let outcome = match self.apply_candidate_with_ended(
            session,
            candidate,
            &mut no_additions,
            false,
            &[],
            ended
                .as_ref()
                .filter(|ended| retirements.contains(&ended.owner.id())),
            Some(&exit_proven),
        ) {
            Ok(outcome) => outcome,
            Err(_) => {
                self.retire.ended_pid_retirement = ended;
                *additions_allowed = false;
                self.mark_partial(
                    "live discovery transaction",
                    "a pending conservative candidate could not be applied and remains queued",
                );
                return ApplyOutcome::default();
            }
        };
        // The apply's own detach flag, not growth of the session's detach
        // failures: a detach that fails before any link mutation records no
        // failure there but still blocked additions (PD-T3-1).
        if !outcome.accepted() || outcome.detach_failed {
            *additions_allowed = false;
        }
        if outcome.retains_intent() {
            self.retire.ended_pid_retirement = ended;
        }
        self.record_apply_timing(&outcome);
        self.queue_conservative_outcome(&outcome, &retirements, &keys, pending_views);
        let pending = &self.retire.pending_retirements;
        self.retire
            .exit_proven_views
            .retain(|view| pending.contains(view));
        outcome
    }

    /// Committed modules whose every mapper this conservative replay
    /// retires was proven exited by its original-process pin (an
    /// ExpectedRemoval that dropped the view). A module also mapped by a
    /// retiring view without that proof (a lost generation, an unproven
    /// removal) is not proven; nor is anything when the replay also
    /// retries rejected keys (a rejected object's mappers stay alive).
    /// Whether a mapper remains outside the retirements is judged per
    /// endpoint against the candidate at the open point.
    pub(in crate::discovery::engine) fn exit_proven_retire_modules(
        &self,
        retirements: &BTreeSet<ProcessViewId>,
        keys: &BTreeSet<ObjectKey>,
    ) -> BTreeSet<plan::ModuleId> {
        if !keys.is_empty() || retirements.is_empty() {
            return BTreeSet::new();
        }
        let live: BTreeSet<ProcessViewId> = self.views.iter().map(ProcessView::id).collect();
        let proven: BTreeSet<ProcessViewId> = retirements
            .iter()
            .copied()
            .filter(|view| self.retire.exit_proven_views.contains(view) && !live.contains(view))
            .collect();
        self.zero_mapper_modules(&proven)
    }

    /// Committed modules whose every committed mapper is one of
    /// `proven_gone` (views whose generation provably left the scope).
    /// Any other committed scan of the same object — a retained,
    /// refreshed or unproven view, or a stale entry whose view is not in
    /// the set — keeps the object unproven, so the retire stays lossy.
    /// Whether the candidate still plans a mapper is judged per endpoint
    /// at the open point.
    pub(in crate::discovery::engine) fn zero_mapper_modules(
        &self,
        proven_gone: &BTreeSet<ProcessViewId>,
    ) -> BTreeSet<plan::ModuleId> {
        if proven_gone.is_empty() {
            return BTreeSet::new();
        }
        let mut proven = BTreeSet::new();
        let mut unproven = BTreeSet::new();
        for module in &self.modules {
            if proven_gone.contains(&module.scanned.view) {
                proven.insert(module.object);
            } else {
                unproven.insert(module.object);
            }
        }
        self.plan
            .modules
            .iter()
            .filter(|module| proven.contains(&module.object) && !unproven.contains(&module.object))
            .map(|module| module.id)
            .collect()
    }

    /// No candidate or native application is necessary if this exact retired
    /// owner is already absent from every graph input. Other IDs and rejected
    /// keys remain owned. In particular an ended-pid native proof is not
    /// discarded as if it had been applied.
    pub(in crate::discovery::engine) fn settle_unreferenced_collected_retirement(
        &mut self,
    ) -> bool {
        let Some(view) = self.retire.pending_retirements.first().copied() else {
            return false;
        };
        if self.names_view_bounded(view) {
            return false;
        }
        self.retire.pending_retirements.remove(&view);
        self.finalize_expected_target_exit();
        true
    }

    /// Poll only the current Session allocation's ticket. Ordinary live work
    /// stays blocked on both pending and refused ownership. Carry the actual
    /// verdict so collected Finish can end incompletely on refusal while
    /// retaining the quarantine. Only settlement owes an ordinary scoped frame.
    pub(in crate::discovery::engine) fn poll_global_retirement_barrier(
        &mut self,
        session: &mut dyn EngineSession,
    ) -> Option<(RetirementPoll, BacklogOutcome)> {
        let ticket = self.retire.pending_global_retirement.as_ref()?;
        let poll = session.poll_global_retirement(ticket);
        let settled = match poll {
            RetirementPoll::Pending => false,
            RetirementPoll::Refused => {
                if !self.counters.object_skips.iter().any(|skip| skip.subject == "global native retirement" && skip.reason == "original static ownership remains uncertain; replacement admission is blocked") {
                    self.mark_partial(
                    "global native retirement",
                    "original static ownership remains uncertain; replacement admission is blocked",
                    );
                }
                false
            }
            RetirementPoll::Settled => {
                self.retire.pending_global_retirement = None;
                if !self.cancellation_requested() && !session.mutation_stopped() {
                    self.leader_exit.immediate_exec_recovery_frame = true;
                    self.retire.global_retirement_frame_owed = true;
                }
                true
            }
        };
        Some((
            poll,
            BacklogOutcome {
                changed: false,
                progressed: settled,
                pending: self.discovery_backlog_pending(session.staged_discovery_len()),
            },
        ))
    }

    /// Recomputes which retired targets the next rebuild may revive onto
    /// their old indices: Detailed policy only, no pending retirement,
    /// observed physically detached on two consecutive refreshes, and
    /// counts proved final. Runs after every candidate application, so
    /// the merge it feeds always reads fresh session truth.
    pub(in crate::discovery::engine) fn refresh_revivable(&mut self, session: &dyn EngineSession) {
        let retired = self.plan.retired_slots();
        self.retire
            .revival_finalized
            .retain(|slot| retired.contains(&(*slot as usize)));
        self.retire
            .revival_observed_detached
            .retain(|slot| retired.contains(&(*slot as usize)));
        let detailed = matches!(
            self.plan.admission_policy(),
            plan::AdmissionPolicy::Detailed(_)
        );
        let mut detached_now = if detailed {
            session.revival_detached(self.plan.retired_slots())
        } else {
            BTreeSet::new()
        };
        // Worker-owned links read detached in the registry while their
        // probes are still live: never observe ticket-covered slots, and
        // clear nothing while a ticket is pending at all.
        let pending = self.retire.pending_global_retirement.is_some();
        if let Some(ticket) = &self.retire.pending_global_retirement {
            for index in ticket.retired_slots() {
                detached_now.remove(index);
            }
        }
        let mut revivable = BTreeMap::new();
        if detailed && !pending {
            for (key, remembered) in self.plan.retired_keys() {
                for semantic in [true, false] {
                    let Some(position) = remembered.get(semantic) else {
                        continue;
                    };
                    let slot = position as u32;
                    if !detached_now.contains(&slot)
                        || !self.retire.revival_observed_detached.contains(&slot)
                    {
                        continue;
                    }
                    if !self.retire.revival_finalized.contains(&slot)
                        && session.revival_finalized(slot)
                    {
                        self.retire.revival_finalized.insert(slot);
                    }
                    if self.retire.revival_finalized.contains(&slot) {
                        plan::remember_retired(&mut revivable, *key, position, semantic);
                    }
                }
            }
            // View-collapse fix8 F1: withheld cells the post-attach
            // excision could not safely reclaim retry in place. Re-clear
            // each seed whose key is still retired at its remembered
            // position with the same slot — the key reoccupies its own
            // retired index after clean detach, so the clearance is
            // sound without the two-tick proof. Anything else fails
            // closed (and prunes below). A withheld seed re-clears
            // with its remembered generation's shape — exhaustion
            // withholds whatever shape failed, semantic included —
            // cross-checked against the retired slot, so the clearance
            // can never disagree with the retirement memory.
            for (key, position) in &self.retire.withheld_revivable {
                let shape = self.plan.retired_keys().get(key).and_then(|remembered| {
                    if remembered.get(true) == Some(*position) {
                        Some(true)
                    } else if remembered.get(false) == Some(*position) {
                        Some(false)
                    } else {
                        None
                    }
                });
                let Some(semantic) = shape else {
                    continue;
                };
                if self.plan.retired_slots().contains(position)
                    && self.plan.slots.get(*position).is_some_and(|slot| {
                        plan::AttachKey::of(slot) == *key
                            && (slot.descriptor_index != 0) == semantic
                    })
                {
                    plan::remember_retired(&mut revivable, *key, *position, semantic);
                }
            }
        }
        // Seeds that no longer name a retired cell (revived, withdrawn,
        // or superseded) leave with it: bounded by the retired set.
        self.retire.withheld_revivable.retain(|key, position| {
            self.plan
                .retired_keys()
                .get(key)
                .is_some_and(|remembered| remembered.contains(*position))
                && self.plan.retired_slots().contains(position)
                && self
                    .plan
                    .slots
                    .get(*position)
                    .is_some_and(|slot| plan::AttachKey::of(slot) == *key)
        });
        self.retire.revival_observed_detached = detached_now;
        self.plan.set_revivable(revivable);
    }

    pub(in crate::discovery::engine) fn promote_stale_execs(
        &mut self,
        pending_views: &mut PendingViewRetirements,
    ) {
        let stale_execs: Vec<_> = pending_views
            .iter()
            .filter_map(|(view, cause)| {
                let original_current = self
                    .views
                    .iter()
                    .find(|candidate| candidate.id() == *view)
                    .is_some_and(ProcessView::still_the_same);
                (*cause == RetirementCause::ExecRefresh
                    && finalize_batch_retirement_cause(*cause, original_current)
                        == RetirementCause::GenerationLost)
                    .then_some(*view)
            })
            .collect();
        for view in stale_execs {
            self.queue_retirement(view, RetirementCause::GenerationLost, pending_views);
        }
    }

    /// Closes up to `max` retired graph files (§1.8); `true` when the
    /// chain is empty. The retired-file debt lives beyond the graph on
    /// the Engine chain so no synchronous close joins a graph credit.
    pub(crate) fn close_retired_files(&mut self, max: usize) -> bool {
        match self.graph.retired_files.as_mut() {
            Some(handoff) => handoff.close_some(max),
            None => true,
        }
    }

    /// Applies one Intake readiness verdict (§1.4): ready joins
    /// `pending_retirements` with its intent kept for Consume; unready or
    /// failed proofs are disposed once with an OD-7 disclosure. Factored so
    /// the `Err` arm (a live pin failure no test can stage) stays covered.
    pub(in crate::discovery::engine) fn settle_intake_ready(
        &mut self,
        graph: &mut CollectedGraph,
        view: ProcessViewId,
        ready: Result<bool, String>,
    ) {
        match ready {
            Ok(true) => {
                self.retire.pending_retirements.insert(view);
            }
            Ok(false) => {
                self.retire.retirement_intents.remove(&view);
                graph.unproven = graph.unproven.saturating_add(1);
            }
            Err(error) => {
                self.retire.retirement_intents.remove(&view);
                graph.unproven = graph.unproven.saturating_add(1);
                self.mark_live_loss(
                    "live discovery lifecycle",
                    &format!(
                        "the original process pin could not prove expected exit; retirement remains queued: {error}"
                    ),
                );
            }
        }
    }

    /// A settled native ticket owed a future ORDINARY admission frame. Finish
    /// cancels only that scheduling hint; the original {pid, serial, owner,
    /// exec binding} request and its existing pending/unserved disclosure stay
    /// unchanged. This is neither a served/admitted credit nor a native receipt.
    pub(in crate::discovery::engine) fn dispose_collected_finish_recovery_hint(&mut self) {
        debug_assert!(self.retire.pending_global_retirement.is_none());
        self.retire.global_retirement_frame_owed = false;
        self.leader_exit.immediate_exec_recovery_frame = false;
    }

    /// Deactivates the plan slots of prematurely ended watches
    /// (`object_changed`, `health_loss`, `scope_uncertain`, `attached`):
    /// no probe for them attaches after their `until_ns`, and the ordinary
    /// `is_active` machinery agrees. Natural closes (`scope_end`, `stop`)
    /// end the capture itself, so their slots stay untouched.
    pub(in crate::discovery::engine) fn retire_prematurely_ended_watch_slots(&mut self) {
        use crate::render::PrearmWatchEnd::*;
        let premature: BTreeSet<plan::AttachKey> = self
            .prearm_watch
            .prearm
            .watches()
            .values()
            .filter(|watch| {
                matches!(
                    watch.ended_by(),
                    Some(ObjectChanged) | Some(HealthLoss) | Some(ScopeUncertain) | Some(Attached)
                )
            })
            .flat_map(|watch| watch.declared().iter().copied())
            .collect();
        let indices: Vec<u32> = premature
            .iter()
            .filter_map(|key| self.plan.slot_index_for_key(*key))
            .collect();
        if !indices.is_empty() {
            self.publish.plan_rebuild_stable = false;
        }
        for index in indices {
            self.plan.deactivate(index);
        }
    }
}
