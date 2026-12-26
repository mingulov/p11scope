//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_objects/journal/settle.rs

use super::*;

owned_state! {
    /// Deferred rejections: queued, running, finished, and the inline allowance.
    pub(in crate::semantics_objects::journal) struct Rejections {
        /// Deferred adapter rejections (audit voids and scopes, unlocalized
        /// raw refusals, stops, seal-time dooms), in decision order: queued
        /// plans, the active cursor, and finished results awaiting the
        /// frame (or raw disposal) that holds their failure. Their O(1)
        /// refusals published when they were decided; the per-row work
        /// runs through the caller's budget, never inside the deciding call.
        rejection_queue: VecDeque<RejectionPlan>,
        rejection_active: Option<(u64, bool, ScopedRecovery)>,
        rejection_done: Vec<CompletedRejection>,
        rejection_seq: u64,
        /// The latest unlocalized raw disposal's rejection ticket, taken by
        /// the negative audit frame that carries its failure.
        raw_rejection: Option<u64>,
        /// The inline allowance a deciding call may spend on its own
        /// rejection (at most one credit; a budgeted caller lowers it to
        /// what its service budget has left) and what the last deciding
        /// calls spent, so that caller can charge it.
        inline_credit: usize,
        inline_spent: usize,
        /// Test-only one-shot: the next failure delivery replays as if a
        /// head's reducer reservation had already failed (the production
        /// `resource_failed` cursor state), so its heads dispose.
        #[cfg(test)]
        replay_resource_failure_once: bool,
    }
}

impl Rejections {
    /// Keep an unlocalized raw disposal's ticket for the frame that
    /// carries its failure.
    pub(in crate::semantics_objects::journal) fn hold_raw(&mut self, ticket: u64) {
        self.raw_rejection = Some(ticket);
    }

    pub(in crate::semantics_objects::journal) fn holds_raw(&self) -> bool {
        self.raw_rejection.is_some()
    }

    /// Re-bound the next deciding call's inline allowance, leaving the
    /// spent count as it is.
    pub(in crate::semantics_objects::journal) fn limit_inline(&mut self, steps: usize) {
        self.inline_credit = steps.min(SCOPED_RECOVERY_SLICE);
    }

    pub(in crate::semantics_objects::journal) fn new() -> Self {
        Self {
            rejection_queue: VecDeque::new(),
            rejection_active: None,
            rejection_done: Vec::new(),
            rejection_seq: 0,
            raw_rejection: None,
            inline_credit: SCOPED_RECOVERY_SLICE,
            inline_spent: 0,
            #[cfg(test)]
            replay_resource_failure_once: false,
        }
    }
}

impl JournalAdapter {
    /// Queue one deferred rejection decided by a seal, audit or raw
    /// disposal (its O(1) refusals already published) and return its
    /// ticket. The work runs through [`Self::drive_rejections`].
    pub(in crate::semantics_objects::journal) fn issue_rejection(
        &mut self,
        mode: RecoveryMode,
        scope: bool,
        retire: Option<super::super::state::DomainRetirement>,
    ) -> u64 {
        self.rejections.rejection_seq += 1;
        let ticket = self.rejections.rejection_seq;
        self.rejections.rejection_queue.push_back(RejectionPlan {
            ticket,
            mode,
            upper: self.stream.consumed_through(),
            scope,
            retire,
            only: None,
            doom: None,
        });
        ticket
    }

    /// Queue one seal-time doom: the key's refusal already published; its
    /// image's staged rows that attribute to it (against the live set
    /// frozen at the decision) drop, then its model domain retires.
    pub(in crate::semantics_objects::journal) fn issue_doom_rejection(
        &mut self,
        key: JournalDomainKey,
        live: &[JournalDomainKey],
        retire: super::super::state::DomainRetirement,
    ) -> u64 {
        let ticket = self.issue_rejection(RecoveryMode::Doom, false, Some(retire));
        // Frozen as a set: the cursor's per-claimant liveness test is an
        // indexed lookup, so the image's key-list width never prices an
        // attribution out of reach.
        #[cfg(test)]
        self.note_seal_apply_visits(live.len());
        let live: BTreeSet<JournalDomainKey> = live.iter().copied().collect();
        self.rejections
            .rejection_queue
            .back_mut()
            .expect("issued rejection")
            .doom = Some((key, live));
        ticket
    }

    /// End the histories of the processes that lost a call, at everything read
    /// so far. The others go on, so this is told for each of its keys and not
    /// as a stop of all. `audit` is the failure of this frame's own audit: one
    /// that ends every history leaves nothing to do here.
    pub(in crate::semantics_objects::journal) fn end_histories_at_lost_calls(
        &mut self,
        model: &mut ObjectSemantics,
        audit: Option<&SealFailure>,
    ) -> Option<(SealFailure, Option<u64>)> {
        let lost = self.voids.take_lost_calls();
        let all_end = audit.is_some_and(|audit| {
            !matches!(audit.gap, JournalGap::H3Pending | JournalGap::ClosureStale)
        });
        if all_end {
            return None;
        }
        let mut only = ScopedWatchdogBreak::default();
        for cookie in lost {
            let images = self
                .domains
                .image_keys()
                .range((cookie, 0)..=(cookie, u64::MAX));
            for (image, keys) in images {
                only.domains.extend(keys);
                only.images.push(*image);
            }
        }
        let states = self.domains.key_states();
        let mut domains: Vec<ObjectDomain> = only
            .domains
            .iter()
            .map(|key| {
                let era = states[key].era;
                JournalDomainProof { key: *key, era }.domain()
            })
            .collect();
        if domains.is_empty() {
            return None;
        }
        domains.sort();
        let by_call = RecoveryMode::AuditVoid {
            count_unregistered: true,
        };
        let ticket = self.issue_rejection(by_call, false, None);
        let plan = self.rejections.rejection_queue.back_mut();
        plan.expect("issued rejection").only = Some(only);
        let mut failure = SealFailure {
            take_failed: None,
            scope: SealFailureScope::AffectedDomains(domains),
            gap: JournalGap::H3Loss,
            effects: ObjectEffects::default(),
            h3_voided: None,
            fence: Some(self.stream.consumed_through()),
        };
        let pending = (!self.settle_inline(model, ticket, &mut failure)).then_some(ticket);
        Some((failure, pending))
    }

    /// The rejection ticket counter, to tell whether a call issued one.
    pub(in crate::semantics_objects) fn rejection_mark(&self) -> u64 {
        self.rejections.rejection_seq
    }

    /// The ticket a call issued after `mark`, if any (each deciding
    /// call issues at most one).
    pub(in crate::semantics_objects) fn rejection_issued_since(&self, mark: u64) -> Option<u64> {
        (self.rejections.rejection_seq > mark)
            .then_some(self.rejections.rejection_seq)
            .filter(|ticket| self.rejection_outstanding(*ticket))
    }

    /// Run one credit ([`SCOPED_RECOVERY_SLICE`] leaf units) of the
    /// deferred rejections inline in the deciding call, and fill `ticket`
    /// into its failure when that finishes it: a small rejection settles
    /// where it was decided, a large one leaves its remainder to the
    /// holder's budget. The deciding call never does more than this one
    /// credit of per-row work.
    pub(in crate::semantics_objects::journal) fn settle_inline(
        &mut self,
        model: &mut ObjectSemantics,
        ticket: u64,
        failure: &mut SealFailure,
    ) -> bool {
        let mut credit = self.rejections.inline_credit.min(SCOPED_RECOVERY_SLICE);
        let allowance = credit;
        self.drive_rejections(model, &mut credit);
        self.rejections.inline_spent = self
            .rejections
            .inline_spent
            .saturating_add(allowance - credit);
        match self
            .rejections
            .rejection_done
            .iter()
            .position(|done| done.ticket == ticket)
        {
            Some(at) => {
                failure.fill_rejection(self.rejections.rejection_done.swap_remove(at));
                true
            }
            None => false,
        }
    }

    /// Bound the inline rejection work of the next deciding call by a
    /// budgeted caller's remaining service credit, and clear the spent
    /// count it will charge afterwards.
    pub(in crate::semantics_objects) fn bound_inline_credit(&mut self, remaining: usize) {
        self.rejections.inline_credit = remaining.min(SCOPED_RECOVERY_SLICE);
        self.rejections.inline_spent = 0;
    }

    /// Tests-only: bound the next deciding call's inline settlement, so
    /// a small negative defers to its frame as a large one does.
    #[cfg(test)]
    pub(crate) fn bound_inline_credit_for_test(&mut self, remaining: usize) {
        self.bound_inline_credit(remaining);
    }

    /// Restore the default inline allowance and return what the bounded
    /// call spent inline.
    pub(in crate::semantics_objects) fn take_inline_spent(&mut self) -> usize {
        self.rejections.inline_credit = SCOPED_RECOVERY_SLICE;
        std::mem::take(&mut self.rejections.inline_spent)
    }

    /// Whether a ticket still has work or an unclaimed result.
    pub(in crate::semantics_objects) fn rejection_outstanding(&self, ticket: u64) -> bool {
        self.rejections
            .rejection_done
            .iter()
            .any(|done| done.ticket == ticket)
            || self
                .rejections
                .rejection_active
                .as_ref()
                .is_some_and(|(active, _, _)| *active == ticket)
            || self
                .rejections
                .rejection_queue
                .iter()
                .any(|plan| plan.ticket == ticket)
    }

    /// Whether any deferred rejection still has work.
    #[cfg(test)]
    pub(in crate::semantics_objects) fn rejection_pending(&self) -> bool {
        self.rejections.rejection_active.is_some() || !self.rejections.rejection_queue.is_empty()
    }

    /// Take the latest unlocalized raw disposal's ticket.
    pub(in crate::semantics_objects) fn take_raw_rejection(&mut self) -> Option<u64> {
        self.rejections.raw_rejection.take()
    }

    /// Drop finished results nobody holds a ticket for any more (their
    /// frame finished or was abandoned), keeping `keep`.
    pub(in crate::semantics_objects) fn drop_unclaimed_rejections(&mut self, keep: Option<u64>) {
        self.rejections
            .rejection_done
            .retain(|done| Some(done.ticket) == keep);
    }

    /// Take one finished rejection. A ticket that is neither queued,
    /// active nor finished (its result was dropped) yields an empty
    /// result, so a holder never waits on it forever.
    pub(in crate::semantics_objects) fn take_rejection(
        &mut self,
        ticket: u64,
    ) -> Option<CompletedRejection> {
        if let Some(at) = self
            .rejections
            .rejection_done
            .iter()
            .position(|done| done.ticket == ticket)
        {
            return Some(self.rejections.rejection_done.swap_remove(at));
        }
        let queued = self
            .rejections
            .rejection_active
            .as_ref()
            .is_some_and(|(active, _, _)| *active == ticket)
            || self
                .rejections
                .rejection_queue
                .iter()
                .any(|plan| plan.ticket == ticket);
        (!queued).then(|| CompletedRejection {
            ticket,
            effects: ObjectEffects::default(),
            scope: None,
            gap: None,
        })
    }

    pub(in crate::semantics_objects::journal) fn activate_rejection(
        &mut self,
        plan: RejectionPlan,
    ) -> (u64, bool, ScopedRecovery) {
        let stream = matches!(
            plan.mode,
            RecoveryMode::AuditVoid { .. } | RecoveryMode::RefuseAll
        ) && plan.only.is_none();
        if stream || plan.only.is_some() {
            // The synchronous void rebuilt the wipe record at the void.
            self.voids.clear_wiped();
        }
        let phase = match plan.mode {
            RecoveryMode::AuditVoid { .. } | RecoveryMode::RefuseAll | RecoveryMode::Break => {
                ScopedRecoveryPhase::ClassifyOpen { after: None }
            }
            RecoveryMode::Stop => ScopedRecoveryPhase::StopOpen { after: None },
            RecoveryMode::ScopeOnly => ScopedRecoveryPhase::ScopeAll { after: None },
            RecoveryMode::Doom => ScopedRecoveryPhase::DoomOpen { after: None },
            RecoveryMode::LocalRaw => ScopedRecoveryPhase::RawKeys { after: None },
            RecoveryMode::S1Only => ScopedRecoveryPhase::S1Subjects { after: None },
        };
        let (doom_key, doom_live) = match plan.doom {
            Some((key, live)) => (Some(key), live),
            None => (None, BTreeSet::new()),
        };
        // The scope is prepaid at exactly one domain per key, like the
        // synchronous snapshot: reserve it exactly at activation.
        let stream_scope = if plan.scope {
            Vec::with_capacity(self.domains.key_states().len())
        } else {
            Vec::new()
        };
        let recovery = ScopedRecovery {
            scope: plan.only.unwrap_or_default(),
            stream,
            mode: plan.mode,
            upper: plan.upper,
            bytes: 0,
            lease: None,
            effects: ObjectEffects::default(),
            stream_scope,
            wiped_open: BTreeSet::new(),
            wiped_refused: BTreeSet::new(),
            preserve_doomed: BTreeSet::new(),
            preserve_doomed_capable: BTreeSet::new(),
            preserve_taint: BTreeSet::new(),
            preserve_basis: BTreeMap::new(),
            doomed_done: BTreeSet::new(),
            model_retire: plan.retire,
            stop_tracked: BTreeSet::new(),
            stop_refused: BTreeMap::new(),
            collect_scope: plan.scope,
            check: None,
            decided: None,
            verdict: None,
            verdict_at: None,
            doom_key,
            doom_live,
            image_fallback: false,
            deposit: ProbeDeposit::default(),
            phase,
        };
        (plan.ticket, plan.scope, recovery)
    }

    /// Drive deferred rejections in decision order through the budget
    /// (at most [`SCOPED_RECOVERY_SLICE`] leaf units per slice, each
    /// debited before its read): returns true once none has work left.
    /// Finished results wait for their ticket holder.
    pub(in crate::semantics_objects) fn drive_rejections(
        &mut self,
        model: &mut ObjectSemantics,
        budget: &mut usize,
    ) -> bool {
        loop {
            if self.rejections.rejection_active.is_none() {
                let Some(plan) = self.rejections.rejection_queue.pop_front() else {
                    return true;
                };
                let active = self.activate_rejection(plan);
                self.rejections.rejection_active = Some(active);
            }
            if *budget == 0 {
                return false;
            }
            let (ticket, scoped, mut recovery) = self
                .rejections
                .rejection_active
                .take()
                .expect("active rejection");
            if self.recover_scoped_slice(model, &mut recovery, budget) {
                let gap =
                    (recovery.mode == RecoveryMode::S1Only).then_some(if recovery.image_fallback {
                        JournalGap::ImageTainted
                    } else {
                        JournalGap::DomainTainted
                    });
                self.rejections.rejection_done.push(CompletedRejection {
                    ticket,
                    effects: recovery.effects,
                    scope: scoped.then_some(recovery.stream_scope),
                    gap,
                });
            } else {
                self.rejections.rejection_active = Some((ticket, scoped, recovery));
            }
        }
    }

    /// Test-only synchronous completion for the legacy single-domain
    /// drivers: run every deferred rejection and fill the one this
    /// call issued into its failure. Production frames drive the same
    /// cursor through their service budget.
    #[cfg(test)]
    pub(in crate::semantics_objects::journal) fn complete_rejection_now(
        &mut self,
        model: &mut ObjectSemantics,
        mark: u64,
        mut failure: SealFailure,
    ) -> SealFailure {
        if let Some(ticket) = self.rejection_issued_since(mark) {
            let mut unlimited = usize::MAX;
            assert!(self.drive_rejections(model, &mut unlimited));
            let done = self.take_rejection(ticket).expect("finished rejection");
            failure.fill_rejection(done);
        }
        failure
    }

    /// Drive one recovery slice (at most [`SCOPED_RECOVERY_SLICE`]
    /// units and never past the budget), advancing through phases as
    /// each exhausts: returns true when the recovery completes.
    /// Charges one unit per examined entry/key against the budget.
    /// Custody releases exactly once (entries leave the open map as
    /// they release, fences take maxima, taints stick, each doomed
    /// key refuses once), so yielding and resuming never
    /// double-applies.
    pub(in crate::semantics_objects::journal) fn recover_scoped_slice(
        &mut self,
        model: &mut ObjectSemantics,
        recovery: &mut ScopedRecovery,
        budget: &mut usize,
    ) -> bool {
        #[allow(clippy::disallowed_methods)]
        let mut credit = Credit::slice(SCOPED_RECOVERY_SLICE, budget);
        let mut journal = leaves::JournalLeaves::new(&mut *self);
        let mut model_leaves = model.state.leaves();
        let done = super::super::recovery_cursor::run_slice(
            &mut journal,
            &mut model_leaves,
            recovery,
            &mut credit,
        );
        #[cfg(test)]
        self.harvest_recovery_units(&credit);
        done
    }
}
