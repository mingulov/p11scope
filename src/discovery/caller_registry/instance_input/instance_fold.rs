//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry/instance_input.rs

use super::*;

impl CallerRegistry {
    pub(crate) fn observe_instance_semantic(&mut self, input: AdmittedInstanceCall) {
        self.intake.stage(Mutation::ObserveInstanceSemantic(input));
    }
    pub(crate) fn note_instance_semantic_loss(&mut self, input: InstanceSemanticLoss) {
        self.intake.stage(Mutation::InstanceSemanticLoss(input));
    }
    pub(crate) fn retire_instance(&mut self, input: InstanceRetirement) {
        self.intake.stage(Mutation::RetireInstance(input));
    }

    /// Take one instance row plus its semantic row for the departed
    /// fold, settlement already applied. A still-live row is torn
    /// down through [`Self::invalidate_instance`] first (its load
    /// lifetime ended with its caller, so its reason reads
    /// `task_retired`); an already-retired row passes through
    /// untouched. The materialized-occupancy count and the
    /// per-caller refused-call count move with the row: the latter
    /// joins the folded counter the key projection sums, so the
    /// projection stays exact without one entry per folded caller.
    /// One taken instance's fold marks — its module, whether it joined
    /// (any API returns), and whether it carried claims.
    pub(crate) fn taken_instance_marks(
        module: ModuleId,
        semantic: Option<&InstanceSemanticRecord>,
    ) -> (ModuleId, bool, bool) {
        let joined = semantic.is_some_and(|row| row.api_returns.unwrap_or(0) > 0);
        let claims = semantic
            .and_then(|row| row.semantics.as_ref())
            .is_some_and(crate::semantics_edge::EdgeSemantics::has_claims);
        (module, joined, claims)
    }

    pub(crate) fn take_instance_for_fold(
        &mut self,
        id: RegistryInstanceId,
    ) -> Option<TakenInstance> {
        // While a staged disposal drains, no fold may run: the
        // retirement-time synchronous disposal would mutate the
        // association fallback under the disposal's budgeted cursors
        // (stale-prev splices corrupt chains), and removing the record
        // would drop the in-flight cursor's preserved reducer (silent
        // row loss). Defer every instance — staged, S1-only or empty —
        // with a counted gap; the fold retries after the disposal.
        // The coordinator's per-caller veto (see `retire_inner`) keeps
        // callers whole; this backstop covers direct takes.
        if self.disposal.is_draining() {
            let (caller, module) = self
                .instance_state
                .records
                .get(&id)
                .map(|record| (Some(record.caller), Some(record.module)))
                .unwrap_or((None, None));
            self.record_gap(RegistryGap {
                caller,
                module,
                pid: None,
                subject: FOLD_DEFERRED_DISPOSAL_SUBJECT.into(),
                reason: FOLD_DEFERRED_DISPOSAL_REASON.into(),
                budget: None,
                units: None,
            });
            return None;
        }
        let live = self
            .instance_state
            .records
            .get(&id)
            .is_some_and(|record| record.state != InstanceLifecycle::Retired);
        if live {
            self.invalidate_instance(id, None, InstanceReason::TaskRetired, true, None);
        }
        let record = self.instance_state.records.remove(&id)?;
        self.instance_state.by_key.remove(&record.key);
        self.index_key_remove(&record.key, id);
        if let Some(members) = self
            .instance_state
            .pairs
            .get_mut(&(record.caller, record.module))
        {
            members.remove(&id);
            if members.is_empty() {
                self.instance_state
                    .pairs
                    .remove(&(record.caller, record.module));
            }
        }
        let pair = (record.caller, record.module);
        match self.instance_state.pairs.get(&pair) {
            Some(members) => {
                #[cfg(test)]
                self.note_instance_visits(members.len());
                let min = members
                    .iter()
                    .filter_map(|member| {
                        self.instance_state
                            .records
                            .get(member)
                            .map(|row| row.first_seen_ns)
                    })
                    .min();
                // Members hold records (both maintained at insert
                // and fold), so a non-empty bucket always has a
                // floor; the emptied pair drops below.
                debug_assert!(min.is_some(), "pair members hold their records");
                if let Some(first) = min {
                    self.publication.settle_first_observed(pair, Some(first));
                }
            }
            None => {
                self.publication.settle_first_observed(pair, None);
            }
        }
        self.coverage.pair_changed(pair.0, pair.1);
        let semantic = self.instance_state.semantics.remove(&id);
        if semantic.as_ref().is_some_and(|row| row.semantics.is_some()) {
            debug_assert!(self.instance_state.occupied > 0);
            self.instance_state.occupied = self.instance_state.occupied.saturating_sub(1);
        }
        // The departing feed's finite counters and final authority
        // fold into the bounded capture-owned evidence (read after
        // the retirement-time disposal above, so disposed counts are
        // carried too), and a Joint feed leaving the census
        // decrements the live-feed count like every other Joint exit.
        if let Some(taken) = semantic.as_ref() {
            let was_joint = taken.feed.mode() == FeedMode::Joint;
            self.instance_state.folded_joint.fold_feed(&taken.feed);
            self.capture_start
                .note_folded(record.caller, taken.feed.pre_attach_direct());
            if was_joint {
                self.joint_feed.feed_closed();
            }
        }
        if let Some(refused) = self
            .instance_state
            .instance_calls_refused
            .remove(&record.caller)
        {
            self.instance_state.folded_instance_calls_refused = self
                .instance_state
                .folded_instance_calls_refused
                .saturating_add(refused);
        }
        Some(TakenInstance {
            record,
            semantic,
            settled_live: live,
        })
    }

    /// How many calls of `domain` the rows count.
    pub(crate) fn calls_counted(&self, domain: NativeDomainId) -> u64 {
        let counted = self.instance_state.calls_counted.get(&domain);
        counted.copied().unwrap_or(0)
    }

    /// The same for all rings of the run. Folding a row takes nothing away.
    pub(in crate::discovery::caller_registry) fn calls_counted_in_all(&self) -> u64 {
        self.instance_state.calls_counted.values().sum()
    }

    /// Count one call refused before application for an unproven or
    /// unbound instance (R-59). Registration refusals never count:
    /// only the pre-`api_returns` returns of `apply_instance_call`
    /// call this.
    pub(super) fn count_refused_instance_call(&mut self, caller: CallerId) {
        let entry = self
            .instance_state
            .instance_calls_refused
            .entry(caller)
            .or_insert(0);
        *entry = entry.saturating_add(1);
    }

    pub(super) fn instance_gap(
        &mut self,
        caller: Option<CallerId>,
        module: Option<ModuleId>,
        reason: InstanceReason,
        budget: Option<BudgetRefusal>,
    ) {
        self.push_gap(RegistryGap {
            caller,
            module,
            pid: None,
            subject: "instance semantics refused".into(),
            reason: reason.label().into(),
            budget,
            units: None,
        });
    }

    /// The registration refusal lattice in drain order, shared by
    /// [`Self::apply_instance`] and the re-offer eviction
    /// predicate: the FIRST refusal for this candidate, or
    /// acceptance/update with the accumulated boundary and
    /// reasons. Pure: no gaps, counts or invalidation — the drain
    /// applies those from the outcome. The predicate simulates a
    /// fresh key (same caller, same provider module, same
    /// domain/image scope, globally-fresh router, no boundary —
    /// production mints carry none-or-same-domain boundaries and
    /// fresh router ids) with no held row, and evicts only on
    /// [`RegistrationOutcome::Accept`].
    pub(super) fn registration_decision(
        &self,
        key: RegistrationKey<'_>,
        module_key: &ModuleKey,
        caller: CallerId,
        boundary: Option<SemanticPosition>,
        held: Option<HeldRegistration>,
    ) -> RegistrationOutcome {
        use RegistrationOutcome::{Accept, Refuse, Update};
        use RegistrationRefusal as Refusal;
        let (domain, image, router) = match key {
            RegistrationKey::Held(key) => (key.domain, key.image, Some(key.router)),
            RegistrationKey::Fresh { domain, image } => (domain, image, None),
        };
        let module = self.records.module_id(module_key);
        if matches!(module_key, ModuleKey::Unidentified { .. }) || image.task_cookie == 0 {
            return Refuse(Refusal::ProviderInstanceUnproven { module });
        }
        if self.retired.contains(caller)
            || module.is_none_or(|m| !self.records.edge(caller, m).is_some())
        {
            return Refuse(Refusal::CallerUnbound { module });
        }
        if boundary.is_some_and(|p| p.domain != domain) {
            return Refuse(Refusal::InstanceUnproven { module });
        }
        let module = module.expect("a bound registration resolved its module");
        if self.instance_state.negative_exhausted {
            return Refuse(Refusal::NegativeStateCapacity { module });
        }
        if self.instance_state.identity_exhausted {
            return Refuse(Refusal::IdentityExhausted { module });
        }
        let mut boundary = boundary.map(|p| p.ordinal);
        let mut reasons = 0u32;
        let mut permanent = None;
        for negative in self.negatives_matching(
            domain,
            image.task_cookie,
            image.exec_id,
            router.map(|router| router.get()),
            Some(module),
        ) {
            if negative.barrier != 0 {
                boundary = Some(boundary.map_or(negative.barrier, |old| old.max(negative.barrier)));
            }
            reasons |= negative.reasons;
            if negative.authority_exhausted {
                permanent = Some(InstanceReason::AuthorityExhausted);
            } else if let Some(reason) = negative.retirement {
                permanent = Some(reason);
            }
        }
        if let Some(reason) = permanent {
            return Refuse(Refusal::PermanentNegative { module, reason });
        }
        if let Some(held) = held {
            if held.caller != caller {
                return Refuse(Refusal::HeldCallerMismatch { module });
            }
            if held.lifecycle == InstanceLifecycle::Retired {
                return Refuse(Refusal::HeldRetired {
                    module,
                    reason: held.reason.unwrap_or(InstanceReason::InstanceRetired),
                });
            }
            return Update {
                id: held.id,
                module,
                boundary,
                reasons,
            };
        }
        if self.instance_state.records.len() >= self.instance_state.limit {
            return Refuse(Refusal::InstanceCapacity {
                module,
                limit: self.instance_state.limit,
                requested: self.instance_state.records.len() + 1,
            });
        }
        match self.instance_state.next_id.checked_add(1) {
            Some(next) => Accept {
                module,
                boundary,
                reasons,
                next,
            },
            None => Refuse(Refusal::NextIdOverflow { module }),
        }
    }
}
