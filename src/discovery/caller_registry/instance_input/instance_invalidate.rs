//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry/instance_input.rs

use super::*;

impl CallerRegistry {
    pub(super) fn invalidate_instance(
        &mut self,
        id: RegistryInstanceId,
        boundary: Option<u64>,
        reason: InstanceReason,
        retire: bool,
        mut shared: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) {
        // Joint accounting is active for this feed's S1 (same latch
        // as the reduce path): its starts teed, so its loss
        // terminals must tee too — else opens stick active (C5).
        let joint_accounting = self.joint_accounting;
        // Read before the record borrow below: while a staged disposal
        // drains, no synchronous fallback mutation may run (its budgeted
        // cursors own the table). Takes defer above; applies never
        // overlap the void phase.
        let disposal_pending = self.disposal.is_draining();
        let state = self
            .instance_state
            .semantics
            .get_mut(&id)
            .expect("retained edge");
        if let Some(boundary) = boundary {
            state.boundary = Some(state.boundary.map_or(boundary, |old| old.max(boundary)));
        }
        state.lossy = true;
        state.reasons.insert(reason);
        // C5: dispose/notify the owned feed in order, before
        // publication, once per payload/terminal. Staged payloads at
        // or below the barrier dispose as history (releases pend: no
        // ledger on this path — the ledger-bearing publish flushes);
        // above-barrier staging stays queued for its seals. Disposal
        // preserves observed S1 completions as unknown-key rows (the
        // proof left with the caller; the S1 stands) beside the
        // counted `record_lost`; live S1 is untouched. Live S1
        // invalidates with terminals teed into shared key-use while
        // Joint accounting is active, else plainly as before.
        // Completed history stands; siblings untouched; repeats
        // no-op (empty staging, no live machines).
        let (feed, reducer_slot) = (&mut state.feed, &mut state.semantics);
        // Below-barrier disposal pends releases without a ledger;
        // the count below kindles the release queue after the
        // record borrow ends (with the queue refresh).
        let mut disposed = 0;
        if feed.mode() == FeedMode::Joint {
            debug_assert!(
                !disposal_pending,
                "no sync fallback disposal while a budgeted disposal owns the table"
            );
            disposed = feed.preserve_and_dispose_below_barrier(
                boundary,
                None,
                id,
                &mut self.joint_reduce.joint_keyuse,
                shared.as_deref_mut(),
                Some(&mut self.joint_reduce.assoc_fallback),
            );
        }
        if let Some(reducer) = reducer_slot.as_mut() {
            if joint_accounting {
                debug_assert!(
                    !disposal_pending,
                    "no sync fallback tee while a budgeted disposal owns the table"
                );
                let mut outer = NoSink;
                let mut tee = KeyUseTee::new(
                    &mut outer,
                    &mut self.joint_reduce.joint_keyuse,
                    id,
                    shared,
                    Some(&mut self.joint_reduce.assoc_fallback),
                );
                reducer.invalidate_with_effects(&mut tee);
            } else {
                reducer.invalidate();
            }
        }
        // Below-barrier disposal may have drained staging on an
        // ended feed: refresh both Births queues for the feed.
        self.note_feed_changed(id);
        if disposed > 0 {
            self.note_release_pending(id);
        }
        let record = self
            .instance_state
            .records
            .get_mut(&id)
            .expect("retained instance");
        if record.state != InstanceLifecycle::Retired {
            record.state = if retire {
                InstanceLifecycle::Retired
            } else {
                InstanceLifecycle::Uncertain
            };
            record.reason = Some(reason);
        }
    }

    pub(super) fn compact_negative(&self, scope: &InstanceScope) -> NegativeRecord {
        let mut record = NegativeRecord::domain(scope.domain());
        let (image, module, router) = match scope {
            InstanceScope::Domain(_) => return record,
            InstanceScope::Image(_, i) => (*i, None, None),
            InstanceScope::Module(_, i, m) => (*i, self.modules_by_key.get(m).copied(), None),
            InstanceScope::Exact(k) => (
                k.image,
                self.modules_by_key.get(&k.module).copied(),
                Some(k.router),
            ),
        };
        if image.task_cookie == 0 {
            return record;
        }
        record.kind = NegativeKind::Image;
        record.cookie = image.task_cookie;
        record.exec = image.exec_id;
        if let Some(module) = module {
            record.module = module;
            record.kind = NegativeKind::Module;
            if let Some(router) = router {
                record.router = router.get();
                record.kind = NegativeKind::Exact;
            }
        }
        record
    }

    pub(super) fn retain_negative(
        &mut self,
        input: NegativeRecord,
        mut shared: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) -> Option<NegativeRecord> {
        // Merge-find through the scope list, not the Vec: same
        // normalized scope first, then the full-field same_scope
        // within the (usually singleton) list. A merge changes no
        // position, so the index stands as is.
        let scope = input.scope_key();
        let positions: Vec<usize> = self
            .instance_state
            .neg_by_scope
            .get(&scope)
            .map_or(Vec::new(), |list| list.clone());
        for pos in positions {
            let Some(old) = self.instance_state.negatives.get_mut(pos) else {
                continue;
            };
            if old.same_scope(&input) {
                old.barrier = old.barrier.max(input.barrier);
                old.reasons |= input.reasons;
                old.retirement = old.retirement.or(input.retirement);
                old.authority_exhausted |= input.authority_exhausted;
                return Some(*old);
            }
        }
        if self.instance_state.negatives.len() < self.instance_state.negative_limit
            && !self.instance_state.negative_exhausted
        {
            let pos = self.instance_state.negatives.len();
            self.instance_state.negatives.push(input);
            self.instance_state
                .neg_by_scope
                .entry(scope)
                .or_default()
                .push(pos);
            return Some(input);
        }
        self.instance_state.negative_refused =
            self.instance_state.negative_refused.saturating_add(1);
        if !self.instance_state.negative_exhausted {
            self.instance_state.negative_exhausted = true;
            #[cfg(test)]
            self.note_instance_visits(self.instance_state.records.len());
            let ids: Vec<_> = self.instance_state.records.keys().copied().collect();
            for id in ids {
                self.invalidate_instance(
                    id,
                    None,
                    InstanceReason::NegativeStateCapacity,
                    false,
                    shared.as_deref_mut(),
                );
            }
        }
        self.instance_gap(
            None,
            None,
            InstanceReason::NegativeStateCapacity,
            Some(BudgetRefusal {
                resource: "instance_negative_state",
                limit: self.instance_state.negative_limit,
                requested: self.instance_state.negative_limit + 1,
            }),
        );
        None
    }

    pub(super) fn apply_negative(
        &mut self,
        negative: NegativeRecord,
        mut shared: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) {
        let Some(negative) = self.retain_negative(negative, shared.as_deref_mut()) else {
            return;
        };
        #[cfg(test)]
        self.note_instance_visits(self.instance_state.records.len());
        let ids: Vec<_> = self
            .instance_state
            .records
            .values()
            .filter(|r| negative.matches(&r.key, r.module))
            .map(|r| r.id)
            .collect();
        for id in ids {
            let reason = if negative.authority_exhausted {
                InstanceReason::AuthorityExhausted
            } else {
                negative.retirement.unwrap_or(InstanceReason::SemanticLoss)
            };
            let state = &self.instance_state.semantics[&id];
            let advanced =
                negative.barrier != 0 && state.boundary.is_none_or(|old| negative.barrier > old);
            let newly_permanent = (negative.authority_exhausted && !state.authority_exhausted)
                || (negative.retirement.is_some()
                    && self.instance_state.records[&id].state != InstanceLifecycle::Retired);
            // Replaying an already applied fence must not end an operation
            // that began after it. Historical loss disclosure remains sticky.
            if advanced || newly_permanent {
                self.invalidate_instance(
                    id,
                    (negative.barrier != 0).then_some(negative.barrier),
                    reason,
                    negative.retirement.is_some(),
                    shared.as_deref_mut(),
                );
            }
            self.inherit_instance_reasons(id, negative.reasons);
            self.instance_state
                .semantics
                .get_mut(&id)
                .expect("retained edge")
                .authority_exhausted |= negative.authority_exhausted;
        }
    }

    pub(in crate::discovery::caller_registry) fn apply_instance_loss(
        &mut self,
        input: InstanceSemanticLoss,
        shared: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) {
        if input
            .position
            .is_some_and(|p| p.domain != input.scope.domain())
        {
            self.instance_gap(None, None, InstanceReason::InstanceUnproven, None);
            return;
        }
        let mut negative = if input.position.is_none() {
            NegativeRecord::domain(input.scope.domain())
        } else {
            self.compact_negative(&input.scope)
        };
        negative.barrier = input.position.map_or(0, |p| p.ordinal);
        negative.reasons = input.reason.bit();
        negative.authority_exhausted =
            input.reason == InstanceReason::AuthorityExhausted || input.position.is_none();
        self.apply_negative(negative, shared);
    }
    pub(in crate::discovery::caller_registry) fn apply_instance_retirement(
        &mut self,
        input: InstanceRetirement,
        shared: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) {
        if input.position.domain != input.scope.domain() {
            self.instance_gap(None, None, InstanceReason::InstanceUnproven, None);
            return;
        }
        let mut negative = match &input.scope {
            RetirementScope::Domain(d) => NegativeRecord::domain(*d),
            RetirementScope::Image(d, i) => self.compact_negative(&InstanceScope::Image(*d, *i)),
            RetirementScope::Exact(k) => self.compact_negative(&InstanceScope::Exact(k.clone())),
            RetirementScope::Task(d, c) => {
                let mut r = NegativeRecord::domain(*d);
                r.kind = NegativeKind::Task;
                r.cookie = *c;
                r
            }
        };
        negative.barrier = input.position.ordinal;
        negative.reasons = input.reason.bit();
        negative.retirement = Some(input.reason);
        self.apply_negative(negative, shared);
    }
    pub(in crate::discovery::caller_registry) fn invalidate_physical_instances(
        &mut self,
        caller: CallerId,
        module: Option<ModuleId>,
        retire: bool,
        mut shared: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) {
        #[cfg(test)]
        self.note_instance_visits(self.instance_state.records.len());
        let ids: Vec<_> = self
            .instance_state
            .records
            .values()
            .filter(|r| r.caller == caller && module.is_none_or(|m| r.module == m))
            .map(|r| r.id)
            .collect();
        for id in ids {
            self.invalidate_instance(
                id,
                None,
                if retire {
                    InstanceReason::InstanceRetired
                } else {
                    InstanceReason::SemanticLoss
                },
                retire,
                shared.as_deref_mut(),
            );
        }
    }

    /// Flush eligible payload and association releases at each shared
    /// ledger contact, before new admissions and before publication.
    pub(in crate::discovery::caller_registry) fn flush_joint_releases(
        &mut self,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
    ) {
        while let Some(id) = self.joint_feed.next_release() {
            #[cfg(test)]
            self.note_instance_visits(1);
            if let Some(record) = self.instance_state.semantics.get_mut(&id) {
                record.feed.flush_pending_releases(ledger);
            }
        }
        self.joint_reduce
            .joint_keyuse
            .flush_pending_shared_releases(ledger);
        // Differential: the queue kindled every feed that pended,
        // so no feed still holds releases after the drain.
        #[cfg(test)]
        for record in self.instance_state.semantics.values() {
            debug_assert!(
                !record.feed.has_pending_releases_for_test(),
                "every pending release kindles its feed"
            );
        }
    }

    #[cfg(test)]
    pub(crate) fn reference_negative_limit(&mut self, limit: usize) {
        self.instance_state.negative_limit = limit.min(MAX_INSTANCE_NEGATIVE_SCOPES);
    }
    #[cfg(test)]
    pub(crate) fn reference_negative_occupied(&self) -> usize {
        self.instance_state.negatives.len()
    }

    #[cfg(test)]
    pub(crate) fn reference_instance_limit(&mut self, limit: usize) {
        self.instance_state.limit = limit.min(MAX_REGISTRY_INSTANCES);
    }
}
