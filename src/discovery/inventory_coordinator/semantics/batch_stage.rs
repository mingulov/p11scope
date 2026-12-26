//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator/semantics.rs

use super::*;

/// B17 leg-2 inventory view of the staged reload disclosure: the exact
/// router count snapshots plus one entry per affected module, sorted by
/// module with sorted instances. Renders as the top-level
/// `instance_reload_not_excluded` inventory object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InventoryReloadDisclosure {
    pub continued_across_global: u64,
    pub joined_across_global: u64,
    pub identities: Vec<InventoryReloadDisclosureIdentity>,
}

/// One affected module and its disclosed registered instances.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InventoryReloadDisclosureIdentity {
    pub module: ModuleId,
    pub instances: Vec<RegistryInstanceId>,
}

/// [`InventoryCoordinator::reload_ledger_for_test`].
#[cfg(test)]
pub(crate) struct ReloadLedger {
    pub(crate) continued_across_global: u64,
    pub(crate) joined_across_global: u64,
    pub(crate) identities: Vec<ReloadLedgerEntry>,
}

/// One tainted identity in [`ReloadLedger`].
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct ReloadLedgerEntry {
    pub(crate) file_slot: u32,
    pub(crate) ids: Vec<u64>,
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Borrow the actual retained classic batch without preparing or consuming it.
    #[cfg(test)]
    pub(crate) fn pending_semantic_batch_for_test(&self) -> Option<&SemanticBatch> {
        match self
            .semantic_finalizer
            .as_ref()?
            .pending_semantic
            .as_ref()?
        {
            PendingSemanticBatch::Collected(batch) => Some(batch),
            PendingSemanticBatch::Prepared(_) => None,
        }
    }

    /// Queue one owned lane batch for finalization: at most one ordinary
    /// collection quantum is owned at a time, then finalize/publish
    /// before another semantic collection. A refused collection records
    /// loss through the existing audited path, never silently.
    pub(crate) fn stage_semantic_batch(
        &mut self,
        mut batch: crate::inventory_semantics::SemanticBatch,
    ) {
        if self.joint_domain.has_ended(batch.domain()) {
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "semantic batch refused for an ended domain".into(),
                reason: "the domain's semantic authority ended permanently; \
                     the batch was refused through the audited path"
                    .into(),
                budget: None,
                units: None,
            });
            // The batch drops before the stage drain: take its carried
            // shed here or the count vanishes with it.
            let take_shed = batch.take_refresh_shed();
            let take_stale = batch.take_refresh_stale();
            self.record_take_refresh_shed(take_shed, take_stale);
            self.stash_drop_shed(&batch, "ended_domain");
            self.publish_refused_batch_negatives(batch);
            return;
        }
        let domain = batch.domain();
        let namespace = self
            .semantic_finalizer
            .get_or_insert_with(|| SessionFinalizerState::new(domain));
        if namespace.domain != domain {
            let births = Self::drained_batch_births(&batch);
            self.joint_births.joint_birth_funnel.dropped_foreign_session = self
                .joint_births
                .joint_birth_funnel
                .dropped_foreign_session
                .saturating_add(births);
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "semantic batch refused for another Session".into(),
                reason: "the retained Session has not completed; another domain cannot stage or change its finalizer namespace".into(),
                budget: None,
                units: None,
            });
            // The batch drops before the stage drain and outside any
            // same-domain namespace: disclose its carried shed through
            // the lane-wide aggregates (never silent).
            let take_shed = batch.take_refresh_shed();
            let take_stale = batch.take_refresh_stale();
            self.record_take_refresh_shed(take_shed, take_stale);
            return;
        }
        let backpressure = namespace.pending_semantic.is_some();
        // B17 W2: drain the disclosure quadrant into the live namespace
        // ledger before any staging decision below. Same-domain
        // backpressure drops keep their disclosures (the router drained
        // each identity once); the refused and foreign returns above
        // drop theirs with the batch at the namespace boundary.
        // Identities shed past a cap are counted and named here, never
        // silent.
        let (disclosures, continued, joined, carried) = batch.take_reload_disclosures();
        self.drain_reload_disclosures_into_ledger(domain, disclosures, continued, joined, carried);
        let take_shed = batch.take_refresh_shed();
        let take_stale = batch.take_refresh_stale();
        self.record_take_refresh_shed(take_shed, take_stale);
        if backpressure {
            let births = Self::drained_batch_births(&batch);
            self.joint_births.joint_birth_funnel.dropped_backpressure = self
                .joint_births
                .joint_birth_funnel
                .dropped_backpressure
                .saturating_add(births);
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "semantic collection backpressure".into(),
                reason: "an earlier semantic quantum is still unpublished; \
                     finalize and publish before another semantic collection"
                    .into(),
                budget: None,
                units: None,
            });
            self.record_semantic_drop(&batch);
            self.stash_drop_shed(&batch, "backpressure");
            return;
        }
        self.semantic_finalizer
            .as_mut()
            .expect("the matching Session state is retained")
            .pending_semantic = Some(PendingSemanticBatch::Collected(batch));
    }

    /// Drain one batch's disclosure quadrant into the live namespace
    /// ledger, disclosing shed under the one vocabulary. Shared by
    /// staging (every same-domain batch, including backpressure
    /// drops) and the collected stop union (appended after staging):
    /// every drop lands in the one lane-wide aggregate accumulator
    /// with its summed total, disclosed as one immutable row at
    /// settle, never one row per stage. Count snapshots stay exact.
    /// Zero sheds record nothing.
    pub(crate) fn drain_reload_disclosures_into_ledger(
        &mut self,
        domain: NativeDomainId,
        disclosures: Vec<crate::semantic_capture::ReloadNotExcludedReport>,
        continued_across_global: u64,
        joined_across_global: u64,
        carried_shed: u32,
    ) {
        let namespace = self
            .semantic_finalizer
            .get_or_insert_with(|| SessionFinalizerState::new(domain));
        debug_assert_eq!(namespace.domain, domain);
        let shed = namespace.accumulate_reload_disclosures(
            disclosures,
            continued_across_global,
            joined_across_global,
            carried_shed,
        );
        if shed == 0 {
            return;
        }
        self.registry.record_aggregated_shed(
            "reload disclosure identities shed".into(),
            shed,
            None,
        );
    }

    /// Stage-time filing of shed take-drain refresh interests:
    /// refused interests (requeue- or ingress-refused) file the
    /// lane-wide aggregate loss accumulator; stale, moved or
    /// custody-lost interests file the lane-wide aggregate note
    /// accumulator. Both fold every stage into one row with a stable
    /// identity at the settle disclosure, so churn with only stale
    /// interests never drives a PARTIAL verdict while a refusal
    /// still does. Zero counts record nothing.
    pub(crate) fn record_take_refresh_shed(&mut self, refused: u32, stale: u32) {
        if refused > 0 {
            self.registry.record_aggregated_shed(
                "refresh interests refused".into(),
                u64::from(refused),
                None,
            );
        }
        if stale > 0 {
            self.registry.record_aggregated_shed(
                "refresh interests shed".into(),
                u64::from(stale),
                Some(NoteKind::RefreshInterestsShed),
            );
        }
    }

    /// The staged reload disclosure ledger as tests read it: the count
    /// snapshots and the `(file_slot, ids)` entries in that order. `None`
    /// while nothing is staged.
    #[cfg(test)]
    pub(crate) fn reload_ledger_for_test(&self) -> Option<ReloadLedger> {
        let state = self.semantic_finalizer.as_ref()?;
        if state.reload_not_excluded.is_empty()
            && state.continued_across_global == 0
            && state.joined_across_global == 0
        {
            return None;
        }
        let mut identities: Vec<ReloadLedgerEntry> = state
            .reload_not_excluded
            .values()
            .map(|(file_slot, ids)| ReloadLedgerEntry {
                file_slot: *file_slot,
                ids: ids.clone(),
            })
            .collect();
        identities.sort_by(|a, b| (a.file_slot, &a.ids).cmp(&(b.file_slot, &b.ids)));
        Some(ReloadLedger {
            continued_across_global: state.continued_across_global,
            joined_across_global: state.joined_across_global,
            identities,
        })
    }

    /// B17 leg-2 inventory projection of the staged disclosure ledger:
    /// the exact router count snapshots plus one entry per affected
    /// module with the sorted registered instances, or `None` when the
    /// capture has no producer: no entry staged and both counts zero
    /// (absent, never zero). Each router ID resolves
    /// through its registered instance, so the named module is always
    /// the one conversion recorded — never a second lookup that could
    /// disagree. Unregistered IDs are omitted, identities with nothing
    /// nameable are dropped, and the counts stay exact; no file slot,
    /// router ID, task cookie or exec ID leaves the ledger.
    pub(crate) fn reload_disclosure_for_inventory(&self) -> Option<InventoryReloadDisclosure> {
        let state = self.semantic_finalizer.as_ref()?;
        if state.reload_not_excluded.is_empty()
            && state.continued_across_global == 0
            && state.joined_across_global == 0
        {
            return None;
        }
        let mut groups: BTreeMap<ModuleId, BTreeSet<RegistryInstanceId>> = BTreeMap::new();
        for ((cookie, exec, _slot), (_entry_slot, ids)) in state.reload_not_excluded.iter() {
            if ids.is_empty() {
                continue;
            }
            let wanted: BTreeSet<u64> = ids.iter().copied().collect();
            let image = ImageIdentity {
                task_cookie: *cookie,
                exec_id: *exec,
            };
            for (router, instance, module) in self
                .registry
                .reload_disclosure_instances(state.domain, image)
            {
                if wanted.contains(&router) {
                    groups.entry(module).or_default().insert(instance);
                }
            }
        }
        Some(InventoryReloadDisclosure {
            continued_across_global: state.continued_across_global,
            joined_across_global: state.joined_across_global,
            identities: groups
                .into_iter()
                .map(|(module, instances)| InventoryReloadDisclosureIdentity {
                    module,
                    instances: instances.into_iter().collect(),
                })
                .collect(),
        })
    }

    /// Take the latest H3 disposition evidence for one seal audit
    /// (H8): minted by the actual finalizer per batch, genesis before
    /// the first or when no batch minted since the last take (the seal
    /// then waits for coverage). Taking consumes the pending slot; a
    /// loss barrier persists across takes until the seal voids it (see
    /// `acknowledge_h3_void`). The seal audit constructor calls this
    /// through [`H3EvidenceSource`](crate::semantics_objects::journal::H3EvidenceSource),
    /// so the seal never audits caller-supplied H3 evidence.
    #[cfg(test)]
    pub(crate) fn take_h3_disposition(
        &mut self,
    ) -> crate::semantics_objects::journal::H3DispositionEvidence {
        use crate::semantics_objects::journal::H3DispositionEvidence;
        self.semantic_finalizer
            .as_mut()
            .map(SessionFinalizerState::take_disposition)
            .unwrap_or_else(H3DispositionEvidence::genesis)
    }

    /// The seal's H3-loss acknowledgement: H0 positions below
    /// `voided_below` were voided by a seal that consumed the
    /// corresponding loss evidence, so barriers there release the next
    /// mint into Clean. Monotone; the joint seal tick forwards the
    /// seal failure's void report here.
    #[cfg(test)]
    pub(crate) fn acknowledge_h3_void(&mut self, voided_below: u64) {
        if let Some(state) = &mut self.semantic_finalizer {
            state.h3_acked_below = state.h3_acked_below.max(voided_below);
        }
    }

    /// Publish one refused domain's terminal negatives without
    /// positives: capture loss must terminate existing operation claims
    /// as unknown before their validating namespace is disposed.
    /// Refusing future positives never discharges existing negatives,
    /// so a refused batch still stages its lane facts and H0
    /// invalidations through the same negative legs as normal
    /// finalization — with no receipt validation, no coverages
    /// (narrow exact retirements degrade to loss, never a silent
    /// revival), no calls and no registrations. The batch's drop
    /// shadow still records for H3 accounting.
    pub(super) fn publish_refused_batch_negatives(
        &mut self,
        batch: crate::inventory_semantics::SemanticBatch,
    ) {
        let births = Self::drained_batch_births(&batch);
        self.joint_births.joint_birth_funnel.dropped_ended_domain = self
            .joint_births
            .joint_birth_funnel
            .dropped_ended_domain
            .saturating_add(births);
        self.record_semantic_drop(&batch);
        let domain = batch.domain();
        let (outcomes, _current, negatives) = batch.into_parts();
        for negative in &negatives {
            match tail_loss_from_negative(domain, negative) {
                Some(Ok(loss)) => {
                    self.registry.note_instance_semantic_loss(loss);
                }
                Some(Err(reason)) => self.conversion_gap(None, reason),
                None => {
                    let LaneNegative::CollectionRefused { reason } = negative else {
                        continue;
                    };
                    self.registry.record_gap(RegistryGap {
                        caller: None,
                        module: None,
                        pid: None,
                        subject: "semantic collection refused".into(),
                        reason: reason.code().into(),
                        budget: None,
                        units: None,
                    });
                }
            }
        }
        for outcome in outcomes {
            let TickOutcome::Invalidation(invalidation) = outcome else {
                // Calls and non-call records carry no negative: refused
                // positives never stage.
                continue;
            };
            let image = match invalidation.scope() {
                InvalidationScope::ImageRetired(image) => Some(*image),
                InvalidationScope::File { image, .. } => Some(*image),
                InvalidationScope::InstancesRetired { image, .. } => Some(*image),
                _ => None,
            };
            let binding =
                image.and_then(|image| self.semantic_bindings.find_by_image(domain, image));
            match finalize_invalidation(
                invalidation.scope(),
                invalidation.position(),
                domain,
                binding,
                &[],
            ) {
                Ok((losses, retirements)) => {
                    for loss in losses {
                        self.registry.note_instance_semantic_loss(loss);
                    }
                    for retirement in retirements {
                        self.registry.retire_instance(retirement);
                    }
                }
                Err(reason) => self.conversion_gap(None, reason),
            }
        }
    }

    /// Count one dropped collected batch's birth-bearing receipts
    /// for the funnel. Every batch-drop gate counts through this, so
    /// dropped offers are named, never silent.
    pub(super) fn drained_batch_births(batch: &crate::inventory_semantics::SemanticBatch) -> u64 {
        crate::semantic_capture::count_birth_receipts(batch.current_receipts())
    }

    /// Record one dropped semantic batch's disposition shadow: its
    /// minimum outcome position (plus exhaustion) joins the next
    /// derivation as shed, so dropped history never vanishes from H3
    /// accounting. Later drops merge into earlier ones: the floor
    /// stays the minimum shed position and exhaustion ORs, so a
    /// second drop never raises the barrier past known loss or
    /// clears a latched exhaustion.
    pub(super) fn record_semantic_drop(
        &mut self,
        batch: &crate::inventory_semantics::SemanticBatch,
    ) {
        let Some(state) = self
            .semantic_finalizer
            .as_mut()
            .filter(|state| state.domain == batch.domain())
        else {
            // Foreign positions belong to a different H0 allocator. The gap
            // remains visible, but it must not become loss in this Session.
            return;
        };
        let floor = batch.min_outcome_position();
        let exhausted = batch.exhausted();
        if floor.is_some() || exhausted {
            let floor = floor.unwrap_or(0);
            state.pending_drop = Some(match state.pending_drop {
                Some((previous, was_exhausted)) => {
                    (previous.min(floor), was_exhausted || exhausted)
                }
                None => (floor, exhausted),
            });
        }
    }

    /// Stash a same-domain refused batch's unjoined calls for the next
    /// finalize's shed count and disclosure gap. Joined calls stay
    /// joined (already counted); foreign-domain batches never stash
    /// (their calls were never collected here, so counting them would
    /// break collected == joined + shed).
    pub(super) fn stash_drop_shed(
        &mut self,
        batch: &crate::inventory_semantics::SemanticBatch,
        drop: &'static str,
    ) {
        let dropped = DroppedCalls::of(batch.outcomes());
        if dropped.is_empty() {
            return;
        }
        // Never recreate a namespace for a retired domain: without a
        // live same-domain namespace there is nowhere to flush to, and
        // a recreated one would refuse every later domain.
        let Some(state) = self
            .semantic_finalizer
            .as_mut()
            .filter(|state| state.domain == batch.domain())
        else {
            return;
        };
        let slot = state.pending_drop_shed.entry(drop).or_default();
        slot.add(dropped);
    }

    /// Disclose stashed drop shed: one unrouted gap per drop label plus
    /// the stop-line count. Shared by stage-refused batches (stashed
    /// without a lane) and oversized reports (stashed without a
    /// registry): both flush at the next finalize with a lane.
    pub(super) fn flush_drop_shed(
        &mut self,
        lane: &mut crate::inventory_semantics::AttestedSemanticLane,
    ) {
        let domain = lane.domain();
        let stashed = self
            .semantic_finalizer
            .as_mut()
            .map(|state| std::mem::take(&mut state.pending_drop_shed))
            .unwrap_or_default();
        for (drop, dropped) in stashed {
            self.publish_drop_shed(lane, domain, drop, dropped);
        }
        let oversized = lane.take_oversized_drop_shed();
        if !oversized.is_empty() {
            self.publish_drop_shed(lane, domain, "oversized", oversized);
        }
    }

    /// THE account of calls shed without a route: the number of the stop
    /// line, and the row of each process that is known by now. Every shed
    /// goes through here, so the two cannot disagree.
    pub(super) fn account_shed_calls(
        &mut self,
        lane: &mut crate::inventory_semantics::AttestedSemanticLane,
        domain: NativeDomainId,
        total: u64,
        images: BTreeMap<(u64, u64), u64>,
    ) {
        lane.note_shed_calls(total);
        self.name_lost_images(domain, images, CallLoss::Unrouted);
    }

    /// Name the process of each image with its lost calls. Unrouted calls of
    /// unknown processes have a total of their own; the others get it here.
    pub(super) fn name_lost_images(
        &mut self,
        domain: NativeDomainId,
        mut images: BTreeMap<(u64, u64), u64>,
        why: CallLoss,
    ) {
        let mut unknown: u64 = images.values().sum();
        // A zero cookie is no process at all.
        images.retain(|(cookie, _), _| *cookie != 0);
        for (caller, calls) in self.semantic_bindings.callers_of_images(domain, images) {
            self.registry.count_lost_calls(caller, None, calls, why);
            unknown -= calls;
        }
        if why != CallLoss::Unrouted {
            self.registry.count_lost_calls_of_unknown(unknown, why);
        }
    }

    /// Disclose the calls of one dropped batch: the shed ones, and the
    /// joined ones that now never reach a row.
    pub(super) fn publish_drop_shed(
        &mut self,
        lane: &mut crate::inventory_semantics::AttestedSemanticLane,
        domain: NativeDomainId,
        drop: &'static str,
        dropped: DroppedCalls,
    ) {
        self.name_lost_images(domain, dropped.joined_images, CallLoss::BatchDropped);
        let unread: u64 = dropped.unread.images.values().sum();
        lane.note_shed_calls(unread);
        self.name_lost_images(domain, dropped.unread.images, CallLoss::NotRead);
        if dropped.unread.more {
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: crate::discovery::caller_registry::CALLS_WITHOUT_ROW_SUBJECT.into(),
                reason: format!(
                    "at least {unread} calls: the recording ended before the last records were read"
                ),
                budget: None,
                units: None,
            });
        }
        let counted = dropped.shed;
        let total: u64 = counted
            .values()
            .fold(0, |sum, count| sum.saturating_add(*count));
        if total == 0 {
            return;
        }
        let labels = counted
            .iter()
            .map(|(label, count)| format!("{label}={count}"))
            .collect::<Vec<_>>()
            .join(" ");
        self.registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "semantic calls unrouted".into(),
            reason: format!(
                "{total} calls shed from a dropped {drop} batch ({labels}) with {} bindings",
                self.semantic_bindings.len()
            ),
            budget: None,
            units: None,
        });
        self.account_shed_calls(lane, domain, total, dropped.shed_images);
    }

    /// Resolve semantic batches a latched machine stranded behind
    /// its unfinished Joint publication, so the exit-hold abandon
    /// strands neither a Prepared blocker nor an unpublished batch.
    /// A Prepared batch drains S1-direct and mints its H3 (its calls
    /// already joined at H0, so nothing sheds); a Collected batch
    /// drops through the audited path (H3 shed shadow plus the
    /// immediate shed count, so collected == joined + shed holds on
    /// the stop line). Either would otherwise block every later
    /// finalization (Prepared) or vanish under the next stage
    /// (Collected).
    pub(crate) fn abandon_stranded_semantic_batches(
        &mut self,
        lane: &mut crate::inventory_semantics::AttestedSemanticLane,
    ) {
        let pending = self
            .semantic_finalizer
            .as_mut()
            .and_then(|state| state.pending_semantic.take());
        match pending {
            None => {}
            Some(PendingSemanticBatch::Collected(batch)) => {
                let births = Self::drained_batch_births(&batch);
                self.joint_births.joint_birth_funnel.dropped_abandoned = self
                    .joint_births
                    .joint_birth_funnel
                    .dropped_abandoned
                    .saturating_add(births);
                self.record_semantic_drop(&batch);
                let dropped = DroppedCalls::of(batch.outcomes());
                self.publish_drop_shed(lane, batch.domain(), "abandoned", dropped);
            }
            Some(PendingSemanticBatch::Prepared(mut prepared)) => {
                self.drain_prepared_s1(&mut prepared, joint::BirthDisposeCause::Abandoned);
                self.finish_semantic_preparation(prepared, lane.stash_pending_floor());
            }
        }
    }

    /// Latch the run's semantic seal on the registry: the driver
    /// calls this on the sealed arms, so init evidence and the
    /// honest absence wording exist only past the seal.
    pub(crate) fn note_semantic_sealed(&mut self) {
        self.registry.set_semantic_sealed();
    }
}
