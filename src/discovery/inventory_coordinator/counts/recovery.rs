//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator/counts.rs

use super::*;

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Test-only: recovery-order entries examined by order removals.
    #[cfg(test)]
    pub(crate) fn recovery_order_search_visits_for_test(&self) -> u64 {
        self.recovery.recovery_order_search_visits
    }

    pub(super) fn recovery_is_current(&self, key: PairKey, epoch: OwnershipEpoch) -> bool {
        let Some(recovery) = self.recovery.recoveries.get(&key) else {
            return false;
        };
        if recovery.epoch() != Some(epoch) || recovery.epoch_pending() || recovery.receipt_refused()
        {
            return false;
        }
        let Some(record) = self.adapter.record(recovery.caller()) else {
            return false;
        };
        if record.retired
            || self.adapter.live_id(record.pid) != Some(recovery.caller())
            || self
                .adapter
                .live_pin(record.pid)
                .is_none_or(|(_, pin)| !self.adapter.source().still_the_same(pin))
            || !self.binder.domain_active(key.image.domain())
        {
            return false;
        }
        let Some(scan) = recovery.scan() else {
            return false;
        };
        if record.start_time != scan.generation().start_time
            || record.exe != scan.generation().exe
            || record.first_seen_ns > scan.started_ns()
        {
            return false;
        }
        if self.coverage.capture().is_some_and(|capture| {
            capture.stopped
                || capture.unproven.is_some()
                || self
                    .attach_set
                    .endpoint(recovery.endpoint())
                    .is_none_or(|endpoint| {
                        endpoint.object.index() != key.object
                            || capture.changed_objects.contains(&endpoint.object)
                    })
        }) {
            return false;
        }
        matches!(self.pairs.count_ownership.candidates(recovery.caller(), key.object), CurrentCandidates::Sole { epoch: current, module, .. }
            if current == epoch && self.registry.module_id_for(&module)
                .and_then(|id| self.registry.module(id).zip(self.registry.edge(recovery.caller(), id)))
                .is_some_and(|(module, edge)| module.admission == AdmissionState::Admitted
                    && edge.mapping == MappingState::Mapped && !edge.double_loaded))
            && recovery.sighting().is_some_and(|sighting| {
                matches!(
                    self.binder.check_current_binding(sighting),
                    CurrentBindingCheck::Proven
                )
            })
    }

    /// A bounded comparison resolved to the carrier that already placed this
    /// pair. Resume its full ordinary growth, with its original staged base.
    pub(super) fn resume_deferred_count(
        &mut self,
        key: PairKey,
        recovery: &mut PairRecovery,
        module: &ModuleKey,
        held: Option<PairCount>,
    ) {
        recovery.resume();
        let Some(PairTarget::Bound {
            staged, staged_ns, ..
        }) = self.pairs.pair_targets.get(&key)
        else {
            return;
        };
        let (staged, staged_ns) = (*staged, *staged_ns);
        let Some(count) = held.filter(|count| count.count > staged) else {
            return;
        };
        self.stage_pair_count(
            recovery.caller(),
            module,
            rebased_count(count, staged),
            staged_ns,
            staged,
            Some((key, count.count)),
        );
        recovery.tell(count.count);
        if let Some(PairTarget::Bound {
            base,
            staged,
            staged_ns,
            base_since,
            ..
        }) = self.pairs.pair_targets.get_mut(&key)
        {
            *base = count.count;
            *staged = count.count;
            *staged_ns = count.anchor_ns;
            *base_since = count.anchor_ns;
        }
    }

    /// Settle one pair recovery that can never suspend: a Dropped or
    /// pruned pair (never publishes, so no retirement proof is needed),
    /// or any pair whose caller record is gone (folded or otherwise
    /// forgotten). The withheld range discloses through the existing
    /// retirement-count gap (never silent; gaps name the folded caller
    /// by label without pinning it), the Dropped base, tombstone and
    /// aggregate stay untouched for exact pruning and revival, a live
    /// target naming the same gone caller drops into Dropped (like the
    /// fold), and the recovery leaves the map and order. A live target
    /// naming a different caller (a revival past a stuck entry) keeps
    /// its target, held read and generation — only the stuck recovery
    /// leaves, so the reviving caller can mint its own. Never suspends,
    /// never rewrites a base to a watermark, never clobbers.
    pub(in crate::discovery::engine::inventory_coordinator) fn settle_pair_recovery(
        &mut self,
        key: PairKey,
        mut recovery: PairRecovery,
        held: Option<PairCount>,
        fold_order: Option<&mut PairFoldWork>,
    ) {
        let live_same_caller = matches!(
            self.pairs.pair_targets.get(&key),
            Some(
                PairTarget::Bound { caller, .. }
                    | PairTarget::Pending { caller, .. }
                    | PairTarget::Suspended { caller, .. }
            ) if *caller == recovery.caller()
        );
        // A held read for a different live caller belongs to that
        // caller, not to this recovery: never gap it here.
        let gap_held = if live_same_caller
            || !matches!(
                self.pairs.pair_targets.get(&key),
                Some(
                    PairTarget::Bound { .. }
                        | PairTarget::Pending { .. }
                        | PairTarget::Suspended { .. }
                )
            ) {
            held
        } else {
            None
        };
        recovery.withhold();
        let flushed = recovery.unknown_through();
        if let Some(held) = gap_held {
            self.diagnostic_withheld(
                key,
                &recovery,
                recovery.watermark(),
                held.count,
                DiagnosticReason::IdentityChanged,
                Some(held),
            );
            self.name_uncounted_calls(recovery.caller(), recovery.watermark(), held.count, "");
            recovery.tell(held.count);
        }
        recovery.withhold_through(flushed);
        self.flush_withheld_prefix(key, &mut recovery, DiagnosticReason::IdentityChanged);
        if live_same_caller {
            // The Dropped base remembers attributed or disclosed
            // history: never below the flushed watermark, so a later
            // revival rebinds past the disclosed range instead of
            // attributing it again.
            let (base, base_since) = self.pair_drop_base(&key);
            let base = base.max(recovery.watermark());
            let _ = self.take_pruned_pair_base(&key);
            let (pid, owner_start) = self.record_pid_and_start_or_unknown(recovery.caller());
            self.pairs.pair_targets.insert(
                key,
                PairTarget::Dropped {
                    base,
                    base_since,
                    pid,
                    owner_start,
                },
            );
            self.pairs.pair_counts.remove(&key);
            self.placement.forget(&key);
        }
        match fold_order {
            Some(pairs) => self.remove_fold_order_key(pairs, &key),
            None => {
                if let Some(pos) = self
                    .recovery
                    .recovery_order
                    .iter()
                    .position(|keyed| *keyed == key)
                {
                    #[cfg(test)]
                    {
                        self.recovery.recovery_order_search_visits = self
                            .recovery
                            .recovery_order_search_visits
                            .saturating_add(pos as u64 + 1);
                    }
                    self.recovery.recovery_order.swap_remove(pos);
                    if self.recovery.recovery_cursor > pos {
                        self.recovery.recovery_cursor -= 1;
                    }
                    self.recovery.recovery_cursor %= self.recovery.recovery_order.len().max(1);
                } else {
                    #[cfg(test)]
                    {
                        self.recovery.recovery_order_search_visits = self
                            .recovery
                            .recovery_order_search_visits
                            .saturating_add(self.recovery.recovery_order.len() as u64);
                    }
                }
            }
        }
    }

    pub(in crate::discovery::engine::inventory_coordinator) fn suspend_recovery(
        &mut self,
        key: PairKey,
        recovery: &mut PairRecovery,
    ) {
        recovery.suspend(match self.pairs.pair_targets.get(&key) {
            Some(PairTarget::Bound { staged_ns, .. }) => Some(*staged_ns),
            Some(PairTarget::Pending { base_since, .. }) => Some(*base_since),
            _ => None,
        });
        self.pairs.pair_targets.insert(
            key,
            PairTarget::Suspended {
                caller: recovery.caller(),
                endpoint: recovery.endpoint(),
                base: recovery.watermark(),
                base_since: recovery.fence().map_or(0, |fence| fence.anchor_ns),
            },
        );
    }

    /// Only a classified contiguous unknown prefix is disclosed here. Callers
    /// first resolve historical generic decisions and continuing ownership.
    pub(in crate::discovery::engine::inventory_coordinator) fn flush_withheld_prefix(
        &mut self,
        key: PairKey,
        recovery: &mut PairRecovery,
        release: DiagnosticReason,
    ) {
        self.diagnostic_withheld(
            key,
            recovery,
            recovery.watermark(),
            recovery.withheld_through(),
            release,
            None,
        );
        self.name_uncounted_calls(
            recovery.caller(),
            recovery.watermark(),
            recovery.withheld_through(),
            "",
        );
        recovery.tell_withheld();
    }

    /// Remember the first count advance of the current ownership receipt.
    pub(in crate::discovery::engine::inventory_coordinator) fn remember_retirement_advance(
        &mut self,
        key: PairKey,
        count: PairCount,
        advanced: bool,
    ) {
        let Some(recovery) = self.recovery.of(&key) else {
            return;
        };
        let ownership = self
            .pairs
            .ownership()
            .ordinary_view(recovery.caller(), key.object);
        let sole = match ownership.candidate {
            Some(CurrentCandidates::Sole { module, epoch, .. }) => Some((module, *epoch)),
            _ => None,
        };
        let deferred = self
            .pairs
            .ownership()
            .deferred(recovery.caller(), key.object);
        let changed = sole.is_some_and(|(module, _)| {
            self.registry.module_id_for(module) != Some(recovery.carrier())
        });
        let continuing = sole.is_some_and(|(_, epoch)| recovery.epoch() == Some(epoch));
        let continuity = recovery.ordinary_checkpoint() != 0
            && recovery.ordinary_checkpoint() == ownership.sequence
            && (ownership.startup || sole.is_some() && !changed)
            && !deferred;
        let ordinary = !recovery.blocked()
            && !recovery.recovered()
            && continuity
            && (recovery.epoch().is_none() || recovery.epoch_pending() && continuing);
        let view = self.pairs.ownership().receipt_view(recovery.caller());
        let scan = if continuing {
            recovery.scan().cloned()
        } else {
            self.pairs.ownership().supporting_scan(recovery.caller())
        };
        let recovery = self
            .recovery
            .recoveries
            .get_mut(&key)
            .expect("checked exact pair");
        let mut work = ReceiptWork::new();
        // Candidate lookup already visits the caller, index and summary. Charge
        // the additional failure, checkpoint and publication-interlock guards.
        work.spend(3);
        recovery.defer_count(deferred || changed || !continuity);
        let was_refused = recovery.receipt_refused();
        recovery.normalize_reads(&view, continuing || ordinary, &mut work);
        if !was_refused && recovery.receipt_refused() {
            if let Some(recorder) = self.diag.recorder() {
                record_recovery_refusal(
                    recorder,
                    &self.adapter,
                    key,
                    recovery,
                    DiagnosticReason::CountInvalid,
                );
            }
            self.registry.record_gap(RegistryGap {
                caller: Some(recovery.caller()), module: None, pid: None,
                subject: "count retirement earlier read invariant refused".into(),
                reason: "a late earlier equivalent read contradicts a finalized boundary; history remains immutable and future retirement attribution is refused".into(), budget: None,
                units: None,
            });
        }
        if recovery.receipt_refused() || ordinary {
            return;
        }
        let Some(scan) = scan else { return };
        // Historical Pending requests retain their observation and generation.
        // Deferral protects newer reads even when blocked=true and epoch=None.
        if (continuing && recovery.fence().is_some())
            || !advanced
            || !count.retirement_usable
            || count.count <= recovery.watermark()
            || count.anchor_ns <= scan.finished_ns()
        {
            return;
        }
        let mut vacant = None;
        for index in 0..3 {
            work.visit();
            match &recovery.pending_reads()[index] {
                Some(tag) if Arc::ptr_eq(&tag.scan, &scan) || tag.scan.equivalent(&scan) => return,
                None => vacant = Some(index),
                _ => {}
            }
        }
        work.visit();
        if let Some(index) = vacant {
            recovery.keep_read(index, TaggedCountRead { scan, read: count });
        } else {
            // Three identities are the caller's entire retained receipt view.
            // A fourth after normalization is an invariant failure, not a spill
            // queue, an overwritten first read or a successful conservative path.
            recovery.refuse_fourth_read(count.count);
            if let Some(recorder) = self.diag.recorder() {
                record_recovery_refusal(
                    recorder,
                    &self.adapter,
                    key,
                    recovery,
                    DiagnosticReason::BudgetRefused,
                );
            }
            self.registry.record_gap(RegistryGap {
                caller: Some(recovery.caller()), module: None, pid: None,
                subject: "count retirement receipt invariant refused".into(),
                reason: "a fourth unresolved current receipt remained after fixed-slot normalization; future retirement attribution is refused".into(),
                budget: Some(BudgetRefusal { resource: "inventory_count_retirements", limit: 3, requested: 4 }),
                units: None,
            });
        }
    }
}
