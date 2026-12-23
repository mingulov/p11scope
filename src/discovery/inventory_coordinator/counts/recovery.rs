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
        if recovery.epoch != Some(epoch) || recovery.epoch_pending || recovery.receipt_refused {
            return false;
        }
        let Some(record) = self.adapter.record(recovery.caller) else {
            return false;
        };
        if record.retired
            || self.adapter.live_id(record.pid) != Some(recovery.caller)
            || self
                .adapter
                .live_pin(record.pid)
                .is_none_or(|(_, pin)| !self.adapter.source().still_the_same(pin))
            || !self.binder.domain_active(key.image.domain())
        {
            return false;
        }
        let Some(scan) = recovery.scan.as_ref() else {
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
                    .endpoint(recovery.endpoint)
                    .is_none_or(|endpoint| {
                        endpoint.object.index() != key.object
                            || capture.changed_objects.contains(&endpoint.object)
                    })
        }) {
            return false;
        }
        matches!(self.pairs.count_ownership.candidates(recovery.caller, key.object), CurrentCandidates::Sole { epoch: current, module, .. }
            if current == epoch && self.registry.module_id_for(&module)
                .and_then(|id| self.registry.module(id).zip(self.registry.edge(recovery.caller, id)))
                .is_some_and(|(module, edge)| module.admission == AdmissionState::Admitted
                    && edge.mapping == MappingState::Mapped && !edge.double_loaded))
            && recovery.sighting.as_ref().is_some_and(|sighting| {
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
        recovery.deferred_count = false;
        recovery.clear_reads();
        recovery.epoch_pending = false;
        recovery.epoch = None;
        recovery.scan = None;
        recovery.sighting = None;
        recovery.fence = None;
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
            recovery.caller,
            module,
            rebased_count(count, staged),
            staged_ns,
            staged,
            Some((key, count.count)),
        );
        recovery.watermark = recovery.watermark.max(count.count);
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
            ) if *caller == recovery.caller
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
        recovery.withhold_reads();
        if let Some(read) = recovery.fence.take() {
            recovery.withheld_through = recovery.withheld_through.max(read.count);
        }
        let flushed = recovery.withheld_through.max(recovery.discarded_through);
        if let Some(held) = gap_held {
            self.diagnostic_withheld(
                key,
                &recovery,
                recovery.watermark,
                held.count,
                DiagnosticReason::IdentityChanged,
                Some(held),
            );
            self.registry.note_retirement_count_gap(
                recovery.caller,
                recovery.watermark,
                held.count,
                "",
            );
            recovery.watermark = recovery.watermark.max(held.count);
        }
        recovery.withheld_through = recovery.watermark.max(flushed);
        recovery.discarded_through = recovery.watermark;
        self.flush_withheld_prefix(key, &mut recovery, DiagnosticReason::IdentityChanged);
        if live_same_caller {
            // The Dropped base remembers attributed or disclosed
            // history: never below the flushed watermark, so a later
            // revival rebinds past the disclosed range instead of
            // attributing it again.
            let (base, base_since) = self.pair_drop_base(&key);
            let base = base.max(recovery.watermark);
            let _ = self.take_pruned_pair_base(&key);
            let (pid, owner_start) = self.record_pid_and_start_or_unknown(recovery.caller);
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
        recovery.blocked = true;
        recovery.recovered = false;
        match self.pairs.pair_targets.get(&key) {
            Some(PairTarget::Bound { staged_ns, .. }) => recovery.counted_until_ns = *staged_ns,
            Some(PairTarget::Pending { base_since, .. }) => {
                recovery.counted_until_ns = *base_since;
            }
            _ => {}
        }
        self.pairs.pair_targets.insert(
            key,
            PairTarget::Suspended {
                caller: recovery.caller,
                endpoint: recovery.endpoint,
                base: recovery.watermark,
                base_since: recovery.fence.map_or(0, |fence| fence.anchor_ns),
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
            recovery.watermark,
            recovery.withheld_through,
            release,
            None,
        );
        self.registry.note_retirement_count_gap(
            recovery.caller,
            recovery.watermark,
            recovery.withheld_through,
            "",
        );
        recovery.watermark = recovery.watermark.max(recovery.withheld_through);
        recovery.withheld_through = recovery.watermark;
    }
}
