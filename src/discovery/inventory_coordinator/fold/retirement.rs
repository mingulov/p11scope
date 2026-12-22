//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator/fold.rs

use super::*;

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    pub(in crate::discovery::engine::inventory_coordinator) fn retire_caller_in_registry(
        &mut self,
        id: CallerId,
        now_ns: u64,
    ) {
        self.leader_exit.caller_retired(id);
        self.adapter.mark_leader_exit_pending(id, false);
        self.semantic_bindings.release_successor(id);
        // Each retirement stages once: held handoffs report the old
        // incarnation at mint and again at commit, and the second report
        // is a no-op here (owner binding rides the normal event path).
        if !self.fold.staged_retirements.insert(id) {
            return;
        }
        self.pairs.ownership_mut().forget_live(id);
        let reason = self
            .adapter
            .record(id)
            .and_then(|record| record.lifecycle_reason.clone())
            .unwrap_or_else(|| "caller retired".into());
        self.registry.retire_caller(id, reason, now_ns);
    }

    /// Constant indexed work for this actual update only: normalize at most
    /// three receipt tags before capturing the current receipt's first advance.
    /// A retired-with-proven-exit caller whose pair was never disowned is
    /// not a retirement boundary: its terminal growth is pre-exit history
    /// on a sole-continuous owner, and the pair stays Bound so the
    /// ordinary confirmed arm can stage it. Anything else (armed
    /// retirement, a blocked recovery, a disagreeing carrier, an unproven
    /// origin, an exec transition, reuse or loss) keeps the conservative
    /// cancel path. Sticky lifetime deferral is not consulted: in the
    /// scan lane the candidate is always Unknown, so every lifetime
    /// advance defers.
    pub(in crate::discovery::engine::inventory_coordinator) fn retirement_exit_clean(
        &self,
        key: PairKey,
        recovery: &PairRecovery,
    ) -> bool {
        // Note: deferred_count is sticky from life (in the scan lane the
        // candidate is always Unknown, so every advance defers) and must
        // not veto a clean exit. Genuine sharing still blocks through
        // `blocked`, an armed transition still cancels through `armed`,
        // a carrier disagreement still cancels below, and the terminal
        // read still needs the ordinary confirmed-arm proof (admitted ==
        // edged == cached) to place.
        if recovery.ordinary_checkpoint == 0 || recovery.blocked || Self::retirement_armed(recovery)
        {
            return false;
        }
        let ownership = self
            .pairs
            .ownership()
            .ordinary_view(recovery.caller, key.object);
        let changed = matches!(
            ownership.candidate,
            Some(CurrentCandidates::Sole { module, .. })
            if self.registry.module_id_for(module) != Some(recovery.carrier)
        );
        !changed
            && self.adapter.record(recovery.caller).is_some_and(|record| {
                record.retired
                    && record.lifecycle
                        == crate::discovery::caller_registry::CallerLifecycle::Exited
            })
    }

    /// Whether the retirement authority holds live state for this pair: an
    /// epoch (armed or pending), a fence, or a refused receipt. Sticky
    /// `deferred_count` alone is not arming, nor are tagged reads (saved
    /// advances stay inert until an epoch consumes them): in a lane whose
    /// ownership never resolves, every advance defers and tags, and that
    /// permanent deferral must not veto present-tense ordinary proof.
    pub(in crate::discovery::engine::inventory_coordinator) fn retirement_armed(
        recovery: &PairRecovery,
    ) -> bool {
        recovery.epoch.is_some()
            || recovery.epoch_pending
            || recovery.fence.is_some()
            || recovery.receipt_refused
    }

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
            .ordinary_view(recovery.caller, key.object);
        let sole = match ownership.candidate {
            Some(CurrentCandidates::Sole { module, epoch, .. }) => Some((module, *epoch)),
            _ => None,
        };
        let deferred = self.pairs.ownership().deferred(recovery.caller, key.object);
        let changed = sole.is_some_and(|(module, _)| {
            self.registry.module_id_for(module) != Some(recovery.carrier)
        });
        let continuing = sole.is_some_and(|(_, epoch)| recovery.epoch == Some(epoch));
        let continuity = recovery.ordinary_checkpoint != 0
            && recovery.ordinary_checkpoint == ownership.sequence
            && (ownership.startup || sole.is_some() && !changed)
            && !deferred;
        let ordinary = !recovery.blocked
            && !recovery.recovered
            && continuity
            && (recovery.epoch.is_none() || recovery.epoch_pending && continuing);
        let view = self.pairs.ownership().receipt_view(recovery.caller);
        let scan = if continuing {
            recovery.scan.clone()
        } else {
            self.pairs.ownership().supporting_scan(recovery.caller)
        };
        let recovery = self.recovery.of_mut(&key).expect("checked exact pair");
        let mut work = ReceiptWork::new();
        // Candidate lookup already visits the caller, index and summary. Charge
        // the additional failure, checkpoint and publication-interlock guards.
        work.spend(3);
        recovery.deferred_count |= deferred || changed || !continuity;
        let was_refused = recovery.receipt_refused;
        recovery.normalize_reads(&view, continuing || ordinary, &mut work);
        if !was_refused && recovery.receipt_refused {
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
                caller: Some(recovery.caller), module: None, pid: None,
                subject: "count retirement earlier read invariant refused".into(),
                reason: "a late earlier equivalent read contradicts a finalized boundary; history remains immutable and future retirement attribution is refused".into(), budget: None,
                units: None,
            });
        }
        if recovery.receipt_refused || ordinary {
            return;
        }
        let Some(scan) = scan else { return };
        // Historical Pending requests retain their observation and generation.
        // Deferral protects newer reads even when blocked=true and epoch=None.
        if (continuing && recovery.fence.is_some())
            || !advanced
            || !count.retirement_usable
            || count.count <= recovery.watermark
            || count.anchor_ns <= scan.finished_ns()
        {
            return;
        }
        let mut vacant = None;
        for index in 0..3 {
            work.visit();
            match &recovery.pending_reads[index] {
                Some(tag) if Arc::ptr_eq(&tag.scan, &scan) || tag.scan.equivalent(&scan) => return,
                None => vacant = Some(index),
                _ => {}
            }
        }
        work.visit();
        if let Some(index) = vacant {
            recovery.pending_reads[index] = Some(TaggedCountRead { scan, read: count });
        } else {
            // Three identities are the caller's entire retained receipt view.
            // A fourth after normalization is an invariant failure, not a spill
            // queue, an overwritten first read or a successful conservative path.
            recovery.receipt_refused = true;
            recovery.deferred_count = true;
            recovery.withhold_reads();
            recovery.discarded_through = recovery.discarded_through.max(count.count);
            if let Some(read) = recovery.fence.take() {
                recovery.withheld_through = recovery.withheld_through.max(read.count);
            }
            recovery.epoch = None;
            recovery.scan = None;
            recovery.sighting = None;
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
                caller: Some(recovery.caller), module: None, pid: None,
                subject: "count retirement receipt invariant refused".into(),
                reason: "a fourth unresolved current receipt remained after fixed-slot normalization; future retirement attribution is refused".into(),
                budget: Some(BudgetRefusal { resource: "inventory_count_retirements", limit: 3, requested: 4 }),
                units: None,
            });
        }
    }

    pub(in crate::discovery::engine::inventory_coordinator) fn cancel_retirement_candidate(
        &mut self,
        key: PairKey,
        recovery: &mut PairRecovery,
        held: Option<PairCount>,
        reason: DiagnosticReason,
    ) {
        self.diagnostic_recovery_decision(
            key,
            recovery,
            reason,
            held,
            DiagnosticDecision::Rejected,
        );
        let predecessor = self.generic_predecessor(key, recovery);
        let protected = recovery.deferred_count
            || recovery.epoch.is_some()
            || recovery.scan.is_some()
            || recovery.pending_reads.iter().any(Option::is_some);
        recovery.withhold_reads();
        if let Some(read) = recovery.fence.take() {
            recovery.withheld_through = recovery.withheld_through.max(read.count);
        }
        recovery.epoch = None;
        recovery.epoch_pending = false;
        recovery.scan = None;
        recovery.sighting = None;
        recovery.deferred_count = predecessor && protected;
        if !predecessor {
            // No surviving allocation candidate remains after genuine revocation.
            // The held read is classified first: flushing first would fold a
            // retained read into the unknown prefix and suppress this emit.
            // The flush below then discloses only the remainder beyond held.
            let flushed = recovery.withheld_through.max(recovery.discarded_through);
            if let Some(held) = held {
                self.diagnostic_withheld(
                    key,
                    recovery,
                    recovery.watermark,
                    held.count,
                    reason,
                    Some(held),
                );
                self.registry.note_retirement_count_gap(
                    recovery.caller,
                    recovery.watermark,
                    held.count,
                );
                recovery.watermark = recovery.watermark.max(held.count);
            }
            recovery.withheld_through = recovery.watermark.max(flushed);
            recovery.discarded_through = recovery.watermark;
            self.flush_withheld_prefix(key, recovery, reason);
            self.suspend_recovery(key, recovery);
        }
    }

    pub(in crate::discovery::engine::inventory_coordinator) fn note_retirement_metadata_refusal(
        &mut self,
        caller: CallerId,
    ) {
        if self.diag.is_on() {
            let mut record = DiagnosticRecord::new(DiagnosticKind::OwnershipTransition);
            self.diagnostic_identity(&mut record, caller);
            record.reason = Some(DiagnosticReason::BudgetRefused);
            record.context_unavailable = true;
            if let Some(recorder) = self.diag.recorder() {
                recorder.record(record);
            }
        }
        let limit = self.registry.limits().max_edges;
        self.registry.record_gap(RegistryGap {
            caller: Some(caller),
            module: None,
            pid: None,
            subject: "count retirement metadata refused".into(),
            reason: "the bounded retirement metadata was not retained; ordinary exact single-owner counting continues, but a later ownership change has unknown count eligibility and cannot recover".into(),
            budget: Some(BudgetRefusal {
                resource: "inventory_count_retirements",
                limit,
                requested: limit.saturating_add(1),
            }),
            units: None,
        });
    }
}
