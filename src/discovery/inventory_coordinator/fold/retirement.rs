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
        self.adapter.mark_leader_exit_pending(id, None);
        self.semantic_bindings.release_successor(id);
        // Each retirement stages once: held handoffs report the old
        // incarnation at mint and again at commit, and the second report
        // is a no-op here (owner binding rides the normal event path).
        if !self.fold.staged_retirements.insert(id) {
            return;
        }
        self.pairs.forget_live_caller(id);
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
    /// ordinary confirmed arm can stage it. The same holds when it ran another
    /// program: the key of the count holds the exec number, so growth under
    /// the old number is the old program's. Anything else (armed
    /// retirement, a blocked recovery, a disagreeing carrier, an unproven
    /// origin, reuse or loss) keeps the conservative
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
        // A second complete look at the process is not needed either: a pair
        // that is Bound was tied to one caller and one provider by the first,
        // and its key names the process, its exec number and the file.
        if recovery.blocked || Self::retirement_armed(recovery) {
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
                    && matches!(
                        record.lifecycle,
                        CallerLifecycle::Exited | CallerLifecycle::ExecRetired
                    )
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
                    withheld_why(reason),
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
