//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal.rs

use super::*;

/// One seal's post-consumption audit: the fault pair bracketing the tick,
/// the drain's malformed delta, H3's disposition and the closure
/// generation the bootstrap must match. Validity is established by
/// [`JournalAuditReceipt::check`]; possession alone proves nothing, so the
/// fields stay private and every constructor funnels through the check.
#[derive(Debug, Clone)]
pub(crate) struct JournalAuditReceipt {
    pub(super) fault_before: u64,
    pub(super) fault_after: u64,
    pub(super) fault_error: Option<FaultReadError>,
    pub(super) malformed_delta: u64,
    pub(super) discarded_delta: u64,
    pub(super) counter_error: bool,
    pub(super) resource_refused: bool,
    pub(super) h3: H3DispositionEvidence,
    pub(super) h0_below: u64,
    pub(super) closure_generation: u64,
    pub(super) drain_domain: Option<u64>,
}

/// One collection's audit evidence: per-form counts, the drain's
/// malformed delta, the checked-fault pair bracketing the tick, the
/// Session drain the quantum was collected through (read from the
/// drain itself, never a caller label), and H0's allocation watermark
/// below which every position was minted for this quantum.
#[derive(Debug, Clone, Copy)]
pub(crate) struct JournalCollection {
    pub(crate) ingested: u64,
    pub(crate) ordinary: u64,
    pub(crate) malformed_delta: u64,
    pub(crate) discarded_delta: u64,
    pub(crate) counter_error: bool,
    pub(crate) resource_refused: bool,
    pub(crate) fault_before: u64,
    pub(crate) fault_after: u64,
    pub(crate) fault_error: Option<FaultReadError>,
    pub(crate) drain_domain: u64,
    pub(crate) h0_allocated_below: u64,
}

impl JournalAuditReceipt {
    #[cfg(test)]
    pub(crate) fn h3_for_test(&self) -> &H3DispositionEvidence {
        &self.h3
    }

    #[cfg(test)]
    pub(crate) fn resource_refused_for_test(&self) -> bool {
        self.resource_refused
    }

    /// Production audit from one collection plus the actual H3
    /// finalizer's latest disposition (taken through
    /// [`H3EvidenceSource`], never caller-supplied) and the live
    /// closure generation. The seal's check rules decide; this only
    /// binds the evidence.
    pub(crate) fn collect(
        collection: &JournalCollection,
        source: &mut impl H3EvidenceSource,
        closure_generation: u64,
    ) -> Self {
        Self {
            fault_before: collection.fault_before,
            fault_after: collection.fault_after,
            fault_error: collection.fault_error,
            malformed_delta: collection.malformed_delta,
            discarded_delta: collection.discarded_delta,
            counter_error: collection.counter_error,
            resource_refused: collection.resource_refused,
            h3: source.take_h3_disposition(),
            h0_below: collection.h0_allocated_below,
            closure_generation,
            drain_domain: Some(collection.drain_domain),
        }
    }

    #[cfg(test)]
    pub(crate) fn scripted(
        fault_before: u64,
        fault_after: u64,
        fault_error: Option<FaultReadError>,
        malformed_delta: u64,
        h3: H3DispositionEvidence,
        closure_generation: u64,
    ) -> Self {
        Self::scripted_h0(
            fault_before,
            fault_after,
            fault_error,
            malformed_delta,
            h3,
            closure_generation,
            0,
        )
    }

    /// Scripted audit with an explicit H0 allocation watermark: the H3
    /// rules compare evidence to `h0_below`, never to the frontier. The
    /// plain scripted form watermarks zero, which passes any staged
    /// maximum; use this form to pin H3 strictness.
    #[cfg(test)]
    pub(crate) fn scripted_h0(
        fault_before: u64,
        fault_after: u64,
        fault_error: Option<FaultReadError>,
        malformed_delta: u64,
        h3: H3DispositionEvidence,
        closure_generation: u64,
        h0_below: u64,
    ) -> Self {
        Self {
            fault_before,
            fault_after,
            fault_error,
            malformed_delta,
            discarded_delta: 0,
            counter_error: false,
            resource_refused: false,
            h3,
            h0_below,
            closure_generation,
            drain_domain: None,
        }
    }

    /// The audit rules: an unreadable or changed fault, a break in
    /// the cumulative fault chain, any malformed record, any
    /// reader-consumed discard, a seal-time fault move, undisposed or
    /// lost H3 history below the collection's H0 allocation watermark
    /// (compared in H0's own position space, never against the journal
    /// frontier), or a stale closure each refuse the seal. The caller
    /// voids staged proof on fault/malformed/discard/loss and stops on
    /// exhaustion; pending, forgiven or above-watermark loss, and stale
    /// closures refuse without voiding.
    pub(super) fn check(
        &self,
        last_fault: Option<u64>,
        h3_voided_below: u64,
        current_closure: u64,
        seal_epoch: &Result<u64, FaultReadError>,
    ) -> Result<(), JournalGap> {
        match self.fault_error {
            Some(FaultReadError::Unreadable) => return Err(JournalGap::FaultUnreadable),
            Some(FaultReadError::Saturated) => return Err(JournalGap::FaultSaturated),
            None => {}
        }
        if self.fault_before != self.fault_after {
            return Err(JournalGap::FaultChanged);
        }
        // Cumulative chain: this collection must open where the last
        // seal closed. A move between collections absorbs when the
        // bracket is clean and the cell is sane (re-baselining without
        // voiding); a move within one still voids.
        if last_fault.is_some_and(|last| self.fault_before != last) {
            return Err(JournalGap::FaultChanged);
        }
        if self.counter_error {
            return Err(JournalGap::CounterUnprovable);
        }
        if self.malformed_delta != 0 {
            return Err(JournalGap::Malformed);
        }
        // Reader-consumed discards are lost history: the seal voids
        // rather than certifying across them.
        if self.discarded_delta != 0 {
            return Err(JournalGap::Discarded);
        }
        // Seal-time native re-read: the cell must still show the
        // audited epoch when the seal runs. A reading above the u32
        // domain is a broken reader (production maps it to Saturated),
        // never a post-collection move for the absorb: reject it here
        // like the domain leg does, so both choke points agree.
        match seal_epoch {
            Ok(epoch) if *epoch == self.fault_after => {}
            Ok(epoch) if *epoch > u64::from(u32::MAX) => {
                return Err(JournalGap::FaultSaturated);
            }
            Ok(_) => return Err(JournalGap::FaultChanged),
            Err(FaultReadError::Unreadable) => return Err(JournalGap::FaultUnreadable),
            Err(FaultReadError::Saturated) => return Err(JournalGap::FaultSaturated),
        }
        match &self.h3 {
            H3DispositionEvidence::Exhausted => return Err(JournalGap::H3Exhausted),
            H3DispositionEvidence::StagedLoss { barrier } => {
                // A loss below the watermark voids unless already
                // voided; at or above the watermark it waits for clean
                // evidence without voiding.
                if *barrier < h3_voided_below || *barrier >= self.h0_below {
                    return Err(JournalGap::H3Pending);
                }
                return Err(JournalGap::H3Loss);
            }
            H3DispositionEvidence::Clean {
                staged_max,
                pending_floor,
            } => {
                // Every H0 position below the watermark is disposed:
                // staging reaches it and nothing pends below it.
                if *staged_max < self.h0_below.saturating_sub(1)
                    || pending_floor.is_some_and(|floor| floor < self.h0_below)
                {
                    return Err(JournalGap::H3Pending);
                }
            }
        }
        // Original audit resource refusal voids H8 custody in reject_audit;
        // canonical delivery classifies that same original/audit as loss.
        // Seal-time resource refusal with retained custody may still fall
        // back. Neither may downgrade native/H3 loss or complete pending H3.
        if self.resource_refused {
            return Err(JournalGap::ResourceUnavailable);
        }
        if self.closure_generation != current_closure {
            return Err(JournalGap::ClosureStale);
        }
        Ok(())
    }

    /// Seal-time fault reliability: a broken reader (unreadable,
    /// saturated, or above the u32 domain) never absorbs. Returns the
    /// fatal gap when unreliable, None when the reading is sane.
    pub(super) fn seal_reliability_gap(
        seal_epoch: &Result<u64, FaultReadError>,
    ) -> Option<JournalGap> {
        match seal_epoch {
            Ok(epoch) if *epoch > u64::from(u32::MAX) => Some(JournalGap::FaultSaturated),
            Ok(_) => None,
            Err(FaultReadError::Unreadable) => Some(JournalGap::FaultUnreadable),
            Err(FaultReadError::Saturated) => Some(JournalGap::FaultSaturated),
        }
    }

    /// Every independent audit gate (counters, malformed, discards, H3,
    /// resource, closure) in check order. Returns the first failing gap,
    /// None when all pass. A post-collection fault absorb must deny when
    /// this returns Some, reporting the independent gap instead of Ok.
    /// Mirrors [`Self::check`]'s independent arms; the fault-change arms
    /// (within-bracket, chain, reread) stay in check only.
    pub(super) fn independent_gap(
        &self,
        h3_voided_below: u64,
        current_closure: u64,
    ) -> Option<JournalGap> {
        if self.counter_error {
            return Some(JournalGap::CounterUnprovable);
        }
        if self.malformed_delta != 0 {
            return Some(JournalGap::Malformed);
        }
        if self.discarded_delta != 0 {
            return Some(JournalGap::Discarded);
        }
        match &self.h3 {
            H3DispositionEvidence::Exhausted => return Some(JournalGap::H3Exhausted),
            H3DispositionEvidence::StagedLoss { barrier } => {
                if *barrier < h3_voided_below || *barrier >= self.h0_below {
                    return Some(JournalGap::H3Pending);
                }
                return Some(JournalGap::H3Loss);
            }
            H3DispositionEvidence::Clean {
                staged_max,
                pending_floor,
            } => {
                if *staged_max < self.h0_below.saturating_sub(1)
                    || pending_floor.is_some_and(|floor| floor < self.h0_below)
                {
                    return Some(JournalGap::H3Pending);
                }
            }
        }
        if self.resource_refused {
            return Some(JournalGap::ResourceUnavailable);
        }
        if self.closure_generation != current_closure {
            return Some(JournalGap::ClosureStale);
        }
        None
    }
}

impl JournalAdapter {
    /// Adjudicate one owned collection even when no domain is eligible to
    /// seal. Preserve the original affected scope/effects before voiding.
    pub(in crate::semantics_objects) fn audit_collected(
        &mut self,
        model: &mut ObjectSemantics,
        audit: &JournalAuditReceipt,
        fault: &impl FaultEpoch,
    ) -> Result<(), SealFailure> {
        self.check_collection_owner(audit)?;
        let seal_epoch = fault.fault_epoch();
        if let Err(gap) = audit.check(
            self.audit.last_fault,
            self.audit.h3_voided_below,
            self.audit.closure_generation,
            &seal_epoch,
        ) {
            // An absorbed post-collection fault returns Ok with the
            // baseline already pinned; only real voids propagate. The
            // pin below must not overwrite an absorb's re-baseline.
            self.reject_audit(model, audit, gap, seal_epoch)?;
            return Ok(());
        }
        // The audit passed: pin the cumulative baseline. Past the first
        // seal this is a no-op (the chain rule already equated them).
        self.audit.last_fault = Some(audit.fault_after);
        Ok(())
    }

    pub(super) fn reject_audit(
        &mut self,
        model: &mut ObjectSemantics,
        audit: &JournalAuditReceipt,
        mut gap: JournalGap,
        seal_epoch: Result<u64, FaultReadError>,
    ) -> Result<(), SealFailure> {
        // Post-collection absorb fast path (no scope scan, no void): a
        // FaultChanged is either a forward observation (clean bracket,
        // sane cell, no independent loss) that absorbs, or a fatal result
        // that voids/stops/refuses with its own (possibly overridden) gap.
        // Seal reliability and every independent gate deny the absorb and
        // report their own named gap instead of Ok.
        if gap == JournalGap::FaultChanged {
            if let Some(reliability) = JournalAuditReceipt::seal_reliability_gap(&seal_epoch) {
                // Broken reader shadows nothing: stop/void with its own gap.
                gap = reliability;
            } else if audit.fault_error.is_none()
                && audit.fault_before == audit.fault_after
                && let Ok(epoch) = seal_epoch
                && epoch >= audit.fault_after
                && self.audit.last_fault.is_none_or(|last| epoch >= last)
            {
                if let Some(other) =
                    audit.independent_gap(self.audit.h3_voided_below, self.audit.closure_generation)
                {
                    // Independent loss/pending/exhaustion/closure denies
                    // the absorb: refuse with its named disposition below.
                    if other == JournalGap::H3Pending {
                        // A verified forward bracket rides fenceless
                        // pending: carry the audited close into the pin
                        // so the exact continuation (pin == fault_after,
                        // live H0 owner, floor) can qualify. No absorb
                        // counts, no proof conversion, no fence. A stale
                        // bracket behind the pin keeps its FaultChanged
                        // void below (never regress, never hide a broken
                        // reader as pending).
                        if self
                            .audit
                            .last_fault
                            .is_none_or(|last| audit.fault_after >= last)
                        {
                            gap = other;
                            if self
                                .audit
                                .last_fault
                                .is_none_or(|last| audit.fault_after > last)
                            {
                                self.audit.last_fault = Some(audit.fault_after);
                            }
                        }
                    } else {
                        gap = other;
                    }
                } else {
                    // Post-collection fault: the move landed outside
                    // every collected interval (between collections or
                    // after the drain closed), so the bracket proves
                    // this quantum and the seal absorbs the move
                    // instead of voiding it. Every BPF fault arm
                    // discards its call's terminal rather than emitting
                    // a faulted journal record, so no hidden record
                    // rides the quantum: dangling begins hold
                    // per-call, refused joins abandon per-incarnation,
                    // and H0 invalidates its own era. The first
                    // observation of the era trips the absence chain
                    // and pins the baseline; repeats absorb silently.
                    // Absorbs count no void bucket (the quantum sealed,
                    // nothing voided) but count their own diagnostic
                    // bucket by site, like the void split below: absorbed
                    // faults stay counted and named. An in-bracket move,
                    // a regressed cell, a broken reader, or any
                    // independent loss still refuses below.
                    //
                    // An absorb counts a DISTINCT fault move once: a seal
                    // iteration that re-observes, through a pinned audit,
                    // a moved cell equal to the already-absorbed
                    // baseline absorbs again but counts nothing —
                    // neither reread nor chain. Retried seals must not
                    // inflate the count with the metering budget.
                    let already_absorbed = self.audit.last_fault.is_some_and(|last| last == epoch);
                    if !already_absorbed {
                        if audit.fault_before != audit.fault_after
                            || self
                                .audit
                                .last_fault
                                .is_some_and(|last| audit.fault_before != last)
                        {
                            self.diagnosis.audit_fault_absorbed_chain =
                                self.diagnosis.audit_fault_absorbed_chain.saturating_add(1);
                        } else {
                            self.diagnosis.audit_fault_absorbed_reread =
                                self.diagnosis.audit_fault_absorbed_reread.saturating_add(1);
                        }
                    }
                    let was_audit_failure = self.audit.last_audit_failure;
                    self.audit.last_audit_failure = Some(self.stream.consumed_through);
                    let freshest = audit.fault_after.max(epoch);
                    if self.audit.last_fault.is_none_or(|last| freshest > last) {
                        self.audit.last_fault = Some(freshest);
                    } else {
                        self.audit.last_audit_failure = was_audit_failure;
                    }
                    return Ok(());
                }
            }
            // Non-absorbable (within-bracket move, regressed cell) or
            // overridden (reliability/independent): fall through with gap.
        }
        // Any audit failure breaks absence-appearance chains: the clean
        // coverage the witness requires is gone from this ordinal on,
        // even when the failure keeps staged inputs. Voids fence the
        // loss explicitly before dropping staged truth, so later proof
        // resumes above a fenced interval instead of silently skipping
        // it; the fencing effects are reported with the refusal.
        // Every O(1) refusal (stop, counters, cuts, the fence)
        // publishes here; the per-row work (preserve, fence, refuse,
        // wipe, the all-key scope) is one deferred rejection the
        // frame drives through its budget and fills into this
        // failure before delivering it.
        let deferred = !matches!(gap, JournalGap::H3Pending | JournalGap::ClosureStale);
        let scope = if deferred {
            SealFailure::deferred_scope()
        } else {
            SealFailureScope::Unqualified
        };
        self.audit.last_audit_failure = Some(self.stream.consumed_through);
        let effects = ObjectEffects::default();
        let mut h3_voided = None;
        let mut fence = None;
        let mut mode = RecoveryMode::ScopeOnly;
        match gap {
            JournalGap::FaultSaturated => {
                self.stream.stopped = true;
            }
            JournalGap::H3Exhausted => {
                // The H0 allocator is dead: no future history can
                // certify, so the adapter stops (invalidating tracked
                // keys) instead of waiting forever.
                self.stream.stopped = true;
                mode = RecoveryMode::Stop;
            }
            JournalGap::FaultChanged
            | JournalGap::FaultUnreadable
            | JournalGap::Malformed
            | JournalGap::CounterUnprovable
            | JournalGap::ResourceUnavailable
            | JournalGap::Discarded
            | JournalGap::H3Loss => {
                // Irreversible refusals first: the deferred void
                // preserves staged unbounded abandonments as permanent
                // refusals BEFORE staged custody is dropped, so a void
                // can never erase them into a recoverable fence; then
                // it fences every key and wipes staged custody. An H3
                // loss also records one OutcomeLost per unregistered
                // pending key as the fence visits it (those keys never
                // sealed, so the fence records no model gap for them):
                // the loss degrades per key with a named gap instead
                // of voiding the whole view silently. Registered keys
                // (including cleared-pin reseeds, which read pending)
                // count through the fence; each affected domain counts
                // exactly once. The global fence and wipe still hold.
                mode = RecoveryMode::AuditVoid {
                    count_unregistered: gap == JournalGap::H3Loss,
                };
                // Keyrows B1: the failure records the void's fence, so
                // the feed it closes refuses below-fence receipts.
                fence = Some(self.stream.consumed_through);
                // Diagnostic-only (Task 0): the audit above voided the
                // seal. The refusal below is unchanged.
                self.diagnosis.void_audit = self.diagnosis.void_audit.saturating_add(1);
                // Diagnostic-only (scope round): the audit-void split by
                // sub-cause. The FaultChanged site (chain check vs
                // seal-time re-read) is reconstructed from the audit plus
                // the pinned baseline BEFORE the re-baseline below
                // overwrites it: a move the collection audit itself saw
                // (within one collection or between two) is chain, a move
                // only the seal-time cell saw is reread.
                match gap {
                    JournalGap::FaultChanged => {
                        if audit.fault_before != audit.fault_after
                            || self
                                .audit
                                .last_fault
                                .is_some_and(|last| audit.fault_before != last)
                        {
                            self.diagnosis.audit_fault_changed_chain =
                                self.diagnosis.audit_fault_changed_chain.saturating_add(1);
                        } else {
                            self.diagnosis.audit_fault_changed_reread =
                                self.diagnosis.audit_fault_changed_reread.saturating_add(1);
                        }
                    }
                    JournalGap::H3Loss => {
                        self.diagnosis.audit_h3_loss =
                            self.diagnosis.audit_h3_loss.saturating_add(1);
                    }
                    JournalGap::Discarded => {
                        self.diagnosis.audit_discarded =
                            self.diagnosis.audit_discarded.saturating_add(1);
                    }
                    JournalGap::Malformed => {
                        self.diagnosis.audit_malformed =
                            self.diagnosis.audit_malformed.saturating_add(1);
                    }
                    JournalGap::CounterUnprovable => {
                        self.diagnosis.audit_counter_unprovable =
                            self.diagnosis.audit_counter_unprovable.saturating_add(1);
                    }
                    JournalGap::FaultUnreadable => {
                        self.diagnosis.audit_fault_unreadable =
                            self.diagnosis.audit_fault_unreadable.saturating_add(1);
                    }
                    JournalGap::ResourceUnavailable => {
                        self.diagnosis.audit_resource_unavailable =
                            self.diagnosis.audit_resource_unavailable.saturating_add(1);
                    }
                    _ => {}
                }
                // The voided consumption interval binds future keys too:
                // births naming a cut below it refuse even when their key
                // did not exist at the void.
                let fenced = (*self.stream.voided_through).max(self.stream.consumed_through);
                *self.stream.voided_through.edit() = fenced;
                if gap == JournalGap::H3Loss {
                    // Forgive the voided H0 interval: re-presented
                    // barriers at or below it wait for clean
                    // evidence instead of voiding twice. The void
                    // report acknowledges the consumed barrier to
                    // the finalizer through the joint tick.
                    self.audit.h3_voided_below = self.audit.h3_voided_below.max(audit.h0_below);
                    h3_voided = Some(self.audit.h3_voided_below);
                }
                if gap == JournalGap::FaultChanged {
                    // Re-baseline the cumulative chain on the
                    // freshest observed epoch: the audited close, the
                    // seal-time re-read, or the already-pinned baseline,
                    // whichever is newest. Never regress: a broken reader
                    // reporting an older epoch must not overwrite a newer
                    // pinned baseline (7→8→7 keeps 8).
                    let freshest = audit
                        .fault_after
                        .max(seal_epoch.unwrap_or(audit.fault_after))
                        .max(self.audit.last_fault.unwrap_or(0));
                    self.audit.last_fault = Some(freshest);
                }
            }
            JournalGap::H3Pending | JournalGap::ClosureStale => {}
            _ => {}
        }
        let mut failure = SealFailure {
            take_failed: None,
            gap,
            effects,
            h3_voided,
            scope,
            fence,
        };
        if deferred {
            let ticket = self.issue_rejection(mode, true, None);
            self.settle_inline(model, ticket, &mut failure);
        }
        Err(failure)
    }
}
