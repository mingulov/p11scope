//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_key_use.rs

use super::*;

impl OperationSink for CaptureSink {
    const WANTS_EFFECTS: bool = true;

    fn emit(&mut self, effect: OperationEffect) {
        self.effects.push(effect);
    }
}

/// One staged head retained across its budgeted disposal: the
/// peeked position plus whether the head observes Bounded (`false`
/// pops for 1 unit; retiring and PENDING heads run their cursors
/// first and pop without observing). Retained once at selection, so
/// the classification never re-reads on short credit.
pub(super) struct PendingHead {
    pub(super) position: u64,
    pub(super) bounded: bool,
}

/// One peeked staged head awaiting classification: the charged peek
/// retains its facts here, so a refused classify grant resumes
/// without re-peeking (re-peeking would livelock 1-unit polls: the
/// peek spends the unit the classify needs).
pub(super) struct PeekedHead {
    pub(super) position: u64,
    pub(super) native: Option<crate::attach::capture::NativeDomainId>,
    pub(super) facts: SemanticCall,
    pub(super) origin: EffectOrigin,
}

/// Charge-then-classify one staged head: grants the classify lookup
/// before the peek reads it (login/logout slot resolution reads the
/// open map once; every other shape classifies pure). Returns `None`
/// WITHOUT classifying when the grant refuses (caller yields with
/// the head retained; nothing read).
pub(super) fn classify_head_charged(
    throwaway: &EdgeSemantics,
    facts: &SemanticCall,
    gate: &mut crate::semantics_objects::journal::LeafBudget,
) -> Option<crate::semantics_edge::RetirePeek> {
    let descriptor = crate::kinds::descriptor(&facts.function)
        .unwrap_or(p11scope_ebpf_common::SlotSemantics::COUNT_ONLY);
    if matches!(
        descriptor.lifecycle,
        x if x == p11scope_ebpf_common::lifecycle::LOGIN
            || x == p11scope_ebpf_common::lifecycle::LOGOUT
    ) && crate::semantics_edge::EdgeSemantics::auth_retires_slot(facts)
        && !gate.try_charge()
    {
        return None;
    }
    Some(throwaway.would_retire_scope(facts))
}

/// Resumable cursor for the final preserved-summary absorb: merges
/// a fully-closed preservation reducer's fixed unknown summaries
/// into the shared reducer one row per leaf through the shared gate
/// (one fused row merge per step, like one slot snapshot per sweep
/// visit), then folds evidence once. Shares the row and evidence
/// merge helpers with the synchronous absorb so the two cannot
/// drift.
pub(super) struct PreservedAbsorbCursor {
    pub(super) other_unknown: Box<[UnknownCounters; UNKNOWN_BUCKETS]>,
    pub(super) other_ever_live: [bool; UNKNOWN_BUCKETS],
    pub(super) other_evidence: KeyUseEvidence,
    pub(super) next: usize,
    pub(super) evidence_done: bool,
}

impl PreservedAbsorbCursor {
    pub(super) fn new(other: KeyUseReducer) -> Self {
        debug_assert!(other.open.is_empty() && other.refused.is_empty());
        debug_assert!(other.aggregates.is_empty());
        debug_assert!(other.pending_shared_releases.is_empty());
        Self {
            other_unknown: other.unknown,
            other_ever_live: other.unknown_ever_live,
            other_evidence: other.evidence,
            next: 0,
            evidence_done: false,
        }
    }

    /// Drive one absorb step through the shared pre-debit `gate`:
    /// one fixed-summary row per leaf, then the evidence fold once.
    /// Returns whether the absorb completed; false yields with the
    /// row index retained, resuming on fresh credit.
    pub(super) fn poll(
        &mut self,
        keyuse: &mut KeyUseReducer,
        gate: &mut crate::semantics_objects::journal::LeafBudget,
    ) -> bool {
        loop {
            if self.next >= UNKNOWN_BUCKETS {
                if self.evidence_done {
                    return true;
                }
                if !gate.try_charge() {
                    return false;
                }
                #[cfg(test)]
                keyuse.bump_absorb_read_for_test();
                keyuse.absorb_evidence_counts(&self.other_evidence);
                self.evidence_done = true;
                return true;
            }
            if !gate.try_charge() {
                return false;
            }
            #[cfg(test)]
            keyuse.bump_absorb_read_for_test();
            let index = self.next;
            keyuse.absorb_bucket(
                index,
                &self.other_unknown[index],
                self.other_ever_live[index],
            );
            self.next = index + 1;
        }
    }
}

/// One captured `Started` effect awaiting its budgeted mint: the
/// admission (duplicate check, resolution, budget check) already ran
/// synchronously; the mint cursor walks and commits through the
/// shared gate; the open lands on commit, the refused row on refusal
/// (mirroring the synchronous Started arm on both paths).
pub(super) struct PendingStartDrain {
    pub(super) key: (RegistryInstanceId, OperationId),
    pub(super) instance: RegistryInstanceId,
    pub(super) category: &'static str,
    pub(super) mechanism: Option<u64>,
    pub(super) started_ts_ns: u64,
    pub(super) internal: bool,
    pub(super) slots: [ResolvedAssoc; 2],
    pub(super) slots_len: usize,
    pub(super) receipts: Vec<KeyReceipt>,
    pub(super) mint: crate::semantics_objects::journal::LedgerMintCursor,
}

/// Resumable cursor for one feed's stranded staged disposal: holds
/// the preservation reducers across credits so no credit exceeds its
/// leaf budget. Each head's H9 chain unlink drains first (one leaf
/// per head/next/inspect read); its removed pool charge is RETAINED
/// until the payload drops (drop-then-refund, never an early refund
/// while the payload lives). The head then pops, reduces (Joint)
/// and counts, with its effects captured FIFO and drained in emission
/// order: `Started` mints walk and commit through the shared gate one
/// leaf per unit (the unfinished mint and the H9 payload lease wait
/// together until insert or refusal commits), `Ended` closes queue
/// their releases, directs reduce synchronously. Finalization drains
/// the throwaway via a resumable budgeted invalidation (one leaf per
/// machine pop + terminal, pending/detached drop, or open unbind)
/// with fallback association releases queued FIFO and drained through
/// the same gate (one leaf per chain read), preserving terminal
/// reasons and effect order until the per-feed results merge once
/// through the resumable absorb (one row per leaf, then the evidence
/// fold). At most one leaf per unit.
/// Worst-case leaves for one non-retiring staged head's atomic
/// reduction (pop + synchronous edge observe + effect capture +
/// key-use admit): 1 pop plus a blanket margin for the O(1)
/// uninstrumented sync reads (edge gets, key-use admits), rounded to
/// 56. Association mint walks are NOT inside this reserve: they drain
/// per-leaf through the same gate after the pop (a long-bucket walk
/// spans credits instead of exceeding one). The caller reserve-checks
/// (`try_charge_n`) before starting a head and yields without
/// starting when fewer remain (retry with a fresh credit). Retiring
/// and PENDING heads use resumable cursors (exact per-leaf, no
/// bound).
pub(super) const HEAD_WORST: usize = 56;

/// Bounded atomic region minus its pop: the pop charges 1 at its own
/// read, so the reserve covers the remaining 55 (same 56 total, with
/// every read charged where it happens).
pub(super) const HEAD_OBSERVE_RESERVE: usize = HEAD_WORST - 1;

pub(crate) struct FeedDisposalCursor {
    pub(super) instance: RegistryInstanceId,
    pub(super) is_joint: bool,
    pub(super) throwaway: Option<EdgeSemantics>,
    pub(super) preserved: Option<KeyUseReducer>,
    pub(super) pending_release: Option<crate::semantics_objects::journal::LedgerReleaseCursor>,
    pub(super) pending_head: Option<PendingHead>,
    pub(super) pending_peek: Option<PeekedHead>,
    /// Retained H9 charge from a completed unlink whose payload has
    /// not yet dropped: held across yields (including the pop-credit
    /// boundary), through the captured effects' budgeted drain until
    /// the mint commits or refuses, and refunded once after the
    /// payload drop. `None` when no unlink has completed ahead of its
    /// drop. On terminal cancellation the cursor drops with the
    /// lease, refunding once.
    pub(super) pending_lease: Option<(
        usize,
        Option<crate::semantics_edge::resources::ResourceLease>,
    )>,
    pub(super) invalidate: Option<crate::semantics_edge::EdgeInvalidationCursor>,
    /// All-scope retire cursor for one staged head (C_Finalize OK,
    /// CRYPTOKI_NOT_INITIALIZED, Cancelled terminals): held across
    /// credits until the head's retire drains, then the head pops
    /// WITHOUT a second observe (the cursor already applied the
    /// retire; a second observe would double-retire).
    pub(super) head_retire_all: Option<crate::semantics_edge::EdgeInvalidationCursor>,
    /// Subset-scope retire cursor for one staged head (Session /
    /// SessionMachines / Slot / Selected): same hold-and-pop discipline.
    pub(super) head_retire: Option<crate::semantics_edge::EdgeRetireCursor>,
    /// Budgeted pending-admission cursor for one staged PENDING head
    /// (route + origin capture + insert + oldest-first eviction, one
    /// leaf per visit): held across credits until the admission
    /// commits, then the head pops WITHOUT a second observe (a second
    /// observe would double-queue).
    pub(super) head_pending: Option<crate::semantics_edge::PendingAdmissionCursor>,
    /// Captured head effects awaiting the FIFO drain, in emission
    /// order: the drain empties this before the next head is selected
    /// or the feed finalizes, so preservation completes per head.
    pub(super) pending_effects: VecDeque<OperationEffect>,
    /// Captured `Started` effect awaiting its budgeted mint commit.
    pub(super) pending_start: Option<PendingStartDrain>,
    /// Set once the head's retire cursor completes (All or subset):
    /// the pending head pops without observe on re-entry.
    pub(super) head_retired: bool,
    pub(super) assoc_queue: VecDeque<u64>,
    pub(super) assoc_release: Option<crate::semantics_objects::journal::LedgerReleaseCursor>,
    pub(super) finalize_started: bool,
    /// Resumable final preserved-summary absorb (one row per leaf,
    /// then the evidence fold): set once the finalization
    /// invalidation and association releases complete, driven
    /// through the shared gate until the feed finalizes.
    pub(super) preserved_absorb: Option<PreservedAbsorbCursor>,
    pub(super) finalized: bool,
}

impl FeedDisposalCursor {
    pub(crate) fn new(instance: RegistryInstanceId, is_joint: bool) -> Self {
        Self {
            instance,
            is_joint,
            throwaway: is_joint.then(EdgeSemantics::default),
            preserved: is_joint.then(KeyUseReducer::new),
            pending_release: None,
            pending_head: None,
            pending_peek: None,
            pending_lease: None,
            invalidate: None,
            head_retire_all: None,
            head_retire: None,
            head_pending: None,
            pending_effects: VecDeque::new(),
            pending_start: None,
            head_retired: false,
            assoc_queue: VecDeque::with_capacity(crate::semantics_edge::MAX_EDGE_ACTIVE_OPS),
            assoc_release: None,
            finalize_started: false,
            preserved_absorb: None,
            finalized: !is_joint,
        }
    }

    /// Test-only retained-lease bytes: `Some` while an unlinked head's
    /// charge is held ahead of its payload drop.
    #[cfg(test)]
    pub(crate) fn pending_lease_bytes_for_test(&self) -> Option<usize> {
        self.pending_lease.as_ref().map(|(bytes, _)| *bytes)
    }

    /// Test-only drain state: whether a captured `Started` mint or
    /// further captured effects still await the budgeted drain.
    #[cfg(test)]
    pub(crate) fn has_inflight_drain_for_test(&self) -> bool {
        self.pending_start.is_some() || !self.pending_effects.is_empty()
    }

    /// Test-only read of the throwaway edge's unified read counter
    /// (0 for pure feeds, which keep no throwaway).
    #[cfg(test)]
    pub(crate) fn throwaway_edge_reads_for_test(&self) -> usize {
        self.throwaway
            .as_ref()
            .map_or(0, |edge| edge.test_edge_reads_for_test())
    }

    /// Test-only reset of the throwaway edge's unified read counter.
    #[cfg(test)]
    pub(crate) fn reset_throwaway_edge_reads_for_test(&self) {
        if let Some(edge) = self.throwaway.as_ref() {
            edge.reset_test_edge_reads_for_test();
        }
    }

    /// Drive one feed's disposal through the shared pre-debit
    /// `gate`. Returns whether the feed completed. `fallback`
    /// carries the association ledger for Joint preservation (`None`
    /// for pure feeds, unused); the caller prepares its table before
    /// the credited polls (disposal start does in production), since
    /// table construction is outside every leaf credit — an
    /// unprepared fallback refuses Full without a table. `keyuse`
    /// absorbs the preserved summaries once at the end. The caller
    /// counts the feed visit itself before the first poll.
    pub(crate) fn poll(
        &mut self,
        feed: &mut JointStaging,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
        mut fallback: Option<&mut crate::semantics_objects::journal::StagingLedger>,
        keyuse: &mut KeyUseReducer,
        gate: &mut crate::semantics_objects::journal::LeafBudget,
    ) -> bool {
        loop {
            if gate.remaining() == 0 {
                return false;
            }
            if let Some(release) = self.assoc_release.as_mut() {
                let Some(fallback_ledger) = fallback.as_deref_mut() else {
                    debug_assert!(false, "queued assoc release needs its ledger");
                    return false;
                };
                let (done, result) = fallback_ledger.release_step(release, gate);
                if !done {
                    return false;
                }
                self.assoc_release = None;
                drop(result);
                continue;
            }
            if let Some(ticket) = self.assoc_queue.pop_front() {
                let Some(fallback_ledger) = fallback.as_deref_mut() else {
                    debug_assert!(false, "queued assoc release needs its ledger");
                    self.assoc_queue.push_front(ticket);
                    return false;
                };
                let cursor = fallback_ledger.release_assoc_cursor(ticket);
                self.assoc_release = Some(cursor);
                continue;
            }
            if let Some(release) = self.pending_release.as_mut() {
                let (done, result) = ledger.release_step(release, gate);
                if !done {
                    return false;
                }
                self.pending_release = None;
                if let Some(lease) = result {
                    debug_assert!(self.pending_lease.is_none());
                    self.pending_lease = Some(lease);
                }
                continue;
            }
            if self.invalidate.is_some() {
                if !self.is_joint {
                    self.invalidate = None;
                    continue;
                }
                let throwaway = self.throwaway.as_mut().expect("joint keeps reducers");
                let preserved = self.preserved.as_mut().expect("joint keeps reducers");
                let invalidate = self.invalidate.as_mut().expect("invalidation retained");
                let mut tee = DisposalTee::new(
                    preserved,
                    self.instance,
                    &mut self.assoc_queue,
                    &mut self.pending_effects,
                );
                let done = throwaway.poll_invalidation_step(invalidate, &mut tee, gate);
                if !done {
                    return false;
                }
                self.invalidate = None;
                continue;
            }
            if self.preserved_absorb.is_some() {
                if !self.is_joint {
                    self.preserved_absorb = None;
                    continue;
                }
                let absorb = self.preserved_absorb.as_mut().expect("absorb retained");
                if !absorb.poll(keyuse, gate) {
                    return false;
                }
                self.preserved_absorb = None;
                continue;
            }
            if self.head_retire_all.is_some() {
                if !self.is_joint {
                    self.head_retire_all = None;
                    continue;
                }
                let throwaway = self.throwaway.as_mut().expect("joint keeps reducers");
                let preserved = self.preserved.as_mut().expect("joint keeps reducers");
                let retire = self.head_retire_all.as_mut().expect("head retire retained");
                let mut tee = DisposalTee::new(
                    preserved,
                    self.instance,
                    &mut self.assoc_queue,
                    &mut self.pending_effects,
                );
                let done = throwaway.poll_invalidation_step(retire, &mut tee, gate);
                if !done {
                    return false;
                }
                self.head_retire_all = None;
                self.head_retired = true;
                continue;
            }
            if self.head_retire.is_some() {
                if !self.is_joint {
                    self.head_retire = None;
                    continue;
                }
                let throwaway = self.throwaway.as_mut().expect("joint keeps reducers");
                let preserved = self.preserved.as_mut().expect("joint keeps reducers");
                let retire = self.head_retire.as_mut().expect("head retire retained");
                let mut tee = DisposalTee::new(
                    preserved,
                    self.instance,
                    &mut self.assoc_queue,
                    &mut self.pending_effects,
                );
                let done = throwaway.poll_retire_step(retire, &mut tee, gate);
                if !done {
                    return false;
                }
                self.head_retire = None;
                self.head_retired = true;
                continue;
            }
            if self.head_pending.is_some() {
                if !self.is_joint {
                    self.head_pending = None;
                    continue;
                }
                let throwaway = self.throwaway.as_mut().expect("joint keeps reducers");
                let preserved = self.preserved.as_mut().expect("joint keeps reducers");
                let pending = self.head_pending.as_mut().expect("head admission retained");
                let mut tee = DisposalTee::new(
                    preserved,
                    self.instance,
                    &mut self.assoc_queue,
                    &mut self.pending_effects,
                );
                let done = throwaway.poll_pending_admission_step(pending, &mut tee, gate);
                if !done {
                    return false;
                }
                self.head_pending = None;
                self.head_retired = true;
                continue;
            }
            if self.pending_head.is_some() {
                if self.head_retired {
                    let expected = self.pending_head.as_ref().expect("head retained").position;
                    let Some(popped) = feed.pop_head_charged(expected, gate) else {
                        return false;
                    };
                    feed.frontier = feed.frontier.max(popped.position);
                    feed.history_disposed = feed.history_disposed.saturating_add(1);
                    self.pending_head = None;
                    self.head_retired = false;
                    drop(popped);
                    if self.pending_start.is_none() && self.pending_effects.is_empty() {
                        drop(self.pending_lease.take());
                    }
                    continue;
                }
                if !self.is_joint {
                    let expected = self.pending_head.as_ref().expect("head retained").position;
                    let Some(popped) = feed.pop_head_charged(expected, gate) else {
                        return false;
                    };
                    feed.frontier = feed.frontier.max(popped.position);
                    feed.history_disposed = feed.history_disposed.saturating_add(1);
                    self.pending_head = None;
                    drop(popped);
                    drop(self.pending_lease.take());
                    continue;
                }
                let pending = self.pending_head.as_ref().expect("head retained");
                let (expected, bounded) = (pending.position, pending.bounded);
                if bounded && !gate.try_charge_n(HEAD_OBSERVE_RESERVE) {
                    return false;
                }
                let Some(popped) = feed.pop_head_charged(expected, gate) else {
                    return false;
                };
                {
                    let throwaway = self.throwaway.as_mut().expect("joint keeps reducers");
                    let mut capture = CaptureSink {
                        effects: Vec::new(),
                    };
                    // Conservative unbound: disposal observes without seal
                    // evidence, so `observe_with_effects` hard-codes
                    // `internal=false` and every Started effect drains with
                    // nesting unproven. Refused and receipt-less terminals
                    // keep their unknown-row route, but NSS self-test inner
                    // calls disposed after a void read `unbound`, never
                    // `same_thread_nested` (the budgeted drain threads the
                    // flag through; the disposal path only ever carries
                    // false). Pinned by the conservative-unbound twin.
                    throwaway.observe_with_effects(&popped.facts, &popped.origin, &mut capture);
                    self.pending_effects.extend(capture.effects);
                }
                feed.frontier = feed.frontier.max(popped.position);
                feed.history_disposed = feed.history_disposed.saturating_add(1);
                self.pending_head = None;
                // The payload drops before its lease refunds, and the
                // lease stays retained while captured effects await
                // the drain, so the mint commits or refuses with the
                // H9 custody still held (like the synchronous replay,
                // which mints while the staged member is live).
                drop(popped);
                if self.pending_start.is_none() && self.pending_effects.is_empty() {
                    drop(self.pending_lease.take());
                }
                continue;
            }
            // Drain captured effects FIFO before selecting the next
            // head or finalizing: preservation completes per head, in
            // emission order (a retained mint and its H9 payload lease
            // wait here together, never past the finalize absorb).
            if self.pending_start.is_some() || !self.pending_effects.is_empty() {
                if !self.is_joint {
                    self.pending_start = None;
                    self.pending_effects.clear();
                    continue;
                }
                if !self.poll_effect_drain(fallback.as_deref_mut(), gate) {
                    return false;
                }
                // The drain completed: every captured mint committed
                // or refused, so the popped payload's retained H9
                // lease refunds now (after the payload drop).
                drop(self.pending_lease.take());
                continue;
            }
            if self.pending_peek.is_none() {
                match feed.peek_head_charged(gate) {
                    StagedPeek::Yield => return false,
                    StagedPeek::Empty => {
                        if self.finalized {
                            return true;
                        }
                        if !self.is_joint {
                            self.finalized = true;
                            return true;
                        }
                        if !self.finalize_started {
                            if self.throwaway.is_none() || self.preserved.is_none() {
                                debug_assert!(false, "joint finalizes once with live reducers");
                                return false;
                            }
                            let throwaway = self.throwaway.as_ref().expect("joint keeps reducers");
                            self.invalidate =
                                Some(throwaway.start_budgeted_invalidation(true, None, false));
                            self.finalize_started = true;
                            continue;
                        }
                        debug_assert!(self.invalidate.is_none());
                        debug_assert!(self.assoc_queue.is_empty());
                        debug_assert!(self.assoc_release.is_none());
                        debug_assert!(self.pending_head.is_none());
                        debug_assert!(self.pending_start.is_none());
                        debug_assert!(self.pending_effects.is_empty());
                        debug_assert!(self.pending_lease.is_none());
                        // The throwaway stays (resourceless, drained: drop timing
                        // is unobservable) so post-finalize read accounting keeps
                        // its counter; the cursor drop frees it with the void.
                        assert!(self.throwaway.is_some(), "joint finalizes once");
                        if self.preserved_absorb.is_none() && self.preserved.is_some() {
                            let preserved = self.preserved.take().expect("joint finalizes once");
                            self.preserved_absorb = Some(PreservedAbsorbCursor::new(preserved));
                        }
                        if self.preserved_absorb.is_some() {
                            continue;
                        }
                        debug_assert!(self.preserved.is_none());
                        self.finalized = true;
                        return true;
                    }
                    StagedPeek::Head {
                        position,
                        native,
                        facts,
                        origin,
                    } => {
                        self.pending_peek = Some(PeekedHead {
                            position,
                            native,
                            facts,
                            origin,
                        });
                    }
                }
            }
            if self.pending_lease.is_some() {
                debug_assert!(false, "a retained lease always pairs with its head");
                return false;
            }
            // Classify once (charged) and start retiring and admission
            // cursors now; their arms run after the unlink drains (loop
            // order), so the unlink-then-work order stands. NoOp/Bounded
            // retain their marker for the pop arm. Pure feeds pop
            // directly. A refused classify grant yields with the peek
            // retained (no re-peek, no re-read).
            let (position, native, bounded) = if !self.is_joint {
                let peeked = self.pending_peek.take().expect("peek retained");
                (peeked.position, peeked.native, false)
            } else {
                let retained = self.pending_peek.as_ref().expect("peek retained");
                let throwaway = self.throwaway.as_ref().expect("joint keeps reducers");
                let Some(peek) = classify_head_charged(throwaway, &retained.facts, gate) else {
                    return false;
                };
                let peeked = self.pending_peek.take().expect("peek retained");
                let (position, native) = (peeked.position, peeked.native);
                let bounded = match peek {
                    crate::semantics_edge::RetirePeek::All {
                        count_reconciliations,
                    } => {
                        let throwaway = self.throwaway.as_ref().expect("joint keeps reducers");
                        self.head_retire_all = Some(throwaway.start_budgeted_invalidation(
                            false,
                            Some(&peeked.origin),
                            count_reconciliations,
                        ));
                        false
                    }
                    crate::semantics_edge::RetirePeek::Subset(scope) => {
                        let throwaway = self.throwaway.as_ref().expect("joint keeps reducers");
                        self.head_retire =
                            Some(throwaway.start_budgeted_retire(scope, &peeked.origin));
                        false
                    }
                    crate::semantics_edge::RetirePeek::Pending => {
                        let throwaway = self.throwaway.as_ref().expect("joint keeps reducers");
                        self.head_pending = Some(throwaway.start_pending_admission(peeked.facts));
                        false
                    }
                    crate::semantics_edge::RetirePeek::NoOp => false,
                    crate::semantics_edge::RetirePeek::Bounded => true,
                };
                (position, native, bounded)
            };
            let cursor = match native {
                Some(native) => ledger.release_cursor_collected(native, position),
                None => ledger.release_cursor(position),
            };
            self.pending_head = Some(PendingHead { position, bounded });
            self.pending_release = Some(cursor);
            continue;
        }
    }

    /// Drain captured head effects FIFO through the shared pre-debit
    /// `gate`: `Started` mints walk and commit through the gate one
    /// leaf per unit (the unfinished mint waits here until insert or
    /// refusal commits), `Ended` closes queue their releases, directs
    /// reduce synchronously (no ledger). Returns whether the queue
    /// drained; false yields with the retained mint/effects resuming
    /// on fresh credit. Preserves the synchronous Started arm's rows,
    /// evidence, refusals and custody on every path.
    pub(super) fn poll_effect_drain(
        &mut self,
        mut fallback: Option<&mut crate::semantics_objects::journal::StagingLedger>,
        gate: &mut crate::semantics_objects::journal::LeafBudget,
    ) -> bool {
        use crate::semantics_objects::journal::MintStepOutcome;
        loop {
            // A drained queue reports done even without gate left:
            // the caller refunds the popped payload's retained H9
            // lease on completion, and an empty-but-gateless false
            // would strand that retention past the finalize.
            if self.pending_start.is_none() && self.pending_effects.is_empty() {
                return true;
            }
            if gate.remaining() == 0 {
                return false;
            }
            // FIFO: an Ended close's queued association release drains
            // before any later Started mint starts or resumes, so a
            // replacement's outcome never depends on where a credit
            // boundary lands. A refused grant yields with the release
            // retained (the mint waits behind it); trailing releases
            // with no later effects drain via the outer arms.
            if self.assoc_release.is_some() || !self.assoc_queue.is_empty() {
                let Some(fallback_ledger) = fallback.as_deref_mut() else {
                    debug_assert!(false, "a queued assoc release needs its ledger");
                    return false;
                };
                if let Some(release) = self.assoc_release.as_mut() {
                    let (done, result) = fallback_ledger.release_step(release, gate);
                    if !done {
                        return false;
                    }
                    self.assoc_release = None;
                    drop(result);
                    continue;
                }
                if let Some(ticket) = self.assoc_queue.pop_front() {
                    let cursor = fallback_ledger.release_assoc_cursor(ticket);
                    self.assoc_release = Some(cursor);
                    continue;
                }
            }
            if self.pending_start.is_some() {
                let Some(fallback_ledger) = fallback.as_deref_mut() else {
                    debug_assert!(false, "a started drain needs its ledger");
                    return false;
                };
                let start = self.pending_start.as_mut().expect("started drain retained");
                match fallback_ledger.mint_step(&mut start.mint, gate) {
                    MintStepOutcome::Yield => return false,
                    MintStepOutcome::Done(result) => {
                        let start = self.pending_start.take().expect("started drain retained");
                        let preserved = self.preserved.as_mut().expect("joint keeps reducers");
                        match result {
                            Ok(ticket) => preserved.drain_started_post(start, ticket),
                            Err(_) => preserved.refuse(
                                start.key,
                                start.instance,
                                start.category,
                                start.started_ts_ns,
                                start.mechanism,
                                start.internal,
                            ),
                        }
                    }
                }
                continue;
            }
            let Some(effect) = self.pending_effects.pop_front() else {
                return true;
            };
            match effect {
                OperationEffect::Started {
                    id,
                    category,
                    mechanism,
                    key_receipt,
                    origin,
                    internal,
                } => {
                    let preserved = self.preserved.as_mut().expect("joint keeps reducers");
                    let started = preserved.drain_started_pre(
                        self.instance,
                        id,
                        category,
                        mechanism,
                        key_receipt,
                        origin.ts_ns,
                        internal,
                        fallback.as_deref(),
                    );
                    if let Some(started) = started {
                        self.pending_start = Some(started);
                    }
                }
                OperationEffect::Ended {
                    id,
                    outcome,
                    length,
                    corroboration,
                    ..
                } => {
                    let preserved = self.preserved.as_mut().expect("joint keeps reducers");
                    preserved.observe_ended_queued_for_disposal(
                        self.instance,
                        &id,
                        &outcome,
                        &length,
                        &corroboration,
                        &mut self.assoc_queue,
                    );
                }
                effect => {
                    let preserved = self.preserved.as_mut().expect("joint keeps reducers");
                    preserved.observe_effect_from_stage(self.instance, &effect, None, None, None);
                }
            }
        }
    }
}
