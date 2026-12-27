//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_edge.rs

use super::*;

impl EdgeSemantics {
    /// Feed one completed call. Returns the number of per-edge keys
    /// refused past bounds by THIS call (the registry folds it into
    /// its `semantic_refused` total). Effect-free: the same
    /// implementation as [`Self::observe_with_effects`] with a no-op
    /// sink, never a second pass.
    #[cfg(test)]
    pub(crate) fn observe(&mut self, call: &SemanticCall) -> u64 {
        let origin = EffectOrigin::placeholder();
        self.observe_with_effects(call, &origin, &mut NoSink)
    }

    /// Feed one completed call with typed transition notifications:
    /// the same observe implementation, not a second reducer pass.
    /// `origin` is the registry-supplied identity of the uniquely
    /// consumed H3/H8 call; effects caused by this call carry it,
    /// while async completions carry their original call's identity.
    pub(crate) fn observe_with_effects<S: OperationSink>(
        &mut self,
        call: &SemanticCall,
        origin: &EffectOrigin,
        sink: &mut S,
    ) -> u64 {
        self.observe_inner(call, origin, &[], &CompletionEvidence::NONE, false, sink)
    }

    /// Count a call that is reduced while older calls of the program still wait
    /// for theirs, when its answer would end sessions or operations: that says
    /// nothing about what the waiting calls did before it. Returns whether it
    /// was such an answer. If nobody saw the library or session end, the next
    /// call that waits in the queue is told so too.
    pub(crate) fn count_ahead_of_queue(&mut self, call: &SemanticCall) -> bool {
        if crate::library_run::Refusal::of(call.rv).is_none() {
            return false;
        }
        if self.gate(call).is_some() {
            self.calls = self.calls.saturating_add(1);
            self.last_seen_ns = self.last_seen_ns.max(call.ts_ns);
        }
        true
    }

    /// Joint replay with H3 resource reservation (N14): prepares the
    /// growth reservation BEFORE the single replay pass (fallback
    /// passes no receipts). On refusal returns Err WITHOUT
    /// invalidating, so the caller can invalidate with effects teed
    /// (open key rows close as Unknown) and dispose the
    /// un-replayable payload as history. Reducers without a pool
    /// (unit-test defaults; production registry reducers always
    /// carry one) replay unresourced.
    /// `internal` is seal evidence that this call is
    /// same-thread nested re-entry: it rides the `Started` /
    /// `DirectCompleted` the call emits (async paths emit no start
    /// of their own, so they take none).
    pub(crate) fn observe_joint_with_resources<S: OperationSink>(
        &mut self,
        call: &SemanticCall,
        origin: &EffectOrigin,
        keys: &[KeyReceipt],
        completion: &CompletionEvidence,
        internal: bool,
        sink: &mut S,
    ) -> Result<u64, SemanticResourceRefusal> {
        if self.resource_owner.is_none() {
            return Ok(self.observe_inner(call, origin, keys, completion, internal, sink));
        }
        let prepared = self.prepare_resource_transition(call)?;
        assert!(self.resource_transition.is_none());
        self.resource_transition = Some(prepared);
        let refused = self.observe_inner(call, origin, keys, completion, internal, sink);
        drop(self.resource_transition.take());
        Ok(refused)
    }

    pub(super) fn observe_inner<S: OperationSink>(
        &mut self,
        call: &SemanticCall,
        origin: &EffectOrigin,
        keys: &[KeyReceipt],
        completion: &CompletionEvidence,
        internal: bool,
        sink: &mut S,
    ) -> u64 {
        let dropped_before = self.dropped;
        let Some(descriptor) = self.gate(call) else {
            return 0;
        };
        self.calls = self.calls.saturating_add(1);
        self.last_seen_ns = self.last_seen_ns.max(call.ts_ns);
        if self.belongs_to_earlier_run(call, &descriptor) {
            self.observe_earlier_run(call, &descriptor, origin, keys, completion, internal, sink);
        } else if matches!(
            descriptor.lifecycle,
            lifecycle::ASYNC_COMPLETE | lifecycle::ASYNC_GET_ID | lifecycle::ASYNC_JOIN
        ) {
            // Async paths derive effect origins from the stored
            // ORIGINAL calls, never from the completing call.
            self.observe_async(call, sink);
        } else if call.rv == CkRv::PENDING.0 {
            self.queue_pending(call, sink);
        } else {
            self.apply_completed(call, &descriptor, origin, keys, completion, internal, sink);
        }
        self.dropped.saturating_sub(dropped_before)
    }

    /// Checked identity allocation (H9): the next ordinal, or `None`
    /// past `u64::MAX` — never wraps, never recycles.
    pub(super) fn alloc_generation(&mut self) -> Option<u64> {
        let next = self.machine_seq.checked_add(1)?;
        self.machine_seq = next;
        Some(next)
    }

    /// Test-only exhaustion control: positions the checked allocator.
    #[cfg(test)]
    pub(crate) fn seed_machine_seq_for_test(&mut self, value: u64) {
        self.machine_seq = value;
    }

    /// Test-only bump of the unified edge-read counter: one per
    /// edge-map lookup, at the actual read site.
    #[cfg(test)]
    pub(super) fn bump_edge_read_for_test(&self) {
        self.test_edge_reads.set(self.test_edge_reads.get() + 1);
    }

    /// Test-only read of the unified edge-read counter.
    #[cfg(test)]
    pub(crate) fn test_edge_reads_for_test(&self) -> usize {
        self.test_edge_reads.get()
    }

    /// Test-only reset of the unified edge-read counter.
    #[cfg(test)]
    pub(crate) fn reset_test_edge_reads_for_test(&self) {
        self.test_edge_reads.set(0);
    }

    /// The downgrade gates (B3): only fully-authorized calls with
    /// effective semantic content reach the machines. Everything else
    /// is counted by cause (the unknown-reason memory) and ignored —
    /// a downgraded call establishes no claim.
    pub(super) fn gate(&mut self, call: &SemanticCall) -> Option<SlotSemantics> {
        // Instance unattributability dominates the call-level causes:
        // on a double-loaded edge no call can name its instance,
        // whatever its own authority.
        if !call.attributable {
            self.unattributable_calls = self.unattributable_calls.saturating_add(1);
            return None;
        }
        if !call.authorized {
            self.unauthorized_calls = self.unauthorized_calls.saturating_add(1);
            return None;
        }
        if !call.unambiguous {
            self.ambiguous_calls = self.ambiguous_calls.saturating_add(1);
            return None;
        }
        if call.count_only {
            self.count_only_calls = self.count_only_calls.saturating_add(1);
            return None;
        }
        let descriptor =
            crate::kinds::descriptor(&call.function).unwrap_or(SlotSemantics::COUNT_ONLY);
        if descriptor == SlotSemantics::COUNT_ONLY {
            // Unknown function names land here too: `kinds` treats
            // them as OTHER, and so does this reducer.
            self.count_only_calls = self.count_only_calls.saturating_add(1);
            return None;
        }
        self.seen_claim_capable = true;
        Some(descriptor)
    }

    /// The completed-call pipeline, in the capture-wide reducer's
    /// order: mechanism record → reconciliation → lifecycle →
    /// init/operations/direct. (`calls`/`last_seen` are already
    /// counted by the caller — [`Self::observe`] or the async
    /// completion path — so completions never double-count.)
    /// `origin` is the source-call identity effects from this call
    /// carry (the consumed call, or the original for async replay).
    /// `keys` are this call's positional key receipts for the
    /// machines and direct operations it starts (Joint only).
    #[allow(clippy::too_many_arguments)] // Completed-call context: call/descriptor/origin/keys/completion/internal plus sink.
    pub(super) fn apply_completed<S: OperationSink>(
        &mut self,
        call: &SemanticCall,
        descriptor: &SlotSemantics,
        origin: &EffectOrigin,
        keys: &[KeyReceipt],
        completion: &CompletionEvidence,
        internal: bool,
        sink: &mut S,
    ) {
        if descriptor.transition == transition::INITIALIZE || descriptor.direct != direct::NONE {
            self.record_init_mechanism(call, descriptor);
        }
        if self.reconcile_conclusive(call, descriptor, origin, sink) {
            return;
        }
        self.apply_lifecycle(call, descriptor, origin, sink);
        if descriptor.transition == transition::INITIALIZE {
            self.apply_init(call, descriptor, origin, keys, internal, sink);
        } else if descriptor.direct == direct::NONE && descriptor.operations != 0 {
            self.apply_operations(call, descriptor, origin, completion, sink);
        } else if descriptor.direct != direct::NONE {
            self.apply_direct(call, descriptor, origin, keys, completion, internal, sink);
        }
    }

    /// Category name for a live machine's bit. Keys enter `active`
    /// only from [`crate::semantics::operation_bits`], so every live
    /// bit is known; the fallback is unreachable defense, never a
    /// guessed category on a real machine.
    pub(super) fn category_name(bit: u16) -> &'static str {
        crate::semantics::operation_name(bit).unwrap_or("operation")
    }

    /// Mechanism claim for an `*Init`/direct call: `OK` + a captured
    /// value only (the capture-wide allowlisted rule — S1 has no
    /// unsafe policy). A failed `Init` records no mechanism, like it
    /// creates no operation.
    pub(super) fn record_init_mechanism(
        &mut self,
        call: &SemanticCall,
        descriptor: &SlotSemantics,
    ) {
        if call.rv != CkRv::OK.0 || call.mechanism_capture() != capture::MECHANISM_VALUE {
            return;
        }
        if !self.mechs.contains_key(&call.mechanism) && self.mechs.len() >= MAX_EDGE_MECHANISMS {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        let mut charge = self.provenance_growth(call.mechanism, call, call.rv);
        let prior = self.mechs.get(&call.mechanism);
        for (_, name) in crate::semantics::operation_bits(descriptor.operations) {
            if prior.is_none_or(|stat| !stat.ops.contains(name)) {
                charge += resources::CATEGORY_CHARGE;
            }
        }
        if let Some(name) = crate::semantics::direct_name(descriptor.direct)
            && prior.is_none_or(|stat| !stat.ops.contains(name))
        {
            charge += resources::CATEGORY_CHARGE;
        }
        self.retain_resource_charge(charge);
        let stat = self.mechs.entry(call.mechanism).or_default();
        stat.calls = stat.calls.saturating_add(1);
        for (_, name) in crate::semantics::operation_bits(descriptor.operations) {
            stat.ops.insert(name);
        }
        if let Some(name) = crate::semantics::direct_name(descriptor.direct) {
            stat.ops.insert(name);
        }
        stat.last_seen_ns = stat.last_seen_ns.max(call.ts_ns);
        Self::record_provenance(stat, call);
    }

    /// Attribute one operational call to its bound mechanism. Called
    /// exactly once per attributed call — at observation for completed
    /// calls, at completion for `PENDING` ones — so outcomes are never
    /// double-counted.
    pub(super) fn attribute_op_call(&mut self, call: &SemanticCall, mechanism: u64) {
        if !self.mechs.contains_key(&mechanism) && self.mechs.len() >= MAX_EDGE_MECHANISMS {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        self.retain_resource_charge(self.provenance_growth(mechanism, call, call.rv));
        let stat = self.mechs.entry(mechanism).or_default();
        stat.calls = stat.calls.saturating_add(1);
        if call.rv != CkRv::OK.0 {
            stat.errors = stat.errors.saturating_add(1);
        }
        stat.last_seen_ns = stat.last_seen_ns.max(call.ts_ns);
        Self::record_provenance(stat, call);
    }

    /// Provenance: which functions/returns established claims on this
    /// mechanism. Bounded sets that saturate with an explicit
    /// `truncated` flag, never silent loss.
    pub(super) fn record_provenance(stat: &mut EdgeMechStat, call: &SemanticCall) {
        if !stat.functions.contains(&call.function) {
            if stat.functions.len() >= MAX_EDGE_PROVENANCE_FUNCTIONS {
                stat.truncated = true;
            } else {
                stat.functions.insert(call.function.clone());
            }
        }
        if !stat.returns.contains(&call.rv) {
            if stat.returns.len() >= MAX_EDGE_PROVENANCE_RETURNS {
                stat.truncated = true;
            } else {
                stat.returns.insert(call.rv);
            }
        }
    }

    /// Conclusive module evidence that contradicts tracked state,
    /// mirroring `reconcile_conclusive` (including its early return:
    /// a reconciling call drives no lifecycle/init/operation effects
    /// of its own). Scope ends (dead session, dead Cryptoki) cancel
    /// like an observed close/finalize; a contradicted single
    /// operation ends unknown — its true end is unprovable.
    pub(super) fn reconcile_conclusive<S: OperationSink>(
        &mut self,
        call: &SemanticCall,
        descriptor: &SlotSemantics,
        origin: &EffectOrigin,
        sink: &mut S,
    ) -> bool {
        if call.rv == CkRv::OPERATION_NOT_INITIALIZED.0 {
            let mut changed = false;
            for (bit, name) in crate::semantics::operation_bits(descriptor.operations) {
                changed |= self.end_machine(
                    call.session,
                    bit,
                    name,
                    EndState::Unknown,
                    origin,
                    &CompletionEvidence::NONE,
                    sink,
                );
            }
            if changed {
                self.evidence.state_reconciliations =
                    self.evidence.state_reconciliations.saturating_add(1);
            }
            return true;
        }
        if call.rv == CkRv::SESSION_CLOSED.0 || call.rv == CkRv::SESSION_HANDLE_INVALID.0 {
            let changed = self.retire_session(call.session, EndState::Cancelled, origin, sink);
            if changed {
                self.evidence.state_reconciliations =
                    self.evidence.state_reconciliations.saturating_add(1);
            }
            return true;
        }
        if call.rv == CkRv::CRYPTOKI_NOT_INITIALIZED.0 {
            let changed = self.retire_all(EndState::Cancelled, origin, sink);
            if changed {
                self.evidence.state_reconciliations =
                    self.evidence.state_reconciliations.saturating_add(1);
            }
            return true;
        }
        false
    }
}
