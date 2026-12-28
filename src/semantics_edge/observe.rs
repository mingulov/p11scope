//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_edge.rs

use super::resources::SemanticResourceRefusal;
use super::work::Unusable;
use super::{
    EdgeMechStat, EdgeSemantics, EffectOrigin, EndState, KeyReceipt, MAX_EDGE_MECHANISMS,
    MAX_EDGE_PROVENANCE_FUNCTIONS, MAX_EDGE_PROVENANCE_RETURNS, OperationSink, SemanticCall,
    resources,
};
use crate::keymeta::CompletionEvidence;
use p11scope_ebpf_common::{SlotSemantics, capture, direct, lifecycle, transition};
use pkcs11_types::CkRv;

/// What a completed call that ends no session does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Effect {
    /// It starts or cancels operations.
    Init,
    /// It continues or ends the session's operations.
    Operations,
    /// It is a whole operation of its own.
    Direct,
    Nothing,
}

impl Effect {
    pub(super) fn of(descriptor: &SlotSemantics) -> Self {
        if descriptor.transition == transition::INITIALIZE {
            Self::Init
        } else if descriptor.direct != direct::NONE {
            Self::Direct
        } else if descriptor.operations != 0 {
            Self::Operations
        } else {
            Self::Nothing
        }
    }

    /// Whether the call names the mechanism that is recorded.
    pub(super) fn claims_mechanism(self) -> bool {
        matches!(self, Self::Init | Self::Direct)
    }
}

/// What a call records about its mechanism.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MechanismClaim {
    Nothing,
    /// A new mechanism, and the bound of mechanisms is reached.
    NoRoom,
    /// Recorded; it adds this many bytes.
    Record(usize),
}

impl EdgeSemantics {
    /// Feed one completed call. Returns the number of per-edge keys
    /// refused past bounds by THIS call (the registry folds it into
    /// its `semantic_refused` total). Effect-free: the same
    /// implementation as [`Self::observe_with_effects`] with a no-op
    /// sink, never a second pass.
    #[cfg(test)]
    pub(crate) fn observe(&mut self, call: &SemanticCall) -> u64 {
        let origin = EffectOrigin::placeholder();
        self.observe_with_effects(call, &origin, &mut super::NoSink)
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
        self.count(call);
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
        let Some(descriptor) = self.count(call) else {
            return 0;
        };
        self.observe_counted(call, &descriptor, origin, keys, completion, internal, sink);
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

    /// Count the call. The downgrade gates (B3): only fully-authorized calls
    /// with effective semantic content count as such and have a descriptor;
    /// every other is counted by its cause (the unknown-reason memory) and
    /// establishes no claim.
    pub(super) fn count(&mut self, call: &SemanticCall) -> Option<SlotSemantics> {
        match Self::usable(call) {
            Ok(descriptor) => {
                self.seen_claim_capable = true;
                self.calls = self.calls.saturating_add(1);
                self.last_seen_ns = self.last_seen_ns.max(call.ts_ns);
                Some(descriptor)
            }
            Err(cause) => {
                let counter = match cause {
                    Unusable::Unattributable => &mut self.unattributable_calls,
                    Unusable::Unauthorized => &mut self.unauthorized_calls,
                    Unusable::Ambiguous => &mut self.ambiguous_calls,
                    Unusable::CountOnly => &mut self.count_only_calls,
                };
                *counter = counter.saturating_add(1);
                None
            }
        }
    }

    /// A call that ends no session: mechanism record, then what it starts,
    /// continues or completes. (It is counted already, so completions never
    /// count twice.) `origin` is the source-call identity effects from this
    /// call carry (the consumed call, or the original for async replay).
    /// `keys` are this call's positional key receipts for the machines and
    /// direct operations it starts (Joint only).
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
        let effect = Effect::of(descriptor);
        if effect.claims_mechanism() {
            self.record_init_mechanism(call, descriptor);
        }
        match descriptor.lifecycle {
            lifecycle::CRYPTOKI_INITIALIZE if call.rv == CkRv::OK.0 => {
                self.run.started(call.began_ns(), call.ts_ns);
            }
            lifecycle::SESSION_CANCEL => self.count_unknown_cancel_flags(call.flags),
            _ => {}
        }
        match effect {
            Effect::Init => self.apply_init(call, descriptor, origin, keys, internal, sink),
            Effect::Operations => {
                self.apply_operations(call, descriptor, origin, completion, sink);
            }
            Effect::Direct => {
                self.apply_direct(call, descriptor, origin, keys, completion, internal, sink);
            }
            Effect::Nothing => {}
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
    pub(super) fn mechanism_claim(
        &self,
        call: &SemanticCall,
        descriptor: &SlotSemantics,
    ) -> MechanismClaim {
        if call.rv != CkRv::OK.0 || call.mechanism_capture() != capture::MECHANISM_VALUE {
            return MechanismClaim::Nothing;
        }
        if !self.mechs.contains_key(&call.mechanism) && self.mechs.len() >= MAX_EDGE_MECHANISMS {
            return MechanismClaim::NoRoom;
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
        MechanismClaim::Record(charge)
    }

    /// Record the [`Self::mechanism_claim`] of the call.
    pub(super) fn record_init_mechanism(
        &mut self,
        call: &SemanticCall,
        descriptor: &SlotSemantics,
    ) {
        let charge = match self.mechanism_claim(call, descriptor) {
            MechanismClaim::Nothing => return,
            MechanismClaim::NoRoom => {
                self.dropped = self.dropped.saturating_add(1);
                return;
            }
            MechanismClaim::Record(charge) => charge,
        };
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

    /// The library knows no such operation: the tracked one ended without a
    /// call that shows how.
    pub(super) fn end_unknown_to_library<S: OperationSink>(
        &mut self,
        call: &SemanticCall,
        descriptor: &SlotSemantics,
        origin: &EffectOrigin,
        sink: &mut S,
    ) {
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
    }
}
