//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_edge.rs

use super::*;

impl EdgeSemantics {
    /// Start (or replace) one operation machine: bound-checked,
    /// generation-stamped (F2); the replaced machine ends cancelled
    /// by replacement — never completed. The replacement terminal
    /// emits BEFORE the new start. Identity allocation is checked
    /// (H9): on exhaustion no machine is retained — the competing
    /// old machine still ends cancelled, the new operation counts
    /// started-then-unknown, and the refusal is counted instead of
    /// wrapping or recycling an identity. `key_receipt` fixes the
    /// machine's receipt for its life (`None` for S1Only/unassociated
    /// starts).
    #[allow(clippy::too_many_arguments)] // Exact machine identity: session/bit/category/mechanism/receipt plus origin/internal/sink.
    pub(super) fn start_machine<S: OperationSink>(
        &mut self,
        session: u64,
        bit: u16,
        category: &'static str,
        mechanism: Option<u64>,
        key_receipt: Option<KeyReceipt>,
        origin: &EffectOrigin,
        internal: bool,
        sink: &mut S,
    ) {
        let key = (session, bit);
        if !self.active.contains_key(&key) && self.active.len() >= MAX_EDGE_ACTIVE_OPS {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        let Some(generation) = self.alloc_generation() else {
            // A competing `Init` still cancels what it replaces; the
            // untrackable new operation ends unknown, never completed.
            self.end_machine(
                session,
                bit,
                category,
                EndState::Cancelled,
                origin,
                &CompletionEvidence::NONE,
                sink,
            );
            self.started = self.started.saturating_add(1);
            self.unknown = self.unknown.saturating_add(1);
            self.id_exhaustions = self.id_exhaustions.saturating_add(1);
            return;
        };
        if !self.active.contains_key(&key) {
            self.retain_resource_charge(resources::ACTIVE_MACHINE_CHARGE);
        }
        let replaced = self.active.insert(
            key,
            OpMachine {
                mechanism,
                state: OpState::Initialized,
                generation,
                key: key_receipt,
                corroboration: None,
            },
        );
        if let Some(old) = replaced {
            // Competing `Init`: the old machine ended by
            // replacement, never completed. Its terminal emits
            // BEFORE the new start and names the OLD identity.
            self.cancelled = self.cancelled.saturating_add(1);
            if S::WANTS_EFFECTS {
                sink.emit(OperationEffect::Ended {
                    id: OperationId(old.generation),
                    category,
                    outcome: OperationOutcome::Cancelled,
                    origin: origin.clone(),
                    // A replacement names no completion: cancelled
                    // terminals carry no length evidence.
                    length: None,
                    corroboration: None,
                });
            }
        }
        self.started = self.started.saturating_add(1);
        if S::WANTS_EFFECTS {
            // The emit reads the stored binding: the machine is the
            // single source of truth for its fixed receipt.
            let stored = self.active.get(&key).and_then(|machine| machine.key);
            debug_assert_eq!(stored, key_receipt);
            sink.emit(OperationEffect::Started {
                id: OperationId(generation),
                category,
                mechanism,
                key_receipt: stored,
                origin: origin.clone(),
                internal,
            });
        }
    }

    /// Operational call: attribute to each bound mechanism (or count
    /// the orphan when no machine is active — unknown-origin evidence,
    /// never an invented operation), then run the transition, mirroring
    /// `apply_operations` including its exact retain rules. Retained
    /// machines advance to in-progress; ended machines complete iff
    /// the ending call returned `OK`. Machines with an unknown
    /// mechanism (F5) advance and end normally but attribute to
    /// nothing — no invented mechanism id.
    pub(super) fn apply_operations<S: OperationSink>(
        &mut self,
        call: &SemanticCall,
        descriptor: &SlotSemantics,
        origin: &EffectOrigin,
        completion: &CompletionEvidence,
        sink: &mut S,
    ) {
        let mut mechanisms = BTreeSet::new();
        for (bit, _) in crate::semantics::operation_bits(descriptor.operations) {
            match self.active.get(&(call.session, bit)) {
                Some(machine) => {
                    if let Some(mechanism) = machine.mechanism {
                        mechanisms.insert(mechanism);
                    }
                }
                None => self.orphans = self.orphans.saturating_add(1),
            }
        }
        for mechanism in mechanisms {
            self.attribute_op_call(call, mechanism);
        }
        let retain = match descriptor.transition {
            transition::CONTINUE => call.rv == CkRv::OK.0,
            transition::UPDATE_WITH_OUTPUT => {
                call.rv == CkRv::OK.0 || call.rv == CkRv::BUFFER_TOO_SMALL.0
            }
            transition::FINISH_WITH_OUTPUT => {
                call.rv == CkRv::BUFFER_TOO_SMALL.0
                    || (call.rv == CkRv::OK.0
                        && call.capture & capture::OUTPUT_MASK == capture::OUTPUT_NULL)
            }
            transition::FINISH_ALWAYS => false,
            transition::RETAIN_ALWAYS => true,
            transition::FINISH_ON_SUCCESS => call.rv != CkRv::OK.0,
            _ => true,
        };
        if !retain {
            let end = if call.rv == CkRv::OK.0 {
                EndState::Completed
            } else {
                EndState::Failed
            };
            for (bit, name) in crate::semantics::operation_bits(descriptor.operations) {
                self.end_machine(call.session, bit, name, end, origin, completion, sink);
            }
        } else {
            for (bit, _) in crate::semantics::operation_bits(descriptor.operations) {
                if let Some(machine) = self.active.get_mut(&(call.session, bit)) {
                    machine.state = OpState::InProgress;
                    // Keymeta §5.4: a retained BUFFER_TOO_SMALL length
                    // corroborates (exact per PKCS#11 v2.40 §5.2);
                    // every other retained value — queries
                    // included — drops on arrival, never stored.
                    if call.rv == CkRv::BUFFER_TOO_SMALL.0
                        && let Some(LengthOutcome::Value(value)) = completion.length
                    {
                        machine.corroboration = Some(value);
                    }
                }
            }
        }
    }

    /// Direct call (`C_GenerateKey`, `C_WrapKey`, ...): no machine — a
    /// successful call starts and finishes its operation in this one
    /// call, except a NULL-output OK on an output-bearing direct,
    /// which is a length query (no operation, no terminal). (The
    /// mechanism claim, if any, was already recorded.) One atomic
    /// [`OperationEffect::DirectCompleted`]; a failed direct call
    /// emits nothing. The identity draws from the same checked
    /// source as machines: on exhaustion the definite in-call
    /// completion still counts, but no effect is emitted.
    #[allow(clippy::too_many_arguments)] // Direct-call context: call/descriptor/origin/keys/completion/internal plus sink.
    pub(super) fn apply_direct<S: OperationSink>(
        &mut self,
        call: &SemanticCall,
        descriptor: &SlotSemantics,
        origin: &EffectOrigin,
        keys: &[KeyReceipt],
        completion: &CompletionEvidence,
        internal: bool,
        sink: &mut S,
    ) {
        if call.rv != CkRv::OK.0 {
            return;
        }
        // Keymeta §5.4: a NULL-output OK on an output-bearing direct
        // is a length query (the two-call wrap/encapsulate
        // convention), not a completion — like a retained multipart
        // query it counts no operation and emits no terminal. (The
        // mechanism claim and `calls` already recorded above; only
        // output-bearing directs ever read OUTPUT_NULL.)
        if call.capture & capture::OUTPUT_MASK == capture::OUTPUT_NULL {
            return;
        }
        self.started = self.started.saturating_add(1);
        self.completed = self.completed.saturating_add(1);
        let Some(generation) = self.alloc_generation() else {
            self.id_exhaustions = self.id_exhaustions.saturating_add(1);
            return;
        };
        if S::WANTS_EFFECTS {
            debug_assert!(
                keys.len() <= 2,
                "descriptors admit at most two key inputs per direct call"
            );
            let mechanism =
                (call.mechanism_capture() == capture::MECHANISM_VALUE).then_some(call.mechanism);
            // Queries return above, so every length here is terminal
            // (queries drop on arrival — never stored, classified or
            // counted).
            let length = completion.length;
            sink.emit(OperationEffect::DirectCompleted {
                id: OperationId(generation),
                category: crate::semantics::direct_name(descriptor.direct).unwrap_or("direct"),
                mechanism,
                key_receipts: keys.to_vec(),
                origin: origin.clone(),
                // Directs emit only on OK: a terminal length (queries
                // drop above) and the seal's exact-one fresh view
                // ride through.
                length,
                fresh_view: completion.fresh_view,
                internal,
            });
        }
    }

    /// End one machine with an explicit end state, emitting its
    /// terminal. Returns whether a machine was actually ended.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn end_machine<S: OperationSink>(
        &mut self,
        session: u64,
        bit: u16,
        category: &'static str,
        end: EndState,
        origin: &EffectOrigin,
        completion: &CompletionEvidence,
        sink: &mut S,
    ) -> bool {
        if let Some(machine) = self.active.remove(&(session, bit)) {
            self.release_resource_charge(resources::ACTIVE_MACHINE_CHARGE);
            match end {
                EndState::Completed => self.completed = self.completed.saturating_add(1),
                EndState::Cancelled => self.cancelled = self.cancelled.saturating_add(1),
                EndState::Failed => self.failed = self.failed.saturating_add(1),
                EndState::Unknown => self.unknown = self.unknown.saturating_add(1),
            }
            if S::WANTS_EFFECTS {
                // Keymeta §9: only a terminal Completed completion
                // classifies (failures prove nothing, cancellations
                // end by replacement, retirements are not
                // completions); the retained corroboration rides the
                // terminal for the reducer's mismatch check.
                let completed = matches!(end, EndState::Completed);
                sink.emit(OperationEffect::Ended {
                    id: OperationId(machine.generation),
                    category,
                    outcome: end.outcome(),
                    origin: origin.clone(),
                    length: if completed { completion.length } else { None },
                    corroboration: if completed {
                        machine.corroboration
                    } else {
                        None
                    },
                });
            }
            true
        } else {
            false
        }
    }

    /// End every machine on one session through the one end site.
    /// Returns whether any ended.
    pub(super) fn end_session_machines<S: OperationSink>(
        &mut self,
        session: u64,
        end: EndState,
        origin: &EffectOrigin,
        sink: &mut S,
    ) -> bool {
        let doomed: Vec<(u64, u16)> = self
            .active
            .keys()
            .filter(|(owner, _)| *owner == session)
            .copied()
            .collect();
        let changed = !doomed.is_empty();
        for (owner, bit) in doomed {
            self.end_machine(
                owner,
                bit,
                Self::category_name(bit),
                end,
                origin,
                &CompletionEvidence::NONE,
                sink,
            );
        }
        changed
    }

    /// Retire one session: forget the open, end its machines, drop its
    /// pendings, float its async ids (still joinable — a live state).
    /// Returns whether the scope held any state.
    pub(super) fn retire_session<S: OperationSink>(
        &mut self,
        session: u64,
        end: EndState,
        origin: &EffectOrigin,
        sink: &mut S,
    ) -> bool {
        let mut changed = self.open.remove(&session).is_some();
        if changed {
            self.release_resource_charge(resources::OPEN_BINDING_CHARGE);
        }
        changed |= self.end_session_machines(session, end, origin, sink);
        let pending_before = self.pending.len();
        self.pending.retain(|(owner, _), _| *owner != session);
        changed |= self.pending.len() != pending_before;
        changed |= self.float_session_async(session);
        changed
    }

    /// Retire the whole edge scope (finalize / dead Cryptoki): every
    /// open, machine, and pending goes, and issued async ids die with
    /// the Cryptoki (a later `C_Initialize` could re-mint an identical
    /// key — a join must never adopt a dead operation). Returns whether
    /// the scope held any state.
    pub(super) fn retire_all<S: OperationSink>(
        &mut self,
        session_end: EndState,
        origin: &EffectOrigin,
        sink: &mut S,
    ) -> bool {
        let mut changed = !self.open.is_empty();
        let open_charge = self.open.len() * resources::OPEN_BINDING_CHARGE;
        self.open.clear();
        self.release_resource_charge(open_charge);
        changed |= self.end_session_machines_all(session_end, origin, sink);
        changed |= !self.pending.is_empty() || !self.detached.is_empty();
        self.clear_async_payloads();
        changed
    }

    pub(super) fn end_session_machines_all<S: OperationSink>(
        &mut self,
        end: EndState,
        origin: &EffectOrigin,
        sink: &mut S,
    ) -> bool {
        // Per-machine ends (not a bulk clear): every terminal emits
        // with its own identity, like every other end path. Popped
        // (never collected): invalidation allocates nothing.
        let changed = !self.active.is_empty();
        while let Some(((_, bit), machine)) = self.active.pop_first() {
            // Reinsert for the one end site would reallocate; end
            // inline instead with the popped machine's identity.
            self.release_resource_charge(resources::ACTIVE_MACHINE_CHARGE);
            match end {
                EndState::Completed => self.completed = self.completed.saturating_add(1),
                EndState::Cancelled => self.cancelled = self.cancelled.saturating_add(1),
                EndState::Failed => self.failed = self.failed.saturating_add(1),
                EndState::Unknown => self.unknown = self.unknown.saturating_add(1),
            }
            if S::WANTS_EFFECTS {
                sink.emit(OperationEffect::Ended {
                    id: OperationId(machine.generation),
                    category: Self::category_name(bit),
                    outcome: end.outcome(),
                    origin: origin.clone(),
                    // Bulk-pop ends (invalidation sweeps) name no
                    // completion: no length evidence by construction.
                    length: None,
                    corroboration: None,
                });
            }
        }
        changed
    }

    /// Float one session's async ids (owner `None`: detached and
    /// joinable). Returns whether any floated.
    pub(super) fn float_session_async(&mut self, session: u64) -> bool {
        let mut changed = false;
        for id in self.detached.values_mut() {
            if id.owner == Some(session) {
                id.owner = None;
                changed = true;
            }
        }
        changed
    }

    pub(super) fn clear_async_payloads(&mut self) {
        while let Some((_, fact)) = self.pending.pop_first() {
            drop(fact);
        }
        while let Some((_, fact)) = self.detached.pop_first() {
            drop(fact);
        }
        // Empty roots are covered by the retained base charge, and their
        // actual destruction completes before the whole reducer refunds it.
        self.pending.clear();
        self.detached.clear();
    }
}
