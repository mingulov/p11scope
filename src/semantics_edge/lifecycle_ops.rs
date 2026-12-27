//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_edge.rs

use super::*;

impl EdgeSemantics {
    /// Session/module lifecycle, mirroring `apply_lifecycle`
    /// (S2/S3-owned state — find/search, templates, logins — excluded).
    pub(super) fn apply_lifecycle<S: OperationSink>(
        &mut self,
        call: &SemanticCall,
        descriptor: &SlotSemantics,
        origin: &EffectOrigin,
        sink: &mut S,
    ) {
        match descriptor.lifecycle {
            lifecycle::OPEN_SESSION if call.rv == CkRv::OK.0 && call.session != SESSION_NONE => {
                // Prior state under a reopened handle is a stale model
                // (handle reuse without an observed close): its true
                // end is unprovable.
                if self.retire_session(call.session, EndState::Unknown, origin, sink) {
                    self.evidence.state_reconciliations =
                        self.evidence.state_reconciliations.saturating_add(1);
                }
                if !self.open.contains_key(&call.session) && self.open.len() >= MAX_EDGE_SESSIONS {
                    self.dropped = self.dropped.saturating_add(1);
                } else {
                    self.retain_resource_charge(resources::OPEN_BINDING_CHARGE);
                    self.open.insert(call.session, call.opened_session());
                }
            }
            lifecycle::CLOSE_SESSION if call.rv == CkRv::OK.0 => {
                let existed = self.open.remove(&call.session).is_some();
                if existed {
                    self.release_resource_charge(resources::OPEN_BINDING_CHARGE);
                }
                self.end_session_machines(call.session, EndState::Cancelled, origin, sink);
                self.pending.retain(|(owner, _), _| *owner != call.session);
                self.float_session_async(call.session);
                if !existed {
                    // A close with no observed open: mid-life-attach
                    // evidence, counted — while still ending whatever
                    // the edge had tracked on the handle.
                    self.evidence.unmatched_closes =
                        self.evidence.unmatched_closes.saturating_add(1);
                }
            }
            lifecycle::CLOSE_ALL_SESSIONS if call.rv == CkRv::OK.0 => {
                // Tracked sessions with NO observed open have no proven
                // slot (computed BEFORE the proven path mutates `open`):
                // the close-all may or may not have ended them, so
                // their slot uncertainty ends them unknown below —
                // never continued definite activity, never a proven
                // cancel. Sessions proven on other slots stay live.
                let unproven: BTreeSet<u64> = self
                    .active
                    .keys()
                    .map(|(session, _)| *session)
                    .chain(self.pending.keys().map(|(session, _)| *session))
                    .chain(self.detached.values().filter_map(|id| id.owner))
                    .filter(|session| !self.open.contains_key(session))
                    .collect();
                // This edge's sessions on that PKCS#11 slot id end by
                // observed close — a proven scope end, hence cancelled.
                let reach = self.run.reach(call.began_ns());
                let owned: Vec<u64> = self
                    .open
                    .iter()
                    .filter(|(_, open)| open.slot == call.slot_id && open.opened.began < reach)
                    .map(|(session, _)| *session)
                    .collect();
                for session in owned {
                    if self.open.remove(&session).is_some() {
                        self.release_resource_charge(resources::OPEN_BINDING_CHARGE);
                    }
                    self.end_session_machines(session, EndState::Cancelled, origin, sink);
                    self.pending.retain(|(owner, _), _| *owner != session);
                    self.float_session_async(session);
                }
                for session in unproven {
                    self.retire_session(session, EndState::Unknown, origin, sink);
                }
            }
            lifecycle::FINALIZE if call.rv == CkRv::OK.0 => {
                self.run.ended(call.ts_ns);
                self.retire_all(EndState::Cancelled, origin, sink);
            }
            lifecycle::CRYPTOKI_INITIALIZE if call.rv == CkRv::OK.0 => {
                self.run.started(call.began_ns(), call.ts_ns);
            }
            lifecycle::LOGIN | lifecycle::LOGOUT => self.apply_auth(call, origin, sink),
            lifecycle::SESSION_CANCEL => self.apply_session_cancel(call, origin, sink),
            lifecycle::SET_OPERATION_STATE if call.rv == CkRv::OK.0 => {
                // Imported state replaces tracked state: the old
                // machines ended by replacement.
                self.end_session_machines(call.session, EndState::Cancelled, origin, sink);
                self.evidence.operation_state_imports =
                    self.evidence.operation_state_imports.saturating_add(1);
            }
            _ => {}
        }
    }

    /// Whether one login/logout call retires its slot's operations,
    /// shared by the synchronous reducer ([`Self::apply_auth`]), the
    /// feed peek ([`Self::would_retire_scope`]) and the feed's
    /// charge-then-classify helper so the three cannot drift: a
    /// context-specific login with `OK` is exempt, and only
    /// `OK`/`PIN_LOCKED` proceed (both prove the token answered with
    /// changed auth state). The exemption keys off the login
    /// lifecycle, so both the `C_Login` and the standard v3.0
    /// `C_LoginUser` spellings preserve the slot.
    pub(crate) fn auth_retires_slot(call: &SemanticCall) -> bool {
        if call.user_type == 2
            && call.rv == CkRv::OK.0
            && crate::kinds::descriptor(&call.function)
                .is_some_and(|descriptor| descriptor.lifecycle == lifecycle::LOGIN)
        {
            return false;
        }
        call.rv == CkRv::OK.0 || call.rv == CkRv::PIN_LOCKED.0
    }

    /// Login/logout clears the slot's operations: the scope predicate
    /// above decides, then every session proven on the call's slot
    /// ends cancelled (machines, pendings, floated async).
    pub(super) fn apply_auth<S: OperationSink>(
        &mut self,
        call: &SemanticCall,
        origin: &EffectOrigin,
        sink: &mut S,
    ) {
        if !Self::auth_retires_slot(call) {
            return;
        }
        let Some(slot) = self.open.get(&call.session).map(|open| open.slot) else {
            return;
        };
        let owned: Vec<u64> = self
            .open
            .iter()
            .filter(|(_, candidate)| candidate.slot == slot)
            .map(|(session, _)| *session)
            .collect();
        let mut changed = false;
        for session in owned {
            changed |= self.end_session_machines(session, EndState::Cancelled, origin, sink);
            let pending_before = self.pending.len();
            self.pending.retain(|(owner, _), _| *owner != session);
            changed |= self.pending.len() != pending_before;
            changed |= self.float_session_async(session);
        }
        if changed {
            self.evidence.auth_state_ambiguities =
                self.evidence.auth_state_ambiguities.saturating_add(1);
        }
    }

    /// `C_SessionCancel`, mirroring `apply_session_cancel`: `OK`
    /// clears; `OPERATION_CANCEL_FAILED` with more than one selected
    /// flag clears too but counts the ambiguity (the attempt is
    /// evidence even though it reports failure); anything else clears
    /// nothing.
    pub(super) fn apply_session_cancel<S: OperationSink>(
        &mut self,
        call: &SemanticCall,
        origin: &EffectOrigin,
        sink: &mut S,
    ) {
        if call.flags & !crate::semantics::KNOWN_CANCEL_FLAGS != 0 {
            self.evidence.session_cancel_unknown_flags =
                self.evidence.session_cancel_unknown_flags.saturating_add(1);
        }
        let selected = (call.flags & crate::semantics::KNOWN_CANCEL_FLAGS).count_ones();
        if call.rv == CkRv::OPERATION_CANCEL_FAILED.0 && selected > 1 {
            self.clear_selected(call.session, call.flags, origin, sink);
            self.evidence.session_cancel_ambiguities =
                self.evidence.session_cancel_ambiguities.saturating_add(1);
        } else if call.rv == CkRv::OK.0 {
            self.clear_selected(call.session, call.flags, origin, sink);
        }
    }

    /// Clear what a cancel selected: masked machines, matching
    /// pendings, and owned async ids — mirroring `clear_selected`
    /// (minus find state, which is S2, and minus tombstones, which
    /// cannot exist inside one edge). Ended machines emit through the
    /// same end site as every other cancel.
    pub(super) fn clear_selected<S: OperationSink>(
        &mut self,
        session: u64,
        flags: u64,
        origin: &EffectOrigin,
        sink: &mut S,
    ) {
        let mask = cancel_operation_mask(flags);
        let doomed: Vec<(u64, u16)> = self
            .active
            .keys()
            .filter(|(owner, bit)| *owner == session && mask & *bit != 0)
            .copied()
            .collect();
        for (owner, bit) in doomed {
            self.end_machine(
                owner,
                bit,
                Self::category_name(bit),
                EndState::Cancelled,
                origin,
                &CompletionEvidence::NONE,
                sink,
            );
        }
        self.pending.retain(|(owner, _), pending| {
            if *owner != session {
                return true;
            }
            let descriptor = crate::kinds::descriptor(&pending.call.function)
                .unwrap_or(SlotSemantics::COUNT_ONLY);
            descriptor.operations & mask == 0 && direct_cancel_flag(descriptor.direct) & flags == 0
        });
        self.detached.retain(|_, id| {
            if id.owner != Some(session) {
                return true;
            }
            let descriptor =
                crate::kinds::descriptor(&id.call.function).unwrap_or(SlotSemantics::COUNT_ONLY);
            descriptor.operations & mask == 0 && direct_cancel_flag(descriptor.direct) & flags == 0
        });
    }

    /// `*Init` OK: bind each operation bit, mirroring `apply_init`
    /// EXCEPT (F5) a trusted OK `Init` with an unreadable mechanism
    /// still starts its operation with the mechanism unknown — the OK
    /// return establishes category and initialized state under A1 —
    /// where the capture-wide reducer drops the binding. A failed
    /// `Init` never reaches here (no operation); a competing `*Init`
    /// cancels the machine it replaces; `NULL` with the descriptor's
    /// null-cancel flag stays a genuine cancel (no machine), while
    /// `NULL` without the flag tracks unknown and counts the capture
    /// failure.
    pub(super) fn apply_init<S: OperationSink>(
        &mut self,
        call: &SemanticCall,
        descriptor: &SlotSemantics,
        origin: &EffectOrigin,
        keys: &[KeyReceipt],
        internal: bool,
        sink: &mut S,
    ) {
        if call.rv != CkRv::OK.0 || call.session == SESSION_NONE {
            return;
        }
        // An Init names at most one key: the first positional receipt
        // fixes every machine this Init starts. (Descriptors admit a
        // single key input for `*Init`; anything beyond the first
        // would be a second input the model never emits for one.)
        let key = keys.first().copied();
        for (bit, name) in crate::semantics::operation_bits(descriptor.operations) {
            match call.mechanism_capture() {
                capture::MECHANISM_VALUE => {
                    self.start_machine(
                        call.session,
                        bit,
                        name,
                        Some(call.mechanism),
                        key,
                        origin,
                        internal,
                        sink,
                    );
                }
                capture::MECHANISM_NULL
                    if descriptor.semantic_flags & semantic_flags::NULL_MECHANISM_CANCEL != 0 =>
                {
                    self.end_machine(
                        call.session,
                        bit,
                        name,
                        EndState::Cancelled,
                        origin,
                        &CompletionEvidence::NONE,
                        sink,
                    );
                }
                capture::MECHANISM_NULL => {
                    self.evidence.semantic_capture_failures =
                        self.evidence.semantic_capture_failures.saturating_add(1);
                    self.start_machine(call.session, bit, name, None, key, origin, internal, sink);
                }
                _ => {
                    self.start_machine(call.session, bit, name, None, key, origin, internal, sink);
                }
            }
        }
    }
}
