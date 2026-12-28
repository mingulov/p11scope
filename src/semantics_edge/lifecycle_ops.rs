//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_edge.rs

use super::{EdgeSemantics, EffectOrigin, EndState, KeyReceipt, OperationSink, SemanticCall};
use crate::keymeta::CompletionEvidence;
use p11scope_ebpf_common::{SESSION_NONE, SlotSemantics, capture, lifecycle, semantic_flags};
use pkcs11_types::CkRv;

impl EdgeSemantics {
    /// Whether one login/logout call retires its slot's operations: a
    /// context-specific login with `OK` is exempt, and only
    /// `OK`/`PIN_LOCKED` proceed (both prove the token answered with
    /// changed auth state). The exemption keys off the login
    /// lifecycle, so both the `C_Login` and the standard v3.0
    /// `C_LoginUser` spellings preserve the slot.
    pub(super) fn auth_retires_slot(call: &SemanticCall) -> bool {
        if call.user_type == 2
            && call.rv == CkRv::OK.0
            && crate::kinds::descriptor(&call.function)
                .is_some_and(|descriptor| descriptor.lifecycle == lifecycle::LOGIN)
        {
            return false;
        }
        call.rv == CkRv::OK.0 || call.rv == CkRv::PIN_LOCKED.0
    }

    pub(super) fn count_unknown_cancel_flags(&mut self, flags: u64) {
        if flags & !crate::semantics::KNOWN_CANCEL_FLAGS != 0 {
            self.evidence.session_cancel_unknown_flags =
                self.evidence.session_cancel_unknown_flags.saturating_add(1);
        }
    }

    /// Whether an `*Init` starts or cancels anything: only one that succeeded
    /// in a named session.
    pub(super) fn init_binds(call: &SemanticCall) -> bool {
        call.rv == CkRv::OK.0 && call.session != SESSION_NONE
    }

    /// Whether this `*Init` only cancels: a `NULL` mechanism where the
    /// descriptor says that it does.
    pub(super) fn init_cancels(call: &SemanticCall, descriptor: &SlotSemantics) -> bool {
        call.mechanism_capture() == capture::MECHANISM_NULL
            && descriptor.semantic_flags & semantic_flags::NULL_MECHANISM_CANCEL != 0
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
        if !Self::init_binds(call) {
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
                _ if Self::init_cancels(call, descriptor) => {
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
