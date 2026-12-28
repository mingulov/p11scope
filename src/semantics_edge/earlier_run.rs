//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Calls that began before the library was ended or started again and return
//! only now. They are counted, but they touch no session and no operation of
//! the present run.

use super::{
    EdgeSemantics, EffectOrigin, EndState, KeyReceipt, OpMachine, OpState, OperationEffect,
    OperationId, OperationSink, SemanticCall,
};
use crate::keymeta::CompletionEvidence;
use crate::library_run::Refusal;
use p11scope_ebpf_common::{SlotSemantics, capture, direct, lifecycle, transition};
use pkcs11_types::CkRv;

/// What a call of an earlier run still does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LateWork {
    /// A `C_Initialize`.
    Start,
    /// It waited or asked for a waiting call.
    Forgotten,
    /// A whole operation, told as ever.
    Direct,
    /// An operation that started and whose end nobody knows.
    Init,
    /// Parts without an operation.
    Parts,
}

impl LateWork {
    pub(super) fn of(call: &SemanticCall, descriptor: &SlotSemantics) -> Self {
        if descriptor.lifecycle == lifecycle::CRYPTOKI_INITIALIZE {
            return Self::Start;
        }
        let is_async = matches!(
            descriptor.lifecycle,
            lifecycle::ASYNC_COMPLETE | lifecycle::ASYNC_GET_ID | lifecycle::ASYNC_JOIN
        );
        if is_async || call.rv == CkRv::PENDING.0 {
            Self::Forgotten
        } else if descriptor.direct != direct::NONE {
            Self::Direct
        } else if descriptor.transition == transition::INITIALIZE {
            Self::Init
        } else {
            Self::Parts
        }
    }

    pub(super) fn records_mechanism(self) -> bool {
        matches!(self, Self::Direct | Self::Init)
    }
}

impl EdgeSemantics {
    /// Whether the call says nothing about the present run of the library
    /// ([`LibraryRun`](crate::library_run::LibraryRun)). A `C_Initialize` is
    /// judged by its return, and so is a `C_Finalize` that succeeded.
    pub(super) fn belongs_to_earlier_run(
        &self,
        call: &SemanticCall,
        descriptor: &SlotSemantics,
    ) -> bool {
        match descriptor.lifecycle {
            lifecycle::CRYPTOKI_INITIALIZE => {
                call.rv == CkRv::OK.0 && self.run.start_is_late(call.began_ns())
            }
            lifecycle::FINALIZE if call.rv == CkRv::OK.0 => self.run.end_is_late(call.began_ns()),
            _ => {
                let began = call.began_ns();
                let refusal = Refusal::of(call.rv);
                let opened = self.open.get(&call.session).map(|open| open.opened);
                if descriptor.lifecycle == lifecycle::OPEN_SESSION {
                    // Its number is the answer, not the session it was given.
                    self.run.is_over_for(began, refusal, None)
                        || opened.is_some_and(|opened| opened.began >= self.run.reach(began))
                } else {
                    self.run.is_over_for(began, refusal, opened)
                }
            }
        }
    }

    /// An operation that was open when the library ended was told then, so a
    /// late part of it is a part without an operation. A late start is told as
    /// one whose end nobody knows. A call that is a whole operation needs no
    /// session and is told as ever.
    #[allow(clippy::too_many_arguments)] // The same context as a completed call.
    pub(super) fn observe_earlier_run<S: OperationSink>(
        &mut self,
        call: &SemanticCall,
        descriptor: &SlotSemantics,
        origin: &EffectOrigin,
        keys: &[KeyReceipt],
        completion: &CompletionEvidence,
        internal: bool,
        sink: &mut S,
    ) {
        let late = LateWork::of(call, descriptor);
        if late.records_mechanism() {
            self.record_init_mechanism(call, descriptor);
        }
        match late {
            LateWork::Start => self.run.late_start_returned(),
            // The library forgot all calls it had not completed.
            LateWork::Forgotten => self.orphans = self.orphans.saturating_add(1),
            LateWork::Direct => {
                self.apply_direct(call, descriptor, origin, keys, completion, internal, sink);
            }
            LateWork::Init => {
                self.tell_late_start(call, descriptor, origin, keys, internal, sink);
            }
            LateWork::Parts => {
                let parts = crate::semantics::operation_bits(descriptor.operations).count() as u64;
                self.orphans = self.orphans.saturating_add(parts);
            }
        }
    }

    fn tell_late_start<S: OperationSink>(
        &mut self,
        call: &SemanticCall,
        descriptor: &SlotSemantics,
        origin: &EffectOrigin,
        keys: &[KeyReceipt],
        internal: bool,
        sink: &mut S,
    ) {
        if call.rv != CkRv::OK.0 || Self::init_cancels(call, descriptor) {
            return;
        }
        let captured = call.mechanism_capture();
        let mechanism = (captured == capture::MECHANISM_VALUE).then_some(call.mechanism);
        for (_, category) in crate::semantics::operation_bits(descriptor.operations) {
            self.started = self.started.saturating_add(1);
            let Some(generation) = self.alloc_generation() else {
                self.unknown = self.unknown.saturating_add(1);
                continue;
            };
            let machine = OpMachine {
                mechanism,
                state: OpState::Initialized,
                generation,
                key: keys.first().copied(),
                corroboration: None,
            };
            if S::WANTS_EFFECTS {
                sink.emit(OperationEffect::Started {
                    id: OperationId(generation),
                    category,
                    mechanism,
                    key_receipt: machine.key,
                    origin: origin.clone(),
                    internal,
                });
            }
            self.tell_ended(machine, category, EndState::Unknown, origin, None, sink);
        }
    }
}
