//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Calls that began before the library was ended or started again and return
//! only now. They are counted, but they touch no session and no operation of
//! the present run.

use super::*;
use crate::library_run::Refusal;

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

    /// The disposal ends operations by a cursor of its own and does not
    /// observe the `C_Finalize` for it.
    pub(crate) fn note_end_of_run(&mut self, call: &SemanticCall) {
        let ends = crate::kinds::descriptor(&call.function)
            .is_some_and(|descriptor| descriptor.lifecycle == lifecycle::FINALIZE);
        if !ends || call.rv != CkRv::OK.0 {
            return;
        }
        if self.run.end_is_late(call.began_ns()) {
            self.run.late_end_returned();
        } else {
            self.run.ended(call.ts_ns);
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
        if descriptor.lifecycle == lifecycle::FINALIZE && call.rv == CkRv::OK.0 {
            self.end_earlier_run(call, origin, sink);
            return;
        }
        if descriptor.lifecycle == lifecycle::CRYPTOKI_INITIALIZE {
            self.run.late_start_returned();
            return;
        }
        let is_async = matches!(
            descriptor.lifecycle,
            lifecycle::ASYNC_COMPLETE | lifecycle::ASYNC_GET_ID | lifecycle::ASYNC_JOIN
        );
        if is_async || call.rv == CkRv::PENDING.0 {
            // The library forgot all calls it had not completed.
            self.orphans = self.orphans.saturating_add(1);
        } else if descriptor.direct != direct::NONE {
            self.record_init_mechanism(call, descriptor);
            self.apply_direct(call, descriptor, origin, keys, completion, internal, sink);
        } else if descriptor.transition == transition::INITIALIZE {
            self.record_init_mechanism(call, descriptor);
            self.tell_late_start(call, descriptor, origin, keys, internal, sink);
        } else {
            let parts = crate::semantics::operation_bits(descriptor.operations).count() as u64;
            self.orphans = self.orphans.saturating_add(parts);
        }
    }

    /// The end of the run before returns only now, after the next start: what
    /// was opened before that start ended with it. Of a session whose
    /// `C_OpenSession` was not seen nobody knows which run it belongs to.
    fn end_earlier_run<S: OperationSink>(
        &mut self,
        call: &SemanticCall,
        origin: &EffectOrigin,
        sink: &mut S,
    ) {
        self.note_end_of_run(call);
        let over: Vec<u64> = self
            .open
            .iter()
            .filter(|(_, open)| self.run.is_over_for(open.opened.began, None, None))
            .map(|(session, _)| *session)
            .collect();
        for session in over {
            // A later run may give out the same async id again.
            self.detached.retain(|_, id| id.owner != Some(session));
            self.retire_session(session, EndState::Cancelled, origin, sink);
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
        let captured = call.mechanism_capture();
        let cancels = captured == capture::MECHANISM_NULL
            && descriptor.semantic_flags & semantic_flags::NULL_MECHANISM_CANCEL != 0;
        if call.rv != CkRv::OK.0 || cancels {
            return;
        }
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
