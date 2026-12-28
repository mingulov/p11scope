//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! What a call does to the tracked sessions and operations. It is decided
//! here for every caller: one that wants the call done runs its work to the
//! end, the disposal takes it in bounded steps.

use super::cursors::{
    EdgeInvalidationCursor, EdgeRetireCursor, EdgeRetireScope, PendingAdmissionCursor, SessionPost,
};
use super::{EdgeSemantics, EffectOrigin, KeyReceipt, OperationSink, SemanticCall};
use crate::keymeta::CompletionEvidence;
use crate::library_run::Refusal;
use crate::semantics_objects::journal::LeafBudget;
use p11scope_ebpf_common::{SESSION_NONE, SlotSemantics, lifecycle};
use pkcs11_types::CkRv;

/// What a call will do ([`EdgeSemantics::work_of`]).
#[derive(Debug, Clone)]
pub(super) enum CallWork {
    /// Without usable content: it is counted by the reason.
    Nothing,
    /// It touches a few records and is never done in parts.
    AtOnce(AtOnce),
    /// It waits for its completion; past the bound the oldest waiting call is
    /// thrown out.
    Queue,
    /// Every session and operation ends.
    EndAll(EndOfAll),
    /// Some sessions or operations end.
    End(EdgeRetireScope),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AtOnce {
    /// It says nothing about the present run of the library.
    EarlierRun,
    /// A completion, an async id or a join.
    Async,
    /// The library knows no such operation in the session.
    OperationGone,
    /// It starts, continues or completes an operation, or ends nothing.
    Completed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EndOfAll {
    /// `C_Finalize` succeeded.
    Finalized,
    /// The library says that it is not initialized.
    NotInitialized,
    /// Calls were lost, or the edge ends.
    Lost,
}

/// How a call goes on that a caller in steps has begun.
#[allow(clippy::large_enum_variant)] // One at a time, and it moves only once.
#[must_use = "a call that was begun in steps must be polled to its end"]
pub(crate) enum CallStart {
    /// It is only to be observed, and that reads nothing.
    Nothing,
    /// It is still to be observed; that touches a few records.
    AtOnce,
    /// This work is all it does ([`EdgeSemantics::poll_work`]); it must not be
    /// observed as well.
    InSteps(WorkCursor),
}

/// Started work that touches many records, with its place in them.
#[must_use = "started work must be polled to its end"]
pub(crate) struct WorkCursor(Work);

enum Work {
    Queue(PendingAdmissionCursor),
    EndAll(EdgeInvalidationCursor),
    End(EdgeRetireCursor),
}

impl WorkCursor {
    pub(super) fn loss(origin: EffectOrigin) -> Self {
        Self(Work::EndAll(EdgeInvalidationCursor::new(
            EndOfAll::Lost,
            origin,
        )))
    }
}

/// Why a call has no usable content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Unusable {
    Unattributable,
    Unauthorized,
    Ambiguous,
    CountOnly,
}

impl EdgeSemantics {
    /// The descriptor of a call with usable content. That no call can name its
    /// instance on a double-loaded edge comes before the call's own reasons.
    pub(super) fn usable(call: &SemanticCall) -> Result<SlotSemantics, Unusable> {
        if !call.attributable {
            return Err(Unusable::Unattributable);
        }
        if !call.authorized {
            return Err(Unusable::Unauthorized);
        }
        if !call.unambiguous {
            return Err(Unusable::Ambiguous);
        }
        if call.count_only {
            return Err(Unusable::CountOnly);
        }
        // Unknown function names have no descriptor.
        crate::kinds::descriptor(&call.function)
            .filter(|descriptor| *descriptor != SlotSemantics::COUNT_ONLY)
            .ok_or(Unusable::CountOnly)
    }

    /// What the call will do; nothing changes. `None` when `budget` cannot pay
    /// for the one session row that a login or logout is judged by.
    pub(super) fn work_of(&self, call: &SemanticCall, budget: &mut LeafBudget) -> Option<CallWork> {
        match Self::usable(call) {
            Ok(descriptor) => self.work_of_usable(call, &descriptor, budget),
            Err(_) => Some(CallWork::Nothing),
        }
    }

    fn work_of_usable(
        &self,
        call: &SemanticCall,
        descriptor: &SlotSemantics,
        budget: &mut LeafBudget,
    ) -> Option<CallWork> {
        if !self.belongs_to_earlier_run(call, descriptor) {
            return self.work_in_this_run(call, descriptor, budget);
        }
        Some(
            if descriptor.lifecycle == lifecycle::FINALIZE && call.rv == CkRv::OK.0 {
                CallWork::End(EdgeRetireScope::EarlierRun {
                    reach: self.run.reach_of_late_end(),
                })
            } else {
                CallWork::AtOnce(AtOnce::EarlierRun)
            },
        )
    }

    fn work_in_this_run(
        &self,
        call: &SemanticCall,
        descriptor: &SlotSemantics,
        budget: &mut LeafBudget,
    ) -> Option<CallWork> {
        // Whichever call is told so, also one that only asks for a result.
        match Refusal::of(call.rv) {
            Some(Refusal::Library) => return Some(CallWork::EndAll(EndOfAll::NotInitialized)),
            Some(Refusal::Session) => {
                return Some(CallWork::End(EdgeRetireScope::Session {
                    session: call.session,
                    end_unknown: false,
                    post: SessionPost::Reconcile,
                }));
            }
            None => {}
        }
        if matches!(
            descriptor.lifecycle,
            lifecycle::ASYNC_COMPLETE | lifecycle::ASYNC_GET_ID | lifecycle::ASYNC_JOIN
        ) {
            return Some(CallWork::AtOnce(AtOnce::Async));
        }
        if call.rv == CkRv::PENDING.0 {
            return Some(CallWork::Queue);
        }
        if call.rv == CkRv::OPERATION_NOT_INITIALIZED.0 {
            return Some(CallWork::AtOnce(AtOnce::OperationGone));
        }
        let ok = call.rv == CkRv::OK.0;
        let scope = match descriptor.lifecycle {
            // A number that is given out again without a close that was seen:
            // how its session before ended nobody can tell.
            lifecycle::OPEN_SESSION if ok && call.session != SESSION_NONE => {
                EdgeRetireScope::Session {
                    session: call.session,
                    end_unknown: true,
                    post: SessionPost::Open {
                        opened: call.opened_session(),
                    },
                }
            }
            lifecycle::CLOSE_SESSION if ok => EdgeRetireScope::Session {
                session: call.session,
                end_unknown: false,
                post: SessionPost::Close,
            },
            lifecycle::CLOSE_ALL_SESSIONS if ok => EdgeRetireScope::Slot {
                slot: call.slot_id,
                close_all: true,
                reach: self.run.reach(call.began_ns()),
            },
            lifecycle::FINALIZE if ok => return Some(CallWork::EndAll(EndOfAll::Finalized)),
            lifecycle::LOGIN | lifecycle::LOGOUT if Self::auth_retires_slot(call) => {
                if !budget.try_charge() {
                    return None;
                }
                #[cfg(test)]
                self.bump_edge_read_for_test();
                let Some(open) = self.open.get(&call.session) else {
                    return Some(CallWork::AtOnce(AtOnce::Completed));
                };
                EdgeRetireScope::Slot {
                    slot: open.slot,
                    close_all: false,
                    reach: u64::MAX,
                }
            }
            lifecycle::SESSION_CANCEL => {
                // A cancel that failed for one of several operations may have
                // ended the others: they end, and the doubt is counted.
                let selected = (call.flags & crate::semantics::KNOWN_CANCEL_FLAGS).count_ones();
                let ambiguous = call.rv == CkRv::OPERATION_CANCEL_FAILED.0 && selected > 1;
                if !ok && !ambiguous {
                    return Some(CallWork::AtOnce(AtOnce::Completed));
                }
                EdgeRetireScope::Selected {
                    session: call.session,
                    flags: call.flags,
                    ambiguous,
                }
            }
            // The imported state replaces the tracked one.
            lifecycle::SET_OPERATION_STATE if ok => EdgeRetireScope::SessionMachines {
                session: call.session,
                end_unknown: false,
            },
            _ => return Some(CallWork::AtOnce(AtOnce::Completed)),
        };
        Some(CallWork::End(scope))
    }

    /// Begin a call for a caller that goes in steps: decide what it does and,
    /// when that touches many records, count it and start the work. `None`
    /// when `budget` cannot pay for the decision; nothing changed then.
    #[must_use = "a call that was begun in steps must be polled to its end"]
    pub(crate) fn begin(
        &mut self,
        call: &SemanticCall,
        origin: &EffectOrigin,
        budget: &mut LeafBudget,
    ) -> Option<CallStart> {
        let work = self.work_of(call, budget)?;
        Some(match work {
            CallWork::Nothing => CallStart::Nothing,
            CallWork::AtOnce(_) => CallStart::AtOnce,
            work => {
                self.count(call);
                let cursor = self.start(work, call, origin);
                CallStart::InSteps(cursor.expect("all other work goes in steps"))
            }
        })
    }

    fn start(
        &mut self,
        work: CallWork,
        call: &SemanticCall,
        origin: &EffectOrigin,
    ) -> Option<WorkCursor> {
        Some(WorkCursor(match work {
            CallWork::Nothing | CallWork::AtOnce(_) => return None,
            CallWork::Queue => Work::Queue(PendingAdmissionCursor::new(call.clone())),
            CallWork::EndAll(why) => {
                if why == EndOfAll::Finalized {
                    self.run.ended(call.ts_ns);
                }
                Work::EndAll(EdgeInvalidationCursor::new(why, origin.clone()))
            }
            CallWork::End(scope) => {
                match &scope {
                    EdgeRetireScope::EarlierRun { .. } => self.run.late_end_returned(),
                    EdgeRetireScope::Selected { flags, .. } => {
                        self.count_unknown_cancel_flags(*flags);
                    }
                    _ => {}
                }
                Work::End(EdgeRetireCursor::new(scope, origin.clone()))
            }
        }))
    }

    /// Go on with started work as far as `budget` reaches. Returns whether it
    /// is complete; otherwise the cursor keeps its place. Every read is paid
    /// for before it happens.
    pub(crate) fn poll_work<S: OperationSink>(
        &mut self,
        cursor: &mut WorkCursor,
        sink: &mut S,
        budget: &mut LeafBudget,
    ) -> bool {
        match &mut cursor.0 {
            Work::Queue(cursor) => self.poll_pending_admission_step(cursor, sink, budget),
            Work::EndAll(cursor) => self.poll_invalidation_step(cursor, sink, budget),
            Work::End(cursor) => self.poll_retire_step(cursor, sink, budget),
        }
    }

    pub(super) fn run_to_end<S: OperationSink>(&mut self, mut cursor: WorkCursor, sink: &mut S) {
        let done = self.poll_work(&mut cursor, sink, &mut LeafBudget::new(usize::MAX));
        debug_assert!(done, "nothing stops work without a limit");
    }

    /// Do all that a counted call does.
    #[allow(clippy::too_many_arguments)] // The call with its keys, its evidence and the sink.
    pub(super) fn observe_counted<S: OperationSink>(
        &mut self,
        call: &SemanticCall,
        descriptor: &SlotSemantics,
        origin: &EffectOrigin,
        keys: &[KeyReceipt],
        completion: &CompletionEvidence,
        internal: bool,
        sink: &mut S,
    ) {
        let work = self
            .work_of_usable(call, descriptor, &mut LeafBudget::new(usize::MAX))
            .expect("no limit");
        self.do_work(
            work, call, descriptor, origin, keys, completion, internal, sink,
        );
    }

    /// What a call that waited does with its answer. It was queued in this run
    /// of the library, or it would be forgotten, so its age is not asked again.
    pub(super) fn work_of_answered(
        &self,
        call: &SemanticCall,
        descriptor: &SlotSemantics,
    ) -> CallWork {
        self.work_in_this_run(call, descriptor, &mut LeafBudget::new(usize::MAX))
            .expect("no limit")
    }

    /// A call that waited has its answer.
    pub(super) fn observe_answered<S: OperationSink>(
        &mut self,
        call: &SemanticCall,
        descriptor: &SlotSemantics,
        origin: &EffectOrigin,
        sink: &mut S,
    ) {
        let work = self.work_of_answered(call, descriptor);
        // The model of the keys knows no completions, so there are no keys, no
        // lengths and no proof of nesting: such rows name an unknown key.
        let none = &CompletionEvidence::NONE;
        self.do_work(work, call, descriptor, origin, &[], none, false, sink);
    }

    #[allow(clippy::too_many_arguments)] // The same context as an observed call.
    fn do_work<S: OperationSink>(
        &mut self,
        work: CallWork,
        call: &SemanticCall,
        descriptor: &SlotSemantics,
        origin: &EffectOrigin,
        keys: &[KeyReceipt],
        completion: &CompletionEvidence,
        internal: bool,
        sink: &mut S,
    ) {
        let CallWork::AtOnce(what) = work else {
            if let Some(cursor) = self.start(work, call, origin) {
                self.run_to_end(cursor, sink);
            }
            return;
        };
        match what {
            AtOnce::EarlierRun => {
                self.observe_earlier_run(call, descriptor, origin, keys, completion, internal, sink)
            }
            // Its effects name the calls that waited, never this one.
            AtOnce::Async => self.observe_async(call, sink),
            AtOnce::OperationGone => self.end_unknown_to_library(call, descriptor, origin, sink),
            AtOnce::Completed => {
                self.apply_completed(call, descriptor, origin, keys, completion, internal, sink)
            }
        }
    }
}
