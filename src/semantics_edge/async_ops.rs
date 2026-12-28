//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_edge.rs

use super::{
    AsyncId, CallOrigin, CompleteEligible, EdgeSemantics, EffectOrigin, OperationSink, PendingCall,
    SemanticCall,
};
use p11scope_ebpf_common::{FUNCTION_NONE, SlotSemantics, capture, lifecycle};
use pkcs11_types::CkRv;

impl EdgeSemantics {
    /// Async lifecycle, mirroring `observe_async` minus the
    /// cross-process machinery (one caller incarnation per edge: no
    /// second claimant, no tombstone). Unroutable async evidence
    /// counts as orphans — never invented joins.
    pub(super) fn observe_async<S: OperationSink>(&mut self, call: &SemanticCall, sink: &mut S) {
        if call.target_function == FUNCTION_NONE {
            self.orphans = self.orphans.saturating_add(1);
            return;
        }
        if call.capture & capture::ASYNC_VALUE_UNREADABLE != 0 {
            self.orphans = self.orphans.saturating_add(1);
            return;
        }
        let descriptor =
            crate::kinds::descriptor(&call.function).unwrap_or(SlotSemantics::COUNT_ONLY);
        match descriptor.lifecycle {
            lifecycle::ASYNC_COMPLETE => {
                if call.rv == CkRv::PENDING.0 {
                    return;
                }
                // 6.07b Complete-once (§3.3): eligible at the
                // completion's own invocation cut are the pending
                // (session, target) plus detached ids owned by the
                // completer for that target. Exactly one eligible
                // record consumes once; zero or ≥2 orphan with
                // evidence and consume none. Pending-first and
                // BTree-first selection are withdrawn as proof.
                // Eligibility is shared with preflight, which reserves
                // only the unique record's replay growth.
                match self.complete_eligible(call.session, call.target_function) {
                    CompleteEligible::Zero => {
                        self.orphans = self.orphans.saturating_add(1);
                    }
                    CompleteEligible::Many => {
                        self.orphans = self.orphans.saturating_add(1);
                        self.evidence.async_duplicates =
                            self.evidence.async_duplicates.saturating_add(1);
                    }
                    CompleteEligible::Pending(pending_key) => {
                        let pending = self
                            .pending
                            .remove(&pending_key)
                            .expect("eligible pending record");
                        let PendingCall {
                            call: original,
                            origin,
                            resource,
                            ..
                        } = pending;
                        self.complete_pending(call, original, &origin, sink);
                        drop(origin);
                        drop(resource);
                    }
                    CompleteEligible::Detached(detached_key) => {
                        let id = self
                            .detached
                            .remove(&detached_key)
                            .expect("eligible detached record");
                        let AsyncId {
                            call: original,
                            origin,
                            resource,
                            ..
                        } = id;
                        self.complete_pending(call, original, &origin, sink);
                        drop(origin);
                        drop(resource);
                    }
                }
            }
            lifecycle::ASYNC_GET_ID if call.rv == CkRv::OK.0 => {
                let Some(slot) = self.open.get(&call.session).map(|open| open.slot) else {
                    self.orphans = self.orphans.saturating_add(1);
                    return;
                };
                // 6.07b GetID mint (§3.1): vacancy is checked BEFORE
                // custody moves. A same-key remint over a live origin
                // refuses/orphans the second mint and counts
                // ambiguity — it never overwrites the first origin,
                // and the refused mint's pending stays intact.
                let detached_key = (
                    slot,
                    call.target_function,
                    crate::semantics_objects::AsyncValue::from(call.async_value),
                );
                if self.detached.contains_key(&detached_key) {
                    self.orphans = self.orphans.saturating_add(1);
                    self.evidence.async_duplicates =
                        self.evidence.async_duplicates.saturating_add(1);
                    return;
                }
                let Some(pending) = self.pending.remove(&(call.session, call.target_function))
                else {
                    self.orphans = self.orphans.saturating_add(1);
                    return;
                };
                // It moves from one map to the other: their common bound holds.
                self.sequence = self.sequence.wrapping_add(1);
                let sequence = self.sequence;
                self.detached.insert(
                    detached_key,
                    AsyncId {
                        owner: Some(call.session),
                        call: pending.call,
                        origin: pending.origin,
                        sequence,
                        resource: pending.resource,
                    },
                );
            }
            lifecycle::ASYNC_JOIN if call.rv == CkRv::OK.0 => {
                let Some(slot) = self.open.get(&call.session).map(|open| open.slot) else {
                    self.orphans = self.orphans.saturating_add(1);
                    return;
                };
                match self.detached.get_mut(&(
                    slot,
                    call.target_function,
                    crate::semantics_objects::AsyncValue::from(call.async_value),
                )) {
                    Some(id) => {
                        // A successful join assigns custody whole to
                        // the joining session.
                        id.owner = Some(call.session);
                    }
                    None => self.orphans = self.orphans.saturating_add(1),
                }
            }
            _ => {}
        }
    }

    /// Whether the completing session still holds every originating
    /// machine lifetime (F2): each bound bit's live generation must
    /// equal the queue-time generation — including `None == None` (no
    /// machine then, none now). Any replacement, end, or new machine
    /// since queue time is a mismatch: the completion is stale.
    pub(super) fn origin_matches(&self, session: u64, origin: &CallOrigin) -> bool {
        origin.bits.iter().all(|(bit, generation)| {
            self.active
                .get(&(session, *bit))
                .map(|machine| machine.generation)
                == *generation
        })
    }

    /// Apply a completion to the record it named: the execution
    /// replays the pending call's facts with the completion's return,
    /// session, and time (receiver custody + terminal time) — but
    /// ONLY when the completing session still holds the originating
    /// operation lifetime on every affected bit (F2). The replayed
    /// effects keep the ORIGINAL consumed call's identity, separate
    /// from that custody. A stale completion (replaced, ended, or
    /// never-related machine — notably a joined completion landing
    /// on the receiver's own operation) orphans per affected bit
    /// instead of joining, like any other unattributable evidence.
    /// This deliberately differs from the capture-wide
    /// `complete_pending`, which replays against current bindings.
    pub(super) fn complete_pending<S: OperationSink>(
        &mut self,
        completion: &SemanticCall,
        pending: SemanticCall,
        origin: &CallOrigin,
        sink: &mut S,
    ) {
        if !self.origin_matches(completion.session, origin) {
            let unattributed = origin.bits.len().max(1) as u64;
            self.orphans = self.orphans.saturating_add(unattributed);
            return;
        }
        // The replayed effects carry the ORIGINAL call's identity —
        // never the completion's, never a receiver's later key (H9).
        // Built only when consumed: plain observation stays free.
        // The execution facts below still take the completion's
        // return, session and time.
        let owned;
        let effect_origin: &EffectOrigin = if S::WANTS_EFFECTS {
            owned = EffectOrigin::from(&pending);
            &owned
        } else {
            owned = EffectOrigin::placeholder();
            &owned
        };
        let mut completed = pending;
        completed.rv = completion.rv;
        completed.session = completion.session;
        completed.ts_ns = completion.ts_ns;
        let descriptor =
            crate::kinds::descriptor(&completed.function).unwrap_or(SlotSemantics::COUNT_ONLY);
        self.observe_answered(&completed, &descriptor, effect_origin, sink);
    }
}
