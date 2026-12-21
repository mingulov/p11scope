//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_edge.rs

use super::*;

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
                let Some(slot) = self.open.get(&call.session).copied() else {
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
                self.sequence = self.sequence.wrapping_add(1);
                let sequence = self.sequence;
                self.detached.insert(
                    detached_key,
                    AsyncId {
                        owner: Some(call.session),
                        call: pending.call,
                        origin: pending.origin,
                        origin_pos: pending.origin_pos,
                        sequence,
                        resource: pending.resource,
                    },
                );
                self.evict_async_if_needed(sink);
            }
            lifecycle::ASYNC_JOIN if call.rv == CkRv::OK.0 => {
                let Some(slot) = self.open.get(&call.session).copied() else {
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

    /// Queue a `PENDING` call for its completion, mirroring
    /// `queue_pending`. Unroutable pendings (unknown function, or an
    /// `OPEN_SESSION` that never named its session) count as orphans.
    pub(super) fn queue_pending<S: OperationSink>(&mut self, call: &SemanticCall, sink: &mut S) {
        // 6.07b duplicate queue (§3.5): a live (session, target)
        // refuses the second PENDING — first wins, counted ambiguity,
        // never an overwrite. No charge is taken for a refused queue.
        // Routing is shared with preflight, which reserves only Fresh.
        let route = self.route_pending(call);
        let PendingRoute::Fresh {
            function,
            descriptor,
            charge,
        } = route
        else {
            if route == PendingRoute::Duplicate {
                self.evidence.async_duplicates = self.evidence.async_duplicates.saturating_add(1);
            }
            self.orphans = self.orphans.saturating_add(1);
            return;
        };
        self.sequence = self.sequence.wrapping_add(1);
        let sequence = self.sequence;
        let resource = self.take_resource_charge(charge);
        let origin = self.capture_origin(call.session, &descriptor);
        self.pending.insert(
            (call.session, function),
            PendingCall {
                call: call.clone(),
                origin,
                // No H0 channel yet: S1Only queueing stores no
                // origin position. Joint replay will supply it.
                origin_pos: None,
                sequence,
                resource,
            },
        );
        self.evict_async_if_needed(sink);
    }

    /// Snapshot the live-machine generations a pending call binds to
    /// (F2): one entry per affected operation bit, `None` where no
    /// machine is live.
    pub(super) fn capture_origin(&self, session: u64, descriptor: &SlotSemantics) -> CallOrigin {
        // No test bump here: the budgeted admission cursor charges and
        // counts each capture lookup at its own read site; the
        // synchronous path stays unbumped.
        let bits = crate::semantics::operation_bits(descriptor.operations)
            .map(|(bit, _)| {
                (
                    bit,
                    self.active
                        .get(&(session, bit))
                        .map(|machine| machine.generation),
                )
            })
            .collect();
        CallOrigin { bits }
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
        // Async replay carries no receipts: H8's frozen endpoint
        // table leaves async completions negative-only, so the
        // original call never completes in the model, its inputs
        // never join, and no receipt can exist for the machine
        // starting here. Such rows are unknown-key with explicit
        // evidence (carry: modeling async completions in H8 is an
        // owner decision).
        self.apply_completed(
            &completed,
            &descriptor,
            effect_origin,
            &[],
            &CompletionEvidence::NONE,
            // Async replay carries no seal evidence either: the
            // original call never completes in the model, so no
            // marker can exist and internal stays false.
            false,
            sink,
        );
    }

    /// Oldest-first async eviction past the bound, mirroring
    /// `evict_pending_if_needed` (the one place retained async facts
    /// drop, and every drop is counted) — plus the affected
    /// operation's end (F3/C2): when the evicted record's originating
    /// machine is still live (same generation), it ends unknown with
    /// explicit accounting, since its outstanding call history is now
    /// lost. A newer machine on the same key is a different lifetime
    /// and is left alone.
    pub(super) fn evict_async_if_needed<S: OperationSink>(&mut self, sink: &mut S) {
        if self.pending.len() + self.detached.len() <= MAX_EDGE_PENDING {
            return;
        }
        let pending = self
            .pending
            .iter()
            .min_by_key(|(_, value)| {
                #[cfg(test)]
                self.bump_edge_read_for_test();
                value.sequence
            })
            .map(|(key, _)| *key);
        let detached = self
            .detached
            .iter()
            .min_by_key(|(_, value)| {
                #[cfg(test)]
                self.bump_edge_read_for_test();
                value.sequence
            })
            .map(|(key, value)| (*key, value.sequence));
        let evicted: Option<(u64, SemanticCall, CallOrigin, Option<ResourceLease>)> =
            match (pending, detached) {
                (Some(key), Some((detached_key, detached_sequence))) => {
                    #[cfg(test)]
                    self.bump_edge_read_for_test();
                    if self.pending[&key].sequence <= detached_sequence {
                        self.pending
                            .remove(&key)
                            .map(|record| (key.0, record.call, record.origin, record.resource))
                    } else {
                        self.detached
                            .remove(&detached_key)
                            .map(|id| (id.call.session, id.call, id.origin, id.resource))
                    }
                }
                (Some(key), None) => self
                    .pending
                    .remove(&key)
                    .map(|record| (key.0, record.call, record.origin, record.resource)),
                (None, Some((key, _))) => self
                    .detached
                    .remove(&key)
                    .map(|id| (id.call.session, id.call, id.origin, id.resource)),
                (None, None) => return,
            };
        let Some((session, call, origin, resource)) = evicted else {
            return;
        };
        // The evicted machine ends unknown through the one end site;
        // its terminal names the evicted call whose history was lost.
        // Built only when consumed: plain observation stays free.
        let owned;
        let effect_origin: &EffectOrigin = if S::WANTS_EFFECTS {
            owned = EffectOrigin::from(&call);
            &owned
        } else {
            owned = EffectOrigin::placeholder();
            &owned
        };
        drop(call);
        for (bit, generation) in &origin.bits {
            #[cfg(test)]
            self.bump_edge_read_for_test();
            let live_matches = generation.is_some()
                && self
                    .active
                    .get(&(session, *bit))
                    .map(|machine| machine.generation)
                    == *generation;
            if live_matches {
                self.end_machine(
                    session,
                    *bit,
                    Self::category_name(*bit),
                    EndState::Unknown,
                    effect_origin,
                    &CompletionEvidence::NONE,
                    sink,
                );
            }
        }
        self.evidence.async_evictions = self.evidence.async_evictions.saturating_add(1);
        drop(origin);
        drop(resource);
    }
}
