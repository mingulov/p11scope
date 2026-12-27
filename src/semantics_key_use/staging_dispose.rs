//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_key_use.rs

use super::*;

impl JointStaging {
    /// Dispose staged payloads at or below `barrier` as history-only
    /// (C5): counted, frontier-advanced, never reduced, never
    /// re-staged. Payloads above the barrier stay queued for their
    /// seals. `None` (a barrier-less exhaustion void) disposes
    /// everything: nothing above an unknown void is provable.
    /// Releases go to the ledger when present, else pend for the
    /// next ledger contact. Returns the disposed count. Test-only:
    /// production C5 preserves observed completions through
    /// [`Self::preserve_and_dispose_below_barrier`]; this pure form
    /// is the tests' barrier/frontier/custody handle.
    #[cfg(test)]
    pub(crate) fn dispose_below_barrier(
        &mut self,
        barrier: Option<u64>,
        ledger: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) -> usize {
        self.dispose_pure_below_barrier(barrier, ledger)
    }

    /// Discard every staged head as watchdog stuck-session loss
    /// (scoped running-rearm recovery only): the stuck session's
    /// staged calls can never reduce, so the recovery drops the whole
    /// queue without reducing, preserving or replaying any head. Each
    /// popped head releases custody exactly (no ledger leak, no
    /// under-charge), advances the frontier and counts as disposed
    /// history (`record_lost`); the live reducer, S1 counts and
    /// already-minted associations are untouched. Memory-only and
    /// bounded by the staging caps — the same nature as the ledger's
    /// own role-release walk — so no work-credit accounting applies.
    /// Feed mode is untouched: the fenced void the re-arm breaks for
    /// still ends the segment on its own delivery. Returns the
    /// discarded depth.
    pub(crate) fn discard_staged_as_stuck_loss(
        &mut self,
        ledger: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) -> usize {
        self.dispose_pure_below_barrier(None, ledger)
    }

    /// The pure disposal core shared by the test-only handle above
    /// and the ledger-less preservation fallback below: pop heads at
    /// or below `barrier`, release custody, advance the frontier and
    /// count disposed history. Never reduces.
    pub(super) fn dispose_pure_below_barrier(
        &mut self,
        barrier: Option<u64>,
        mut ledger: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) -> usize {
        let mut disposed = 0;
        while let Some(front) = self.staged.front() {
            if !barrier.is_none_or(|at| front.position <= at) {
                break;
            }
            let head = self.staged.take_unproved().expect("front verified above");
            self.release_popped(ledger.as_deref_mut(), head);
            self.history_disposed = self.history_disposed.saturating_add(1);
            disposed += 1;
        }
        disposed
    }

    /// Dispose staged payloads at or below `barrier` like
    /// [`Self::dispose_below_barrier`], but preserve their observed
    /// S1 completions first: each popped head reduces through a
    /// throwaway S1 — never the live reducer, so live machines,
    /// counts and pairing are untouched — with effects into a
    /// throwaway key-use reducer, which then invalidates (truncated
    /// opens close as Unknown, never fabricated completions) and
    /// merges its unknown summaries and evidence into `keyuse`.
    /// Every popped head still advances the frontier, releases
    /// custody and counts as disposed history (`record_lost`); late
    /// seals hold as before. Payloads above the barrier stay queued.
    /// Without any association ledger (direct unit-test delivery
    /// only; production always carries the scene fallback) there is
    /// nothing to mint preserved associations from, so disposal
    /// stays pure counts-only. Returns the disposed count.
    pub(crate) fn preserve_and_dispose_below_barrier(
        &mut self,
        barrier: Option<u64>,
        mut ledger: Option<&mut crate::semantics_objects::journal::StagingLedger>,
        instance: RegistryInstanceId,
        keyuse: &mut KeyUseReducer,
        shared: Option<&mut crate::semantics_objects::journal::StagingLedger>,
        fallback: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) -> usize {
        if shared.is_none() && fallback.is_none() {
            return self.dispose_pure_below_barrier(barrier, ledger);
        }
        let mut throwaway = EdgeSemantics::default();
        let mut preserved = KeyUseReducer::new();
        let mut outer = NoSink;
        let mut disposed = 0;
        {
            let mut tee = KeyUseTee::new(&mut outer, &mut preserved, instance, shared, fallback);
            while let Some(front) = self.staged.front() {
                if !barrier.is_none_or(|at| front.position <= at) {
                    break;
                }
                let head = self.staged.take_unproved().expect("front verified above");
                // Conservative unbound, like the budgeted disposal arm:
                // no seal evidence, so `internal=false` always and inner
                // calls disposed here read `unbound`.
                throwaway.observe_with_effects(&head.facts, &head.origin, &mut tee);
                self.release_popped(ledger.as_deref_mut(), head);
                self.history_disposed = self.history_disposed.saturating_add(1);
                disposed += 1;
            }
            throwaway.invalidate_with_effects(&mut tee);
        }
        keyuse.absorb_preserved(preserved);
        disposed
    }

    /// Take one popped head off for good: drop its payload, give its ticket
    /// and bytes back and move the frontier past it. Returns its position.
    /// Each caller counts it under its own reason.
    pub(super) fn release_popped(
        &mut self,
        ledger: Option<&mut crate::semantics_objects::journal::StagingLedger>,
        head: StagedCall,
    ) -> u64 {
        let bytes = head.charged_bytes();
        let (position, native) = (head.position, head.resource_native);
        drop(head);
        self.release_or_pend(ledger, position, bytes, native);
        self.frontier = self.frontier.max(position);
        position
    }

    /// Release one popped head's ticket and bytes to the ledger when
    /// present, else pend it for the next ledger contact (C4).
    pub(super) fn release_or_pend(
        &mut self,
        ledger: Option<&mut crate::semantics_objects::journal::StagingLedger>,
        position: u64,
        bytes: u64,
        native: Option<crate::attach::capture::NativeDomainId>,
    ) {
        match ledger {
            Some(ledger) => match native {
                Some(native) => ledger.release_collected(native, position),
                None => ledger.release(position, bytes),
            },
            None => self.pending_releases.push((native, position, bytes)),
        }
    }

    /// Ordered capacity fallback (C4): replay every retained payload
    /// once in original H3 order through ordinary S1 (no receipts —
    /// fallback rows are unknown-key, never invented object facts),
    /// then continue S1Only. The driver calls this when staging
    /// cannot hold the order (Full, missing ledger, unsealable with
    /// queued calls): reducing a later fact direct would overtake
    /// queued calls. Releases to the ledger when present, else pends
    /// them for the next ledger contact. Sets `fell_back` (S1
    /// preserved without object proof, like proof-only fallback).
    /// Returns the replay count plus per-edge bound refusals.
    pub(crate) fn ordered_fallback<S: OperationSink>(
        &mut self,
        reducer: &mut EdgeSemantics,
        keyuse: &mut KeyUseReducer,
        instance: RegistryInstanceId,
        sink: &mut S,
        ledger: Option<&mut crate::semantics_objects::journal::StagingLedger>,
        assoc_fallback: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) -> (usize, u64) {
        // Staging order is arrival order (positions strictly ascend),
        // so replaying it is complete by construction — no H3 receipt
        // needed, unlike proof-only fallback across a seal gap.
        let (replayed, refused) =
            self.replay_staged(reducer, keyuse, instance, sink, ledger, assoc_fallback);
        // Ordered fallbacks are local capacity/shape endings: the
        // next clean point may resume Joint for a fresh segment.
        self.close_segment(false, true, None);
        (replayed, refused)
    }

    /// Replay one head through ordinary S1 without a receipt: the call keeps
    /// what S1 saw of it, its key stays unknown. False when it had to be
    /// disposed for want of resources.
    #[allow(clippy::too_many_arguments)] // The same pipeline borrows as every replay.
    pub(super) fn replay_without_proof<S: OperationSink>(
        &mut self,
        head: StagedCall,
        reducer: &mut EdgeSemantics,
        keyuse: &mut KeyUseReducer,
        instance: RegistryInstanceId,
        sink: &mut S,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
        assoc_fallback: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) -> (bool, u64) {
        // A charge without resource custody goes first, so that the replayed
        // open can mint its association at a byte limit.
        let early_release = head.resource_origin.is_none() && !ledger.has_reserver();
        if early_release {
            ledger.release(head.position, head.charged_bytes());
        }
        let mut tee = KeyUseTee {
            outer: sink,
            keyuse,
            instance,
            shared: Some(&mut *ledger),
            fallback: assoc_fallback,
            source: head.resource_origin.as_ref(),
        };
        let outcome = match reducer.observe_joint_with_resources(
            &head.facts,
            &head.origin,
            &[],
            &crate::keymeta::CompletionEvidence::NONE,
            // No gap evidence, so internal stays unproven (conservative).
            false,
            &mut tee,
        ) {
            Ok(refused) => {
                self.reduced = self.reduced.saturating_add(1);
                self.fallback_replayed = self.fallback_replayed.saturating_add(1);
                (true, refused)
            }
            Err(_) => {
                reducer.invalidate_with_effects(&mut tee);
                self.history_disposed = self.history_disposed.saturating_add(1);
                (false, 0)
            }
        };
        if early_release {
            drop(head);
        } else {
            head.release(ledger);
        }
        outcome
    }

    /// Invalidate live operation authority (terminals first), before
    /// any disposal accounting. Terminals feed the key-use reducer
    /// too, so open rows close as Unknown instead of leaking.
    pub(super) fn dispose_as_loss<S: OperationSink>(
        &self,
        reducer: &mut EdgeSemantics,
        keyuse: &mut KeyUseReducer,
        instance: RegistryInstanceId,
        sink: &mut S,
        shared: Option<&mut crate::semantics_objects::journal::StagingLedger>,
        fallback: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) {
        let mut tee = KeyUseTee {
            outer: sink,
            keyuse,
            instance,
            shared,
            fallback,
            source: None,
        };
        reducer.invalidate_with_effects(&mut tee);
    }

    /// Replay every retained payload once in original H3 order
    /// through ordinary S1 (S1Only: no receipts — fallback rows are
    /// unknown-key, never invented object facts), reserving H3
    /// resources per replay (N14). Effects feed the key-use reducer
    /// too. Releases to the ledger when present, else pends for the
    /// next ledger contact (C4). On mid-fallback resource refusal,
    /// live S1 invalidates with terminals teed (no leaked opens),
    /// the failed head disposes as history, and every remaining
    /// payload disposes with its observed S1 completion preserved as
    /// an unknown-key row beside the counted `record_lost` (throwaway
    /// S1 — live stays invalidated, exactly like the seal-loss arms).
    /// Returns the replay count plus per-edge bound refusals.
    pub(super) fn replay_staged<S: OperationSink>(
        &mut self,
        reducer: &mut EdgeSemantics,
        keyuse: &mut KeyUseReducer,
        instance: RegistryInstanceId,
        sink: &mut S,
        mut ledger: Option<&mut crate::semantics_objects::journal::StagingLedger>,
        mut assoc_fallback: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) -> (usize, u64) {
        let mut replayed = 0;
        let mut refused = 0u64;
        while let Some(head) = self.staged.take_unproved() {
            let bytes = head.charged_bytes();
            let position = head.position;
            let native = head.resource_native;
            self.frontier = self.frontier.max(position);
            // Legacy heads on a reserver-less ledger carry no
            // resource custody: release the staged charge before
            // replay so the replayed open can mint its association
            // at a byte limit (N15 capacity fallback). Collected
            // heads hold custody through replay: the assoc mint
            // joins the live staged reservation. Legacy heads on a
            // resource-backed ledger keep the same order — their
            // staged charge holds a real lease — but mint
            // separately: source `None` takes no credit and joins
            // nothing. A ledger-less fallback still queues the
            // legacy release early (the unavailable ledger may
            // still hold the lease; nothing is refunded here).
            let legacy = head.resource_origin.is_none();
            let early_release = legacy && !ledger.as_ref().is_some_and(|held| held.has_reserver());
            if early_release {
                self.release_or_pend(ledger.as_deref_mut(), position, bytes, native);
            }
            let failed = {
                let mut tee = KeyUseTee {
                    outer: &mut *sink,
                    keyuse: &mut *keyuse,
                    instance,
                    shared: ledger.as_deref_mut(),
                    fallback: assoc_fallback.as_deref_mut(),
                    source: head.resource_origin.as_ref(),
                };
                match reducer.observe_joint_with_resources(
                    &head.facts,
                    &head.origin,
                    &[],
                    &crate::keymeta::CompletionEvidence::NONE,
                    // Seal-less fallback replay: no gap evidence,
                    // so internal stays unproven (conservative).
                    false,
                    &mut tee,
                ) {
                    Ok(head_refused) => {
                        refused = refused.saturating_add(head_refused);
                        self.reduced = self.reduced.saturating_add(1);
                        self.fallback_replayed = self.fallback_replayed.saturating_add(1);
                        replayed += 1;
                        false
                    }
                    Err(_) => {
                        reducer.invalidate_with_effects(&mut tee);
                        self.history_disposed = self.history_disposed.saturating_add(1);
                        true
                    }
                }
            };
            drop(head);
            if !early_release {
                self.release_or_pend(ledger.as_deref_mut(), position, bytes, native);
            }
            if failed {
                // Live S1 is already invalidated above, so the
                // throwaway preservation applies unchanged: the
                // remainder rows unknown-key beside its counted
                // loss. Without any association ledger (direct
                // unit-test delivery only) this stays pure
                // counts-only, like the seal-loss arms.
                self.preserve_and_dispose_below_barrier(
                    None,
                    ledger,
                    instance,
                    &mut *keyuse,
                    None,
                    assoc_fallback,
                );
                break;
            }
        }
        (replayed, refused)
    }
}
