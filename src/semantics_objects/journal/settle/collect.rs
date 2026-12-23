//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal/settle.rs

use super::*;

impl JournalAdapter {
    /// Drop this key's staged entries the settlement applied:
    /// completed ends at or below the watermark (the model's own rule,
    /// mirrored on identical staged data), bounded abandonments the
    /// lost-outcome bound removed, and converted begins the model
    /// pruned. A sibling key's staging is never pruned here; staged
    /// inputs above the watermark stay for the next seal.
    pub(in crate::semantics_objects::journal) fn prune_settled(
        &mut self,
        key: JournalDomainKey,
        frontier: u64,
    ) {
        #[cfg(test)]
        self.note_seal_apply_visits(self.staged.open.len());
        let earliest_open = self
            .staged
            .open
            .values()
            .filter(|entry| {
                entry.converted_for == Some(key)
                    && entry.end.is_none_or(|staged| staged.ordinal > frontier)
                    && entry.abandon.is_none()
            })
            .map(|entry| entry.begin_ordinal)
            .min();
        let watermark = match earliest_open {
            Some(0) => None,
            Some(begin) => Some(frontier.min(begin - 1)),
            None => Some(frontier),
        };
        let Some(watermark) = watermark else {
            return;
        };
        self.remove_open_where(|_, entry| {
            if entry.converted_for != Some(key) {
                return false;
            }
            entry
                .abandon
                .is_some_and(|staged| staged.ordinal <= frontier)
                || entry.end.is_some_and(|staged| staged.ordinal <= watermark)
        });
    }

    /// Collect one quantum over the Session's retained drain: every
    /// consumed record, journal or ordinary, takes the next checked
    /// ordinal in delivery order through the one dispatch poll, with the
    /// checked fault read before and after and the drain's malformed
    /// and discard deltas. The collection's drain domain is read from
    /// the drain itself and CHECKED against the Session binding (an
    /// unbound drain consumes nothing, even presented first; the seal
    /// refuses foreign-drain audits per key), and H0's post-quantum
    /// allocation watermark rides along for H3 coverage. Collection
    /// stages wire truth only; the seal audits this evidence before
    /// any model input. Collection never pins: only
    /// [`JournalAdapter::bind_session_drain`] establishes bindings.
    ///
    /// DISCARD observability: the patched Aya reader counts consumed
    /// kernel-discarded reservations (see the ring-reader patch: both
    /// `next` and `next_before` funnel discards through the counting
    /// consume), and this collection audits the per-collection delta.
    /// A spanned discard voids the seal directly; the fault invariant
    /// (every discarded journal reservation raises the checked fault
    /// before discard; native contract, activation-gated) stays as
    /// defense in depth behind it.
    pub(crate) fn collect_from_drain<S: crate::events::RecordSource>(
        &mut self,
        drain: &mut crate::events::EventDrain<S>,
        descriptors: &[p11scope_ebpf_common::object_wire::ObjectDescriptorWire;
             MAX_DESCRIPTORS as usize],
        quantum: Option<usize>,
        fault: &impl FaultEpoch,
        h0_allocated_below: u64,
    ) -> JournalCollection {
        // Session-bound authority: the drain's EVENTS-map identity
        // must be bound to an attested domain before this collection;
        // an unbound drain consumes nothing (its audit refuses at
        // seal), even when presented first. Collection checks the
        // binding but never establishes it. No caller label names the
        // domain.
        let drain_domain = drain.domain_id();
        if !self
            .session
            .drain_pins
            .values()
            .any(|pinned| *pinned == drain_domain)
        {
            // A refused collect still reports its fault read honestly:
            // an unreadable cell voids at seal like any other tick.
            let (fault_before, fault_error) = match fault.fault_epoch() {
                Ok(epoch) => (epoch, None),
                Err(error) => (0, Some(error)),
            };
            return JournalCollection {
                ingested: 0,
                ordinary: 0,
                malformed_delta: 0,
                discarded_delta: 0,
                counter_error: false,
                resource_refused: false,
                fault_before,
                fault_after: fault_before,
                fault_error,
                drain_domain,
                h0_allocated_below,
            };
        }
        let fault_before = match fault.fault_epoch() {
            Ok(epoch) => epoch,
            Err(error) => {
                return JournalCollection {
                    ingested: 0,
                    ordinary: 0,
                    malformed_delta: 0,
                    discarded_delta: 0,
                    counter_error: false,
                    resource_refused: false,
                    fault_before: 0,
                    fault_after: 0,
                    fault_error: Some(error),
                    drain_domain,
                    h0_allocated_below,
                };
            }
        };
        let malformed_before = drain.malformed();
        let discarded_before = drain.discarded();
        // One ordered staging vec shared by both consumers: delivery
        // order is ordinal order across forms.
        let staged = std::cell::RefCell::new(Vec::new());
        drain.poll_dispatched_records(
            quantum,
            descriptors,
            |decoded| {
                staged
                    .borrow_mut()
                    .push(JournalIngestItem::Ordinary(decoded));
                std::ops::ControlFlow::Continue(())
            },
            |record| {
                staged.borrow_mut().push(JournalIngestItem::Journal(record));
                std::ops::ControlFlow::Continue(())
            },
        );
        let mut ingested = 0;
        let mut ordinary = 0;
        for item in staged.take() {
            match item {
                JournalIngestItem::Journal(_) => ingested += 1,
                JournalIngestItem::Ordinary(_) => ordinary += 1,
            }
            self.ingest_any(item);
        }
        let (fault_after, fault_error) = match fault.fault_epoch() {
            Ok(epoch) => (epoch, None),
            Err(error) => (fault_before, Some(error)),
        };
        // The production joint tick passes H0's post-quantum allocation
        // counter (never zero: the counter starts at one). A zero
        // watermark is the test-only joint-quantum fiction: H0 minted
        // exactly the consumed records, in order.
        let h0_allocated_below = if h0_allocated_below == 0 {
            self.stream.consumed_through + 1
        } else {
            h0_allocated_below
        };
        JournalCollection {
            ingested,
            ordinary,
            malformed_delta: drain.malformed().saturating_sub(malformed_before),
            discarded_delta: drain.discarded().saturating_sub(discarded_before),
            counter_error: false,
            resource_refused: false,
            fault_before,
            fault_after,
            fault_error,
            drain_domain,
            h0_allocated_below,
        }
    }

    /// Stop: refuse all future ingest, seals and attestations; invalidate
    /// every key with tracked (converted-but-unsettled) calls and refuse
    /// those incarnations permanently. Quiet keys keep their sealed
    /// history but seal nothing further. Late provider effects after stop
    /// meet a refused incarnation, never a rebootstrap.
    ///
    /// The terminal stop runs the same resumable stop cursor an
    /// H3-exhausted audit defers, to completion (any earlier deferred
    /// rejection finishes first, in decision order).
    pub(crate) fn stop(&mut self, model: &mut ObjectSemantics) -> ObjectEffects {
        self.stream.stopped = true;
        let ticket = self.issue_rejection(RecoveryMode::Stop, false, None);
        let mut unlimited = usize::MAX;
        assert!(self.drive_rejections(model, &mut unlimited));
        self.take_rejection(ticket)
            .map(|done| done.effects)
            .unwrap_or_default()
    }
}
