//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/joint_driver.rs

use super::*;

impl RawJointQuantum {
    /// Dispose only this allocation, after its ordinary facts reached actual
    /// H0. Capacity/terminal loss may end raw custody while H0 retains its own
    /// unresolved original; that is loss, never provider completion.
    #[cfg_attr(not(test), allow(dead_code))] // Staged negative-machine port, before ordinary Joint activation.
    #[allow(clippy::result_large_err)] // Refusal preserves the unchanged original and paid buffers.
    pub(crate) fn dispose_without_ingest(
        self,
        owner: &mut JointCaptureOwner,
        producers: &SessionDrainProducers,
        reason: RawDisposeReason,
    ) -> Result<RawDisposition, (Self, RawQuantumRefusal)> {
        if let Err(refusal) = self.validate_owner(&owner.adapter, producers) {
            return Err((self, refusal));
        }
        if !self.ordinary.is_empty()
            || (!self.h0_origins.is_empty() && !self.h0_reported)
            || (self.h0_pending && reason == RawDisposeReason::NoAdmission)
            || self.cuts.as_ref().is_some_and(|cuts| cuts.poll.is_none())
        {
            return Err((self, RawQuantumRefusal::H0Undelivered));
        }
        if reason == RawDisposeReason::Empty
            && (!self.ordered.is_empty()
                || self.attempted != 0
                || self.collection_failed()
                || self.resource_refused)
        {
            return Err((self, RawQuantumRefusal::DispositionMismatch));
        }
        // These originals already belong to the ingested two-negative union.
        // Raw disposal cannot erase them or introduce an unretained third cause.
        if owner.adapter.has_s1only_subjects() {
            return Err((self, RawQuantumRefusal::DispositionMismatch));
        }
        let storage = (|| {
            let bytes = super::super::joint_audit::raw_disposition_storage_bound(
                &owner.adapter,
                &owner.model,
            )
            .ok_or(RawQuantumRefusal::Capacity)?;
            owner
                .adapter
                .ledger
                .resource_reserver()
                .ok_or(RawQuantumRefusal::ForeignLedger)?
                .reserve(bytes)
                .map(|storage| (bytes, storage))
                .map_err(RawQuantumRefusal::Resource)
        })();
        let (prepaid_bytes, storage) = match storage {
            Ok(storage) => storage,
            Err(reason) => return Err((self, reason)),
        };
        let contiguous = self.contiguous_stream(&owner.adapter);
        let overflow = owner
            .adapter
            .stream
            .consumed_through()
            .checked_add(self.ordered.len() as u64)
            .is_none();
        let unlocalized = self.collection_failed()
            || (self.cuts.is_some() && !contiguous)
            || owner.adapter.stream.is_stopped()
            || owner.adapter.stream.is_invalidated()
            || overflow
            || self.affecting_images().any(|image| image.0 == 0);
        // The fault moved between two collections: every history ends, but
        // nothing in this one is in doubt, so that new ones may begin.
        let fault_moved = !unlocalized
            && owner
                .adapter
                .audit
                .last_fault()
                .is_some_and(|last| last != self.audit.fault_before);
        let affecting = self.affecting_images().next().is_some();
        // Before any journal key exists, no image in a disposed quantum
        // is provably another caller's (there is no bound caller to
        // differ from), so the localized refusal must not taint it: the
        // interval is fenced as loss below instead, and a process that
        // binds later can still enter Joint above that fence. An image
        // with a BEGIN still open in this quantum is quarantined only
        // up to that fence (ruling O6-2b, superseding the O6-2
        // permanence): each open call is counted, named loss, its
        // terminal is expected-absent, and the next admission that
        // binds above the fence lifts the quarantine, so the image
        // recovers from fresh proof instead of never entering Joint.
        let pre_key = !unlocalized && owner.adapter.domains.key_states().is_empty();
        let pregrant_open: Vec<((u64, u64), super::super::JournalNativeKey, u32)> = if pre_key {
            self.invocations
                .iter()
                .filter(|invocation| !invocation.terminal)
                .map(|invocation| {
                    (
                        super::super::JournalAdapter::image_of_begin(&invocation.begin),
                        (invocation.begin.thread(), invocation.begin.sequence()),
                        invocation.begin.descriptor() - 1,
                    )
                })
                .collect()
        } else {
            Vec::new()
        };
        // One pass: exact per-image open counts, in image order.
        let mut open_counts: std::collections::BTreeMap<(u64, u64), u64> =
            std::collections::BTreeMap::new();
        for (image, _, _) in &pregrant_open {
            *open_counts.entry(*image).or_default() += 1;
        }
        let pregrant_losses: Vec<u64> = open_counts.values().copied().collect();
        let open_images: std::collections::BTreeSet<(u64, u64)> =
            open_counts.keys().copied().collect();
        // The disposal's own fence: every item below consumes one
        // position (overflow is unlocalized, so never pre-key).
        let pregrant_fence = (owner.adapter.stream.voided_through()).max(
            owner
                .adapter
                .stream
                .consumed_through()
                .saturating_add(self.ordered.len() as u64),
        );
        // Diagnostic-only (Task 0): snapshot the invalidation flag before
        // the refusal below, so the break arm can tell a disposal that
        // newly voided the stream from one that found it already void.
        let was_invalidated = owner.adapter.stream.is_invalidated();
        let failure = (unlocalized || affecting).then(|| {
            let gap = if overflow {
                JournalGap::CutExhausted
            } else {
                self.disposal_gap(&owner.adapter, unlocalized)
            };
            if pre_key {
                let gap = if reason == RawDisposeReason::NoAdmission {
                    JournalGap::PregrantNonAdmission
                } else {
                    JournalGap::PregrantRawLoss
                };
                owner.adapter.refuse_pregrant_disposed_raw(
                    &mut owner.model,
                    &pregrant_open,
                    pregrant_fence,
                    gap,
                )
            } else {
                owner.adapter.refuse_disposed_raw_deferred(
                    &mut owner.model,
                    self.affecting_images(),
                    unlocalized,
                    gap,
                )
            }
        });
        // Every increment corresponds to this original consumed wire item.
        // There is no H8 dispatch, claim, grant or synthetic terminal. Keep
        // first-affecting sightings monotonic, including fork children.
        for (item, quiet, _) in self.classified_items() {
            let item_open = match item {
                super::super::JournalIngestItem::Journal(record) => match record {
                    super::super::JournalRecord::Begin(begin) => {
                        open_images.contains(&super::super::JournalAdapter::image_of_begin(begin))
                    }
                    super::super::JournalRecord::End(end) => {
                        open_images.contains(&super::super::end_image(end))
                    }
                    super::super::JournalRecord::Abandon(abandon) => {
                        open_images.contains(&(abandon.image_cookie(), abandon.image_exec()))
                    }
                },
                super::super::JournalIngestItem::Ordinary(record) => {
                    let event = &record.base.event;
                    open_images.contains(&(event.image.task_cookie, event.image.exec_id))
                        || open_images
                            .contains(&(event.child_image.task_cookie, event.child_image.exec_id))
                }
            };
            if pre_key && !item_open {
                owner.adapter.note_disposed_without_sighting();
            } else {
                let _ = owner.adapter.note_consumed_item(item, quiet);
            }
        }
        if pre_key && affecting {
            // The disposed affecting records are lost history: fence
            // the whole consumed interval so no later birth or seal
            // can certify across it.
            let fenced = (owner.adapter.stream.voided_through())
                .max(owner.adapter.stream.consumed_through());
            debug_assert_eq!(
                fenced, pregrant_fence,
                "the quarantine evidence is the fence"
            );
            owner.adapter.stream.void_through(fenced);
        }
        if contiguous && !unlocalized {
            owner
                .adapter
                .stream
                .read_to(self.cuts.as_ref().and_then(|cuts| cuts.end.clone()));
        } else if !self.ordered.is_empty() || self.collection_failed() {
            owner.adapter.stream.break_stream();
            // Diagnostic-only (Task 0): the dispose side recorded a break.
            owner.adapter.note_break_dispose();
        } else if owner.adapter.stream.is_invalidated() && !was_invalidated {
            // Diagnostic-only (Task 0): this disposal newly invalidated
            // the stream (an overflow, ...) — staged custody is voided although the
            // stream flag stays clear. Count it as a dispose-side void
            // so the source split stays complete. Behavior unchanged:
            // only the counter moves; stream_broken is not set here.
            owner.adapter.note_break_dispose();
        }
        if fault_moved {
            owner.adapter.break_at_fault_move();
            owner.adapter.note_break_dispose();
        }
        if unlocalized {
            owner
                .adapter
                .audit
                .note_failure(owner.adapter.stream.consumed_through());
        }
        let frontier = owner.adapter.consumed_frontier();
        let raw = self.release_storage(&mut owner.adapter.ledger);
        Ok(RawDisposition {
            raw,
            frontier,
            reason,
            failure,
            pregrant_losses,
            prepaid_bytes,
            _storage: storage,
        })
    }

    /// Consume the original wire sequence once after actual H0 disposition.
    /// Resource custody alone never binds a drain: the caller must first mint
    /// and bind the existing admission-based grant from these SAME producers.
    /// Refusal returns the unchanged owner, including all paid buffers.
    #[allow(clippy::result_large_err)] // Cold refusal path: returns the unchanged owner with its paid buffers; boxing would churn the ownership contract.
    pub(crate) fn ingest(
        self,
        adapter: &mut JournalAdapter,
        producers: &SessionDrainProducers,
        grant: &SessionDrainGrant,
    ) -> Result<IngestedRaw, (Self, RawQuantumRefusal)> {
        let refusal = if let Err(refusal) = self.ready_for_ingest(adapter, producers) {
            Some(refusal)
        } else if grant.domain_tag != producers.native_domain().journal_tag()
            || grant.events_id != producers.events_id()
            || adapter.session.drain_of(grant.domain_tag) != Some(grant.events_id)
        {
            Some(RawQuantumRefusal::DrainUnbound)
        } else {
            None
        };
        if let Some(refusal) = refusal {
            return Err((self, refusal));
        }
        let clean_stream = self.contiguous_stream(adapter);
        if !clean_stream {
            adapter.stream.break_stream();
            // Diagnostic-only (Task 0): the ingest side recorded a break.
            adapter.note_break_ingest();
        }
        for (item, quiet, origin) in self.classified_items() {
            let resource = match item {
                JournalIngestItem::Journal(JournalRecord::Begin(begin)) => self
                    .invocations
                    .iter()
                    .find(|entry| entry.owns_raw && entry.begin.bytes() == begin.bytes())
                    .map(|entry| entry.reservation),
                _ => None,
            };
            let disposition = adapter.ingest_any_from_raw(*item, resource, quiet);
            if disposition == super::super::JournalDisposition::EndStaged
                && let JournalIngestItem::Journal(JournalRecord::End(end)) = item
            {
                // This is the only production origin transfer: the same
                // charged H0 table and exact successfully retained END.
                adapter
                    .staged
                    .record_origin((end.thread(), end.sequence()), origin);
            }
        }
        if clean_stream {
            adapter
                .stream
                .read_to(self.cuts.as_ref().and_then(|cuts| cuts.end.clone()));
        }
        let frontier = adapter.consumed_frontier();
        let raw = self.release_storage(&mut adapter.ledger);
        Ok(IngestedRaw { raw, frontier })
    }

    /// Transfer fixed provenance after every physical raw copy has dropped;
    /// release only memberships this allocation actually owns, then its lease.
    pub(super) fn release_storage(self, ledger: &mut StagingLedger) -> RawProvenance {
        // Preserve IDs on the stack, then actually drop every physical raw
        // copy before removing Raw memberships. The quantum's lease is last.
        let mut releases = [None; super::super::MAX_UNSETTLED_STAGED];
        for (slot, entry) in releases.iter_mut().zip(&self.invocations) {
            if entry.owns_raw {
                *slot = Some(entry.reservation);
            }
        }
        let collection = JournalCollection {
            resource_refused: self.resource_refused,
            ..self.audit
        };
        drop(self.ordered);
        drop(self.ordinary);
        drop(self.h0_origins);
        drop(self.invocations);
        for reservation in releases.iter().flatten() {
            ledger.release_raw(reservation);
        }
        drop(self._charge);
        RawProvenance {
            identity: self.identity,
            collection,
            producers: self.producers,
            ledger: self.ledger_generation.expect("validated original ledger"),
            cuts: self.cuts,
        }
    }
}
