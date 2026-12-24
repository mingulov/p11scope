//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/inventory/capture.rs

use super::*;

pub(super) fn service_with(
    book: &mut CaptureBook,
    window: ReadWindow,
    service: impl FnOnce(usize, Instant, Dispatch<'_>) -> ServiceOutcome,
) -> DiscoveryBatch {
    service_with_clock(book, window, &mut monotonic_ns, service)
}

/// Keymeta Task 7 (spec §17.4): one INFO quantum's native
/// source — the ring dequeue plus the produced counter and the four
/// evidence cells. Every capture state serves its quanta through
/// this one trait so the ring+counter window binds them all alike.
pub(super) trait InfoQuantumSource {
    fn dequeue_info(&mut self) -> Result<Option<super::super::activation::InfoItem>>;
    fn info_produced(&self) -> Option<Result<u64, String>>;
    fn info_evidence(
        &self,
        deadline: Instant,
    ) -> Option<super::super::activation::InfoEvidenceRead>;
}

impl InfoQuantumSource for InventoryState {
    fn dequeue_info(&mut self) -> Result<Option<super::super::activation::InfoItem>> {
        InventoryState::dequeue_info(self)
    }
    fn info_produced(&self) -> Option<Result<u64, String>> {
        InventoryState::info_produced(self)
    }
    fn info_evidence(
        &self,
        deadline: Instant,
    ) -> Option<super::super::activation::InfoEvidenceRead> {
        InventoryState::info_evidence(self, deadline)
    }
}

impl InfoQuantumSource for RetiringInventory {
    fn dequeue_info(&mut self) -> Result<Option<super::super::activation::InfoItem>> {
        RetiringInventory::dequeue_info(self)
    }
    fn info_produced(&self) -> Option<Result<u64, String>> {
        RetiringInventory::info_produced(self)
    }
    fn info_evidence(
        &self,
        deadline: Instant,
    ) -> Option<super::super::activation::InfoEvidenceRead> {
        RetiringInventory::info_evidence(self, deadline)
    }
}

/// Keymeta Task 7 (spec §17.4): one bounded INFO quantum for every
/// capture state — the ring drain plus the produced-vs-consumed
/// cross-check snapshot — through a single ring+counter window.
/// The window binds the counters as well as the ring: no produced
/// or evidence lookup starts at or past it, each of the four
/// evidence cells gating on the window in turn. A skipped counter
/// or a mid-group yield stages the quantum incomplete (the yielded
/// group keeps the previous full sample), so the terminal cut
/// reports the expired window instead of a clean cut over unread
/// or partially read counters.
pub(super) fn service_info_quantum(
    book: &mut CaptureBook,
    window: ReadWindow,
    source: &mut impl InfoQuantumSource,
) -> InfoBatch {
    let (records, malformed, failure, ring_complete) =
        drain_info_quantum(window, || source.dequeue_info());
    let mut complete = ring_complete;
    let produced = if crate::clock::now() >= window.deadline() {
        complete = false;
        None
    } else {
        source.info_produced()
    };
    let evidence = if crate::clock::now() >= window.deadline() {
        complete = false;
        None
    } else {
        match source.info_evidence(window.deadline()) {
            Some(super::super::activation::InfoEvidenceRead::Done(result)) => Some(result),
            Some(super::super::activation::InfoEvidenceRead::Yielded) => {
                complete = false;
                None
            }
            None => None,
        }
    };
    book.finish_info_quantum(records, malformed, failure, complete, produced, evidence)
}

/// Keymeta Task 7 (spec §17.4): drain one bounded INFO quantum:
/// collected records, the malformed frames counted at dequeue, and
/// a dequeue failure's text. A malformed frame ends the quantum
/// with exact evidence, like DISCOVERY; any other error — a
/// ring-read failure, a refused bound — surfaces distinctly with
/// its cause instead of hiding behind the malformed count.
pub(super) fn drain_info_quantum(
    window: ReadWindow,
    mut dequeue: impl FnMut() -> Result<Option<super::super::activation::InfoItem>>,
) -> (Vec<[u8; 176]>, u64, Option<String>, bool) {
    let mut records = Vec::new();
    let mut malformed = 0u64;
    let result = super::super::activation::service_inventory_info_with(
        window.max_rows(),
        window.deadline(),
        || match dequeue() {
            Ok(Some(super::super::activation::InfoItem::Malformed)) => {
                malformed = malformed.saturating_add(1);
                Ok(Some(super::super::activation::InfoItem::Malformed))
            }
            dequeued => dequeued,
        },
        |record| {
            records.push(record);
            Ok(())
        },
    );
    match result {
        // Complete only when the service drained to empty: a record
        // bound or deadline means the ring may still hold records.
        Ok(service) => (
            records,
            malformed,
            None,
            !service.record_bound_reached && !service.deadline_reached,
        ),
        Err(failure) => {
            // Dispatch never fails here, so a held-back record is
            // unexpected: keep it with the failure, like DISCOVERY.
            // Any error stops the drain early: never complete, even
            // when malformed frames carry the evidence instead.
            let held_back = failure.record.is_some();
            if let Some(record) = failure.record {
                records.push(*record);
            }
            if held_back || malformed == 0 {
                (
                    records,
                    malformed,
                    Some(format!("{:#}", failure.error)),
                    false,
                )
            } else {
                (records, malformed, None, false)
            }
        }
    }
}

/// What one serviced drain reports: its outcome, whether the head was
/// still pending, and the drain's high-water fill.
pub(super) type ServiceOutcome = (
    std::result::Result<
        super::super::activation::InventoryDiscoveryService,
        super::super::activation::InventoryDispatchFailure,
    >,
    bool,
    Option<u64>,
);

/// `service_with` over an injected CLOCK_MONOTONIC (tests script it).
pub(super) fn service_with_clock(
    book: &mut CaptureBook,
    window: ReadWindow,
    clock: &mut dyn FnMut() -> u64,
    service: impl FnOnce(usize, Instant, Dispatch<'_>) -> ServiceOutcome,
) -> DiscoveryBatch {
    let mut records = Vec::new();
    let mut dispatch = |record: DiscoveryRecord| {
        records.push(record);
        Ok(())
    };
    // `head_pending` is read after the service returns, so it reflects the
    // ring at (or after) the read that came back empty.
    let started_ns = clock();
    let (result, head_pending, high_water) =
        service(window.max_rows, window.deadline, &mut dispatch);
    let finished_ns = clock();
    for record in &records {
        book.observe_record(record);
    }
    if let Err(failure) = &result {
        // A record that could not be decoded may have been an exec of the
        // PID target, produced at any instant since the last drain that
        // emptied the ring: custody since then is unproven.
        book.mark_lifecycle_loss(
            book.drained_ns,
            format!("a lifecycle record was lost: {:#}", failure.error),
        );
    }
    let batch = match result {
        Ok(service) => DiscoveryBatch {
            domain: book.domain,
            started_ns,
            finished_ns,
            records,
            record_bound_reached: service.record_bound_reached,
            deadline_reached: service.deadline_reached,
            failure: None,
            head_pending: head_pending
                && !service.record_bound_reached
                && !service.deadline_reached,
            drain_high_water_bytes: high_water,
        },
        Err(failure) => {
            // Dispatch never fails here, so no consumed record is held back.
            if let Some(record) = failure.record {
                book.observe_record(&record);
                records.push(*record);
            }
            DiscoveryBatch {
                domain: book.domain,
                started_ns,
                finished_ns,
                records,
                record_bound_reached: false,
                deadline_reached: false,
                failure: Some(format!("{:#}", failure.error)),
                head_pending: false,
                drain_high_water_bytes: high_water,
            }
        }
    };
    // A clock failure (`u64::MAX`) is safe for a read stamp, never for a
    // floor: it would date every later undatable loss past any interval.
    if batch.drained()
        && let Some(started) = drain_stamp(batch.started_ns)
    {
        book.drained_ns = started;
    }
    batch
}
