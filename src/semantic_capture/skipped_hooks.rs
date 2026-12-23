//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The kernel skipped some of our hooks while calls made before that were
//! still waiting in the event ring.
//!
//! A skipped hook may have hidden a changed mapping, so nothing read from the
//! kernel afterwards proves whose a call is until a new scan ran. The calls
//! made before it are not touched by that: every scan they join was accepted
//! after a check that found no skip. So they are routed, registered and
//! sealed by what was proved while they were made, and the new time begins
//! with the first quantum behind them.

use super::*;
use crate::semantics_objects::journal::joint_driver::RingPassage;

owned_state! {
    pub(super) struct SkippedHooks {
        /// Which part of the event ring the tick's calls come from.
        passage: Option<RingPassage>,
        /// Hooks were skipped, but after every call read so far.
        ahead: bool,
    }
}

impl SkippedHooks {
    pub(super) fn new() -> Self {
        Self {
            passage: None,
            ahead: false,
        }
    }

    /// The next calls come from this part of the ring (`None`: unknown, so no
    /// skip is known to lie behind them).
    pub(super) fn begin_quantum(&mut self, passage: Option<RingPassage>) {
        self.passage = passage;
    }

    pub(super) fn ahead(&self) -> bool {
        self.ahead
    }

    /// The audit reached the time after the skip.
    pub(super) fn note_passed(&mut self) {
        self.ahead = false;
    }
}

impl SemanticCapture {
    /// Whether the fault moved for skipped hooks alone and every call the
    /// current quantum holds was made before them.
    pub(super) fn calls_precede_skip(&self, io: &mut impl CaptureIo, fault: u64) -> bool {
        let (_, raises) = io.hook_miss_totals();
        self.fault.only_missed(raises, fault)
            && self
                .skipped
                .passage
                .zip(io.events_skipped_from())
                .is_some_and(|(ring, from)| ring.begun_at < from && ring.consumed <= from)
    }

    /// Whether a live read of a birth refused only because hooks were skipped
    /// after the calls in question. What was proved before answers for them.
    pub(super) fn overtaken_by_skip(
        &self,
        io: &mut impl CaptureIo,
        refusal: crate::attach::BirthObservationRefusal,
    ) -> bool {
        refusal == crate::attach::BirthObservationRefusal::EpochDrift
            && io
                .health()
                .is_ok_and(|health| self.calls_precede_skip(io, health.fault))
    }

    /// Stay with what was proved before the skip. A call that still waits for
    /// a scan is lost: no scan can look back.
    pub(super) fn stay_before_skip(&mut self, report: &mut TickReport) {
        self.skipped.ahead = true;
        let resolved = self.router.lose_waiting_before_skip();
        self.resolve(resolved, report);
        self.prune_jobs();
    }

    /// The last proof of a load whose calls were all made before the skip.
    pub(super) fn proved_before_skip(
        &self,
        receipt: &CurrentPartitionReceipt,
    ) -> Result<(), CurrentReceiptRefusal> {
        if !self.skipped.ahead() {
            return Err(CurrentReceiptRefusal::Audit);
        }
        if !self.receipt_partition_matches(receipt) {
            return Err(CurrentReceiptRefusal::Partition);
        }
        Ok(())
    }
}
