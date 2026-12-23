//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

use super::*;

/// The time that the reads of processes have in one pass, together: the
/// checks of births and of current receipts, and the reads before a seal.
/// Everything else waits while they run, the event ring included.
///
/// It decides only whether another read starts. One that is running keeps
/// its own time limit, and a finished one always counts.
pub(super) struct ReadBudget {
    slice: Duration,
    /// Nanoseconds the reads of this pass took.
    spent: AtomicU64,
}

/// Slices the checks of current receipts may use up. They cannot go on in
/// the next pass: a call whose receipt is not checked loses its details.
const RECEIPT_SLICES: u32 = 4;

impl ReadBudget {
    pub(super) fn new(slice: Duration) -> Self {
        Self {
            slice,
            spent: AtomicU64::new(0),
        }
    }

    fn spent(&self) -> Duration {
        Duration::from_nanos(self.spent.load(Ordering::Relaxed))
    }
}

impl SemanticCapture {
    /// A pass starts, with all its time for reads.
    pub(crate) fn begin_read_pass(&self) {
        self.reads.spent.store(0, Ordering::Relaxed);
    }

    /// Whether no further read starts in this pass, for work that goes on in
    /// the next one: births and seals.
    pub(crate) fn read_pass_over(&self) -> bool {
        self.reads.spent() >= self.reads.slice
    }

    /// The same for the checks of current receipts.
    pub(crate) fn receipt_pass_over(&self) -> bool {
        self.reads.spent() >= self.reads.slice * RECEIPT_SLICES
    }

    /// THE read of a process for a proof: its state for one receipt, within
    /// one slice and within what the receipts of the pass have left. The time
    /// it took is charged to the pass. A read that was cut short costs at
    /// least a whole slice: the reader starts nothing it could not finish,
    /// so it can give up a little early.
    pub(super) fn read_receipt_state(
        &self,
        io: &mut impl CaptureIo,
        receipt: &CurrentPartitionReceipt,
    ) -> Result<ReceiptState, CurrentReceiptRefusal> {
        let started = io.now();
        let slice = self.reads.slice;
        let deadline = started
            .checked_add(slice.min((slice * RECEIPT_SLICES).saturating_sub(self.reads.spent())))
            .ok_or(CurrentReceiptRefusal::Deadline)?;
        let state = io.receipt_state(
            &receipt.pin,
            receipt.image,
            receipt.endpoint,
            receipt.attachment_slot,
            deadline,
        );
        let mut took = io.now().saturating_duration_since(started);
        if matches!(state, Err(CurrentReceiptRefusal::Deadline)) {
            took = took.max(slice);
        }
        self.reads.spent.fetch_add(
            u64::try_from(took.as_nanos()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
        self.note_late_read(took >= slice);
        state
    }
}
