//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

owned_state! {
    /// What seal audits are checked against: the fault epoch chain, the last
    /// failure, the H3 void watermark and the closure generation.
    pub(super) struct AuditChain {
        last_audit_failure: Option<u64>,
        /// A failure right behind the newest collection: it breaks what goes
        /// on from there, not that collection.
        failure_behind: Option<u64>,
        /// H0 positions below this watermark were voided by an H3-loss
        /// seal: re-presented barriers at or below it wait instead of
        /// voiding twice. Monotone; H0's allocator ascends, so each new
        /// loss lies above it.
        h3_voided_below: u64,
        /// Last sealed checked-fault epoch: the cumulative chain. Each
        /// seal's collection must open at this epoch and the seal-time
        /// re-read must still show the audited one; a post-collection move
        /// absorbs and re-baselines without voiding, while an in-bracket
        /// move or a regressed cell still voids.
        last_fault: Option<u64>,
        closure_generation: u64,
    }
}

impl AuditChain {
    /// The last sealed checked-fault epoch.
    pub(super) fn last_fault(&self) -> Option<u64> {
        self.last_fault
    }

    /// Re-baseline the cumulative chain on an audited epoch.
    pub(super) fn pin_fault(&mut self, epoch: u64) {
        self.last_fault = Some(epoch);
    }

    /// Every history ends here: the chain begins again with the time of
    /// whatever is collected next.
    pub(super) fn forget_fault(&mut self) {
        self.last_fault = None;
    }

    /// Absorb a fault move seen at consumption position `at`. Only a move
    /// past the baseline advances it and counts as an audit failure; one that
    /// came after the collection (`behind`) counts from the next one on.
    pub(super) fn absorb_fault(&mut self, freshest: u64, at: u64, behind: bool) {
        if self.last_fault.is_none_or(|last| freshest > last) {
            if behind {
                self.failure_behind = Some(at);
            } else {
                self.last_audit_failure = Some(at);
            }
            self.last_fault = Some(freshest);
        }
    }

    /// Another collection is audited.
    pub(super) fn begin_collection(&mut self) {
        self.last_audit_failure = self.last_audit_failure.max(self.failure_behind.take());
    }

    pub(super) fn last_failure(&self) -> Option<u64> {
        self.last_audit_failure
    }

    /// The newest failure, also one behind the newest collection.
    pub(super) fn newest_failure(&self) -> Option<u64> {
        self.last_audit_failure.max(self.failure_behind)
    }

    /// An audit failed at consumption position `at`.
    pub(super) fn note_failure(&mut self, at: u64) {
        self.last_audit_failure = Some(at);
    }

    pub(super) fn h3_voided_below(&self) -> u64 {
        self.h3_voided_below
    }

    /// Void H0 positions below `below` and return the watermark.
    pub(super) fn forgive_h3_below(&mut self, below: u64) -> u64 {
        self.h3_voided_below = self.h3_voided_below.max(below);
        self.h3_voided_below
    }

    pub(super) fn closure_generation(&self) -> u64 {
        self.closure_generation
    }

    /// Advance the closure generation; false for one already superseded.
    pub(super) fn advance_closure(&mut self, generation: u64) -> bool {
        if generation < self.closure_generation {
            return false;
        }
        self.closure_generation = generation;
        true
    }

    pub(super) fn new() -> Self {
        Self {
            last_audit_failure: None,
            failure_behind: None,
            h3_voided_below: 0,
            last_fault: None,
            closure_generation: 0,
        }
    }
}
