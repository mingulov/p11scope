//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Whether coverage is failed: permanently, or for this tick's batch.

use super::*;

owned_state! {
    pub(super) struct CoverageState {
        image_failed: bool,
        /// First-cause record for the permanent coverage latch, set once
        /// by `fail_coverage` alongside `image_failed`. Naming only;
        /// routing never reads it.
        coverage_cause: Option<CoverageFailureCause>,
        /// A scoped quantum failure failed this tick's batch: every call in it
        /// routes CoverageFault exactly as under `image_failed`, but the flag
        /// clears when the batch ends, so the next tick audits normally. Set
        /// only by `fail_quantum_coverage`, only for a collected delivery
        /// whose audit proves a bounded loss.
        batch_failed: bool,
        /// Tests-only batch-shed pose: while set, every tick's batch
        /// routes shed with the real CoverageFault label and counting,
        /// approximating (not reproducing) a scoped quantum failure: it
        /// skips the coverage invalidation and job clearing the natural
        /// shed performs, so posed records match the natural shed's
        /// labels and counts but not its full side effects. The shed
        /// cell forces its q1 shed deterministically with this.
        /// Memory-only flag, no budget impact.
        #[cfg(test)]
        fail_batches_for_test: bool,
    }
}

impl CoverageState {
    pub(super) fn new() -> Self {
        Self {
            image_failed: false,
            coverage_cause: None,
            batch_failed: false,
            #[cfg(test)]
            fail_batches_for_test: false,
        }
    }

    /// Latch permanent failure with its first cause. False when already
    /// latched.
    pub(super) fn latch(&mut self, trigger: CoverageFailureTrigger) -> bool {
        if self.image_failed {
            return false;
        }
        self.image_failed = true;
        self.coverage_cause = Some(CoverageFailureCause {
            trigger,
            at_ns: now_ns(),
        });
        true
    }

    pub(super) fn failed(&self) -> bool {
        self.image_failed
    }

    pub(super) fn cause(&self) -> Option<CoverageFailureCause> {
        self.coverage_cause.clone()
    }

    pub(super) fn fail_batch(&mut self) {
        self.batch_failed = true;
    }

    pub(super) fn end_batch(&mut self) {
        self.batch_failed = false;
    }

    /// Whether this tick's batch routes shed: the production
    /// scoped-quantum flag, or the posed test seam (which, unlike
    /// the flag, stays set until the test clears it).
    pub(super) fn batch_shed(&self) -> bool {
        if self.batch_failed {
            return true;
        }
        #[cfg(test)]
        if self.fail_batches_for_test {
            return true;
        }
        false
    }

    /// Tests-only batch-shed pose (see the field): while set, the
    /// router sheds every tick's batch with real labels/counting.
    #[cfg(test)]
    pub(super) fn pose_fail_batches(&mut self, on: bool) {
        self.fail_batches_for_test = on;
    }
}
