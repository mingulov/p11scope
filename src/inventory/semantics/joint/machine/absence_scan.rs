//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Where the Idle absence scan stands and when it must run again.

use super::*;

owned_state! {
    #[derive(Default)]
    pub(super) struct AbsenceScan {
        // Index-only idle selection; no copied image/candidate table. Every
        // inspected pair/query spends an action before collection can begin.
        binding: usize,
        after: Option<PinnedObjectId>,
        entry: usize,
        /// Whether the Idle absence scan completed within this Idle episode.
        /// Set when the scan exhausts its bindings; cleared whenever a poll
        /// advances a non-Idle phase, on re-arm, when pre-advance staging
        /// or discovery acts (conservative: new inputs may need a scan),
        /// and when the admission revision or required-target count moves
        /// between Idle polls (a direct binder can admit without staging
        /// EVENTS or entering a non-Idle phase). While set, Idle skips the
        /// scan and runs the void every poll, instead of re-scanning
        /// already-dispatched bindings/targets/entries every cycle (each
        /// re-scan costs polls but dispatches nothing new). Never authority.
        done: bool,
        /// Sampled absence-scan inputs from the last Idle poll: the
        /// coordinator's admission revision plus the lane's required-target
        /// count. Compared at every Idle poll; any move invalidates the
        /// completed flag and restarts a partial scan from scratch, so a
        /// caller admitted between polls is examined before collection.
        /// Never authority.
        revision: u64,
        required: usize,
        /// Skip the absence scan on the next Idle visit only: a sliced
        /// recovery that just completed continues its pre-void visit
        /// (void check, then collection on the honest remainder)
        /// instead of restarting the scan. Taken at Idle entry.
        skip_once: bool,
    }
}

impl AbsenceScan {
    /// New inputs may have arrived: the next Idle visit scans again.
    pub(super) fn reopen(&mut self) {
        self.done = false;
    }

    /// Compare this Idle poll's inputs with the last one's. A move
    /// restarts the scan from scratch and is reported.
    pub(super) fn observe_inputs(&mut self, revision: u64, required: usize) -> bool {
        let moved = revision != self.revision || required != self.required;
        if moved {
            self.done = false;
            self.rewind();
        }
        self.revision = revision;
        self.required = required;
        moved
    }

    pub(super) fn skip_next_visit(&mut self) {
        self.skip_once = true;
    }

    pub(super) fn take_skip(&mut self) -> bool {
        std::mem::take(&mut self.skip_once)
    }

    pub(super) fn is_done(&self) -> bool {
        self.done
    }

    pub(super) fn binding_index(&self) -> usize {
        self.binding
    }

    /// The target of the current binding the scan last finished with.
    pub(super) fn after(&self) -> Option<PinnedObjectId> {
        self.after
    }

    /// The position in the retained table for the current target.
    pub(super) fn entry_index(&self) -> usize {
        self.entry
    }

    /// The current binding has no further target.
    pub(super) fn next_binding(&mut self) {
        self.binding += 1;
        self.after = None;
        self.entry = 0;
    }

    /// This binding's `object` needs nothing more.
    pub(super) fn target_done(&mut self, object: PinnedObjectId) {
        self.after = Some(object);
        self.entry = 0;
    }

    /// The retained entry at the current position is not this subject.
    pub(super) fn next_entry(&mut self) {
        self.entry += 1;
    }

    /// The scan ran out of bindings: it is complete for this Idle episode,
    /// and the cursors start over for the next one.
    pub(super) fn complete(&mut self) {
        self.done = true;
        self.rewind();
    }

    fn rewind(&mut self) {
        self.binding = 0;
        self.after = None;
        self.entry = 0;
    }

    /// Whether the scan completed, its sampled admission revision and
    /// required-target count, and its resume cursors.
    #[cfg(test)]
    pub(super) fn episode_for_test(
        &self,
    ) -> (bool, u64, usize, usize, Option<PinnedObjectId>, usize) {
        (
            self.done,
            self.revision,
            self.required,
            self.binding,
            self.after,
            self.entry,
        )
    }
}
