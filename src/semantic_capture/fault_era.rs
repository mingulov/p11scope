//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The fault era the last applied audit left: whether a later health read
//! moved it, and whether only hook misses did.

use super::*;

owned_state! {
    pub(super) struct FaultEra {
        fault: u64,
        sticky: u64,
        /// Hook recursion-miss total and miss-caused fault raises at the last
        /// audit (counts only): a raise count that moved marks the fault move
        /// as a hook-miss era for the router's instance carry.
        hook_misses: u64,
        miss_raises: u64,
    }
}

impl FaultEra {
    pub(super) fn new() -> Self {
        Self {
            fault: 0,
            sticky: 0,
            hook_misses: 0,
            miss_raises: 0,
        }
    }

    pub(super) fn fault(&self) -> u64 {
        self.fault
    }

    pub(super) fn sticky(&self) -> u64 {
        self.sticky
    }

    /// The hook recursion-miss total at the last audit (counts only).
    pub(super) fn hook_misses(&self) -> u64 {
        self.hook_misses
    }

    /// Take the miss totals read beside one health read; true when the
    /// fault moved for hook misses only.
    pub(super) fn note_miss_totals(&mut self, misses: u64, raises: u64, fault: u64) -> bool {
        self.hook_misses = misses;
        let only_misses = self.only_missed(raises, fault);
        self.miss_raises = raises;
        only_misses
    }

    /// Whether the fault moved since the last audit for hook misses only.
    pub(super) fn only_missed(&self, raises: u64, fault: u64) -> bool {
        moved_only_by_miss_raises(self.miss_raises, raises, self.fault, fault)
    }

    /// Accept one health read's era, reporting whether it moved.
    pub(super) fn advance(&mut self, fault: u64, sticky: u64) -> bool {
        if fault == self.fault && sticky == self.sticky {
            return false;
        }
        self.fault = fault;
        self.sticky = sticky;
        true
    }

    /// Whether a complete stepped read is the unchanged steady state.
    pub(super) fn steady(&self, fault: u64, sticky: u64, raises: u64) -> bool {
        fault == self.fault && sticky == 0 && self.sticky == 0 && raises == self.miss_raises
    }

    /// Pose the H0 fault era directly (see
    /// [`SemanticCapture::pose_fault_for_test`]).
    #[cfg(test)]
    pub(super) fn pose(&mut self, fault: u64) {
        self.fault = fault;
    }
}
