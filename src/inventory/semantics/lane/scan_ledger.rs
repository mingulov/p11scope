//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Which scan refusals count: the total, the per-reason counts and the
//! admission deferrals a later receipt may settle.

use super::*;

owned_state! {
    #[derive(Default)]
    pub(super) struct ScanLedger {
        scan_refusals: u64,
        /// Per-reason scan refusals behind `scan_refusals`.
        refusal_counts: [u64; 12],
        /// Unsettled admission-deferral refusals behind the totals: a
        /// later minted receipt settles its endpoint's share.
        admission_refusals: AdmissionRefusalLedger,
    }
}

impl ScanLedger {
    /// The refused scans of one H0 report.
    pub(super) fn note_refusals(&mut self, refusals: &[ImageQueryRefusal]) {
        self.scan_refusals = self.scan_refusals.saturating_add(refusals.len() as u64);
        count_scan_refusals(&mut self.refusal_counts, refusals);
    }

    /// Evidence shed past a cap counts as refused, with no reason.
    pub(super) fn note_shed(&mut self, shed: u64) {
        self.scan_refusals = self.scan_refusals.saturating_add(shed);
    }

    pub(super) fn count_refresh(&mut self, pin: &PidPin, slot: u32, report: &TickReport) {
        self.admission_refusals.count_refresh(
            pin,
            slot,
            report,
            &mut self.scan_refusals,
            &mut self.refusal_counts,
        );
    }

    /// The same counting from a substituted refresh's parts.
    #[cfg(test)]
    pub(super) fn count_parts_for_test<'a>(
        &mut self,
        pin: &PidPin,
        slot: u32,
        refusals: &[ImageQueryRefusal],
        minted: impl IntoIterator<Item = (&'a PidPin, u32)>,
    ) {
        self.admission_refusals.count_parts(
            pin,
            slot,
            refusals,
            minted,
            &mut self.scan_refusals,
            &mut self.refusal_counts,
        );
    }

    pub(super) fn forget_retired(
        &mut self,
        bindings: &[SemanticCallerBinding],
        report: &TickReport,
    ) {
        forget_retired_admission_refusals(&mut self.admission_refusals, bindings, report);
    }

    pub(super) fn refusals(&self) -> u64 {
        self.scan_refusals
    }

    pub(super) fn counts(&self) -> [u64; 12] {
        self.refusal_counts
    }

    pub(super) fn overflow_refusals(&self) -> u64 {
        self.admission_refusals.overflow_refusals()
    }
}
