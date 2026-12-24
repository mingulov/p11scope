//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Diagnostic and continuity counts.

use super::*;

owned_state! {
    pub(super) struct Tallies {
        continuity_cuts: u64,
        /// Diagnostic-only birth-funnel formation: sighting receipts minted
        /// carrying a birth, and New/AdmittedFirst births withheld by the
        /// one-observation re-offer cooldown despite a present cut.
        /// Saturating; instrumentation only, never authority.
        birth_offers_formed: u64,
        birth_cooled_withheld: u64,
        /// Retained takes that succeeded across same-instance drift (the
        /// receipt was stale but current truth still names its
        /// instance): diagnostic only, counted under shared borrows.
        take_drift_tolerated: AtomicU64,
        /// Scans and checks of a process that ran past their time slice.
        late_reads: AtomicU64,
    }
}

impl Tallies {
    pub(super) fn new() -> Self {
        Self {
            continuity_cuts: 0,
            birth_offers_formed: 0,
            birth_cooled_withheld: 0,
            take_drift_tolerated: AtomicU64::new(0),
            late_reads: AtomicU64::new(0),
        }
    }

    pub(super) fn continuity_cuts(&self) -> u64 {
        self.continuity_cuts
    }

    /// One physical continuity cut. `raise` runs only while the count has
    /// room, and the cut is counted only when it succeeds. `None` means one
    /// of the two did not hold.
    pub(super) fn cut<T, E>(&mut self, raise: impl FnOnce() -> Result<T, E>) -> Option<T> {
        let cuts = self.continuity_cuts.checked_add(1)?;
        let raised = raise().ok()?;
        self.continuity_cuts = cuts;
        Some(raised)
    }

    pub(super) fn note_birth_formed(&mut self) {
        self.birth_offers_formed = self.birth_offers_formed.saturating_add(1);
    }

    pub(super) fn note_birth_cooled(&mut self) {
        self.birth_cooled_withheld = self.birth_cooled_withheld.saturating_add(1);
    }

    pub(super) fn birth_offer_counts(&self) -> (u64, u64) {
        (self.birth_offers_formed, self.birth_cooled_withheld)
    }

    pub(super) fn note_late_read(&self, late: bool) {
        self.late_reads
            .fetch_add(u64::from(late), Ordering::Relaxed);
    }

    pub(super) fn late_reads(&self) -> u64 {
        self.late_reads.load(Ordering::Relaxed)
    }

    pub(super) fn note_take_drift_tolerated(&self) {
        self.take_drift_tolerated.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn take_drift_tolerated(&self) -> u64 {
        self.take_drift_tolerated.load(Ordering::Relaxed)
    }
}
