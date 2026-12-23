//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach.rs
//! What the producer detaches did, and which attach units that refuses from
//! now on.

use super::*;

owned_state! {
    #[derive(Default)]
    pub(super) struct DetachRecord {
        detach_failures: Vec<String>,
        /// Attach units whose detach failed (ruling JK-22a): only these refuse
        /// future attachment, through [`attachment_admission_for`]. Unrelated
        /// targets keep admitting; a [`DetachQuarantine::Global`] entry refuses
        /// everything, as before.
        detach_quarantine: BTreeSet<DetachQuarantine>,
        /// The first recorded detach reason per quarantined unit, for the
        /// refusal the unit carries.
        quarantine_reasons: BTreeMap<DetachQuarantine, String>,
        /// Every producer detach succeeded without retained ownership uncertainty.
        /// This permits the existing best-effort terminal poll, not callback
        /// settlement or exact root retirement.
        producers_detached: bool,
        /// Wall time the producer detach took, in whole milliseconds; zero
        /// until `detach_producers` runs.
        detach_wall_ms: u64,
    }
}

impl DetachRecord {
    pub(super) fn failures(&self) -> &[String] {
        &self.detach_failures
    }

    pub(super) fn quarantine(&self) -> &BTreeSet<DetachQuarantine> {
        &self.detach_quarantine
    }

    pub(super) fn reasons(&self) -> &BTreeMap<DetachQuarantine, String> {
        &self.quarantine_reasons
    }

    pub(super) fn producers_detached(&self) -> bool {
        self.producers_detached
    }

    pub(super) fn wall_ms(&self) -> u64 {
        self.detach_wall_ms
    }

    /// Quarantines attach units under one detach reason: the first reason
    /// per unit wins.
    pub(super) fn quarantine_units(&mut self, keys: Vec<DetachQuarantine>, reason: &str) {
        quarantine_units_into(
            &mut self.detach_quarantine,
            &mut self.quarantine_reasons,
            keys,
            reason,
        );
    }

    /// Records one detach failure's message and quarantines its attach
    /// units under it.
    pub(super) fn record(&mut self, keys: Vec<DetachQuarantine>, message: String) {
        record_detach_quarantine(
            &mut self.detach_quarantine,
            &mut self.quarantine_reasons,
            &mut self.detach_failures,
            keys,
            message,
        );
    }

    /// Drive the owned detach job into this record.
    pub(super) fn drive(
        &mut self,
        job: &mut OwnedProducerDetach,
        second_signal: impl Fn() -> bool,
        out: &mut dyn std::io::Write,
    ) -> Result<()> {
        job.drive(
            &mut self.detach_failures,
            &mut self.producers_detached,
            &mut self.detach_wall_ms,
            second_signal,
            out,
        )
    }

    /// Reap the owned detach job into this record without consuming it.
    pub(super) fn poll(
        &mut self,
        job: &mut OwnedProducerDetach,
        out: &mut dyn std::io::Write,
    ) -> Result<ProducerDetachProgress> {
        job.poll(
            &mut self.detach_failures,
            &mut self.producers_detached,
            &mut self.detach_wall_ms,
            out,
        )
    }
}
