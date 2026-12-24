//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach.rs
//! What the producer detaches did, and which attach units that refuses from
//! now on.

use super::*;

owned_state! {
    pub(super) struct Teardown {
        /// Background link cleanup, started before any link exists. `None`
        /// once the detach at the end took it.
        worker: Option<CleanupWorker>,
        /// The detach at the end. An interrupted or failed one can never
        /// infer success from an empty list of links.
        job: OwnedProducerDetach,
        /// Refuses for good after an attempt that consumed records (see
        /// [`NativeCompletionMint`]).
        mint: NativeCompletionMint,
        detach_failures: Vec<String>,
        /// Attach units whose detach failed (ruling JK-22a): only these refuse
        /// future attachment, through [`attachment_admission_for`]. Unrelated
        /// targets keep admitting; a [`DetachQuarantine::Global`] entry refuses
        /// everything, as before.
        detach_quarantine: BTreeSet<DetachQuarantine>,
        /// The first recorded detach reason per quarantined unit, for the
        /// refusal the unit carries.
        quarantine_reasons: BTreeMap<DetachQuarantine, String>,
        /// Slots that should have left but keep their hooks, because nothing
        /// may come back in, each with the reason. They are watched, perhaps
        /// for longer than wanted, so they are no attach failure.
        kept_hooks: BTreeMap<u32, String>,
        /// Every producer detach succeeded without retained ownership uncertainty.
        /// This permits the existing best-effort terminal poll, not callback
        /// settlement or exact root retirement.
        producers_detached: bool,
        /// Wall time the producer detach took, in whole milliseconds; zero
        /// until `detach_producers` runs.
        detach_wall_ms: u64,
    }
}

impl Teardown {
    pub(super) fn new(worker: CleanupWorker) -> Self {
        Self {
            worker: Some(worker),
            job: OwnedProducerDetach::NotStarted,
            mint: NativeCompletionMint::default(),
            detach_failures: Vec::new(),
            detach_quarantine: BTreeSet::new(),
            quarantine_reasons: BTreeMap::new(),
            kept_hooks: BTreeMap::new(),
            producers_detached: false,
            detach_wall_ms: 0,
        }
    }

    pub(super) fn worker(&self) -> Option<&CleanupWorker> {
        self.worker.as_ref()
    }

    /// The end of the session takes the worker, once.
    pub(super) fn take_worker(&mut self) -> Option<CleanupWorker> {
        self.worker.take()
    }

    pub(super) fn job(&self) -> &OwnedProducerDetach {
        &self.job
    }

    /// Nothing comes in any more: the detach at the end has begun, or one
    /// that names no slot failed.
    pub(super) fn stops_mutation(&self) -> bool {
        self.job.started()
            || self.producers_detached
            || is_quarantine_stopped(&self.detach_quarantine)
    }

    /// `false` when the detach at the end was begun before. It counts as
    /// unproven until [`Self::submitted`], so a transfer that fails in between
    /// neither opens the session again nor passes for an empty success.
    pub(super) fn begin(&mut self) -> Result<bool> {
        match self.job {
            OwnedProducerDetach::Pending { .. } | OwnedProducerDetach::Complete => Ok(false),
            OwnedProducerDetach::Unproved => bail!("producer detach ownership remains unproven"),
            OwnedProducerDetach::NotStarted => {
                self.job = OwnedProducerDetach::Unproved;
                Ok(true)
            }
        }
    }

    /// The worker has every link and works on them.
    pub(super) fn submitted(
        &mut self,
        worker: CleanupWorker,
        started: std::time::Instant,
        had_work: bool,
    ) {
        self.job = OwnedProducerDetach::Pending {
            worker,
            started,
            had_work,
            progress: cleanup_worker::DetachPollPrinter::new(),
        };
    }

    pub(super) fn admit_mint(&self) -> Result<()> {
        self.mint.admit()
    }

    /// A mint failed after it had consumed records.
    pub(super) fn spoil_mint(&mut self) {
        self.mint.record_destructive_failure();
    }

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

    /// A slot keeps its hooks although it should have left. Asked again, the
    /// first reason stands.
    pub(super) fn keep_hooks(&mut self, slot: u32, why: &anyhow::Error) {
        let reason = format!("slot {slot} keeps its hooks and may still count: {why:#}");
        self.quarantine_units(vec![DetachQuarantine::Slot(slot)], &reason);
        self.kept_hooks.entry(slot).or_insert(reason);
    }

    pub(super) fn kept_hooks(&self) -> &BTreeMap<u32, String> {
        &self.kept_hooks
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
        second_signal: impl Fn() -> bool,
        out: &mut dyn std::io::Write,
    ) -> Result<()> {
        self.job.drive(
            &mut self.detach_failures,
            &mut self.producers_detached,
            &mut self.detach_wall_ms,
            second_signal,
            out,
        )
    }

    /// Reap the owned detach job into this record without consuming it.
    pub(super) fn poll(&mut self, out: &mut dyn std::io::Write) -> Result<ProducerDetachProgress> {
        self.job.poll(
            &mut self.detach_failures,
            &mut self.producers_detached,
            &mut self.detach_wall_ms,
            out,
        )
    }
}
