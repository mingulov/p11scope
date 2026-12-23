//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Whether the machine stands stopped, on which refusal, and what is
//! known about that stop.

use super::*;

#[derive(Default)]
pub(super) enum RunState {
    #[default]
    Runnable,
    // Blocks callbacks; it grants no disposal or replay permission. The
    // original phase and the coordinator's completion context remain owned.
    DispositionRequired(SemanticRefusal),
}

owned_state! {
    #[derive(Default)]
    pub(super) struct Latch {
        state: RunState,
        /// Whether the standing latch came from stepping the retained
        /// phase through an advance wrapper (finish or running). Only then
        /// does the phase name the refusal for the terminal fold's overload
        /// cause: early and structural latches (discovery reads, finish
        /// gates, missing phases) leave the predating phase behind, which
        /// must never type the refusal. Set only at the two advance
        /// wrappers; every other latch fires where no latch stands, so it
        /// inherits the clear value from init or the re-arm (the only
        /// unlatch). PendingQ resolve/merge latches step their phase too,
        /// but PendingQ never arms an overload cause, so they leave this
        /// clear; any future PendingQ cause must set it there.
        latched_at_step: bool,
        /// Set when the running service latched an audit-step refusal (at
        /// Auditing, or at Audited with its retained frame) the exit
        /// abandon can dispose in full; cleared by the re-arm. Every other
        /// latch leaves it false.
        rearm_eligible: bool,
        /// Retryable `ProviderStorage` refusals seen inside this Finish. Never
        /// reset: retryable refusals occur only in the Finish tail, so the cap
        /// bounds the tail. The 100th latches the disposition.
        finish_storage_retries: u16,
        /// Staging diagnosis. Set only on the cold refusal path; a
        /// refused machine retains Staging, so no later success can make
        /// it stale. Read by tests only.
        #[cfg_attr(not(test), allow(dead_code))]
        staging_detail: Option<StagingDetail>,
        /// The audit step's internal preflight refusal code, if the
        /// latched refusal came from the audit itself refusing before it
        /// ran (`Resource`, `H3Undisposed`, ...). Retained for the
        /// verbose-only diagnostic line, so a soak can tell a full pool
        /// from an undisposed slot; never a captured field and never in
        /// the default output. Set only on the audit-refused path; a
        /// later audit success or re-arm clears it, so no later stop can
        /// show a stale code.
        audit_refusal: Option<&'static str>,
        /// Which audit conjunct disagreed with a mark when the latched
        /// refusal is the subject check (`DispositionMismatch`): the
        /// first failing check's frozen label (`ledger`, `claim`,
        /// `origin_frontier`, ...), re-read at the refused quantum's
        /// frontier. `None` for every other code. Cleared with
        /// `audit_refusal`; diagnostic only, never in reports.
        audit_refusal_detail: Option<&'static str>,
    }
}

impl Latch {
    /// The refusal the machine stands stopped on, if it is stopped.
    pub(super) fn reason(&self) -> Option<SemanticRefusal> {
        match self.state {
            RunState::Runnable => None,
            RunState::DispositionRequired(reason) => Some(reason),
        }
    }

    pub(super) fn is_latched(&self) -> bool {
        self.reason().is_some()
    }

    /// Stop on a refusal met outside a phase step, at its own site.
    pub(super) fn refuse(&mut self, reason: SemanticRefusal) {
        self.state = RunState::DispositionRequired(reason);
    }

    /// Stop on a refusal from stepping the retained phase through an
    /// advance wrapper: the phase then names the refusal.
    pub(super) fn refuse_step(&mut self, reason: SemanticRefusal) {
        self.refuse(reason);
        self.latched_at_step = true;
    }

    /// Keep the first Finish refusal. A state already latched at its site
    /// keeps its reason; a retryable `ProviderStorage` refusal counts
    /// toward the per-Finish bound instead of latching at once.
    pub(super) fn refuse_finish(&mut self, reason: SemanticRefusal) {
        if self.is_latched() {
            return;
        }
        if reason == SemanticRefusal::ProviderStorage {
            self.finish_storage_retries = self.finish_storage_retries.saturating_add(1);
            if self.finish_storage_retries < JOINT_FINISH_STORAGE_RETRIES {
                return;
            }
        }
        self.refuse(reason);
    }

    pub(super) fn latched_at_step(&self) -> bool {
        self.latched_at_step
    }

    /// The running service says whether the stop it just latched has a
    /// shape a re-arm may dispose.
    pub(super) fn set_rearm_eligible(&mut self, eligible: bool) {
        self.rearm_eligible = eligible;
    }

    pub(super) fn rearm_eligible(&self) -> bool {
        self.rearm_eligible
    }

    /// A re-arm attempt passed its gates: the eligibility is used up,
    /// whether or not the attempt completes.
    pub(super) fn spend_rearm_eligibility(&mut self) {
        self.rearm_eligible = false;
    }

    /// A completed re-arm lifts the stop.
    pub(super) fn release_for_rearm(&mut self) {
        self.state = RunState::Runnable;
        self.latched_at_step = false;
    }

    pub(super) fn note_staging_refusal(&mut self, detail: StagingDetail) {
        self.staging_detail = Some(detail);
    }

    pub(super) fn staging_detail(&self) -> Option<StagingDetail> {
        self.staging_detail
    }

    pub(super) fn note_audit_refusal(&mut self, code: &'static str, detail: Option<&'static str>) {
        self.audit_refusal = Some(code);
        self.audit_refusal_detail = detail;
    }

    pub(super) fn clear_audit_refusal(&mut self) {
        self.audit_refusal = None;
        self.audit_refusal_detail = None;
    }

    pub(super) fn audit_refusal(&self) -> Option<&'static str> {
        self.audit_refusal
    }

    pub(super) fn audit_refusal_detail(&self) -> Option<&'static str> {
        self.audit_refusal_detail
    }
}
