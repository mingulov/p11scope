//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator/semantics/joint.rs

use super::*;

/// Loss-passes per window row (r17): while Births passes refuse
/// offers without installing, a fresh typed row lands every this
/// many passes (plus a flush row when the outage ends), so every
/// unattributed stretch is covered by timestamped KEY-vocabulary
/// rows inside the oracle's ±45 s window — never coalesced repeats
/// alone. 60: half the 120 s a sign may wait.
pub(crate) const LOSS_WINDOW_ROW_EVERY: u32 = 60;

/// One emitted loss-window row: sequence, covered passes, refused
/// offers, and the frozen reason (cause tokens + window ordinal +
/// flow count, never coalesced).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct JointLossWindowRow {
    pub(crate) reason: String,
}

/// Consecutive-pass loss-window tracker (r17): accumulates a Births
/// outage (passes refusing offers with zero installs) and emits a
/// fresh typed row every [`LOSS_WINDOW_ROW_EVERY`] loss-passes plus
/// a flush row when the outage ends (an install or a clean pass).
/// Cause tokens reuse the oracle's loss vocabulary honestly (only
/// causes that actually blocked); windows with none read `untyped`.
#[derive(Debug, Default)]
pub(crate) struct JointLossWindow {
    pub(super) passes: u32,
    pub(super) refused: u64,
    pub(super) predecessor: bool,
    pub(super) capacity: bool,
    tainted: bool,
    fenced: bool,
    unresumable: bool,
    backoff: bool,
    pub(super) other: bool,
    seq: u64,
}

impl JointLossWindow {
    /// Observe one Births pass: `installed` installs, `refused`
    /// refused offers with their reason strings. Returns a row when
    /// the cadence fires or an outage flushes, else `None`.
    /// Stop-time flush: row any pending outage exactly once, then
    /// reset, so a trailing outage is named at stop instead of
    /// dropped with the run. Idempotent: a repeat finds no passes
    /// and rows nothing.
    pub(crate) fn flush(&mut self) -> Option<JointLossWindowRow> {
        let row = self.flush_row();
        self.reset();
        row
    }

    /// Test-only read of the pending outage (passes, refused).
    #[cfg(test)]
    pub(crate) fn pending_for_test(&self) -> (u32, u64) {
        (self.passes, self.refused)
    }

    pub(crate) fn observe(
        &mut self,
        installed: usize,
        refused: usize,
        causes: &[String],
    ) -> Option<JointLossWindowRow> {
        if refused == 0 {
            let row = self.flush_row();
            self.reset();
            return row;
        }
        if installed > 0 {
            let row = self.flush_row();
            self.reset();
            self.accumulate(refused, causes);
            return row;
        }
        self.accumulate(refused, causes);
        if self.passes.is_multiple_of(LOSS_WINDOW_ROW_EVERY) {
            let row = self.flush_row();
            self.reset();
            return row;
        }
        None
    }

    pub(super) fn accumulate(&mut self, refused: usize, causes: &[String]) {
        self.passes = self.passes.saturating_add(1);
        self.refused = self.refused.saturating_add(refused as u64);
        for cause in causes {
            if cause.contains("predecessor") {
                self.predecessor = true;
            } else if is_capacity_cause(cause) {
                self.capacity = true;
            } else if cause.contains("Tainted") {
                self.tainted = true;
            } else if cause.contains("fallback_fenced") {
                self.fenced = true;
            } else if cause.contains("unresumable") {
                self.unresumable = true;
            } else if cause.contains("backoff") {
                self.backoff = true;
            } else {
                self.other = true;
            }
        }
    }

    fn flush_row(&mut self) -> Option<JointLossWindowRow> {
        if self.passes == 0 {
            return None;
        }
        let mut tokens = Vec::new();
        if self.predecessor {
            tokens.push("predecessor");
        }
        if self.capacity {
            tokens.push("Capacity");
        }
        if self.tainted {
            tokens.push("Tainted");
        }
        if self.fenced {
            tokens.push("fallback_fenced");
        }
        if self.unresumable {
            tokens.push("unresumable");
        }
        if self.backoff {
            tokens.push("backoff");
        }
        if self.other {
            tokens.push("other");
        }
        if tokens.is_empty() {
            tokens.push("untyped");
        }
        self.seq = self.seq.saturating_add(1);
        Some(JointLossWindowRow {
            reason: format!(
                "joint_window_loss_{} w={} n={}",
                tokens.join("_"),
                self.seq,
                self.refused
            ),
        })
    }

    pub(super) fn reset(&mut self) {
        self.passes = 0;
        self.refused = 0;
        self.predecessor = false;
        self.capacity = false;
        self.tainted = false;
        self.fenced = false;
        self.unresumable = false;
        self.backoff = false;
        self.other = false;
    }
}

#[cfg_attr(not(test), allow(dead_code))] // Staged ports; no Joint lane uses them yet.
impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// One Births-pass epilogue (fix3 B1): every pass that decides
    /// births — the normal tail and each batch-wide Ok exit — sweeps
    /// expired taints, rows a newly stashed held-row blocker, and
    /// observes the pass's installs/refusals into the loss window,
    /// exactly once per pass. Takes disjoint fields (not `&mut self`)
    /// so early exits call it while their batch borrow is live. Err
    /// exits never reach this: the machine retries the undecided
    /// batch, and the deciding pass accounts. The repeat-decision
    /// exit never reaches it either: not a pass (its deciding pass
    /// already observed), so observing would corrupt the window.
    // Eight explicit parameters: the four disjoint pass borrows
    // (ungroupable — the batch borrow forbids `&mut self`) plus the
    // pass outcome. A bundle struct would rename, not reduce them.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn observe_births_pass_outcome(
        registry: &mut CallerRegistry,
        capture: &mut JointCaptureOwner,
        bindings: &SemanticBindingSet,
        window: &mut JointLossWindow,
        domain: NativeDomainId,
        installed: usize,
        refused: usize,
        causes: &[String],
    ) {
        // r17: sweep TTL-expired taints every Births pass (f3's shape:
        // permanent taint + voidless run = eternal final refusals with
        // oracle-invisible coalesced repeats). Each expiry is a fresh
        // typed row (pass-ordinal reason, never coalesced): the fix
        // firing, visible. The sweep spends one 64-unit slice per
        // pass and resumes across passes (fix3 B2).
        let mut sweep_budget = crate::semantics_objects::journal::SCOPED_RECOVERY_SLICE;
        for expired in capture
            .adapter_mut()
            .sweep_expired_taints(&mut sweep_budget)
        {
            let caller = bindings
                .find_by_image(
                    domain,
                    p11scope_ebpf_common::ImageIdentity {
                        task_cookie: expired.image.0,
                        exec_id: expired.image.1,
                    },
                )
                .map(|binding| binding.caller());
            registry.record_gap(RegistryGap {
                caller,
                module: None,
                pid: None,
                subject: crate::inventory_present::JOINT_TAINT_EXPIRED_SUBJECT.into(),
                reason: format!(
                    "{} cause={} pruned={} pass={}",
                    crate::inventory_present::JOINT_TAINT_EXPIRED_REASON,
                    expired.cause.map_or("unknown", |cause| cause.label()),
                    expired.pruned_claims,
                    expired.pass,
                ),
                budget: None,
                units: None,
            });
        }
        // Held-row Capacity blocker, stashed by the fits arm and
        // rowed here (never mid-plan: the plan validates staged
        // lengths): each distinct upgrade-block reason rows once,
        // naming the drain state that holds refused births.
        if let Some(blocker) = registry.take_held_capacity_blocker_if_new() {
            registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT.into(),
                reason: format!("joint_birth_capacity_held blocker={blocker}"),
                budget: None,
                units: None,
            });
        }
        // r17: loss-window row for this pass's refused offers (the
        // outage tracker emits on cadence + flush, so every
        // unattributed stretch lands timestamped typed rows).
        if let Some(row) = window.observe(installed, refused, causes) {
            registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT.into(),
                reason: row.reason,
                budget: None,
                units: None,
            });
        }
    }

    /// Stop-time flush of the pending loss window (fix3 B1): the
    /// settled-aggregate finish calls this after every lane stopped,
    /// so a trailing outage rows exactly once instead of dropping
    /// with the run. Returns whether a row staged; a repeat finds a
    /// drained window and stages nothing.
    pub(crate) fn flush_joint_loss_window_for_final(&mut self) -> bool {
        let Some(row) = self.joint_loss_window.flush() else {
            return false;
        };
        self.registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT.into(),
            reason: row.reason,
            budget: None,
            units: None,
        });
        true
    }

    /// Test-only pose of a pending loss-window outage: the exact
    /// state refused Births passes leave, so early-exit twins drive
    /// the production exit against a pending window without staging
    /// sequential batches on one coordinator.
    #[cfg(test)]
    pub(crate) fn pose_joint_loss_window_for_test(
        &mut self,
        installed: usize,
        refused: usize,
        causes: &[String],
    ) {
        let _ = self.joint_loss_window.observe(installed, refused, causes);
    }

    /// Test-only read of the pending loss-window outage.
    #[cfg(test)]
    pub(crate) fn joint_loss_window_pending_for_test(&self) -> (u32, u64) {
        self.joint_loss_window.pending_for_test()
    }
}
