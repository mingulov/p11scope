//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/semantics/joint/machine.rs

use super::*;

/// Which Staging sub-exit refused, retained for diagnosis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StagingDetail {
    /// The per-admission staging step refused with its exact typed
    /// refusal, at this stage cursor. The terminal cause reads the
    /// refusal, never the phase alone.
    StageNext {
        reason: crate::semantics_objects::journal::joint_driver::RawQuantumRefusal,
        stage: usize,
    },
    /// The batch completion check found this cursor state.
    Finish {
        claim: usize,
        stage: usize,
        len: usize,
        domain: bool,
    },
}

impl std::fmt::Display for StagingDetail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StageNext { reason, stage } => {
                write!(f, "stage_next:{}@{stage}", reason.code())
            }
            Self::Finish {
                claim,
                stage,
                len,
                domain,
            } => write!(
                f,
                "finish:claim={claim},stage={stage},len={len},domain={domain}"
            ),
        }
    }
}

/// Which overload producer the terminal Joint latch came from: the typed
/// cause the exit hold reads to decide the terminal fold. Exactly the
/// latch shapes the running re-arm admits as transient, plus the two
/// watchdog trips (whose shape-gate exclusion is timing, never nature):
/// a staging or admission refusal, a re-arm-admittable audit-step latch,
/// or a standing no-progress trip. Any other latch (an audit subject-check
/// refusal, a finish-internal refusal, any other phase) maps to `None`:
/// an internal fault, never an overload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JointOverloadCause {
    /// The terminal latch sits at Staging with a retained overload-shaped
    /// `StageNext` refusal (resource exhaustion or transient staging
    /// contention, including `Admission`): a staging or admission
    /// refusal under load. The `Finish` sub-exit and internal
    /// `StageNext` refusals never type.
    Staging,
    /// The terminal latch sits at the audit step in the transient shape
    /// the running re-arm admits (Auditing without an audit subject-check
    /// refusal, or Audited with its frame): mid-run this re-arms past an
    /// abandoned quantum; at the hold only the active finish (or stop)
    /// kept it standing.
    Rearm,
    /// The running audit no-progress watchdog tripped on the terminal latch.
    AuditWatchdog,
    /// The finish no-progress watchdog tripped on the terminal latch.
    FinishWatchdog,
}

/// The recorded Audited no-progress trip: the wall-time bound fired on a
/// wedged finish or a wedged running publication. Commit-free by
/// necessity: the wedged publication stands in front of the commit, so
/// the staged gap cannot commit while the wedge stands; the exit hold
/// reads this flag and names the wedge on stderr instead. Counts only;
/// no identities, paths or payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FinishNoProgressTrip {
    /// Consecutive no-progress Audited polls observed when the bound fired.
    pub(crate) polls: u32,
    /// Wall time stalled without progress when the bound fired.
    pub(crate) stalled: Duration,
}

/// One completed watchdog barrier decision retained in the stalled
/// frame: a barrier-free scan can consume exactly its reserve, which
/// would otherwise starve the park on every retry (a fresh full scan
/// each tick). The next tick reuses the retained decision and hands
/// its reserve to the park instead. The decision invalidates when
/// the frame or the frontier changes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct WatchdogBarrierDecision {
    pub(super) identity: RawQuantumIdentity,
    pub(super) frontier: ConsumptionOrdinal,
    pub(super) barrier: bool,
}
impl WatchdogBarrierDecision {
    pub(super) fn matches(
        &self,
        identity: RawQuantumIdentity,
        frontier: ConsumptionOrdinal,
    ) -> Option<bool> {
        (self.identity == identity && self.frontier == frontier).then_some(self.barrier)
    }
}
