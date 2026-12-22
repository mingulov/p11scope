//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

pub(super) use self::conservative::*;
pub(crate) use self::engine_session::*;
pub(super) use self::loader_contexts::*;
pub(super) use self::retire_queue::*;

mod conservative;
mod coverage_windows;
mod engine_session;
mod exit_rescans;
mod loader_contexts;
mod retire_queue;

pub(super) struct RetireState {
    pub(super) pending_global_retirement: Option<RetirementTicket>,
    /// Retired slots the last revival refresh observed physically
    /// detached. A slot clears for revival only when observed detached
    /// on two consecutive refreshes, so reuse is always decided after
    /// the tick that observed completion (the drain barrier).
    pub(super) revival_observed_detached: BTreeSet<u32>,
    /// Detached slots whose counts the session proved final (entered
    /// equals returned, no START row). Stable while detached: entries
    /// leave when their slot does (revived or withdrawn).
    pub(super) revival_finalized: BTreeSet<u32>,
    /// Withheld endpoints the post-attach excision could not safely
    /// reclaim (view-collapse fix8 F1): `AttachKey` to the retired
    /// position that retries it in place. Withholding needs clean
    /// partial-link detach and same-key revival reuses the identical
    /// cookie for the identical endpoint, so the clearance is sound
    /// without the two-tick detached/finalized proof. Entries leave
    /// when their key does (revived, withdrawn, or superseded);
    /// bounded by the retired set, refreshed every apply.
    pub(super) withheld_revivable: BTreeMap<plan::AttachKey, usize>,
    pub(super) global_retirement_frame_owed: bool,
    pub(super) pending_rejected_keys: BTreeSet<ObjectKey>,
    /// Staged maps keys a same-file generation rotation superseded (the
    /// staged object's pin re-proved in place under the same id) in a
    /// candidate that may never commit. The rotated object can still
    /// attach; a hold on it ends refused only while its provider has no
    /// live probe, because the attach cannot be relied on within the
    /// hold's 1 s bound under churn. Harvested at the bind head from
    /// every candidate, restored around trial builds like the rejected
    /// set, and monotonic: a superseded generation never un-supersedes.
    /// One key per rotated file, the same order as the rejected set.
    pub(super) pending_superseded_keys: BTreeSet<ObjectKey>,
    pub(super) pending_retirements: BTreeSet<ProcessViewId>,
    pub(super) retirement_intents: PendingViewRetirements,
    pub(super) ready_expected_removals: BTreeSet<ProcessViewId>,
    pub(super) ended_pid_retirement: Option<PendingEndedPidRetirement>,
    /// Recently ended loader origins for late-record binding (R-1):
    /// recorded only in `Scope::Pid`, on ExpectedRemoval, as the
    /// view's pid, admission time and pin (bounded FIFO). A loader
    /// record with no retained view counts exit-only only when it
    /// matches one by pid and `hook_ts_ns >= admitted_ns` with the
    /// pin still proving exit. That test rejects stale records from
    /// an older process; safety against a later process reusing the
    /// pid comes from the hooks being bound to the process in Pid
    /// scope (kernel pid filter or per-task links). Other scopes
    /// record nothing: K0 refuses them by name, so no consumer reads
    /// the count there.
    pub(super) ended_loader_origins: VecDeque<EndedLoaderOrigin>,
    /// Mid-capture counting-coverage retirements (see
    /// `coverage_retire`): per-module lossy windows, open until the
    /// module re-attaches or the capture ends, projected onto the
    /// affected records as `coverage_retired` unobserved windows at
    /// every `capture_facts` read; plus the proof-backed zero-mapper
    /// retires parked until a mapper returns. Bounded per module.
    pub(super) coverage_retire: crate::discovery::coverage_retire::CoverageRetireLedger,
    /// Views whose ExpectedRemoval retirement the original-process pin
    /// proved (the process exited), still awaiting their conservative
    /// replay. Only these can back a zero-mapper retire; an id leaves
    /// when its replay settles or the id is reallocated.
    pub(super) exit_proven_views: BTreeSet<ProcessViewId>,
    /// Views a test declares to be in their final exit; the live answer
    /// needs a real dying thread group.
    #[cfg(test)]
    pub(super) final_exit_views_for_test: BTreeSet<ProcessViewId>,
    /// Caller line seen by the latest `queue_retirement_within` call.
    #[cfg(test)]
    pub(super) last_retirement_caller_line_for_test: Option<u32>,
    /// Unkeyed names examined by the latest `names_view_bounded` call (names test).
    #[cfg(test)]
    pub(super) names_inspected: Cell<usize>,
}
