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

owned_state! {
    pub(in crate::discovery::engine) struct RetireState {
        pending_global_retirement: Option<RetirementTicket>,
        /// Retired slots the last revival refresh observed physically
        /// detached. A slot clears for revival only when observed detached
        /// on two consecutive refreshes, so reuse is always decided after
        /// the tick that observed completion (the drain barrier).
        revival_observed_detached: BTreeSet<u32>,
        /// Detached slots whose counts the session proved final (entered
        /// equals returned, no START row). Stable while detached: entries
        /// leave when their slot does (revived or withdrawn).
        revival_finalized: BTreeSet<u32>,
        /// Withheld endpoints the post-attach excision could not safely
        /// reclaim (view-collapse fix8 F1): `AttachKey` to the retired
        /// position that retries it in place. Withholding needs clean
        /// partial-link detach and same-key revival reuses the identical
        /// cookie for the identical endpoint, so the clearance is sound
        /// without the two-tick detached/finalized proof. Entries leave
        /// when their key does (revived, withdrawn, or superseded);
        /// bounded by the retired set, refreshed every apply.
        withheld_revivable: BTreeMap<plan::AttachKey, usize>,
        global_retirement_frame_owed: bool,
        pending_rejected_keys: BTreeSet<ObjectKey>,
        /// Staged maps keys a same-file generation rotation superseded (the
        /// staged object's pin re-proved in place under the same id) in a
        /// candidate that may never commit. The rotated object can still
        /// attach; a hold on it ends refused only while its provider has no
        /// live probe, because the attach cannot be relied on within the
        /// hold's 1 s bound under churn. Harvested at the bind head from
        /// every candidate, restored around trial builds like the rejected
        /// set, and monotonic: a superseded generation never un-supersedes.
        /// One key per rotated file, the same order as the rejected set.
        pending_superseded_keys: BTreeSet<ObjectKey>,
        pending_retirements: BTreeSet<ProcessViewId>,
        retirement_intents: PendingViewRetirements,
        ready_expected_removals: BTreeSet<ProcessViewId>,
        ended_pid_retirement: Option<PendingEndedPidRetirement>,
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
        ended_loader_origins: VecDeque<EndedLoaderOrigin>,
        /// Mid-capture counting-coverage retirements (see
        /// `coverage_retire`): per-module lossy windows, open until the
        /// module re-attaches or the capture ends, projected onto the
        /// affected records as `coverage_retired` unobserved windows at
        /// every `capture_facts` read; plus the proof-backed zero-mapper
        /// retires parked until a mapper returns. Bounded per module.
        coverage_retire: crate::discovery::coverage_retire::CoverageRetireLedger,
        /// Views whose ExpectedRemoval retirement the original-process pin
        /// proved (the process exited), still awaiting their conservative
        /// replay. Only these can back a zero-mapper retire; an id leaves
        /// when its replay settles or the id is reallocated.
        exit_proven_views: BTreeSet<ProcessViewId>,
        /// Retained views once reported stale while their pin could not
        /// confirm it. Each keeps its hooks until a later pass answers. A view
        /// number is used again, so the admission is kept with it.
        doubted_views: Vec<(ProcessViewId, ViewAdmission)>,
        /// Such a report was never answered, or its view was lost.
        doubt_stands: bool,
        /// Views a test declares to be in their final exit; the live answer
        /// needs a real dying thread group.
        #[cfg(test)]
        final_exit_views_for_test: BTreeSet<ProcessViewId>,
        /// Caller line seen by the latest `queue_retirement_within` call.
        #[cfg(test)]
        last_retirement_caller_line_for_test: Option<u32>,
        /// Unkeyed names examined by the latest `names_view_bounded` call (names test).
        #[cfg(test)]
        names_inspected: Cell<usize>,
    }
}

impl RetireState {
    /// Views that must be retired or rescanned, with the strongest cause
    /// seen so far.
    pub(in crate::discovery::engine) fn intents(&self) -> &PendingViewRetirements {
        &self.retirement_intents
    }

    /// The cause `view` must be retired for.
    pub(in crate::discovery::engine) fn intent(
        &self,
        view: ProcessViewId,
    ) -> Option<RetirementCause> {
        self.retirement_intents.get(&view).copied()
    }

    /// `view` must be retired for `cause`, or for a stronger one already
    /// held.
    pub(in crate::discovery::engine) fn intend(
        &mut self,
        view: ProcessViewId,
        cause: RetirementCause,
    ) {
        self.retirement_intents
            .entry(view)
            .and_modify(|held| *held = held.merge(cause))
            .or_insert(cause);
    }

    /// The intent of `view` was carried out or is moot.
    pub(in crate::discovery::engine) fn settle_intent(&mut self, view: ProcessViewId) {
        self.retirement_intents.remove(&view);
        self.ready_expected_removals.remove(&view);
    }

    /// A complete walk already proved that `view` left as expected.
    pub(in crate::discovery::engine) fn removal_proven(
        &self,
        view: ProcessViewId,
        cause: RetirementCause,
    ) -> bool {
        cause == RetirementCause::ExpectedRemoval && self.ready_expected_removals.contains(&view)
    }

    /// No removal is proven and waiting.
    pub(in crate::discovery::engine) fn no_proven_removals(&self) -> bool {
        self.ready_expected_removals.is_empty()
    }

    /// Views whose contexts are gone and whose plan rows wait for the
    /// conservative replay.
    pub(in crate::discovery::engine) fn queued(&self) -> &BTreeSet<ProcessViewId> {
        &self.pending_retirements
    }

    /// The contexts of `views` are gone: the conservative replay drops the
    /// rest.
    pub(in crate::discovery::engine) fn queue_replay(
        &mut self,
        views: impl IntoIterator<Item = ProcessViewId>,
    ) {
        self.pending_retirements.extend(views);
    }

    /// Every effect of the retirement of `view` landed.
    pub(in crate::discovery::engine) fn dequeue(&mut self, view: ProcessViewId) {
        self.pending_retirements.remove(&view);
    }

    /// `view` is intended, queued or proven for removal.
    pub(in crate::discovery::engine) fn involves(&self, view: ProcessViewId) -> bool {
        self.retirement_intents.contains_key(&view)
            || self.pending_retirements.contains(&view)
            || self.ready_expected_removals.contains(&view)
    }

    /// A global native detach has not been observed complete yet.
    pub(in crate::discovery::engine) fn barrier_pending(&self) -> bool {
        self.pending_global_retirement.is_some()
    }

    /// A global native detach started; admission waits for its completion.
    pub(in crate::discovery::engine) fn begin_barrier(&mut self, ticket: RetirementTicket) {
        self.pending_global_retirement = Some(ticket);
    }

    /// The barrier completed and an ordinary frame is still owed.
    pub(in crate::discovery::engine) fn frame_owed(&self) -> bool {
        self.global_retirement_frame_owed
    }

    /// An ordinary frame runs: the owed one is paid.
    pub(in crate::discovery::engine) fn discharge_frame(&mut self) {
        self.global_retirement_frame_owed = false;
    }

    /// File keys a candidate refused, until a rebuild drops them.
    pub(in crate::discovery::engine) fn rejected_keys(&self) -> &BTreeSet<ObjectKey> {
        &self.pending_rejected_keys
    }

    /// A candidate refused these file keys.
    pub(in crate::discovery::engine) fn note_rejected(
        &mut self,
        keys: impl IntoIterator<Item = ObjectKey>,
    ) {
        self.pending_rejected_keys.extend(keys);
    }

    /// A rebuild dropped the refused key.
    pub(in crate::discovery::engine) fn settle_rejected(&mut self, key: &ObjectKey) {
        self.pending_rejected_keys.remove(key);
    }

    /// File keys a newer generation of the same file replaced.
    pub(in crate::discovery::engine) fn superseded_keys(&self) -> &BTreeSet<ObjectKey> {
        &self.pending_superseded_keys
    }

    /// A candidate saw newer generations of these file keys.
    pub(in crate::discovery::engine) fn note_superseded(
        &mut self,
        keys: impl IntoIterator<Item = ObjectKey>,
    ) {
        self.pending_superseded_keys.extend(keys);
    }

    /// A trial candidate is discarded: what it refused or replaced goes
    /// with it.
    pub(in crate::discovery::engine) fn restore_keys(
        &mut self,
        rejected: BTreeSet<ObjectKey>,
        superseded: BTreeSet<ObjectKey>,
    ) {
        self.pending_rejected_keys = rejected;
        self.pending_superseded_keys = superseded;
    }

    /// The ended named process whose static links are still held.
    pub(in crate::discovery::engine) fn ended(&self) -> Option<&PendingEndedPidRetirement> {
        self.ended_pid_retirement.as_ref()
    }

    /// The named process ended; its static links go once the kernel proves
    /// it.
    pub(in crate::discovery::engine) fn begin_ended(&mut self, ended: PendingEndedPidRetirement) {
        self.ended_pid_retirement = Some(ended);
    }

    /// The process of `view` provably exited or left the scope.
    pub(in crate::discovery::engine) fn note_exit_proven(&mut self, view: ProcessViewId) {
        self.exit_proven_views.insert(view);
    }

    /// A stale report of this view was not confirmed. While it is retained, a
    /// later pass asks again; a view that left as expected before the report
    /// came has answered it already.
    pub(in crate::discovery::engine) fn doubt(
        &mut self,
        view: ProcessViewId,
        retained: Option<ViewAdmission>,
    ) {
        if let Some(admission) = retained {
            let known = |(id, held): &(ProcessViewId, ViewAdmission)| {
                *id == view && held.same_allocation(&admission)
            };
            if !self.doubted_views.iter().any(known) {
                self.doubted_views.push((view, admission));
            }
        } else if self.intent(view) != Some(RetirementCause::ExpectedRemoval)
            && !self.exit_proven_views.contains(&view)
        {
            self.doubt_stands = true;
        }
    }

    /// The retirement of this view was accepted, which answers its report.
    pub(in crate::discovery::engine) fn answer_doubt(
        &mut self,
        view: ProcessViewId,
        retained: Option<&ViewAdmission>,
        cause: RetirementCause,
    ) {
        let before = self.doubted_views.len();
        self.doubted_views.retain(|(id, held)| {
            *id != view || retained.is_none_or(|admission| !held.same_allocation(admission))
        });
        self.doubt_stands |=
            self.doubted_views.len() != before && cause == RetirementCause::GenerationLost;
    }

    /// Every unconfirmed report was answered: its view ended as expected, or
    /// `current` says it is the same process still, with its hooks in place.
    pub(in crate::discovery::engine) fn doubts_answered(
        &self,
        current: impl Fn(ProcessViewId, &ViewAdmission) -> bool,
    ) -> bool {
        !self.doubt_stands
            && self
                .doubted_views
                .iter()
                .all(|(view, admission)| current(*view, admission))
    }

    /// The number names a new view: no earlier proof speaks for it.
    pub(in crate::discovery::engine) fn forget_exit_proof(&mut self, view: ProcessViewId) {
        self.exit_proven_views.remove(&view);
    }

    /// When counting coverage of a module ended during the capture.
    pub(in crate::discovery::engine) fn coverage(
        &self,
    ) -> &crate::discovery::coverage_retire::CoverageRetireLedger {
        &self.coverage_retire
    }

    /// The attach left this endpoint partly linked and it was detached
    /// clean: `position` may take it back.
    pub(in crate::discovery::engine) fn note_withheld(
        &mut self,
        key: plan::AttachKey,
        position: usize,
    ) {
        self.withheld_revivable.insert(key, position);
    }

    /// The state of a capture that has not started.
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            pending_global_retirement: None,
            revival_observed_detached: BTreeSet::new(),
            revival_finalized: BTreeSet::new(),
            withheld_revivable: BTreeMap::new(),
            global_retirement_frame_owed: false,
            pending_rejected_keys: BTreeSet::new(),
            pending_superseded_keys: BTreeSet::new(),
            pending_retirements: BTreeSet::new(),
            retirement_intents: PendingViewRetirements::new(),
            ready_expected_removals: BTreeSet::new(),
            ended_pid_retirement: None,
            ended_loader_origins: VecDeque::new(),
            coverage_retire: Default::default(),
            exit_proven_views: BTreeSet::new(),
            doubted_views: Vec::new(),
            doubt_stands: false,
            #[cfg(test)]
            final_exit_views_for_test: BTreeSet::new(),
            #[cfg(test)]
            last_retirement_caller_line_for_test: None,
            #[cfg(test)]
            names_inspected: Cell::new(0),
        }
    }
}
