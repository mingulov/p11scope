//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Bounded cgroup transactions. Candidates schedule work; only borrowed
//! transaction permits can authorize admission. Custody survives publication.

use super::*;
use crate::discovery::engine::sweep_process_maps_with;
use crate::discovery::scan::CollectionWork;
use scopekit_cgroup::walk::{
    CandidateBatch, CandidateQuota, CgroupIncomplete, CgroupWalkBudget, CgroupWalkLimits,
    CgroupWalkState, CollectionControl, CollectionOutcome, CollectionStop, MemberLocator,
    MembershipOutcome, MembershipSamples, next_candidates, sample_members,
};
use scopekit_procfs::maps_read::MapsReadLimits;
use std::fs::File;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

mod catalog;
mod left;
pub(crate) use left::LeftCounts;
mod parts;
mod scoped_collect;
pub(crate) use parts::CgroupParts;
pub(crate) use scoped_collect::collect;
#[cfg(test)]
pub(crate) use scoped_collect::{capped_member_selection, charged_census_over_cap, collect_with};

// Private processing/custody ceilings, not a release qualification envelope.
const PROCESS_PIN_LIMIT: usize = 128;
pub(crate) const DEFAULT_DEEP_SCAN_LIMIT: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ScopedCollectionOutcome {
    Complete,
    Incomplete(ScopedCollectionGap),
    Cancelled(CollectionStop),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ScopedCollectionGap {
    Membership(CgroupIncomplete),
    ProcessUnavailable,
    GenerationChanged,
    ScanIncomplete,
    /// Nothing failed; the pass could not scan every process it met.
    NotAllLookedAt,
    /// Nothing failed; the cgroup has more members than one pass pins.
    PartOfScope,
    /// Nothing failed; members ended or were moved while the pass looked at
    /// them.
    MembersLeft,
    /// A `--max-scan-pids` request above the per-transaction pin limit met
    /// a cgroup with more members than one transaction pins.
    DeepScanLimit,
}
impl ScopedCollectionOutcome {
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::Complete => {
                "sampled cgroup transaction completed; continuous membership remains unproved"
            }
            Self::Cancelled(CollectionStop::OperatorStop) => {
                "cgroup collection cancelled by the operator"
            }
            Self::Cancelled(CollectionStop::Deadline) => "cgroup collection deadline reached",
            Self::Incomplete(ScopedCollectionGap::Membership(CgroupIncomplete::WorkLimit)) => {
                "cgroup collection shared work allowance exhausted"
            }
            Self::Incomplete(ScopedCollectionGap::Membership(_)) => {
                "cgroup membership collection incomplete"
            }
            Self::Incomplete(ScopedCollectionGap::ProcessUnavailable) => {
                "cgroup member generation could not be pinned or read"
            }
            Self::Incomplete(ScopedCollectionGap::GenerationChanged) => {
                "cgroup member generation or image changed during its transaction"
            }
            Self::Incomplete(ScopedCollectionGap::ScanIncomplete) => {
                "cgroup member scan was incomplete"
            }
            Self::Incomplete(ScopedCollectionGap::NotAllLookedAt) => {
                "not every process of the cgroup has been looked at yet"
            }
            Self::Incomplete(ScopedCollectionGap::MembersLeft) => {
                "programs ended or were moved while the pass looked at them"
            }
            Self::Incomplete(ScopedCollectionGap::PartOfScope) => {
                "the cgroup has more members than the 128 one pass takes; the passes take turns"
            }
            Self::Incomplete(ScopedCollectionGap::DeepScanLimit) => {
                "cgroup deep-scan request is above the 128-member transaction limit; \
                 members past it wait for the next transaction"
            }
        }
    }
}
impl ScopedCollectionOutcome {
    /// The pass took a part of the cgroup, and nothing failed in it.
    fn of_a_part(self) -> bool {
        matches!(
            self,
            Self::Incomplete(ScopedCollectionGap::PartOfScope | ScopedCollectionGap::DeepScanLimit)
        )
    }
    /// Nothing failed, also when some members wait for a later pass.
    fn nothing_failed(self) -> bool {
        self.of_a_part()
            || matches!(
                self,
                Self::Complete
                    | Self::Incomplete(
                        ScopedCollectionGap::NotAllLookedAt | ScopedCollectionGap::MembersLeft
                    )
            )
    }
}
impl From<CollectionOutcome> for ScopedCollectionOutcome {
    fn from(outcome: CollectionOutcome) -> Self {
        match outcome {
            CollectionOutcome::Complete => Self::Complete,
            CollectionOutcome::Incomplete(reason) => {
                Self::Incomplete(ScopedCollectionGap::Membership(reason))
            }
            CollectionOutcome::Cancelled(stop) => Self::Cancelled(stop),
        }
    }
}

/// Coordinator-owned job freshness. It detects witnessed EXEC even while a
/// job is outside the coordinator; exhaustion never wraps into old authority.
#[derive(Clone, Default)]
pub(crate) struct CgroupFence(Arc<AtomicU64>);
#[derive(Clone)]
pub(crate) struct CgroupJobFence {
    owner: CgroupFence,
    issued: u64,
}
impl CgroupFence {
    pub(crate) fn issue(&self) -> CgroupJobFence {
        CgroupJobFence {
            owner: self.clone(),
            issued: self.0.load(Ordering::SeqCst),
        }
    }
    pub(crate) fn invalidate(&self) {
        let _ = self
            .0
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |value| {
                value.checked_add(1)
            });
    }
    #[cfg(test)]
    pub(crate) fn exhaust(&self) {
        self.0.store(u64::MAX, Ordering::SeqCst);
    }
}
impl CgroupJobFence {
    fn current(&self) -> bool {
        self.issued != u64::MAX && self.owner.0.load(Ordering::SeqCst) == self.issued
    }
    fn issued_by(&self, owner: &CgroupFence) -> bool {
        Arc::ptr_eq(&self.owner.0, &owner.0)
    }
}

/// One remaining allowance shared by walking, both samples, actual scanner
/// checkpoints and publication. It is never renewed inside a transaction.
#[derive(Clone)]
pub(crate) struct SharedCollectionWork {
    /// The work units this pass may use.
    limit: usize,
    budget: Arc<Mutex<CgroupWalkBudget>>,
    control: CollectionControl,
    fence: CgroupJobFence,
    stopped: Arc<Mutex<Option<CollectionOutcome>>>,
    /// Set where a pass-0 worker returned its collection: the stop state
    /// recorded by then is final, and later work (apply, the end sample,
    /// publication) checks `frozen`, which never stops, instead of the
    /// worker's control. Budgets and the generation fence still apply.
    returned: Arc<AtomicBool>,
    frozen: CollectionControl,
}
impl SharedCollectionWork {
    fn new(limits: CgroupWalkLimits, control: CollectionControl, fence: CgroupJobFence) -> Self {
        Self {
            limit: limits.work_units,
            budget: Arc::new(Mutex::new(CgroupWalkBudget::new(limits))),
            control,
            fence,
            stopped: Arc::new(Mutex::new(None)),
            returned: Arc::new(AtomicBool::new(false)),
            frozen: CollectionControl::new(None),
        }
    }
    fn used(&self) -> usize {
        self.budget.lock().unwrap().used.units
    }
    fn control(&self) -> &CollectionControl {
        if self.returned.load(Ordering::Acquire) {
            &self.frozen
        } else {
            &self.control
        }
    }
    /// Records any stop already visible, then freezes the stop state.
    fn freeze_at_return(&self) {
        let _ = self.stopped();
        self.returned.store(true, Ordering::Release);
    }
    fn note_stop(&self, outcome: CollectionOutcome) {
        let mut stopped = self.stopped.lock().unwrap();
        if stopped.is_none() || matches!(outcome, CollectionOutcome::Cancelled(_)) {
            *stopped = Some(outcome);
        }
    }
    pub(crate) fn charge(&self, units: usize) -> bool {
        if let Err(stop) = self.control().check() {
            self.note_stop(CollectionOutcome::Cancelled(stop));
            return false;
        }
        if !self.fence.current() {
            self.note_stop(CollectionOutcome::Incomplete(
                CgroupIncomplete::ChangedMembership,
            ));
            return false;
        }
        if self.stopped.lock().unwrap().is_some() {
            return false;
        }
        let result = self
            .budget
            .lock()
            .unwrap()
            .charge_work(self.control(), units);
        if let Err(outcome) = result {
            self.note_stop(outcome);
            return false;
        }
        true
    }
    /// Charge work without latching any stop: for post-acceptance
    /// maintenance (the departed-generation prune) whose verdict
    /// inputs are already fixed. A refusal returns false and records
    /// nothing — control cancellation, fence loss and budget
    /// exhaustion stay for the collection's own outcome poll to
    /// report, so a refused maintenance charge can neither downgrade
    /// a complete collection nor rewrite another stop.
    pub(crate) fn try_charge(&self, units: usize) -> bool {
        if self.control().check().is_err() {
            return false;
        }
        if !self.fence.current() {
            return false;
        }
        if self.stopped.lock().unwrap().is_some() {
            return false;
        }
        self.budget
            .lock()
            .unwrap()
            .charge_work(self.control(), units)
            .is_ok()
    }
    /// Units still chargeable under the work allowance (test seam for
    /// the prune-refusal twins: drain to just under the prune cost).
    #[cfg(test)]
    pub(crate) fn remaining_work_for_test(&self) -> usize {
        self.budget.lock().unwrap().remaining_work()
    }
    fn hook(&self) -> CollectionWork {
        let shared = self.clone();
        CollectionWork::new(move |units| {
            shared.charge(usize::try_from(units).unwrap_or(usize::MAX))
        })
    }
    fn sample(
        &self,
        root: &Arc<File>,
        requests: &BTreeMap<u32, MemberLocator>,
    ) -> MembershipSamples {
        sample_members(
            root,
            requests,
            &mut self.budget.lock().unwrap(),
            self.control(),
        )
    }
    fn stopped(&self) -> Option<CollectionOutcome> {
        self.charge(0);
        *self.stopped.lock().unwrap()
    }
}

struct MemberTransaction {
    original: Arc<ProcessView>,
    generation: MemberGeneration,
    /// Where its program was in memory when it was pinned.
    places: Option<[u64; 3]>,
}
/// Pin preparation can read identity, but cannot mint an ID or authorize it.
pub(crate) struct CgroupPreparation<'a> {
    member: &'a MemberTransaction,
    work: &'a SharedCollectionWork,
}
impl CgroupPreparation<'_> {
    pub(crate) fn pid(&self) -> u32 {
        self.member.original.pid()
    }
    pub(crate) fn generation(&self) -> &MemberGeneration {
        &self.member.generation
    }
    pub(crate) fn check(&self) -> bool {
        self.work.charge(4) && original_matches(self.member)
    }
}
/// Non-Clone borrowed authority from one final sampled transaction. Keeping
/// the collection borrowed retains its original process handle and root.
pub(crate) struct CgroupAdmissionPermit<'a> {
    member: &'a MemberTransaction,
    work: &'a SharedCollectionWork,
}
impl CgroupAdmissionPermit<'_> {
    pub(crate) fn pid(&self) -> u32 {
        self.member.original.pid()
    }
    pub(crate) fn generation(&self) -> &MemberGeneration {
        &self.member.generation
    }
    pub(crate) fn check(&self) -> bool {
        self.work.charge(2) && self.member.original.still_the_same()
    }
    /// Poll after the returning source liveness operation. This final guard
    /// performs no identity I/O, so it cannot open another unchecked gap.
    pub(crate) fn finish_check(&self) -> bool {
        self.work.charge(1)
    }
}
fn original_matches(member: &MemberTransaction) -> bool {
    let generation = &member.generation;
    generation.start_time.is_some()
        && generation.exe.is_some()
        && member.original.still_the_same()
        && member.original.start_time() == generation.start_time
        && read_exe_identity(member.original.pid()) == generation.exe
}

/// What earlier passes over this cgroup did: who is scanned first now, and
/// who has been looked at at all.
#[derive(Default)]
pub(crate) struct CgroupRound {
    pub(crate) tiers: crate::discovery::scan_pass::MemberTiers,
    pub(crate) looked: crate::discovery::scan_pass::LookedMembers,
    /// Members that alone used up a pass: taken only alone, and only when no
    /// other member waits.
    pub(crate) too_large: BTreeSet<u32>,
    pub(crate) parts: CgroupParts,
}

/// The part of a pass's work allowance that reading memory maps may use, and
/// the most one member's map may use. Who is left out is read first next time.
const MAPS_SHARE: usize = 8;

/// The job owns its continuation and immutable scan policy. Cg4 moves this
/// into one worker and returns the continuation only after publication.
pub(crate) struct CgroupCollectRequest {
    pub(crate) root: Arc<File>,
    pub(crate) fence: CgroupJobFence,
    pub(crate) state: CgroupWalkState,
    pub(crate) round: CgroupRound,
    pub(crate) limits: CgroupWalkLimits,
    pub(crate) control: CollectionControl,
    pub(crate) max_scan_pids: Option<usize>,
    pub(crate) scan_budget: CaptureWorkBudget,
    pub(crate) observer: Option<crate::cgroup_stop_acceptance::Observer>,
    pub(crate) count_manifests: Vec<PathBuf>,
    /// Already-retained `--prearm-module` pin usage (packet 6.13 round-3,
    /// finding 3), charged against the shared manifest+pre-arm budget when
    /// count manifests pin.
    pub(crate) prearm_prior: (usize, u64),
    /// Stall-detection sink: installed on the walk budget so charged
    /// work units bump it and a past-deadline wait can tell a
    /// progressing walk from a wedged one.
    pub(crate) progress: scopekit_cgroup::walk::CollectionProgress,
    /// Test seam: one gap per reason, appended to every scanned
    /// member, so call-site tests can drive the transaction fold
    /// through the real collect path. Always empty in production.
    #[cfg(test)]
    pub(crate) scripted_member_gaps: Vec<String>,
    /// Test seam: when set, the scripted gaps above attach only to
    /// this member, so a call-site test can hold one gapped member
    /// beside a healthy one. Always `None` in production.
    #[cfg(test)]
    pub(crate) scripted_member_gaps_only: Option<u32>,
}

/// Registry gap subject for a pass-0 collection an operator stop cut
/// short after real members scanned (data-always, owner 2026-11-09):
/// the partial scan publishes scan-only with this gap, never claiming
/// completeness.
pub(crate) const OPERATOR_STOP_PARTIAL_SCAN_GAP_SUBJECT: &str =
    "collection incomplete (stopped by operator)";

pub(crate) struct CgroupCollection {
    root: Arc<File>,
    state: CgroupWalkState,
    originals: BTreeMap<u32, MemberTransaction>,
    locators: BTreeMap<u32, MemberLocator>,
    collection: Option<Collection>,
    bound: Option<Bound>,
    attributed: Option<Attributed>,
    policy: AdmissionPolicy,
    admission_scope: AdmissionScope,
    work: SharedCollectionWork,
    outcome: ScopedCollectionOutcome,
    end: Option<MembershipSamples>,
    ready: BTreeSet<u32>,
    invalidated: BTreeSet<u32>,
    left: left::Left,
    eligible: BTreeSet<u32>,
    looked_earlier: crate::discovery::scan_pass::LookedMembers,
    /// Members whose memory map this pass had no work left to read.
    unread: BTreeSet<u32>,
    /// The walk returned every member in this one pass.
    whole_scope: bool,
    turn: parts::Turn,
    timings: StageTimings,
    observer: Option<crate::cgroup_stop_acceptance::Transaction>,
}
impl CgroupCollection {
    /// Freezes this collection's stop state where its worker returned
    /// (pass 0 only): a completed collection stays complete.
    pub(crate) fn freeze_worker_return(&self) {
        self.work.freeze_at_return();
    }
    pub(crate) fn observe_worker_joined(&self) {
        if let Some(observer) = &self.observer {
            observer.joined();
        }
    }
    pub(crate) fn observe_worker_returned(&self) {
        if let Some(observer) = &self.observer {
            observer.returned(self.outcome());
        }
    }
    pub(crate) fn observe_allowed(&mut self, allowed: &BTreeSet<u32>) {
        if let Some(observer) = &mut self.observer {
            observer.allowed(allowed);
        }
    }
    pub(crate) fn observe_publication(&self, admitted: usize, callers: usize, endpoints: usize) {
        if let Some(observer) = &self.observer {
            observer.published(self.outcome(), admitted, callers, endpoints);
        }
    }
    pub(crate) fn root(&self) -> &Arc<File> {
        &self.root
    }
    pub(crate) fn issued_by(&self, fence: &CgroupFence) -> bool {
        self.work.fence.issued_by(fence)
    }
    /// The pass ran into the end of its work allowance.
    pub(crate) fn out_of_work(&self) -> bool {
        matches!(
            self.work.stopped(),
            Some(CollectionOutcome::Incomplete(CgroupIncomplete::WorkLimit))
        )
    }
    /// The part of the work allowance used, and the whole of it.
    pub(crate) fn work_used(&self) -> (usize, usize) {
        (self.work.used(), self.work.limit)
    }
    /// The walk of this pass returned every member of the scope.
    pub(crate) fn whole_scope(&self) -> bool {
        self.whole_scope
    }
    /// The walk of this pass came to the end of the cgroup.
    pub(crate) fn round_ends(&self) -> bool {
        self.turn.round_ends
    }
    /// How many members went away while the pass looked at them.
    pub(crate) fn left(&self) -> LeftCounts {
        self.left.counts()
    }
    /// The pass has nothing more to say about this member.
    fn is_out(&self, pid: u32) -> bool {
        self.invalidated.contains(&pid) || self.left.contains(pid)
    }
    /// The members this pass took for a deep scan.
    pub(crate) fn taken(&self) -> BTreeSet<u32> {
        self.collection
            .iter()
            .flat_map(|collection| collection.selected.iter().copied())
            .collect()
    }
    pub(crate) fn provider_inputs(&self) -> &PinnedObjects {
        &self
            .bound
            .as_ref()
            .expect("retained raw aggregate")
            .aggregate
    }
    pub(crate) fn preparation_incomplete(&mut self) {
        self.note(ScopedCollectionOutcome::Incomplete(
            ScopedCollectionGap::ScanIncomplete,
        ));
    }
    pub(crate) fn work(&self) -> SharedCollectionWork {
        self.work.clone()
    }
    pub(crate) fn member_pids(&self) -> impl Iterator<Item = u32> + '_ {
        self.originals.keys().copied()
    }
    /// The walk's record of `pid`: `None` when the walk did not pin it,
    /// else its recorded start time (`None` when unreadable). A point
    /// lookup, so a prune asking per cursor never re-walks the members.
    pub(crate) fn member_start_time(&self, pid: u32) -> Option<Option<u64>> {
        self.originals
            .get(&pid)
            .map(|member| member.generation.start_time)
    }
    pub(crate) fn outcome(&self) -> ScopedCollectionOutcome {
        let stopped = self.work.stopped();
        if let Some(CollectionOutcome::Cancelled(stop)) = stopped {
            return ScopedCollectionOutcome::Cancelled(stop);
        }
        if !self.work.fence.current() {
            return ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::GenerationChanged);
        }
        stopped.map_or(self.outcome, ScopedCollectionOutcome::from)
    }
    /// Nothing failed: what this pass proved about the members it looked at
    /// holds, also when others still wait for their turn.
    pub(crate) fn proves_its_share(&self) -> bool {
        self.outcome().nothing_failed()
    }
    /// The members that are in the cgroup and that this pass did not look at:
    /// it says nothing about them.
    pub(crate) fn waiting(&self) -> impl Iterator<Item = (u32, &MemberGeneration)> {
        (self.originals.iter())
            .filter(|(pid, _)| !self.ready.contains(pid) && !self.is_out(**pid))
            .map(|(pid, member)| (*pid, &member.generation))
            .chain(self.elsewhere())
    }
    fn note(&mut self, outcome: ScopedCollectionOutcome) {
        if self.outcome.of_a_part() && outcome.nothing_failed() {
            return;
        }
        // Anything that failed says more than processes still waiting.
        if self.outcome.nothing_failed() || matches!(outcome, ScopedCollectionOutcome::Cancelled(_))
        {
            self.outcome = outcome;
        }
    }
    /// Who left costs only itself, but such a pass is not complete.
    fn note_left(&mut self) {
        if !self.left.is_empty() && self.outcome == ScopedCollectionOutcome::Complete {
            self.outcome = ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::MembersLeft);
        }
    }
    pub(crate) fn preparation_failed(&mut self, pid: u32) {
        if (self.originals.get(&pid)).is_some_and(|member| self.left.is_out(member)) {
            return self.note_left();
        }
        self.note(ScopedCollectionOutcome::Incomplete(
            ScopedCollectionGap::ProcessUnavailable,
        ));
    }
    pub(crate) fn invalidate(&mut self, pid: u32) {
        if self.originals.contains_key(&pid) {
            self.invalidated.insert(pid);
            self.note(ScopedCollectionOutcome::Incomplete(
                ScopedCollectionGap::GenerationChanged,
            ));
        }
    }
    pub(crate) fn preparation(&self, pid: u32) -> Option<CgroupPreparation<'_>> {
        if !self.work.fence.current() || self.is_out(pid) || !self.eligible.contains(&pid) {
            return None;
        }
        let member = self.originals.get(&pid)?;
        Some(CgroupPreparation {
            member,
            work: &self.work,
        })
    }
    /// Final identity reads and source-pin preparation precede this fresh
    /// zero-origin grouped end sample. It runs in commit_batch, not apply.
    pub(crate) fn sample_end(&mut self, prepared: &BTreeSet<u32>) {
        #[cfg(test)]
        crate::discovery::identity::provider_metadata_read_test::mark_sampled();
        if !self
            .work
            .charge(self.locators.len().saturating_mul(2).saturating_add(1))
        {
            self.locators.clear();
            self.end = None;
            return;
        }
        for &pid in prepared {
            if !self.work.charge(4) {
                break;
            }
            if let Some(member) = self.originals.get(&pid)
                && !self.is_out(pid)
                && original_matches(member)
            {
                self.ready.insert(pid);
            } else if !(self.originals.get(&pid)).is_some_and(|member| self.left.is_out(member)) {
                self.note(ScopedCollectionOutcome::Incomplete(
                    ScopedCollectionGap::GenerationChanged,
                ));
            }
        }
        // Who waits for its turn is asked too: it keeps what it had only when
        // it is still here. The walker-owned locators move through the
        // transaction; no extra path copies escape the walker path budget.
        self.locators
            .retain(|pid, _| !self.invalidated.contains(pid) && !self.left.contains(*pid));
        // A frozen pass 0 hands the stop-acceptance gate its never-stopping
        // control, so the gate ignores SIGINT there; the harness never
        // selects pass 0.
        if let Some(observer) = &self.observer {
            observer.final_pre_read(
                |pid, start_time| {
                    self.ready.contains(&pid)
                        && self
                            .originals
                            .get(&pid)
                            .is_some_and(|member| member.generation.start_time == Some(start_time))
                },
                self.work.control(),
            );
        }
        let mut failed = None;
        let end = self.work.sample(&self.root, &self.locators);
        if let Some(observer) = &self.observer {
            let present = (self.ready.iter().copied())
                .filter(|pid| end.answer(*pid) == MembershipOutcome::Present)
                .collect();
            observer.sampled(end.outcome.into(), &present);
        }
        for pid in self.locators.keys() {
            if let Err(unknown) = self.left.listed(&end, &self.originals[pid]) {
                failed.get_or_insert(unknown);
            }
        }
        if let Some(unknown) = failed {
            self.note(unknown);
        }
        self.note_left();
        self.end = Some(end);
        self.sample_elsewhere();
    }
    pub(crate) fn permit(&self, pid: u32) -> Option<CgroupAdmissionPermit<'_>> {
        if !self.ready.contains(&pid)
            || self.is_out(pid)
            || self.end.as_ref()?.answer(pid) != MembershipOutcome::Present
        {
            return None;
        }
        let permit = CgroupAdmissionPermit {
            member: self.originals.get(&pid)?,
            work: &self.work,
        };
        permit.check().then_some(permit)
    }
    /// Reserve bounded pure lowering/projection work before final sampling.
    /// Count metadata by charged container quanta; never walk retained edges
    /// merely to discover their count. Heavy general lowering remains capped.
    pub(crate) fn reserve_projection(&self, edges: usize) -> bool {
        let Some(collection) = &self.collection else {
            return false;
        };
        let Some(bound) = &self.bound else {
            return false;
        };
        if !self.work.charge(
            edges
                .saturating_mul(8)
                .saturating_add(self.originals.len().saturating_mul(8))
                .saturating_add(1),
        ) {
            return false;
        }
        for member in &collection.members {
            if !self.work.charge(
                member
                    .modules
                    .len()
                    .saturating_mul(4)
                    .saturating_add(member.gaps.len())
                    .saturating_add(1),
            ) {
                return false;
            }
            for module in &member.modules {
                if !self.work.charge(
                    module
                        .tables
                        .len()
                        .saturating_mul(4)
                        .saturating_add(module.interfaces.len().saturating_mul(4))
                        .saturating_add(1),
                ) {
                    return false;
                }
                for table in &module.tables {
                    if !self
                        .work
                        .charge(table.entries.len().saturating_mul(16).saturating_add(1))
                    {
                        return false;
                    }
                }
            }
        }
        for manifest in &bound.count_manifests {
            let functions = manifest
                .surfaces
                .iter()
                .map(|surface| surface.functions.len())
                .chain(
                    manifest
                        .selection_evidence
                        .tables
                        .iter()
                        .map(|table| table.functions.len()),
                )
                .sum::<usize>();
            if !self
                .work
                .charge(functions.saturating_mul(16).saturating_add(1))
            {
                return false;
            }
        }
        let modules = bound
            .reconciled
            .len()
            .saturating_add(bound.unresolved.len())
            .saturating_add(bound.count_manifests.len());
        let mut pins = 0usize;
        for pin in bound.aggregate.pinned() {
            if !self
                .work
                .charge(pin.path.len().div_ceil(16).saturating_add(4))
            {
                return false;
            }
            pins = pins.saturating_add(1);
        }
        // Each table entry was charged above, once, which is what lowering
        // does with it; only the pins are compared with one another.
        self.work.charge(
            modules
                .saturating_mul(16)
                .saturating_add(pins.saturating_mul(pins).saturating_mul(4)),
        )
    }
    pub(crate) fn finish(self) -> (CgroupWalkState, ScopedCollectionOutcome) {
        let outcome = self.outcome();
        (self.state, outcome)
    }
    /// Take the file-derived facts this pass read, leaving its budget
    /// without them. The coordinator keeps the bundle for the next cgroup
    /// pass; every entry carries the opened file's identity and pin, so
    /// an unchanged file is reused with no reads and a changed file is
    /// read again. Empty when the collection never scanned.
    pub(crate) fn take_retained_file_facts(&mut self) -> crate::discovery::scan::RetainedFileFacts {
        self.collection
            .as_mut()
            .map(|collection| collection.budget.take_retained_file_facts())
            .unwrap_or_default()
    }
    #[cfg(test)]
    pub(crate) fn used_work(&self) -> usize {
        self.work.budget.lock().unwrap().used.units
    }
    /// Test-only: every deep-scan gap this collection recorded, as
    /// `(pid, subject, reason)`, before any commit fold.
    #[cfg(test)]
    pub(crate) fn member_gaps_for_test(&self) -> Vec<(u32, String, String)> {
        let Some(collection) = &self.collection else {
            return Vec::new();
        };
        collection
            .members
            .iter()
            .flat_map(|member| {
                member
                    .gaps
                    .iter()
                    .map(move |gap| (member.pid, gap.subject.clone(), gap.reason.clone()))
            })
            .collect()
    }
    /// Test-only: this pass's attempted file I/O, so a twin can prove a
    /// carried hit avoided a second read of the same object.
    #[cfg(test)]
    pub(crate) fn attempted_io_bytes_for_test(&self) -> Option<u64> {
        self.collection
            .as_ref()
            .map(|collection| collection.budget.attempted_io_bytes())
    }
    /// Test-only: the paths of the modules this collection deep-scanned.
    #[cfg(test)]
    pub(crate) fn module_paths_for_test(&self) -> Vec<String> {
        let Some(collection) = &self.collection else {
            return Vec::new();
        };
        collection
            .members
            .iter()
            .flat_map(|member| member.modules.iter().map(|module| module.path.clone()))
            .collect()
    }
    /// Test-only: `(path, decoded tables)` per deep-scanned module, so a
    /// multi-pass test can tell a visited module from a decoded provider.
    #[cfg(test)]
    pub(crate) fn module_tables_for_test(&self) -> Vec<(String, usize)> {
        let Some(collection) = &self.collection else {
            return Vec::new();
        };
        collection
            .members
            .iter()
            .flat_map(|member| {
                member
                    .modules
                    .iter()
                    .map(|module| (module.path.clone(), module.tables.len()))
            })
            .collect()
    }
    #[cfg(test)]
    pub(crate) fn original_weak(&self, pid: u32) -> Option<std::sync::Weak<ProcessView>> {
        self.originals
            .get(&pid)
            .map(|member| Arc::downgrade(&member.original))
    }
}
struct ControlledObjectChecks<'a> {
    checks: &'a dyn ObjectChecks,
    work: &'a SharedCollectionWork,
}
impl ObjectChecks for ControlledObjectChecks<'_> {
    fn nonunique_inodes(&self, object: PinnedObjectId) -> Result<Option<&'static str>, String> {
        if !self.work.charge(2) {
            return Err("cgroup object check interrupted".into());
        }
        self.checks.nonunique_inodes(object)
    }
    fn unchanged(&self, object: PinnedObjectId) -> Result<bool, String> {
        if !self.work.charge(2) {
            return Err("cgroup object check interrupted".into());
        }
        self.checks.unchanged(object)
    }
    fn mapped_identity(
        &self,
        object: PinnedObjectId,
    ) -> Result<scopekit_identity::file::mapped::MappedFile, String> {
        if !self.work.charge(4) {
            return Err("cgroup object check interrupted".into());
        }
        self.checks.mapped_identity(object)
    }
}

fn empty_bound() -> Bound {
    Bound {
        aggregate: PinnedObjects::empty(),
        reconciled: Vec::new(),
        unresolved: Vec::new(),
        bind_gaps: Vec::new(),
        count_manifests: Vec::new(),
    }
}

/// Whether one member gap marks its whole cgroup transaction incomplete.
/// A scan that ran to completion but refused a file join with a
/// diagnosed Unavailable proof outcome degrades per caller (the gap
/// stays on the member), never per transaction: nothing was cut
/// short, and poisoning the shared transaction would block every
/// other member's native activation behind one member's proof refusal
/// (JK-22). The replaced-file gap is likewise exempt: the member was
/// scanned to completion and only the replaced file went unexamined,
/// so suspending the whole transaction behind one upgraded library
/// would stop every other member's tracking for no local reason.
/// Only those two families are exempt: scoped collection early-outs
/// before any witness query, so proven-stale, spent-budget and failed
/// anchor outcomes are unproducible here, and they keep truncating so
/// a future witness in this path fails closed. Every other truncation
/// signal keeps the scan-to-live-candidate boundary, and retirement
/// still withholds absence authority for these members through
/// `CompleteMemberScan`. The replaced-file gap is a real scan skip,
/// so a replaced member mints no receipt: its own absences still
/// read uncertain even as its transaction completes.
fn member_gap_truncates_transaction(reason: &str) -> bool {
    scan_skip_truncates(reason)
        && !crate::discovery::overlay_witness::witness_unavailable_refusal(reason)
        && reason != crate::discovery::scan::REPLACED_PROVIDER_REASON
}

/// Whether all that is wrong with the scan of a member is that the program
/// mapped or unmapped a file meanwhile, as one that starts does with its
/// libraries. The loader may not have finished one of them then. Without such
/// a change that can last for good, so it alone is not enough.
fn still_loading(member: &MemberResult, original: &MemberTransaction) -> bool {
    use crate::discovery::scan::{MAPPING_CHANGED_REASON, unfinished_tables_reason};
    matches!(member.status, MemberStatus::Scanned)
        && member.generation.as_ref() == Some(&original.generation)
        && (member.gaps.iter()).any(|gap| gap.reason == MAPPING_CHANGED_REASON)
        && (member.gaps.iter())
            .filter(|gap| member_gap_truncates_transaction(&gap.reason))
            .all(|gap| {
                gap.reason == MAPPING_CHANGED_REASON || gap.reason == unfinished_tables_reason()
            })
}

/// Append one scripted gap per reason to a scanned member (test
/// seam): the gaps join the member before the transaction fold, so
/// call-site tests observe the real wiring.
#[cfg(test)]
fn with_scripted_gaps(mut member: MemberResult, reasons: &[String]) -> MemberResult {
    for reason in reasons {
        member.gaps.push(PidGap {
            pid: None,
            subject: "scripted member gap".into(),
            reason: reason.clone(),
            generic: false,
            repeats: 1,
        });
    }
    member
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CollectionStage {
    Traversed,
    Begin,
    Sweep,
    DeepScan,
    Confirm,
    Prepared,
}

/// The cgroup deep-scan cap: the request (default 32) held to the
/// per-transaction pin limit (128; neither value is ever lowered), plus
/// whether that clamp cost this pass coverage. It bites only when the
/// request is above the limit and the transaction filled it with members
/// left unwalked (`slice_full`); a request above the limit on a smaller
/// cgroup loses nothing and names nothing.
pub(super) fn cgroup_deep_scan_cap(requested: Option<usize>, slice_full: bool) -> (usize, bool) {
    let requested = requested.unwrap_or(DEFAULT_DEEP_SCAN_LIMIT);
    let cap = requested.clamp(1, PROCESS_PIN_LIMIT);
    (cap, slice_full && requested > PROCESS_PIN_LIMIT)
}

#[cfg(test)]
mod tests;
