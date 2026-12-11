//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Bounded cgroup transactions. Candidates schedule work; only borrowed
//! transaction permits can authorize admission. Custody survives publication.

use super::*;
use crate::discovery::engine::sweep_process_maps_with;
use crate::discovery::scan::{CollectionWork, MapsReadLimits};
use crate::scope::inventory_cgroup::{
    CandidateBatch, CandidateQuota, CgroupIncomplete, CgroupWalkBudget, CgroupWalkLimits,
    CgroupWalkState, CollectionControl, CollectionOutcome, CollectionStop, MemberLocator,
    MembershipOutcome, MembershipSamples, next_candidates, sample_members,
};
use std::fs::File;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

// Private processing/custody ceilings, not a release qualification envelope.
const PROCESS_PIN_LIMIT: usize = 128;
const DEFAULT_DEEP_SCAN_LIMIT: usize = 32;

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
            Self::Incomplete(ScopedCollectionGap::DeepScanLimit) => {
                "cgroup deep-scan request is above the 128-member transaction limit; \
                 members past it wait for the next transaction"
            }
        }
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
            budget: Arc::new(Mutex::new(CgroupWalkBudget::new(limits))),
            control,
            fence,
            stopped: Arc::new(Mutex::new(None)),
            returned: Arc::new(AtomicBool::new(false)),
            frozen: CollectionControl::new(None),
        }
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
        self.budget.lock().unwrap().remaining_work_for_test()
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

/// The job owns its continuation and immutable scan policy. Cg4 moves this
/// into one worker and returns the continuation only after publication.
pub(crate) struct CgroupCollectRequest {
    pub(crate) root: Arc<File>,
    pub(crate) fence: CgroupJobFence,
    pub(crate) state: CgroupWalkState,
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
    pub(crate) progress: crate::scope::inventory_cgroup::CollectionProgress,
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
    eligible: BTreeSet<u32>,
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
    fn note(&mut self, outcome: ScopedCollectionOutcome) {
        if matches!(self.outcome, ScopedCollectionOutcome::Complete)
            || matches!(outcome, ScopedCollectionOutcome::Cancelled(_))
        {
            self.outcome = outcome;
        }
    }
    pub(crate) fn preparation_failed(&mut self) {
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
        if !self.work.fence.current()
            || self.invalidated.contains(&pid)
            || !self.eligible.contains(&pid)
        {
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
                && !self.invalidated.contains(&pid)
                && original_matches(member)
            {
                self.ready.insert(pid);
            } else {
                self.note(ScopedCollectionOutcome::Incomplete(
                    ScopedCollectionGap::GenerationChanged,
                ));
            }
        }
        // Move the walker-owned locator allocation through the transaction;
        // no extra path copies escape the walker path budget.
        self.locators.retain(|pid, _| self.ready.contains(pid));
        // A frozen pass 0 hands the stop-acceptance gate its never-stopping
        // control, so the gate ignores SIGINT there; the harness never
        // selects pass 0.
        if let Some(observer) = &self.observer {
            observer.final_pre_read(
                |pid, start_time| {
                    self.locators.contains_key(&pid)
                        && self
                            .originals
                            .get(&pid)
                            .is_some_and(|member| member.generation.start_time == Some(start_time))
                },
                self.work.control(),
            );
        }
        let end = self.work.sample(&self.root, &self.locators);
        if let Some(observer) = &self.observer {
            let present = self
                .locators
                .keys()
                .copied()
                .filter(|pid| end.answer(*pid) == MembershipOutcome::Present)
                .collect();
            observer.sampled(end.outcome.into(), &present);
        }
        self.note(end.outcome.into());
        if self
            .locators
            .keys()
            .any(|pid| end.answer(*pid) != MembershipOutcome::Present)
        {
            self.note(ScopedCollectionOutcome::Incomplete(
                ScopedCollectionGap::Membership(CgroupIncomplete::ChangedMembership),
            ));
        }
        self.end = Some(end);
    }
    pub(crate) fn permit(&self, pid: u32) -> Option<CgroupAdmissionPermit<'_>> {
        if !self.ready.contains(&pid)
            || self.invalidated.contains(&pid)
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
        let mut entries = 0usize;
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
                    entries = entries.saturating_add(table.entries.len());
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
            entries = entries.saturating_add(functions);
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
        self.work.charge(
            entries
                .saturating_mul(modules.saturating_add(1))
                .saturating_mul(8)
                .saturating_add(pins.saturating_mul(pins).saturating_mul(4))
                .saturating_add(
                    collection
                        .sweep
                        .iter()
                        .map(|(_, maps)| maps.len())
                        .sum::<usize>()
                        .saturating_mul(8),
                ),
        )
    }

    /// Pure lowering is delayed until validation. Invalid members cannot
    /// contribute objects through a previously computed attach plan.
    pub(crate) fn catalog(&mut self, allowed: &BTreeSet<u32>) -> Catalog {
        let mut collection = self
            .collection
            .take()
            .expect("one collection consumes its facts once");
        let mut bound = self
            .bound
            .take()
            .expect("one collection consumes its bound facts once");
        let mut attributed = self.attributed.take();
        let units = collection
            .members
            .len()
            .saturating_add(bound.reconciled.len())
            .saturating_add(bound.unresolved.len())
            .saturating_add(bound.bind_gaps.len())
            .saturating_mul(8);
        // The final charge accounts the lowering. On exhaustion it latches
        // the work-limit stop — the transaction still incompletes through
        // `outcome()`, so the exhaustion gap stages — while the collected
        // members are kept like `catalog_scan_only`: partial members beside
        // the gap, never an emptied catalog.
        let _ = self.work.charge(units);
        collection
            .members
            .retain(|member| allowed.contains(&member.pid));
        bound.reconciled.retain(|(pid, _, _)| allowed.contains(pid));
        bound
            .unresolved
            .retain(|(pid, _, _, _)| allowed.contains(pid));
        bound
            .bind_gaps
            .retain(|gap| gap.pid.is_none_or(|pid| allowed.contains(&pid)));
        if let Some(attributed) = &mut attributed {
            attributed
                .attribution
                .members
                .retain(|member| allowed.contains(&member.pid));
            attributed
                .attribution
                .unexamined
                .retain(|pid, _| allowed.contains(pid));
        }
        if allowed.len() != self.originals.len() {
            self.note(ScopedCollectionOutcome::Incomplete(
                ScopedCollectionGap::ScanIncomplete,
            ));
        }
        // No transaction scope gap is pushed here: per-pass
        // continuation is signaled by the driver warning and the
        // live terminal gap (both render current progress), while
        // terminal verdicts are owned solely by the commit path
        // (which skips resumed progress and records each stall
        // once). Pushing here as well would persist every pass's
        // in-progress totals as stale history and record each
        // stall verdict twice.
        let mut catalog = assemble(
            collection,
            bound,
            attributed,
            self.policy,
            self.admission_scope,
        );
        catalog.stage_timings = std::mem::take(&mut self.timings);
        catalog
    }
    /// Members a stopped pass-0 actually scanned (data-always): deep-scan
    /// attributable with their pinned generation still matching. Pure and
    /// bounded by the already-collected members; no work charge, fence, or
    /// end-sample proof, so it must only feed the scan-only commit path,
    /// which discloses the stop and never attaches counts.
    pub(crate) fn scan_only_observed(&self) -> BTreeSet<u32> {
        let mut observed = BTreeSet::new();
        let Some(collection) = &self.collection else {
            return observed;
        };
        for member in &collection.members {
            if member.status.attributable()
                && member.generation.as_ref()
                    == self
                        .originals
                        .get(&member.pid)
                        .map(|original| &original.generation)
            {
                observed.insert(member.pid);
            }
        }
        if let Some(attributed) = &self.attributed {
            for member in &attributed.attribution.members {
                if self.originals.get(&member.pid).is_some_and(|original| {
                    original.generation.start_time == Some(member.start_time)
                        && original.generation.exe.as_ref() == Some(&member.exe)
                }) {
                    observed.insert(member.pid);
                }
            }
        }
        observed
    }
    /// Lower a stopped pass-0's scanned members for display only. Like
    /// `catalog` but without work charges or end-sample authority: members
    /// the stop skipped stay out, a bind the stop skipped runs now over the
    /// bounded partial input, and the outcome gap always discloses the
    /// incomplete transaction.
    pub(crate) fn catalog_scan_only(&mut self, allowed: &BTreeSet<u32>) -> Catalog {
        let mut collection = self
            .collection
            .take()
            .expect("one collection consumes its facts once");
        let mut bound = self
            .bound
            .take()
            .expect("one collection consumes its bound facts once");
        let mut attributed = self.attributed.take();
        if bound.reconciled.is_empty() && bound.unresolved.is_empty() {
            let manifests = std::mem::take(&mut bound.count_manifests);
            let mut fresh = bind_collection(&mut collection);
            fresh.count_manifests = manifests;
            bound = fresh;
        }
        collection
            .members
            .retain(|member| allowed.contains(&member.pid));
        bound.reconciled.retain(|(pid, _, _)| allowed.contains(pid));
        bound
            .unresolved
            .retain(|(pid, _, _, _)| allowed.contains(pid));
        bound
            .bind_gaps
            .retain(|gap| gap.pid.is_none_or(|pid| allowed.contains(&pid)));
        if let Some(attributed) = &mut attributed {
            attributed
                .attribution
                .members
                .retain(|member| allowed.contains(&member.pid));
            attributed
                .attribution
                .unexamined
                .retain(|pid, _| allowed.contains(pid));
        }
        self.note(ScopedCollectionOutcome::Incomplete(
            ScopedCollectionGap::ScanIncomplete,
        ));
        // No generic scope-gap push here: the coordinator records the
        // specific operator-stop gap for this path, so the report names
        // the stop once instead of carrying a duplicate generic entry.
        let mut catalog = assemble(
            collection,
            bound,
            attributed,
            self.policy,
            self.admission_scope,
        );
        catalog.stage_timings = std::mem::take(&mut self.timings);
        catalog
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
    ) -> Result<crate::discovery::identity::MappedFile, String> {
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

pub(crate) fn collect(
    request: CgroupCollectRequest,
    hints: &[PathBuf],
    hooks: &HookRegistry,
    policy: AdmissionPolicy,
) -> CgroupCollection {
    collect_with(request, hints, hooks, policy, &mut |_| {})
}
pub(crate) fn collect_with(
    mut request: CgroupCollectRequest,
    hints: &[PathBuf],
    hooks: &HookRegistry,
    policy: AdmissionPolicy,
    checkpoint: &mut dyn FnMut(CollectionStage),
) -> CgroupCollection {
    let started = monotonic_ns();
    let observer = request.observer.as_ref().map(|observer| observer.launch());
    let work = SharedCollectionWork::new(request.limits.clone(), request.control, request.fence);
    work.budget.lock().unwrap().set_progress(request.progress);
    let quota = CandidateQuota {
        candidates: PROCESS_PIN_LIMIT,
        work_units: request.limits.work_units.min(1 << 16),
    };
    let traversal_started = work.charge(1);
    let candidates = if traversal_started {
        next_candidates(
            &request.root,
            &mut request.state,
            &mut work.budget.lock().unwrap(),
            &work.control,
            quota,
        )
    } else {
        CandidateBatch {
            candidates: BTreeMap::new(),
            outcome: work.stopped().unwrap(),
            work: Default::default(),
        }
    };
    let slice_full = candidates.candidates.len() >= PROCESS_PIN_LIMIT
        && candidates.outcome == CollectionOutcome::Incomplete(CgroupIncomplete::DiscoverySlice);
    let mut outcome = ScopedCollectionOutcome::from(candidates.outcome);
    checkpoint(CollectionStage::Traversed);
    if traversal_started && let Some(observer) = &observer {
        observer.traversed(&work.control);
    }
    // Pin preparation uses the same scan/window and collection allowance as
    // later reads; a cold constructor must not renew metadata work per PID.
    let mut budget = request.scan_budget;
    budget.set_collection_work(work.hook());
    let scan_window = if matches!(
        budget.policy(),
        crate::discovery::scan::DiscoveryPolicy::Inventory(_)
    ) {
        let token = budget
            .begin_window(crate::discovery::scan::WindowId::new(1), u64::MAX)
            .expect("collector owns a fresh Inventory budget");
        let scan = budget
            .checkpoint(token.clone())
            .expect("fresh collection window has no scan");
        Some((token, scan))
    } else {
        None
    };
    let mut pinned = BTreeMap::new();
    let mut requests = BTreeMap::new();
    for (index, (pid, locator)) in candidates.candidates.into_iter().enumerate() {
        if !work.charge(6) {
            break;
        }
        match ProcessView::open_with_budget(ProcessViewId(index as u32), pid, &mut budget) {
            Ok(view) => {
                let generation = MemberGeneration {
                    start_time: view.start_time(),
                    exe: read_exe_identity(pid),
                };
                if generation.start_time.is_some()
                    && generation.exe.is_some()
                    && view.still_the_same()
                {
                    requests.insert(pid, locator);
                    pinned.insert(
                        pid,
                        MemberTransaction {
                            original: Arc::new(view),
                            generation,
                        },
                    );
                } else if outcome == ScopedCollectionOutcome::Complete {
                    outcome = ScopedCollectionOutcome::Incomplete(
                        ScopedCollectionGap::ProcessUnavailable,
                    );
                }
            }
            Err(_) => {
                if outcome == ScopedCollectionOutcome::Complete {
                    outcome = ScopedCollectionOutcome::Incomplete(
                        ScopedCollectionGap::ProcessUnavailable,
                    );
                }
            }
        }
    }
    checkpoint(CollectionStage::Begin);
    let begin = work.sample(&request.root, &requests);
    if outcome == ScopedCollectionOutcome::Complete {
        outcome = begin.outcome.into();
    }
    pinned.retain(|pid, _| begin.answer(*pid) == MembershipOutcome::Present);
    if pinned.len() != requests.len() && outcome == ScopedCollectionOutcome::Complete {
        outcome = ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::Membership(
            CgroupIncomplete::ChangedMembership,
        ));
    }
    requests.retain(|pid, _| pinned.contains_key(pid));
    if !work.charge(pinned.len().saturating_mul(6).saturating_add(1)) {
        pinned.clear();
        requests.clear();
    }
    let pids: Vec<_> = pinned.keys().copied().collect();
    let (cap, clamped) = cgroup_deep_scan_cap(request.max_scan_pids, slice_full);
    // The clamp is the slice's cause: name it instead of the generic
    // membership slice (the transaction stays incomplete either way).
    if clamped
        && outcome
            == ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::Membership(
                CgroupIncomplete::DiscoverySlice,
            ))
    {
        outcome = ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::DeepScanLimit);
    }
    let cap_hit = charged_census_over_cap(
        &pids,
        cap,
        &mut |pid| crate::discovery::engine::pid_is_user_process(Path::new("/proc"), pid),
        &mut || work.charge(1),
    );
    let mut timings = StageTimings::new();
    let mut sweep = Vec::new();
    let mut sweep_unavailable = BTreeSet::new();
    let mut selected = pids.clone();
    if cap_hit {
        checkpoint(CollectionStage::Sweep);
        for &pid in &pids {
            if !work.charge(2) {
                break;
            }
            let (mut swept, unavailable, skip) = sweep_process_maps_with(
                &[pid],
                &mut budget,
                1,
                MapsReadLimits::LIVE,
                &|pid| File::open(format!("/proc/{pid}/maps")),
                &monotonic_ns,
            )
            .into_selection_with_unavailable();
            sweep.append(&mut swept);
            sweep_unavailable.extend(unavailable);
            if skip.is_some() && outcome == ScopedCollectionOutcome::Complete {
                outcome = ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::ScanIncomplete);
            }
        }
        selected = capped_member_selection(
            &sweep,
            &sweep_unavailable,
            cap,
            &mut budget,
            &mut |pid| std::fs::read_to_string(format!("/proc/{pid}/stat")),
            &mut || work.charge(1),
        );
    }
    // Oldest-unfinished-first: members holding unfinished decode
    // cursors scan before new members (stable otherwise), so a busy
    // pass cannot starve them. Without unfinished cursors a no-op.
    budget.order_pids_for_resume(&mut selected);
    let mut noise = DiscoveryNoiseAggregator::default();
    // The cgroup run owns its table across members, like the
    // system/pid runs own theirs.
    let mut handles = HandleTable::new(crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES);
    // Hold the count manifests' rows before the member scans below
    // can take them: without the reservation a full table would
    // starve the Trusted manifest pins.
    reserve_count_manifest_rows(&mut handles, &request.count_manifests, &budget);
    let mut members = Vec::new();
    for pid in &selected {
        checkpoint(CollectionStage::DeepScan);
        if !work.charge(6) {
            break;
        }
        let original = &pinned[pid];
        let before = (budget.stopped_reason(), budget.refusal_counts());
        let started = monotonic_ns();
        let mut reader = ProcessViewImageReader::new(&original.original);
        let member = scan_member_application_with(&mut reader, |reader| {
            scan_pinned_member(
                reader.view(),
                hints,
                hooks,
                &mut budget,
                &mut noise,
                started,
                before,
                &mut handles,
                false,
            )
        });
        #[cfg(test)]
        let member = if request
            .scripted_member_gaps_only
            .is_none_or(|only| only == *pid)
        {
            with_scripted_gaps(member, &request.scripted_member_gaps)
        } else {
            member
        };
        members.push(member);
    }
    noise.report();
    let mut collection = Collection {
        enumerated: pids.clone(),
        selected,
        cap,
        cap_hit,
        members,
        scope_gaps: Vec::new(),
        proc_list_failed: false,
        sweep,
        sweep_unavailable,
        budget,
        digests: std::collections::BTreeMap::new(),
        generations: std::collections::BTreeMap::new(),
    };
    let mut bound = if work.charge(
        collection
            .members
            .iter()
            .map(|member| member.modules.len().saturating_add(member.examined.len()))
            .sum::<usize>()
            .saturating_add(1),
    ) {
        bind_collection(&mut collection)
    } else {
        empty_bound()
    };
    checkpoint(CollectionStage::Confirm);
    // Cgroup work stays serial: shard shadows do not spend this transaction's
    // allowance at the real read boundary. Each confirmation uses its hook.
    let attributed = if work.charge(1) {
        attribute_sweep(
            &mut collection,
            &bound,
            &mut OsMemberProbe { pool: None },
            &ControlledObjectChecks {
                checks: &bound.aggregate,
                work: &work,
            },
        )
    } else {
        None
    };
    prepare_count_manifests(
        &mut collection,
        &mut bound,
        &request.count_manifests,
        request.prearm_prior.0,
        request.prearm_prior.1,
        &mut handles,
        false,
    );
    if collection.budget.stopped_reason().is_some() && outcome == ScopedCollectionOutcome::Complete
    {
        outcome = ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::ScanIncomplete);
    }
    if let Some((token, scan)) = scan_window {
        collection
            .budget
            .finish_scan(scan)
            .expect("collector finishes its own scan");
        collection
            .budget
            .finish_window(token)
            .expect("collector finishes its own window");
    }
    checkpoint(CollectionStage::Prepared);
    // Materialization after a stop is limited to already bounded custody and
    // cleanup. The final membership sample and authorization run at commit.
    timings.span(StageKind::Scan, "cgroup_collect", started, monotonic_ns());
    let mut eligible = BTreeSet::new();
    for member in &collection.members {
        if !work.charge(member.gaps.len().saturating_add(3)) {
            break;
        }
        if outcome == ScopedCollectionOutcome::Complete
            && (!matches!(member.status, MemberStatus::Scanned)
                || member
                    .gaps
                    .iter()
                    .any(|gap| member_gap_truncates_transaction(&gap.reason)))
        {
            outcome = ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::ScanIncomplete);
        }
        if member.status.attributable()
            && member.generation.as_ref()
                == pinned.get(&member.pid).map(|original| &original.generation)
        {
            eligible.insert(member.pid);
        } else if outcome == ScopedCollectionOutcome::Complete {
            outcome = ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::ScanIncomplete);
        }
    }
    if let Some(attributed) = &attributed {
        if outcome == ScopedCollectionOutcome::Complete
            && (attributed.attribution.unavailable > 0
                || !attributed.attribution.unexamined.is_empty()
                || !attributed.attribution.losses.is_empty()
                || !attributed.changed.is_empty()
                || !attributed.refused.is_empty())
        {
            outcome = ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::ScanIncomplete);
        }
        for member in &attributed.attribution.members {
            if !work.charge(3) {
                break;
            }
            if pinned.get(&member.pid).is_some_and(|original| {
                original.generation.start_time == Some(member.start_time)
                    && original.generation.exe.as_ref() == Some(&member.exe)
            }) {
                eligible.insert(member.pid);
            }
        }
    }
    progress!("p11scope: collector {}", handles.diagnostic_line());
    CgroupCollection {
        root: request.root,
        state: request.state,
        originals: pinned,
        locators: requests,
        collection: Some(collection),
        bound: Some(bound),
        attributed,
        policy,
        admission_scope: collector_admission_scope(hints, false),
        work,
        outcome,
        end: None,
        ready: BTreeSet::new(),
        invalidated: BTreeSet::new(),
        eligible,
        timings,
        observer,
    }
}

/// Whether more than `cap` of `pids` are user processes, with each
/// stat read charged one credit first (`is_user` reads one member's
/// stat). Under the cap on the raw count it reads nothing; it stops
/// reading as soon as the verdict is known (more than `cap` users seen).
/// When the shared work refuses a credit mid-census it reads no further
/// stat and answers over-cap, the bounded capped path (the refusal
/// latched on the shared work keeps the transaction incomplete).
pub(crate) fn charged_census_over_cap(
    pids: &[u32],
    cap: usize,
    is_user: &mut dyn FnMut(u32) -> bool,
    charge: &mut dyn FnMut() -> bool,
) -> bool {
    if pids.len() <= cap {
        return false;
    }
    let mut users = 0usize;
    for &pid in pids {
        if users > cap {
            return true;
        }
        if !charge() {
            return true;
        }
        if is_user(pid) {
            users += 1;
        }
    }
    users > cap
}

/// The capped member selection: kernel threads (empty available maps
/// plus `PF_KTHREAD`) excluded, the rest by provider rarity, then the
/// capped reservation for unfinished members the rarity selection left
/// out (eligible = swept, available, non-kernel-thread, like the
/// selection itself), so a capped pass cannot starve resumed work
/// behind selection order. `read_stat` reads one member's stat;
/// `charge` takes one credit of the transaction's shared work.
/// Cgroup transactions carry no cross-pass member cursor: one
/// transaction scans once, so tiers stay empty.
pub(crate) fn capped_member_selection(
    sweep: &crate::discovery::engine::SweepSnapshots,
    unavailable: &BTreeSet<u32>,
    cap: usize,
    budget: &mut CaptureWorkBudget,
    read_stat: &mut dyn FnMut(u32) -> std::io::Result<String>,
    charge: &mut dyn FnMut() -> bool,
) -> Vec<u32> {
    // One classification, shared by selection and reservation: each
    // stat read takes one credit first; once the shared work refuses,
    // no further stat is read and the unread candidates stay eligible
    // (fail-closed, like an unreadable stat). The refusal latched on the
    // shared work keeps the transaction incomplete.
    let mut spent = false;
    let excluded =
        crate::discovery::engine::kernel_thread_exclusions_with(sweep, unavailable, &mut |pid| {
            if spent || !charge() {
                spent = true;
                return Err(std::io::Error::other("collection work spent"));
            }
            read_stat(pid)
        });
    let mut selected = crate::discovery::engine::select_excluding_given(
        sweep,
        &excluded,
        cap,
        budget,
        &crate::discovery::scan_pass::MemberTiers::default(),
    );
    let eligible: BTreeSet<u32> = sweep
        .iter()
        .map(|(pid, _)| *pid)
        .filter(|pid| !excluded.contains(pid) && !unavailable.contains(pid))
        .collect();
    budget.reserve_unfinished_selection(&mut selected, &eligible, cap);
    selected
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cgroup_stop_acceptance_stage_child() {
        let Ok(stage) = std::env::var("P11SCOPE_CGROUP_STAGE_TEST") else {
            return;
        };
        let pid = std::env::var("P11SCOPE_CGROUP_MEMBER_TEST")
            .unwrap()
            .parse()
            .unwrap();
        let healthy = std::env::var_os("P11SCOPE_CGROUP_RELEASE_TEST").is_some();
        let (_fixture, root) = fixture(pid);
        let stop = crate::inventory_dashboard::StopFlag::install().unwrap();
        let mut request = request(root);
        request.control =
            CollectionControl::new(None).with_operator_stop_source(stop.signal_source());
        if std::env::var_os("P11SCOPE_CGROUP_PRE_CANCEL_TEST").is_some() {
            request.control.cancel();
        }
        request.observer = crate::cgroup_stop_acceptance::Observer::from_environment().unwrap();
        let control = request.control.clone();
        // The accepted inherited descriptor must not escape a subsequent exec.
        let fd = std::env::var("P11SCOPE_CGROUP_STOP_FD").unwrap();
        assert!(
            std::process::Command::new("/bin/sh")
                .args(["-c", &format!("test ! -e /proc/self/fd/{fd}")])
                .status()
                .unwrap()
                .success()
        );
        let mut collection = match crate::inventory_capture::collect_cgroup_off_thread(
            Box::new(move || collect(request, &[], &HookRegistry::default(), policy())),
            std::time::Duration::from_millis(2),
            &mut || {},
            None,
            &|| false,
            std::time::Duration::from_secs(1),
            std::time::Duration::from_secs(1),
            &crate::scope::inventory_cgroup::CollectionProgress::new(),
        ) {
            crate::inventory_capture::CollectionOutcome::Completed(result) => result.unwrap(),
            crate::inventory_capture::CollectionOutcome::Abandoned(_) => {
                panic!("a healthy collection completes without a stop or deadline")
            }
            crate::inventory_capture::CollectionOutcome::SpawnFailed => {
                panic!("the cgroup wait never refuses a spawn: it reports Spawn")
            }
        };
        if stage == "final_pre_read" {
            let before = collection.work.budget.lock().unwrap().used.membership_bytes;
            collection.sample_end(&BTreeSet::from([pid]));
            let end = collection
                .end
                .as_ref()
                .expect("actual final membership sample ran");
            if healthy {
                assert!(
                    end.work.membership_bytes > before,
                    "healthy twin actually read membership"
                );
                assert!(collection.permit(pid).is_some());
            } else {
                assert_eq!(
                    end.work.membership_bytes, before,
                    "cancelled sampler performed no membership read"
                );
                assert!(collection.permit(pid).is_none());
            }
        } else if !healthy {
            assert_eq!(
                collection
                    .collection
                    .as_ref()
                    .unwrap()
                    .budget
                    .attempted_io_bytes(),
                0
            );
            assert!(collection.member_pids().next().is_none());
        }
        if healthy {
            assert!(matches!(
                collection.outcome(),
                ScopedCollectionOutcome::Complete
                    | ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::ScanIncomplete)
            ));
        } else {
            assert_eq!(
                collection.outcome(),
                ScopedCollectionOutcome::Cancelled(CollectionStop::OperatorStop)
            );
        }
        assert_eq!(control.check().is_ok(), healthy);
    }

    fn installed_stage_host_control(
        stage: &str,
        healthy: bool,
        pre_cancel: bool,
        invalid_release: bool,
    ) {
        stage_host_transport(
            stage,
            healthy,
            pre_cancel,
            invalid_release,
            TestFrame::Whole,
        );
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum TestFrame {
        Whole,
        Fragmented,
        PartialEof,
        PartialDeadline,
    }

    fn stage_host_transport(
        stage: &str,
        healthy: bool,
        pre_cancel: bool,
        invalid_release: bool,
        transport: TestFrame,
    ) {
        use std::io::{BufRead, BufReader, Write};
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixStream;
        use std::os::unix::process::CommandExt;
        let member =
            crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
        let birth = ProcessView::open(ProcessViewId(0), member.id())
            .unwrap()
            .start_time()
            .unwrap();
        let (mut controller, inherited) = UnixStream::pair().unwrap();
        controller
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let fd = inherited.as_raw_fd();
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "inspect_system::inventory_cgroup::tests::cgroup_stop_acceptance_stage_child",
            ])
            .env("P11SCOPE_CGROUP_STOP_FD", fd.to_string())
            .env("P11SCOPE_CGROUP_STAGE_TEST", stage)
            .env("P11SCOPE_CGROUP_MEMBER_TEST", member.id().to_string());
        if healthy {
            command.env("P11SCOPE_CGROUP_RELEASE_TEST", "1");
        }
        if pre_cancel {
            command.env("P11SCOPE_CGROUP_PRE_CANCEL_TEST", "1");
        }
        // The parent-death guard is inlined: a second pre_exec hook would
        // replace this fd-passing hook (same body as
        // `crate::fixture_guard::DieWithParent`).
        let owner = std::process::id();
        unsafe {
            command.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() != owner as libc::pid_t {
                    libc::_exit(127);
                }
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn().unwrap();
        drop(inherited);
        let (pid, start_time) = if stage == "traversed" {
            (0, 0)
        } else {
            (member.id(), birth)
        };
        let timeout_ms = if transport == TestFrame::Whole {
            4000
        } else {
            1500
        };
        writeln!(
            controller,
            "{}",
            serde_json::json!({"version": 1, "stage": stage,
            "timeout_ms": timeout_ms, "pid": pid, "start_time": start_time})
        )
        .unwrap();
        let mut input = BufReader::new(controller.try_clone().unwrap());
        let mut events = Vec::new();
        let mut interrupted = None;
        loop {
            let mut line = String::new();
            let read = input.read_line(&mut line);
            if !matches!(read, Ok(count) if count > 0) {
                break;
            }
            let frame: serde_json::Value = serde_json::from_str(&line).unwrap();
            assert_eq!(frame["sequence"], events.len());
            if frame["event"] == stage {
                if transport != TestFrame::Whole {
                    controller.write_all(b"{").unwrap();
                    // Observe actual peer consumption before SIGINT or the
                    // rest of a valid frame; a timer alone would miss the bug.
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
                    loop {
                        let mut queued = 0_i32;
                        assert_eq!(
                            unsafe {
                                libc::ioctl(controller.as_raw_fd(), libc::TIOCOUTQ, &mut queued)
                            },
                            0
                        );
                        if queued == 0 {
                            break;
                        }
                        assert!(
                            std::time::Instant::now() < deadline,
                            "observer did not consume partial frame"
                        );
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                }
                if transport == TestFrame::PartialEof {
                    controller.shutdown(std::net::Shutdown::Write).unwrap();
                } else if transport == TestFrame::PartialDeadline {
                    // Leave the partial frame open: the original deadline
                    // must expire without a cancellation or a renewed wait.
                } else if healthy {
                    let release = if invalid_release {
                        serde_json::json!({"version": 1, "cancel": frame["transaction"]})
                    } else {
                        serde_json::json!({"version": 1, "release": frame["transaction"]})
                    };
                    let release = release.to_string();
                    if transport == TestFrame::Fragmented {
                        controller.write_all(&release.as_bytes()[1..]).unwrap();
                        controller.write_all(b"\n").unwrap();
                    } else {
                        writeln!(controller, "{release}").unwrap();
                    }
                } else if !pre_cancel {
                    interrupted = Some(std::time::Instant::now());
                    assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGINT) }, 0);
                }
            }
            events.push(frame);
        }
        let status = child.wait().unwrap();
        assert!(
            status.success(),
            "actual scoped stage child failed: {status}"
        );
        if transport == TestFrame::Fragmented && !healthy {
            assert!(
                interrupted.unwrap().elapsed() < std::time::Duration::from_millis(500),
                "partial adapter frame deferred real SIGINT until its deadline"
            );
        }
        let names = events
            .iter()
            .map(|event| event["event"].as_str().unwrap())
            .collect::<Vec<_>>();
        if invalid_release {
            assert_eq!(names, vec!["armed", "launch", "traversed"]);
            return;
        }
        if matches!(
            transport,
            TestFrame::PartialEof | TestFrame::PartialDeadline
        ) || (transport == TestFrame::Fragmented && !healthy)
        {
            let prefix = if stage == "traversed" { 3 } else { 5 };
            assert_eq!(
                names.len(),
                prefix,
                "failed partial exchange fabricated a completion"
            );
            assert_eq!(names.last().copied(), Some(stage));
            return;
        }
        if pre_cancel {
            assert_eq!(
                names,
                vec!["armed", "launch", "worker_returned", "worker_joined"]
            );
            return;
        }
        let want = if stage == "traversed" {
            vec![
                "armed",
                "launch",
                "traversed",
                "worker_returned",
                "worker_joined",
            ]
        } else {
            vec![
                "armed",
                "launch",
                "worker_returned",
                "worker_joined",
                "final_pre_read",
                "end_sampled",
            ]
        };
        assert_eq!(names, want);
        if stage == "final_pre_read" {
            let gate = &events[4];
            assert_eq!(gate["requested"], true);
            assert_eq!(gate["pid"], member.id());
            assert_eq!(gate["start_time"], birth);
            assert_eq!(
                events[5]["outcome"],
                if healthy { "complete" } else { "operator_stop" }
            );
            assert_eq!(events[5]["present"], healthy);
        } else {
            if healthy {
                assert!(matches!(
                    events[3]["outcome"].as_str(),
                    Some("complete" | "incomplete")
                ));
            } else {
                assert_eq!(events[3]["outcome"], "operator_stop");
            }
        }
    }

    #[test]
    fn cgroup_stop_acceptance_real_sigint_at_traversed_returns_then_joins() {
        installed_stage_host_control("traversed", false, false, false);
    }
    #[test]
    fn cgroup_stop_acceptance_healthy_traversed_release() {
        installed_stage_host_control("traversed", true, false, false);
    }
    #[test]
    fn cgroup_stop_acceptance_real_sigint_at_final_pre_read_performs_no_membership_read() {
        installed_stage_host_control("final_pre_read", false, false, false);
    }
    #[test]
    fn cgroup_stop_acceptance_healthy_final_release_reads_and_authorizes_same_member() {
        installed_stage_host_control("final_pre_read", true, false, false);
    }
    #[test]
    fn cgroup_stop_acceptance_before_walk_does_not_claim_traversal() {
        installed_stage_host_control("traversed", false, true, false);
    }
    #[test]
    fn cgroup_stop_acceptance_cancel_command_never_cancels_collection_control() {
        installed_stage_host_control("traversed", true, false, true);
    }

    #[test]
    fn cgroup_stop_acceptance_partial_release_real_sigint_checks_between_polls() {
        for stage in ["traversed", "final_pre_read"] {
            stage_host_transport(stage, false, false, false, TestFrame::Fragmented);
        }
    }
    #[test]
    fn cgroup_stop_acceptance_fragmented_healthy_release_preserves_frame() {
        for stage in ["traversed", "final_pre_read"] {
            stage_host_transport(stage, true, false, false, TestFrame::Fragmented);
        }
    }
    #[test]
    fn cgroup_stop_acceptance_partial_eof_and_deadline_cannot_complete_exchange() {
        for stage in ["traversed", "final_pre_read"] {
            for frame in [TestFrame::PartialEof, TestFrame::PartialDeadline] {
                stage_host_transport(stage, true, false, false, frame);
            }
        }
    }

    fn request(root: Arc<File>) -> CgroupCollectRequest {
        CgroupCollectRequest {
            root,
            fence: CgroupFence::default().issue(),
            state: CgroupWalkState::default(),
            limits: CgroupWalkLimits::default(),
            control: CollectionControl::new(None),
            max_scan_pids: None,
            scan_budget: CaptureWorkBudget::new(crate::discovery::scan::ScanLimits {
                per_object_bytes: 8 << 20,
                total_bytes: 16 << 20,
            }),
            observer: None,
            count_manifests: Vec::new(),
            prearm_prior: (0, 0),
            progress: crate::scope::inventory_cgroup::CollectionProgress::new(),
            scripted_member_gaps: Vec::new(),
            scripted_member_gaps_only: None,
        }
    }
    fn fixture(pid: u32) -> (tempfile::TempDir, Arc<File>) {
        let fixture = tempfile::tempdir().unwrap();
        std::fs::write(fixture.path().join("cgroup.procs"), format!("{pid}\n")).unwrap();
        let Scope::Cgroup { dir, .. } = crate::scope::cgroup(fixture.path()).unwrap() else {
            unreachable!()
        };
        (fixture, dir)
    }
    fn policy() -> AdmissionPolicy {
        AdmissionPolicy::Inventory(crate::capacity::inventory_endpoint_budget(None).unwrap())
    }
    fn sampled(collection: &mut CgroupCollection, pid: u32) {
        collection.sample_end(&BTreeSet::from([pid]));
    }

    #[test]
    fn cgroup_collect_publishes_charged_work() {
        let child =
            crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
        let pid = child.id();
        let (_fixture, root) = fixture(pid);
        let progress = crate::scope::inventory_cgroup::CollectionProgress::new();
        let mut req = request(root);
        req.progress = progress.clone();
        let collection = collect(req, &[], &HookRegistry::default(), policy());
        assert_eq!(collection.member_pids().collect::<Vec<_>>(), vec![pid]);
        assert!(
            progress.get() > 0,
            "a real cgroup collect must publish progress"
        );
    }

    #[test]
    fn cgroup_live_member_is_retained_for_commit() {
        let child =
            crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
        let pid = child.id();
        let (_fixture, root) = fixture(pid);
        let mut collection = collect(request(root), &[], &HookRegistry::default(), policy());
        assert_eq!(collection.member_pids().collect::<Vec<_>>(), vec![pid]);
        let original = collection.original_weak(pid).unwrap();
        assert!(
            collection.permit(pid).is_none(),
            "begin sample alone never authorizes admission"
        );
        sampled(&mut collection, pid);
        assert!(
            collection.permit(pid).is_some(),
            "stable held member needs fresh begin and final end"
        );
        assert!(original.upgrade().is_some());
        drop(collection.finish());
        assert!(
            original.upgrade().is_none(),
            "transaction completion releases original custody"
        );
    }

    #[test]
    fn empty_cgroup_is_empty_without_a_system_fallback() {
        let (fixture, root) = fixture(1);
        std::fs::write(fixture.path().join("cgroup.procs"), b"").unwrap();
        let mut collection = collect(request(root), &[], &HookRegistry::default(), policy());
        assert_eq!(collection.member_pids().count(), 0);
        collection.sample_end(&BTreeSet::new());
        let catalog = collection.catalog(&BTreeSet::new());
        assert_eq!(catalog.enumerated, 0);
        assert!(catalog.objects.is_empty());
        assert_eq!(collection.outcome(), ScopedCollectionOutcome::Complete);
    }

    #[test]
    fn root_rename_and_operator_path_replacement_cannot_retarget_samples() {
        let child =
            crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
        let pid = child.id();
        let outer = tempfile::tempdir().unwrap();
        let path = outer.path().join("group");
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("cgroup.procs"), format!("{pid}\n")).unwrap();
        let Scope::Cgroup { dir, .. } = crate::scope::cgroup(&path).unwrap() else {
            unreachable!()
        };
        std::fs::rename(&path, outer.path().join("retained")).unwrap();
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("cgroup.procs"), b"").unwrap();
        let mut collection = collect(request(dir), &[], &HookRegistry::default(), policy());
        assert_eq!(collection.member_pids().collect::<Vec<_>>(), vec![pid]);
        sampled(&mut collection, pid);
        assert!(collection.permit(pid).is_some());
    }

    #[test]
    fn buffered_candidate_is_not_fresh_begin_authority() {
        let child =
            crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
        let pid = child.id();
        let (fixture, root) = fixture(pid);
        let collection = collect_with(
            request(root),
            &[],
            &HookRegistry::default(),
            policy(),
            &mut |stage| {
                if stage == CollectionStage::Traversed {
                    std::fs::write(fixture.path().join("cgroup.procs"), b"").unwrap();
                }
            },
        );
        assert_eq!(collection.member_pids().count(), 0);
        assert_ne!(collection.outcome(), ScopedCollectionOutcome::Complete);
    }

    #[test]
    fn movement_before_commit_is_not_scope_absence_or_admission() {
        let child =
            crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
        let pid = child.id();
        let (fixture, root) = fixture(pid);
        let mut collection = collect(request(root), &[], &HookRegistry::default(), policy());
        assert_eq!(collection.member_pids().count(), 1);
        std::fs::write(fixture.path().join("cgroup.procs"), b"").unwrap();
        sampled(&mut collection, pid);
        assert!(collection.permit(pid).is_none());
        assert_ne!(collection.outcome(), ScopedCollectionOutcome::Complete);
        assert!(
            collection.originals[&pid].original.still_the_same(),
            "leaf absence does not prove exit"
        );
    }

    #[test]
    fn replaced_leaf_cannot_reauthorize_the_retained_generation() {
        let child =
            crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
        let pid = child.id();
        let (fixture, root) = fixture(1);
        std::fs::write(fixture.path().join("cgroup.procs"), b"").unwrap();
        let leaf = fixture.path().join("leaf");
        std::fs::create_dir(&leaf).unwrap();
        std::fs::write(leaf.join("cgroup.procs"), format!("{pid}\n")).unwrap();
        let mut collection = collect(request(root), &[], &HookRegistry::default(), policy());
        assert_eq!(collection.member_pids().count(), 1);
        std::fs::rename(&leaf, fixture.path().join("old")).unwrap();
        std::fs::create_dir(&leaf).unwrap();
        std::fs::write(leaf.join("cgroup.procs"), format!("{pid}\n")).unwrap();
        sampled(&mut collection, pid);
        assert!(collection.permit(pid).is_none());
        assert_ne!(collection.outcome(), ScopedCollectionOutcome::Complete);
    }

    #[test]
    fn an_exec_changes_image_under_the_same_original_process_pin() {
        let child = crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::with_command(
            "kill -STOP $$; exec /bin/sleep 30",
        );
        let pid = child.id();
        let (_fixture, root) = fixture(pid);
        let mut collection = collect(request(root), &[], &HookRegistry::default(), policy());
        let before = collection.originals[&pid].generation.clone();
        // SAFETY: this signal addresses only the retained owned child; Drop kills/reaps it.
        assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGCONT) }, 0);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while read_exe_identity(pid) == before.exe {
            assert!(
                std::time::Instant::now() < deadline,
                "owned child did not exec"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(
            collection.originals[&pid].original.still_the_same(),
            "exec preserves the process generation pin"
        );
        sampled(&mut collection, pid);
        assert!(collection.permit(pid).is_none());
        assert_eq!(
            collection.outcome(),
            ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::GenerationChanged)
        );
    }

    #[test]
    fn shared_work_is_not_reset_for_final_membership_and_commit() {
        let child =
            crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
        let pid = child.id();
        let (_fixture, root) = fixture(pid);
        let limits = CgroupWalkLimits::default();
        let mut collection = collect(request(root), &[], &HookRegistry::default(), policy());
        let used = collection.work.budget.lock().unwrap().used.units;
        assert!(used > 0);
        assert!(collection.work.charge(limits.work_units - used));
        sampled(&mut collection, pid);
        assert!(collection.permit(pid).is_none());
        assert_eq!(
            collection.outcome(),
            ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::Membership(
                CgroupIncomplete::WorkLimit
            ))
        );
    }

    #[test]
    fn catalog_final_charge_exhaustion_keeps_collected_members() {
        // The final work charge accounts the lowering; when the shared
        // allowance is exhausted the catalog keeps the collected
        // members and the latched work-limit stop still incompletes
        // the transaction (the exhaustion gap stages beside partial
        // members, never an emptied catalog).
        let child =
            crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
        let pid = child.id();
        let (_fixture, root) = fixture(pid);
        let mut collection = collect(request(root), &[], &HookRegistry::default(), policy());
        sampled(&mut collection, pid);
        assert!(collection.permit(pid).is_some());
        let remaining = collection.work.remaining_work_for_test();
        assert!(remaining > 0);
        assert!(collection.work.charge(remaining));
        let catalog = collection.catalog(&BTreeSet::from([pid]));
        assert_eq!(
            catalog
                .processes
                .iter()
                .map(|process| (process.pid, process.status.clone()))
                .collect::<Vec<_>>(),
            vec![(pid, MemberStatus::Scanned)],
            "exhaustion keeps the collected members"
        );
        assert_eq!(catalog.enumerated, 1, "exhaustion keeps the roll");
        assert_eq!(catalog.selected, 1, "exhaustion keeps the selection");
        assert_eq!(catalog.scanned, 1, "exhaustion keeps the scan count");
        assert!(
            catalog.objects.is_empty(),
            "a plain child binds no provider objects"
        );
        assert!(catalog.skipped.is_empty(), "no member loss is staged");
        assert!(catalog.notes.is_empty(), "no absence note is staged");
        assert_eq!(catalog.maps_matched, 0, "nothing maps-matches past the cap");
        assert_eq!(catalog.unexamined, 0, "nothing is left unexamined");
        assert_eq!(
            catalog.unexamined_objects, 0,
            "no shared object is left unexamined"
        );
        assert_eq!(
            catalog.snapshots_unavailable, 0,
            "no snapshot is unavailable"
        );
        assert!(
            catalog.attribution_losses.is_empty(),
            "no attribution loss is recorded"
        );
        assert_eq!(
            collection.outcome(),
            ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::Membership(
                CgroupIncomplete::WorkLimit
            )),
            "the exhaustion gap still stages"
        );
    }

    #[test]
    fn catalog_healthy_final_charge_keeps_collected_members() {
        // Healthy twin: with work left the same catalog keeps the
        // same member and the transaction completes.
        let child =
            crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
        let pid = child.id();
        let (_fixture, root) = fixture(pid);
        let mut collection = collect(request(root), &[], &HookRegistry::default(), policy());
        sampled(&mut collection, pid);
        assert!(collection.permit(pid).is_some());
        let catalog = collection.catalog(&BTreeSet::from([pid]));
        assert_eq!(
            catalog
                .processes
                .iter()
                .map(|process| (process.pid, process.status.clone()))
                .collect::<Vec<_>>(),
            vec![(pid, MemberStatus::Scanned)],
            "a healthy catalog keeps the collected member"
        );
        assert_eq!(
            collection.outcome(),
            ScopedCollectionOutcome::Complete,
            "a healthy transaction completes"
        );
        assert_eq!(catalog.enumerated, 1, "a healthy catalog keeps the roll");
        assert_eq!(catalog.selected, 1, "a healthy catalog keeps the selection");
        assert_eq!(catalog.scanned, 1, "a healthy catalog keeps the scan count");
        assert!(
            catalog.objects.is_empty(),
            "a plain child binds no provider objects"
        );
        assert_eq!(catalog.maps_matched, 0, "nothing maps-matches past the cap");
        assert_eq!(catalog.unexamined, 0, "nothing is left unexamined");
        assert_eq!(
            catalog.unexamined_objects, 0,
            "no shared object is left unexamined"
        );
        assert_eq!(
            catalog.snapshots_unavailable, 0,
            "no snapshot is unavailable"
        );
        assert!(
            catalog.attribution_losses.is_empty(),
            "no attribution loss is recorded"
        );
        assert!(catalog.skipped.is_empty(), "no member loss is staged");
        assert!(catalog.notes.is_empty(), "no absence note is staged");
    }

    /// The scripted twin's member pid. Nothing reads `/proc`: the twin
    /// asserts on this value, never on a live process.
    const SCRIPTED_PID: u32 = 424242;

    /// Scripted post-collection state: one scanned member plus one
    /// provider-bearing reconciled module and one swept attribution, so
    /// exhaustion twins can prove bound and attributed facts survive.
    /// Pure: nothing reads `/proc`. `work_units` selects the shared
    /// allowance (0 exhausts the final charge deterministically). The
    /// walk roll stays empty by construction (no walk ran), so a
    /// healthy-budget twin still notes `ScanIncomplete`.
    fn scripted_collection(work_units: usize) -> CgroupCollection {
        let (_fixture, root) = fixture(1);
        let member = MemberResult {
            pid: SCRIPTED_PID,
            view: crate::process::ProcessViewId(0),
            status: MemberStatus::Scanned,
            work_disposition: MemberWorkDisposition::NoBudgetStop,
            own_work: 0,
            generation: None,
            complete_scan: None,
            application: crate::inspect_identity::InspectApplicationResult::Unknown(
                crate::inspect_identity::InspectIdentityUnknown::NotExamined,
            ),
            mapping_scan_completed: false,
            hints_examined: false,
            modules: Vec::new(),
            examined: Vec::new(),
            pins: crate::discovery::identity::PinnedObjects::empty(),
            gaps: Vec::new(),
            scan_ms: 0,
        };
        let collection = Collection {
            enumerated: vec![SCRIPTED_PID],
            selected: vec![SCRIPTED_PID],
            cap: 32,
            cap_hit: false,
            members: vec![member],
            scope_gaps: Vec::new(),
            proc_list_failed: false,
            sweep: Vec::new(),
            sweep_unavailable: BTreeSet::new(),
            budget: crate::discovery::scan::CaptureWorkBudget::default(),
            digests: BTreeMap::new(),
            generations: BTreeMap::new(),
        };
        let scanned = crate::discovery::scan::ScannedModule {
            mapped_identity: None,
            key_is_identity: false,
            view: crate::process::ProcessViewId(0),
            mount_namespace: crate::process::MountNamespaceId {
                device: 0,
                inode: 0,
            },
            key: p11scope_manifest::maps::ObjectKey {
                device: p11scope_manifest::maps::Device { major: 8, minor: 1 },
                inode: 4242,
            },
            double_loaded: false,
            module_hint: None,
            same_file_loads: 1,
            pre_copy_up: None,
            path: "/usr/lib/test-provider.so".to_string(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            table_decode_attempted: false,
            decoder_abi: None,
            exports: Vec::new(),
            tables: Vec::new(),
            interfaces: Vec::new(),
        };
        let module = crate::discovery::identity::ReconciledModule {
            scanned,
            object: crate::discovery::identity::PinnedObjectId(7),
            entry_objects: Vec::new(),
            forward_verified: Vec::new(),
            exports: std::sync::Arc::from([]),
            getter_present: false,
            witness_fault: false,
        };
        let bound = Bound {
            aggregate: crate::discovery::identity::PinnedObjects::empty(),
            reconciled: vec![(SCRIPTED_PID, crate::process::ProcessViewId(0), module)],
            unresolved: Vec::new(),
            bind_gaps: Vec::new(),
            count_manifests: Vec::new(),
        };
        let swept = crate::discovery::sweep_attribution::SweptMember {
            pid: SCRIPTED_PID,
            start_time: 12345,
            exe: crate::discovery::caller_registry::ExeIdentity {
                dev: 1,
                ino: 2,
                mtime_secs: 0,
                mtime_nanos: 0,
                path: Some("/bin/sleep".to_string()),
            },
            objects: Vec::new(),
            unexamined: 0,
        };
        let attributed = Attributed {
            attribution: crate::discovery::sweep_attribution::SweepAttribution {
                members: vec![swept],
                ..Default::default()
            },
            refused: Vec::new(),
            changed: Vec::new(),
        };
        let limits = CgroupWalkLimits {
            work_units,
            ..Default::default()
        };
        let work = SharedCollectionWork::new(
            limits,
            CollectionControl::new(None),
            CgroupFence::default().issue(),
        );
        CgroupCollection {
            root,
            state: CgroupWalkState::default(),
            originals: BTreeMap::new(),
            locators: BTreeMap::new(),
            collection: Some(collection),
            bound: Some(bound),
            attributed: Some(attributed),
            policy: policy(),
            admission_scope: crate::plan::AdmissionScope::Shared,
            work,
            outcome: ScopedCollectionOutcome::Complete,
            end: None,
            ready: BTreeSet::new(),
            invalidated: BTreeSet::new(),
            eligible: BTreeSet::new(),
            timings: Default::default(),
            observer: None,
        }
    }

    /// B1/B121 cgroup twin: a pipe-blocked scoped job past an operator stop
    /// abandons (detached, never joined) instead of hanging the wait. After
    /// the release the worker exits on a scripted collection, so no thread
    /// leaks; the abandonment itself carries no collection. The timeout
    /// thread fails a regression to an unbounded wait instead of hanging
    /// the suite.
    #[test]
    fn cgroup_wedged_worker_abandons_after_an_operator_stop() {
        use std::os::fd::FromRawFd as _;
        let mut fds = [0 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0, "pipe works");
        let read_fd = fds[0];
        // SAFETY: `pipe` returned two owned FDs; the write end moves into the File.
        let write = unsafe { std::fs::File::from_raw_fd(fds[1]) };
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let outcome = crate::inventory_capture::collect_cgroup_off_thread(
                Box::new(move || {
                    let mut byte = [0u8; 1];
                    let _ =
                        unsafe { libc::read(read_fd, byte.as_mut_ptr() as *mut libc::c_void, 1) };
                    scripted_collection(CgroupWalkLimits::default().work_units)
                }),
                std::time::Duration::from_millis(1),
                &mut || {},
                None,
                &|| true,
                std::time::Duration::from_millis(50),
                std::time::Duration::from_millis(50),
                &crate::scope::inventory_cgroup::CollectionProgress::new(),
            );
            let _ = done_tx.send(outcome);
        });
        let outcome = done_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the wait stays bounded");
        drop(write);
        assert!(
            matches!(
                outcome,
                crate::inventory_capture::CollectionOutcome::Abandoned(
                    crate::inventory_capture::CollectionAbandonCause::OperatorStop
                )
            ),
            "a wedged scoped worker abandons after a stop"
        );
    }

    /// Cgroup twin of the domination pin: the job wedges on an inner
    /// `thread::scope` join (the sharded-work shape) and the wait still
    /// abandons; after the release the detached worker drains.
    #[test]
    fn cgroup_scoped_worker_wedge_abandons_after_an_operator_stop() {
        use std::os::fd::FromRawFd as _;
        let mut fds = [0 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0, "pipe works");
        let read_fd = fds[0];
        // SAFETY: `pipe` returned two owned FDs; the write end moves into the File.
        let write = unsafe { std::fs::File::from_raw_fd(fds[1]) };
        let drained = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let drained_by_worker = std::sync::Arc::clone(&drained);
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let outcome = crate::inventory_capture::collect_cgroup_off_thread(
                Box::new(move || {
                    std::thread::scope(|scope| {
                        scope.spawn(|| {
                            let mut byte = [0u8; 1];
                            let _ = unsafe {
                                libc::read(read_fd, byte.as_mut_ptr() as *mut libc::c_void, 1)
                            };
                        });
                    });
                    drained_by_worker.store(true, std::sync::atomic::Ordering::SeqCst);
                    scripted_collection(CgroupWalkLimits::default().work_units)
                }),
                std::time::Duration::from_millis(1),
                &mut || {},
                None,
                &|| true,
                std::time::Duration::from_millis(50),
                std::time::Duration::from_millis(50),
                &crate::scope::inventory_cgroup::CollectionProgress::new(),
            );
            let _ = done_tx.send(outcome);
        });
        let outcome = done_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the wait stays bounded");
        assert!(
            matches!(
                outcome,
                crate::inventory_capture::CollectionOutcome::Abandoned(
                    crate::inventory_capture::CollectionAbandonCause::OperatorStop
                )
            ),
            "a wedged inner scope abandons after a stop"
        );
        drop(write);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !drained.load(std::sync::atomic::Ordering::SeqCst) {
            assert!(
                std::time::Instant::now() < deadline,
                "the detached worker drains after the release"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    /// The scripted facts both budget shapes must lower identically: the
    /// reconciled provider object with its exact pid mapping and
    /// unresolved verdict (the empty aggregate cannot summarize the
    /// scripted pin, so `assemble` takes its degraded record path), the
    /// swept attribution count, and the scanned member row.
    fn assert_scripted_catalog(catalog: &crate::inspect_system::Catalog) {
        assert_eq!(
            catalog
                .processes
                .iter()
                .map(|process| (process.pid, process.status.clone()))
                .collect::<Vec<_>>(),
            vec![(SCRIPTED_PID, MemberStatus::Scanned)],
            "the scripted member lowers"
        );
        assert_eq!(catalog.enumerated, 1, "the scripted roll lowers");
        assert_eq!(catalog.selected, 1, "the scripted selection lowers");
        assert_eq!(catalog.scanned, 1, "the scripted scan count lowers");
        assert_eq!(
            catalog.objects.len(),
            1,
            "the reconciled module lowers to one object"
        );
        let object = &catalog.objects[0];
        assert_eq!(object.path, "/usr/lib/test-provider.so");
        assert_eq!(
            object.mappings,
            vec![(SCRIPTED_PID, Some(crate::process::ProcessViewId(0)))],
            "the object maps the scripted member view"
        );
        assert_eq!(
            object.observations.len(),
            1,
            "the object carries its deep-scan observation"
        );
        assert_eq!(object.observations[0].pid, SCRIPTED_PID);
        assert_eq!(
            object.observations[0].path, "/usr/lib/test-provider.so",
            "the observation names the scripted module"
        );
        assert_eq!(
            object.admission,
            crate::inspect_system::AdmissionRecord::Unresolved {
                reasons: vec![
                    "pinned identity retired during aggregation; it was not attached".to_string()
                ]
            },
            "the unresolvable pin degrades, never vanishes"
        );
        assert_eq!(catalog.maps_matched, 1, "the swept attribution lowers");
    }

    #[test]
    fn catalog_exhaustion_keeps_provider_bound_facts() {
        // Data-rich twin: with a reconciled provider module and a swept
        // attribution already collected, final-charge exhaustion keeps
        // the bound and attributed facts beside the members; the
        // transaction still incompletes with the work-limit stop.
        let mut collection = scripted_collection(0);
        let catalog = collection.catalog(&BTreeSet::from([SCRIPTED_PID]));
        assert_scripted_catalog(&catalog);
        assert_eq!(
            collection.outcome(),
            ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::Membership(
                CgroupIncomplete::WorkLimit
            )),
            "the exhaustion gap still stages"
        );
    }

    #[test]
    fn catalog_scripted_facts_kept_with_work_left() {
        // Healthy-budget twin: the same scripted facts lower identically
        // when the final charge succeeds. The outcome notes
        // `ScanIncomplete` (not `Complete`) because the scripted
        // collection skips the walk, leaving the originals roll empty.
        let mut collection = scripted_collection(CgroupWalkLimits::default().work_units);
        let catalog = collection.catalog(&BTreeSet::from([SCRIPTED_PID]));
        assert_scripted_catalog(&catalog);
        assert_eq!(
            collection.outcome(),
            ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::ScanIncomplete),
            "the skipped walk discloses its incomplete roll"
        );
    }

    #[test]
    fn operator_stop_after_traversal_interrupts_later_collection_stages() {
        let child =
            crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
        let (_fixture, root) = fixture(child.id());
        let request = request(root);
        let control = request.control.clone();
        let collection = collect_with(
            request,
            &[],
            &HookRegistry::default(),
            policy(),
            &mut |stage| {
                if stage == CollectionStage::Traversed {
                    control.cancel();
                }
            },
        );
        assert_eq!(
            collection
                .collection
                .as_ref()
                .unwrap()
                .budget
                .attempted_io_bytes(),
            0
        );
        assert_eq!(
            collection.outcome(),
            ScopedCollectionOutcome::Cancelled(CollectionStop::OperatorStop)
        );
    }

    #[test]
    fn deadline_inside_deep_scan_cannot_produce_a_complete_receipt() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let child =
            crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
        let pid = child.id();
        let (_fixture, root) = fixture(pid);
        let armed = Arc::new(AtomicBool::new(false));
        let checks = Arc::new(AtomicUsize::new(0));
        let clock_armed = armed.clone();
        let clock_checks = checks.clone();
        let now = std::time::Instant::now();
        let later = now + std::time::Duration::from_secs(1);
        let mut request = request(root);
        request.control = CollectionControl::with_clock(Some(later), move || {
            if clock_armed.load(Ordering::SeqCst)
                && clock_checks.fetch_add(1, Ordering::SeqCst) >= 3
            {
                later
            } else {
                now
            }
        });
        let collection = collect_with(
            request,
            &[],
            &HookRegistry::default(),
            policy(),
            &mut |stage| {
                if stage == CollectionStage::DeepScan {
                    armed.store(true, Ordering::SeqCst);
                }
            },
        );
        assert!(
            checks.load(Ordering::SeqCst) >= 4,
            "deadline was polled inside the real scanner, after the outer deep-scan check"
        );
        assert_eq!(
            collection.outcome(),
            ScopedCollectionOutcome::Cancelled(CollectionStop::Deadline)
        );
        assert!(
            collection
                .collection
                .as_ref()
                .unwrap()
                .members
                .iter()
                .all(|member| member.complete_scan.is_none())
        );
    }

    #[test]
    fn stop_before_confirmation_prevents_final_scope_authority() {
        let child =
            crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
        let pid = child.id();
        let (_fixture, root) = fixture(pid);
        let request = request(root);
        let control = request.control.clone();
        let mut collection = collect_with(
            request,
            &[],
            &HookRegistry::default(),
            policy(),
            &mut |stage| {
                if stage == CollectionStage::Confirm {
                    control.cancel();
                }
            },
        );
        assert!(
            collection
                .collection
                .as_ref()
                .unwrap()
                .budget
                .attempted_io_bytes()
                > 0,
            "actual deep scan ran before the stop"
        );
        sampled(&mut collection, pid);
        assert!(collection.permit(pid).is_none());
        assert_eq!(
            collection.outcome(),
            ScopedCollectionOutcome::Cancelled(CollectionStop::OperatorStop)
        );
    }

    #[test]
    fn deadline_after_a_returning_sweep_read_stops_later_member_work() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let first =
            crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
        let second =
            crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
        let (_fixture, root) = fixture(first.id());
        std::fs::write(
            _fixture.path().join("cgroup.procs"),
            format!("{}\n{}\n", first.id(), second.id()),
        )
        .unwrap();
        let armed = Arc::new(AtomicBool::new(false));
        let returned = Arc::new(AtomicBool::new(false));
        let clock_returned = returned.clone();
        let now = std::time::Instant::now();
        let deadline = now + std::time::Duration::from_secs(1);
        let mut request = request(root);
        request.max_scan_pids = Some(1);
        request.control = CollectionControl::with_clock(Some(deadline), move || {
            if clock_returned.load(Ordering::SeqCst) {
                deadline
            } else {
                now
            }
        });
        let mut entered_sweep = false;
        let entered_deep = Arc::new(AtomicBool::new(false));
        let reads = Arc::new(AtomicUsize::new(0));
        let deep_reads = Arc::new(AtomicUsize::new(0));
        let read_armed = armed.clone();
        let read_returned = returned.clone();
        let read_stage = entered_deep.clone();
        let read_count = reads.clone();
        let deep_read_count = deep_reads.clone();
        let collection = crate::discovery::scan::maps_read_test::observe(
            move |bytes| {
                if bytes > 0 {
                    read_count.fetch_add(1, Ordering::SeqCst);
                    if read_stage.load(Ordering::SeqCst) {
                        deep_read_count.fetch_add(1, Ordering::SeqCst);
                    }
                    if read_armed.load(Ordering::SeqCst) {
                        read_returned.store(true, Ordering::SeqCst);
                    }
                }
            },
            || {
                collect_with(
                    request,
                    &[],
                    &HookRegistry::default(),
                    policy(),
                    &mut |stage| {
                        if stage == CollectionStage::Sweep {
                            entered_sweep = true;
                            armed.store(true, Ordering::SeqCst);
                        }
                        if stage == CollectionStage::DeepScan {
                            entered_deep.store(true, Ordering::SeqCst);
                        }
                    },
                )
            },
        );
        assert!(
            returned.load(Ordering::SeqCst),
            "an actual maps read returned"
        );
        assert!(entered_sweep);
        assert!(
            collection
                .collection
                .as_ref()
                .unwrap()
                .budget
                .attempted_io_bytes()
                > 0,
            "at least one real sweep maps read returned before the stop"
        );
        assert_eq!(
            reads.load(Ordering::SeqCst),
            1,
            "no second member maps read after stop"
        );
        assert_eq!(
            deep_reads.load(Ordering::SeqCst),
            0,
            "no deep maps read after stop"
        );
        assert_eq!(
            collection.outcome(),
            ScopedCollectionOutcome::Cancelled(CollectionStop::Deadline)
        );
    }

    #[test]
    fn object_confirmation_stop_after_returning_metadata_blocks_next_check() {
        use std::os::unix::fs::MetadataExt;
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct ReturningChecks {
            file: File,
            control: CollectionControl,
            reads: AtomicUsize,
        }
        impl ObjectChecks for ReturningChecks {
            fn nonunique_inodes(&self, _: PinnedObjectId) -> Result<Option<&'static str>, String> {
                Ok(None)
            }
            fn unchanged(&self, _: PinnedObjectId) -> Result<bool, String> {
                self.file.metadata().map_err(|error| error.to_string())?;
                self.reads.fetch_add(1, Ordering::SeqCst);
                self.control.cancel();
                Ok(true)
            }
            fn mapped_identity(
                &self,
                _: PinnedObjectId,
            ) -> Result<crate::discovery::identity::MappedFile, String> {
                let metadata = self.file.metadata().map_err(|error| error.to_string())?;
                self.reads.fetch_add(1, Ordering::SeqCst);
                Ok(crate::discovery::identity::MappedFile {
                    identity: crate::discovery::identity::FileIdentity {
                        dev: metadata.dev(),
                        ino: metadata.ino(),
                    },
                    fs_magic: None,
                })
            }
        }
        let control = CollectionControl::new(None);
        let work = SharedCollectionWork::new(
            CgroupWalkLimits::default(),
            control.clone(),
            CgroupFence::default().issue(),
        );
        let checks = ReturningChecks {
            file: tempfile::tempfile().unwrap(),
            control,
            reads: AtomicUsize::new(0),
        };
        let controlled = ControlledObjectChecks {
            checks: &checks,
            work: &work,
        };
        assert_eq!(controlled.unchanged(PinnedObjectId(0)), Ok(true));
        assert!(controlled.mapped_identity(PinnedObjectId(0)).is_err());
        assert_eq!(checks.reads.load(Ordering::SeqCst), 1);
        assert_eq!(
            work.stopped(),
            Some(CollectionOutcome::Cancelled(CollectionStop::OperatorStop))
        );
    }

    #[test]
    fn stopped_prepared_collection_keeps_custody_but_never_authority() {
        let child =
            crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
        let pid = child.id();
        let (_fixture, root) = fixture(pid);
        let request = request(root);
        let control = request.control.clone();
        let mut collection = collect(request, &[], &HookRegistry::default(), policy());
        let original = collection.original_weak(pid).unwrap();
        control.cancel();
        sampled(&mut collection, pid);
        assert!(original.upgrade().is_some());
        assert!(collection.permit(pid).is_none());
        assert_eq!(
            collection.outcome(),
            ScopedCollectionOutcome::Cancelled(CollectionStop::OperatorStop)
        );
        drop(collection);
        assert!(original.upgrade().is_none());
    }

    #[test]
    fn unproven_member_gap_degrades_per_caller_without_incompleting_transaction() {
        use crate::discovery::overlay_witness::GAP_WITNESS_UNAVAILABLE;
        // Only the diagnosed Unavailable family is producible in scoped
        // collection (the witness early-outs before any query there):
        // the member scan ran to completion, so it degrades per caller
        // (JK-22: degrade, never stop) instead of marking the shared
        // transaction incomplete.
        for reason in [
            GAP_WITNESS_UNAVAILABLE,
            // The diagnosed scoped-collection variant from the failing
            // inventory-cgroup cell (overlay provider, witness deactivated).
            "original_file_unproven: kernel witness unavailable: scoped collection deactivates the kernel proof",
        ] {
            assert!(
                !member_gap_truncates_transaction(reason),
                "unproven proof outcome must not truncate its transaction: {reason}"
            );
        }
    }

    #[test]
    fn replaced_member_gap_degrades_per_caller_without_incompleting_transaction() {
        // Twin of the unproven test above: a member running a file
        // replaced on disk was scanned to completion; its
        // replaced-file gap stays on the member instead of marking
        // the shared transaction incomplete (which would suspend
        // every other member's tracking behind one upgraded
        // library). Reverting the exemption turns this RED.
        assert!(
            !member_gap_truncates_transaction(crate::discovery::scan::REPLACED_PROVIDER_REASON),
            "replaced-file gap must not truncate its transaction"
        );
    }

    #[test]
    fn cut_short_member_gaps_still_incomplete_their_transaction() {
        use crate::discovery::overlay_witness::{
            GAP_ANCHOR_BINDING_FAILED, GAP_BUDGET_EXHAUSTED, GAP_WITNESS_REFUSED,
        };
        use crate::discovery::scan::{
            IO_CEILING_REASON, MAPPING_CHANGED_REASON, SCAN_DEADLINE_REASON, WORK_CEILING_REASON,
        };
        // Twin: scans cut short (ceilings, deadlines, changed mappings,
        // guard mismatches, unknown reasons) keep failing closed, as do
        // the unproven outcomes scoped collection cannot produce today
        // (proven-stale, spent budget, failed anchor): if the witness
        // ever runs there, those outcomes must truncate, never silently
        // degrade.
        for reason in [
            IO_CEILING_REASON,
            WORK_CEILING_REASON,
            SCAN_DEADLINE_REASON,
            MAPPING_CHANGED_REASON,
            GAP_WITNESS_REFUSED,
            GAP_BUDGET_EXHAUSTED,
            GAP_ANCHOR_BINDING_FAILED,
            "opened object identity 1:2 inode 3 does not match mapped object 1:2 inode 4",
            // Owner rule 2026-11-09 (data-always): a deleted mapping may
            // still carry executable code, so it fails closed. (The
            // replaced-file gap degrades per caller instead; see
            // replaced_member_gap_degrades_per_caller_without_incompleting_transaction.)
            "deleted mapping",
            "some future unknown omission",
        ] {
            assert!(
                member_gap_truncates_transaction(reason),
                "cut-short signal must truncate its transaction: {reason}"
            );
        }
    }

    #[test]
    fn benign_member_gaps_stay_non_truncating() {
        use crate::discovery::scan::{
            HINT_NOT_MAPPED_REASON, NO_ABSOLUTE_PATHNAME_REASON, NO_TABLE_FOUND_MARKER,
        };
        // Twin: verified-absence vocabulary never truncated and still must not.
        let no_table = format!("libfoo.so: {NO_TABLE_FOUND_MARKER}; action suffix");
        for reason in [
            no_table.as_str(),
            HINT_NOT_MAPPED_REASON,
            NO_ABSOLUTE_PATHNAME_REASON,
            "ambiguous \\012 pathname",
            "non-UTF-8 pathname",
        ] {
            assert!(
                !member_gap_truncates_transaction(reason),
                "benign absence must not truncate its transaction: {reason}"
            );
        }
    }

    #[test]
    fn scripted_unproven_member_gap_keeps_transaction_complete() {
        // Call-site test: the CollectionWork-diagnosed unproven gap
        // flows through the real collect path without incompleting
        // the transaction. Reverting the call site to
        // `scan_skip_truncates` turns this RED.
        let child =
            crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
        let pid = child.id();
        let (_fixture, root) = fixture(pid);
        let mut req = request(root);
        req.scripted_member_gaps = vec![
            "original_file_unproven: kernel witness unavailable: scoped collection deactivates the kernel proof"
                .into(),
        ];
        let collection = collect(req, &[], &HookRegistry::default(), policy());
        assert_eq!(collection.member_pids().collect::<Vec<_>>(), vec![pid]);
        assert_eq!(collection.outcome(), ScopedCollectionOutcome::Complete);
    }

    #[test]
    fn scripted_ceiling_member_gap_incompletes_its_transaction() {
        // Twin: a cut-short gap through the same seam still
        // incompletes the transaction, proving the seam reaches the
        // fold (the unproven test above is not vacuous).
        use crate::discovery::scan::IO_CEILING_REASON;
        let child =
            crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
        let pid = child.id();
        let (_fixture, root) = fixture(pid);
        let mut req = request(root);
        req.scripted_member_gaps = vec![IO_CEILING_REASON.into()];
        let collection = collect(req, &[], &HookRegistry::default(), policy());
        assert_eq!(collection.member_pids().collect::<Vec<_>>(), vec![pid]);
        assert_eq!(
            collection.outcome(),
            ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::ScanIncomplete)
        );
    }

    #[test]
    fn scripted_replaced_member_gap_keeps_transaction_complete() {
        use crate::discovery::scan::REPLACED_PROVIDER_REASON;
        // Call-site test through the real collect path: one member
        // with the replaced-file gap beside a healthy member gives
        // a Complete transaction, the healthy member still
        // activates, and the gap stays on its own member.
        // Reverting the REPLACED exemption turns the outcome RED.
        let gapped_child =
            crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
        let healthy_child =
            crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
        let gapped = gapped_child.id();
        let healthy = healthy_child.id();
        let two = tempfile::tempdir().unwrap();
        std::fs::write(
            two.path().join("cgroup.procs"),
            format!("{gapped}\n{healthy}\n"),
        )
        .unwrap();
        let Scope::Cgroup { dir, .. } = crate::scope::cgroup(two.path()).unwrap() else {
            unreachable!()
        };
        let mut req = request(dir);
        req.scripted_member_gaps = vec![REPLACED_PROVIDER_REASON.into()];
        req.scripted_member_gaps_only = Some(gapped);
        let collection = collect(req, &[], &HookRegistry::default(), policy());
        let mut pids = collection.member_pids().collect::<Vec<_>>();
        pids.sort_unstable();
        let mut want = vec![gapped, healthy];
        want.sort_unstable();
        assert_eq!(pids, want);
        assert_eq!(collection.outcome(), ScopedCollectionOutcome::Complete);
        assert!(
            collection.preparation(healthy).is_some(),
            "the healthy member still activates"
        );
        let members = &collection
            .collection
            .as_ref()
            .expect("a collected transaction keeps its members")
            .members;
        let reasons = |pid: u32| {
            members
                .iter()
                .find(|member| member.pid == pid)
                .expect("both members were scanned")
                .gaps
                .iter()
                .map(|gap| gap.reason.as_str())
                .collect::<Vec<_>>()
        };
        assert!(
            reasons(gapped).contains(&REPLACED_PROVIDER_REASON),
            "the gap stays on its own member"
        );
        assert!(
            !reasons(healthy).contains(&REPLACED_PROVIDER_REASON),
            "the gap never leaks to the healthy member"
        );
    }

    /// Capped selection classifies each kernel-thread candidate once,
    /// one charged credit per stat read, and reads nothing once the
    /// shared work is spent: at the 64/65 boundary 64 credits read 64
    /// stats; with no credit left it reads none.
    #[test]
    fn capped_selection_charges_each_stat_read_once() {
        let sweep: crate::discovery::engine::SweepSnapshots =
            (1..=65u32).map(|pid| (pid, Vec::new())).collect();
        for allowed in [64usize, 0] {
            let mut reads = 0usize;
            let mut charges = 0usize;
            let mut budget = CaptureWorkBudget::default();
            let _ = super::capped_member_selection(
                &sweep,
                &BTreeSet::new(),
                64,
                &mut budget,
                &mut |_| {
                    reads += 1;
                    Err(std::io::Error::from(std::io::ErrorKind::NotFound))
                },
                &mut || {
                    if charges < allowed {
                        charges += 1;
                        true
                    } else {
                        false
                    }
                },
            );
            assert_eq!(
                reads, allowed,
                "one charged read per candidate ({allowed} credits)"
            );
        }
    }

    /// The capped census reads one charged stat per member, stops once
    /// the verdict is known, reads nothing under the raw cap, and reads
    /// nothing more once credits run out (answering over-cap).
    #[test]
    fn charged_census_reads_within_credits_and_stops_at_the_verdict() {
        let pids: Vec<u32> = (1..=70).collect();
        for (allowed, cap, expect_reads, expect) in [
            (usize::MAX, 64usize, 65usize, true),
            (10, 64, 10, true),
            (0, 64, 0, true),
            (usize::MAX, 70, 0, false),
        ] {
            let mut reads = 0usize;
            let mut charges = 0usize;
            let verdict = super::charged_census_over_cap(
                &pids,
                cap,
                &mut |_| {
                    reads += 1;
                    true
                },
                &mut || {
                    if charges < allowed {
                        charges += 1;
                        true
                    } else {
                        false
                    }
                },
            );
            assert_eq!(verdict, expect, "credits {allowed}, cap {cap}");
            assert_eq!(reads, expect_reads, "credits {allowed}, cap {cap}");
        }
    }
}
