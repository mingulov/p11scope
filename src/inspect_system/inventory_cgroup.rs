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
mod tests;
