//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Private same-Session executable proof custody; disabled until trace wiring.

use super::{CapturePolicy, Scope, Session};
use crate::discovery::caller_registry::ExeIdentity;
use crate::events::{DiscoveryDomain, EventsDomain};
use crate::process::{ProcessViewId, ViewAdmission};
use crate::semantics::ProcessKey;
use p11scope_ebpf_common::{DiscoveryRecord, Event};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

const ENTRY_CAP: usize = 16384;
const PATH_CAP: usize = 8 * 1024 * 1024;
const IMAGE_PATH_CAP: usize = 4096;
const SAMPLE_WORK_BYTES: usize = 16384;
const CGROUP_REGISTRATION_LEASE_NS: u64 = 60_000_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TraceProofUnknown {
    NotSeeded,
    AfterEvent,
    ExecChanged,
    LifecycleLoss,
    DomainMismatch,
    NamespaceMismatch,
    TargetGone,
    Unreadable,
    ProofPending,
    Budget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct SeedId(u64);

#[derive(Clone, Copy)]
enum CoveredScope {
    Pid(u32),
    System,
    Cgroup,
}

/// Parent-only initialization follows successful frozen scope/lifecycle activation.
#[derive(Clone, Copy)]
pub(super) struct TraceCoverage {
    scope: CoveredScope,
    started_ns: u64,
}
impl TraceCoverage {
    pub(super) fn after_activation(scope: &Scope, started_ns: Option<u64>) -> Option<Self> {
        Some(Self {
            scope: match scope {
                Scope::Pid(pid) => CoveredScope::Pid(*pid),
                Scope::System => CoveredScope::System,
                Scope::Cgroup { .. } => CoveredScope::Cgroup,
            },
            started_ns: started_ns?,
        })
    }
}

#[derive(Clone)]
pub(crate) struct ProofSession {
    authority: Arc<Authority>,
}

/// Non-Clone charge; retained through transfer, then returned once on drop.
pub(crate) struct EntryReservation {
    authority: Arc<Authority>,
    id: SeedId,
    bytes: usize,
    epoch: u64,
}
#[cfg(test)]
type PendingTimesSnapshot = (SeedId, u64, u64, Option<(ProcessKey, u64, u64)>);
impl ProofSession {
    fn new(
        events: EventsDomain,
        discovery: DiscoveryDomain,
        coverage: TraceCoverage,
        numbering_agrees: bool,
    ) -> Self {
        Self {
            authority: Arc::new(Authority {
                events,
                discovery,
                coverage,
                numbering_agrees,
                ledger: Mutex::new(ProofLedger::default()),
                cgroup_clock: std::sync::atomic::AtomicU64::new(0),
                #[cfg(test)]
                clock: std::sync::atomic::AtomicU64::new(100),
                #[cfg(test)]
                clock_calls: std::sync::atomic::AtomicU64::new(0),
            }),
        }
    }
    fn ledger(&self) -> Result<MutexGuard<'_, ProofLedger>, TraceProofUnknown> {
        self.authority
            .ledger
            .lock()
            .map_err(|_| TraceProofUnknown::Unreadable)
    }
    pub(crate) fn reserve(&self, bytes: usize) -> Result<EntryReservation, TraceProofUnknown> {
        let mut ledger = self.ledger()?;
        if ledger.exhausted {
            return Err(TraceProofUnknown::LifecycleLoss);
        }
        let total = ledger
            .path_bytes
            .checked_add(bytes)
            .ok_or(TraceProofUnknown::Budget)?;
        if ledger.entries >= ENTRY_CAP || total > PATH_CAP {
            return Err(TraceProofUnknown::Budget);
        }
        let next = match ledger.next_seed.checked_add(1) {
            Some(next) if next != u64::MAX => next,
            _ => {
                ledger.exhausted = true;
                return Err(TraceProofUnknown::Budget);
            }
        };
        ledger.next_seed = next;
        ledger.entries += 1;
        ledger.path_bytes = total;
        Ok(EntryReservation {
            authority: self.authority.clone(),
            id: SeedId(next),
            bytes,
            epoch: ledger.loss_epoch,
        })
    }
    fn owns(&self, entry: &EntryReservation) -> bool {
        Arc::ptr_eq(&self.authority, &entry.authority)
    }
    pub(crate) fn owns_verified(&self, receipt: &VerifiedTraceSeed) -> bool {
        self.owns(&receipt.seed.entry)
    }
    #[cfg(test)]
    pub(crate) fn usage(&self) -> (usize, usize) {
        let ledger = self
            .authority
            .ledger
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        (ledger.entries, ledger.path_bytes)
    }
}
impl EntryReservation {
    fn grow_work(&mut self) -> Result<(), TraceProofUnknown> {
        let mut ledger = self
            .authority
            .ledger
            .lock()
            .map_err(|_| TraceProofUnknown::Unreadable)?;
        if ledger.exhausted || ledger.loss_epoch != self.epoch {
            return Err(TraceProofUnknown::LifecycleLoss);
        }
        let extra = SAMPLE_WORK_BYTES
            .checked_sub(self.bytes)
            .ok_or(TraceProofUnknown::Budget)?;
        let total = ledger
            .path_bytes
            .checked_add(extra)
            .ok_or(TraceProofUnknown::Budget)?;
        if total > PATH_CAP {
            return Err(TraceProofUnknown::Budget);
        }
        ledger.path_bytes = total;
        self.bytes = SAMPLE_WORK_BYTES;
        Ok(())
    }
    fn shrink(&mut self, bytes: usize) -> Result<(), TraceProofUnknown> {
        if bytes > self.bytes || bytes > IMAGE_PATH_CAP {
            return Err(TraceProofUnknown::Budget);
        }
        let mut ledger = self
            .authority
            .ledger
            .lock()
            .map_err(|_| TraceProofUnknown::Unreadable)?;
        ledger.path_bytes -= self.bytes - bytes;
        self.bytes = bytes;
        Ok(())
    }
}
impl Drop for EntryReservation {
    fn drop(&mut self) {
        // Poison denies all proof, but cannot strand bounded accounting on cleanup.
        let mut ledger = self
            .authority
            .ledger
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        ledger.remove(self.id);
        ledger.entries -= 1;
        ledger.path_bytes -= self.bytes;
    }
}

fn checked_cookie(
    has_original: bool,
    mut exited: impl FnMut() -> Result<bool, ()>,
    lookup: impl FnOnce() -> Result<Option<u64>, ()>,
) -> Result<u64, TraceProofUnknown> {
    if !has_original {
        return Err(TraceProofUnknown::Unreadable);
    }
    if exited().map_err(|_| TraceProofUnknown::Unreadable)? {
        return Err(TraceProofUnknown::TargetGone);
    }
    let cookie = lookup().map_err(|_| TraceProofUnknown::Unreadable)?;
    if exited().map_err(|_| TraceProofUnknown::Unreadable)? {
        return Err(TraceProofUnknown::TargetGone);
    }
    cookie
        .filter(|cookie| *cookie != 0)
        .ok_or(TraceProofUnknown::Unreadable)
}

#[derive(Clone, Copy)]
struct Witness {
    key: ProcessKey,
    event_ns: u64,
    copied_ns: u64,
}
impl ProofSession {
    pub(crate) fn now(&self) -> Option<u64> {
        #[cfg(test)]
        {
            self.authority
                .clock_calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let now = self
                .authority
                .clock
                .load(std::sync::atomic::Ordering::Relaxed);
            (now != u64::MAX).then_some(now)
        }
        #[cfg(not(test))]
        {
            super::monotonic_ns()
        }
    }
    pub(crate) fn same_allocation(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.authority, &other.authority)
    }
    pub(crate) fn can_seed(
        &self,
        view: &crate::process::ProcessView,
    ) -> Result<(), TraceProofUnknown> {
        if !self.authority.numbering_agrees {
            return Err(TraceProofUnknown::NamespaceMismatch);
        }
        match self.authority.coverage.scope {
            CoveredScope::Cgroup => return Err(TraceProofUnknown::ProofPending),
            CoveredScope::Pid(pid) if pid != view.pid() => {
                return Err(TraceProofUnknown::ProofPending);
            }
            _ => {}
        }
        view.retained_pin()
            .pidfd()
            .map_err(|_| TraceProofUnknown::Unreadable)?;
        view.start_time().ok_or(TraceProofUnknown::Unreadable)?;
        let ledger = self.ledger()?;
        if ledger.exhausted {
            return Err(TraceProofUnknown::LifecycleLoss);
        }
        if ledger.pids.contains_key(&view.pid()) {
            return Err(TraceProofUnknown::ProofPending);
        }
        if ledger.entries >= ENTRY_CAP || ledger.path_bytes > PATH_CAP - SAMPLE_WORK_BYTES {
            return Err(TraceProofUnknown::Budget);
        }
        Ok(())
    }
    pub(crate) fn has_baseline(&self) -> bool {
        self.ledger()
            .is_ok_and(|ledger| !ledger.exhausted && ledger.health.is_some())
    }
    pub(crate) fn seed_status(
        &self,
        seed: &TraceSeed,
        view: &crate::process::ProcessView,
    ) -> Result<(bool, bool), TraceProofUnknown> {
        if !self.owns(&seed.entry)
            || view.id() != seed.view
            || !view.view_admission().same_allocation(&seed.admission)
        {
            return Err(TraceProofUnknown::TargetGone);
        }
        let ledger = self.ledger()?;
        let slot = ledger
            .pending
            .get(&seed.id())
            .ok_or(TraceProofUnknown::NotSeeded)?;
        if let Some(reason) = ledger.slot_problem(slot) {
            return Err(reason);
        }
        Ok((
            slot.witness.is_some() && slot.armed.is_none(),
            slot.armed
                .is_some_and(|armed| !ledger.health.is_some_and(|(start, _)| start > armed)),
        ))
    }
    pub(crate) fn confirm(
        &self,
        seed: &TraceSeed,
        view: &crate::process::ProcessView,
        cookie: u64,
    ) -> Result<(), TraceProofUnknown> {
        self.seed_status(seed, view)?;
        #[cfg(test)]
        let completed = Some(self.test_tick());
        #[cfg(not(test))]
        let completed = self.now();
        self.arm(
            seed,
            cookie,
            completed.ok_or(TraceProofUnknown::Unreadable)?,
        )
    }
    /// Final receipt construction stays here, and rechecks the ledger atomically.
    pub(crate) fn verified(
        &self,
        seed: TraceSeed,
        view: &crate::process::ProcessView,
    ) -> Result<VerifiedTraceSeed, TraceProofUnknown> {
        self.seed_status(&seed, view)?;
        let key = {
            let mut ledger = self.ledger()?;
            let slot = ledger
                .pending
                .get(&seed.id())
                .ok_or(TraceProofUnknown::NotSeeded)?;
            if let Some(reason) = ledger.slot_problem(slot) {
                return Err(reason);
            }
            let (Some(witness), Some(armed)) = (slot.witness, slot.armed) else {
                return Err(TraceProofUnknown::ProofPending);
            };
            if !ledger.health.is_some_and(|(start, _)| start > armed)
                || !ledger.horizon.is_some_and(|start| start > armed)
            {
                return Err(TraceProofUnknown::ProofPending);
            }
            let key = witness.key;
            ledger.remove(seed.id());
            key
        };
        Ok(VerifiedTraceSeed { seed, key })
    }
    pub(crate) fn ready_to_transfer(&self, seed: &TraceSeed) -> Result<bool, TraceProofUnknown> {
        self.ready(seed).map(|key| key.is_some())
    }
    fn register(
        &self,
        entry: EntryReservation,
        pid: u32,
        view: ProcessViewId,
        admission: ViewAdmission,
        identity: ExeIdentity,
        interval: SampleInterval,
    ) -> Result<TraceSeed, TraceProofUnknown> {
        let SampleInterval { start, completed } = interval;
        if !self.owns(&entry) {
            return Err(TraceProofUnknown::DomainMismatch);
        }
        if !self.authority.numbering_agrees {
            return Err(TraceProofUnknown::NamespaceMismatch);
        }
        match self.authority.coverage.scope {
            CoveredScope::Cgroup => return Err(TraceProofUnknown::ProofPending),
            CoveredScope::Pid(selected) if selected != pid => {
                return Err(TraceProofUnknown::ProofPending);
            }
            _ => {}
        }
        if start < self.authority.coverage.started_ns || completed < start {
            return Err(TraceProofUnknown::Unreadable);
        }
        let path = identity
            .path
            .as_deref()
            .filter(|path| !path.is_empty())
            .ok_or(TraceProofUnknown::Unreadable)?;
        if path.len() > IMAGE_PATH_CAP || path.len() != entry.bytes {
            return Err(TraceProofUnknown::Budget);
        }
        {
            let mut ledger = self.ledger()?;
            if ledger.exhausted || entry.epoch != ledger.loss_epoch {
                return Err(TraceProofUnknown::LifecycleLoss);
            }
            let (_, baseline_end) = ledger.health.ok_or(TraceProofUnknown::Unreadable)?;
            if start <= baseline_end {
                return Err(TraceProofUnknown::ProofPending);
            }
            if ledger.pids.get(&pid).is_some_and(|id| *id != entry.id) {
                return Err(TraceProofUnknown::ProofPending);
            }
            let epoch = ledger.loss_epoch;
            if let Some(slot) = ledger.pending.get_mut(&entry.id) {
                if let Some(reason) = slot.problem {
                    return Err(reason);
                }
                let PendingTiming::PidSystem { eligible_after, .. } = &mut slot.timing else {
                    return Err(TraceProofUnknown::DomainMismatch);
                };
                *eligible_after = completed.max(self.authority.coverage.started_ns);
            } else {
                ledger.pending.insert(
                    entry.id,
                    PendingSlot {
                        pid,
                        timing: PendingTiming::PidSystem {
                            sample_start: start,
                            eligible_after: completed.max(self.authority.coverage.started_ns),
                        },
                        epoch,
                        witness: None,
                        armed: None,
                        problem: None,
                    },
                );
            }
            ledger.pids.insert(pid, entry.id);
        }
        Ok(TraceSeed {
            entry,
            identity,
            view,
            admission,
            sample_completed: completed,
        })
    }
    #[cfg(test)]
    fn health(
        &self,
        loss: Result<u64, TraceProofUnknown>,
        start: Option<u64>,
        completed: Option<u64>,
    ) -> Result<(), TraceProofUnknown> {
        let mut ledger = self.ledger()?;
        let epoch = ledger.observe_loss(loss)?;
        Self::complete_health(&mut ledger, epoch, start, completed)
    }
    fn complete_health(
        ledger: &mut ProofLedger,
        observed_epoch: u64,
        start: Option<u64>,
        completed: Option<u64>,
    ) -> Result<(), TraceProofUnknown> {
        if ledger.exhausted || ledger.loss_epoch != observed_epoch {
            return Err(TraceProofUnknown::LifecycleLoss);
        }
        let (Some(start), Some(completed)) = (start, completed) else {
            ledger.advance_epoch();
            return Err(TraceProofUnknown::Unreadable);
        };
        if completed < start {
            ledger.exhausted = true;
            ledger.health = None;
            return Err(TraceProofUnknown::Unreadable);
        }
        ledger.health = Some((start, completed));
        Ok(())
    }
    fn call(&self, pid: u32, timestamp: u64, cookie: u64, exec: u64, copied: Option<u64>) {
        let Ok(mut ledger) = self.ledger() else {
            return;
        };
        let Some(id) = ledger.pids.get(&pid).copied() else {
            return;
        };
        let key = ProcessKey::history(self.authority.events.id(), cookie, exec, pid);
        if let Some(accepted) = ledger.accepted.get_mut(&id) {
            if key == accepted.key {
                return;
            }
            if cookie != accepted.key.generation {
                let view = accepted.view;
                ledger.pids.remove(&pid);
                ledger.cgroup_views.remove(&view);
            } else if exec > accepted.key.exec_id
                && let Some(copy) = copied.filter(|copy| *copy >= timestamp)
            {
                accepted.requested_after =
                    Some(accepted.requested_after.map_or(copy, |old| old.max(copy)));
            }
            return;
        }
        let accepted_id = ledger.accepted_keys.get(&key).copied();
        let Some(slot) = ledger.pending.get_mut(&id) else {
            return;
        };
        let eligible_after = match slot.timing {
            PendingTiming::PidSystem { eligible_after, .. } => eligible_after,
            PendingTiming::Cgroup { registered_ns, .. } => registered_ns,
        };
        if timestamp <= eligible_after || slot.problem.is_some() {
            return;
        }
        let Some(copied) = copied.filter(|copied| *copied >= timestamp) else {
            slot.problem = Some(TraceProofUnknown::Unreadable);
            return;
        };
        if cookie == 0 || (self.is_cgroup() && self.authority.events.id() == 0) {
            slot.problem = Some(TraceProofUnknown::Unreadable);
            return;
        }
        if let PendingTiming::Cgroup {
            deadline,
            state,
            view,
            ..
        } = &mut slot.timing
        {
            if copied >= *deadline {
                slot.problem = Some(TraceProofUnknown::AfterEvent);
                return;
            }
            if let Some(first) = slot.witness {
                if first.key.generation != cookie {
                    slot.problem = Some(TraceProofUnknown::TargetGone);
                } else if first.key != key {
                    if timestamp == 0 {
                        slot.problem = Some(TraceProofUnknown::Unreadable);
                    } else if timestamp >= first.event_ns {
                        state.contradiction = Some(
                            state
                                .contradiction
                                .map_or(timestamp, |old| old.min(timestamp)),
                        );
                        if state
                            .second
                            .is_some_and(|upper| timestamp <= upper.event_ns)
                        {
                            slot.problem = Some(TraceProofUnknown::ExecChanged);
                        }
                    }
                } else if state.second.is_none()
                    && state.completed.is_some_and(|end| timestamp > end)
                {
                    state.second = Some(Witness {
                        key,
                        event_ns: timestamp,
                        copied_ns: copied,
                    });
                    if state
                        .contradiction
                        .is_some_and(|change| change <= timestamp)
                    {
                        slot.problem = Some(TraceProofUnknown::ExecChanged);
                    }
                }
            } else if let Some(accepted) = accepted_id {
                // Exact retained keys suppress a redundant sample even after
                // interest moved. Mapping updates never replace the key index.
                state.redundant = Some(accepted);
                let view_id = *view;
                let admission = ledger.cgroup_views.get(&view_id).map(|(_, a)| a.clone());
                if let Some(admission) = admission {
                    ledger.cgroup_views.insert(view_id, (accepted, admission));
                    ledger.pids.insert(pid, accepted);
                }
            } else {
                slot.witness = Some(Witness {
                    key,
                    event_ns: timestamp,
                    copied_ns: copied,
                });
            }
            return;
        }
        if let Some(witness) = slot.witness {
            if witness.key.generation != cookie {
                slot.problem = Some(TraceProofUnknown::DomainMismatch);
            } else if witness.key.exec_id != exec {
                slot.problem = Some(TraceProofUnknown::ExecChanged);
            }
        } else {
            slot.witness = Some(Witness {
                key,
                event_ns: timestamp,
                copied_ns: copied,
            });
        }
    }
    fn lifecycle(&self, pid: u32, timestamp: u64, exec: bool) {
        let Ok(mut ledger) = self.ledger() else {
            return;
        };
        let Some(id) = ledger.pids.get(&pid).copied() else {
            return;
        };
        if ledger.accepted.contains_key(&id) {
            if !exec {
                let view = ledger.accepted[&id].view;
                ledger.pids.remove(&pid);
                ledger.cgroup_views.remove(&view);
            }
            return;
        }
        let Some(slot) = ledger.pending.get_mut(&id) else {
            return;
        };
        if let PendingTiming::Cgroup { state, .. } = &mut slot.timing {
            if !exec {
                slot.problem = Some(TraceProofUnknown::TargetGone);
            } else if timestamp == 0 {
                slot.problem = Some(TraceProofUnknown::Unreadable);
            } else if slot
                .witness
                .is_some_and(|first| timestamp >= first.event_ns)
            {
                state.contradiction = Some(
                    state
                        .contradiction
                        .map_or(timestamp, |old| old.min(timestamp)),
                );
                if state
                    .second
                    .is_some_and(|upper| timestamp <= upper.event_ns)
                {
                    slot.problem = Some(TraceProofUnknown::ExecChanged);
                }
            }
            return;
        }
        if timestamp >= slot.timing.start() && slot.problem.is_none() {
            slot.problem = Some(if exec {
                TraceProofUnknown::ExecChanged
            } else {
                TraceProofUnknown::TargetGone
            });
        }
    }
    fn empty(&self, start: Option<u64>, complete: bool) {
        if !complete {
            return;
        }
        let Ok(mut ledger) = self.ledger() else {
            return;
        };
        match start {
            Some(start) => {
                ledger.horizon = Some(ledger.horizon.map_or(start, |prior| prior.max(start)))
            }
            None => ledger.advance_epoch(),
        }
    }
    fn ready(&self, seed: &TraceSeed) -> Result<Option<ProcessKey>, TraceProofUnknown> {
        if !self.owns(&seed.entry) {
            return Err(TraceProofUnknown::DomainMismatch);
        }
        let ledger = self.ledger()?;
        let slot = ledger
            .pending
            .get(&seed.id())
            .ok_or(TraceProofUnknown::NotSeeded)?;
        if let Some(reason) = ledger.slot_problem(slot) {
            return Err(reason);
        }
        let (Some(witness), Some(armed)) = (slot.witness, slot.armed) else {
            return Ok(None);
        };
        let covering_health = ledger.health.is_some_and(|(start, _)| start > armed);
        let covering_drain = ledger.horizon.is_some_and(|start| start > armed);
        Ok((covering_health && covering_drain).then_some(witness.key))
    }
    fn arm(&self, seed: &TraceSeed, cookie: u64, completed: u64) -> Result<(), TraceProofUnknown> {
        if !self.owns(&seed.entry) {
            return Err(TraceProofUnknown::DomainMismatch);
        }
        let mut ledger = self.ledger()?;
        let slot = ledger
            .pending
            .get(&seed.id())
            .ok_or(TraceProofUnknown::NotSeeded)?;
        if let Some(reason) = ledger.slot_problem(slot) {
            return Err(reason);
        }
        let slot = ledger
            .pending
            .get_mut(&seed.id())
            .ok_or(TraceProofUnknown::NotSeeded)?;
        if slot.armed.is_some() {
            return Ok(());
        }
        let witness = slot.witness.ok_or(TraceProofUnknown::ProofPending)?;
        let PendingTiming::PidSystem { eligible_after, .. } = slot.timing else {
            return Err(TraceProofUnknown::ProofPending);
        };
        if witness.event_ns <= eligible_after {
            slot.problem = Some(TraceProofUnknown::AfterEvent);
            return Err(TraceProofUnknown::AfterEvent);
        }
        if cookie == 0 || cookie != witness.key.generation {
            slot.problem = Some(TraceProofUnknown::DomainMismatch);
            return Err(TraceProofUnknown::DomainMismatch);
        }
        if completed < witness.copied_ns {
            slot.problem = Some(TraceProofUnknown::Unreadable);
            return Err(TraceProofUnknown::Unreadable);
        }
        slot.armed = Some(completed.max(witness.copied_ns));
        Ok(())
    }
    #[cfg(test)]
    fn settle(&self, seed: &TraceSeed) -> Result<Option<ProcessKey>, TraceProofUnknown> {
        self.ready(seed)
    }
}

impl Session {
    pub(crate) fn enable_trace_proof(&mut self) -> Result<(), TraceProofUnknown> {
        if self.proofs.trace().is_some() {
            return Ok(());
        }
        if !matches!(
            self.setup.policy(),
            CapturePolicy::Allowlisted | CapturePolicy::UnsafeUnvalidatedMetadata
        ) {
            return Err(TraceProofUnknown::Unreadable);
        }
        let coverage = self
            .proofs
            .trace_coverage()
            .ok_or(TraceProofUnknown::Unreadable)?;
        self.proofs.prove_trace(ProofSession::new(
            self.events_domain.clone(),
            self.discovery_domain.clone(),
            coverage,
            crate::pidns::numbering().agrees(),
        ));
        self.wire_trace_consumers()?;
        Ok(())
    }
    pub(crate) fn trace_proof(&self) -> Option<&ProofSession> {
        self.proofs.trace()
    }
    pub(super) fn wire_trace_consumers(&mut self) -> Result<(), TraceProofUnknown> {
        if let Some(proof) = self.proofs.trace() {
            if let Some(drain) = self.events.get_mut() {
                drain.attach_trace_tap(ProofTap {
                    proof: proof.clone(),
                })?;
            }
            if let Some(drain) = self.discovery.get_mut() {
                drain.attach_trace_tap(ProofTap {
                    proof: proof.clone(),
                })?;
            }
        }
        Ok(())
    }
}

pub(crate) use crate::discovery::engine::TraceWorkTicket;

impl Session {
    pub(crate) fn trace_cookie(
        &self,
        pin: &crate::process::PidPin,
        work: &mut TraceWorkTicket,
    ) -> Result<u64, TraceWorkError> {
        let proof = self.trace_proof().ok_or(TraceProofUnknown::Unreadable)?;
        proof.cookie_from(pin, work, None, || {
            self.instance_maps()
                .cookie(pin.pidfd().map_err(|_| TraceProofUnknown::Unreadable)?)
                .map_err(|_| TraceProofUnknown::Unreadable)
        })
    }
    pub(crate) fn refresh_trace_health(
        &self,
        work: &mut TraceWorkTicket,
    ) -> Result<(), TraceWorkError> {
        let proof = self.trace_proof().ok_or(TraceProofUnknown::Unreadable)?;
        proof.health_from(work, || {
            let map = crate::bpf_maps::counters::discovery::map(&self.ebpf)
                .ok_or(TraceProofUnknown::Unreadable)?;
            let counters: aya::maps::PerCpuArray<_, u64> =
                aya::maps::PerCpuArray::try_from(map).map_err(|_| TraceProofUnknown::Unreadable)?;
            let values = counters
                .get(&p11scope_ebpf_common::DISCOVERY_COUNTER_RING_LOSS, 0)
                .map_err(|_| TraceProofUnknown::Unreadable)?;
            // MAX is also unusable: it cannot distinguish an exact sum from saturation.
            Ok(values
                .iter()
                .copied()
                .try_fold(0u64, |total, n| total.checked_add(n))
                .unwrap_or(u64::MAX))
        })
    }
}

mod sample_sources;
#[cfg(test)]
use sample_sources::ExeStat;
use sample_sources::{OsSample, SampleSource};

pub(crate) use self::cgroup::*;
pub(crate) use self::ledger::*;
#[cfg(test)]
use self::sampling::*;
pub(crate) use self::trace_io::*;

mod cgroup;
mod ledger;
mod sampling;
mod test_access;
mod trace_io;

#[cfg(test)]
mod cgroup_budget_tests;
#[cfg(test)]
mod tests;
