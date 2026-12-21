//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Session-private physical pair facts. These facts cannot spare an Engine
//! replacement without an exact request-bound preservation receipt.

use super::{ProbeSide, RegisteredLink, RetainedStaticTarget, StaticEndpoint};
use crate::discovery::identity::{PinnedObjects, RetainedInventoryTarget};
use crate::events::DiscoveryDomain;
use crate::plan::Slot;
use p11scope_ebpf_common::{
    DISCOVERY_EXEC_SAME_TASK_CANDIDATE, DISCOVERY_EXEC_TASK_REPLACED, DISCOVERY_EXEC_UNKNOWN,
    DISCOVERY_KIND_EXEC, DISCOVERY_KIND_LEADER_EXIT, DISCOVERY_KIND_LEADER_EXIT_MAPPINGS,
    DiscoveryRecord,
};
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PidContinuityRefusal {
    Domain,
    Time,
    Loss,
    Fault,
    Serial,
    Registration,
    Target,
    Terminal,
    Unavailable,
}

#[derive(Default)]
pub(super) struct OwnerHealth {
    last: Option<[u64; 4]>,
    last_loss: Option<u64>,
    terminal_poison: bool,
}
impl OwnerHealth {
    pub(super) fn terminal(&self) -> bool {
        self.terminal_poison
    }
    pub(super) fn check(
        &mut self,
        owner: Result<p11scope_ebpf_common::ThreadOwnerControl, PidContinuityRefusal>,
        loss: Result<u64, PidContinuityRefusal>,
        expected_limit: u64,
        tap: &PidLifecycleTap,
    ) -> Result<u64, PidContinuityRefusal> {
        let checked = (|| {
            if self.terminal_poison {
                return Err(PidContinuityRefusal::Terminal);
            }
            let owner = owner?;
            if owner.poison != 0 {
                self.terminal_poison = true;
                return Err(PidContinuityRefusal::Terminal);
            }
            if expected_limit == 0
                || expected_limit == u64::MAX
                || owner.limit != expected_limit
                || owner.outstanding > owner.limit
            {
                return Err(PidContinuityRefusal::Unavailable);
            }
            let counters = [
                owner.admission_failures,
                owner.reclamation_failures,
                owner.abandoned_start,
                owner.abandoned_discovery,
            ];
            if counters.contains(&u64::MAX)
                || self.last.is_some_and(|previous| {
                    counters.iter().zip(previous).any(|(now, old)| *now < old)
                })
            {
                return Err(PidContinuityRefusal::Fault);
            }
            let loss = loss?;
            if loss == u64::MAX || self.last_loss.is_some_and(|previous| loss < previous) {
                return Err(PidContinuityRefusal::Loss);
            }
            if self.last.is_some_and(|previous| previous != counters)
                || self.last_loss.is_some_and(|previous| loss > previous)
            {
                tap.observe_failure();
            }
            self.last = Some(counters);
            self.last_loss = Some(loss);
            Ok(loss)
        })();
        if checked.is_err() {
            tap.observe_failure();
        }
        checked
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct RegistrationId(u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct AttachBaseline {
    pub(super) loss: u64,
    pub(super) fault: u64,
}

#[derive(Debug, Clone)]
pub(super) struct AttachRound {
    pub(super) slots: Vec<u32>,
    pub(super) started_ns: Option<u64>,
    pub(super) last_call_ns: Option<u64>,
}

/// The timestamp comes from immediately before the real native attach call,
/// including failed wide calls that subsequently bisect into kept leaves.
pub(super) struct NativeAttempt<T, E> {
    pub(super) started_ns: Option<u64>,
    pub(super) result: Result<T, E>,
}

impl<T, E> NativeAttempt<T, E> {
    pub(super) fn run(
        clock: impl FnOnce() -> Option<u64>,
        attach: impl FnOnce() -> Result<T, E>,
    ) -> Self {
        let started_ns = clock();
        Self {
            started_ns,
            result: attach(),
        }
    }

    pub(super) fn not_attempted(error: E) -> Self {
        Self {
            started_ns: None,
            result: Err(error),
        }
    }
}

#[derive(Default)]
pub(super) struct RoundClock {
    first: Option<u64>,
    last: Option<u64>,
    invalid: bool,
}

impl RoundClock {
    pub(super) fn observe_call(&mut self, started: Option<u64>) {
        let Some(started) = started.filter(|value| *value != 0) else {
            self.invalid = true;
            return;
        };
        if self.last.is_some_and(|previous| started < previous) {
            self.invalid = true;
        }
        self.first.get_or_insert(started);
        self.last = Some(started);
    }

    pub(super) fn finish(self, slots: Vec<u32>) -> AttachRound {
        AttachRound {
            slots,
            started_ns: self.first.filter(|_| !self.invalid),
            last_call_ns: self.last.filter(|_| !self.invalid),
        }
    }
}

#[derive(Debug)]
pub(super) struct PairStamp {
    pub(super) generation: u64,
    pub(super) slot: Slot,
    pub(super) target: RetainedInventoryTarget,
    pub(super) entry: RegistrationId,
    pub(super) return_: RegistrationId,
    pub(super) started_ns: u64,
    pub(super) completed_ns: u64,
    pub(super) baseline: AttachBaseline,
}

#[derive(Default)]
pub(super) struct PairBook {
    registration_serial: u64,
    generation_serial: u64,
    last_loss: Option<u64>,
    stamps: BTreeMap<u32, PairStamp>,
    exhausted: bool,
    gaps: PhysicalGaps,
}

impl PairBook {
    pub(super) fn register(&mut self) -> Option<RegistrationId> {
        if self.exhausted {
            return None;
        }
        let Some(next) = self
            .registration_serial
            .checked_add(1)
            .filter(|next| *next != u64::MAX)
        else {
            self.exhausted = true;
            self.stamps.clear();
            return None;
        };
        self.registration_serial = next;
        Some(RegistrationId(next))
    }

    pub(super) fn prepare_baseline(
        &mut self,
        loss: Result<u64, PidContinuityRefusal>,
        fault: Option<u64>,
    ) -> Option<AttachBaseline> {
        let loss = loss.ok().filter(|loss| *loss != u64::MAX)?;
        if self.last_loss.is_some_and(|previous| loss < previous) {
            return None;
        }
        self.last_loss = Some(loss);
        let fault = fault.filter(|fault| *fault != u64::MAX)?;
        (!self.exhausted).then_some(AttachBaseline { loss, fault })
    }

    // Collected Finish scans and removes one original stamp per credit.
    // No retained-map filter/current_pair scan is hidden behind these ports.
    pub(super) fn collected_fence(&self) -> (u64, u64, usize, bool) {
        (
            self.registration_serial,
            self.generation_serial,
            self.stamps.len(),
            self.exhausted,
        )
    }

    pub(super) fn next_collected_stamp(&self, after: Option<u32>) -> Option<(u32, &PairStamp)> {
        use std::ops::Bound::{Excluded, Unbounded};
        match after {
            None => self.stamps.first_key_value(),
            Some(after) => self.stamps.range((Excluded(after), Unbounded)).next(),
        }
        .map(|(index, stamp)| (*index, stamp))
    }

    pub(super) fn take_collected_stamp(&mut self, slot: u32) -> Option<PairStamp> {
        self.stamps.remove(&slot)
    }

    pub(super) fn invalidate(&mut self, slots: &BTreeSet<u32>) {
        self.stamps.retain(|slot, _| !slots.contains(slot));
    }

    pub(super) fn gap_summary(&self) -> PhysicalGapSummary {
        self.gaps.summary
    }
    pub(super) fn begin_gap(
        &mut self,
        slots: &BTreeSet<u32>,
        start: Option<u64>,
        retained: &BTreeMap<u32, RetainedStaticTarget>,
    ) {
        self.gaps.begin(slots, start);
        for slot in slots {
            if !self.gaps.affected.contains(slot) {
                continue;
            }
            if let Some(target) = retained.get(slot).and_then(|target| {
                target
                    .held
                    .as_ref()
                    .map(|held| (target.slot.clone(), held.share()))
            }) {
                self.gaps.targets.entry(*slot).or_insert(target);
            } else {
                self.gaps.summary.unknown = true;
            }
        }
    }

    /// A failed pair keeps its old aggregate cookie inactive. A later retry
    /// may use a fresh cookie, but closes this episode only for the same held
    /// target and offset once its exact final pair seals. The current sealed
    /// pair supplies the approved descriptor, which may have been downgraded.
    pub(super) fn retarget_gap(&mut self, slots: &[Slot], objects: &PinnedObjects) {
        let remapped: Vec<_> = self
            .gaps
            .targets
            .iter()
            .filter_map(|(old, (original, held))| {
                slots
                    .iter()
                    .find(|candidate| {
                        original.file_offset == candidate.file_offset
                            && held.check_unchanged() == Ok(true)
                            && held.same_object_as(objects, candidate.object)
                    })
                    .map(|candidate| (*old, candidate.clone(), held.share()))
            })
            .collect();
        for (old, candidate, held) in remapped {
            self.gaps.affected.remove(&old);
            self.gaps.targets.remove(&old);
            self.gaps.affected.insert(candidate.index);
            self.gaps.targets.insert(candidate.index, (candidate, held));
        }
    }

    pub(super) fn invalidate_all(&mut self) {
        self.stamps.clear();
    }

    #[cfg(test)]
    pub(super) fn recorded_generation(&self, slot: u32) -> Option<u64> {
        self.stamps.get(&slot).map(|stamp| stamp.generation)
    }

    #[allow(clippy::too_many_arguments)] // One current registry and its retained facts, never a second registry.
    pub(super) fn seal(
        &mut self,
        rounds: &[AttachRound],
        baseline: Option<AttachBaseline>,
        fault_serial: Option<u64>,
        links: &[RegisteredLink],
        sides: &BTreeSet<StaticEndpoint>,
        retained: &BTreeMap<u32, RetainedStaticTarget>,
        mut completed_at: impl FnMut() -> Option<u64>,
    ) {
        self.invalidate(
            &rounds
                .iter()
                .flat_map(|round| round.slots.iter().copied())
                .collect(),
        );
        let Some(baseline) = baseline.filter(|baseline| Some(baseline.fault) == fault_serial)
        else {
            if self.gaps.summary.open {
                self.gaps.summary.unknown = true;
            }
            return;
        };
        if self.exhausted {
            return;
        }
        for round in rounds {
            let Some(started_ns) = round.started_ns.filter(|start| *start != 0) else {
                if self.gaps.summary.open {
                    self.gaps.summary.unknown = true;
                }
                continue;
            };
            let Some(last_call_ns) = round.last_call_ns.filter(|last| *last >= started_ns) else {
                continue;
            };
            // Both concrete sides are already in the registry before this sample.
            let Some(completed_ns) =
                completed_at().filter(|end| *end > started_ns && *end >= last_call_ns)
            else {
                if self.gaps.summary.open {
                    self.gaps.summary.unknown = true;
                }
                continue;
            };
            let selected: BTreeSet<_> = round.slots.iter().copied().collect();
            if selected.is_empty() || selected.len() != round.slots.len() {
                continue;
            }
            let pairs: Option<Vec<_>> = selected
                .iter()
                .map(|slot| {
                    let target = retained.get(slot)?;
                    let held = target.held.as_ref()?;
                    if target.slot.index != *slot
                        || target.abi != held.abi()
                        || target.path != held.attach_path()
                        || held.check_unchanged() != Ok(true)
                    {
                        return None;
                    }
                    let (entry, return_) = current_pair(*slot, links, sides)?;
                    Some((*slot, target, entry, return_))
                })
                .collect();
            let Some(pairs) = pairs else {
                continue;
            };
            let Some(generation) = self
                .generation_serial
                .checked_add(1)
                .filter(|next| *next != u64::MAX)
            else {
                self.exhausted = true;
                self.stamps.clear();
                return;
            };
            self.generation_serial = generation;
            for (slot, target, entry, return_) in pairs {
                self.stamps.insert(
                    slot,
                    PairStamp {
                        generation,
                        slot: target.slot.clone(),
                        target: target.held.as_ref().expect("checked held target").share(),
                        entry,
                        return_,
                        started_ns,
                        completed_ns,
                        baseline,
                    },
                );
            }
        }
        self.gaps.complete(&self.stamps);
    }

    pub(super) fn stamp_for(
        &self,
        slot: &Slot,
        objects: &PinnedObjects,
        links: &[RegisteredLink],
        sides: &BTreeSet<StaticEndpoint>,
        retained: &BTreeMap<u32, RetainedStaticTarget>,
    ) -> Option<&PairStamp> {
        if self.exhausted {
            return None;
        }
        let stamp = self.stamps.get(&slot.index)?;
        let actual = retained.get(&slot.index)?;
        let held = actual.held.as_ref()?;
        let (entry, return_) = current_pair(slot.index, links, sides)?;
        (stamp.slot == *slot
            && actual.slot == *slot
            && actual.abi == held.abi()
            && actual.path == held.attach_path()
            && entry == stamp.entry
            && return_ == stamp.return_
            && stamp.target.check_unchanged() == Ok(true)
            && held.check_unchanged() == Ok(true)
            && stamp.target.same_object_as(objects, slot.object)
            && held.same_object_as(objects, slot.object))
        .then_some(stamp)
    }
}

pub(super) fn current_pair(
    slot: u32,
    links: &[RegisteredLink],
    sides: &BTreeSet<StaticEndpoint>,
) -> Option<(RegistrationId, RegistrationId)> {
    if !sides.contains(&(slot, ProbeSide::Entry)) || !sides.contains(&(slot, ProbeSide::Return)) {
        return None;
    }
    let mut entry = None;
    let mut return_ = None;
    for link in links.iter().filter(|link| link.slots().contains(&slot)) {
        let (program, registration) = match link {
            RegisteredLink::UProbe {
                program,
                registration,
                ..
            } => (*program, *registration),
            RegisteredLink::MultiUProbe {
                program,
                registration,
                fds,
                ..
            } => {
                if fds.is_empty() {
                    return None;
                }
                (*program, *registration)
            }
            _ => continue,
        };
        let Some(side) = super::static_probe_side(program) else {
            continue;
        };
        let registration = registration?;
        let stored = match side {
            ProbeSide::Entry => &mut entry,
            ProbeSide::Return => &mut return_,
        };
        if stored.replace(registration).is_some() {
            return None;
        }
    }
    let (entry, return_) = (entry?, return_?);
    (entry != return_).then_some((entry, return_))
}

pub(super) fn checked_discovery_loss(
    values: impl IntoIterator<Item = u64>,
) -> Result<u64, PidContinuityRefusal> {
    let mut seen = false;
    let loss = values.into_iter().try_fold(0u64, |sum, value| {
        seen = true;
        sum.checked_add(value)
            .filter(|sum| *sum != u64::MAX)
            .ok_or(PidContinuityRefusal::Loss)
    })?;
    seen.then_some(loss).ok_or(PidContinuityRefusal::Loss)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExecClass {
    Unknown,
    SameTaskCandidate,
    TaskReplaced,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExecObservation {
    pub(crate) pid: u32,
    pub(crate) class: ExecClass,
    pub(crate) hook_ts_ns: u64,
    pub(crate) observation_serial: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EmptyRead {
    pub(crate) read_started_ns: u64,
    pub(crate) producer_position: usize,
    pub(crate) observation_serial: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct LifecycleFacts {
    pub(crate) latest_exec: Option<ExecObservation>,
    pub(crate) greatest_break_ns: Option<u64>,
    pub(crate) observation_serial: u64,
    pub(crate) fault_serial: u64,
    pub(crate) empty: Option<EmptyRead>,
}

#[derive(Default)]
struct LifecycleState {
    facts: LifecycleFacts,
    last_lifecycle_ns: Option<u64>,
    last_read_ns: Option<u64>,
    read_valid: bool,
    exhausted: bool,
    terminal: bool,
}

impl LifecycleState {
    fn fault(&mut self) {
        self.facts.empty = None;
        self.facts.latest_exec = None;
        match self
            .facts
            .fault_serial
            .checked_add(1)
            .filter(|serial| *serial != u64::MAX)
        {
            Some(serial) => self.facts.fault_serial = serial,
            None => self.exhausted = true,
        }
    }

    fn next_observation(&mut self) -> Option<u64> {
        let serial = self
            .facts
            .observation_serial
            .checked_add(1)
            .filter(|serial| *serial != u64::MAX);
        if let Some(serial) = serial {
            self.facts.observation_serial = serial;
        } else {
            self.exhausted = true;
            self.fault();
        }
        serial
    }
}

struct LifecycleObserver {
    pid: NonZeroU32,
    domain: DiscoveryDomain,
    state: Mutex<LifecycleState>,
    resample_read_clock: bool,
    #[cfg(test)]
    read_clocks: Mutex<std::collections::VecDeque<Option<u64>>>,
}

/// A clone observes the Session's existing raw cursor; it owns no consumer.
#[derive(Clone)]
pub(crate) struct PidLifecycleTap(Arc<LifecycleObserver>);

impl PidLifecycleTap {
    pub(super) fn new(pid: NonZeroU32, domain: DiscoveryDomain) -> Self {
        Self(Arc::new(LifecycleObserver {
            pid,
            domain,
            state: Mutex::new(LifecycleState::default()),
            resample_read_clock: true,
            #[cfg(test)]
            read_clocks: Mutex::new(std::collections::VecDeque::new()),
        }))
    }

    pub(crate) fn matches_domain(&self, domain: &DiscoveryDomain) -> bool {
        self.0.domain.same_allocation(domain)
    }

    pub(crate) fn same_observer(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    pub(super) fn facts(&self) -> Result<LifecycleFacts, PidContinuityRefusal> {
        let state = self
            .0
            .state
            .lock()
            .map_err(|_| PidContinuityRefusal::Unavailable)?;
        if state.terminal {
            return Err(PidContinuityRefusal::Terminal);
        }
        if state.exhausted {
            return Err(PidContinuityRefusal::Serial);
        }
        Ok(state.facts)
    }

    /// Clear the prior frontier even when the next result is BUSY or malformed.
    pub(crate) fn begin_read(&self, started_ns: Option<u64>) -> Option<u64> {
        // The raw cursor's generic clock is not an origin proof. Production
        // samples again only AFTER origin validation, immediately before read.
        #[cfg(test)]
        let started_ns = self
            .0
            .read_clocks
            .lock()
            .ok()
            .and_then(|mut clocks| clocks.pop_front())
            .unwrap_or(started_ns);
        let started_ns = if self.0.resample_read_clock {
            started_ns.and_then(|_| comparable_monotonic_ns())
        } else {
            started_ns.filter(|_| clock_origins_comparable())
        };
        let mut state = self.0.state.lock().ok()?;
        state.facts.empty = None;
        state.read_valid = false;
        if state.terminal || state.exhausted {
            return None;
        }
        let Some(started) = started_ns.filter(|time| {
            *time != 0 && state.last_read_ns.is_none_or(|previous| *time >= previous)
        }) else {
            state.fault();
            return None;
        };
        state.last_read_ns = Some(started);
        state.read_valid = true;
        Some(started)
    }

    pub(crate) fn observe_record(&self, record: &DiscoveryRecord) {
        let Ok(mut state) = self.0.state.lock() else {
            return;
        };
        state.facts.empty = None;
        if state.terminal || state.exhausted {
            return;
        }
        let Some(serial) = state.next_observation() else {
            return;
        };
        if (record.pid_tgid >> 32) as u32 != self.0.pid.get()
            || !matches!(
                record.kind,
                DISCOVERY_KIND_EXEC
                    | DISCOVERY_KIND_LEADER_EXIT
                    | DISCOVERY_KIND_LEADER_EXIT_MAPPINGS
            )
        {
            return;
        }
        let class = if record.kind == DISCOVERY_KIND_EXEC {
            match record.case_id {
                DISCOVERY_EXEC_UNKNOWN => Some(ExecClass::Unknown),
                DISCOVERY_EXEC_SAME_TASK_CANDIDATE => Some(ExecClass::SameTaskCandidate),
                DISCOVERY_EXEC_TASK_REPLACED => Some(ExecClass::TaskReplaced),
                _ => {
                    state.fault();
                    return;
                }
            }
        } else {
            None
        };
        let timestamp = record.hook_ts_ns;
        // Even an out-of-order breaking record cannot be hidden by a later EXEC.
        if class != Some(ExecClass::SameTaskCandidate) && timestamp != 0 {
            state.facts.greatest_break_ns = Some(
                state
                    .facts
                    .greatest_break_ns
                    .map_or(timestamp, |previous| previous.max(timestamp)),
            );
        }
        if timestamp == 0
            || state
                .last_lifecycle_ns
                .is_some_and(|previous| timestamp <= previous)
        {
            state.fault();
            return;
        }
        state.last_lifecycle_ns = Some(timestamp);
        if !state.read_valid {
            return;
        }
        state.facts.latest_exec = class.map(|class| ExecObservation {
            pid: self.0.pid.get(),
            class,
            hook_ts_ns: timestamp,
            observation_serial: serial,
        });
    }

    pub(crate) fn observe_malformed(&self) {
        let Ok(mut state) = self.0.state.lock() else {
            return;
        };
        if state.terminal || state.exhausted {
            return;
        }
        if state.next_observation().is_some() {
            state.fault();
        }
    }

    /// Construction, wiring and direct map-health failures have no raw record.
    pub(crate) fn observe_failure(&self) {
        if let Ok(mut state) = self.0.state.lock()
            && !state.terminal
            && !state.exhausted
        {
            state.fault();
        }
    }

    pub(crate) fn observe_empty(&self, started_ns: Option<u64>, producer: usize, consumer: usize) {
        let Ok(mut state) = self.0.state.lock() else {
            return;
        };
        state.facts.empty = None;
        if state.terminal || state.exhausted || !state.read_valid || producer != consumer {
            return;
        }
        if let Some(read_started_ns) = started_ns.filter(|time| Some(*time) == state.last_read_ns) {
            state.facts.empty = Some(EmptyRead {
                read_started_ns,
                producer_position: producer,
                observation_serial: state.facts.observation_serial,
            });
        }
    }

    pub(crate) fn invalidate_terminal(&self) {
        if let Ok(mut state) = self.0.state.lock() {
            state.terminal = true;
            state.facts.empty = None;
            state.facts.latest_exec = None;
        }
    }

    #[cfg(test)]
    pub(crate) fn test_for(pid: u32, domain: DiscoveryDomain) -> Self {
        Self(Arc::new(LifecycleObserver {
            pid: NonZeroU32::new(pid).unwrap(),
            domain,
            state: Mutex::new(LifecycleState::default()),
            resample_read_clock: false,
            read_clocks: Mutex::new(std::collections::VecDeque::new()),
        }))
    }

    #[cfg(test)]
    pub(crate) fn test_pid(&self) -> u32 {
        self.0.pid.get()
    }

    #[cfg(test)]
    pub(crate) fn test_facts(&self) -> Result<LifecycleFacts, PidContinuityRefusal> {
        self.facts()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PhysicalGapSummary {
    pub(crate) episodes: u64,
    pub(crate) max_gap_ns: Option<u64>,
    pub(crate) open: bool,
    pub(crate) unknown: bool,
}
#[derive(Default)]
pub(super) struct PhysicalGaps {
    summary: PhysicalGapSummary,
    affected: BTreeSet<u32>,
    targets: BTreeMap<u32, (Slot, RetainedInventoryTarget)>,
    started_ns: Option<u64>,
    last_complete_ns: Option<u64>,
    exhausted: bool,
}
impl PhysicalGaps {
    pub(super) fn begin(&mut self, slots: &BTreeSet<u32>, started: Option<u64>) {
        if slots.is_empty() || self.exhausted {
            return;
        }
        if !self.summary.open {
            let Some(episodes) = self.summary.episodes.checked_add(1) else {
                self.summary.unknown = true;
                self.summary.open = true;
                self.exhausted = true;
                return;
            };
            self.summary.episodes = episodes;
            self.started_ns = started.filter(|time| {
                *time != 0
                    && self
                        .last_complete_ns
                        .is_none_or(|previous| *time > previous)
            });
            self.summary.unknown |= self.started_ns.is_none();
            self.summary.open = true;
        }
        for slot in slots {
            if self.affected.len() >= p11scope_ebpf_common::MAX_SLOTS as usize
                && !self.affected.contains(slot)
            {
                self.exhausted = true;
                self.summary.unknown = true;
                return;
            }
            self.affected.insert(*slot);
        }
    }
    pub(super) fn complete(&mut self, stamps: &BTreeMap<u32, PairStamp>) {
        if !self.summary.open || self.exhausted || self.affected.is_empty() {
            return;
        }
        let final_times: Option<Vec<_>> = self
            .affected
            .iter()
            .map(|slot| stamps.get(slot).map(|stamp| stamp.completed_ns))
            .collect();
        let Some(final_times) = final_times else {
            return;
        };
        let Some(completed) = final_times.into_iter().max().filter(|time| *time != 0) else {
            self.summary.unknown = true;
            return;
        };
        match self
            .started_ns
            .and_then(|start| completed.checked_sub(start))
            .filter(|gap| *gap != 0)
        {
            Some(gap) => {
                self.summary.max_gap_ns = Some(
                    self.summary
                        .max_gap_ns
                        .map_or(gap, |previous| previous.max(gap)),
                )
            }
            None => self.summary.unknown = true,
        }
        self.last_complete_ns = Some(completed);
        self.summary.open = false;
        self.affected.clear();
        self.targets.clear();
        self.started_ns = None;
    }
}

/// One time-namespace file's read outcome. Absent (`ENOENT`: the
/// kernel has no time namespaces) and unreadable (denied, transient)
/// decide opposite verdicts, so they are distinct variants, never one
/// `None` (like [`crate::scope::reader_timens_skews_boottime`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TimeNsRead<T> {
    /// The file does not exist: no time namespaces, one clock origin.
    Absent,
    /// The read failed for any other reason: unknown, never comparable.
    Unreadable,
    /// The read succeeded.
    Present(T),
}

impl<T> TimeNsRead<T> {
    fn map<U>(self, f: impl FnOnce(T) -> U) -> TimeNsRead<U> {
        match self {
            TimeNsRead::Absent => TimeNsRead::Absent,
            TimeNsRead::Unreadable => TimeNsRead::Unreadable,
            TimeNsRead::Present(value) => TimeNsRead::Present(f(value)),
        }
    }

    pub(crate) fn as_ref(&self) -> TimeNsRead<&T> {
        match self {
            TimeNsRead::Absent => TimeNsRead::Absent,
            TimeNsRead::Unreadable => TimeNsRead::Unreadable,
            TimeNsRead::Present(value) => TimeNsRead::Present(value),
        }
    }
}

impl TimeNsRead<String> {
    pub(crate) fn as_deref(&self) -> TimeNsRead<&str> {
        match self {
            TimeNsRead::Absent => TimeNsRead::Absent,
            TimeNsRead::Unreadable => TimeNsRead::Unreadable,
            TimeNsRead::Present(value) => TimeNsRead::Present(value.as_str()),
        }
    }
}

/// Shared time-namespace read: exactly `ENOENT` reads absent (a kernel
/// without that file), any other failure reads unreadable. The live
/// clock oracle in the inventory coordinator reads through these so the
/// test and production can never disagree on what was read.
pub(crate) fn read_ns_link(path: &str) -> TimeNsRead<std::path::PathBuf> {
    match std::fs::read_link(path) {
        Ok(target) => TimeNsRead::Present(target),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => TimeNsRead::Absent,
        Err(_) => TimeNsRead::Unreadable,
    }
}

pub(crate) fn read_ns_offsets(path: &str) -> TimeNsRead<String> {
    match std::fs::read_to_string(path) {
        Ok(text) => TimeNsRead::Present(text),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => TimeNsRead::Absent,
        Err(_) => TimeNsRead::Unreadable,
    }
}

/// The three time-namespace reads behind both the verdict and the
/// reason, so the two can never disagree on what was read.
fn read_time_ns_files() -> (
    TimeNsRead<std::path::PathBuf>,
    TimeNsRead<std::path::PathBuf>,
    TimeNsRead<String>,
) {
    (
        read_ns_link("/proc/self/ns/time"),
        read_ns_link("/proc/self/ns/time_for_children"),
        read_ns_offsets("/proc/self/timens_offsets"),
    )
}

/// Fixture bridge: an unset scripted file reads as absent (a kernel
/// without that file), never as unreadable.
#[cfg(test)]
fn absent_when_unset<T: ?Sized>(value: Option<&T>) -> TimeNsRead<&T> {
    value.map_or(TimeNsRead::Absent, TimeNsRead::Present)
}

/// Fresh clock origin, shared with the inventory coordinator's exit filter.
pub(crate) fn clock_origins_comparable() -> bool {
    let (active, children, offsets) = read_time_ns_files();
    clock_origins_comparable_with(active.as_ref(), children.as_ref(), offsets.as_deref())
}

pub(crate) fn clock_origins_comparable_with(
    active: TimeNsRead<&std::path::PathBuf>,
    children: TimeNsRead<&std::path::PathBuf>,
    offsets: TimeNsRead<&str>,
) -> bool {
    use TimeNsRead::{Absent, Present, Unreadable};
    // No time-namespace files at all (`CONFIG_TIME_NS=n`): no time
    // namespaces exist, so every clock shares the init origin. Any
    // other gap — an unreadable file, or a partially absent set no
    // real kernel shows — is an unknown offset, never comparable.
    if matches!((&active, &children, &offsets), (Absent, Absent, Absent)) {
        return true;
    }
    if matches!(
        (&active, &children, &offsets),
        (Unreadable, _, _)
            | (_, Unreadable, _)
            | (_, _, Unreadable)
            | (Absent, _, _)
            | (_, Absent, _)
            | (_, _, Absent)
    ) {
        return false;
    }
    let (Present(active), Present(children), Present(offsets)) = (active, children, offsets) else {
        unreachable!("every non-present shape returned above");
    };
    if active != children {
        return false;
    }
    let mut monotonic = None;
    for line in offsets.lines() {
        let mut fields = line.split_whitespace();
        if fields.next() != Some("monotonic") {
            continue;
        }
        if monotonic.is_some() {
            return false;
        }
        let (Some(sec), Some(nsec)) = (fields.next(), fields.next()) else {
            return false;
        };
        if fields.next().is_some() {
            return false;
        }
        let (Ok(sec), Ok(nsec)) = (sec.parse::<i64>(), nsec.parse::<i64>()) else {
            return false;
        };
        monotonic = Some(sec == 0 && nsec == 0);
    }
    monotonic == Some(true)
}

/// Why `clock_origins_comparable` is false, for the operator-facing
/// diagnostic; `None` when the origins compare.
pub(crate) fn clock_origins_incomparable_reason() -> Option<&'static str> {
    let (active, children, offsets) = read_time_ns_files();
    clock_origins_incomparable_reason_with(active.as_ref(), children.as_ref(), offsets.as_deref())
}

pub(crate) fn clock_origins_incomparable_reason_with(
    active: TimeNsRead<&std::path::PathBuf>,
    children: TimeNsRead<&std::path::PathBuf>,
    offsets: TimeNsRead<&str>,
) -> Option<&'static str> {
    use TimeNsRead::{Absent, Present, Unreadable};
    if matches!((&active, &children, &offsets), (Absent, Absent, Absent)) {
        return None;
    }
    // An unreadable file names itself before any absence: something
    // exists that this process cannot read, which is unknown even
    // beside a sibling's absence.
    if matches!(
        (&active, &children, &offsets),
        (Unreadable, _, _) | (_, Unreadable, _)
    ) {
        return Some("a process time-namespace link is unreadable");
    }
    if matches!((&active, &children, &offsets), (_, _, Unreadable)) {
        return Some("the monotonic timens offset is unreadable");
    }
    if matches!(
        (&active, &children, &offsets),
        (Absent, _, _) | (_, Absent, _) | (_, _, Absent)
    ) {
        return Some("this kernel does not expose time-namespace files");
    }
    let (Present(active), Present(children), Present(offsets)) = (active, children, offsets) else {
        unreachable!("every non-present shape returned above");
    };
    if active != children {
        return Some("the process time namespace differs from its children's");
    }
    let mut monotonic = None;
    for line in offsets.lines() {
        let mut fields = line.split_whitespace();
        if fields.next() != Some("monotonic") {
            continue;
        }
        if monotonic.is_some() {
            return Some("the monotonic timens offset is unreadable");
        }
        let (Some(sec), Some(nsec)) = (fields.next(), fields.next()) else {
            return Some("the monotonic timens offset is unreadable");
        };
        if fields.next().is_some() {
            return Some("the monotonic timens offset is unreadable");
        }
        let (Ok(sec), Ok(nsec)) = (sec.parse::<i64>(), nsec.parse::<i64>()) else {
            return Some("the monotonic timens offset is unreadable");
        };
        monotonic = Some(sec == 0 && nsec == 0);
    }
    match monotonic {
        Some(true) => None,
        Some(false) => Some("the monotonic clock carries a time-namespace offset"),
        None => Some("the monotonic timens offset is unreadable"),
    }
}

pub(super) fn comparable_monotonic_ns() -> Option<u64> {
    clock_origins_comparable()
        .then(super::monotonic_ns)
        .flatten()
}

/// Private retained owners: allocation identity, not reusable numeric IDs.
#[derive(Clone)]
pub(crate) struct ExecBinding {
    tap: PidLifecycleTap,
    domain: DiscoveryDomain,
    admission: crate::process::ViewAdmission,
    pid: u32,
    serial: u64,
    key: ExecObservation,
}
impl std::fmt::Debug for ExecBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExecBinding")
            .field("serial", &self.serial)
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}
impl PartialEq for ExecBinding {
    fn eq(&self, other: &Self) -> bool {
        self.serial == other.serial
            && self.pid == other.pid
            && self.key == other.key
            && self.tap.same_observer(&other.tap)
            && self.domain.same_allocation(&other.domain)
            && self.admission.same_allocation(&other.admission)
    }
}
impl Eq for ExecBinding {}
impl ExecBinding {
    pub(super) fn bind(
        tap: &PidLifecycleTap,
        domain: &DiscoveryDomain,
        view: &crate::process::ProcessView,
        serial: u64,
        record: &DiscoveryRecord,
    ) -> Option<Self> {
        if serial == 0
            || !tap.matches_domain(domain)
            || !view.still_the_same()
            || tap.0.pid.get() != view.pid()
            || record.kind != DISCOVERY_KIND_EXEC
        {
            return None;
        }
        let key = tap.facts().ok()?.latest_exec?;
        let class = match record.case_id {
            DISCOVERY_EXEC_SAME_TASK_CANDIDATE => ExecClass::SameTaskCandidate,
            DISCOVERY_EXEC_TASK_REPLACED => ExecClass::TaskReplaced,
            DISCOVERY_EXEC_UNKNOWN => ExecClass::Unknown,
            _ => return None,
        };
        if key.pid != view.pid()
            || key.pid != (record.pid_tgid >> 32) as u32
            || key.class != class
            || key.hook_ts_ns != record.hook_ts_ns
        {
            return None;
        }
        Some(Self {
            tap: tap.clone(),
            domain: domain.clone(),
            admission: view.view_admission(),
            pid: view.pid(),
            serial,
            key,
        })
    }
    fn matches(
        &self,
        tap: &PidLifecycleTap,
        domain: &DiscoveryDomain,
        view: &crate::process::ProcessView,
        serial: u64,
    ) -> bool {
        serial == self.serial
            && self.pid == view.pid()
            && view.still_the_same()
            && self.tap.same_observer(tap)
            && self.domain.same_allocation(domain)
            && tap.matches_domain(domain)
            && self.admission.same_allocation(&view.view_admission())
            && tap.facts().ok().and_then(|facts| facts.latest_exec) == Some(self.key)
    }
}

struct ReceiptPair {
    slot: Slot,
    generation: u64,
    entry: RegistrationId,
    return_: RegistrationId,
}
/// Cannot be constructed by Engine, serialized, or converted from a class bit.
pub(crate) struct PreservationReceipt {
    binding: ExecBinding,
    empty: EmptyRead,
    pairs: Vec<ReceiptPair>,
    loss: u64,
    fault: u64,
}

/// Successful physical recovery after one exact EXEC, not preservation across
/// that EXEC. Its private payload shares the current-pair/frontier validator;
/// Engine cannot mint or convert either proof kind.
pub(crate) struct CompletedRearmReceipt {
    proof: PreservationReceipt,
}

pub(super) struct CurrentPairs<'a> {
    pub(super) book: &'a PairBook,
    pub(super) links: &'a [RegisteredLink],
    pub(super) sides: &'a BTreeSet<StaticEndpoint>,
    pub(super) retained: &'a BTreeMap<u32, RetainedStaticTarget>,
}
impl CurrentPairs<'_> {
    #[allow(clippy::too_many_arguments)] // Exact Session-owned facts for one completed request.
    pub(super) fn prepare_completed_rearm(
        &self,
        binding: &ExecBinding,
        tap: &PidLifecycleTap,
        domain: &DiscoveryDomain,
        view: &crate::process::ProcessView,
        serial: u64,
        slots: &[Slot],
        ordinary: &[Slot],
        objects: &PinnedObjects,
        loss: u64,
    ) -> Option<CompletedRearmReceipt> {
        if !binding.matches(tap, domain, view, serial)
            || !matches!(
                binding.key.class,
                ExecClass::SameTaskCandidate | ExecClass::TaskReplaced
            )
            || binding.key.hook_ts_ns == 0
            || slots.is_empty()
            || !clock_origins_comparable()
        {
            return None;
        }
        let facts = tap.facts().ok()?;
        let empty = facts.empty?;
        if empty.read_started_ns <= binding.key.hook_ts_ns
            || empty.observation_serial != facts.observation_serial
        {
            return None;
        }
        let requested: BTreeSet<_> = ordinary.iter().map(|slot| slot.index).collect();
        let affected = super::plan_group_rebuild(self.links, &requested).unwrap_or(requested);
        let mut seen = BTreeSet::new();
        let pairs: Option<Vec<_>> = slots
            .iter()
            .map(|slot| {
                if !seen.insert(slot.index) || affected.contains(&slot.index) {
                    return None;
                }
                let stamp =
                    self.book
                        .stamp_for(slot, objects, self.links, self.sides, self.retained)?;
                if stamp.started_ns <= binding.key.hook_ts_ns
                    || stamp.completed_ns <= stamp.started_ns
                    || stamp.completed_ns >= empty.read_started_ns
                    || facts
                        .greatest_break_ns
                        .is_some_and(|time| time >= stamp.started_ns)
                    || stamp.baseline.loss != loss
                    || stamp.baseline.fault != facts.fault_serial
                {
                    return None;
                }
                Some(ReceiptPair {
                    slot: slot.clone(),
                    generation: stamp.generation,
                    entry: stamp.entry,
                    return_: stamp.return_,
                })
            })
            .collect();
        Some(CompletedRearmReceipt {
            proof: PreservationReceipt {
                binding: binding.clone(),
                empty,
                pairs: pairs?,
                loss,
                fault: facts.fault_serial,
            },
        })
    }

    #[allow(clippy::too_many_arguments)] // Reuse exact registrations, held files, and the sole frontier.
    pub(super) fn validate_completed_rearm(
        &self,
        receipt: &CompletedRearmReceipt,
        binding: &ExecBinding,
        tap: &PidLifecycleTap,
        domain: &DiscoveryDomain,
        view: &crate::process::ProcessView,
        serial: u64,
        objects: &PinnedObjects,
        health_and_positions: impl FnOnce() -> Option<(u64, aya::maps::ring_buf::RingBufPositions)>,
    ) -> bool {
        self.validate_completed_rearm_with(
            receipt,
            binding,
            tap,
            domain,
            view,
            serial,
            objects,
            health_and_positions,
            clock_origins_comparable,
        )
    }

    #[allow(clippy::too_many_arguments)] // The metadata seam keeps the production validation order.
    fn validate_completed_rearm_with(
        &self,
        receipt: &CompletedRearmReceipt,
        binding: &ExecBinding,
        tap: &PidLifecycleTap,
        domain: &DiscoveryDomain,
        view: &crate::process::ProcessView,
        serial: u64,
        objects: &PinnedObjects,
        health_and_positions: impl FnOnce() -> Option<(u64, aya::maps::ring_buf::RingBufPositions)>,
        mut clock_origin: impl FnMut() -> bool,
    ) -> bool {
        let proof = &receipt.proof;
        if proof.binding != *binding
            || !binding.matches(tap, domain, view, serial)
            || !clock_origin()
            || !self.receipt_pairs_current(proof, objects)
            || !clock_origin()
        {
            return false;
        }
        // Native registry, held-file and clock-origin checks can perform I/O.
        // Read direct health and the sole frontier after all of them finish;
        // only compare retained memory after this final snapshot.
        let Some((loss, positions)) = health_and_positions() else {
            return false;
        };
        loss == proof.loss && Self::receipt_frontier_current(proof, tap, positions)
    }

    #[allow(clippy::too_many_arguments)] // One Session-owned fact set and its exact request.
    pub(super) fn prepare(
        &self,
        binding: &ExecBinding,
        tap: &PidLifecycleTap,
        domain: &DiscoveryDomain,
        view: &crate::process::ProcessView,
        serial: u64,
        slots: &[Slot],
        ordinary: &[Slot],
        objects: &PinnedObjects,
        loss: u64,
    ) -> Option<PreservationReceipt> {
        if !binding.matches(tap, domain, view, serial)
            || binding.key.class != ExecClass::SameTaskCandidate
            || slots.is_empty()
            || !clock_origins_comparable()
        {
            return None;
        }
        let facts = tap.facts().ok()?;
        let empty = facts.empty?;
        if empty.read_started_ns <= binding.key.hook_ts_ns
            || empty.observation_serial != facts.observation_serial
        {
            return None;
        }
        let requested: BTreeSet<_> = ordinary.iter().map(|slot| slot.index).collect();
        let affected = super::plan_group_rebuild(self.links, &requested).unwrap_or(requested);
        let mut seen = BTreeSet::new();
        let pairs: Option<Vec<_>> = slots
            .iter()
            .map(|slot| {
                if !seen.insert(slot.index) || affected.contains(&slot.index) {
                    return None;
                }
                let stamp =
                    self.book
                        .stamp_for(slot, objects, self.links, self.sides, self.retained)?;
                if stamp.completed_ns >= binding.key.hook_ts_ns
                    || facts
                        .greatest_break_ns
                        .is_some_and(|time| time >= stamp.started_ns)
                    || stamp.baseline.loss != loss
                    || stamp.baseline.fault != facts.fault_serial
                {
                    return None;
                }
                Some(ReceiptPair {
                    slot: slot.clone(),
                    generation: stamp.generation,
                    entry: stamp.entry,
                    return_: stamp.return_,
                })
            })
            .collect();
        Some(PreservationReceipt {
            binding: binding.clone(),
            empty,
            pairs: pairs?,
            loss,
            fault: facts.fault_serial,
        })
    }

    #[allow(clippy::too_many_arguments)] // Revalidate exactly the carried private proof against current owners.
    pub(super) fn validate(
        &self,
        receipt: &PreservationReceipt,
        binding: &ExecBinding,
        tap: &PidLifecycleTap,
        domain: &DiscoveryDomain,
        view: &crate::process::ProcessView,
        serial: u64,
        objects: &PinnedObjects,
        loss: u64,
        positions: impl FnOnce() -> Option<aya::maps::ring_buf::RingBufPositions>,
    ) -> bool {
        if receipt.binding != *binding
            || !binding.matches(tap, domain, view, serial)
            || !clock_origins_comparable()
            || loss != receipt.loss
        {
            return false;
        }
        if !self.receipt_pairs_current(receipt, objects) {
            return false;
        }
        // Held-file and registry checks can perform I/O. Sample the retained
        // cursor only after those checks, then compare its observation serial.
        let Some(positions) = positions() else {
            return false;
        };
        Self::receipt_frontier_current(receipt, tap, positions)
    }

    fn receipt_pairs_current(
        &self,
        receipt: &PreservationReceipt,
        objects: &PinnedObjects,
    ) -> bool {
        receipt.pairs.iter().all(|pair| {
            self.book
                .stamp_for(&pair.slot, objects, self.links, self.sides, self.retained)
                .is_some_and(|stamp| {
                    stamp.generation == pair.generation
                        && stamp.entry == pair.entry
                        && stamp.return_ == pair.return_
                })
        })
    }

    fn receipt_frontier_current(
        receipt: &PreservationReceipt,
        tap: &PidLifecycleTap,
        positions: aya::maps::ring_buf::RingBufPositions,
    ) -> bool {
        let Ok(facts) = tap.facts() else {
            return false;
        };
        facts.fault_serial == receipt.fault
            && facts.empty == Some(receipt.empty)
            && facts.observation_serial == receipt.empty.observation_serial
            && positions.producer == receipt.empty.producer_position
            && positions.consumer == positions.producer
    }
}

#[cfg(test)]
pub(super) mod tests;

#[cfg(test)]
pub(crate) mod engine_fixture;

#[cfg(test)]
mod b3_health_tests;

#[cfg(test)]
mod gap_tests {
    use super::*;
    #[test]
    fn pid_continuity_physical_gap_boundaries_are_cumulative() {
        let (_dir, pins, target) = tests::fixture();
        let retained = BTreeMap::from([(0, target)]);
        let mut book = PairBook::default();
        let sides = BTreeSet::from([(0, ProbeSide::Return), (0, ProbeSide::Entry)]);
        for (start, complete) in [(10, 30), (100, 150)] {
            book.begin_gap(&BTreeSet::from([0]), Some(start), &retained);
            assert!(
                book.gap_summary().open,
                "first necessary detach must persist before reattachment"
            );
            let links = tests::pair(&mut book);
            book.seal(
                &[AttachRound {
                    slots: vec![0],
                    started_ns: Some(start + 1),
                    last_call_ns: Some(start + 2),
                }],
                Some(AttachBaseline { loss: 0, fault: 0 }),
                Some(0),
                &links,
                &sides,
                &retained,
                || Some(complete),
            );
            assert!(
                book.stamp_for(&retained[&0].slot, &pins, &links, &sides, &retained)
                    .is_some()
            );
            assert!(!book.gap_summary().open);
        }
        assert_eq!(book.gap_summary().episodes, 2);
        assert_eq!(
            book.gap_summary().max_gap_ns,
            Some(50),
            "healthy time between separate episodes must never count as dark time"
        );
        book.begin_gap(&BTreeSet::from([0]), None, &retained);
        assert!(book.gap_summary().unknown);
    }
}
