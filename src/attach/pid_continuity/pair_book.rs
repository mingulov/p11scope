//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/pid_continuity.rs

use super::*;

#[derive(Debug)]
pub(in crate::attach) struct PairStamp {
    pub(in crate::attach) generation: u64,
    pub(in crate::attach) slot: Slot,
    pub(in crate::attach) target: RetainedInventoryTarget,
    pub(in crate::attach) entry: RegistrationId,
    pub(in crate::attach) return_: RegistrationId,
    pub(in crate::attach) started_ns: u64,
    pub(in crate::attach) completed_ns: u64,
    pub(in crate::attach) baseline: AttachBaseline,
}

#[derive(Default)]
pub(in crate::attach) struct PairBook {
    pub(super) registration_serial: u64,
    pub(super) generation_serial: u64,
    pub(super) last_loss: Option<u64>,
    pub(super) stamps: BTreeMap<u32, PairStamp>,
    pub(super) exhausted: bool,
    pub(super) gaps: PhysicalGaps,
}

impl PairBook {
    pub(in crate::attach) fn register(&mut self) -> Option<RegistrationId> {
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

    pub(in crate::attach) fn prepare_baseline(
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
    pub(in crate::attach) fn collected_fence(&self) -> (u64, u64, usize, bool) {
        (
            self.registration_serial,
            self.generation_serial,
            self.stamps.len(),
            self.exhausted,
        )
    }

    pub(in crate::attach) fn next_collected_stamp(
        &self,
        after: Option<u32>,
    ) -> Option<(u32, &PairStamp)> {
        use std::ops::Bound::{Excluded, Unbounded};
        match after {
            None => self.stamps.first_key_value(),
            Some(after) => self.stamps.range((Excluded(after), Unbounded)).next(),
        }
        .map(|(index, stamp)| (*index, stamp))
    }

    pub(in crate::attach) fn take_collected_stamp(&mut self, slot: u32) -> Option<PairStamp> {
        self.stamps.remove(&slot)
    }

    pub(in crate::attach) fn invalidate(&mut self, slots: &BTreeSet<u32>) {
        self.stamps.retain(|slot, _| !slots.contains(slot));
    }

    pub(in crate::attach) fn gap_summary(&self) -> PhysicalGapSummary {
        self.gaps.summary
    }
    pub(in crate::attach) fn begin_gap(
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
    pub(in crate::attach) fn retarget_gap(&mut self, slots: &[Slot], objects: &PinnedObjects) {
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

    pub(in crate::attach) fn invalidate_all(&mut self) {
        self.stamps.clear();
    }

    #[cfg(test)]
    pub(in crate::attach) fn recorded_generation(&self, slot: u32) -> Option<u64> {
        self.stamps.get(&slot).map(|stamp| stamp.generation)
    }

    #[allow(clippy::too_many_arguments)] // One current registry and its retained facts, never a second registry.
    pub(in crate::attach) fn seal(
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

    pub(in crate::attach) fn stamp_for(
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

pub(in crate::attach) fn current_pair(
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
        let Some(side) = super::super::static_probe_side(program) else {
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

pub(in crate::attach) fn checked_discovery_loss(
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
