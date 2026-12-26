//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/attach/counter_banks/io.rs

use super::*;
use crate::bpf_maps::map_key;

pub(in crate::attach::counter_banks) fn observe_route(
    ebpf: &Ebpf,
    geometry: BankGeometry,
    slot: u32,
    expected: CountsBankRoute,
) -> Result<Option<bool>, BankRefusal> {
    let map = ebpf
        .map(map_key!("COUNTER_BANK_META"))
        .ok_or(BankRefusal::Shape(BankShapeCause::MetaMapMissing))?;
    if geometry.is_legacy() {
        let map: HashMap<_, u32, BankMetadata> = HashMap::try_from(map)
            .map_err(|_| BankRefusal::Shape(BankShapeCause::MetaViewLegacy))?;
        match map.get(&slot, 0) {
            Ok(actual) => Ok(Some(actual == legacy_route(slot, expected)?)),
            Err(MapError::KeyNotFound) => Ok(None),
            Err(_) => Err(BankRefusal::Native),
        }
    } else {
        let map: HashMap<_, u32, CountsBankRoute> = HashMap::try_from(map)
            .map_err(|_| BankRefusal::Shape(BankShapeCause::MetaViewGrowth))?;
        match map.get(&slot, 0) {
            Ok(actual) => Ok(Some(actual == expected)),
            Err(MapError::KeyNotFound) => Ok(None),
            Err(_) => Err(BankRefusal::Native),
        }
    }
}

pub(in crate::attach::counter_banks) fn observe_native_commit(
    ebpf: &Ebpf,
    geometry: BankGeometry,
    transaction: u64,
    expected: CountsBankCommit,
) -> CommitObservation {
    let Some(map) = ebpf.map(map_key!("COUNTER_BANK_COMMIT")) else {
        return CommitObservation::Unreadable;
    };
    if geometry.is_legacy() {
        let Ok(expected) = legacy_commit(expected) else {
            return CommitObservation::Contradictory;
        };
        let Ok(map): Result<HashMap<_, u64, BankCommit>, _> = HashMap::try_from(map) else {
            return CommitObservation::Contradictory;
        };
        match map.get(&transaction, 0) {
            Ok(actual) if actual == expected => CommitObservation::Exact,
            Ok(_) => CommitObservation::Contradictory,
            Err(MapError::KeyNotFound) => CommitObservation::Absent,
            Err(_) => CommitObservation::Unreadable,
        }
    } else {
        let Ok(map): Result<HashMap<_, u64, CountsBankCommit>, _> = HashMap::try_from(map) else {
            return CommitObservation::Contradictory;
        };
        match map.get(&transaction, 0) {
            Ok(actual) if actual == expected => CommitObservation::Exact,
            Ok(_) => CommitObservation::Contradictory,
            Err(MapError::KeyNotFound) => CommitObservation::Absent,
            Err(_) => CommitObservation::Unreadable,
        }
    }
}

/// The native target gate behind `validate_targets`: session liveness,
/// backend, scope, pin stability and CPU continuity, in short-circuit
/// order. A free function so unit tests can pin every predicate without a
/// Session; the refusal is always a bare `Topology`, named here.
/// Counter staging admits the session scopes whose links it can bound:
/// one process (PID) and all processes (cgroup/system, enforced by the
/// in-BPF scope gate; link counts are offset-based and scope-independent).
/// The diagnostic-only calling-process scope is never a session scope.
pub(in crate::attach::counter_banks) fn counter_scope_admitted(
    scope: aya::programs::uprobe::UProbeScope,
) -> bool {
    use aya::programs::uprobe::UProbeScope::{AllProcesses, OneProcess};
    matches!(scope, OneProcess(_) | AllProcesses)
}

pub(in crate::attach::counter_banks) fn native_target_gate(
    stopped: bool,
    backend_ok: bool,
    scope_admitted: bool,
    unchanged_ok: bool,
    cpus_now: Option<usize>,
    cpus_expected: usize,
) -> Result<(), &'static str> {
    if stopped {
        return Err(COUNTER_CHECK_SESSION_STOPPED);
    }
    if !backend_ok {
        return Err(COUNTER_CHECK_BACKEND);
    }
    if !scope_admitted {
        return Err(COUNTER_CHECK_SCOPE);
    }
    if !unchanged_ok {
        return Err(COUNTER_CHECK_UNCHANGED);
    }
    if cpus_now != Some(cpus_expected) {
        return Err(COUNTER_CHECK_CPUS);
    }
    Ok(())
}

pub(in crate::attach::counter_banks) struct NativeIo<'a> {
    pub(in crate::attach::counter_banks) session: &'a mut Session,
    pub(in crate::attach::counter_banks) objects: &'a PinnedObjects,
    pub(in crate::attach::counter_banks) custody: &'a mut NativeCustody,
    pub(in crate::attach::counter_banks) cpus: usize,
    pub(in crate::attach::counter_banks) geometry: BankGeometry,
    pub(in crate::attach::counter_banks) reservation: BankReservation,
    pub(in crate::attach::counter_banks) last_check: Option<&'static str>,
}

/// The files of the slots that are new in this step are the scanned ones. A
/// file that changed under older hooks does not stop hooks in other files.
pub(in crate::attach::counter_banks) fn fresh_files_unchanged(
    slots: &[Slot],
    fresh: BankExtent,
    objects: &PinnedObjects,
) -> bool {
    slots
        .get(fresh.first as usize..fresh.end as usize)
        .is_some_and(|slots| crate::attach::preflight_pinned_identity(slots, objects).is_ok())
}

impl NativeIo<'_> {
    /// `validate_targets` with the failing `Topology` gate predicate named.
    /// Non-Topology refusals carry no name.
    pub(in crate::attach::counter_banks) fn validate_targets_detailed(
        &mut self,
        slots: &[Slot],
        published: &[u32],
        fresh: BankExtent,
        old_capacity: usize,
    ) -> Result<(), (BankRefusal, Option<&'static str>)> {
        let stopped = self.session.mutation_stopped();
        let backend_ok = self
            .session
            .counter_banks
            .as_ref()
            .is_some_and(|banks| banks.validate_backend(self.session.setup.backend()).is_ok());
        let scope_admitted = counter_scope_admitted(self.session.setup.uprobe_scope());
        let unchanged_ok = fresh_files_unchanged(slots, fresh, self.objects);
        let cpus_now = aya::util::nr_cpus().ok();
        if let Err(check) = native_target_gate(
            stopped,
            backend_ok,
            scope_admitted,
            unchanged_ok,
            cpus_now,
            self.cpus,
        ) {
            return Err((BankRefusal::Topology, Some(check)));
        }
        validate_maps(&self.session.ebpf, self.geometry).map_err(|refusal| (refusal, None))?;
        if self.custody.charges.len() == self.custody.charges.capacity() {
            return Err((BankRefusal::Budget, None));
        }
        let new_banks = (fresh.first / self.geometry.cells..=(fresh.end - 1) / self.geometry.cells)
            .filter(|&bank| self.custody.banks[bank as usize].is_none())
            .count();
        let provider_copies = slots[fresh.first as usize..fresh.end as usize]
            .iter()
            .try_fold(0usize, |bytes, slot| {
                if self.session.has_slot_link(slot.index)
                    || self
                        .custody
                        .providers
                        .get(slot.index as usize)
                        .is_none_or(Option::is_some)
                {
                    return None;
                }
                bytes.checked_add(
                    self.objects
                        .retained_target_copy_allocation_charge(slot.object)?
                        .checked_mul(4)?,
                )
            })
            .ok_or((BankRefusal::Budget, None))?;
        let (retained, transient, metadata, fds) = stage_requirements(
            self.geometry,
            slots,
            fresh,
            old_capacity,
            self.cpus,
            new_banks,
            provider_copies,
            16,
        )
        .map_err(|refusal| (refusal, None))?;
        check_counter_stage_reservation(self.reservation, (retained, transient, metadata, fds))
            .map_err(|refusal| (refusal, None))?;
        if self.session.setup.backend() == crate::attach::AttachBackend::Multi {
            let (links, capacity) = self.session.book.room();
            check_counter_multi_reservation(
                self.reservation,
                (retained, transient, metadata, fds),
                &slots[fresh.first as usize..fresh.end as usize],
                links,
                capacity,
            )
            .map_err(|refusal| (refusal, None))?;
        }
        check_fd_headroom_with(fds, read_fd_snapshot).map_err(|refusal| (refusal, None))?;
        validate_provider_union(slots, published, fresh, self.objects, self.custody, false)
            .map_err(|refusal| (refusal, None))
    }
}

impl BankIo for NativeIo<'_> {
    fn possible_cpus(&self) -> usize {
        self.cpus
    }

    fn validate_targets(
        &mut self,
        slots: &[Slot],
        published: &[u32],
        fresh: BankExtent,
        old_capacity: usize,
    ) -> Result<(), BankRefusal> {
        let result = self.validate_targets_detailed(slots, published, fresh, old_capacity);
        self.last_check = result.as_ref().err().and_then(|(_, check)| *check);
        result.map_err(|(refusal, _)| refusal)
    }

    fn last_check(&self) -> Option<&'static str> {
        self.last_check
    }

    fn retain_charge(&mut self, charge: ResourceLease) {
        self.custody.retain_charge(charge);
    }

    fn allocate_bank(&mut self, bank: u32, _: &[Slot]) -> Result<u32, BankRefusal> {
        let index = bank as usize;
        if bank >= self.geometry.banks {
            return Err(BankRefusal::Shape(BankShapeCause::BankIndexOutsideGeometry));
        }
        if self.custody.banks[index].is_some() {
            return Err(BankRefusal::Allocated);
        }
        let object = aya_obj::Map::new_from_params(
            6,
            4,
            self.geometry.mode().stats_bytes() as u32,
            self.geometry.cells,
            0,
        );
        let data =
            MapData::create(object, "p11_counter_bank", None).map_err(|_| BankRefusal::Native)?;
        let info = data.info().map_err(|_| BankRefusal::Native)?;
        let id = info.id();
        if id == 0 || self.custody.banks.iter().flatten().any(|old| old.id == id) {
            return Err(BankRefusal::Ownership);
        }
        self.custody.banks[index] = Some(Arc::new(BankHandle {
            map: Map::PerCpuArray(data),
            id,
        }));
        Ok(id)
    }

    fn insert_inner(&mut self, bank: u32, expected_id: u32) -> Result<(), BankRefusal> {
        let held = self
            .custody
            .banks
            .get(bank as usize)
            .and_then(Option::as_ref)
            .ok_or(BankRefusal::Ownership)?;
        if held.id != expected_id {
            return Err(BankRefusal::Quarantined);
        }
        let mut outer = crate::bpf_maps::counter_banks::banks::directory(&mut self.session.ebpf)
            .ok_or(BankRefusal::Shape(BankShapeCause::InsertInnerOuterMissing))?
            .map_err(|_| BankRefusal::Shape(BankShapeCause::InsertInnerOuterView))?;
        let result = outer.insert_new_bank(
            bank,
            map_data(&held.map, BankShapeCause::InsertInnerHeldVariant)?,
        );
        match outer_id(&self.session.ebpf, self.geometry, bank)? {
            Some(id) if id == expected_id && result.is_ok() => Ok(()),
            None if result.is_err() => {
                // No outer key or links ever exposed this positively created map.
                self.custody.banks[bank as usize] = None;
                Err(BankRefusal::Native)
            }
            _ => Err(BankRefusal::Quarantined),
        }
    }

    fn insert_route(&mut self, slot: u32, route: CountsBankRoute) -> Result<(), BankRefusal> {
        if self
            .custody
            .banks
            .get(route.bank as usize)
            .and_then(Option::as_ref)
            .is_none_or(|bank| bank.id != route.inner_id)
        {
            return Err(BankRefusal::Quarantined);
        }
        let map = self
            .session
            .ebpf
            .map_mut(map_key!("COUNTER_BANK_META"))
            .ok_or(BankRefusal::Shape(BankShapeCause::InsertRouteMetaMissing))?;
        let result = if self.geometry.is_legacy() {
            let mut map: HashMap<_, u32, BankMetadata> = HashMap::try_from(map)
                .map_err(|_| BankRefusal::Shape(BankShapeCause::InsertRouteMetaViewLegacy))?;
            map.insert(
                slot,
                legacy_route(slot, route)?,
                crate::attach::bpf_sys::BPF_NOEXIST,
            )
        } else {
            let mut map: HashMap<_, u32, CountsBankRoute> = HashMap::try_from(map)
                .map_err(|_| BankRefusal::Shape(BankShapeCause::InsertRouteMetaViewGrowth))?;
            map.insert(slot, route, crate::attach::bpf_sys::BPF_NOEXIST)
        };
        match observe_route(&self.session.ebpf, self.geometry, slot, route) {
            Ok(Some(true)) if result.is_ok() => Ok(()),
            Ok(None) if result.is_err() => Err(BankRefusal::Native),
            _ => Err(BankRefusal::Quarantined),
        }
    }

    fn attach_inactive(&mut self, slots: &[Slot]) -> Result<(), BankRefusal> {
        self.custody.retain_targets(slots, self.objects)?;
        let first = slots.first().ok_or(BankRefusal::Topology)?.index;
        let end = slots
            .last()
            .ok_or(BankRefusal::Topology)?
            .index
            .checked_add(1)
            .ok_or(BankRefusal::Shape(BankShapeCause::AttachEndOverflow))?;
        let banks = self
            .session
            .counter_banks
            .as_ref()
            .ok_or(BankRefusal::Shape(BankShapeCause::AttachWithoutBanks))?;
        let _stage = banks.begin_link_stage((u64::from(first) << 32) | u64::from(end))?;
        // Separate lane, separate watches: the counter session never ends
        // pre-arm watches, so its ended set is always empty.
        let (failed, mut completed) = self
            .session
            .attach_targets(slots, self.objects, &BTreeSet::new())
            .map_err(|_| BankRefusal::Links)?;
        completed.sort_unstable_by_key(|(slot, _)| *slot);
        let sides = self.session.current_static_sides();
        if !failed.is_empty()
            || completed.len() != slots.len()
            || !completed
                .iter()
                .map(|(slot, _)| *slot)
                .eq(slots.iter().map(|slot| slot.index))
            || crate::attach::preflight_pinned_identity(slots, self.objects).is_err()
            || slots.iter().any(|slot| {
                !sides.contains(&(slot.index, crate::attach::ProbeSide::Entry))
                    || !sides.contains(&(slot.index, crate::attach::ProbeSide::Return))
            })
        {
            return Err(BankRefusal::Links);
        }
        Ok(())
    }

    fn verify_candidate(
        &mut self,
        expected: &StagedExtent,
        all_slots: &[Slot],
        published: &[u32],
    ) -> CandidateCheck {
        let fresh = BankExtent {
            first: expected.commit.first,
            end: expected.commit.end,
        };
        if validate_maps(&self.session.ebpf, self.geometry).is_err()
            || self.session.mutation_stopped()
            || self.session.counter_banks.as_ref().is_none_or(|banks| {
                banks
                    .validate_backend(self.session.setup.backend())
                    .is_err()
            })
            || !counter_scope_admitted(self.session.setup.uprobe_scope())
            || !fresh_files_unchanged(all_slots, fresh, self.objects)
        {
            return CandidateCheck::Contradictory;
        }
        if aya::util::nr_cpus().ok() != Some(self.cpus) {
            return CandidateCheck::Unreadable;
        }
        if validate_provider_union(
            all_slots,
            published,
            fresh,
            self.objects,
            self.custody,
            true,
        )
        .is_err()
        {
            return CandidateCheck::Contradictory;
        }
        let sides = self.session.current_static_sides();
        for &(bank, id) in &expected.bank_ids {
            let Some(held) = self
                .custody
                .banks
                .get(bank as usize)
                .and_then(Option::as_ref)
            else {
                return CandidateCheck::Contradictory;
            };
            // The candidate cause never escapes as a refusal here: a foreign
            // variant contradicts the candidate instead.
            let Ok(data) = map_data(&held.map, BankShapeCause::VerifyRetainedBank) else {
                return CandidateCheck::Contradictory;
            };
            let Ok(info) = data.info() else {
                return CandidateCheck::Unreadable;
            };
            if held.id != id
                || info.id() != id
                || exact_map_metadata(
                    &held.map,
                    MapType::PerCpuArray,
                    4,
                    self.geometry.mode().stats_bytes() as u32,
                    self.geometry.cells,
                    0,
                    BankShapeCause::VerifyRetainedBank,
                )
                .is_err()
            {
                return CandidateCheck::Contradictory;
            }
            match outer_id(&self.session.ebpf, self.geometry, bank) {
                Ok(Some(actual)) if actual == id => {}
                Ok(_) => return CandidateCheck::Contradictory,
                Err(_) => return CandidateCheck::Unreadable,
            }
        }
        for &(slot, route) in &expected.routes {
            if !sides.contains(&(slot, crate::attach::ProbeSide::Entry))
                || !sides.contains(&(slot, crate::attach::ProbeSide::Return))
            {
                return CandidateCheck::Contradictory;
            }
            match observe_route(&self.session.ebpf, self.geometry, slot, route) {
                Ok(Some(true)) => {}
                Ok(_) => return CandidateCheck::Contradictory,
                Err(_) => return CandidateCheck::Unreadable,
            }
        }
        CandidateCheck::Exact
    }

    fn insert_commit(
        &mut self,
        transaction: u64,
        commit: CountsBankCommit,
    ) -> Result<(), BankRefusal> {
        let map = self
            .session
            .ebpf
            .map_mut(map_key!("COUNTER_BANK_COMMIT"))
            .ok_or(BankRefusal::Shape(BankShapeCause::InsertCommitMissing))?;
        let slots = commit.first..commit.end;
        if self.geometry.is_legacy() {
            let mut map: HashMap<_, u64, BankCommit> = HashMap::try_from(map)
                .map_err(|_| BankRefusal::Shape(BankShapeCause::InsertCommitViewLegacy))?;
            map.insert(
                transaction,
                legacy_commit(commit)?,
                crate::attach::bpf_sys::BPF_NOEXIST,
            )
            .map_err(|_| BankRefusal::Commit)?;
        } else {
            let mut map: HashMap<_, u64, CountsBankCommit> = HashMap::try_from(map)
                .map_err(|_| BankRefusal::Shape(BankShapeCause::InsertCommitViewGrowth))?;
            map.insert(transaction, commit, crate::attach::bpf_sys::BPF_NOEXIST)
                .map_err(|_| BankRefusal::Commit)?;
        }
        let now = crate::attach::monotonic_ns();
        self.session.attached_at.counting(slots, now);
        Ok(())
    }

    fn observe_commit(
        &mut self,
        transaction: u64,
        expected: CountsBankCommit,
    ) -> CommitObservation {
        observe_native_commit(&self.session.ebpf, self.geometry, transaction, expected)
    }

    fn remove_route_owned(
        &mut self,
        slot: u32,
        expected: CountsBankRoute,
    ) -> Result<(), BankRefusal> {
        if self
            .custody
            .banks
            .get(expected.bank as usize)
            .and_then(Option::as_ref)
            .is_none_or(|bank| bank.id != expected.inner_id)
            || observe_route(&self.session.ebpf, self.geometry, slot, expected)? != Some(true)
        {
            return Err(BankRefusal::Ownership);
        }
        let map = self
            .session
            .ebpf
            .map_mut(map_key!("COUNTER_BANK_META"))
            .ok_or(BankRefusal::Shape(BankShapeCause::RemoveRouteMetaMissing))?;
        if self.geometry.is_legacy() {
            let mut map: HashMap<_, u32, BankMetadata> = HashMap::try_from(map)
                .map_err(|_| BankRefusal::Shape(BankShapeCause::RemoveRouteMetaViewLegacy))?;
            map.remove(&slot).map_err(|_| BankRefusal::Ownership)
        } else {
            let mut map: HashMap<_, u32, CountsBankRoute> = HashMap::try_from(map)
                .map_err(|_| BankRefusal::Shape(BankShapeCause::RemoveRouteMetaViewGrowth))?;
            map.remove(&slot).map_err(|_| BankRefusal::Ownership)
        }
    }

    fn remove_new_bank_owned(&mut self, bank: u32, expected_id: u32) -> Result<(), BankRefusal> {
        if self
            .custody
            .banks
            .get(bank as usize)
            .and_then(Option::as_ref)
            .is_none_or(|held| held.id != expected_id)
            || outer_id(&self.session.ebpf, self.geometry, bank)? != Some(expected_id)
        {
            return Err(BankRefusal::Ownership);
        }
        let mut outer = crate::bpf_maps::counter_banks::banks::directory(&mut self.session.ebpf)
            .ok_or(BankRefusal::Shape(BankShapeCause::RemoveBankOuterMissing))?
            .map_err(|_| BankRefusal::Shape(BankShapeCause::RemoveBankOuterView))?;
        outer
            .remove_bank(bank)
            .map_err(|_| BankRefusal::Ownership)?;
        if outer_id(&self.session.ebpf, self.geometry, bank)?.is_some() {
            return Err(BankRefusal::Ownership);
        }
        self.custody.banks[bank as usize] = None;
        Ok(())
    }

    fn retire_links(&mut self, slots: &[Slot]) -> Result<(), BankRefusal> {
        let outcome = self
            .session
            .detach_failed_slots(slots)
            .map_err(|_| BankRefusal::Links)?;
        if outcome.pending.is_some()
            || !outcome.rebuild_failures.is_empty()
            || slots
                .iter()
                .any(|slot| self.session.has_slot_link(slot.index))
            || !self.session.detach.failures().is_empty()
        {
            return Err(BankRefusal::Links);
        }
        Ok(())
    }
}
