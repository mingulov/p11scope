//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/counter_banks.rs

use super::*;

#[derive(Clone, Copy)]
pub(super) enum PositionState {
    Pending,
    Published(CountsBankRoute),
    NeverPublishedRetired,
}

#[derive(Clone, Copy)]
pub(super) struct BankPosition {
    pub(super) key: AttachKey,
    pub(super) state: PositionState,
}

pub(super) struct BankDirectory {
    pub(super) geometry: BankGeometry,
    pub(super) positions: Vec<BankPosition>,
    pub(super) bank_ids: Vec<Option<u32>>,
    pub(super) next_transaction: Option<NonZeroU64>,
    pub(super) quarantined: bool,
    pub(super) budget: Option<crate::capacity::CounterBudget>,
}

impl Default for BankDirectory {
    fn default() -> Self {
        Self {
            geometry: BankGeometry::legacy(),
            positions: Vec::new(),
            bank_ids: Vec::new(),
            next_transaction: NonZeroU64::new(1),
            quarantined: false,
            budget: None,
        }
    }
}

pub(super) fn physical(slot: &Slot) -> AttachKey {
    AttachKey {
        object: slot.object,
        file_offset: slot.file_offset,
    }
}

/// Local pin IDs are labels, never cross-store provider identity. The same
/// allocation-free guard protects staging and the reader's row labels.
#[cfg(test)]
pub(super) fn validate_provider_slots<'a>(
    slots: &[Slot],
    objects: &PinnedObjects,
    published: u64,
    mut retained: impl FnMut(u32) -> Option<&'a RetainedInventoryTarget>,
) -> Result<(), BankRefusal> {
    if slots.len() > BANKS || published & !((1u64 << slots.len()) - 1) != 0 {
        return Err(BankRefusal::Ownership);
    }
    let mut endpoints = [None; BANKS];
    for (index, slot) in slots.iter().enumerate() {
        if slot.index as usize != index
            || objects.abi_for(slot.object) != Some(p11scope_manifest::elf::ElfAbi::Lp64)
            || objects.object_unchanged(slot.object) != Ok(true)
        {
            return Err(BankRefusal::Ownership);
        }
        if published & (1 << index) != 0 {
            let held = retained(slot.index).ok_or(BankRefusal::Ownership)?;
            if held.check_unchanged() != Ok(true) || !held.same_object_as(objects, slot.object) {
                return Err(BankRefusal::Ownership);
            }
        }
        let file = objects
            .file_for(slot.object)
            .ok_or(BankRefusal::Ownership)?;
        let metadata = file.metadata().map_err(|_| BankRefusal::Ownership)?;
        let endpoint = (metadata.dev(), metadata.ino(), slot.file_offset);
        if endpoints[..index].contains(&Some(endpoint)) {
            return Err(BankRefusal::Ownership);
        }
        endpoints[index] = Some(endpoint);
    }
    Ok(())
}

pub(super) fn retained_binding(
    slot: &Slot,
    plan: Option<&AttachPlan>,
    objects: Option<&PinnedObjects>,
    held: &RetainedInventoryTarget,
) -> Result<(u64, u64, u64), BankRefusal> {
    if held.abi() != p11scope_manifest::elf::ElfAbi::Lp64 || held.check_unchanged() != Ok(true) {
        return Err(BankRefusal::Ownership);
    }
    let (file, digest) = held.borrowed_file_and_digest();
    if digest.is_empty() {
        return Err(BankRefusal::Ownership);
    }
    if let Some(objects) = objects
        && objects.summary(slot.object).is_some()
        && (objects.object_unchanged(slot.object) != Ok(true)
            || !held.same_object_as(objects, slot.object))
    {
        return Err(BankRefusal::Ownership);
    }
    if let Some(expected) = plan.and_then(|plan| plan.borrowed_target_object_of(slot)) {
        let key = held.object_key();
        if expected.dev != (key.device.major, key.device.minor)
            || expected.ino != key.inode
            || expected.sha256.as_deref() != Some(digest)
        {
            return Err(BankRefusal::Ownership);
        }
    }
    let metadata = file.metadata().map_err(|_| BankRefusal::Ownership)?;
    Ok((metadata.dev(), metadata.ino(), slot.file_offset))
}

pub(super) fn validate_provider_union(
    all_slots: &[Slot],
    published: &[u32],
    fresh: BankExtent,
    objects: &PinnedObjects,
    custody: &NativeCustody,
    require_fresh_retained: bool,
) -> Result<(), BankRefusal> {
    let mut endpoints = Vec::with_capacity(all_slots.len());
    let mut old = published.iter().copied().peekable();
    for slot in all_slots {
        if old.peek() == Some(&slot.index) {
            old.next();
            let held = custody
                .providers
                .get(slot.index as usize)
                .and_then(Option::as_ref)
                .ok_or(BankRefusal::Ownership)?;
            endpoints.push(retained_binding(slot, None, Some(objects), held)?);
        } else if (fresh.first..fresh.end).contains(&slot.index) {
            if require_fresh_retained {
                let held = custody
                    .providers
                    .get(slot.index as usize)
                    .and_then(Option::as_ref)
                    .ok_or(BankRefusal::Ownership)?;
                endpoints.push(retained_binding(slot, None, Some(objects), held)?);
                continue;
            }
            if objects.abi_for(slot.object) != Some(p11scope_manifest::elf::ElfAbi::Lp64)
                || objects.object_unchanged(slot.object) != Ok(true)
            {
                return Err(BankRefusal::Ownership);
            }
            let metadata = objects
                .file_for(slot.object)
                .ok_or(BankRefusal::Ownership)?
                .metadata()
                .map_err(|_| BankRefusal::Ownership)?;
            endpoints.push((metadata.dev(), metadata.ino(), slot.file_offset));
        }
        // Neither a published position nor the fresh extent: Directory has
        // positively classified this historical cell as never published.
    }
    if old.next().is_some() {
        return Err(BankRefusal::Ownership);
    }
    endpoints.sort_unstable();
    if endpoints.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(BankRefusal::Ownership);
    }
    Ok(())
}

impl BankDirectory {
    #[cfg(test)]
    pub(super) fn growth_v2_for(mode: CounterMode) -> Self {
        Self {
            geometry: BankGeometry::checked(mode, 16, 512).expect("closed growth geometry"),
            ..Self::default()
        }
    }

    #[cfg(test)]
    pub(super) fn counts_growth_v2() -> Self {
        Self::growth_v2_for(CounterMode::Counts)
    }

    pub(super) fn allocated_high_water(&self) -> usize {
        self.positions.len()
    }

    pub(super) fn published_indices(&self) -> impl Iterator<Item = u32> + '_ {
        self.positions
            .iter()
            .enumerate()
            .filter_map(|(index, position)| {
                matches!(position.state, PositionState::Published(_)).then_some(index as u32)
            })
    }

    #[cfg(test)]
    pub(super) fn legacy_published_mask(&self) -> Result<u64, BankRefusal> {
        if !self.geometry.is_legacy() {
            return Err(BankRefusal::Shape(BankShapeCause::TestNonLegacyMask));
        }
        legacy_indices_mask(self.published_indices())
    }

    pub(super) fn validate_plan(&self, plan: &AttachPlan) -> Result<(), BankRefusal> {
        self.validate_plan_detailed(plan)
            .map_err(|(refusal, _)| refusal)
    }

    /// `validate_plan` with the failing `Topology` check named. The arms run
    /// in the original short-circuit order, so refusals are identical and
    /// only gain a name.
    pub(super) fn validate_plan_detailed(
        &self,
        plan: &AttachPlan,
    ) -> Result<(), (BankRefusal, Option<&'static str>)> {
        let crate::plan::AdmissionPolicy::Counters(budget) = plan.admission_policy() else {
            return Err((BankRefusal::Shape(BankShapeCause::PlanNotCounters), None));
        };
        if budget.validate_count(plan.slots.len()).is_err()
            || plan.slots.len() > self.geometry.limit() as usize
        {
            return Err((BankRefusal::Shape(BankShapeCause::PlanBudgetMismatch), None));
        }
        if self.budget.is_some_and(|old| old != budget) {
            return Err((BankRefusal::Topology, Some(COUNTER_CHECK_PLAN_BUDGET)));
        }
        if plan.counter_consumed_end() as usize != self.positions.len() {
            return Err((BankRefusal::Topology, Some(COUNTER_CHECK_PLAN_CONSUMED)));
        }
        if plan.slots.len() < self.positions.len() {
            return Err((BankRefusal::Topology, Some(COUNTER_CHECK_PLAN_SHORTER)));
        }
        for (index, slot) in plan.slots.iter().enumerate() {
            if slot.index as usize != index {
                return Err((BankRefusal::Topology, Some(COUNTER_CHECK_PLAN_INDEX)));
            }
            if index >= self.positions.len() && !plan.is_active(slot.index) {
                return Err((BankRefusal::Topology, Some(COUNTER_CHECK_PLAN_INACTIVE)));
            }
            if self
                .positions
                .get(index)
                .is_some_and(|old| old.key != physical(slot))
            {
                return Err((BankRefusal::Topology, Some(COUNTER_CHECK_PLAN_KEY)));
            }
        }
        Ok(())
    }

    pub(super) fn validate_read_plan(&self, plan: &AttachPlan) -> Result<(), BankRefusal> {
        if self.quarantined {
            return Err(BankRefusal::Quarantined);
        }
        if !matches!(plan.admission_policy(), crate::plan::AdmissionPolicy::Counters(budget) if Some(budget) == self.budget)
            || plan.slots.len() > self.positions.len()
            || (!self.geometry.is_legacy() && plan.slots.len() != self.positions.len())
        {
            return Err(BankRefusal::Topology);
        }
        for (index, position) in self.positions.iter().enumerate() {
            let slot = plan.slots.get(index);
            if slot
                .is_some_and(|slot| slot.index as usize != index || physical(slot) != position.key)
            {
                return Err(BankRefusal::Topology);
            }
            match position.state {
                PositionState::Published(_) if slot.is_some() => {}
                PositionState::NeverPublishedRetired
                    if slot.is_none()
                        || (!self.geometry.is_legacy() && !plan.is_active(index as u32)) => {}
                _ => return Err(BankRefusal::Topology),
            }
        }
        Ok(())
    }

    pub(super) fn validate_reservation(
        &self,
        plan: &AttachPlan,
        extent: BankExtent,
        reservation: BankReservation,
        cpus: usize,
    ) -> Result<(), BankRefusal> {
        let new_banks = (0..self.geometry.banks as usize)
            .filter(|&bank| {
                self.bank_ids.get(bank).copied().flatten().is_none()
                    && bank >= (extent.first / self.geometry.cells) as usize
                    && bank <= ((extent.end - 1) / self.geometry.cells) as usize
            })
            .count();
        let (retained, transient, metadata, fds) = stage_requirements(
            self.geometry,
            &plan.slots,
            extent,
            self.positions.capacity(),
            cpus,
            new_banks,
            0,
            4,
        )?;
        check_counter_stage_reservation(reservation, (retained, transient, metadata, fds))
    }

    pub(super) fn stage_with(
        &mut self,
        io: &mut impl BankIo,
        plan: &mut AttachPlan,
        reservation: BankReservation,
        reserve: &SemanticResourceReserver,
    ) -> BankPublication {
        let mut check = None;
        self.stage_with_checked(io, plan, reservation, reserve, &mut check)
    }

    /// `stage_with` with the failing `Topology` check named. Refusal values
    /// are identical; only the name travels alongside.
    pub(super) fn stage_with_detailed(
        &mut self,
        io: &mut impl BankIo,
        plan: &mut AttachPlan,
        reservation: BankReservation,
        reserve: &SemanticResourceReserver,
    ) -> (BankPublication, Option<&'static str>) {
        let mut check = None;
        let publication = self.stage_with_checked(io, plan, reservation, reserve, &mut check);
        (publication, check)
    }

    pub(super) fn stage_with_checked(
        &mut self,
        io: &mut impl BankIo,
        plan: &mut AttachPlan,
        reservation: BankReservation,
        reserve: &SemanticResourceReserver,
        check: &mut Option<&'static str>,
    ) -> BankPublication {
        if self.quarantined {
            return BankPublication::Refused(BankRefusal::Quarantined);
        }
        if let Err((reason, failed)) = self.validate_plan_detailed(plan) {
            *check = failed;
            return BankPublication::Refused(reason);
        }
        let first = self.allocated_high_water() as u32;
        let end = plan.slots.len() as u32;
        if first == end
            || self.positions.iter().enumerate().any(|(index, position)| {
                matches!(position.state, PositionState::NeverPublishedRetired)
                    && (self.geometry.is_legacy() || plan.is_active(index as u32))
            })
        {
            return BankPublication::Refused(BankRefusal::Allocated);
        }
        let extent = match BankExtent::checked(first, end, self.geometry.limit()) {
            Ok(extent) => extent,
            Err(reason) => return BankPublication::Refused(reason),
        };
        let Some(transaction) = self.next_transaction else {
            return BankPublication::Refused(BankRefusal::Exhausted);
        };
        let (retained, transient) = match reservation.charges() {
            Ok(bytes) => bytes,
            Err(reason) => return BankPublication::Refused(reason),
        };
        if let Err(reason) =
            self.validate_reservation(plan, extent, reservation, io.possible_cpus())
        {
            return BankPublication::Refused(reason);
        }
        let existing_banks = self.bank_ids.iter().flatten().count();
        let new_banks = (0..self.geometry.banks as usize)
            .filter(|&bank| {
                self.bank_ids.get(bank).copied().flatten().is_none()
                    && bank >= (extent.first / self.geometry.cells) as usize
                    && bank <= ((extent.end - 1) / self.geometry.cells) as usize
            })
            .count();
        let total_after = match existing_banks.checked_add(new_banks) {
            Some(total) => total,
            None => return BankPublication::Refused(BankRefusal::Budget),
        };
        if let Err(reason) =
            check_counter_map_memory_for_geometry(self.geometry, io.possible_cpus(), total_after)
        {
            return BankPublication::Refused(reason);
        }
        let charge = match reserve.reserve(retained) {
            Ok(charge) => charge,
            Err(_) => return BankPublication::Refused(BankRefusal::Budget),
        };
        let _scratch = match reserve.reserve(transient) {
            Ok(charge) => charge,
            Err(_) => return BankPublication::Refused(BankRefusal::Budget),
        };
        // Every allocation below is within the precharged request envelope.
        // Exclude ONLY positively never-published holes from uniqueness.
        let mut keys = Vec::with_capacity(plan.slots.len());
        for slot in &plan.slots {
            if self
                .positions
                .get(slot.index as usize)
                .is_some_and(|position| {
                    matches!(position.state, PositionState::NeverPublishedRetired)
                })
            {
                continue;
            }
            keys.push(physical(slot));
        }
        keys.sort_unstable();
        if keys.windows(2).any(|pair| pair[0] == pair[1]) {
            *check = Some(COUNTER_CHECK_DUPLICATE);
            return BankPublication::Refused(BankRefusal::Topology);
        }
        let mut published = Vec::with_capacity(self.positions.len());
        published.extend(self.published_indices());
        if let Err(reason) =
            io.validate_targets(&plan.slots, &published, extent, self.positions.capacity())
        {
            if reason == BankRefusal::Topology {
                *check = io.last_check();
            }
            return BankPublication::Refused(reason);
        }
        let slots = plan.slots[first as usize..end as usize].to_vec();
        let mut positions = Vec::with_capacity(plan.slots.len());
        positions.extend_from_slice(&self.positions);
        positions.extend(slots.iter().map(|slot| BankPosition {
            key: physical(slot),
            state: PositionState::Pending,
        }));
        let mut routes = Vec::with_capacity(extent.len());
        let mut ids = Vec::with_capacity(self.geometry.banks as usize);
        let mut inserted_routes = Vec::with_capacity(extent.len());
        let mut inserted_banks = Vec::with_capacity(self.geometry.banks as usize);
        let mut bank_ids = Vec::with_capacity(self.geometry.banks as usize);
        bank_ids.extend_from_slice(&self.bank_ids);
        bank_ids.resize(self.geometry.banks as usize, None);
        let commit = CountsBankCommit {
            first,
            end,
            configuration: self.geometry.configuration,
        };
        if io.observe_commit(transaction.get(), commit) != CommitObservation::Absent {
            self.quarantined = true;
            return BankPublication::Refused(BankRefusal::Quarantined);
        }
        if let Err(error) = plan.consume_counter_extent(first, end) {
            *check = Some(consume_check_name(error));
            return BankPublication::Refused(BankRefusal::Topology);
        }
        // Once native work may start, this same plan and directory retain the
        // consumed extent even if a clean rollback never publishes it.
        io.retain_charge(charge);
        self.positions = positions;
        self.budget = match plan.admission_policy() {
            crate::plan::AdmissionPolicy::Counters(budget) => Some(budget),
            crate::plan::AdmissionPolicy::Detailed(_)
            | crate::plan::AdmissionPolicy::Inventory(_) => {
                unreachable!("validated counter policy")
            }
        };
        self.next_transaction = transaction.get().checked_add(1).and_then(NonZeroU64::new);
        let mut links_attempted = false;
        let mut commit_attempted = false;
        let mut candidate = None;
        let result = (|| {
            let first_bank = self.geometry.locate(first)?.0;
            let last_bank = self.geometry.locate(end - 1)?.0;
            for bank in first_bank..=last_bank {
                let id = match bank_ids[bank as usize] {
                    Some(id) => id,
                    None => {
                        let id = io.allocate_bank(bank, &plan.slots)?;
                        if id == 0 || bank_ids.iter().flatten().any(|old| *old == id) {
                            return Err(BankRefusal::Quarantined);
                        }
                        io.insert_inner(bank, id)?;
                        inserted_banks.push((bank, id));
                        bank_ids[bank as usize] = Some(id);
                        id
                    }
                };
                ids.push((bank, id));
            }
            for slot in &slots {
                let (bank, cell) = self.geometry.locate(slot.index)?;
                let route = CountsBankRoute {
                    transaction: transaction.get(),
                    first,
                    end,
                    bank,
                    cell,
                    inner_id: bank_ids[bank as usize].ok_or(BankRefusal::Ownership)?,
                    reserved_zero: 0,
                };
                io.insert_route(slot.index, route)?;
                inserted_routes.push((slot.index, route));
                routes.push((slot.index, route));
            }
            links_attempted = true;
            io.attach_inactive(&slots)?;
            let expected =
                StagedExtent::checked_with(self.geometry, transaction, commit, routes, ids)
                    .map_err(|_| BankRefusal::Quarantined)?;
            if io.verify_candidate(&expected, &plan.slots, &published) != CandidateCheck::Exact {
                return Err(BankRefusal::Quarantined);
            }
            commit_attempted = true;
            let result = io.insert_commit(expected.transaction.get(), expected.commit);
            candidate = Some(expected);
            result
        })();
        if commit_attempted {
            let Some(expected) = candidate.as_ref() else {
                return self.quarantine(transaction.get(), extent);
            };
            // Even a confirmed absent commit permits rollback only while the
            // complete candidate still has its original ownership facts.
            if io.verify_candidate(expected, &plan.slots, &published) != CandidateCheck::Exact {
                return self.quarantine(transaction.get(), extent);
            }
        }
        if result == Err(BankRefusal::Quarantined) {
            return self.quarantine(transaction.get(), extent);
        }
        match io.observe_commit(transaction.get(), commit) {
            CommitObservation::Exact if commit_attempted => {
                let Some(expected) = candidate else {
                    return self.quarantine(transaction.get(), extent);
                };
                for &(slot, route) in &expected.routes {
                    self.positions[slot as usize].state = PositionState::Published(route);
                }
                self.bank_ids = bank_ids;
                BankPublication::Published {
                    transaction: transaction.get(),
                    extent,
                }
            }
            CommitObservation::Absent => {
                let mut clean = true;
                for &(slot, route) in inserted_routes.iter().rev() {
                    clean &= io.remove_route_owned(slot, route).is_ok();
                }
                if links_attempted {
                    clean &= io.retire_links(&slots).is_ok();
                }
                for &(bank, id) in inserted_banks.iter().rev() {
                    clean &= io.remove_new_bank_owned(bank, id).is_ok();
                }
                if !clean {
                    return self.quarantine(transaction.get(), extent);
                }
                for position in &mut self.positions[first as usize..end as usize] {
                    position.state = PositionState::NeverPublishedRetired;
                }
                for slot in first..end {
                    plan.deactivate(slot);
                }
                BankPublication::RolledBack {
                    transaction: transaction.get(),
                    extent,
                    reason: result.err().unwrap_or(BankRefusal::Commit),
                }
            }
            _ => self.quarantine(transaction.get(), extent),
        }
    }

    pub(super) fn quarantine(&mut self, transaction: u64, extent: BankExtent) -> BankPublication {
        self.quarantined = true;
        BankPublication::Quarantined {
            transaction,
            extent,
        }
    }
}

pub(super) fn legacy_commit(commit: CountsBankCommit) -> Result<BankCommit, BankRefusal> {
    if commit.configuration != BANK_CONFIG {
        return Err(BankRefusal::Shape(BankShapeCause::LegacyCommitConfig));
    }
    let extent = BankExtent::checked(commit.first, commit.end, BANKS as u32)?;
    Ok(BankCommit {
        mask: extent.legacy_mask()?,
        configuration: BANK_CONFIG,
    })
}

pub(super) fn legacy_route(slot: u32, route: CountsBankRoute) -> Result<BankMetadata, BankRefusal> {
    let extent = BankExtent::checked(route.first, route.end, BANKS as u32)?;
    if route.transaction == 0
        || route.bank != slot
        || route.cell != 0
        || route.inner_id == 0
        || route.reserved_zero != 0
        || slot < extent.first
        || slot >= extent.end
    {
        return Err(BankRefusal::Shape(BankShapeCause::LegacyRouteFields));
    }
    Ok(BankMetadata {
        transaction: route.transaction,
        mask: extent.legacy_mask()?,
        logical_slot: slot,
        cells: 1,
    })
}

pub(super) fn stage_slot_bytes(slot: &Slot) -> Option<usize> {
    size_of::<Slot>()
        .checked_add(8 * OWNED_ALLOCATION_PADDING)?
        .checked_add(slot.object_path.capacity())?
        .checked_add(slot.names.capacity().checked_mul(size_of::<String>())?)?
        .checked_add(
            slot.module_ids
                .capacity()
                .checked_mul(size_of::<crate::plan::ModuleId>())?,
        )?
        .checked_add(slot.names.iter().try_fold(0usize, |sum, name| {
            sum.checked_add(name.capacity())?
                .checked_add(OWNED_ALLOCATION_PADDING)
        })?)
}
