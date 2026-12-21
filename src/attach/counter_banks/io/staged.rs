//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/counter_banks/io.rs

use super::*;

pub(in crate::attach::counter_banks) struct StagedExtent {
    pub(in crate::attach::counter_banks) transaction: NonZeroU64,
    pub(in crate::attach::counter_banks) commit: CountsBankCommit,
    pub(in crate::attach::counter_banks) routes: Vec<(u32, CountsBankRoute)>,
    pub(in crate::attach::counter_banks) bank_ids: Vec<(u32, u32)>,
}

impl StagedExtent {
    #[cfg(test)]
    pub(in crate::attach::counter_banks) fn checked(
        transaction: NonZeroU64,
        commit: CountsBankCommit,
        routes: Vec<(u32, CountsBankRoute)>,
        bank_ids: Vec<(u32, u32)>,
    ) -> Result<Self, BankRefusal> {
        Self::checked_with(
            BankGeometry::checked(CounterMode::Counts, 16, 512)?,
            transaction,
            commit,
            routes,
            bank_ids,
        )
    }

    pub(in crate::attach::counter_banks) fn checked_with(
        geometry: BankGeometry,
        transaction: NonZeroU64,
        commit: CountsBankCommit,
        routes: Vec<(u32, CountsBankRoute)>,
        bank_ids: Vec<(u32, u32)>,
    ) -> Result<Self, BankRefusal> {
        let extent = BankExtent::checked(commit.first, commit.end, geometry.limit())?;
        let first_bank = geometry.locate(extent.first)?.0;
        let last_bank = geometry.locate(extent.end - 1)?.0;
        if commit.configuration != geometry.configuration
            || routes.len() != extent.len()
            || bank_ids.len() != (last_bank - first_bank + 1) as usize
        {
            return Err(BankRefusal::Shape(BankShapeCause::StagedExtentMismatch));
        }
        for (index, &(bank, id)) in bank_ids.iter().enumerate() {
            if bank != first_bank + index as u32
                || id == 0
                || bank_ids[..index].iter().any(|(_, old)| *old == id)
            {
                return Err(BankRefusal::Ownership);
            }
        }
        for (index, &(slot, route)) in routes.iter().enumerate() {
            if slot != extent.first + index as u32
                || route.transaction != transaction.get()
                || (route.first, route.end) != (extent.first, extent.end)
                || (route.bank, route.cell) != geometry.locate(slot)?
                || route.reserved_zero != 0
                || bank_ids[(route.bank - first_bank) as usize].1 != route.inner_id
            {
                return Err(BankRefusal::Ownership);
            }
        }
        Ok(Self {
            transaction,
            commit,
            routes,
            bank_ids,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::attach::counter_banks) enum CandidateCheck {
    Exact,
    Contradictory,
    Unreadable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::attach::counter_banks) enum CommitObservation {
    Absent,
    Exact,
    Contradictory,
    Unreadable,
}

pub(crate) struct BankHandle {
    pub(crate) map: Map,
    pub(in crate::attach::counter_banks) id: u32,
}

pub(in crate::attach::counter_banks) struct NativeCustody {
    pub(in crate::attach::counter_banks) banks: [Option<Arc<BankHandle>>; GROWTH_BANKS],
    pub(in crate::attach::counter_banks) providers: Vec<Option<RetainedInventoryTarget>>,
    // Last: all native handles and retained identity drop before their charges.
    pub(in crate::attach::counter_banks) charges: Vec<ResourceLease>,
}

impl NativeCustody {
    pub(in crate::attach::counter_banks) fn retain_charge(&mut self, charge: ResourceLease) {
        assert!(
            self.charges.len() < self.charges.capacity(),
            "preflight reserves every consumed extent holder"
        );
        self.charges.push(charge);
    }

    pub(in crate::attach::counter_banks) fn retain_targets(
        &mut self,
        slots: &[Slot],
        objects: &PinnedObjects,
    ) -> Result<(), BankRefusal> {
        for slot in slots {
            if self
                .providers
                .get(slot.index as usize)
                .is_none_or(Option::is_some)
                || objects.abi_for(slot.object) != Some(p11scope_manifest::elf::ElfAbi::Lp64)
                || objects.object_unchanged(slot.object) != Ok(true)
            {
                return Err(BankRefusal::Ownership);
            }
        }
        for slot in slots {
            self.providers[slot.index as usize] = Some(
                objects
                    .retain_inventory_target(slot.object)
                    .map_err(|_| BankRefusal::Ownership)?,
            );
        }
        Ok(())
    }
}

/// Shared by Session and every actual transferred link, including uncertain
/// close/abandonment. The same owner covers all maps, identities and attempts.
pub(crate) struct CounterKeepalive {
    pub(in crate::attach::counter_banks) custody: Mutex<NativeCustody>,
    pub(in crate::attach::counter_banks) _base: ResourceLease,
}

impl CounterKeepalive {
    pub(crate) fn precharge(reserve: &SemanticResourceReserver, bytes: usize) -> Result<Arc<Self>> {
        Self::precharge_with_geometry(reserve, bytes, BankGeometry::legacy())
    }

    // One checked holder formula serves standalone precharge and preparation's
    // map/custody overlap. The latter already counts Self in its inline floor.
    pub(in crate::attach::counter_banks) fn allocation_bytes(
        geometry: BankGeometry,
    ) -> Result<usize> {
        geometry
            .validate()
            .map_err(|_| anyhow::anyhow!("unsupported counter geometry"))?;
        (geometry.limit() as usize)
            .checked_mul(size_of::<Option<RetainedInventoryTarget>>() + size_of::<ResourceLease>())
            .and_then(|n| {
                n.checked_add(
                    size_of::<Self>() + 2 * size_of::<usize>() + 3 * OWNED_ALLOCATION_PADDING,
                )
            })
            .context("counter custody capacity overflow")
    }

    pub(in crate::attach::counter_banks) fn precharge_with_geometry(
        reserve: &SemanticResourceReserver,
        bytes: usize,
        geometry: BankGeometry,
    ) -> Result<Arc<Self>> {
        let required = Self::allocation_bytes(geometry)?;
        let positions = geometry.limit() as usize;
        ensure!(
            bytes >= required,
            "counter custody reservation is smaller than its bounded holders"
        );
        let charge = reserve
            .reserve(bytes)
            .map_err(|_| anyhow::anyhow!("counter custody reservation refused"))?;
        let mut providers = Vec::with_capacity(positions);
        providers.resize_with(positions, || None);
        Ok(Arc::new(Self {
            custody: Mutex::new(NativeCustody {
                banks: std::array::from_fn(|_| None),
                providers,
                charges: Vec::with_capacity(positions),
            }),
            _base: charge,
        }))
    }
}
