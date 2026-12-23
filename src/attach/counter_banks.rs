//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Private counter publication, retained native custody and charged collection.

use super::{BpfLoopVerdict, CapturePolicy, Scope, Session};
use crate::discovery::identity::{PinnedObjectId, PinnedObjects, RetainedInventoryTarget};
use crate::plan::{AttachKey, AttachPlan, Slot};
use crate::semantics_edge::resources::{
    OWNED_ALLOCATION_PADDING, ResourceLease, SemanticResourcePool, SemanticResourceReserver,
};
use anyhow::{Context, Result, ensure};
use aya::Ebpf;
use aya::maps::{HashMap, HashOfMaps, Map, MapData, MapError, MapType};
use aya::programs::UProbe;
use p11scope_ebpf_common::{
    CallStart, CounterMode, MAX_SLOTS, RV_ENTRIES, START_ENTRIES, SlotStats,
};
use std::collections::BTreeSet;
use std::mem::size_of;
use std::num::NonZeroU64;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

mod budgets;
mod collect;
mod directory;
mod io;
mod refusal;
mod spec;

pub(crate) use self::budgets::*;
pub(crate) use self::collect::*;
use self::directory::*;
pub(crate) use self::io::*;
pub(crate) use self::refusal::*;
pub(crate) use self::spec::*;

fn production_geometry_for(object: &[u8], outputs: &str) -> Result<BankGeometry, BankRefusal> {
    if outputs == "counts-bank-proof" {
        return Ok(BankGeometry::legacy());
    }
    let mut selected = None;
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        if object == counter_object_for_mode(mode) {
            if selected.is_some() {
                return Err(BankRefusal::Shape(BankShapeCause::ObjectAmbiguous));
            }
            selected = Some(mode);
        }
    }
    let mode = selected.ok_or(BankRefusal::Shape(BankShapeCause::ObjectUnknown))?;
    if !outputs
        .split(',')
        .any(|token| token == bank_growth_token(mode))
    {
        return Err(BankRefusal::Shape(BankShapeCause::TokenNotEmitted));
    }
    BankGeometry::selected(bank_growth_token(mode))
}

/// Native operations sit below the production transaction. No operation may
/// replace a key or discard ownership when it reports an uncertain result.
trait BankIo {
    fn possible_cpus(&self) -> usize;
    fn validate_targets(
        &mut self,
        slots: &[Slot],
        published: &[u32],
        fresh: BankExtent,
        old_capacity: usize,
    ) -> Result<(), BankRefusal>;
    /// Check name for the last `validate_targets` call when it refused a
    /// bare `Topology`, `None` otherwise. Fake IOs keep the default.
    fn last_check(&self) -> Option<&'static str> {
        None
    }
    fn retain_charge(&mut self, charge: ResourceLease);
    fn allocate_bank(&mut self, bank: u32, all_slots: &[Slot]) -> Result<u32, BankRefusal>;
    fn insert_inner(&mut self, bank: u32, expected_id: u32) -> Result<(), BankRefusal>;
    fn insert_route(&mut self, slot: u32, route: CountsBankRoute) -> Result<(), BankRefusal>;
    fn attach_inactive(&mut self, slots: &[Slot]) -> Result<(), BankRefusal>;
    fn verify_candidate(
        &mut self,
        expected: &StagedExtent,
        all_slots: &[Slot],
        published: &[u32],
    ) -> CandidateCheck;
    fn insert_commit(
        &mut self,
        transaction: u64,
        commit: CountsBankCommit,
    ) -> Result<(), BankRefusal>;
    fn observe_commit(&mut self, transaction: u64, expected: CountsBankCommit)
    -> CommitObservation;
    fn remove_route_owned(
        &mut self,
        slot: u32,
        expected: CountsBankRoute,
    ) -> Result<(), BankRefusal>;
    fn remove_new_bank_owned(&mut self, bank: u32, expected_id: u32) -> Result<(), BankRefusal>;
    fn retire_links(&mut self, slots: &[Slot]) -> Result<(), BankRefusal>;
}

#[cfg(test)]
fn legacy_indices_mask(indices: impl IntoIterator<Item = u32>) -> Result<u64, BankRefusal> {
    let mut mask = 0;
    for index in indices {
        if index >= BANKS as u32 || mask & (1 << index) != 0 {
            return Err(BankRefusal::Shape(BankShapeCause::TestLegacyIndexInvalid));
        }
        mask |= 1 << index;
    }
    Ok(mask)
}

/// Map-of-maps lookup returns an ID. Borrow the retained outer FD directly;
/// unlike HashOfMaps::get this does not open another inner FD on each scrape.
fn outer_id(ebpf: &Ebpf, geometry: BankGeometry, key: u32) -> Result<Option<u32>, BankRefusal> {
    // Pin buffer sizes at this raw-syscall seam even if another crate-private
    // caller has replaced an Ebpf map since the original preparation.
    exact_map(
        ebpf,
        "COUNTER_BANKS",
        MapType::HashOfMaps,
        4,
        4,
        geometry.banks,
        128,
    )?;
    let Some(Map::HashOfMaps(data)) = crate::bpf_maps::counter_banks::banks::map(ebpf) else {
        return Err(BankRefusal::Shape(BankShapeCause::OuterNotHashOfMaps));
    };
    let mut value = 0u32;
    let attr = crate::attach::BpfMapElementAttr {
        map_fd: data.fd().as_fd().as_raw_fd() as u32,
        key: (&key as *const u32) as u64,
        value: (&mut value as *mut u32) as u64,
        ..Default::default()
    };
    match crate::attach::bpf_map_element_syscall(
        crate::attach::bpf_sys::BPF_MAP_LOOKUP_ELEM,
        &attr,
        size_of::<crate::attach::BpfMapElementAttr>(),
    ) {
        Ok(()) => Ok(Some(value)),
        Err(error) if error.raw_os_error() == Some(libc::ENOENT) => Ok(None),
        Err(_) => Err(BankRefusal::Quarantined),
    }
}

impl CounterBanks {
    /// Sizes every detail-window child from the session's `--ring-bytes`
    /// through `run`'s `resolve_detail_child_ring_bytes`.
    pub(super) fn with_detail_child_ring_bytes(mut self, ring_bytes: Option<u32>) -> Self {
        self.detail_child_ring_bytes = crate::run::resolve_detail_child_ring_bytes(ring_bytes);
        self
    }

    #[cfg(test)]
    pub(crate) fn detail_child_ring_bytes(&self) -> u32 {
        self.detail_child_ring_bytes
    }

    pub(super) fn geometry_mode(&self) -> CounterMode {
        self.geometry.mode()
    }

    fn budgets(&self, rv_used: usize) -> Result<CounterBudgets, BankRefusal> {
        let directory = self
            .directory
            .lock()
            .map_err(|_| BankRefusal::Quarantined)?;
        if directory.geometry != self.geometry {
            return Err(BankRefusal::Shape(BankShapeCause::SnapshotGeometryChanged));
        }
        self.geometry.validate()?;
        let published = directory.published_indices().count();
        let holes = directory
            .positions
            .iter()
            .filter(|position| matches!(position.state, PositionState::NeverPublishedRetired))
            .count();
        let ceiling = self.geometry.limit() as usize;
        let rv_limit = self.geometry.rv_keys();
        if rv_used > rv_limit {
            return Err(BankRefusal::Topology);
        }
        let allocated_banks = directory.bank_ids.iter().flatten().count();
        // Parent §3 FD row: Singles projects 2*published + banks + 1, Multi
        // projects 2*published + banks.
        let extra = match self.backend {
            crate::attach::AttachBackend::Singles => 1,
            crate::attach::AttachBackend::Multi => 0,
        };
        let projected = published
            .checked_mul(2)
            .and_then(|n| n.checked_add(allocated_banks))
            .and_then(|n| n.checked_add(extra))
            .ok_or(BankRefusal::Budget)?;
        let soft = match read_fd_snapshot()?.soft_limit {
            FdLimit::Finite(limit) => Some(limit),
            FdLimit::Unlimited => None,
        };
        let fixed = counter_fixed_map_bytes(self.cpus)?;
        let per_bank = self.geometry.bank_payload_bytes(self.cpus)?;
        let charged = fixed
            .checked_add(
                allocated_banks
                    .checked_mul(per_bank)
                    .ok_or(BankRefusal::Budget)?,
            )
            .ok_or(BankRefusal::Budget)?;
        Ok(CounterBudgets {
            endpoints: CounterEndpointBudgets {
                published,
                holes,
                ceiling,
            },
            rv_keys: CounterRvBudgets {
                used: rv_used,
                limit: rv_limit,
            },
            start: CounterStartBudgets { limit: 16384 },
            fd: CounterFdBudgets { projected, soft },
            memory: CounterMemoryBudgets {
                charged,
                limit: COUNTER_MAP_MEMORY_LIMIT,
            },
        })
    }

    pub(super) fn validate_backend(
        &self,
        backend: crate::attach::AttachBackend,
    ) -> Result<(), BankRefusal> {
        if self.backend == backend {
            Ok(())
        } else {
            Err(BankRefusal::Topology)
        }
    }

    fn validate_unlinked_backend(
        &self,
        backend: crate::attach::AttachBackend,
        links: &[crate::attach::RegisteredLink],
    ) -> Result<(), BankRefusal> {
        self.validate_backend(backend)?;
        if links.is_empty() {
            Ok(())
        } else {
            Err(BankRefusal::Allocated)
        }
    }

    fn begin_link_stage(&self, word: u64) -> Result<LinkStage, BankRefusal> {
        let first = (word >> 32) as u32;
        let end = word as u32;
        BankExtent::checked(first, end, self.geometry.limit())
            .map_err(|_| BankRefusal::Quarantined)?;
        if self
            .link_staging
            .compare_exchange(0, word, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            return Err(BankRefusal::Quarantined);
        }
        Ok(LinkStage(Arc::clone(&self.link_staging)))
    }

    pub(super) fn permits_link_stage(&self, slots: &[Slot]) -> bool {
        let word = self.link_staging.load(Ordering::Relaxed);
        let first = (word >> 32) as u32;
        let end = word as u32;
        let Ok(extent) = BankExtent::checked(first, end, self.geometry.limit()) else {
            return false;
        };
        slots.len() == extent.len()
            && slots
                .iter()
                .enumerate()
                .all(|(offset, slot)| slot.index == first + offset as u32)
    }
}

/// First broad-identity mismatch between the open mark and a later mark,
/// in generation/indices/bank-ids/transaction order. An appended index
/// tail, appended banks, an advanced waterline and exhaustion past the
/// open mark all verify clean: the prefix is what must hold.
fn verify_broad_mark(before: &BroadReadMark, after: &BroadReadMark) -> Option<DetailToggleDrift> {
    if before.generation != after.generation {
        return Some(DetailToggleDrift::Generation {
            before: before.generation,
            after: after.generation,
        });
    }
    if after.indices.len() < before.indices.len()
        || after.indices[..before.indices.len()] != before.indices[..]
    {
        return Some(DetailToggleDrift::Indices {
            before: before.indices.clone(),
            after: after.indices.clone(),
        });
    }
    for (bank, id) in &before.bank_ids {
        let current = after
            .bank_ids
            .iter()
            .find_map(|(other, other_id)| (*other == *bank).then_some(*other_id));
        if current != Some(*id) {
            return Some(DetailToggleDrift::BankIds {
                bank: *bank,
                before: Some(*id),
                after: current,
            });
        }
    }
    let orders = match (before.transaction, after.transaction) {
        (Some(first), Some(second)) => second >= first,
        (Some(_), None) => true,
        (None, None) => true,
        (None, Some(_)) => false,
    };
    if !orders {
        return Some(DetailToggleDrift::Transaction {
            before: before.transaction,
            after: after.transaction,
        });
    }
    None
}

/// Whether a retained child target is the broad retained object:
/// equal non-empty digest, equal pin, and the same kernel file behind
/// both fds. The pin-store comparison's target-vs-target form (the
/// store form additionally short-circuits on equal mappings, which
/// implies the same kernel file; an fstat failure here refuses
/// fail-closed instead).
fn retained_same_object(child: &RetainedInventoryTarget, broad: &RetainedInventoryTarget) -> bool {
    let (_, child_digest) = child.borrowed_file_and_digest();
    let (_, broad_digest) = broad.borrowed_file_and_digest();
    !broad_digest.is_empty()
        && child_digest == broad_digest
        && child.content_key() == broad.content_key()
        && retained_same_kernel_file(child, broad)
}

#[cfg(test)]
pub(crate) mod tests;
