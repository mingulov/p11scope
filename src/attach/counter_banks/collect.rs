//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/counter_banks.rs

use super::*;
use crate::bpf_maps::ReadMap;

pub(crate) use self::detail_window::*;

mod detail_window;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BankPublication {
    Published {
        transaction: u64,
        extent: BankExtent,
    },
    RolledBack {
        transaction: u64,
        extent: BankExtent,
        reason: BankRefusal,
    },
    Quarantined {
        transaction: u64,
        extent: BankExtent,
    },
    Refused(BankRefusal),
}

/// Crate-visible (6.15) so the selected-detail adapter can name the banks
/// handle its reserve/close entry points take. The handle's methods keep
/// their own narrow visibility; only the gate's reserve/close surface is
/// `pub(crate)`. No logic change: widening the handle type alone.
pub(crate) struct CounterBanks {
    pub(super) directory: Arc<Mutex<BankDirectory>>,
    pub(in crate::attach) keepalive: Arc<CounterKeepalive>,
    pub(super) cpus: usize,
    pub(super) geometry: BankGeometry,
    pub(super) backend: crate::attach::AttachBackend,
    // Immutable geometry avoids reentering the Directory lock during stage.
    pub(super) link_staging: Arc<AtomicU64>,
    pub(super) terminal: Option<ResourceLease>,
    /// EVENTS ring each detail-window child is charged (and must load):
    /// `resolve_detail_child_ring_bytes` of the session's `--ring-bytes`.
    pub(super) detail_child_ring_bytes: u32,
    /// Name of the check behind the last staging that refused a bare
    /// `Topology`.
    pub(super) last_check: Option<&'static str>,
}

pub(super) struct LinkStage(pub(super) Arc<AtomicU64>);
impl Drop for LinkStage {
    fn drop(&mut self) {
        self.0.store(0, Ordering::Relaxed);
    }
}

pub(in crate::attach) fn retain_link(
    link: crate::attach::OwnedLink,
    keepalive: Option<&Arc<CounterKeepalive>>,
) -> crate::attach::OwnedLink {
    match keepalive {
        Some(keepalive) => link.retain_counter(Arc::clone(keepalive)),
        None => link,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum BankReadStatus {
    Healthy,
    Routing,
    Quarantined,
}

/// The mode comes only from the prepared bank geometry word. It is never
/// inferred from a caller's requested mode, a map's name, or a value size.
#[derive(Clone, Copy)]
pub(super) struct CounterReaderProfile {
    pub(super) cpus: usize,
    pub(super) geometry: BankGeometry,
}

impl CounterReaderProfile {
    pub(super) fn mode(&self) -> CounterMode {
        self.geometry.mode()
    }
    pub(super) fn logical_slots(&self) -> usize {
        self.geometry.logical_slots()
    }
    pub(super) fn rv_keys(&self) -> usize {
        self.geometry.rv_keys()
    }
    pub(super) fn start_rows(&self) -> u32 {
        16384
    }
    pub(super) fn possible_cpus(&self) -> usize {
        self.cpus
    }
}

pub(super) fn reader_profile_with(
    banks: Option<&CounterBanks>,
    metadata: impl FnMut(&str) -> Result<crate::attach::ExactMapMetadata, BankRefusal>,
    possible_cpus: impl FnOnce() -> Result<usize, BankRefusal>,
) -> Result<Option<CounterReaderProfile>, BankRefusal> {
    let Some(banks) = banks else { return Ok(None) };
    let directory = banks
        .directory
        .lock()
        .map_err(|_| BankRefusal::Quarantined)?;
    if directory.quarantined {
        return Err(BankRefusal::Quarantined);
    }
    if directory.geometry != banks.geometry {
        return Err(BankRefusal::Shape(BankShapeCause::BindingGeometryChanged));
    }
    directory.geometry.validate()?;
    drop(directory);
    let cpus = possible_cpus()?;
    if cpus == 0 || cpus != banks.cpus {
        return Err(BankRefusal::Topology);
    }
    validate_maps_for(banks.geometry, metadata)?;
    Ok(Some(CounterReaderProfile {
        cpus,
        geometry: banks.geometry,
    }))
}

/// A fresh-read borrow of the original prepared Session. It cannot be made
/// from a CLI mode and cannot survive a mutable growth operation on Session.
/// Collection identity only: this grants no capture or admission authority.
pub(crate) struct CounterReaderBinding<'s> {
    pub(super) session: &'s Session,
    pub(super) profile: CounterReaderProfile,
}

impl<'s> CounterReaderBinding<'s> {
    pub(crate) fn mode(&self) -> CounterMode {
        self.profile.mode()
    }
    pub(crate) fn generation(&self) -> NonZeroU64 {
        self.session.counter_collection_generation()
    }
    pub(crate) fn logical_slots(&self) -> usize {
        self.profile.logical_slots()
    }
    pub(crate) fn rv_keys(&self) -> usize {
        self.profile.rv_keys()
    }
    pub(crate) fn start_rows(&self) -> u32 {
        self.profile.start_rows()
    }
    pub(crate) fn possible_cpus(&self) -> usize {
        self.profile.possible_cpus()
    }
    pub(crate) fn session(&self) -> &'s Session {
        self.session
    }
}

impl Session {
    /// None means actual legacy state only. A present counter owner never
    /// falls back to legacy acquisition after shape, topology or health refusal.
    pub(crate) fn counter_reader_binding(
        &self,
    ) -> Result<Option<CounterReaderBinding<'_>>, BankRefusal> {
        reader_profile_with(
            self.counter_banks.as_ref(),
            |name| {
                let cause = profile_map_cause(name);
                bank_shape(&self.ebpf, name, cause)?
                    .metadata(name)
                    .map_err(|_| BankRefusal::Native)
            },
            || aya::util::nr_cpus().map_err(|_| BankRefusal::Native),
        )
        .map(|profile| {
            profile.map(|profile| CounterReaderBinding {
                session: self,
                profile,
            })
        })
    }
}

#[derive(Clone, Copy)]
pub(super) struct PublishedRow {
    pub(super) index: u32,
    pub(super) key: AttachKey,
    pub(super) route: CountsBankRoute,
}

/// Charged read-only Directory selection. This grants neither native-map
/// health nor capture authority; the native view must verify both scrapes.
pub(crate) struct CounterPublishedSnapshot {
    pub(super) profile: CounterReaderProfile,
    pub(super) high_water: usize,
    pub(super) budget: crate::capacity::CounterBudget,
    pub(super) rows: Vec<PublishedRow>,
    pub(super) indices: Vec<u32>,
    pub(super) selected: Vec<u8>,
    pub(super) physical_prefix: Vec<AttachKey>,
    pub(super) keepalive: Arc<CounterKeepalive>,
    pub(super) _storage: ResourceLease,
}

impl CounterPublishedSnapshot {
    pub(crate) fn mode(&self) -> CounterMode {
        self.profile.mode()
    }
    pub(crate) fn original_indices(&self) -> &[u32] {
        &self.indices
    }
    pub(crate) fn logical_slots(&self) -> usize {
        self.profile.logical_slots()
    }
    pub(crate) fn rv_keys(&self) -> usize {
        self.profile.rv_keys()
    }
    pub(crate) fn start_rows(&self) -> u32 {
        self.profile.start_rows()
    }
    pub(crate) fn possible_cpus(&self) -> usize {
        self.profile.possible_cpus()
    }

    pub(crate) fn validate_plan(&self, plan: &AttachPlan) -> Result<(), BankRefusal> {
        self.validate_binding(plan, None)
    }

    pub(super) fn validate_binding(
        &self,
        plan: &AttachPlan,
        objects: Option<&PinnedObjects>,
    ) -> Result<(), BankRefusal> {
        if plan.slots.len() != self.high_water
            || plan.counter_consumed_end() as usize != self.high_water
            || !matches!(plan.admission_policy(), crate::plan::AdmissionPolicy::Counters(budget) if budget == self.budget)
            || plan.slots.iter().enumerate().any(|(index, slot)| {
                slot.index as usize != index || physical(slot) != self.physical_prefix[index]
            })
        {
            return Err(BankRefusal::Topology);
        }
        let custody = self
            .keepalive
            .custody
            .lock()
            .map_err(|_| BankRefusal::Quarantined)?;
        for row in &self.rows {
            let slot = &plan.slots[row.index as usize];
            if physical(slot) != row.key {
                return Err(BankRefusal::Topology);
            }
            let held = custody
                .providers
                .get(row.index as usize)
                .and_then(Option::as_ref)
                .ok_or(BankRefusal::Ownership)?;
            retained_binding(slot, Some(plan), objects, held)?;
        }
        Ok(())
    }
}

impl CounterBanks {
    pub(super) fn published_snapshot(
        &self,
        plan: &AttachPlan,
        objects: &PinnedObjects,
        reserve: &SemanticResourceReserver,
    ) -> Result<CounterPublishedSnapshot, BankRefusal> {
        // One lock order, entered here exactly once. Native staging never
        // reenters this helper while it holds the Directory/custody locks.
        let directory = self
            .directory
            .lock()
            .map_err(|_| BankRefusal::Quarantined)?;
        if directory.geometry != self.geometry {
            return Err(BankRefusal::Shape(BankShapeCause::SnapshotGeometryChanged));
        }
        directory.validate_read_plan(plan)?;
        if plan.slots.len() != directory.positions.len()
            || plan.counter_consumed_end() as usize != directory.positions.len()
        {
            return Err(BankRefusal::Topology);
        }
        let count = directory.published_indices().count();
        let bytes = counter_snapshot_bytes_for(count, directory.positions.len())?;
        let storage = reserve.reserve(bytes).map_err(|_| BankRefusal::Budget)?;
        let custody = self
            .keepalive
            .custody
            .lock()
            .map_err(|_| BankRefusal::Quarantined)?;
        let mut rows = Vec::with_capacity(count);
        let mut indices = Vec::with_capacity(count);
        let mut selected = vec![0; directory.positions.len()];
        let physical_prefix = directory
            .positions
            .iter()
            .map(|position| position.key)
            .collect();
        let mut endpoints = Vec::with_capacity(count);
        for index in directory.published_indices() {
            let slot = &plan.slots[index as usize];
            let held = custody
                .providers
                .get(index as usize)
                .and_then(Option::as_ref)
                .ok_or(BankRefusal::Ownership)?;
            endpoints.push(retained_binding(slot, Some(plan), Some(objects), held)?);
            let PositionState::Published(route) = directory.positions[index as usize].state else {
                unreachable!("published iterator")
            };
            rows.push(PublishedRow {
                index,
                key: physical(slot),
                route,
            });
            indices.push(index);
            selected[index as usize] = 1;
        }
        endpoints.sort_unstable();
        if endpoints.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(BankRefusal::Ownership);
        }
        Ok(CounterPublishedSnapshot {
            profile: CounterReaderProfile {
                cpus: self.cpus,
                geometry: self.geometry,
            },
            high_water: directory.positions.len(),
            budget: directory.budget.ok_or(BankRefusal::Topology)?,
            rows,
            indices,
            selected,
            physical_prefix,
            keepalive: Arc::clone(&self.keepalive),
            _storage: storage,
        })
    }
}

/// The maps share retained handles; no scrape opens get-by-ID descriptors.
pub(crate) struct CounterBankView {
    pub(super) banks: [Option<Arc<BankHandle>>; GROWTH_BANKS],
    pub(super) snapshot: CounterPublishedSnapshot,
}

impl CounterBankView {
    pub(crate) fn snapshot(&self) -> &CounterPublishedSnapshot {
        &self.snapshot
    }

    pub(crate) fn bank_cell(&self, slot: u32) -> Option<(ReadMap<'_>, u32)> {
        if self.snapshot.selected.get(slot as usize) != Some(&1) {
            return None;
        }
        let (bank, cell) = self.snapshot.profile.geometry.locate(slot).ok()?;
        let held = self.banks.get(bank as usize)?.as_ref()?;
        Some((ReadMap::from(&held.map), cell))
    }

    pub(crate) fn routing(
        &self,
        ebpf: &Ebpf,
        plan: &AttachPlan,
        objects: &PinnedObjects,
    ) -> Result<BankReadStatus, BankRefusal> {
        let geometry = self.snapshot.profile.geometry;
        validate_maps(ebpf, geometry)?;
        match self.snapshot.validate_binding(plan, Some(objects)) {
            Ok(()) => {}
            Err(BankRefusal::Quarantined) => return Ok(BankReadStatus::Quarantined),
            Err(_) => return Ok(BankReadStatus::Routing),
        }
        let mut checked = [false; GROWTH_BANKS];
        let mut last_commit = None;
        for row in &self.snapshot.rows {
            let route = row.route;
            let Some(held) = self.banks.get(route.bank as usize).and_then(Option::as_ref) else {
                return Ok(BankReadStatus::Routing);
            };
            if held.id != route.inner_id {
                return Ok(BankReadStatus::Routing);
            }
            if !checked[route.bank as usize] {
                if exact_map_metadata(
                    &held.map,
                    MapType::PerCpuArray,
                    4,
                    geometry.mode().stats_bytes() as u32,
                    geometry.cells,
                    0,
                    BankShapeCause::RoutingRetainedBank,
                )
                .is_err()
                    || map_data(&held.map, BankShapeCause::RoutingHeldVariant)?
                        .info()
                        .map_err(|_| BankRefusal::Native)?
                        .id()
                        != held.id
                    || outer_id(ebpf, geometry, route.bank)? != Some(held.id)
                {
                    return Ok(BankReadStatus::Routing);
                }
                checked[route.bank as usize] = true;
            }
            if observe_route(ebpf, geometry, row.index, route)? != Some(true) {
                return Ok(BankReadStatus::Routing);
            }
            let expected = CountsBankCommit {
                first: route.first,
                end: route.end,
                configuration: geometry.configuration,
            };
            if last_commit != Some((route.transaction, expected)) {
                if observe_native_commit(ebpf, geometry, route.transaction, expected)
                    != CommitObservation::Exact
                {
                    return Ok(BankReadStatus::Routing);
                }
                last_commit = Some((route.transaction, expected));
            }
        }
        Ok(BankReadStatus::Healthy)
    }
}

impl Session {
    pub(crate) fn counter_bank_view(
        &self,
        plan: &AttachPlan,
        objects: &PinnedObjects,
        reserve: &SemanticResourceReserver,
    ) -> Result<CounterBankView, BankRefusal> {
        let banks = self
            .counter_banks
            .as_ref()
            .ok_or(BankRefusal::Shape(BankShapeCause::BanksMissingForView))?;
        let snapshot = banks.published_snapshot(plan, objects, reserve)?;
        let custody = banks
            .keepalive
            .custody
            .lock()
            .map_err(|_| BankRefusal::Quarantined)?;
        Ok(CounterBankView {
            banks: custody.banks.clone(),
            snapshot,
        })
    }

    pub(crate) fn counter_budgets(&self, rv_used: usize) -> Result<CounterBudgets, BankRefusal> {
        self.counter_banks
            .as_ref()
            .ok_or(BankRefusal::Shape(BankShapeCause::BanksMissingForView))?
            .budgets(rv_used)
    }
}

impl Session {
    /// Reserve a selected-detail window against this broad counter
    /// Session (reads its banks and facts). `child_objects` is the
    /// store the child slot ids resolve in — the convert subset's own
    /// id space, never the broad store. STAGED (6.15): called by the
    /// detail adapter's session-level reserve; unit coverage runs
    /// banks-level.
    pub(crate) fn reserve_gate_window(
        &self,
        broad_plan: &AttachPlan,
        child_objects: &PinnedObjects,
        selected: u32,
        child_slots: &[Slot],
        read_seq_before: u64,
        reserve: &SemanticResourceReserver,
    ) -> Result<DetailWindowReservation, DetailToggleRefusal> {
        let Some(banks) = self.counter_banks.as_ref() else {
            return Err(DetailToggleRefusal::BroadNotCounter);
        };
        banks.reserve_detail_window(
            BroadToggleFacts {
                generation: self.counter_collection_generation(),
                stopped: self.mutation_stopped(),
            },
            broad_plan,
            child_objects,
            selected,
            child_slots,
            read_seq_before,
            reserve,
        )
    }
}
