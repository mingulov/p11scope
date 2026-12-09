//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/counter_banks.rs

use super::*;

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
                let data = map_data(self.ebpf.map(name).ok_or(BankRefusal::Shape(cause))?, cause)?;
                crate::attach::read_map_metadata(name, data).map_err(|_| BankRefusal::Native)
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

    pub(crate) fn bank_cell(&self, slot: u32) -> Option<(&Map, u32)> {
        if self.snapshot.selected.get(slot as usize) != Some(&1) {
            return None;
        }
        let (bank, cell) = self.snapshot.profile.geometry.locate(slot).ok()?;
        Some((&self.banks.get(bank as usize)?.as_ref()?.map, cell))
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

/// The broad Session facts one window opens against: its collection
/// generation and whether it already stopped. The [`Session`] wrapper
/// reads both from the live Session; scripted callers pass them in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BroadToggleFacts {
    pub(crate) generation: NonZeroU64,
    pub(crate) stopped: bool,
}

/// Sized start charge for one Detailed child (R6 selected-detail child
/// row): the child's own maps in bytes plus its link/pin/map FDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DetailChildEnvelope {
    pub(crate) bytes: usize,
    pub(crate) file_descriptors: usize,
}

/// Fixed control block inside the child start envelope: SELECTED_DETAIL /
/// SELECTED_BCTL / SELECTED_STATE cells, SLOT_FILE, META/COMMIT/FAULT/HEALTH
/// heads, control maps and the generation/lease overhead. An admission
/// envelope like [`BankReservation`]'s metadata bytes, not a kernel census.
pub(super) const DETAIL_CHILD_CONTROL_BYTES: usize = 64 * 1024;
/// Worst-case link FDs per child endpoint: entry+return. Singles attaches
/// exactly this; Multi attaches fewer (shared multi links), so the
/// envelope covers both backends.
pub(super) const DETAIL_CHILD_LINK_FDS_PER_ENDPOINT: usize = 2;
/// Map/pin/pidfd FD slack inside the child envelope: the Detailed map set,
/// provider pins, pidfds and headroom. An admission envelope.
pub(super) const DETAIL_CHILD_FD_SLACK: usize = 64;
/// Provider-copy overlap multiplier, mirroring growth staging's per-slot
/// retained-copy charge (old+new overlap in native validation).
pub(super) const DETAIL_CHILD_COPY_OVERLAP: usize = 4;

/// Size one Detailed child's start charge: the full child maps (the child
/// loads the full Detailed shape regardless of its endpoint count) plus
/// per-endpoint provider copies and worst-case link FDs.
pub(crate) fn detail_child_envelope(
    child_slots: &[Slot],
    objects: &PinnedObjects,
    cpus: usize,
    ring_bytes: u32,
) -> Result<DetailChildEnvelope, DetailToggleRefusal> {
    let endpoints = child_slots.len();
    if endpoints == 0 || endpoints > MAX_SLOTS as usize {
        return Err(DetailToggleRefusal::ChildShape);
    }
    if cpus == 0 {
        return Err(DetailToggleRefusal::Budget);
    }
    let stats = (MAX_SLOTS as usize)
        .checked_mul(size_of::<SlotStats>())
        .and_then(|row| row.checked_mul(cpus))
        .ok_or(DetailToggleRefusal::Budget)?;
    let start = (START_ENTRIES as usize)
        .checked_mul(16 + size_of::<CallStart>())
        .ok_or(DetailToggleRefusal::Budget)?;
    let rv = (RV_ENTRIES as usize)
        .checked_mul(
            16usize
                .checked_add(
                    8usize
                        .checked_mul(cpus)
                        .ok_or(DetailToggleRefusal::Budget)?,
                )
                .ok_or(DetailToggleRefusal::Budget)?,
        )
        .ok_or(DetailToggleRefusal::Budget)?;
    let mut bytes = stats
        .checked_add(start)
        .and_then(|sum| sum.checked_add(rv))
        .and_then(|sum| sum.checked_add(ring_bytes as usize))
        .and_then(|sum| sum.checked_add(DETAIL_CHILD_CONTROL_BYTES))
        .ok_or(DetailToggleRefusal::Budget)?;
    for slot in child_slots {
        let copy = objects
            .retained_target_copy_allocation_charge(slot.object)
            .ok_or(DetailToggleRefusal::Budget)?;
        bytes = bytes
            .checked_add(
                copy.checked_mul(DETAIL_CHILD_COPY_OVERLAP)
                    .ok_or(DetailToggleRefusal::Budget)?,
            )
            .ok_or(DetailToggleRefusal::Budget)?;
    }
    let file_descriptors = endpoints
        .checked_mul(DETAIL_CHILD_LINK_FDS_PER_ENDPOINT)
        .and_then(|links| links.checked_add(DETAIL_CHILD_FD_SLACK))
        .ok_or(DetailToggleRefusal::Budget)?;
    Ok(DetailChildEnvelope {
        bytes,
        file_descriptors,
    })
}

/// One broad read bracketing a detail window: the window's ordinal plus
/// the broad identity bound to that read (generation, published original
/// indices, allocated bank inner ids, directory waterline).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BroadReadMark {
    pub(crate) seq: u64,
    pub(crate) generation: NonZeroU64,
    pub(crate) indices: Vec<u32>,
    pub(crate) bank_ids: Vec<(u32, u32)>,
    pub(crate) transaction: Option<NonZeroU64>,
}

/// Lineage joining one detail window's rows to its broad rows (parent
/// contracts §2): broad identity, the detail generation and the two
/// bracketing broad reads. Carries no sums: broad totals render only
/// from broad reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CounterDetailLineage {
    pub(crate) broad_generation: NonZeroU64,
    pub(crate) broad_original_index: u32,
    pub(crate) broad_physical: AttachKey,
    pub(crate) detail_generation: u64,
    pub(crate) broad_read_seq_before: u64,
    pub(crate) broad_read_seq_after: u64,
    pub(crate) broad_mark_before: BroadReadMark,
    pub(crate) broad_mark_after: BroadReadMark,
}

/// One outstanding detail-window admission (M3 product rule): the
/// custody attaches one when it places a reservation, and it travels
/// with the reservation/window through take, bind and park until the
/// terminal close/abandon — so a taken window still occupies
/// admission. Move-only (no `Clone`): exactly one holder per
/// admission. Dropping releases admission (fail-safe against a
/// permanent `WindowActive`) but emits no ledger event: the driver
/// still owes exactly one explicit terminal (close, abandon, or a
/// recorded close-refused entry) for the window ledger.
pub(crate) struct AdmissionGuard {
    pub(super) live: Arc<AtomicUsize>,
}

impl AdmissionGuard {
    /// Mint one admission against the custody's shared counter.
    pub(crate) fn mint(shared: &Arc<AtomicUsize>) -> Self {
        shared.fetch_add(1, Ordering::SeqCst);
        Self {
            live: Arc::clone(shared),
        }
    }
}

impl Drop for AdmissionGuard {
    fn drop(&mut self) {
        self.live.fetch_sub(1, Ordering::SeqCst);
    }
}

impl std::fmt::Debug for AdmissionGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AdmissionGuard(<held>)")
    }
}

/// A reserved (not yet bound) selected-detail window (6.15 split): the
/// before-mark, the selection and the start-charge lease, plus the
/// retained identity needed to re-validate at bind time WITHOUT banks
/// access (the bind seam holds no broad handle): the child slot keys,
/// one retained live target per distinct child object (shared live
/// file handles, so unchanged checks stay live), and a share of the
/// broad retained target the selection was proved against. Binding
/// assigns the sealed detail generation; abandoning releases the
/// charge with no lineage (a never-bound reservation joins nothing).
/// The admission guard (attached at custody placement) travels into
/// the bound window.
pub(crate) struct DetailWindowReservation {
    pub(super) before: BroadReadMark,
    pub(super) selected: u32,
    pub(super) physical: AttachKey,
    pub(super) child_keys: Vec<AttachKey>,
    pub(super) child_targets: Vec<(PinnedObjectId, RetainedInventoryTarget)>,
    pub(super) broad: RetainedInventoryTarget,
    pub(super) admission: Option<AdmissionGuard>,
    pub(super) _charge: ResourceLease,
}

impl std::fmt::Debug for DetailWindowReservation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DetailWindowReservation")
            .field("before", &self.before)
            .field("selected", &self.selected)
            .field("physical", &self.physical)
            .field("retained", &"<held>")
            .field("admitted", &self.admission.is_some())
            .field("_charge", &"<held>")
            .finish()
    }
}

/// What abandoning a never-bound reservation returns: the selection it
/// held, for the window ledger. The charge releases on drop; there is
/// no lineage (no detail generation was ever bound, no detail ran).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReservationAbandonment {
    pub(crate) before: BroadReadMark,
    pub(crate) selected: u32,
    pub(crate) physical: AttachKey,
}

impl DetailWindowReservation {
    pub(crate) fn selected(&self) -> u32 {
        self.selected
    }

    pub(crate) fn physical(&self) -> AttachKey {
        self.physical
    }

    pub(crate) fn mark_before(&self) -> &BroadReadMark {
        &self.before
    }

    /// Attach the custody's admission guard at placement (the gate
    /// mints none: admission starts when the reservation is placed,
    /// never while it is still a local value).
    pub(crate) fn admit(&mut self, guard: AdmissionGuard) {
        assert!(
            self.admission.is_none(),
            "a reservation admits exactly once, at placement"
        );
        self.admission = Some(guard);
    }

    /// Bind the sealed detail generation (R2-D2-B order: generation
    /// first, then validate). Pure assignment: moves the marks, the
    /// selection, the retained identity, the admission guard and the
    /// charge into the window. Every check runs after, in
    /// [`CounterDetailWindow::validate_live_match`] plus the
    /// adapter's own binding checks, so a refused bind still parks a
    /// closeable `Unactivated` window instead of dropping the lease.
    pub(crate) fn bind_generation(mut self, generation: u64) -> CounterDetailWindow {
        CounterDetailWindow {
            before: self.before,
            selected: self.selected,
            physical: self.physical,
            detail_generation: generation,
            child_keys: self.child_keys,
            child_targets: self.child_targets,
            broad: self.broad,
            admission: self.admission.take(),
            _charge: self._charge,
        }
    }

    /// Abandon a never-bound reservation (cancel / preparation
    /// failure / refused reselect): return the held selection for the
    /// ledger and release the charge and the admission. No lineage:
    /// nothing ran.
    pub(crate) fn abandon(self) -> ReservationAbandonment {
        ReservationAbandonment {
            before: self.before,
            selected: self.selected,
            physical: self.physical,
        }
    }
}

/// Whether two retained targets name the same kernel file (an fstat
/// pair on the two fds), whatever their pins or digests say. An
/// in-place rewrite keeps the kernel file; anything else does not.
/// Unreadable state refuses fail-closed.
pub(super) fn retained_same_kernel_file(
    left: &RetainedInventoryTarget,
    right: &RetainedInventoryTarget,
) -> bool {
    let (left_file, _) = left.borrowed_file_and_digest();
    let (right_file, _) = right.borrowed_file_and_digest();
    match (left_file.metadata(), right_file.metadata()) {
        (Ok(left), Ok(right)) => left.dev() == right.dev() && left.ino() == right.ino(),
        _ => false,
    }
}

/// An open selected-detail window against one broad counter Session: the
/// before-mark, the selection, the bound detail generation, the
/// retained bind-time identity and the start-charge lease, held until
/// close. The admission guard travels with the window until close.
pub(crate) struct CounterDetailWindow {
    pub(super) before: BroadReadMark,
    pub(super) selected: u32,
    pub(super) physical: AttachKey,
    pub(super) detail_generation: u64,
    pub(super) child_keys: Vec<AttachKey>,
    pub(super) child_targets: Vec<(PinnedObjectId, RetainedInventoryTarget)>,
    pub(super) broad: RetainedInventoryTarget,
    pub(super) admission: Option<AdmissionGuard>,
    pub(super) _charge: ResourceLease,
}

impl std::fmt::Debug for CounterDetailWindow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CounterDetailWindow")
            .field("before", &self.before)
            .field("selected", &self.selected)
            .field("physical", &self.physical)
            .field("detail_generation", &self.detail_generation)
            .field("retained", &"<held>")
            .field("admitted", &self.admission.is_some())
            .field("_charge", &"<held>")
            .finish()
    }
}

impl CounterDetailWindow {
    pub(crate) fn selected(&self) -> u32 {
        self.selected
    }

    pub(crate) fn physical(&self) -> AttachKey {
        self.physical
    }

    pub(crate) fn detail_generation(&self) -> u64 {
        self.detail_generation
    }

    pub(crate) fn mark_before(&self) -> &BroadReadMark {
        &self.before
    }

    /// Attach the custody's admission guard when parking a window that
    /// arrived without one (bound windows normally inherit it from
    /// their reservation; this covers only defensively built ones).
    pub(crate) fn admit_unadmitted(&mut self, guard: AdmissionGuard) {
        if self.admission.is_none() {
            self.admission = Some(guard);
        }
    }

    /// Re-validate the reservation against live files at bind time
    /// (R2-D2-B, owned-data half): the broad retained target is
    /// unchanged, every retained child target is unchanged and still
    /// names the same retained object, some child slot still covers
    /// the reserved physical key, and FD headroom still admits the
    /// child. What this cannot see (no banks access at the bind seam
    /// — no live directory, no stopped flag) the close discloses as
    /// drift, or the lifecycle's cancel check owns; see the adapter.
    pub(crate) fn validate_live_match(&self) -> Result<(), DetailToggleRefusal> {
        // Broad side first: the retained share live-checks its shared
        // file handle, exactly as the reserve-time held target did.
        if self.broad.check_unchanged() != Ok(true) {
            return Err(DetailToggleRefusal::Changed);
        }
        // Per retained child slot: unchanged, then same retained
        // object (a changed same-file digest reports Changed;
        // another file is Foreign) — the reserve checks, re-run
        // against the retained per-object targets.
        let mut covered = false;
        for key in &self.child_keys {
            let (_, target) = self
                .child_targets
                .iter()
                .find(|(id, _)| *id == key.object)
                .expect("retained targets cover every distinct child id");
            if target.check_unchanged() != Ok(true) {
                return Err(DetailToggleRefusal::Changed);
            }
            if !retained_same_object(target, &self.broad) {
                if retained_same_kernel_file(target, &self.broad) {
                    return Err(DetailToggleRefusal::Changed);
                }
                return Err(DetailToggleRefusal::Foreign);
            }
            covered |= key.file_offset == self.physical.file_offset;
        }
        if !covered {
            return Err(DetailToggleRefusal::Foreign);
        }
        // FD headroom re-check (admission only; the byte charge is
        // already held from reserve).
        let links = self
            .child_keys
            .len()
            .checked_mul(DETAIL_CHILD_LINK_FDS_PER_ENDPOINT)
            .ok_or(DetailToggleRefusal::Budget)?;
        let fds = links
            .checked_add(DETAIL_CHILD_FD_SLACK)
            .ok_or(DetailToggleRefusal::Budget)?;
        admit_detail_child_fds(fds, read_fd_snapshot)?;
        Ok(())
    }

    /// Close the window against live broad banks: record the after-mark
    /// and report the first identity drift, if any. The lineage always
    /// delivers (rows still join through it); poisoned locks refuse with
    /// Quarantined rather than fabricating the after-mark.
    /// `read_seq_after` is the driver's final successful-observe seq
    /// (R2-D2-C seq injection): the mark carries it, the gate mints
    /// nothing.
    pub(crate) fn close(
        self,
        banks: &CounterBanks,
        generation: NonZeroU64,
        read_seq_after: u64,
    ) -> Result<(CounterDetailLineage, Option<DetailToggleDrift>), DetailToggleRefusal> {
        let directory = banks
            .directory
            .lock()
            .map_err(|_| DetailToggleRefusal::Quarantined)?;
        let custody = banks
            .keepalive
            .custody
            .lock()
            .map_err(|_| DetailToggleRefusal::Quarantined)?;
        let after = BroadReadMark {
            seq: read_seq_after,
            generation,
            indices: directory.published_indices().collect(),
            bank_ids: custody
                .banks
                .iter()
                .enumerate()
                .filter_map(|(bank, handle)| handle.as_ref().map(|held| (bank as u32, held.id)))
                .collect(),
            transaction: directory.next_transaction,
        };
        drop(directory);
        drop(custody);
        let drift = verify_broad_mark(&self.before, &after);
        Ok((
            CounterDetailLineage {
                broad_generation: self.before.generation,
                broad_original_index: self.selected,
                broad_physical: self.physical,
                detail_generation: self.detail_generation,
                broad_read_seq_before: self.before.seq,
                broad_read_seq_after: after.seq,
                broad_mark_before: self.before,
                broad_mark_after: after,
            },
            drift,
        ))
    }

    /// Close against a live broad Session (reads its banks and
    /// generation) with the driver's final successful-observe seq.
    pub(crate) fn close_on(
        self,
        session: &Session,
        read_seq_after: u64,
    ) -> Result<(CounterDetailLineage, Option<DetailToggleDrift>), DetailToggleRefusal> {
        let Some(banks) = session.counter_banks.as_ref() else {
            return Err(DetailToggleRefusal::BroadNotCounter);
        };
        self.close(
            banks,
            session.counter_collection_generation(),
            read_seq_after,
        )
    }
}

impl CounterBanks {
    /// Poison the directory mutex so the next reserve or close refuses
    /// `Quarantined`: the unit seam for accepted-then-refused close
    /// twins in the selected-detail adapter (which cannot name the
    /// private lock). Mirrors the gate's own poison helper.
    #[cfg(test)]
    pub(crate) fn poison_directory_for_test(&self) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = self.directory.lock().unwrap();
            panic!("intentional close-test poison");
        }));
        assert!(
            self.directory.is_poisoned(),
            "the mutex stays poisoned for the refused close"
        );
    }

    /// Reserve a selected-detail window (6.15 split, phase 1): validate
    /// the published selection and the child slots, charge the child's
    /// maps/FDs/links at start plus the retained bind-time identity,
    /// and snapshot broad identity for the close gate. No generation:
    /// binding assigns it at the CAS seam. `broad` carries the broad
    /// Session's own facts (the [`Session`] wrapper reads them);
    /// `objects` is the store the child slot ids resolve in; the
    /// before-mark carries the driver's `read_seq_before` (R2-D2-C seq
    /// injection): the gate mints no seqs.
    #[allow(clippy::too_many_arguments)] // One atomic reserve boundary over all facts, like the adapter orchestration.
    pub(crate) fn reserve_detail_window(
        &self,
        broad: BroadToggleFacts,
        plan: &AttachPlan,
        objects: &PinnedObjects,
        selected: u32,
        child_slots: &[Slot],
        read_seq_before: u64,
        reserve: &SemanticResourceReserver,
    ) -> Result<DetailWindowReservation, DetailToggleRefusal> {
        let directory = self
            .directory
            .lock()
            .map_err(|_| DetailToggleRefusal::Quarantined)?;
        if directory.quarantined {
            return Err(DetailToggleRefusal::Quarantined);
        }
        if broad.stopped {
            return Err(DetailToggleRefusal::BroadStopping);
        }
        if child_slots.is_empty() || child_slots.len() > MAX_SLOTS as usize {
            return Err(DetailToggleRefusal::ChildShape);
        }
        let Some(slot) = plan.slots.get(selected as usize) else {
            return Err(DetailToggleRefusal::NotPublished);
        };
        let physical = physical(slot);
        let Some(position) = directory.positions.get(selected as usize) else {
            return Err(DetailToggleRefusal::NotPublished);
        };
        if !matches!(position.state, PositionState::Published(_)) || position.key != physical {
            return Err(DetailToggleRefusal::NotPublished);
        }
        let custody = self
            .keepalive
            .custody
            .lock()
            .map_err(|_| DetailToggleRefusal::Quarantined)?;
        let Some(held) = custody
            .providers
            .get(selected as usize)
            .and_then(Option::as_ref)
        else {
            return Err(DetailToggleRefusal::NotPublished);
        };
        // The child must cover the selected endpoint: its offset on the
        // broad retained kernel file.
        let covered = child_slots.iter().any(|candidate| {
            candidate.file_offset == physical.file_offset
                && held.same_kernel_file_as(objects, candidate.object)
        });
        if !covered {
            return Err(DetailToggleRefusal::Foreign);
        }
        if held.check_unchanged() != Ok(true) {
            return Err(DetailToggleRefusal::Changed);
        }
        // Identity per child slot: unchanged, then same-object (a changed
        // same-file digest reports Changed; another file is Foreign).
        for candidate in child_slots {
            if objects.object_unchanged(candidate.object) != Ok(true) {
                return Err(DetailToggleRefusal::Changed);
            }
            if !held.same_object_as(objects, candidate.object) {
                if held.same_kernel_file_as(objects, candidate.object) {
                    return Err(DetailToggleRefusal::Changed);
                }
                return Err(DetailToggleRefusal::Foreign);
            }
        }
        let cpus = aya::util::nr_cpus().map_err(|_| DetailToggleRefusal::Budget)?;
        let envelope =
            detail_child_envelope(child_slots, objects, cpus, self.detail_child_ring_bytes)?;
        // Retention for the bind-time re-validation: the child slot
        // keys, one retained live target per distinct child object
        // (never the whole pin store: retention stays bounded to the
        // selected subset however large the convert store is), one
        // broad share, plus slop. Sized here (from the live inputs),
        // charged with the envelope in one lease; the targets retain
        // after the charge lands.
        let mut distinct = std::collections::BTreeSet::new();
        for candidate in child_slots {
            distinct.insert(candidate.object);
        }
        let mut retention = child_slots
            .len()
            .checked_mul(size_of::<AttachKey>())
            .ok_or(DetailToggleRefusal::Budget)?;
        retention = retention
            .checked_add(
                distinct
                    .len()
                    .checked_mul(size_of::<(PinnedObjectId, RetainedInventoryTarget)>())
                    .ok_or(DetailToggleRefusal::Budget)?,
            )
            .ok_or(DetailToggleRefusal::Budget)?;
        for id in &distinct {
            let copy = objects
                .retained_target_copy_allocation_charge(*id)
                .ok_or(DetailToggleRefusal::Budget)?;
            retention = retention
                .checked_add(copy)
                .ok_or(DetailToggleRefusal::Budget)?;
        }
        retention = retention
            .checked_add(
                held.retained_copy_allocation_charge()
                    .ok_or(DetailToggleRefusal::Budget)?,
            )
            .ok_or(DetailToggleRefusal::Budget)?;
        retention = retention
            .checked_add(3 * OWNED_ALLOCATION_PADDING)
            .ok_or(DetailToggleRefusal::Budget)?;
        let charge = reserve
            .reserve(
                envelope
                    .bytes
                    .checked_add(retention)
                    .ok_or(DetailToggleRefusal::Budget)?,
            )
            .map_err(|_| DetailToggleRefusal::Budget)?;
        admit_detail_child_fds(envelope.file_descriptors, read_fd_snapshot)?;
        let before = BroadReadMark {
            seq: read_seq_before,
            generation: broad.generation,
            indices: directory.published_indices().collect(),
            bank_ids: custody
                .banks
                .iter()
                .enumerate()
                .filter_map(|(bank, handle)| handle.as_ref().map(|held| (bank as u32, held.id)))
                .collect(),
            transaction: directory.next_transaction,
        };
        let mut child_keys = Vec::with_capacity(child_slots.len());
        child_keys.extend(child_slots.iter().map(|candidate| AttachKey {
            object: candidate.object,
            file_offset: candidate.file_offset,
        }));
        // Retain after the charge lands (the lease drops on refusal):
        // one live target per distinct child object. A target that
        // changed between the checks above and this retention refuses
        // Changed — fail-closed, never a stale retention.
        let mut child_targets = Vec::with_capacity(distinct.len());
        for id in distinct {
            let target = objects
                .retain_inventory_target(id)
                .map_err(|_| DetailToggleRefusal::Changed)?;
            child_targets.push((id, target));
        }
        Ok(DetailWindowReservation {
            before,
            selected,
            physical,
            child_keys,
            child_targets,
            broad: held.share(),
            admission: None,
            _charge: charge,
        })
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
